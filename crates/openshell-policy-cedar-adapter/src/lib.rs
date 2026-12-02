// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Adapts Cedar analysis to sandbox policy messages for gateway and runtime composition.

use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher;

use miette::Result;
use openshell_core::policy_l7::{
    AllowedTransports, EffectiveFilesystem, L7Protocol, effective_allowed_transports,
    effective_endpoint_ports, endpoint_is_credentialed,
};
use openshell_core::proto::{FilesystemPolicy, NetworkEndpoint, NetworkPolicyRule, NetworkTlsMode};
use openshell_policy_cedar::CedarEngine;

pub mod endpoint_status;

/// Derived values consumed by common policy validation without exposing an engine.
pub struct PolicyAnalysis {
    pub filesystem: EffectiveFilesystem,
    pub warnings: Vec<String>,
    pub tls_skip_conflicts: Vec<TlsSkipConflict>,
}

pub struct TlsSkipConflict {
    pub index: usize,
    pub host: String,
    pub port: u16,
}

/// Analyze Cedar source and identify settings that would bypass its inspection.
///
/// # Errors
/// Returns an error if Cedar parsing, schema validation, or analysis fails.
pub fn analyze(source: &str, settings: &[NetworkEndpoint]) -> Result<PolicyAnalysis> {
    let engine =
        CedarEngine::from_policy_str(source).map_err(|error| miette::miette!("{error}"))?;
    Ok(PolicyAnalysis {
        filesystem: engine_filesystem(&engine),
        warnings: engine.warnings().iter().map(ToString::to_string).collect(),
        tls_skip_conflicts: settings
            .iter()
            .enumerate()
            .filter_map(|(index, setting)| {
                let (host, port) = tls_skip_inspected_endpoint(&engine, setting, true)?;
                Some(TlsSkipConflict { index, host, port })
            })
            .collect(),
    })
}

/// Derive filesystem grants from Cedar source.
///
/// # Errors
/// Returns an error if the source cannot be loaded.
pub fn effective_filesystem(source: &str) -> Result<EffectiveFilesystem> {
    let engine =
        CedarEngine::from_policy_str(source).map_err(|error| miette::miette!("{error}"))?;
    Ok(engine_filesystem(&engine))
}

/// Transport compatibility and capability summary for a Cedar policy composed
/// with attached provider rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CedarTransportAnalysis {
    pub conflicts: Vec<String>,
    pub requires_transport_support: bool,
}

/// Analyze effective transport constraints of a Cedar policy and attached
/// provider rules using an already-parsed [`CedarEngine`].
#[must_use]
pub fn analyze_engine_provider_transports<S: BuildHasher>(
    engine: &CedarEngine,
    provider_rules: &HashMap<String, NetworkPolicyRule, S>,
) -> CedarTransportAnalysis {
    let mut cedar_by_port: BTreeMap<u16, Vec<(String, String)>> = BTreeMap::new();
    for (host, port, path, _) in engine.configured_l7_endpoints() {
        cedar_by_port.entry(port).or_default().push((host, path));
    }

    let mut providers: Vec<(&str, usize, &NetworkEndpoint)> = provider_rules
        .iter()
        .flat_map(|(name, rule)| {
            rule.endpoints
                .iter()
                .enumerate()
                .map(move |(index, endpoint)| (name.as_str(), index, endpoint))
        })
        .collect();
    providers.sort_by(|left, right| (left.0, left.1).cmp(&(right.0, right.1)));

    let mut conflicts = Vec::new();
    let mut requires_transport_support = false;

    for (port, cedar_entries) in &cedar_by_port {
        if *port == 443 {
            requires_transport_support = true;
        }
        let mut inspected_providers: Vec<(&str, usize, &NetworkEndpoint, AllowedTransports)> =
            Vec::new();
        for &(rule_name, endpoint_index, endpoint) in &providers {
            if endpoint.host.is_empty()
                || !effective_endpoint_ports(endpoint).contains(&u32::from(*port))
            {
                continue;
            }
            let covered = cedar_entries.iter().any(|(cedar_host, cedar_path)| {
                openshell_core::host_pattern::host_patterns_overlap(&endpoint.host, cedar_host)
                    .unwrap_or(false)
                    && (cedar_path == &endpoint.path
                        || openshell_core::endpoint_path::matches(cedar_path, &endpoint.path))
            });
            if !covered {
                continue;
            }
            match effective_allowed_transports(
                &endpoint.allowed_transports,
                Some(L7Protocol::Rest),
                endpoint_is_credentialed(endpoint),
                u32::from(*port),
            ) {
                Ok(Some(transports)) => {
                    if !endpoint.allowed_transports.is_empty()
                        || transports == AllowedTransports::Tls
                    {
                        requires_transport_support = true;
                    }
                    inspected_providers.push((rule_name, endpoint_index, endpoint, transports));
                }
                Ok(None) => {}
                Err(reason) => conflicts.push(format!(
                    "provider policy '{rule_name}' endpoint[{endpoint_index}] ({}:{port}): {reason}",
                    endpoint.host
                )),
            }
        }

        for left_idx in 0..inspected_providers.len() {
            for right_idx in (left_idx + 1)..inspected_providers.len() {
                let left = inspected_providers[left_idx];
                let right = inspected_providers[right_idx];
                if openshell_core::host_pattern::host_patterns_overlap(&left.2.host, &right.2.host)
                    .unwrap_or(false)
                    && left.3.intersect(right.3).is_none()
                {
                    conflicts.push(format!(
                        "provider policies '{}' endpoint[{}] ({}:{port}) and '{}' endpoint[{}] ({}:{port}) have disjoint allowed_transports ({:?} vs {:?})",
                        left.0, left.1, left.2.host, right.0, right.1, right.2.host, left.3, right.3
                    ));
                }
            }
        }

        if *port == 443 {
            for &(rule_name, endpoint_index, endpoint, transports) in &inspected_providers {
                if transports != AllowedTransports::Plaintext {
                    continue;
                }
                for (cedar_host, cedar_path) in cedar_entries {
                    if !openshell_core::host_pattern::host_patterns_overlap(
                        &endpoint.host,
                        cedar_host,
                    )
                    .unwrap_or(false)
                    {
                        continue;
                    }
                    let path_covered_for_provider =
                        inspected_providers.iter().any(|(_, _, q, _)| {
                            q.path == *cedar_path
                                && (q.host.eq_ignore_ascii_case(&endpoint.host)
                                    || openshell_core::host_pattern::host_matches(
                                        &q.host,
                                        &endpoint.host,
                                    )
                                    .unwrap_or(false))
                        });
                    if !path_covered_for_provider {
                        conflicts.push(format!(
                            "provider policy '{rule_name}' endpoint[{endpoint_index}] ({}:443) allows plaintext, conflicting with Cedar-inspected endpoint '{cedar_host}:443' (default TLS)",
                            endpoint.host
                        ));
                    }
                }
            }
        }
    }

    CedarTransportAnalysis {
        conflicts,
        requires_transport_support,
    }
}

/// Parse Cedar source once and analyze transport compatibility and capability
/// requirements with attached provider rules.
///
/// # Errors
/// Returns an error if the Cedar policy cannot be loaded.
pub fn analyze_provider_transports<S: BuildHasher>(
    source: &str,
    provider_rules: &HashMap<String, NetworkPolicyRule, S>,
) -> Result<CedarTransportAnalysis> {
    let engine =
        CedarEngine::from_policy_str(source).map_err(|error| miette::miette!("{error}"))?;
    Ok(analyze_engine_provider_transports(&engine, provider_rules))
}

/// Derive the host and port selectors of a policy's inspected HTTP endpoints.
///
/// # Errors
/// Returns an error if the policy cannot be loaded.
pub fn http_endpoint_selectors(source: &str) -> Result<Vec<(String, u16)>> {
    let engine =
        CedarEngine::from_policy_str(source).map_err(|error| miette::miette!("{error}"))?;
    Ok(engine
        .configured_l7_endpoints()
        .map(|(host, port, _, _)| (host, port))
        .collect())
}

/// Returns the first inspected `host:port` that `endpoint` selects when it
/// sets `tls: skip`.
///
/// The proxy relays a skipped connection without terminating TLS, so the
/// `HttpRequest` policies inspecting it would never run.
///
/// `unparseable_host_selects` decides an endpoint host the host matcher
/// rejects: `true` fails closed for a check that rejects the endpoint, and
/// `false` leaves out an endpoint, such as a host-less provider endpoint,
/// that can select no inspected connection.
#[must_use]
pub fn tls_skip_inspected_endpoint(
    engine: &CedarEngine,
    endpoint: &NetworkEndpoint,
    unparseable_host_selects: bool,
) -> Option<(String, u16)> {
    if endpoint.tls != NetworkTlsMode::Skip as i32 {
        return None;
    }
    let ports = effective_endpoint_ports(endpoint);
    engine
        .configured_l7_endpoints()
        .find(|(host, port, ..)| {
            ports.contains(&u32::from(*port))
                && openshell_core::host_pattern::host_patterns_overlap(&endpoint.host, host)
                    .unwrap_or(unparseable_host_selects)
        })
        .map(|(host, port, _, _)| (host, port))
}

/// The Landlock grants of a loaded Cedar policy; see
/// [`effective_filesystem`].
#[must_use]
pub fn engine_filesystem(engine: &CedarEngine) -> EffectiveFilesystem {
    let grants = engine.filesystem_grants();
    EffectiveFilesystem {
        filesystem: Some(FilesystemPolicy {
            include_workdir: false,
            read_only: grants.read_only.clone(),
            read_write: grants.read_write.clone(),
        }),
        needs_proxy_baseline: engine.has_network_permits(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::NetworkTransport;

    fn provider_rules(endpoints: Vec<NetworkEndpoint>) -> HashMap<String, NetworkPolicyRule> {
        HashMap::from([(
            "provider".to_string(),
            NetworkPolicyRule {
                name: "provider".to_string(),
                endpoints,
                ..Default::default()
            },
        )])
    }

    #[test]
    fn provider_transport_analysis_detects_conflicts_and_capability_requirements() {
        let cedar_443 = r#"
permit (principal, action == Sandbox::Action::"NetworkConnect",
        resource == Sandbox::NetworkEndpoint::"api.example.com:443");
permit (principal, action == Sandbox::Action::"HttpRequest",
        resource == Sandbox::NetworkEndpoint::"api.example.com:443")
when { context.method == "GET" };
"#;
        let analysis = analyze_provider_transports(cedar_443, &HashMap::new()).unwrap();
        assert!(analysis.conflicts.is_empty());
        assert!(analysis.requires_transport_support);

        let partial_plaintext = NetworkEndpoint {
            host: "api.example.com".to_string(),
            port: 443,
            path: "/v1/**".to_string(),
            allowed_transports: vec![NetworkTransport::Plaintext as i32],
            ..Default::default()
        };
        let conflict =
            analyze_provider_transports(cedar_443, &provider_rules(vec![partial_plaintext]))
                .unwrap();
        assert_eq!(conflict.conflicts.len(), 1);
        assert!(conflict.requires_transport_support);

        // Uninspected L4-only Cedar endpoint does not require transport support
        // even if an attached provider endpoint declares rest/443.
        let l4_only = r#"
permit (principal, action == Sandbox::Action::"NetworkConnect",
        resource == Sandbox::NetworkEndpoint::"api.example.com:443");
"#;
        let provider_ep = NetworkEndpoint {
            host: "api.example.com".to_string(),
            port: 443,
            protocol: "rest".to_string(),
            provider_credentialed: true,
            allowed_transports: vec![NetworkTransport::Tls as i32],
            ..Default::default()
        };
        let uninspected =
            analyze_provider_transports(l4_only, &provider_rules(vec![provider_ep])).unwrap();
        assert!(uninspected.conflicts.is_empty());
        assert!(!uninspected.requires_transport_support);
    }
}
