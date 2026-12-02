// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Adapts Cedar analysis to sandbox policy messages for gateway and runtime composition.

use std::collections::BTreeMap;

use miette::Result;
use openshell_core::policy_l7::{
    AllowedTransports, EffectiveFilesystem, L7Protocol, effective_allowed_transports,
    effective_endpoint_ports, endpoint_is_credentialed,
};
use openshell_core::proto::{FilesystemPolicy, NetworkEndpoint, NetworkTlsMode, SandboxPolicy};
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
pub fn analyze_engine_provider_transports(
    engine: &CedarEngine,
    policy: &SandboxPolicy,
) -> CedarTransportAnalysis {
    let mut cedar_by_port: BTreeMap<u16, Vec<(String, String)>> = BTreeMap::new();
    for (host, port, path, _) in engine.configured_l7_endpoints() {
        cedar_by_port.entry(port).or_default().push((host, path));
    }

    let mut providers: Vec<(&str, usize, &NetworkEndpoint)> = policy
        .provider_credential_rules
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
                endpoint.transport,
                Some(L7Protocol::Rest),
                endpoint_is_credentialed(endpoint),
                u32::from(*port),
            ) {
                Ok(Some(transports)) => {
                    if endpoint.transport
                        != openshell_core::proto::NetworkTransport::Unspecified as i32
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
                        "provider policies '{}' endpoint[{}] ({}:{port}) and '{}' endpoint[{}] ({}:{port}) have disjoint transport ({:?} vs {:?})",
                        left.0, left.1, left.2.host, right.0, right.1, right.2.host, left.3, right.3
                    ));
                }
            }
        }

        // A Cedar-only route on 443 defaults to TLS. The runtime creates one
        // for each inspected path (including paths introduced by settings)
        // unless a matching provider already supplies that exact path.
        if *port == 443
            && inspected_providers
                .iter()
                .any(|p| p.3 == AllowedTransports::Plaintext)
        {
            let mut by_path: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for (_, _, provider, _) in &inspected_providers {
                by_path
                    .entry(&provider.path)
                    .or_default()
                    .push(&provider.host);
            }
            let scoped_settings = policy
                .endpoint_settings
                .iter()
                .filter(|s| {
                    !s.path.is_empty()
                        && !s.host.is_empty()
                        && effective_endpoint_ports(s).contains(&443)
                })
                .collect::<Vec<_>>();
            // Only retain the settings for one inspection at a time. Report
            // at most one conflicting default route per plaintext provider.
            let mut plaintext = inspected_providers
                .iter()
                .filter(|p| p.3 == AllowedTransports::Plaintext)
                .collect::<Vec<_>>();
            for (host, path) in cedar_entries {
                if plaintext.is_empty() {
                    break;
                }
                let settings = scoped_settings
                    .iter()
                    .copied()
                    .filter(|s| {
                        s.path != *path
                            && hosts_overlap(&s.host, host)
                            && openshell_core::endpoint_path::matches(path, &s.path)
                    })
                    .collect::<Vec<_>>();
                plaintext.retain(|&&(rule_name, endpoint_index, endpoint, _)| {
                    if !hosts_overlap(&endpoint.host, host) {
                        return true;
                    }
                    let covered = |route: &str, setting_host: Option<&str>| {
                        by_path.get(route).is_some_and(|providers| {
                            providers.iter().any(|provider| {
                                covers_hosts(provider, &endpoint.host)
                                    || covers_hosts(provider, host)
                                    || setting_host.is_some_and(|s| covers_hosts(provider, s))
                            })
                        })
                    };
                    let conflict = if !covered(path, None) {
                        Some(path.as_str())
                    } else {
                        settings
                            .iter()
                            .find(|s| {
                                hosts_overlap(&s.host, &endpoint.host)
                                    && !covered(&s.path, Some(&s.host))
                            })
                            .map(|s| s.path.as_str())
                    };
                    let Some(uncovered) = conflict else {
                        return true;
                    };
                    conflicts.push(format!(
                        "provider policy '{rule_name}' endpoint[{endpoint_index}] ({}:443) allows plaintext, conflicting with Cedar-inspected endpoint '{host}:443' path '{uncovered}' (default TLS)",
                        endpoint.host
                    ));
                    false
                });
            }
        }
    }

    CedarTransportAnalysis {
        conflicts,
        requires_transport_support,
    }
}

/// Match a provider or endpoint setting exactly as the Cedar route planner does.
#[must_use]
pub fn endpoint_host_matches(pattern: &str, host: &str) -> bool {
    if pattern.contains('*') {
        openshell_core::host_pattern::host_matches(pattern, host).unwrap_or(false)
    } else {
        pattern.eq_ignore_ascii_case(host)
    }
}

fn hosts_overlap(left: &str, right: &str) -> bool {
    if !left.contains('*') {
        return endpoint_host_matches(right, left);
    }
    if !right.contains('*') {
        return endpoint_host_matches(left, right);
    }
    if left.contains(['?', '[']) || right.contains(['?', '[']) {
        return openshell_core::host_pattern::host_patterns_overlap(left, right).unwrap_or(false);
    }
    openshell_policy_cedar::host_patterns_overlap(
        &left.to_ascii_lowercase(),
        &right.to_ascii_lowercase(),
    )
}

// A provider covering any one of the selectors covers their intersection.
// A leading ** consumes at least one label. Treat other glob containment
// conservatively rather than matching a glob string as a concrete host.
fn covers_hosts(provider: &str, selector: &str) -> bool {
    if !selector.contains('*') {
        return endpoint_host_matches(provider, selector);
    }
    let mut outer = provider.rsplit('.').peekable();
    let mut inner = selector.rsplit('.');
    while let Some(label) = outer.next() {
        let Some(selected) = inner.next() else {
            return false;
        };
        if label == "**" && outer.peek().is_none() {
            return true;
        }
        if label.eq_ignore_ascii_case(selected) {
            continue;
        }
        if selected == "**" {
            return false;
        }
        // A single star covers a label if its fixed prefix and suffix are
        // guaranteed by the selected label (e.g. a* covers ab*).
        let Some((prefix, suffix)) = label.split_once('*') else {
            return false;
        };
        if prefix.contains(['?', '[']) || suffix.contains(['*', '?', '[']) {
            return false;
        }
        let selected = selected.to_ascii_lowercase();
        if selected.len() < prefix.len() + suffix.len()
            || !selected.starts_with(&prefix.to_ascii_lowercase())
            || !selected.ends_with(&suffix.to_ascii_lowercase())
        {
            return false;
        }
    }
    inner.next().is_none()
}

/// Parse Cedar source once and analyze transport compatibility and capability
/// requirements with attached provider rules.
///
/// # Errors
/// Returns an error if the Cedar policy cannot be loaded.
pub fn analyze_provider_transports(policy: &SandboxPolicy) -> Result<CedarTransportAnalysis> {
    let engine = CedarEngine::from_policy_str(policy.cedar_source())
        .map_err(|error| miette::miette!("{error}"))?;
    Ok(analyze_engine_provider_transports(&engine, policy))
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

    fn provider_policy(source: &str, endpoints: Vec<NetworkEndpoint>) -> SandboxPolicy {
        use openshell_core::proto::{CedarPolicy, NetworkPolicyRule};
        SandboxPolicy {
            cedar_policy: Some(CedarPolicy {
                source: source.into(),
            }),
            provider_credential_rules: std::collections::HashMap::from([(
                "provider".to_string(),
                NetworkPolicyRule {
                    name: "provider".to_string(),
                    endpoints,
                    ..Default::default()
                },
            )]),
            ..Default::default()
        }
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
        let analysis = analyze_provider_transports(&provider_policy(cedar_443, vec![])).unwrap();
        assert!(analysis.conflicts.is_empty());
        assert!(!analysis.requires_transport_support);

        let explicit_tls = NetworkEndpoint {
            host: "api.example.com".to_string(),
            port: 443,
            transport: NetworkTransport::Tls as i32,
            ..Default::default()
        };
        let explicit_analysis =
            analyze_provider_transports(&provider_policy(cedar_443, vec![explicit_tls])).unwrap();
        assert!(explicit_analysis.conflicts.is_empty());
        assert!(explicit_analysis.requires_transport_support);

        let partial_plaintext = NetworkEndpoint {
            host: "api.example.com".to_string(),
            port: 443,
            path: "/v1/**".to_string(),
            transport: NetworkTransport::Plaintext as i32,
            ..Default::default()
        };
        let conflict =
            analyze_provider_transports(&provider_policy(cedar_443, vec![partial_plaintext]))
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
            transport: NetworkTransport::Tls as i32,
            ..Default::default()
        };
        let uninspected =
            analyze_provider_transports(&provider_policy(l4_only, vec![provider_ep])).unwrap();
        assert!(uninspected.conflicts.is_empty());
        assert!(!uninspected.requires_transport_support);
    }
}
