// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared L7 endpoint semantic validation.
//!
//! Both profile lint (`openshell-providers`) and the runtime policy
//! validator (`openshell-supervisor-network`) call
//! [`validate_l7_endpoint_semantics`] to enforce the same constraints on
//! L7 endpoint field combinations, preventing drift between lint-time
//! and runtime checks.

use crate::proto::{
    NetworkAccessPreset, NetworkEndpoint, NetworkEnforcementMode, NetworkTlsMode, NetworkTransport,
};

#[allow(deprecated)]
pub fn network_tls_mode_from_str(value: &str) -> Option<NetworkTlsMode> {
    match value {
        "" => Some(NetworkTlsMode::Unspecified),
        "skip" => Some(NetworkTlsMode::Skip),
        "terminate" => Some(NetworkTlsMode::Terminate),
        "passthrough" => Some(NetworkTlsMode::Passthrough),
        _ => None,
    }
}

#[allow(deprecated)]
pub fn network_tls_mode_to_str(value: i32) -> Option<&'static str> {
    match NetworkTlsMode::try_from(value).ok()? {
        NetworkTlsMode::Unspecified => Some(""),
        NetworkTlsMode::Skip => Some("skip"),
        NetworkTlsMode::Terminate => Some("terminate"),
        NetworkTlsMode::Passthrough => Some("passthrough"),
    }
}

/// The permitted transports for an inspected HTTP connection, after defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedTransports {
    Tls,
    Plaintext,
    Both,
}

impl AllowedTransports {
    /// Intersect two transport allowlists on a shared `host:port`.
    ///
    /// Returns `None` when the sets are disjoint (`Tls` vs `Plaintext`) and
    /// no single connection transport can satisfy both.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::Tls, Self::Tls | Self::Both) | (Self::Both, Self::Tls) => Some(Self::Tls),
            (Self::Plaintext, Self::Plaintext | Self::Both) | (Self::Both, Self::Plaintext) => {
                Some(Self::Plaintext)
            }
            (Self::Both, Self::Both) => Some(Self::Both),
            (Self::Tls, Self::Plaintext) | (Self::Plaintext, Self::Tls) => None,
        }
    }
}

pub fn network_transport_from_str(value: &str) -> Option<NetworkTransport> {
    match value {
        "tls" => Some(NetworkTransport::Tls),
        "plaintext" => Some(NetworkTransport::Plaintext),
        _ => None,
    }
}

pub fn network_transport_to_str(value: i32) -> Option<&'static str> {
    match NetworkTransport::try_from(value).ok()? {
        NetworkTransport::Tls => Some("tls"),
        NetworkTransport::Plaintext => Some("plaintext"),
        NetworkTransport::Unspecified => None,
    }
}

/// Returns the inspected L7 protocol when `tls` does not skip termination.
#[must_use]
pub fn inspected_l7_protocol(protocol: &str, tls: i32) -> Option<L7Protocol> {
    if tls == NetworkTlsMode::Unspecified as i32 {
        L7Protocol::parse(protocol)
    } else {
        None
    }
}

/// Validate the authored set without assigning defaults to an omitted field.
pub fn validate_allowed_transports(
    explicit: &[i32],
    protocol: &str,
    tls: i32,
) -> Option<&'static str> {
    parse_allowed_transports(explicit, inspected_l7_protocol(protocol, tls)).err()
}

fn parse_allowed_transports(
    explicit: &[i32],
    protocol: Option<L7Protocol>,
) -> Result<Option<AllowedTransports>, &'static str> {
    if explicit.is_empty() {
        return Ok(None);
    }
    if !protocol.is_some_and(L7Protocol::is_http) {
        return Err(
            "allowed_transports requires an inspected HTTP protocol and cannot be combined with tls: skip",
        );
    }
    let mut tls = false;
    let mut plaintext = false;
    for value in explicit {
        let seen = match NetworkTransport::try_from(*value) {
            Ok(NetworkTransport::Tls) => &mut tls,
            Ok(NetworkTransport::Plaintext) => &mut plaintext,
            _ => return Err("allowed_transports accepts only tls and plaintext"),
        };
        if *seen {
            return Err("allowed_transports must not contain duplicates");
        }
        *seen = true;
    }
    Ok(Some(match (tls, plaintext) {
        (true, true) => AllowedTransports::Both,
        (true, false) => AllowedTransports::Tls,
        (false, true) => AllowedTransports::Plaintext,
        (false, false) => unreachable!("nonempty transport list"),
    }))
}

/// Resolve once for the destination port. An opaque connection has no HTTP
/// transport policy. Invalid lists are errors, never permission to relay raw TCP.
pub fn effective_allowed_transports(
    explicit: &[i32],
    protocol: Option<L7Protocol>,
    credentialed: bool,
    port: u32,
) -> Result<Option<AllowedTransports>, &'static str> {
    if let Some(transports) = parse_allowed_transports(explicit, protocol)? {
        return Ok(Some(transports));
    }
    Ok(protocol.filter(|p| p.is_http()).map(|_| {
        if port == 443 || credentialed {
            AllowedTransports::Tls
        } else {
            AllowedTransports::Both
        }
    }))
}

/// Token-grant owner IDs alone are not credential provenance: the gateway
/// stamps them on global policy endpoints even when no credential is attached.
pub fn endpoint_is_credentialed(endpoint: &NetworkEndpoint) -> bool {
    endpoint.provider_credentialed
        || endpoint.credential_binding.is_some()
        || !endpoint.credential_signing.is_empty()
}

pub fn endpoint_allowed_transports(
    endpoint: &NetworkEndpoint,
    port: u32,
) -> Option<AllowedTransports> {
    effective_allowed_transports(
        &endpoint.allowed_transports,
        inspected_l7_protocol(&endpoint.protocol, endpoint.tls),
        endpoint_is_credentialed(endpoint),
        port,
    )
    .ok()
    .flatten()
}

/// Whether `endpoint` requires a supervisor that enforces endpoint transport
/// restrictions (either an explicit allowlist or a TLS-only default on any
/// selected port).
#[must_use]
pub fn endpoint_requires_transport_enforcement(endpoint: &NetworkEndpoint) -> bool {
    !endpoint.allowed_transports.is_empty()
        || selector_ports(endpoint).iter().any(|&port| {
            endpoint_allowed_transports(endpoint, port) == Some(AllowedTransports::Tls)
        })
}

pub fn network_enforcement_mode_from_str(value: &str) -> Option<NetworkEnforcementMode> {
    match value {
        "" => Some(NetworkEnforcementMode::Unspecified),
        "enforce" => Some(NetworkEnforcementMode::Enforce),
        "audit" => Some(NetworkEnforcementMode::Audit),
        _ => None,
    }
}

pub fn network_enforcement_mode_to_str(value: i32) -> Option<&'static str> {
    match NetworkEnforcementMode::try_from(value).ok()? {
        NetworkEnforcementMode::Unspecified => Some(""),
        NetworkEnforcementMode::Enforce => Some("enforce"),
        NetworkEnforcementMode::Audit => Some("audit"),
    }
}

pub fn network_access_preset_from_str(value: &str) -> Option<NetworkAccessPreset> {
    match value {
        "" => Some(NetworkAccessPreset::Unspecified),
        "read-only" => Some(NetworkAccessPreset::ReadOnly),
        "read-write" => Some(NetworkAccessPreset::ReadWrite),
        "full" => Some(NetworkAccessPreset::Full),
        _ => None,
    }
}

pub fn network_access_preset_to_str(value: i32) -> Option<&'static str> {
    match NetworkAccessPreset::try_from(value).ok()? {
        NetworkAccessPreset::Unspecified => Some(""),
        NetworkAccessPreset::ReadOnly => Some("read-only"),
        NetworkAccessPreset::ReadWrite => Some("read-write"),
        NetworkAccessPreset::Full => Some("full"),
    }
}

fn unknown_tls_value(tls: &str) -> Option<String> {
    (!matches!(tls, "" | "skip")).then(|| {
        format!("unknown tls value '{tls}'; omit the field to keep automatic TLS termination")
    })
}

pub fn validate_endpoint_mode_values(tls: i32, enforcement: i32, access: i32) -> Vec<String> {
    let mut errors = Vec::new();
    match network_tls_mode_to_str(tls) {
        Some(value) => errors.extend(unknown_tls_value(value)),
        None => errors.push(format!("unknown tls enum value {tls}")),
    }
    if network_enforcement_mode_to_str(enforcement).is_none() {
        errors.push(format!("unknown enforcement enum value {enforcement}"));
    }
    if network_access_preset_to_str(access).is_none() {
        errors.push(format!("unknown access enum value {access}"));
    }
    errors
}

/// Known L7 inspection protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L7Protocol {
    Rest,
    Websocket,
    Graphql,
    Sql,
    JsonRpc,
    Mcp,
}

impl L7Protocol {
    /// Parse a protocol string into a known variant.
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "rest" => Some(Self::Rest),
            "websocket" => Some(Self::Websocket),
            "graphql" => Some(Self::Graphql),
            "sql" => Some(Self::Sql),
            "json-rpc" => Some(Self::JsonRpc),
            "mcp" => Some(Self::Mcp),
            _ => None,
        }
    }

    /// Returns `true` for protocols carried over HTTP (`rest`, `websocket`,
    /// `graphql`, `json-rpc`, `mcp`).
    #[must_use]
    pub const fn is_http(self) -> bool {
        matches!(
            self,
            Self::Rest | Self::Websocket | Self::Graphql | Self::JsonRpc | Self::Mcp
        )
    }

    /// Returns `true` for protocols in the JSON-RPC family (`json-rpc`,
    /// `mcp`).
    pub fn is_jsonrpc_family(self) -> bool {
        matches!(self, Self::JsonRpc | Self::Mcp)
    }
}

/// Returns whether the authored protocol explicitly selects L4 TCP handling.
///
/// `tcp` is intentionally not an [`L7Protocol`]. It is the explicit spelling
/// of the existing L4 behavior and does not enable request inspection.
pub fn is_explicit_tcp_protocol(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("tcp")
}

/// Reject transport choices that an in-sandbox agent must not grant itself.
///
/// An omitted protocol remains allowed: it uses the established explicit
/// proxy, which canonicalizes forward HTTP authorities and terminates TLS by
/// default. Native transparent TCP and `tls: skip` bypass those application
/// authority checks, so only an administrator may author them directly.
pub fn agent_authored_transport_rejection(protocol: &str, tls: &str) -> Option<&'static str> {
    if is_explicit_tcp_protocol(protocol) {
        return Some(
            "agent-authored proposals cannot request protocol tcp; ask an administrator to add native TCP access explicitly",
        );
    }
    if tls.eq_ignore_ascii_case("skip") {
        return Some(
            "agent-authored proposals cannot request tls: skip; ask an administrator to add raw TLS access explicitly",
        );
    }
    None
}

/// Reject additional L7-only fields represented outside
/// [`L7EndpointFields`] by the runtime and provider-profile schemas.
///
/// Callers pass only authored fields with a non-default value. Keeping the
/// diagnostic construction here ensures both activation paths use the same
/// explicit-TCP contract.
pub fn validate_explicit_tcp_additional_fields(
    protocol: &str,
    present_fields: &[&str],
) -> Vec<String> {
    if !is_explicit_tcp_protocol(protocol) || present_fields.is_empty() {
        return Vec::new();
    }

    vec![format!(
        "protocol tcp does not support L7-only fields: {}; remove those fields",
        present_fields.join(", ")
    )]
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn defaults_follow_the_actual_port_and_credential_provenance() {
        let mut endpoint = NetworkEndpoint {
            protocol: "rest".into(),
            ports: vec![443, 8443],
            token_grant_owner: "global-owner".into(),
            ..Default::default()
        };
        assert_eq!(
            endpoint_allowed_transports(&endpoint, 443),
            Some(AllowedTransports::Tls)
        );
        assert_eq!(
            endpoint_allowed_transports(&endpoint, 8443),
            Some(AllowedTransports::Both)
        );
        endpoint.provider_credentialed = true;
        assert_eq!(
            endpoint_allowed_transports(&endpoint, 8443),
            Some(AllowedTransports::Tls)
        );
        endpoint.allowed_transports = vec![
            NetworkTransport::Plaintext as i32,
            NetworkTransport::Tls as i32,
        ];
        assert_eq!(
            endpoint_allowed_transports(&endpoint, 443),
            Some(AllowedTransports::Both)
        );
        endpoint.allowed_transports.pop();
        assert_eq!(
            endpoint_allowed_transports(&endpoint, 443),
            Some(AllowedTransports::Plaintext)
        );
    }

    #[test]
    fn invalid_transport_sets_and_opaque_protocols_are_rejected() {
        let tls = NetworkTransport::Tls as i32;
        for invalid in [&[0][..], &[99], &[tls, tls]] {
            assert!(validate_allowed_transports(invalid, "rest", 0).is_some());
        }
        for protocol in ["", "tcp", "sql", "ssh"] {
            assert!(validate_allowed_transports(&[tls], protocol, 0).is_some());
            assert_eq!(
                effective_allowed_transports(&[], inspected_l7_protocol(protocol, 0), false, 443),
                Ok(None)
            );
        }
        assert!(validate_allowed_transports(&[tls], "rest", NetworkTlsMode::Skip as i32).is_some());
    }

    #[test]
    fn intersect_tightens_compatible_sets_and_rejects_disjoint_sets() {
        use AllowedTransports::{Both, Plaintext, Tls};

        assert_eq!(Tls.intersect(Tls), Some(Tls));
        assert_eq!(Tls.intersect(Both), Some(Tls));
        assert_eq!(Both.intersect(Tls), Some(Tls));
        assert_eq!(Plaintext.intersect(Plaintext), Some(Plaintext));
        assert_eq!(Plaintext.intersect(Both), Some(Plaintext));
        assert_eq!(Both.intersect(Plaintext), Some(Plaintext));
        assert_eq!(Both.intersect(Both), Some(Both));
        assert_eq!(Tls.intersect(Plaintext), None);
        assert_eq!(Plaintext.intersect(Tls), None);
    }

    #[test]
    fn transport_enforcement_requirement_tracks_defaults_and_explicit_lists() {
        let mut endpoint = NetworkEndpoint {
            protocol: "rest".into(),
            port: 8443,
            ..Default::default()
        };
        assert!(!endpoint_requires_transport_enforcement(&endpoint));

        endpoint.port = 443;
        assert!(endpoint_requires_transport_enforcement(&endpoint));

        endpoint.port = 8443;
        endpoint.provider_credentialed = true;
        assert!(endpoint_requires_transport_enforcement(&endpoint));

        endpoint.provider_credentialed = false;
        endpoint.allowed_transports = vec![NetworkTransport::Plaintext as i32];
        assert!(endpoint_requires_transport_enforcement(&endpoint));
    }
}

#[cfg(test)]
mod agent_transport_tests {
    use super::agent_authored_transport_rejection;

    #[test]
    fn omitted_protocol_with_default_tls_remains_available_to_agents() {
        assert_eq!(agent_authored_transport_rejection("", ""), None);
    }

    #[test]
    fn agent_cannot_request_native_tcp_or_skip_tls_inspection() {
        assert!(agent_authored_transport_rejection("tcp", "").is_some());
        assert!(agent_authored_transport_rejection("TCP", "").is_some());
        assert!(agent_authored_transport_rejection("", "skip").is_some());
        assert!(agent_authored_transport_rejection("rest", "SKIP").is_some());
    }
}

/// Validate the security-sensitive endpoint fields whose public representation
/// is currently a string. Empty values preserve the documented defaults.
pub fn validate_endpoint_modes(tls: &str, enforcement: &str, access: &str) -> Vec<String> {
    let mut errors = Vec::new();

    errors.extend(unknown_tls_value(tls));
    if !matches!(enforcement, "" | "enforce" | "audit") {
        errors.push(format!(
            "unknown enforcement value '{enforcement}' (expected enforce or audit)"
        ));
    }
    if !matches!(access, "" | "read-only" | "read-write" | "full") {
        errors.push(format!(
            "unknown access value '{access}' (expected read-only, read-write, or full)"
        ));
    }

    errors
}

/// Fields extracted from an endpoint definition needed for L7 semantic
/// validation. Both profile lint and the runtime validator construct this
/// from their own data representation.
#[allow(clippy::struct_excessive_bools)]
pub struct L7EndpointFields<'a> {
    /// Protocol string as authored (e.g. `"rest"`, `"mcp"`). Empty
    /// string means no L7 protocol was specified.
    pub protocol: &'a str,

    /// Access preset string (e.g. `"read-only"`, `"full"`). Empty string
    /// means no access preset.
    pub access: &'a str,

    /// `true` when the endpoint has a non-empty rules list.
    pub has_rules: bool,

    /// Whether WebSocket credential rewriting was enabled.
    pub websocket_credential_rewrite: bool,

    /// `true` when the endpoint has a non-empty `deny_rules` list.
    pub has_deny_rules: bool,

    /// `true` when rules are present (non-empty) but would deny all
    /// traffic because every entry lacks an allow clause.
    pub rules_would_deny_all: bool,

    /// Value of `mcp.allow_all_known_mcp_methods` (defaults to `false`).
    pub allow_all_known_mcp_methods: bool,
}

/// Validate the semantic consistency of an L7 endpoint's field
/// combination.
///
/// Returns a list of error message strings. An empty list means the
/// endpoint passes validation. Messages are bare — callers prepend
/// their own location context.
pub fn validate_l7_endpoint_semantics(ep: &L7EndpointFields<'_>) -> Vec<String> {
    let mut errors = Vec::new();
    let protocol = ep.protocol;
    let l7_protocol = L7Protocol::parse(protocol);
    if matches!(l7_protocol, Some(L7Protocol::Rest)) && ep.websocket_credential_rewrite {
        errors.push("websocket_credential_rewrite is not supported for protocol rest; use protocol: websocket with explicit message rules".to_string());
    }
    let explicit_tcp = is_explicit_tcp_protocol(protocol);
    let jsonrpc_family = l7_protocol.is_some_and(L7Protocol::is_jsonrpc_family);
    let is_mcp = matches!(l7_protocol, Some(L7Protocol::Mcp));
    let is_jsonrpc = matches!(l7_protocol, Some(L7Protocol::JsonRpc));

    // 1. Unknown protocol
    if !protocol.is_empty() && l7_protocol.is_none() && !explicit_tcp {
        errors.push(format!(
            "unknown protocol '{protocol}' (expected tcp, rest, websocket, graphql, sql, json-rpc, or mcp)"
        ));
    }

    // Explicit TCP is an L4 marker, not an inspection protocol. Reject L7
    // policy fields instead of silently ignoring them.
    if explicit_tcp && (!ep.access.is_empty() || ep.has_rules || ep.has_deny_rules) {
        errors.push(
            "protocol tcp does not support access, rules, or deny_rules; remove those L7 fields"
                .to_string(),
        );
    }

    // 2. rules + access mutually exclusive
    if ep.has_rules && !ep.access.is_empty() {
        errors.push("rules and access are mutually exclusive".to_string());
    }

    // 3. JSON-RPC family cannot use access presets
    if jsonrpc_family && !ep.access.is_empty() {
        if is_mcp {
            errors.push(format!(
                "protocol {protocol} does not support access presets; \
                 use rules/deny_rules or set mcp.allow_all_known_mcp_methods: true \
                 for an allow-all MCP policy"
            ));
        } else {
            errors.push(format!(
                "protocol {protocol} does not support access presets; \
                 use explicit rules with allow.method such as \"*\""
            ));
        }
    }

    // 4. json-rpc requires explicit rules
    if is_jsonrpc && !ep.has_rules && ep.access.is_empty() {
        errors.push(format!(
            "protocol {protocol} requires explicit rules with allow.method"
        ));
    }

    // 5. Non-MCP, non-JSON-RPC protocol requires rules or access (JSON-RPC's
    // dedicated message is emitted by rule 4).
    if l7_protocol.is_some() && !is_mcp && !is_jsonrpc && !ep.has_rules && ep.access.is_empty() {
        errors.push("protocol requires rules or access to define allowed traffic".to_string());
    }

    // 6. MCP requires rules when allow_all_known_mcp_methods is false
    if is_mcp && !ep.has_rules && ep.access.is_empty() && !ep.allow_all_known_mcp_methods {
        errors.push(
            "protocol mcp requires rules when mcp.allow_all_known_mcp_methods is false".to_string(),
        );
    }

    // 7. Rules would deny all traffic (MCP with allow_all_known_mcp_methods
    // is excluded because normalization supplies method: "*").
    if ep.rules_would_deny_all && !(is_mcp && ep.allow_all_known_mcp_methods) {
        errors.push(
            "rules would deny all traffic (no allow clause found). \
             Use `access: full` or add allow clauses to rules."
                .to_string(),
        );
    }

    // 8. deny_rules require protocol
    if ep.has_deny_rules && l7_protocol.is_none() {
        errors.push("deny_rules require protocol (L7 inspection must be enabled)".to_string());
    }

    // 9. deny_rules require base allow set
    if ep.has_deny_rules && !is_mcp && !ep.has_rules && ep.access.is_empty() {
        errors.push("deny_rules require rules or access to define the base allow set".to_string());
    }

    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_rest_endpoint() -> L7EndpointFields<'static> {
        L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "rest",
            access: "read-only",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        }
    }

    #[test]
    fn rest_rejects_websocket_credential_rewrite_with_migration_hint() {
        let mut endpoint = valid_rest_endpoint();
        endpoint.websocket_credential_rewrite = true;
        for protocol in ["rest", "REST", "Rest"] {
            endpoint.protocol = protocol;
            let errors = validate_l7_endpoint_semantics(&endpoint);
            assert!(
                errors.iter().any(|e| e.contains("use protocol: websocket")),
                "{protocol}: {errors:?}"
            );
        }
        for protocol in ["websocket", "WEBSOCKET", "WebSocket"] {
            endpoint.protocol = protocol;
            assert!(
                validate_l7_endpoint_semantics(&endpoint).is_empty(),
                "{protocol}"
            );
        }
    }

    #[test]
    fn valid_endpoint_produces_no_errors() {
        let errors = validate_l7_endpoint_semantics(&valid_rest_endpoint());
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
    }

    #[test]
    fn endpoint_modes_reject_unknown_values() {
        let errors = validate_endpoint_modes("skp", "enforc", "read-wirte");

        assert_eq!(errors.len(), 3);
        assert!(errors[0].contains("unknown tls value 'skp'"));
        assert!(errors[1].contains("unknown enforcement value 'enforc'"));
        assert!(errors[2].contains("unknown access value 'read-wirte'"));
    }

    #[test]
    fn endpoint_mode_values_reject_removed_tls_enums() {
        for legacy in [2, 3] {
            let errors = validate_endpoint_mode_values(legacy, 0, 0);
            assert_eq!(errors.len(), 1, "tls: {legacy}");
            assert!(errors[0].contains("unknown tls value"));
        }
    }

    #[test]
    fn endpoint_modes_accept_documented_values_and_defaults() {
        for tls in ["", "skip"] {
            for enforcement in ["", "enforce", "audit"] {
                for access in ["", "read-only", "read-write", "full"] {
                    assert!(validate_endpoint_modes(tls, enforcement, access).is_empty());
                }
            }
        }
    }

    #[test]
    fn rejects_unknown_protocol() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "ftp",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.iter().any(|e| e.contains("unknown protocol")));
    }

    #[test]
    fn rejects_rules_and_access_together() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "rest",
            access: "full",
            has_rules: true,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.iter().any(|e| e.contains("mutually exclusive")));
    }

    #[test]
    fn rejects_jsonrpc_with_access_presets() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "json-rpc",
            access: "full",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("does not support access presets"))
        );
    }

    #[test]
    fn rejects_mcp_with_access_presets() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "mcp",
            access: "full",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("allow_all_known_mcp_methods"))
        );
    }

    #[test]
    fn rejects_jsonrpc_without_rules() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "json-rpc",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.iter().any(|e| e.contains("requires explicit rules")));
    }

    #[test]
    fn rejects_protocol_without_rules_or_access() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "rest",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("protocol requires rules or access"))
        );
    }

    #[test]
    fn rejects_mcp_without_rules_when_allow_all_false() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "mcp",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.iter().any(|e| e.contains("mcp requires rules when")));
    }

    #[test]
    fn accepts_mcp_with_allow_all_true() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "mcp",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: true,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
    }

    #[test]
    fn rejects_rules_that_deny_all() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "rest",
            access: "",
            has_rules: true,
            has_deny_rules: false,
            rules_would_deny_all: true,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.iter().any(|e| e.contains("would deny all traffic")));
    }

    #[test]
    fn mcp_allow_all_with_empty_allow_not_rejected() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "mcp",
            access: "",
            has_rules: true,
            has_deny_rules: false,
            rules_would_deny_all: true,
            allow_all_known_mcp_methods: true,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            !errors.iter().any(|e| e.contains("would deny all traffic")),
            "MCP with allow_all_known_mcp_methods should not reject empty allow rules: {errors:?}"
        );
    }

    #[test]
    fn rejects_deny_rules_without_protocol() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "",
            access: "",
            has_rules: false,
            has_deny_rules: true,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("deny_rules require protocol"))
        );
    }

    #[test]
    fn rejects_deny_rules_without_allow_base() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "rest",
            access: "",
            has_rules: false,
            has_deny_rules: true,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("deny_rules require rules or access"))
        );
    }

    #[test]
    fn no_protocol_no_errors() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
    }

    #[test]
    fn explicit_tcp_is_valid_without_l7_fields() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "tcp",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
        assert!(is_explicit_tcp_protocol("TCP"));
        assert_eq!(L7Protocol::parse("tcp"), None);
    }

    #[test]
    fn explicit_tcp_rejects_l7_fields() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "tcp",
            access: "full",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert_eq!(
            errors,
            vec![
                "protocol tcp does not support access, rules, or deny_rules; remove those L7 fields"
            ]
        );
    }

    #[test]
    fn explicit_tcp_rejects_additional_l7_fields() {
        let errors =
            validate_explicit_tcp_additional_fields("tcp", &["enforcement", "credential_signing"]);

        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("enforcement, credential_signing"));
        assert!(validate_explicit_tcp_additional_fields("rest", &["enforcement"]).is_empty());
    }

    #[test]
    fn l7_protocol_parse_known_variants() {
        assert_eq!(L7Protocol::parse("rest"), Some(L7Protocol::Rest));
        assert_eq!(L7Protocol::parse("websocket"), Some(L7Protocol::Websocket));
        assert_eq!(L7Protocol::parse("graphql"), Some(L7Protocol::Graphql));
        assert_eq!(L7Protocol::parse("sql"), Some(L7Protocol::Sql));
        assert_eq!(L7Protocol::parse("json-rpc"), Some(L7Protocol::JsonRpc));
        assert_eq!(L7Protocol::parse("mcp"), Some(L7Protocol::Mcp));
        assert_eq!(L7Protocol::parse("unknown"), None);
        assert_eq!(L7Protocol::parse(""), None);
        assert_eq!(L7Protocol::parse("REST"), Some(L7Protocol::Rest));
        assert_eq!(L7Protocol::parse("Mcp"), Some(L7Protocol::Mcp));
        assert_eq!(L7Protocol::parse("JSON-RPC"), Some(L7Protocol::JsonRpc));
    }

    #[test]
    fn jsonrpc_with_access_emits_single_diagnostic() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "json-rpc",
            access: "full",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert_eq!(
            errors,
            vec![
                "protocol json-rpc does not support access presets; \
                 use explicit rules with allow.method such as \"*\""
            ],
            "should emit only the access-preset error, not the redundant missing-rules error"
        );
    }

    #[test]
    fn jsonrpc_without_rules_or_access_emits_single_diagnostic() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "json-rpc",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert_eq!(
            errors,
            vec!["protocol json-rpc requires explicit rules with allow.method"],
            "should emit only the missing-rules error"
        );
    }

    #[test]
    fn l7_protocol_jsonrpc_family() {
        assert!(L7Protocol::JsonRpc.is_jsonrpc_family());
        assert!(L7Protocol::Mcp.is_jsonrpc_family());
        assert!(!L7Protocol::Rest.is_jsonrpc_family());
        assert!(!L7Protocol::Websocket.is_jsonrpc_family());
        assert!(!L7Protocol::Graphql.is_jsonrpc_family());
        assert!(!L7Protocol::Sql.is_jsonrpc_family());
    }
}

/// The filesystem access a policy grants, whatever its policy language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveFilesystem {
    /// The granted paths. `None` when a YAML policy has no `filesystem`
    /// section, so the runtime default applies.
    pub filesystem: Option<crate::proto::FilesystemPolicy>,
    /// Whether the supervisor must add its proxy baseline paths to these
    /// grants. A YAML policy carries those paths in its own `filesystem`
    /// section, which the supervisor enriches and syncs back, so this is set
    /// only for grants derived from the policy text.
    pub needs_proxy_baseline: bool,
}

/// Returns the ports an endpoint selector lists, as written: `ports`, or else
/// the singular `port`, even when it is unset (0).
#[must_use]
pub fn selector_ports(endpoint: &NetworkEndpoint) -> &[u32] {
    if endpoint.ports.is_empty() {
        std::slice::from_ref(&endpoint.port)
    } else {
        &endpoint.ports
    }
}

/// Returns the ports an endpoint selector covers: [`selector_ports`]
/// without an unset singular `port`.
#[must_use]
pub fn effective_endpoint_ports(endpoint: &NetworkEndpoint) -> Vec<u32> {
    if endpoint.ports.is_empty() {
        (endpoint.port != 0)
            .then_some(endpoint.port)
            .into_iter()
            .collect()
    } else {
        endpoint.ports.clone()
    }
}
