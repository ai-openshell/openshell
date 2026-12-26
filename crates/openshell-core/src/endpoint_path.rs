// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Canonical provider endpoint path matching shared by policy and runtime code.

/// A compiled provider endpoint path pattern.
///
/// Invalid glob syntax retains the existing fail-closed behavior: it matches
/// only when the request path is exactly equal to the configured pattern.
#[derive(Debug, Clone)]
pub struct EndpointPathPattern {
    source: String,
    kind: EndpointPathPatternKind,
}

#[derive(Debug, Clone)]
enum EndpointPathPatternKind {
    Any,
    Subtree(String),
    Glob(glob::Pattern),
    Invalid,
}

impl EndpointPathPattern {
    #[must_use]
    pub fn new(pattern: &str) -> Self {
        let kind = if pattern.is_empty() || pattern == "**" || pattern == "/**" {
            EndpointPathPatternKind::Any
        } else if let Some(prefix) = pattern.strip_suffix("/**") {
            EndpointPathPatternKind::Subtree(prefix.to_string())
        } else {
            glob::Pattern::new(pattern).map_or(
                EndpointPathPatternKind::Invalid,
                EndpointPathPatternKind::Glob,
            )
        };
        Self {
            source: pattern.to_string(),
            kind,
        }
    }

    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        if self.source == path {
            return true;
        }
        match &self.kind {
            EndpointPathPatternKind::Any => true,
            EndpointPathPatternKind::Subtree(prefix) => {
                path == prefix
                    || path
                        .strip_prefix(prefix)
                        .is_some_and(|suffix| suffix.starts_with('/'))
            }
            EndpointPathPatternKind::Glob(pattern) => pattern.matches(path),
            EndpointPathPatternKind::Invalid => false,
        }
    }
}

/// Return whether `path` is selected by a provider endpoint path pattern.
///
/// Empty paths and `**` match every request path. A trailing `/**` matches the
/// named path itself and every descendant. Other patterns use glob semantics.
#[must_use]
pub fn matches(pattern: &str, path: &str) -> bool {
    EndpointPathPattern::new(pattern).matches(path)
}

/// Rank an endpoint path pattern as the L7 relay ranks the patterns matching
/// one request: the pattern with the most characters other than `*` is the
/// most specific. The empty pattern ranks lowest.
#[must_use]
pub fn path_specificity(pattern: &str) -> usize {
    pattern.chars().filter(|c| *c != '*').count()
}

/// Select the most specific matching endpoint, retaining the last match on ties.
///
/// Specificity counts non-asterisk characters in the endpoint's path selector.
/// Callers filter candidates for protocol and connection eligibility first.
#[must_use]
pub fn select_most_specific<'a, T: 'a>(
    endpoints: impl IntoIterator<Item = &'a T>,
    path: &str,
    selector: impl Fn(&T) -> &str,
) -> Option<&'a T> {
    endpoints
        .into_iter()
        .filter(|endpoint| matches(selector(endpoint), path))
        .max_by_key(|endpoint| path_specificity(selector(endpoint)))
}

/// Ordinary HTTP skips WebSocket routes. Upgrades retain all inspectors so
/// that a more specific HTTP route can still refuse the upgrade.
pub fn select_http_route<'a, T: 'a>(
    endpoints: impl IntoIterator<Item = &'a T>,
    path: &str,
    is_websocket: bool,
    selector: impl Fn(&T) -> &str,
    websocket_route: impl Fn(&T) -> bool,
) -> Option<&'a T> {
    select_most_specific(
        endpoints
            .into_iter()
            .filter(|ep| is_websocket || !websocket_route(ep)),
        path,
        selector,
    )
}

/// The deny reason for a request that no endpoint path matches.
pub const NO_MATCHING_PATH: &str = "no L7 endpoint path matched request";

/// The deny reason for ordinary HTTP that only WebSocket endpoints match.
pub const WEBSOCKET_UPGRADE_REQUIRED: &str =
    "websocket endpoint requires a valid WebSocket upgrade request";

/// Explains why [`select_http_route`] selected no endpoint, given the same
/// arguments.
///
/// Ordinary HTTP that would have a route as an upgrade is matched only by
/// WebSocket endpoints. Call this only after selection fails, so that a
/// WebSocket endpoint never hides an HTTP endpoint that matches.
pub fn unmatched_http_route_reason<'a, T: 'a>(
    endpoints: impl IntoIterator<Item = &'a T>,
    path: &str,
    is_websocket: bool,
    selector: impl Fn(&T) -> &str,
) -> &'static str {
    if !is_websocket && select_most_specific(endpoints, path, selector).is_some() {
        WEBSOCKET_UPGRADE_REQUIRED
    } else {
        NO_MATCHING_PATH
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EndpointPathPattern, NO_MATCHING_PATH, WEBSOCKET_UPGRADE_REQUIRED, matches,
        select_http_route, select_most_specific, unmatched_http_route_reason,
    };

    #[test]
    fn unmatched_http_names_the_websocket_endpoints_it_skipped() {
        let endpoints = [("websocket", "/ws/**"), ("rest", "/api/**")];
        for (path, is_websocket, reason) in [
            ("/ws/feed", false, WEBSOCKET_UPGRADE_REQUIRED),
            ("/other", false, NO_MATCHING_PATH),
            ("/other", true, NO_MATCHING_PATH),
        ] {
            assert!(
                select_http_route(
                    &endpoints,
                    path,
                    is_websocket,
                    |endpoint| endpoint.1,
                    |endpoint| endpoint.0 == "websocket",
                )
                .is_none()
            );
            assert_eq!(
                unmatched_http_route_reason(&endpoints, path, is_websocket, |endpoint| endpoint.1),
                reason,
                "{path} is_websocket={is_websocket}"
            );
        }
    }

    #[test]
    fn route_selection_preserves_specificity_and_ties() {
        let endpoints = [
            ("rest", ""),
            ("graphql", "/unrelated/exact"),
            ("json-rpc", "/services/**"),
            ("mcp", "/services/tools/**"),
            ("mcp-last", "/services/tools/**"),
        ];
        for (path, protocol) in [
            ("/public", "rest"),
            ("/services", "json-rpc"),
            ("/services/tools/read", "mcp-last"),
            ("/unrelated/exact", "graphql"),
        ] {
            let selected = select_most_specific(&endpoints, path, |endpoint| endpoint.1).unwrap();
            assert_eq!(selected.0, protocol, "route {path}");
        }
        assert!(select_most_specific(&endpoints[1..], "/public", |endpoint| endpoint.1).is_none());
    }

    #[test]
    fn matches_canonical_endpoint_patterns() {
        assert!(matches("", "/v1/messages"));
        assert!(matches("/**", "/v1/messages"));
        assert!(matches("/v1/**", "/v1"));
        assert!(matches("/v1/**", "/v1/messages"));
        assert!(matches("/v*/messages", "/v1/messages"));
        assert!(matches("/v1/*", "/v1/chat/messages"));
        assert!(!matches("/v1/**", "/v2/messages"));
        assert!(!matches("/v1/*/messages", "/v1/chat/completions"));
    }

    #[test]
    fn compiled_patterns_preserve_canonical_matching() {
        let subtree = EndpointPathPattern::new("/v1/**");
        assert!(subtree.matches("/v1"));
        assert!(subtree.matches("/v1/chat/messages"));
        assert!(!subtree.matches("/v2/messages"));

        let glob = EndpointPathPattern::new("/v*/messages");
        assert!(glob.matches("/v1/messages"));
        assert!(!glob.matches("/v1/completions"));

        let invalid = EndpointPathPattern::new("[");
        assert!(invalid.matches("["));
        assert!(!invalid.matches("/v1/messages"));
    }
}
