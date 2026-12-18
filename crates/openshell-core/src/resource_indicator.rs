// SPDX-License-Identifier: Apache-2.0

//! RFC 8707 resource indicators for token requests.

use url::Url;

/// Profile keyword that selects the origin of the upstream being called.
pub const UPSTREAM: &str = "upstream";

/// Whether `value` is an absolute URI without a fragment or query.
#[must_use]
pub fn is_absolute_uri(value: &str) -> bool {
    Url::parse(value).is_ok_and(|url| url.fragment().is_none() && url.query().is_none())
}

/// Origin of an upstream reached with `scheme` on `host:port`.
#[must_use]
pub fn upstream_origin(scheme: &str, host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let default = if scheme == "http" { 80 } else { 443 };
    if port == default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// Whether `origin` is a canonical http(s) origin for an endpoint selected by
/// `host_pattern` and `port`.
#[must_use]
pub fn is_origin_for_endpoint(origin: &str, host_pattern: &str, port: &str) -> bool {
    let Ok(url) = Url::parse(origin) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && url.origin().ascii_serialization() == origin
        && url.host_str().is_some_and(|host| {
            crate::host_pattern::host_matches(host_pattern, host).unwrap_or(false)
        })
        && url.port_or_known_default() == port.parse().ok()
}

/// The `resource` to send for a configured value; empty sends none.
#[must_use]
pub fn effective<'a>(configured: &'a str, upstream_origin: &'a str) -> &'a str {
    if configured == UPSTREAM {
        upstream_origin
    } else {
        configured
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_uris_reject_fragments_queries_and_relative_values() {
        assert!(is_absolute_uri("https://mcp.example.com/mcp"));
        assert!(!is_absolute_uri("mcp.example.com/mcp"));
        assert!(!is_absolute_uri("https://mcp.example.com/mcp#frag"));
        assert!(!is_absolute_uri("https://mcp.example.com/mcp?x=1"));
        assert!(!is_absolute_uri("upstream"));
    }

    #[test]
    fn upstream_origin_omits_default_ports() {
        assert_eq!(
            upstream_origin("https", "API.Example.com", 443),
            "https://api.example.com"
        );
        assert_eq!(
            upstream_origin("http", "api.example.com", 8080),
            "http://api.example.com:8080"
        );
        assert_eq!(upstream_origin("https", "::1", 443), "https://[::1]");
    }

    #[test]
    fn origin_must_be_canonical_and_match_the_endpoint() {
        assert!(is_origin_for_endpoint(
            "https://api.example.com",
            "*.example.com",
            "443"
        ));
        assert!(is_origin_for_endpoint(
            "http://api.example.com:8080",
            "api.example.com",
            "8080"
        ));
        for origin in [
            "https://api.example.com/",
            "https://api.example.com/path",
            "https://user@api.example.com",
            "https://other.test",
            "https://api.example.com:8443",
            "ftp://api.example.com",
        ] {
            assert!(
                !is_origin_for_endpoint(origin, "*.example.com", "443"),
                "{origin}"
            );
        }
    }

    #[test]
    fn effective_resolves_the_upstream_keyword() {
        assert_eq!(effective("", "https://a.test"), "");
        assert_eq!(effective(UPSTREAM, "https://a.test"), "https://a.test");
        assert_eq!(
            effective("https://r.test/x", "https://a.test"),
            "https://r.test/x"
        );
    }
}
