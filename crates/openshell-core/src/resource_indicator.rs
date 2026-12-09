// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! RFC 8707 resource indicators for token exchange grants.
//!
//! A grant's `resource` setting is one of:
//!
//! | Setting      | Sent to the token endpoint          |
//! |--------------|-------------------------------------|
//! | omitted      | nothing                             |
//! | `upstream`   | origin of the upstream being called |
//! | absolute URI | that URI                            |
//!
//! ```text
//!   Resource::of(grant) ── not token_exchange ─▶ Absent
//!        │                 omitted ────────────▶ Absent
//!        │                 absolute URI ───────▶ Uri
//!        │                 "upstream" ─────────▶ UpstreamOrigin
//!        ▼
//!   value(upstream_origin)   reads upstream_origin only for UpstreamOrigin
//! ```
//!
//! A dedicated supervisor builds the upstream origin with [`origin`]. A shared
//! supervisor reports it to the gateway, which accepts it only through
//! [`origin_within_selector`], so both paths send the same value.

use url::Url;

use crate::dynamic_credential_key::EndpointSelector;
use crate::host_pattern::host_matches;
use crate::proto::{ProviderCredentialTokenGrant, ProviderCredentialTokenGrantType};
use crate::token_grant_failure::{TokenGrantFailure, TokenGrantFailureKind, TokenGrantStage};

/// Setting keyword that selects the origin of the upstream being called.
pub const UPSTREAM: &str = "upstream";

/// Validate a configured `resource` setting.
///
/// The error is a fixed, field-agnostic message suitable for profile diagnostics.
pub fn validate_setting(setting: &str) -> Result<(), &'static str> {
    if matches!(setting, "" | UPSTREAM) {
        return Ok(());
    }
    if setting
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("resource must not contain whitespace or control characters");
    }
    // RFC 8707 section 2: an absolute URI without a fragment, and, as a
    // stricter local rule, without a query.
    if setting.contains('#') {
        return Err("resource must not contain a fragment");
    }
    if setting.contains('?') {
        return Err("resource must not contain a query");
    }
    if !setting.is_ascii() {
        return Err("resource must contain only ASCII characters");
    }
    if !setting.chars().all(is_uri_char) {
        return Err("resource must contain only RFC 3986 URI characters");
    }
    if has_malformed_percent_escape(setting) {
        return Err("resource must not contain a malformed percent-escape");
    }
    let url = Url::parse(setting).map_err(|_| "resource must be 'upstream' or an absolute URI")?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("resource must not contain userinfo");
    }
    Ok(())
}

/// RFC 3986 unreserved, gen-delims, and sub-delims characters, plus `%`.
fn is_uri_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || "-._~:/?#[]@!$&'()*+,;=%".contains(ch)
}

/// Whether any `%` is not followed by two hex digits.
fn has_malformed_percent_escape(value: &str) -> bool {
    value.match_indices('%').any(|(index, _)| {
        !value
            .as_bytes()
            .get(index + 1..index + 3)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    })
}

/// What a grant sends as its RFC 8707 `resource` on the final token request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resource<'a> {
    /// No `resource` parameter.
    Absent,
    /// The configured absolute URI.
    Uri(&'a str),
    /// The origin of the upstream being called.
    UpstreamOrigin,
}

impl<'a> Resource<'a> {
    /// What `grant` sends. Only token exchange grants carry a resource.
    ///
    /// # Errors
    /// Returns a configuration failure for a setting that fails
    /// [`validate_setting`].
    pub fn of(grant: &'a ProviderCredentialTokenGrant) -> Result<Self, TokenGrantFailure> {
        Self::from_setting(grant.grant_type, &grant.resource)
    }

    /// What a grant of `grant_type` with the raw `setting` sends.
    ///
    /// # Errors
    /// Returns a configuration failure for a setting that fails
    /// [`validate_setting`].
    pub fn from_setting(grant_type: i32, setting: &'a str) -> Result<Self, TokenGrantFailure> {
        if ProviderCredentialTokenGrantType::try_from(grant_type)
            != Ok(ProviderCredentialTokenGrantType::TokenExchange)
        {
            return Ok(Self::Absent);
        }
        validate_setting(setting).map_err(|_| configuration_failure())?;
        Ok(match setting {
            "" => Self::Absent,
            UPSTREAM => Self::UpstreamOrigin,
            uri => Self::Uri(uri),
        })
    }

    /// The `resource` to send.
    ///
    /// `upstream_origin` is read only for [`Resource::UpstreamOrigin`], so an
    /// absent or explicit resource never depends on the upstream being called.
    ///
    /// # Errors
    /// Returns a configuration failure when the grant asks for the upstream
    /// origin and none is known, so the request never silently goes out
    /// without the `resource` the profile asked for.
    pub fn value(
        self,
        upstream_origin: Option<&'a str>,
    ) -> Result<Option<&'a str>, TokenGrantFailure> {
        match self {
            Self::Absent => Ok(None),
            Self::Uri(uri) => Ok(Some(uri)),
            Self::UpstreamOrigin => upstream_origin.map(Some).ok_or_else(configuration_failure),
        }
    }
}

fn configuration_failure() -> TokenGrantFailure {
    TokenGrantFailure::new(
        TokenGrantFailureKind::Configuration,
        TokenGrantStage::Configuration,
    )
}

/// Canonical origin of an http(s) upstream: `scheme://host[:port]`.
///
/// Serialized as the WHATWG URL standard does, so the scheme's default port is
/// omitted and hosts are normalized (lowercase ASCII, compressed IPv6, dotted
/// IPv4). `None` when the parts do not form an http(s) origin.
#[must_use]
pub fn origin(scheme: &str, host: &str, port: u16) -> Option<String> {
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let host = host.trim_matches(['[', ']']);
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let url = Url::parse(&format!("{scheme}://{authority}")).ok()?;
    // A host carrying URL syntax (`@`, `/`, `?`, `#`) parses as something else.
    let only_host = url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.port_or_known_default() == Some(port);
    only_host.then(|| url.origin().ascii_serialization())
}

/// Whether `origin_value` is a canonical http(s) origin, as [`origin`] builds
/// it, whose host and port the endpoint `selector` covers.
///
/// A gateway uses this to accept a supervisor-reported upstream origin without
/// letting it name a host the credential's endpoint does not cover.
#[must_use]
pub fn origin_within_selector(origin_value: &str, selector: &EndpointSelector<'_>) -> bool {
    let Ok(url) = Url::parse(origin_value) else {
        return false;
    };
    let Some(host) = url.host_str().map(|host| host.trim_matches(['[', ']'])) else {
        return false;
    };
    let Some(port) = url.port_or_known_default() else {
        return false;
    };
    origin(url.scheme(), host, port).as_deref() == Some(origin_value)
        && host_matches(selector.host, host).unwrap_or(false)
        && selector.port.parse::<u16>().ok() == Some(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_setting_accepts_upstream_and_absolute_uris() {
        for setting in [
            "",
            "upstream",
            "https://api.greendale.edu",
            "https://mcp.greendale.edu/mcp",
            "urn:greendale:human-being",
        ] {
            assert_eq!(validate_setting(setting), Ok(()), "{setting}");
        }
    }

    #[test]
    fn validate_setting_rejects_unusable_values() {
        let tests = [
            ("none", "absolute URI"),
            ("api.greendale.edu", "absolute URI"),
            ("/mcp", "absolute URI"),
            ("Upstream", "absolute URI"),
            ("https://api.greendale.edu/#frag", "fragment"),
            ("https://api.greendale.edu#", "fragment"),
            ("https://api.greendale.edu/?a=b", "query"),
            ("https://api.greendale.edu/?", "query"),
            ("https://api.greendale.edu/ x", "whitespace"),
            ("https://api.greendale.edu/\n", "whitespace"),
            ("https://bücher.greendale.edu/", "ASCII"),
            ("https:\\\\api.greendale.edu", "URI characters"),
            ("https://api.greendale.edu/{x}", "URI characters"),
            ("https://api.greendale.edu/%zz", "percent-escape"),
            ("https://api.greendale.edu/%4", "percent-escape"),
            ("https://api.greendale.edu/%", "percent-escape"),
            ("https://troy@api.greendale.edu", "userinfo"),
            ("https://troy:pw@api.greendale.edu", "userinfo"),
        ];
        for (setting, want) in tests {
            let error = validate_setting(setting).expect_err(setting);
            assert!(error.contains(want), "{setting}: {error}");
        }
    }

    fn grant(
        grant_type: ProviderCredentialTokenGrantType,
        resource: &str,
    ) -> ProviderCredentialTokenGrant {
        ProviderCredentialTokenGrant {
            grant_type: grant_type as i32,
            resource: resource.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn resource_of_selects_by_grant_type_and_setting() {
        use ProviderCredentialTokenGrantType::{ClientCredentials, TokenExchange};
        const MCP: &str = "https://mcp.greendale.edu/mcp";
        let tests = [
            ("omitted", TokenExchange, "", Resource::Absent),
            (
                "upstream",
                TokenExchange,
                "upstream",
                Resource::UpstreamOrigin,
            ),
            ("absolute URI", TokenExchange, MCP, Resource::Uri(MCP)),
            (
                "client credentials",
                ClientCredentials,
                "upstream",
                Resource::Absent,
            ),
            (
                "client credentials ignore an absolute URI",
                ClientCredentials,
                MCP,
                Resource::Absent,
            ),
        ];
        for (name, grant_type, setting, want) in tests {
            let grant = grant(grant_type, setting);
            assert_eq!(Resource::of(&grant), Ok(want), "{name}");
        }
    }

    #[test]
    fn resource_of_rejects_invalid_settings_as_configuration_failures() {
        for setting in ["troy-barnes", "none"] {
            let grant = grant(ProviderCredentialTokenGrantType::TokenExchange, setting);
            let failure = Resource::of(&grant).expect_err(setting);
            assert_eq!(failure.kind(), TokenGrantFailureKind::Configuration);
        }
    }

    #[test]
    fn value_reads_the_upstream_origin_only_for_upstream() {
        const ANNIE: &str = "https://annie.greendale.edu";
        const MCP: &str = "https://mcp.greendale.edu/mcp";
        let tests = [
            ("absent", Resource::Absent, Some(ANNIE), None),
            ("absent without origin", Resource::Absent, None, None),
            ("explicit URI", Resource::Uri(MCP), Some(ANNIE), Some(MCP)),
            (
                "explicit URI without origin",
                Resource::Uri(MCP),
                None,
                Some(MCP),
            ),
            (
                "upstream origin",
                Resource::UpstreamOrigin,
                Some(ANNIE),
                Some(ANNIE),
            ),
        ];
        for (name, resource, upstream_origin, want) in tests {
            assert_eq!(resource.value(upstream_origin), Ok(want), "{name}");
        }
    }

    #[test]
    fn value_refuses_upstream_without_an_origin() {
        let failure = Resource::UpstreamOrigin.value(None).expect_err("no origin");
        assert_eq!(failure.kind(), TokenGrantFailureKind::Configuration);
        assert_eq!(failure.stage(), TokenGrantStage::Configuration);
    }

    #[test]
    fn origin_omits_default_ports_and_normalizes_hosts() {
        let tests = [
            (
                ("https", "API.Greendale.edu", 443),
                "https://api.greendale.edu",
            ),
            (
                ("https", "api.greendale.edu", 8443),
                "https://api.greendale.edu:8443",
            ),
            (
                ("http", "api.greendale.edu", 80),
                "http://api.greendale.edu",
            ),
            (
                ("http", "api.greendale.edu", 443),
                "http://api.greendale.edu:443",
            ),
            (("https", "::1", 443), "https://[::1]"),
            (("https", "[::1]", 8443), "https://[::1]:8443"),
            (("https", "0:0:0:0:0:0:0:1", 8443), "https://[::1]:8443"),
            (("https", "127.1", 443), "https://127.0.0.1"),
            (
                ("https", "bücher.greendale.edu", 443),
                "https://xn--bcher-kva.greendale.edu",
            ),
        ];
        for ((scheme, host, port), want) in tests {
            assert_eq!(origin(scheme, host, port).as_deref(), Some(want), "{host}");
        }
    }

    #[test]
    fn origin_refuses_parts_that_are_not_an_http_origin() {
        let tests = [
            ("ftp", "api.greendale.edu", 21),
            ("https", "", 443),
            ("https", "troy@api.greendale.edu", 443),
            ("https", "api.greendale.edu/mcp", 443),
            ("https", "api.greendale.edu?a", 443),
            ("https", "api.greendale.edu#a", 443),
            ("https", "api.greendale.edu:8443", 443),
        ];
        for (scheme, host, port) in tests {
            assert_eq!(origin(scheme, host, port), None, "{scheme} {host} {port}");
        }
    }

    fn selector<'a>(host: &'a str, port: &'a str) -> EndpointSelector<'a> {
        EndpointSelector {
            host,
            port,
            path: "",
        }
    }

    /// Whatever spelling of a host a supervisor proxies, the gateway accepts
    /// the origin it reports when the selector covers the host.
    #[test]
    fn reported_origins_are_always_canonical_for_the_gateway() {
        for (host, host_selector) in [
            ("API.Greendale.edu", "*.greendale.edu"),
            ("0:0:0:0:0:0:0:1", "::1"),
            ("[::1]", "::1"),
            ("127.0.0.1", "127.0.0.1"),
        ] {
            let reported = origin("https", host, 8443).expect(host);
            assert!(
                origin_within_selector(&reported, &selector(host_selector, "8443")),
                "{host} reported as {reported}"
            );
        }
    }

    #[test]
    fn origin_within_selector_requires_a_canonical_covered_origin() {
        let tests = [
            (
                "https://api.greendale.edu",
                "api.greendale.edu",
                "443",
                true,
            ),
            ("https://api.greendale.edu", "*.greendale.edu", "443", true),
            (
                "https://api.greendale.edu:8443",
                "*.greendale.edu",
                "8443",
                true,
            ),
            ("http://api.greendale.edu", "*.greendale.edu", "80", true),
            ("https://[::1]:8443", "::1", "8443", true),
            (
                "https://api.air-conditioning-repair.edu",
                "*.greendale.edu",
                "443",
                false,
            ),
            ("https://greendale.edu", "*.greendale.edu", "443", false),
            (
                "https://api.greendale.edu",
                "*.greendale.edu",
                "8443",
                false,
            ),
            (
                "https://api.greendale.edu/",
                "*.greendale.edu",
                "443",
                false,
            ),
            (
                "https://api.greendale.edu/mcp",
                "*.greendale.edu",
                "443",
                false,
            ),
            (
                "https://troy@api.greendale.edu",
                "*.greendale.edu",
                "443",
                false,
            ),
            ("ftp://api.greendale.edu", "*.greendale.edu", "21", false),
            ("API.greendale.edu", "*.greendale.edu", "443", false),
            ("", "*.greendale.edu", "443", false),
        ];
        for (origin_value, host, port, want) in tests {
            assert_eq!(
                origin_within_selector(origin_value, &selector(host, port)),
                want,
                "{origin_value} {host}:{port}"
            );
        }
    }
}
