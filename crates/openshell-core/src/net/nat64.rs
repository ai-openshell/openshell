// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! NAT64 address handling for SSRF classification.
//!
//! A NAT64 translator forwards an IPv6 destination inside its prefix to the
//! IPv4 address embedded in it (RFC 6052). On a DNS64 network an IPv4-only
//! name resolves to such an address, so `10.0.0.5` can be reached as
//! `64:ff9b::a00:5`, or as `<network-specific prefix>::a00:5`. The SSRF
//! predicates in [`super`] classify these addresses by their embedded IPv4
//! address so the IPv4 protections cannot be bypassed through the translator.
//!
//! The well-known prefix `64:ff9b::/96` is always recognized. Network-specific
//! prefixes are learned at runtime (RFC 7050 discovery by the supervisor) and
//! registered with [`register_network_prefix`].

use ipnet::Ipv6Net;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;

/// The RFC 6052 well-known prefix, `64:ff9b::/96`.
pub const WELL_KNOWN_PREFIX: Nat64Prefix = Nat64Prefix(Ipv6Net::new_assert(
    Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
    96,
));

/// The RFC 8215 local-use IPv4/IPv6 translation range, `64:ff9b:1::/48`.
///
/// The IANA special-purpose registry marks it as not globally reachable, and
/// the embedding length inside it is chosen by the operator. Addresses in it
/// that are not covered by a registered prefix are treated as internal.
pub const LOCAL_USE_NET: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48);

/// The well-known IPv4 addresses behind `ipv4only.arpa` (RFC 7050 §2.2).
const IPV4ONLY_ARPA_ADDRESSES: [Ipv4Addr; 2] =
    [Ipv4Addr::new(192, 0, 0, 170), Ipv4Addr::new(192, 0, 0, 171)];

/// Prefix lengths RFC 6052 §2.2 allows, longest first so discovery prefers
/// the common `/96` layout when an answer matches more than one.
const PREFIX_LENGTHS: [u8; 6] = [96, 64, 56, 48, 40, 32];

/// Index of the RFC 6052 "u" octet (bits 64..71), which never carries IPv4
/// bits.
const U_OCTET: usize = 8;

#[derive(Debug)]
struct Nat64State {
    configured: Vec<Nat64Prefix>,
    // The built-in prefix is trusted during an outage only if explicitly configured.
    well_known_configured: bool,
    /// Active RFC 7050 (`ipv4only.arpa`) discovered prefixes, or `None` when
    /// unverified.
    discovered: Option<Vec<Nat64Prefix>>,
    /// Last verified prefixes retained while unverified so overlapping
    /// configured addresses fail closed until replacement verification commits.
    transition_guard: Vec<Nat64Prefix>,
}

static STATE: RwLock<Nat64State> = RwLock::new(Nat64State {
    configured: Vec::new(),
    well_known_configured: false,
    discovered: Some(Vec::new()),
    transition_guard: Vec::new(),
});

fn read_state() -> std::sync::RwLockReadGuard<'static, Nat64State> {
    STATE
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_state() -> std::sync::RwLockWriteGuard<'static, Nat64State> {
    STATE
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// NAT64 classification for one IPv6 address under the active prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    Native,
    Translated(Ipv4Addr),
    Unverified,
}

fn longest_embedded_ipv4(
    addr: Ipv6Addr,
    configured: &[Nat64Prefix],
    extra: &[Nat64Prefix],
) -> Option<Ipv4Addr> {
    std::iter::once(&WELL_KNOWN_PREFIX)
        .chain(configured.iter())
        .chain(extra.iter())
        .filter(|prefix| prefix.0.contains(&addr))
        .max_by_key(|prefix| prefix.0.prefix_len())
        .and_then(|prefix| prefix.embedded_ipv4(addr))
}

/// A NAT64 prefix with an RFC 6052 embedding length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nat64Prefix(Ipv6Net);

/// Why a prefix cannot be used as a NAT64 prefix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("NAT64 prefix {0} must be /32, /40, /48, /56, /64 or /96 (RFC 6052)")]
pub struct InvalidNat64Prefix(Ipv6Net);

impl Nat64Prefix {
    /// Build a prefix, truncating host bits.
    pub fn new(net: Ipv6Net) -> Result<Self, InvalidNat64Prefix> {
        if PREFIX_LENGTHS.contains(&net.prefix_len()) {
            Ok(Self(net.trunc()))
        } else {
            Err(InvalidNat64Prefix(net))
        }
    }

    /// The prefix as a network.
    #[must_use]
    pub const fn net(self) -> Ipv6Net {
        self.0
    }

    /// The IPv4 address a translator using this prefix would forward `addr`
    /// to, or `None` when `addr` is outside the prefix.
    ///
    /// The "u" octet and suffix are ignored rather than validated, so an
    /// address with non-zero reserved bits is still classified by the IPv4
    /// address a lenient translator would reach.
    #[must_use]
    pub fn embedded_ipv4(self, addr: Ipv6Addr) -> Option<Ipv4Addr> {
        if !self.0.contains(&addr) {
            return None;
        }
        let o = addr.octets();
        let v4 = match self.0.prefix_len() {
            32 => [o[4], o[5], o[6], o[7]],
            40 => [o[5], o[6], o[7], o[9]],
            48 => [o[6], o[7], o[9], o[10]],
            56 => [o[7], o[9], o[10], o[11]],
            64 => [o[9], o[10], o[11], o[12]],
            _ => [o[12], o[13], o[14], o[15]],
        };
        Some(Ipv4Addr::from(v4))
    }

    /// All IPv4 destinations a translator could reach when its prefix is
    /// unknown. Include noncanonical reserved bits just as in `embedded_ipv4`.
    pub fn possible_ipv4_destinations(addr: Ipv6Addr) -> impl Iterator<Item = Ipv4Addr> {
        PREFIX_LENGTHS.into_iter().filter_map(move |len| {
            let prefix = Self(Ipv6Net::new(addr, len).ok()?.trunc());
            prefix.embedded_ipv4(addr)
        })
    }

    /// Derive the prefix from one AAAA answer for `ipv4only.arpa`
    /// (RFC 7050 §3). Returns `None` when the answer does not embed a
    /// well-known `ipv4only.arpa` address at any RFC 6052 position.
    #[must_use]
    pub fn from_ipv4only_arpa_answer(addr: Ipv6Addr) -> Option<Self> {
        PREFIX_LENGTHS.iter().find_map(|&len| {
            if len < 96 && addr.octets()[U_OCTET] != 0 {
                return None;
            }
            let prefix = Self(Ipv6Net::new(addr, len).ok()?.trunc());
            prefix
                .embedded_ipv4(addr)
                .filter(|v4| IPV4ONLY_ARPA_ADDRESSES.contains(v4))
                .map(|_| prefix)
        })
    }
}

impl std::str::FromStr for Nat64Prefix {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let net = raw
            .trim()
            .parse::<Ipv6Net>()
            .map_err(|_| format!("NAT64 prefix '{raw}' is not an IPv6 CIDR"))?;
        Self::new(net).map_err(|error| error.to_string())
    }
}

impl std::fmt::Display for Nat64Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Register an operator-configured prefix for this process.
///
/// Returns `true` only for a new network-specific prefix. Explicitly configuring
/// the well-known prefix also allows it during a discovery outage.
pub fn register_network_prefix(prefix: Nat64Prefix) -> bool {
    let mut state = write_state();
    if prefix == WELL_KNOWN_PREFIX {
        state.well_known_configured = true;
        return false;
    }
    if state.configured.contains(&prefix) {
        return false;
    }
    state.configured.push(prefix);
    true
}

/// Network-specific prefixes explicitly registered in this process.
#[must_use]
pub fn network_prefixes() -> Vec<Nat64Prefix> {
    read_state().configured.clone()
}

/// Replace active RFC 7050 discovered NAT64 prefixes and clear transition guards.
pub fn replace_discovered_prefixes(prefixes: Vec<Nat64Prefix>) {
    let mut deduplicated = Vec::new();
    for prefix in prefixes {
        if prefix != WELL_KNOWN_PREFIX && !deduplicated.contains(&prefix) {
            deduplicated.push(prefix);
        }
    }
    let mut state = write_state();
    state.discovered = Some(deduplicated);
    state.transition_guard.clear();
}

/// Mark discovered NAT64 prefixes unverified so unconfigured IPv6 addresses
/// (and configured addresses shadowed by retained transition guards) fail closed.
pub fn mark_discovery_unverified() {
    let mut state = write_state();
    if let Some(previous) = state.discovered.take() {
        state.transition_guard = previous;
    }
}

/// Whether discovered NAT64 classification is currently unverified.
#[must_use]
pub fn is_discovery_unverified() -> bool {
    read_state().discovered.is_none()
}

fn classify_configured_unambiguously(state: &Nat64State, addr: Ipv6Addr) -> Option<Ipv4Addr> {
    let explicit_well_known = state.well_known_configured && WELL_KNOWN_PREFIX.0.contains(&addr);
    if !explicit_well_known && !state.configured.iter().any(|p| p.0.contains(&addr)) {
        return None;
    }
    let v4 = longest_embedded_ipv4(addr, &state.configured, &[])?;
    let guards = state
        .discovered
        .as_deref()
        .unwrap_or(state.transition_guard.as_slice());
    if guards
        .iter()
        .filter_map(|prefix| prefix.embedded_ipv4(addr))
        .any(|guarded| guarded != v4)
    {
        return None;
    }
    Some(v4)
}

/// Whether `addr` falls inside an operator-configured NAT64 prefix and no
/// active discovered prefix or retained transition guard embeds a different
/// IPv4 address for it.
#[must_use]
pub fn is_unambiguously_configured(addr: Ipv6Addr) -> bool {
    classify_configured_unambiguously(&read_state(), addr).is_some()
}

/// Classify `addr` under the well-known, configured, and discovered prefixes
/// using longest-prefix match, failing closed on unverified IPv6 addresses.
#[must_use]
pub fn classify(addr: Ipv6Addr) -> Classification {
    let state = read_state();
    if let Some(discovered) = &state.discovered {
        return longest_embedded_ipv4(addr, &state.configured, discovered)
            .map_or(Classification::Native, Classification::Translated);
    }
    classify_configured_unambiguously(&state, addr)
        .map_or(Classification::Unverified, Classification::Translated)
}

/// The IPv4 address `addr` translates to under the well-known prefix, any
/// registered network-specific prefix, or any active verified discovered prefix.
///
/// When prefixes overlap, the longest matching prefix wins, as it does for
/// the route that carries the packet: a `/96` discovered inside a configured
/// `/32` embeds the IPv4 address in its last 32 bits, whatever order the two
/// were registered in.
#[must_use]
pub fn embedded_ipv4(addr: Ipv6Addr) -> Option<Ipv4Addr> {
    let state = read_state();
    longest_embedded_ipv4(
        addr,
        &state.configured,
        state.discovered.as_deref().unwrap_or(&[]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(raw: &str) -> Nat64Prefix {
        Nat64Prefix::new(raw.parse().unwrap()).unwrap()
    }

    #[test]
    fn rejects_non_rfc6052_lengths_and_truncates_host_bits() {
        assert!(Nat64Prefix::new("2001:db8::/80".parse().unwrap()).is_err());
        assert!(Nat64Prefix::new("2001:db8::/128".parse().unwrap()).is_err());
        assert_eq!(
            prefix("2001:db8::1/96").net(),
            "2001:db8::/96".parse::<Ipv6Net>().unwrap()
        );
    }

    #[test]
    fn extracts_ipv4_at_every_rfc6052_length() {
        // RFC 6052 §2.4 examples for 192.0.2.33.
        let expected = Ipv4Addr::new(192, 0, 2, 33);
        for (net, addr) in [
            ("2001:db8::/32", "2001:db8:c000:221::"),
            ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
            ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"),
            ("2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"),
        ] {
            let addr = addr.parse().unwrap();
            assert_eq!(prefix(net).embedded_ipv4(addr), Some(expected), "{net}");
            assert_eq!(
                Nat64Prefix::from_ipv4only_arpa_answer(addr),
                None,
                "{net}: 192.0.2.33 is not an ipv4only.arpa address"
            );
        }
        assert_eq!(
            WELL_KNOWN_PREFIX.embedded_ipv4("64:ff9b::192.0.2.33".parse().unwrap()),
            Some(expected)
        );
        assert_eq!(
            WELL_KNOWN_PREFIX.embedded_ipv4("64:ff9c::192.0.2.33".parse().unwrap()),
            None
        );
    }

    #[test]
    fn non_zero_u_octet_is_still_classified() {
        let addr = "2001:db8:122:344:ff0a:0:100:0".parse().unwrap();
        assert_eq!(
            prefix("2001:db8:122:344::/64").embedded_ipv4(addr),
            Some(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn discovers_prefix_from_ipv4only_arpa_answers() {
        for (answer, expected) in [
            ("64:ff9b::c000:aa", "64:ff9b::/96"),
            (
                "2600:1f18:4928:5601:d32b::c000:ab",
                "2600:1f18:4928:5601:d32b::/96",
            ),
            ("2001:db8:122:344:c0:0:aa00:0", "2001:db8:122:344::/64"),
            ("2001:db8:c000:aa::", "2001:db8::/32"),
        ] {
            assert_eq!(
                Nat64Prefix::from_ipv4only_arpa_answer(answer.parse().unwrap()),
                Some(prefix(expected)),
                "{answer}"
            );
        }
        assert_eq!(
            Nat64Prefix::from_ipv4only_arpa_answer("2001:4860:4860::8888".parse().unwrap()),
            None
        );
    }

    #[test]
    fn registry_reports_only_new_network_specific_prefixes() {
        let nsp = prefix("2001:db8:64:1::/96");
        let addr = "2001:db8:64:1::a00:1".parse().unwrap();
        assert!(!register_network_prefix(WELL_KNOWN_PREFIX));
        assert!(!network_prefixes().contains(&WELL_KNOWN_PREFIX));
        register_network_prefix(nsp);
        assert!(!register_network_prefix(nsp));
        assert!(network_prefixes().contains(&nsp));
        assert_eq!(embedded_ipv4(addr), Some(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn overlapping_prefixes_use_the_longest_match() {
        // Only this test registers these documentation prefixes (RFC 9637).
        // The broad prefix goes in first, as a configured prefix would before
        // RFC 7050 discovers the nested one.
        register_network_prefix(prefix("3fff:64::/32"));
        register_network_prefix(prefix("3fff:64:8c52:7003::/96"));
        assert_eq!(
            embedded_ipv4("3fff:64:8c52:7003::7f00:1".parse().unwrap()),
            Some(Ipv4Addr::LOCALHOST)
        );
        // Outside the /96, the /32 still applies.
        assert_eq!(
            embedded_ipv4("3fff:64:a00:5::".parse().unwrap()),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );
    }
}
