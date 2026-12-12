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

static PROCESS_REGISTRY: Nat64Registry = Nat64Registry::new();

/// Process-wide RFC 7050 (`ipv4only.arpa`) NAT64 discovery state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryState {
    /// Active discovery verified the listed prefixes (empty means no DNS64
    /// synthesis on this network).
    Verified(Vec<Nat64Prefix>),
    /// A resolver transition or failed discovery left NAT64 classification
    /// unverified; IPv6 addresses outside explicitly configured prefixes must
    /// fail closed until a verified replacement is published.
    Unverified,
}

/// Process-wide NAT64 classification for one IPv6 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    /// Not inside any active NAT64 prefix (native IPv6).
    Native,
    /// Translates to one IPv4 address under the active NAT64 prefixes.
    Translated(Ipv4Addr),
    /// Overlapping active or pre-transition NAT64 prefixes extract different
    /// IPv4 addresses for `addr`. Consumers must fail closed.
    Ambiguous,
    /// Process discovery is unverified and `addr` is not covered by an
    /// explicitly configured prefix. Consumers must fail closed.
    Unverified,
}

#[derive(Debug, Clone)]
struct RegistryDiscovery {
    state: DiscoveryState,
    /// Previously verified discovered prefixes retained while `state` is
    /// [`DiscoveryState::Unverified`] so overlapping-prefix ambiguity is still
    /// refused during transitions while unambiguous operator fallback remains
    /// available. Cleared when a verified replacement is published.
    transition_guard: Vec<Nat64Prefix>,
}

/// Holds explicitly configured and active discovered NAT64 prefixes.
#[derive(Debug)]
pub struct Nat64Registry {
    configured: RwLock<Vec<Nat64Prefix>>,
    discovery: RwLock<RegistryDiscovery>,
}

impl Default for Nat64Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Nat64Registry {
    /// Create a registry with no configured prefixes and verified-empty
    /// discovery state (only [`WELL_KNOWN_PREFIX`] active).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            configured: RwLock::new(Vec::new()),
            discovery: RwLock::new(RegistryDiscovery {
                state: DiscoveryState::Verified(Vec::new()),
                transition_guard: Vec::new(),
            }),
        }
    }

    /// Register a network-specific prefix explicitly configured by the operator.
    ///
    /// Registration is append-only. Returns `false` when the prefix is the
    /// well-known prefix or was already registered.
    pub fn register_network_prefix(&self, prefix: Nat64Prefix) -> bool {
        if prefix == WELL_KNOWN_PREFIX {
            return false;
        }
        let mut prefixes = self
            .configured
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if prefixes.contains(&prefix) {
            return false;
        }
        prefixes.push(prefix);
        true
    }

    /// Network-specific prefixes explicitly registered in this registry.
    #[must_use]
    pub fn network_prefixes(&self) -> Vec<Nat64Prefix> {
        self.configured
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Publish a verified set of active network-discovered NAT64 prefixes.
    pub fn replace_discovered_prefixes(&self, prefixes: Vec<Nat64Prefix>) {
        let mut deduplicated = Vec::new();
        for prefix in prefixes {
            if prefix != WELL_KNOWN_PREFIX && !deduplicated.contains(&prefix) {
                deduplicated.push(prefix);
            }
        }
        let mut discovery = self
            .discovery
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        discovery.state = DiscoveryState::Verified(deduplicated);
        discovery.transition_guard.clear();
    }

    /// Mark discovered NAT64 classification as unverified after a resolver
    /// transition or failed `ipv4only.arpa` probe.
    ///
    /// Consumers calling [`Self::classify`] fail closed on IPv6 addresses not
    /// covered by an explicitly configured prefix and on addresses whose
    /// interpretation is ambiguous against the pre-transition discovered
    /// prefixes until [`Self::replace_discovered_prefixes`] publishes a
    /// verified replacement.
    pub fn mark_discovery_unverified(&self) {
        let mut discovery = self
            .discovery
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let DiscoveryState::Verified(prefixes) =
            std::mem::replace(&mut discovery.state, DiscoveryState::Unverified)
        {
            discovery.transition_guard = prefixes;
        }
    }

    /// Active network-discovered NAT64 prefixes currently verified in this
    /// registry (empty when none are discovered or when discovery is
    /// unverified).
    #[must_use]
    pub fn discovered_prefixes(&self) -> Vec<Nat64Prefix> {
        match &self
            .discovery
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .state
        {
            DiscoveryState::Verified(prefixes) => prefixes.clone(),
            DiscoveryState::Unverified => Vec::new(),
        }
    }

    /// Pre-transition verified NAT64 prefixes retained as ambiguity guards
    /// while discovery is [`DiscoveryState::Unverified`].
    #[must_use]
    pub fn transition_guard_prefixes(&self) -> Vec<Nat64Prefix> {
        let discovery = self
            .discovery
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match discovery.state {
            DiscoveryState::Verified(_) => Vec::new(),
            DiscoveryState::Unverified => discovery.transition_guard.clone(),
        }
    }

    /// Current RFC 7050 discovery state for this registry.
    #[must_use]
    pub fn discovery_state(&self) -> DiscoveryState {
        self.discovery
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .state
            .clone()
    }

    /// Atomically snapshot the current RFC 7050 discovery state and any
    /// pre-transition ambiguity guard prefixes under one read lock.
    #[must_use]
    pub fn discovery_snapshot(&self) -> (DiscoveryState, Vec<Nat64Prefix>) {
        let discovery = self
            .discovery
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &discovery.state {
            DiscoveryState::Verified(prefixes) => {
                (DiscoveryState::Verified(prefixes.clone()), Vec::new())
            }
            DiscoveryState::Unverified => (
                DiscoveryState::Unverified,
                discovery.transition_guard.clone(),
            ),
        }
    }

    /// Classify `addr` under this registry's configured and discovered prefixes.
    ///
    /// When discovery is [`DiscoveryState::Verified`], every matching prefix
    /// across [`WELL_KNOWN_PREFIX`], explicitly configured prefixes, and active
    /// discovered prefixes must agree on the embedded IPv4 address; otherwise
    /// [`Classification::Ambiguous`] is returned so callers fail closed. When
    /// discovery is [`DiscoveryState::Unverified`], addresses outside explicitly
    /// configured prefixes return [`Classification::Unverified`], and configured
    /// addresses whose interpretation disagrees with [`WELL_KNOWN_PREFIX`],
    /// another configured prefix, or any pre-transition discovered prefix return
    /// [`Classification::Ambiguous`].
    #[must_use]
    pub fn classify(&self, addr: Ipv6Addr) -> Classification {
        let configured = self
            .configured
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let discovery = self
            .discovery
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &discovery.state {
            DiscoveryState::Verified(discovered) => match unique_embedded_ipv4(
                std::iter::once(&WELL_KNOWN_PREFIX)
                    .chain(configured.iter())
                    .chain(discovered.iter()),
                addr,
            ) {
                Ok(Some(v4)) => Classification::Translated(v4),
                Ok(None) => Classification::Native,
                Err(()) => Classification::Ambiguous,
            },
            DiscoveryState::Unverified => {
                if !configured.iter().any(|prefix| prefix.0.contains(&addr)) {
                    return Classification::Unverified;
                }
                match unique_embedded_ipv4(
                    std::iter::once(&WELL_KNOWN_PREFIX)
                        .chain(configured.iter())
                        .chain(discovery.transition_guard.iter()),
                    addr,
                ) {
                    Ok(Some(v4)) => Classification::Translated(v4),
                    Ok(None) => Classification::Unverified,
                    Err(()) => Classification::Ambiguous,
                }
            }
        }
    }

    /// The IPv4 address `addr` translates to under [`WELL_KNOWN_PREFIX`], any
    /// explicitly configured prefix, or any active verified discovered prefix.
    #[must_use]
    pub fn embedded_ipv4(&self, addr: Ipv6Addr) -> Option<Ipv4Addr> {
        let configured = self
            .configured
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let discovery = self
            .discovery
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let discovered = match &discovery.state {
            DiscoveryState::Verified(prefixes) => prefixes.as_slice(),
            DiscoveryState::Unverified => &[],
        };
        std::iter::once(&WELL_KNOWN_PREFIX)
            .chain(configured.iter())
            .chain(discovered.iter())
            .filter(|prefix| prefix.0.contains(&addr))
            .max_by_key(|prefix| prefix.0.prefix_len())
            .and_then(|prefix| prefix.embedded_ipv4(addr))
    }
}

fn unique_embedded_ipv4<'a>(
    prefixes: impl IntoIterator<Item = &'a Nat64Prefix>,
    addr: Ipv6Addr,
) -> Result<Option<Ipv4Addr>, ()> {
    let mut embedded: Option<Ipv4Addr> = None;
    for prefix in prefixes {
        if let Some(v4) = prefix.embedded_ipv4(addr) {
            if let Some(prev) = embedded {
                if prev != v4 {
                    return Err(());
                }
            } else {
                embedded = Some(v4);
            }
        }
    }
    Ok(embedded)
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

/// Register a network-specific prefix for this process.
///
/// Registration is append-only: a prefix can only make more addresses subject
/// to IPv4 classification, never fewer. Returns `false` when the prefix was
/// already known.
pub fn register_network_prefix(prefix: Nat64Prefix) -> bool {
    PROCESS_REGISTRY.register_network_prefix(prefix)
}

/// Network-specific prefixes explicitly registered for this process.
#[must_use]
pub fn network_prefixes() -> Vec<Nat64Prefix> {
    PROCESS_REGISTRY.network_prefixes()
}

/// Replace the active network-discovered NAT64 prefixes for this process with a
/// verified discovery result.
///
/// Unlike [`register_network_prefix`] (which preserves explicit operator
/// configuration), discovered prefixes are replaced on upstream switches so a
/// retired upstream's prefix cannot shadow the active translator.
pub fn replace_discovered_prefixes(prefixes: Vec<Nat64Prefix>) {
    PROCESS_REGISTRY.replace_discovered_prefixes(prefixes);
}

/// Mark process-wide discovered NAT64 classification as unverified after a
/// genuine resolver transition or failed discovery.
///
/// Registry consumers fail closed on IPv6 addresses not covered by an
/// explicitly configured prefix until [`replace_discovered_prefixes`] publishes
/// a verified replacement.
pub fn mark_discovery_unverified() {
    PROCESS_REGISTRY.mark_discovery_unverified();
}

/// Active network-discovered NAT64 prefixes currently verified for this
/// process.
#[must_use]
pub fn discovered_prefixes() -> Vec<Nat64Prefix> {
    PROCESS_REGISTRY.discovered_prefixes()
}

/// Current process-wide RFC 7050 NAT64 discovery state.
#[must_use]
pub fn discovery_state() -> DiscoveryState {
    PROCESS_REGISTRY.discovery_state()
}

/// Pre-transition verified NAT64 prefixes retained as ambiguity guards while
/// process-wide discovery is [`DiscoveryState::Unverified`].
#[must_use]
pub fn transition_guard_prefixes() -> Vec<Nat64Prefix> {
    PROCESS_REGISTRY.transition_guard_prefixes()
}

/// Atomically snapshot process-wide RFC 7050 discovery state and any
/// pre-transition ambiguity guard prefixes.
#[must_use]
pub fn discovery_snapshot() -> (DiscoveryState, Vec<Nat64Prefix>) {
    PROCESS_REGISTRY.discovery_snapshot()
}

/// Classify `addr` under the process-wide NAT64 prefixes and discovery state.
#[must_use]
pub fn classify(addr: Ipv6Addr) -> Classification {
    PROCESS_REGISTRY.classify(addr)
}

/// The IPv4 address `addr` translates to under the well-known prefix, any
/// explicitly registered network-specific prefix, or any active verified
/// discovered prefix.
///
/// When prefixes overlap, the longest matching prefix wins, as it does for
/// the route that carries the packet: a `/96` discovered inside a configured
/// `/32` embeds the IPv4 address in its last 32 bits, whatever order the two
/// were registered in.
#[must_use]
pub fn embedded_ipv4(addr: Ipv6Addr) -> Option<Ipv4Addr> {
    PROCESS_REGISTRY.embedded_ipv4(addr)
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
    fn registry_is_append_only_and_ignores_the_well_known_prefix() {
        let nsp = prefix("2001:db8:64:1::/96");
        let addr = "2001:db8:64:1::a00:1".parse().unwrap();
        assert!(!register_network_prefix(WELL_KNOWN_PREFIX));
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

    #[test]
    fn replacing_discovered_prefixes_drops_retired_entries_and_preserves_configured() {
        let configured = prefix("3fff:66:1::/96");
        let broad = prefix("3fff:65::/32");
        let nested = prefix("3fff:65:a00:500::/96");
        register_network_prefix(configured);

        replace_discovered_prefixes(vec![nested]);
        assert_eq!(discovered_prefixes(), vec![nested]);
        assert_eq!(
            embedded_ipv4("3fff:65:a00:500::6810:84e5".parse().unwrap()),
            Some(Ipv4Addr::new(104, 16, 132, 229))
        );

        // Switching to the broader prefix retires the nested /96 so it cannot
        // shadow the active translator's /32 classification.
        replace_discovered_prefixes(vec![broad]);
        assert_eq!(discovered_prefixes(), vec![broad]);
        assert_eq!(
            embedded_ipv4("3fff:65:a00:500::6810:84e5".parse().unwrap()),
            Some(Ipv4Addr::new(10, 0, 5, 0))
        );
        // Configured prefixes stay active across discovered-prefix replacements.
        assert_eq!(
            embedded_ipv4("3fff:66:1::a00:5".parse().unwrap()),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );

        replace_discovered_prefixes(Vec::new());
        assert!(discovered_prefixes().is_empty());
        assert_eq!(
            embedded_ipv4("3fff:66:1::a00:5".parse().unwrap()),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );
    }

    #[test]
    fn registry_classify_refuses_disagreeing_overlapping_prefixes_when_verified_and_unverified() {
        let registry = Nat64Registry::new();
        let configured_overlap = prefix("3fff:6800:a00:5::/96");
        let configured_disjoint = prefix("3fff:6801:1::/96");
        let discovered_broad = prefix("3fff:6800::/32");
        let replacement_disjoint = prefix("3fff:6802:1::/96");

        let ambiguous: Ipv6Addr = "3fff:6800:a00:5::6810:84e5".parse().unwrap();
        let agreeing: Ipv6Addr = "3fff:6800:a00:5::a00:5".parse().unwrap();
        let disjoint_public: Ipv6Addr = "3fff:6801:1::6810:84e5".parse().unwrap();
        let native: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();

        registry.register_network_prefix(configured_overlap);
        registry.register_network_prefix(configured_disjoint);
        registry.replace_discovered_prefixes(vec![discovered_broad]);

        // Verified: disagreeing overlapping prefixes return Ambiguous; agreeing
        // and disjoint prefixes classify normally.
        assert_eq!(registry.classify(ambiguous), Classification::Ambiguous);
        assert_eq!(
            registry.classify(agreeing),
            Classification::Translated(Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(
            registry.classify(disjoint_public),
            Classification::Translated(Ipv4Addr::new(104, 16, 132, 229))
        );
        assert_eq!(registry.classify(native), Classification::Native);

        // Unverified (transition): pre-transition guard keeps ambiguous
        // overlapping addresses refused even across repeated unverified marks,
        // unconfigured native IPv6 returns Unverified, and unambiguous
        // configured fallback keeps working.
        registry.mark_discovery_unverified();
        registry.mark_discovery_unverified();
        assert_eq!(registry.transition_guard_prefixes(), vec![discovered_broad]);
        assert_eq!(
            registry.discovery_snapshot(),
            (DiscoveryState::Unverified, vec![discovered_broad])
        );
        assert_eq!(registry.classify(ambiguous), Classification::Ambiguous);
        assert_eq!(registry.classify(native), Classification::Unverified);
        assert_eq!(
            registry.classify(disjoint_public),
            Classification::Translated(Ipv4Addr::new(104, 16, 132, 229))
        );

        // Publishing a verified replacement clears the transition guard.
        registry.replace_discovered_prefixes(vec![replacement_disjoint]);
        assert!(registry.transition_guard_prefixes().is_empty());
        assert_eq!(
            registry.classify(ambiguous),
            Classification::Translated(Ipv4Addr::new(104, 16, 132, 229))
        );
    }
}
