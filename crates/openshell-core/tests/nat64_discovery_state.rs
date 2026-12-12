// SPDX-License-Identifier: Apache-2.0

//! Integration tests for process-wide NAT64 discovery state transitions.
//!
//! Kept in its own test binary so setting `DiscoveryState::Unverified` cannot
//! race with parallel unit tests in `openshell-core`.

use ipnet::IpNet;
use openshell_core::net::nat64::{self, Classification, DiscoveryState, Nat64Prefix};
use openshell_core::net::{allowed_net_contains, is_always_blocked_ip, is_internal_ip};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn unverified_discovery_fails_closed_for_unconfigured_ipv6_and_recovers_on_verified_replacement() {
    let configured: Nat64Prefix = "3fff:6700:1::/96".parse().unwrap();
    let discovered: Nat64Prefix = "3fff:6700:2::/96".parse().unwrap();
    let native_v6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
    let configured_public: Ipv6Addr = "3fff:6700:1::6810:84e5".parse().unwrap();
    let configured_private: Ipv6Addr = "3fff:6700:1::a00:5".parse().unwrap();
    let configured_metadata: Ipv6Addr = "3fff:6700:1::a9fe:a9fe".parse().unwrap();
    let discovered_private: Ipv6Addr = "3fff:6700:2::a00:5".parse().unwrap();
    let discovered_metadata: Ipv6Addr = "3fff:6700:2::a9fe:a9fe".parse().unwrap();
    let discovered_public: Ipv6Addr = "3fff:6700:2::6810:84e5".parse().unwrap();
    let public_v4: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let allow_v6_net: IpNet = "2001:4860:4860::/48".parse().unwrap();
    let allow_private_v4: IpNet = "10.0.0.0/8".parse().unwrap();

    nat64::register_network_prefix(configured);
    nat64::replace_discovered_prefixes(vec![discovered]);
    assert_eq!(
        nat64::discovery_state(),
        DiscoveryState::Verified(vec![discovered])
    );
    assert_eq!(nat64::classify(native_v6), Classification::Native);
    assert!(!is_always_blocked_ip(IpAddr::V6(native_v6)));
    assert!(!is_internal_ip(IpAddr::V6(native_v6)));
    assert!(allowed_net_contains(&allow_v6_net, IpAddr::V6(native_v6)));
    assert!(is_internal_ip(IpAddr::V6(discovered_private)));
    assert!(is_always_blocked_ip(IpAddr::V6(discovered_metadata)));
    assert!(!is_internal_ip(IpAddr::V6(discovered_public)));

    // Genuine transition before a verified replacement is published:
    // IPv6 addresses outside explicitly configured prefixes fail closed.
    nat64::mark_discovery_unverified();
    assert_eq!(nat64::discovery_state(), DiscoveryState::Unverified);
    assert!(nat64::discovered_prefixes().is_empty());

    for unconfigured in [
        native_v6,
        discovered_private,
        discovered_metadata,
        discovered_public,
    ] {
        assert_eq!(
            nat64::classify(unconfigured),
            Classification::Unverified,
            "{unconfigured}"
        );
        assert!(
            is_always_blocked_ip(IpAddr::V6(unconfigured)),
            "{unconfigured} must fail closed in is_always_blocked_ip"
        );
        assert!(
            is_internal_ip(IpAddr::V6(unconfigured)),
            "{unconfigured} must fail closed in is_internal_ip"
        );
    }
    assert!(!allowed_net_contains(&allow_v6_net, IpAddr::V6(native_v6)));
    assert!(!allowed_net_contains(
        &allow_private_v4,
        IpAddr::V6(discovered_private)
    ));

    // Explicitly configured prefixes and IPv4 keep working accurately.
    assert_eq!(
        nat64::classify(configured_public),
        Classification::Translated(Ipv4Addr::new(104, 16, 132, 229))
    );
    assert!(!is_always_blocked_ip(IpAddr::V6(configured_public)));
    assert!(!is_internal_ip(IpAddr::V6(configured_public)));
    assert!(is_internal_ip(IpAddr::V6(configured_private)));
    assert!(!is_always_blocked_ip(IpAddr::V6(configured_private)));
    assert!(allowed_net_contains(
        &allow_private_v4,
        IpAddr::V6(configured_private)
    ));
    assert!(is_always_blocked_ip(IpAddr::V6(configured_metadata)));
    assert!(!is_always_blocked_ip(public_v4));
    assert!(!is_internal_ip(public_v4));

    // Publishing a verified replacement restores verified classification.
    let replacement: Nat64Prefix = "3fff:6700:3::/96".parse().unwrap();
    nat64::replace_discovered_prefixes(vec![replacement]);
    assert_eq!(
        nat64::discovery_state(),
        DiscoveryState::Verified(vec![replacement])
    );
    assert!(!is_always_blocked_ip(IpAddr::V6(native_v6)));
    assert!(!is_internal_ip(IpAddr::V6(native_v6)));
    assert!(allowed_net_contains(&allow_v6_net, IpAddr::V6(native_v6)));
    assert!(is_internal_ip("3fff:6700:3::a00:5".parse().unwrap()));
    assert!(is_always_blocked_ip(
        "3fff:6700:3::a9fe:a9fe".parse().unwrap()
    ));
}
