// SPDX-License-Identifier: Apache-2.0

//! Integration test for replaceable NAT64 discovery state transitions.
//! Isolated in its own binary so `mark_discovery_unverified` cannot race with
//! parallel `openshell-core` unit tests.

use ipnet::IpNet;
use openshell_core::net::nat64::{self, Classification, Nat64Prefix};
use openshell_core::net::{allowed_net_contains, is_always_blocked_ip, is_internal_ip};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn discovered_prefixes_replace_guard_transitions_fail_closed_and_recover() {
    let configured_broad: Nat64Prefix = "3fff:6800::/32".parse().unwrap();
    let discovered_nested: Nat64Prefix = "3fff:6800:6810:84e5::/96".parse().unwrap();
    let nested_retired: Nat64Prefix = "3fff:65:a00:500::/96".parse().unwrap();
    let broad_replacement: Nat64Prefix = "3fff:65::/32".parse().unwrap();

    let native_v6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
    let retired_addr: Ipv6Addr = "3fff:65:a00:500::6810:84e5".parse().unwrap();
    let overlapping_conflict: Ipv6Addr = "3fff:6800:6810:84e5::a9fe:a9fe".parse().unwrap();
    let broad_public: Ipv6Addr = "3fff:6800:6810:84e4::1".parse().unwrap();
    let broad_private: Ipv6Addr = "3fff:6800:a00:5::1".parse().unwrap();

    let allow_v6: IpNet = "2001:4860:4860::/48".parse().unwrap();
    let allow_v4: IpNet = "10.0.0.0/8".parse().unwrap();
    let allow_public_v4: IpNet = "104.16.132.0/24".parse().unwrap();

    nat64::register_network_prefix(configured_broad);

    // 1. Replacement drops retired prefixes while preserving configured ones.
    nat64::replace_discovered_prefixes(vec![nested_retired]);
    assert_eq!(
        nat64::embedded_ipv4(retired_addr),
        Some(Ipv4Addr::new(104, 16, 132, 229))
    );
    nat64::replace_discovered_prefixes(vec![broad_replacement]);
    assert_eq!(
        nat64::embedded_ipv4(retired_addr),
        Some(Ipv4Addr::new(10, 0, 5, 0))
    );

    // 2. Verified nested discovered prefix overrides the broad configured prefix.
    nat64::replace_discovered_prefixes(vec![discovered_nested]);
    assert_eq!(
        nat64::classify(overlapping_conflict),
        Classification::Translated(Ipv4Addr::new(169, 254, 169, 254))
    );
    assert!(is_always_blocked_ip(IpAddr::V6(overlapping_conflict)));
    assert!(!nat64::is_unambiguously_configured(overlapping_conflict));
    assert!(!nat64::is_unambiguously_configured(native_v6));
    assert!(nat64::is_unambiguously_configured(broad_public));

    // 3. Repeated unverified invalidations retain the transition guard while
    // keeping unambiguous configured prefixes usable.
    nat64::mark_discovery_unverified();
    nat64::mark_discovery_unverified();
    assert!(nat64::is_discovery_unverified());
    for denied in [overlapping_conflict, native_v6, retired_addr] {
        assert_eq!(nat64::classify(denied), Classification::Unverified);
        assert!(!nat64::is_unambiguously_configured(denied));
        assert!(is_always_blocked_ip(IpAddr::V6(denied)));
        assert!(is_internal_ip(IpAddr::V6(denied)));
    }
    assert!(!allowed_net_contains(
        &allow_public_v4,
        IpAddr::V6(overlapping_conflict)
    ));
    assert!(!allowed_net_contains(&allow_v6, IpAddr::V6(native_v6)));

    // IPv4-mapped addresses use their own IPv6 CIDR, independent of DNS64.
    let mapped = "::ffff:8.8.8.8".parse().unwrap();
    let allowed = |cidr: &str| allowed_net_contains(&cidr.parse().unwrap(), mapped);
    assert!(!allowed("8.8.8.8/32"));
    assert!(!allowed("::ffff:8.8.8.9/128"));
    assert!(allowed("::ffff:8.8.8.8/128"));

    assert_eq!(
        nat64::classify(broad_public),
        Classification::Translated(Ipv4Addr::new(104, 16, 132, 228))
    );
    assert!(nat64::is_unambiguously_configured(broad_public));
    assert!(!is_internal_ip(IpAddr::V6(broad_public)));
    assert!(is_internal_ip(IpAddr::V6(broad_private)));
    assert!(allowed_net_contains(&allow_v4, IpAddr::V6(broad_private)));
    assert!(!is_internal_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

    // 4. Publishing a verified replacement clears transition guards and restores classification.
    nat64::replace_discovered_prefixes(vec!["3fff:6700:3::/96".parse().unwrap()]);
    assert!(!nat64::is_discovery_unverified());
    assert!(!is_internal_ip(IpAddr::V6(native_v6)));
    assert!(allowed_net_contains(&allow_v6, IpAddr::V6(native_v6)));
    assert_eq!(
        nat64::classify(overlapping_conflict),
        Classification::Translated(Ipv4Addr::new(104, 16, 132, 229))
    );
    assert!(nat64::is_unambiguously_configured(overlapping_conflict));
    assert!(!nat64::is_unambiguously_configured(
        "3fff:6700:3::a9fe:a9fe".parse().unwrap()
    ));
    assert!(is_always_blocked_ip(
        "3fff:6700:3::a9fe:a9fe".parse().unwrap()
    ));

    // 5. A shorter overlapping transition guard must still fail closed even when
    // an operator configured a longer nested prefix that extracts a public IPv4.
    let configured_nested: Nat64Prefix = "3fff:6900:a00:500::/96".parse().unwrap();
    let discovered_broad: Nat64Prefix = "3fff:6900::/32".parse().unwrap();
    let masked_conflict: Ipv6Addr = "3fff:6900:a00:500::6810:84e5".parse().unwrap();
    nat64::register_network_prefix(configured_nested);
    nat64::replace_discovered_prefixes(vec![discovered_broad]);
    assert!(!nat64::is_unambiguously_configured(masked_conflict));
    nat64::mark_discovery_unverified();
    assert!(!nat64::is_unambiguously_configured(masked_conflict));
    assert_eq!(nat64::classify(masked_conflict), Classification::Unverified);
    assert!(is_always_blocked_ip(IpAddr::V6(masked_conflict)));
    assert!(is_internal_ip(IpAddr::V6(masked_conflict)));

    // The built-in prefix alone cannot authorize fallback. An operator can
    // explicitly configure it, subject to the same IPv4 destination checks.
    let public = "64:ff9b::808:808".parse().unwrap();
    let metadata = "64:ff9b::a9fe:a9fe".parse().unwrap();
    assert_eq!(nat64::classify(public), Classification::Unverified);
    assert!(!nat64::register_network_prefix(nat64::WELL_KNOWN_PREFIX));
    assert!(nat64::is_unambiguously_configured(public));
    assert_eq!(
        nat64::classify(public),
        Classification::Translated(Ipv4Addr::new(8, 8, 8, 8))
    );
    assert!(!is_always_blocked_ip(IpAddr::V6(public)));
    assert!(is_always_blocked_ip(IpAddr::V6(metadata)));
}
