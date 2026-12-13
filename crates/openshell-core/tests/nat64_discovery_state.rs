// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Integration test for replaceable NAT64 discovery state transitions.
//! Kept in its own test binary so `mark_discovery_unverified` cannot race with
//! parallel `openshell-core` unit tests.

use ipnet::IpNet;
use openshell_core::net::nat64::{self, Classification, Nat64Prefix};
use openshell_core::net::{allowed_net_contains, is_always_blocked_ip, is_internal_ip};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn discovered_prefixes_replace_fail_closed_when_unverified_and_recover() {
    let configured: Nat64Prefix = "3fff:6700:1::/96".parse().unwrap();
    let nested: Nat64Prefix = "3fff:65:a00:500::/96".parse().unwrap();
    let broad: Nat64Prefix = "3fff:65::/32".parse().unwrap();
    let native_v6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
    let nested_addr: Ipv6Addr = "3fff:65:a00:500::6810:84e5".parse().unwrap();
    let configured_public: Ipv6Addr = "3fff:6700:1::6810:84e5".parse().unwrap();
    let configured_private: Ipv6Addr = "3fff:6700:1::a00:5".parse().unwrap();
    let configured_metadata: Ipv6Addr = "3fff:6700:1::a9fe:a9fe".parse().unwrap();
    let allow_v6: IpNet = "2001:4860:4860::/48".parse().unwrap();
    let allow_v4: IpNet = "10.0.0.0/8".parse().unwrap();

    nat64::register_network_prefix(configured);
    nat64::replace_discovered_prefixes(vec![nested]);
    assert_eq!(
        nat64::embedded_ipv4(nested_addr),
        Some(Ipv4Addr::new(104, 16, 132, 229))
    );

    // Replacing discovered prefixes drops retired entries while preserving configured ones.
    nat64::replace_discovered_prefixes(vec![broad]);
    assert_eq!(
        nat64::embedded_ipv4(nested_addr),
        Some(Ipv4Addr::new(10, 0, 5, 0))
    );
    assert_eq!(
        nat64::embedded_ipv4(configured_private),
        Some(Ipv4Addr::new(10, 0, 0, 5))
    );

    // Unverified discovery fails closed for unconfigured IPv6 while keeping configured prefixes and IPv4.
    nat64::mark_discovery_unverified();
    assert!(nat64::is_discovery_unverified());
    for unconfigured in [native_v6, nested_addr] {
        assert_eq!(nat64::classify(unconfigured), Classification::Unverified);
        assert!(is_always_blocked_ip(IpAddr::V6(unconfigured)));
        assert!(is_internal_ip(IpAddr::V6(unconfigured)));
    }
    assert!(!allowed_net_contains(&allow_v6, IpAddr::V6(native_v6)));
    assert!(!is_internal_ip(IpAddr::V6(configured_public)));
    assert!(is_internal_ip(IpAddr::V6(configured_private)));
    assert!(allowed_net_contains(
        &allow_v4,
        IpAddr::V6(configured_private)
    ));
    assert!(is_always_blocked_ip(IpAddr::V6(configured_metadata)));
    assert!(!is_internal_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

    // Publishing a verified replacement restores verified classification.
    let replacement: Nat64Prefix = "3fff:6700:3::/96".parse().unwrap();
    nat64::replace_discovered_prefixes(vec![replacement]);
    assert!(!nat64::is_discovery_unverified());
    assert!(!is_internal_ip(IpAddr::V6(native_v6)));
    assert!(allowed_net_contains(&allow_v6, IpAddr::V6(native_v6)));
    assert!(is_always_blocked_ip(
        "3fff:6700:3::a9fe:a9fe".parse().unwrap()
    ));
}
