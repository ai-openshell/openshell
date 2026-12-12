// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Runtime-owned policy DNS listeners for combined Linux supervisors.

#[cfg(test)]
use openshell_sandbox_backend::test_support as rpc_test;

use crate::policy_dns::resolver::{MAX_DNS_MESSAGE_BYTES, is_usable_resolver_ip};
use crate::policy_dns::store::{ResolvedEndpointStore, StoreConfig, SyntheticPools};
use crate::policy_dns::{POLICY_LOCAL_ADDRESS, PolicyDnsService, SocketTrustedResolver, wire};
use crate::policy_engine::PolicyEngine;
use futures::{FutureExt as _, StreamExt as _, stream::FuturesUnordered};
use miette::{IntoDiagnostic, Result};
use openshell_core::net::nat64::Nat64Prefix;
use openshell_core::net::set_tcp_nodelay_best_effort;
use openshell_isolation_interface::contract::{
    DnsTransport, MEDIATED_DNS_RELAY_TIMEOUT, MediationTiming, PendingDnsQuery,
};
use openshell_ocsf::{ConfigStateChangeBuilder, SeverityId, StateId, StatusId};
use openshell_sandbox_backend::NetworkMediationSource;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

const IPV4_POOL_PREFIX: u8 = 23;
const IPV6_POOL_PREFIX: u8 = 119;
const IPV4_EPOCH_WINDOWS: u64 = 1 << (IPV4_POOL_PREFIX - 15);
const MAX_MAPPINGS: usize = 1024;
const MAX_CONCURRENT_UDP_QUERIES: usize = 64;
const MEDIATION_ACCEPT_WINDOW: usize = 32;
const MEDIATION_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(100);
const MEDIATION_MAX_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

async fn accept_mediated_dns(source: Arc<NetworkMediationSource>) -> PendingDnsQuery {
    let mut delay = MEDIATION_RETRY_DELAY;
    loop {
        match source.accept_dns().await {
            Ok(query) => return query,
            Err(error) => {
                tracing::warn!(%error, "mediated DNS accept failed; retrying");
                tokio::time::sleep(delay).await;
                delay = delay.saturating_mul(2).min(MEDIATION_MAX_RETRY_DELAY);
            }
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone)]
enum TestResolverOverride {
    Single(SocketAddr),
    Servers {
        servers: Vec<SocketAddr>,
        exchange_timeout: std::time::Duration,
        lookup_timeout: std::time::Duration,
    },
    ResolvConf {
        path: std::path::PathBuf,
        exchange_timeout: std::time::Duration,
        lookup_timeout: Option<std::time::Duration>,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct PolicyDnsRuntimeConfig {
    pub(crate) ipv4_cidr: ipnet::Ipv4Net,
    pub(crate) ipv6_cidr: ipnet::Ipv6Net,
    pools: SyntheticPools,
    ipv6_egress: bool,
    nat64_prefixes: Vec<Nat64Prefix>,
    sync_process_nat64: bool,
    relay_timeout: std::time::Duration,
    delivery_reserve: std::time::Duration,
    #[cfg(test)]
    trusted_resolver: Option<TestResolverOverride>,
}

/// Reserve inside [`MEDIATED_DNS_RELAY_TIMEOUT`] for inbound relay transport
/// (sandbox to supervisor) and outbound response delivery (supervisor to
/// sandbox, including ownership check and UDP/TCP socket write).
pub(crate) const MEDIATED_DNS_DELIVERY_RESERVE: std::time::Duration =
    std::time::Duration::from_secs(2);

impl PolicyDnsRuntimeConfig {
    pub(crate) fn for_epoch(epoch: u64) -> Result<Self> {
        let ipv4_parent: ipnet::Ipv4Net = "198.18.0.0/15".parse().unwrap();
        let ipv4_window = epoch % IPV4_EPOCH_WINDOWS;
        let ipv4_start = u32::from(ipv4_parent.network())
            + u32::try_from(ipv4_window * (1 << (32 - IPV4_POOL_PREFIX))).unwrap();
        let ipv4_cidr = ipnet::Ipv4Net::new(Ipv4Addr::from(ipv4_start), IPV4_POOL_PREFIX)
            .map_err(|error| miette::miette!(error.to_string()))?;

        let ipv6_parent: ipnet::Ipv6Net = "fd23:6f70:656e::/48".parse().unwrap();
        let ipv6_window = u128::from(epoch);
        let ipv6_start =
            u128::from(ipv6_parent.network()) + (ipv6_window << (128 - IPV6_POOL_PREFIX));
        let ipv6_cidr = ipnet::Ipv6Net::new(Ipv6Addr::from(ipv6_start), IPV6_POOL_PREFIX)
            .map_err(|error| miette::miette!(error.to_string()))?;

        // Keep the sandbox-local API address out of the external mapping pool.
        let ipv4_pool_start = if ipv4_cidr.contains(&POLICY_LOCAL_ADDRESS) {
            Ipv4Addr::from(u32::from(POLICY_LOCAL_ADDRESS) + 1)
        } else {
            ipv4_cidr.network()
        };
        let pools = SyntheticPools::new(
            ipv4_pool_start..=ipv4_cidr.broadcast(),
            ipv6_cidr.network()..=ipv6_cidr.broadcast(),
        )
        .map_err(|error| miette::miette!(error.to_string()))?;
        Ok(Self {
            ipv4_cidr,
            ipv6_cidr,
            pools,
            ipv6_egress: false,
            nat64_prefixes: Vec::new(),
            sync_process_nat64: false,
            relay_timeout: MEDIATED_DNS_RELAY_TIMEOUT,
            delivery_reserve: MEDIATED_DNS_DELIVERY_RESERVE,
            #[cfg(test)]
            trusted_resolver: None,
        })
    }

    /// Answer AAAA queries from the synthetic IPv6 pool instead of returning
    /// NOERROR/NODATA.
    #[must_use]
    pub(crate) fn with_ipv6_egress(mut self, enabled: bool) -> Self {
        self.ipv6_egress = enabled;
        self
    }

    /// Attach operator-configured NAT64 prefixes (`--nat64-prefix`) to preserve
    /// across upstream switches and honor when automatic discovery fails.
    #[must_use]
    pub(crate) fn with_nat64_prefixes(mut self, prefixes: Vec<Nat64Prefix>) -> Self {
        self.nat64_prefixes = prefixes;
        self
    }

    /// Mirror discovered NAT64 prefixes into the process-wide `openshell-core`
    /// registry for the active supervisor process.
    #[must_use]
    pub(crate) fn with_process_nat64_sync(mut self, enabled: bool) -> Self {
        self.sync_process_nat64 = enabled;
        self
    }

    /// Use `server` instead of the resolver chosen by [`trusted_resolver`].
    #[cfg(test)]
    pub(crate) fn with_trusted_resolver(mut self, server: SocketAddr) -> Self {
        self.trusted_resolver = Some(TestResolverOverride::Single(server));
        self
    }

    /// Track a test `resolv.conf` file with socket addresses and a custom exchange timeout.
    #[cfg(test)]
    pub(crate) fn with_test_resolv_conf(
        mut self,
        path: std::path::PathBuf,
        exchange_timeout: std::time::Duration,
    ) -> Self {
        self.trusted_resolver = Some(TestResolverOverride::ResolvConf {
            path,
            exchange_timeout,
            lookup_timeout: None,
        });
        self
    }

    /// Track a test `resolv.conf` file with explicit exchange and lookup timeouts.
    #[cfg(test)]
    pub(crate) fn with_test_resolv_conf_timeouts(
        mut self,
        path: std::path::PathBuf,
        exchange_timeout: std::time::Duration,
        lookup_timeout: std::time::Duration,
    ) -> Self {
        self.trusted_resolver = Some(TestResolverOverride::ResolvConf {
            path,
            exchange_timeout,
            lookup_timeout: Some(lookup_timeout),
        });
        self
    }

    /// Use an explicit upstream server list with custom exchange and lookup timeouts.
    #[cfg(test)]
    pub(crate) fn with_test_servers(
        mut self,
        servers: Vec<SocketAddr>,
        exchange_timeout: std::time::Duration,
        lookup_timeout: std::time::Duration,
    ) -> Self {
        self.trusted_resolver = Some(TestResolverOverride::Servers {
            servers,
            exchange_timeout,
            lookup_timeout,
        });
        self
    }

    /// Override the mediated relay timeout and transport/delivery reserve in tests.
    #[cfg(test)]
    pub(crate) fn with_test_relay_budget(
        mut self,
        relay_timeout: std::time::Duration,
        delivery_reserve: std::time::Duration,
    ) -> Self {
        self.relay_timeout = relay_timeout;
        self.delivery_reserve = delivery_reserve;
        self
    }

    fn into_parts(
        self,
    ) -> Result<(
        SocketTrustedResolver,
        SyntheticPools,
        bool,
        std::time::Duration,
        std::time::Duration,
    )> {
        let resolver = {
            #[cfg(test)]
            {
                match self.trusted_resolver {
                    Some(TestResolverOverride::Single(server)) => {
                        Ok(SocketTrustedResolver::new(server))
                    }
                    Some(TestResolverOverride::Servers {
                        servers,
                        exchange_timeout,
                        lookup_timeout,
                    }) => Ok(SocketTrustedResolver::with_servers_and_timeouts(
                        servers,
                        exchange_timeout,
                        lookup_timeout,
                    )),
                    Some(TestResolverOverride::ResolvConf {
                        path,
                        exchange_timeout,
                        lookup_timeout: Some(lookup_timeout),
                    }) => SocketTrustedResolver::from_resolv_conf_with_socket_addrs_and_timeouts(
                        path,
                        exchange_timeout,
                        lookup_timeout,
                    ),
                    Some(TestResolverOverride::ResolvConf {
                        path,
                        exchange_timeout,
                        lookup_timeout: None,
                    }) => SocketTrustedResolver::from_resolv_conf_with_socket_addrs(
                        path,
                        exchange_timeout,
                    ),
                    None => trusted_resolver(),
                }
            }
            #[cfg(not(test))]
            {
                trusted_resolver()
            }
        }?
        .with_nat64_prefixes(self.nat64_prefixes)
        .with_process_nat64_sync(self.sync_process_nat64);
        Ok((
            resolver,
            self.pools,
            self.ipv6_egress,
            self.relay_timeout,
            self.delivery_reserve,
        ))
    }
}

fn mediated_lookup_deadline(
    lookup_timeout: std::time::Duration,
    relay_timeout: std::time::Duration,
    delivery_reserve: std::time::Duration,
    timing: &MediationTiming,
) -> tokio::time::Instant {
    // Account for elapsed sandbox queueing, supervisor wait, observed relay
    // round-trip transport latency, and outbound response delivery headroom so
    // replies and SERVFAIL reach the sandbox before the relay times out.
    let transport_and_delivery = delivery_reserve.max(
        timing
            .relay_transport_rtt
            .saturating_add(delivery_reserve / 2),
    );
    let elapsed = timing
        .sandbox_notification_to_queue
        .saturating_add(timing.sandbox_queue_wait)
        .saturating_add(timing.supervisor_received_at.elapsed());
    let relay_remaining = relay_timeout
        .saturating_sub(transport_and_delivery)
        .saturating_sub(elapsed);
    let lookup_remaining = lookup_timeout
        .saturating_sub(elapsed)
        .saturating_sub(timing.relay_transport_rtt);
    let remaining = relay_remaining.min(lookup_remaining);
    tokio::time::Instant::now() + remaining
}

pub(crate) struct PolicyDnsRuntime {
    pub(crate) service: Arc<PolicyDnsService>,
    tasks: Vec<JoinHandle<()>>,
}

impl PolicyDnsRuntime {
    /// Start policy DNS over an isolation-backend exchange source. No UDP or
    /// TCP listener is bound in the supervisor namespace.
    pub(crate) fn start_mediated(
        policy: PolicyEngine,
        source: Arc<NetworkMediationSource>,
        trusted_host_gateway: Option<IpAddr>,
        config: PolicyDnsRuntimeConfig,
        mut engine_ready: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Self> {
        let (resolver, pools, ipv6_egress, relay_timeout, delivery_reserve) =
            config.into_parts()?;
        let upstream_servers = resolver
            .servers_snapshot()
            .into_iter()
            .map(|server| server.to_string())
            .collect::<Vec<_>>();
        let store = Arc::new(ResolvedEndpointStore::new(
            StoreConfig::new(pools, MAX_MAPPINGS)
                .map_err(|error| miette::miette!(error.to_string()))?,
        ));
        let service = Arc::new(PolicyDnsService::new(
            policy,
            resolver,
            store.clone(),
            trusted_host_gateway,
        ));
        let dns_service = service.clone();
        let task = tokio::spawn(async move {
            if engine_ready.wait_for(|ready| *ready).await.is_err() {
                return;
            }
            let mut accepts = FuturesUnordered::new();
            for _ in 0..MEDIATION_ACCEPT_WINDOW {
                let source = source.clone();
                accepts.push(accept_mediated_dns(source).boxed());
            }
            loop {
                let Some(query) = accepts.next().await else {
                    return;
                };
                let source = source.clone();
                accepts.push(accept_mediated_dns(source).boxed());
                let service = dns_service.clone();
                tokio::spawn(async move {
                    let timing = query.timing.clone();
                    let lookup_deadline = mediated_lookup_deadline(
                        service.lookup_timeout(),
                        relay_timeout,
                        delivery_reserve,
                        &timing,
                    );
                    let response = match query.transport {
                        DnsTransport::Udp => tokio::time::timeout_at(
                            lookup_deadline,
                            wire::handle_udp_query_with_deadline(
                                &service,
                                &query.message,
                                ipv6_egress,
                                Some(lookup_deadline),
                            ),
                        )
                        .await
                        .unwrap_or_else(|_| wire::servfail_udp_response(&query.message)),
                        DnsTransport::Tcp => tokio::time::timeout_at(
                            lookup_deadline,
                            wire::handle_tcp_query_with_deadline(
                                &service,
                                &query.message,
                                ipv6_egress,
                                Some(lookup_deadline),
                            ),
                        )
                        .await
                        .unwrap_or_else(|_| wire::servfail_tcp_response(&query.message)),
                    }
                    .map_err(|error| {
                        openshell_isolation_interface::contract::BackendError::Process(format!(
                            "policy DNS response failed: {error}"
                        ))
                    });
                    if query.response.send(response).is_err() {
                        tracing::warn!("sandbox DNS response channel closed before delivery");
                    }
                    tracing::debug!(
                        target: "openshell::dns_timing",
                        notification_to_queue_us = timing
                            .sandbox_notification_to_queue
                            .as_micros(),
                        queue_wait_us = timing.sandbox_queue_wait.as_micros(),
                        relay_transport_rtt_us = timing.relay_transport_rtt.as_micros(),
                        supervisor_processing_us = timing
                            .supervisor_received_at
                            .elapsed()
                            .as_micros(),
                        "mediated DNS query timing"
                    );
                });
            }
        });
        let expiry_store = store;
        let expiry_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                interval.tick().await;
                let _ = expiry_store.expire(std::time::Instant::now());
            }
        });
        crate::telemetry::egress_emit!(
            ConfigStateChangeBuilder::new(openshell_ocsf::ctx::ctx())
                .severity(SeverityId::Informational)
                .status(StatusId::Success)
                .state(StateId::Enabled, "ready")
                .unmapped("ipv6_egress", ipv6_egress)
                .unmapped("upstream_servers", serde_json::json!(upstream_servers))
                .message(format!(
                    "Policy DNS connected to isolation boundary (IPv6 egress {}, upstream {})",
                    if ipv6_egress { "enabled" } else { "disabled" },
                    upstream_servers.join(", "),
                ))
                .build()
        );
        Ok(Self {
            service,
            tasks: vec![task, expiry_task],
        })
    }

    pub(crate) fn start(
        policy: PolicyEngine,
        udp: tokio::net::UdpSocket,
        tcp: tokio::net::TcpListener,
        trusted_host_gateway: Option<IpAddr>,
        config: PolicyDnsRuntimeConfig,
        engine_ready: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Self> {
        let (resolver, pools, ipv6_egress, _, _) = config.into_parts()?;
        let upstream_servers = resolver
            .servers_snapshot()
            .into_iter()
            .map(|server| server.to_string())
            .collect::<Vec<_>>();
        let store = Arc::new(ResolvedEndpointStore::new(
            StoreConfig::new(pools, MAX_MAPPINGS)
                .map_err(|error| miette::miette!(error.to_string()))?,
        ));
        let service = Arc::new(PolicyDnsService::new(
            policy,
            resolver,
            store.clone(),
            trusted_host_gateway,
        ));
        let address = udp.local_addr().into_diagnostic()?;

        let udp_service = service.clone();
        let udp = Arc::new(udp);
        let udp_concurrency = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_UDP_QUERIES));
        let mut udp_engine_ready = engine_ready.clone();
        let udp_task = tokio::spawn(async move {
            if udp_engine_ready.wait_for(|ready| *ready).await.is_err() {
                return;
            }
            let mut request = vec![0_u8; MAX_DNS_MESSAGE_BYTES + 1];
            loop {
                let Ok(permit) = udp_concurrency.clone().acquire_owned().await else {
                    break;
                };
                let Ok((length, peer)) = udp.recv_from(&mut request).await else {
                    break;
                };
                let request = request[..length].to_vec();
                let service = udp_service.clone();
                let udp = udp.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    // Without IPv6 egress, AAAA receives NOERROR/NODATA so
                    // dual-stack clients fall back to the usable IPv4 path.
                    if let Ok(response) =
                        wire::handle_udp_query_with_ipv6(&service, &request, ipv6_egress).await
                    {
                        let _ = udp.send_to(&response, peer).await;
                    }
                });
            }
        });

        let mut tcp_engine_ready = engine_ready;
        let tcp_service = service.clone();
        let tcp_task = tokio::spawn(async move {
            if tcp_engine_ready.wait_for(|ready| *ready).await.is_err() {
                return;
            }
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    break;
                };
                set_tcp_nodelay_best_effort(&stream);
                let service = tcp_service.clone();
                tokio::spawn(async move {
                    // DNS-over-TCP connections may carry multiple sequential
                    // length-prefixed messages. libc commonly reuses one
                    // connection for A and AAAA during getaddrinfo().
                    while let Ok(wire_length) = stream.read_u16().await {
                        let length = usize::from(wire_length);
                        if length > MAX_DNS_MESSAGE_BYTES {
                            return;
                        }
                        let mut frame = Vec::with_capacity(length + 2);
                        frame.extend_from_slice(&wire_length.to_be_bytes());
                        frame.resize(length + 2, 0);
                        if stream.read_exact(&mut frame[2..]).await.is_err() {
                            return;
                        }
                        let Ok(response) =
                            wire::handle_tcp_query_with_ipv6(&service, &frame, ipv6_egress).await
                        else {
                            return;
                        };
                        if stream.write_all(&response).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let expiry_store = store;
        let expiry_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                interval.tick().await;
                let _ = expiry_store.expire(std::time::Instant::now());
            }
        });

        crate::telemetry::egress_emit!(
            ConfigStateChangeBuilder::new(openshell_ocsf::ctx::ctx())
                .severity(SeverityId::Informational)
                .status(StatusId::Success)
                .state(StateId::Enabled, "ready")
                .unmapped("ipv6_egress", ipv6_egress)
                .unmapped("upstream_servers", serde_json::json!(upstream_servers))
                .message(format!(
                    "Policy DNS listening on {address} (upstream {})",
                    upstream_servers.join(", "),
                ))
                .build()
        );
        Ok(Self {
            service,
            tasks: vec![udp_task, tcp_task, expiry_task],
        })
    }
}

impl Drop for PolicyDnsRuntime {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The resolver policy DNS queries upstream. An explicit launcher setting wins;
/// otherwise `/etc/resolv.conf` is tracked dynamically so host DNS changes take
/// effect without restarting the supervisor.
pub(crate) fn trusted_resolver() -> Result<SocketTrustedResolver> {
    resolve_trusted_resolver(
        std::env::var_os(openshell_core::sandbox_env::TRUSTED_DNS_SERVER),
        trusted_resolver_from_resolv_conf,
    )
}

/// An explicit setting never falls back: a malformed value is an error. That
/// includes a variable that is set but empty, so a launcher that exports an empty
/// `OPENSHELL_TRUSTED_DNS_SERVER` stops the supervisor instead of silently using a
/// different resolver; unset the variable to get the `/etc/resolv.conf` behaviour.
fn resolve_trusted_resolver(
    explicit: Option<std::ffi::OsString>,
    fallback: impl FnOnce() -> Result<SocketTrustedResolver>,
) -> Result<SocketTrustedResolver> {
    let Some(value) = explicit else {
        return fallback();
    };
    let value = value.into_string().map_err(|_| {
        miette::miette!(
            "{} is not valid UTF-8",
            openshell_core::sandbox_env::TRUSTED_DNS_SERVER
        )
    })?;
    Ok(SocketTrustedResolver::new(parse_trusted_resolver(&value)?))
}

fn parse_trusted_resolver(value: &str) -> Result<SocketAddr> {
    let value = value.trim();
    let address = value
        .parse::<SocketAddr>()
        .or_else(|_| value.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| {
            miette::miette!(
                "{} must be an IP address or IP:port, got {value:?}",
                openshell_core::sandbox_env::TRUSTED_DNS_SERVER
            )
        })?;
    // An IPv4 address written in IPv6 form (`::ffff:10.0.0.1`) is the IPv4 address it
    // stands for. Judge it, and return it, in that form: the resolver socket is made for
    // the returned address's family, and a mapped address would need a dual-stack socket.
    let address = match address.ip().to_canonical() {
        ip @ IpAddr::V4(_) => SocketAddr::new(ip, address.port()),
        IpAddr::V6(_) => address,
    };
    if !is_usable_resolver_ip(address.ip()) || address.port() == 0 {
        return Err(miette::miette!(
            "{} must name a usable resolver address (not unspecified, multicast or broadcast, and a non-zero port), got {value:?}",
            openshell_core::sandbox_env::TRUSTED_DNS_SERVER
        ));
    }
    Ok(address)
}

pub(crate) fn trusted_resolver_from_resolv_conf() -> Result<SocketTrustedResolver> {
    SocketTrustedResolver::from_resolv_conf("/etc/resolv.conf")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_resolver_accepts_an_ip_or_an_ip_and_port() {
        for (value, expected) in [
            ("10.0.0.1", "10.0.0.1:53"),
            (" 10.0.0.1 ", "10.0.0.1:53"),
            ("10.0.0.1:5353", "10.0.0.1:5353"),
            ("::1", "[::1]:53"),
            ("[::1]:5353", "[::1]:5353"),
            ("127.0.0.1", "127.0.0.1:53"),
        ] {
            assert_eq!(
                parse_trusted_resolver(value).unwrap().to_string(),
                expected,
                "input {value:?}"
            );
        }
    }

    #[test]
    fn explicit_resolver_rejects_names_unspecified_addresses_and_port_zero() {
        for value in [
            "",
            "example.com",
            "example.com:53",
            "0.0.0.0",
            "::",
            "[::]:53",
            "::ffff:0.0.0.0",
            "10.0.0.1:0",
            "10.0.0.1:99999",
            "10.0.0.1 10.0.0.2",
            // Addresses that can never be a DNS server.
            "224.0.0.1",
            "ff02::1",
            "[ff02::1]:53",
            "255.255.255.255",
            // A bracketed address needs its port, and a bare scoped address is not an IP.
            "[::1]",
            "fe80::1%5",
        ] {
            assert!(
                parse_trusted_resolver(value).is_err(),
                "input {value:?} must be rejected"
            );
        }
    }

    #[test]
    fn an_ipv4_address_in_ipv6_form_is_used_as_the_ipv4_address() {
        // The resolver socket is bound for the address family of the returned address,
        // and a mapped address would need a dual-stack socket (Windows sockets are
        // IPv6-only by default), so the IPv4 form is what is returned.
        for (value, expected) in [
            ("::ffff:10.0.0.1", "10.0.0.1:53"),
            ("[::ffff:10.0.0.1]:5353", "10.0.0.1:5353"),
            // Not mapped, so unchanged.
            ("::1", "[::1]:53"),
            ("[2001:db8::1]:53", "[2001:db8::1]:53"),
        ] {
            assert_eq!(
                parse_trusted_resolver(value).unwrap().to_string(),
                expected,
                "input {value:?}"
            );
        }
    }

    #[test]
    fn a_link_local_resolver_is_accepted_only_with_its_scope_and_port() {
        // The standard library accepts a scope id inside the bracketed form only.
        let scoped = parse_trusted_resolver("[fe80::1%5]:53").unwrap();
        assert_eq!(scoped.port(), 53);
        assert!(scoped.ip().is_ipv6());
        assert!(parse_trusted_resolver("fe80::1%5").is_err());
    }

    #[test]
    fn explicit_resolver_trims_tabs_and_newlines() {
        assert_eq!(
            parse_trusted_resolver("\t10.0.0.1\n").unwrap().to_string(),
            "10.0.0.1:53"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_resolver_that_is_not_utf8_fails_closed_without_falling_back() {
        use std::os::unix::ffi::OsStringExt;
        let error =
            resolve_trusted_resolver(Some(std::ffi::OsString::from_vec(vec![0xff, 0xfe])), || {
                panic!("a malformed explicit resolver must not fall back to resolv.conf")
            })
            .unwrap_err();
        assert!(error.to_string().contains("UTF-8"), "{error}");
    }

    #[test]
    fn an_empty_explicit_resolver_fails_closed_without_falling_back() {
        resolve_trusted_resolver(Some("".into()), || {
            panic!("an empty explicit resolver must not fall back to resolv.conf")
        })
        .unwrap_err();
    }

    #[test]
    fn an_explicit_resolver_overrides_resolv_conf() {
        let resolved = resolve_trusted_resolver(Some("10.1.2.3".into()), || {
            panic!("resolv.conf must not be read when a resolver is set")
        })
        .unwrap();
        assert_eq!(
            resolved.servers_snapshot(),
            vec!["10.1.2.3:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn without_an_explicit_resolver_resolv_conf_is_used() {
        let expected: SocketAddr = "192.0.2.9:53".parse().unwrap();
        let resolved =
            resolve_trusted_resolver(None, || Ok(SocketTrustedResolver::new(expected))).unwrap();
        assert_eq!(resolved.servers_snapshot(), vec![expected]);
    }

    #[test]
    fn an_invalid_explicit_resolver_fails_closed_without_falling_back() {
        let error = resolve_trusted_resolver(Some("not-an-address".into()), || {
            panic!("an invalid explicit resolver must not fall back to resolv.conf")
        })
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(openshell_core::sandbox_env::TRUSTED_DNS_SERVER)
        );
    }

    #[tokio::test]
    async fn mediated_dns_accept_retries_errors_with_backoff() {
        use openshell_isolation_interface::contract::{
            BackendError, MediationTiming, ResolveError,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct RecoveringSource(AtomicUsize);

        #[async_trait::async_trait]
        impl rpc_test::NetworkMediationSource for RecoveringSource {
            async fn accept_tcp(
                &self,
            ) -> std::result::Result<
                openshell_isolation_interface::contract::PendingTcpOpen,
                BackendError,
            > {
                Err(BackendError::Unavailable(
                    "TCP not used by this test".into(),
                ))
            }

            async fn accept_dns(&self) -> std::result::Result<PendingDnsQuery, BackendError> {
                if self.0.fetch_add(1, Ordering::AcqRel) < 2 {
                    return Err(BackendError::Unavailable("injected disconnect".into()));
                }
                let (response, _) = tokio::sync::oneshot::channel();
                Ok(PendingDnsQuery {
                    message: b"recovered query".to_vec(),
                    transport: DnsTransport::Udp,
                    binary_identity: Err(ResolveError::Failed("unknown sender".into())),
                    timing: MediationTiming::default(),
                    response,
                })
            }
        }

        let source = Arc::new(RecoveringSource(AtomicUsize::new(0)));
        let start = tokio::time::Instant::now();
        let query = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            accept_mediated_dns(rpc_test::network(source.clone())),
        )
        .await
        .expect("RPC DNS source did not recover");
        assert_eq!(query.message, b"recovered query");
        // The RPC mediation stream may prefetch additional bounded queries.
        assert!(source.0.load(Ordering::Acquire) >= 3);
        assert!(start.elapsed() >= MEDIATION_RETRY_DELAY * 3);
        // The same source remains usable when the accept window replenishes.
        assert_eq!(
            accept_mediated_dns(rpc_test::network(source)).await.message,
            b"recovered query"
        );
    }

    #[test]
    fn production_pool_is_disjoint_from_workload_veth() {
        let workload: ipnet::IpNet = "10.200.0.0/24".parse().unwrap();
        let config = PolicyDnsRuntimeConfig::for_epoch(42).unwrap();
        for address in [
            IpAddr::V4(config.ipv4_cidr.network()),
            IpAddr::V4(config.ipv4_cidr.broadcast()),
        ] {
            assert!(!workload.contains(&address));
        }
    }

    #[test]
    fn adjacent_boot_epochs_use_disjoint_capture_ranges() {
        let first = PolicyDnsRuntimeConfig::for_epoch(1).unwrap();
        let second = PolicyDnsRuntimeConfig::for_epoch(2).unwrap();
        assert_ne!(first.ipv4_cidr, second.ipv4_cidr);
        assert_ne!(first.ipv6_cidr, second.ipv6_cidr);
        let parent: ipnet::Ipv4Net = "198.18.0.0/15".parse().unwrap();
        for address in [first.ipv4_cidr.network(), second.ipv4_cidr.broadcast()] {
            assert!(parent.contains(&address));
        }
    }

    #[test]
    fn runtime_config_keeps_ipv6_egress_disabled_by_default() {
        let config = PolicyDnsRuntimeConfig::for_epoch(3).unwrap();
        assert!(!config.ipv6_egress);
        assert!(config.with_ipv6_egress(true).ipv6_egress);
    }

    #[test]
    fn production_pools_and_store_capacity_expand_together() {
        let config = PolicyDnsRuntimeConfig::for_epoch(7).unwrap();
        let ipv4_capacity = 1_usize << (32 - config.ipv4_cidr.prefix_len());
        let ipv6_capacity = 1_usize << (128 - config.ipv6_cidr.prefix_len());
        assert_eq!(ipv4_capacity, 512);
        assert_eq!(ipv6_capacity, 512);
        assert_eq!(MAX_MAPPINGS, ipv4_capacity + ipv6_capacity);
    }

    #[tokio::test]
    async fn live_runtime_picks_up_resolv_conf_change_and_logs_upstreams() {
        use crate::opa::OpaEngine;
        use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{Name, RData, Record, RecordType};
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tracing_subscriber::layer::SubscriberExt as _;

        struct OcsfCapture(Arc<Mutex<Vec<openshell_ocsf::OcsfEvent>>>);

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for OcsfCapture {
            fn on_event(
                &self,
                _: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if let Some(event) = openshell_ocsf::tracing_layers::clone_current_event() {
                    self.0.lock().unwrap().push(event);
                }
            }
        }

        const CHILD: &str = "OPENSHELL_TEST_POLICY_DNS_UPSTREAM_CHILD";
        // Tracing callsite interest is process-wide; isolate OCSF capture in a
        // child test process running only this test.
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "policy_dns::runtime::tests::live_runtime_picks_up_resolv_conf_change_and_logs_upstreams",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let captured = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(OcsfCapture(Arc::clone(&captured))),
        )
        .unwrap();

        let policy_yaml = r"
version: 1
network_policies:
  allow_test:
    name: allow_test
    endpoints:
      - host: db.example
        port: 443
      - host: api.example
        port: 443
filesystem_policy:
  include_workdir: false
  read_only: []
  read_write: []
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
";
        let engine = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), policy_yaml)
                .unwrap(),
        );

        let upstream_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = upstream_a.local_addr().unwrap();
        let a_active = Arc::new(AtomicBool::new(true));
        let a_active_task = Arc::clone(&a_active);
        let task_a = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = upstream_a.recv_from(&mut wire).await {
                if !a_active_task.load(Ordering::Acquire) {
                    continue;
                }
                let request = Message::from_vec(&wire[..length]).unwrap();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                response.add_answer(Record::from_rdata(
                    request.queries[0].name.clone(),
                    30,
                    RData::A(A::new(203, 0, 113, 10)),
                ));
                let _ = upstream_a.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        let upstream_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = upstream_b.local_addr().unwrap();
        let b_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let b_hits_task = Arc::clone(&b_hits);
        let task_b = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = upstream_b.recv_from(&mut wire).await {
                b_hits_task.fetch_add(1, Ordering::AcqRel);
                let request = Message::from_vec(&wire[..length]).unwrap();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                response.add_answer(Record::from_rdata(
                    request.queries[0].name.clone(),
                    30,
                    RData::A(A::new(203, 0, 113, 20)),
                ));
                let _ = upstream_b.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let resolv_path = dir.path().join("resolv.conf");
        std::fs::write(&resolv_path, format!("nameserver {addr_a}\n")).unwrap();

        let runtime_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime_addr = runtime_udp.local_addr().unwrap();
        let runtime_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_ready_tx, ready_rx) = tokio::sync::watch::channel(true);
        let runtime = PolicyDnsRuntime::start(
            PolicyEngine::from(engine),
            runtime_udp,
            runtime_tcp,
            None,
            PolicyDnsRuntimeConfig::for_epoch(11)
                .unwrap()
                .with_test_resolv_conf(resolv_path.clone(), std::time::Duration::from_millis(25)),
            ready_rx,
        )
        .unwrap();

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ask = |name: &str| {
            let client = &client;
            let name = name.to_string();
            async move {
                let mut query = Message::query();
                query.metadata.recursion_desired = true;
                query.queries.push(Query::query(
                    Name::from_ascii(&name).unwrap(),
                    RecordType::A,
                ));
                client
                    .send_to(&query.to_vec().unwrap(), runtime_addr)
                    .await
                    .unwrap();
                let mut buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
                let (len, _) = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    client.recv_from(&mut buf),
                )
                .await
                .expect("runtime must answer DNS query")
                .unwrap();
                Message::from_vec(&buf[..len]).unwrap()
            }
        };

        let first = ask("db.example.").await;
        assert_eq!(first.metadata.response_code, ResponseCode::NoError);
        let first_synth = match first.answers[0].data {
            RData::A(a) => IpAddr::V4(a.0),
            ref other => panic!("expected synthetic A answer, got {other:?}"),
        };
        let first_lookup = runtime
            .service
            .store()
            .lookup_intent(first_synth, 443, std::time::Instant::now())
            .unwrap();
        assert_eq!(
            first_lookup.record.pinned_addresses,
            vec!["203.0.113.10".parse::<IpAddr>().unwrap()]
        );

        // Simulate VPN cutover: old server stops answering and resolv.conf now
        // points to the new server, while the same PolicyDnsRuntime stays alive.
        a_active.store(false, Ordering::Release);
        std::fs::write(&resolv_path, format!("nameserver {addr_b}\n")).unwrap();

        let second = ask("api.example.").await;
        assert_eq!(second.metadata.response_code, ResponseCode::NoError);
        let second_synth = match second.answers[0].data {
            RData::A(a) => IpAddr::V4(a.0),
            ref other => panic!("expected synthetic A answer, got {other:?}"),
        };
        let second_lookup = runtime
            .service
            .store()
            .lookup_intent(second_synth, 443, std::time::Instant::now())
            .unwrap();
        assert_eq!(
            second_lookup.record.pinned_addresses,
            vec!["203.0.113.20".parse::<IpAddr>().unwrap()]
        );

        // Policy eligibility checks remain enforced after the upstream change:
        // an unapproved name gets an observation-only mapping without hitting upstream_b.
        let blocked = ask("blocked.example.").await;
        assert_eq!(blocked.metadata.response_code, ResponseCode::NoError);
        let blocked_synth = match blocked.answers[0].data {
            RData::A(a) => IpAddr::V4(a.0),
            ref other => panic!("expected synthetic observation A answer, got {other:?}"),
        };
        let blocked_lookup = runtime
            .service
            .store()
            .lookup_intent(blocked_synth, 443, std::time::Instant::now())
            .unwrap();
        assert!(blocked_lookup.record.is_observation());
        assert_eq!(blocked_lookup.record.pinned_addresses, Vec::<IpAddr>::new());
        assert_eq!(b_hits.load(Ordering::Acquire), 1);

        let events = captured.lock().unwrap().clone();
        let ready = events
            .iter()
            .find(|event| {
                serde_json::to_value(event)
                    .ok()
                    .and_then(|v| v["state"].as_str().map(str::to_string))
                    .as_deref()
                    == Some("ready")
            })
            .expect("startup ready event must be emitted");
        let ready_json = serde_json::to_value(ready).unwrap();
        openshell_ocsf_validate::validate_event(&ready_json)
            .expect("startup ready event must satisfy OCSF schema");
        assert_eq!(
            ready_json["unmapped"]["upstream_servers"],
            serde_json::json!([addr_a.to_string()])
        );
        assert!(
            ready.format_shorthand().contains(&addr_a.to_string()),
            "{}",
            ready.format_shorthand()
        );

        let updated = events
            .iter()
            .find(|event| {
                serde_json::to_value(event)
                    .ok()
                    .and_then(|v| v["state"].as_str().map(str::to_string))
                    .as_deref()
                    == Some("upstream_updated")
            })
            .expect("upstream change event must be emitted");
        let updated_json = serde_json::to_value(updated).unwrap();
        openshell_ocsf_validate::validate_event(&updated_json)
            .expect("upstream change event must satisfy OCSF schema");
        assert_eq!(
            updated_json["unmapped"]["previous_upstream_servers"],
            serde_json::json!([addr_a.to_string()])
        );
        assert_eq!(
            updated_json["unmapped"]["upstream_servers"],
            serde_json::json!([addr_b.to_string()])
        );

        drop(runtime);
        task_a.abort();
        task_b.abort();
    }

    struct ChannelMediationSource {
        dns: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<PendingDnsQuery>>,
    }

    #[async_trait::async_trait]
    impl rpc_test::NetworkMediationSource for ChannelMediationSource {
        async fn accept_tcp(
            &self,
        ) -> std::result::Result<
            openshell_isolation_interface::contract::PendingTcpOpen,
            openshell_isolation_interface::contract::BackendError,
        > {
            std::future::pending().await
        }

        async fn accept_dns(
            &self,
        ) -> std::result::Result<
            PendingDnsQuery,
            openshell_isolation_interface::contract::BackendError,
        > {
            self.dns.lock().await.recv().await.ok_or_else(|| {
                openshell_isolation_interface::contract::BackendError::Unavailable(
                    "test mediation source closed".to_string(),
                )
            })
        }
    }

    fn encode_dns_query(name: &str, record_type: hickory_proto::rr::RecordType) -> Vec<u8> {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        let mut message = Message::new(0x5252, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(
            hickory_proto::rr::Name::from_ascii(name).unwrap(),
            record_type,
        ));
        message.to_vec().unwrap()
    }

    async fn send_mediated_query(
        dns_tx: &tokio::sync::mpsc::UnboundedSender<PendingDnsQuery>,
        name: &str,
        record_type: hickory_proto::rr::RecordType,
        transport: DnsTransport,
        relay_deadline: std::time::Duration,
    ) -> hickory_proto::op::Message {
        send_mediated_query_with_timing(
            dns_tx,
            name,
            record_type,
            transport,
            MediationTiming::default(),
            relay_deadline,
        )
        .await
    }

    async fn send_mediated_query_with_timing(
        dns_tx: &tokio::sync::mpsc::UnboundedSender<PendingDnsQuery>,
        name: &str,
        record_type: hickory_proto::rr::RecordType,
        transport: DnsTransport,
        timing: MediationTiming,
        relay_deadline: std::time::Duration,
    ) -> hickory_proto::op::Message {
        use openshell_isolation_interface::contract::ResolveError as IdentityResolveError;

        let mut message = encode_dns_query(name, record_type);
        if transport == DnsTransport::Tcp {
            let len = u16::try_from(message.len()).unwrap().to_be_bytes();
            message.splice(0..0, len);
        }
        let (response, reply) = tokio::sync::oneshot::channel();
        dns_tx
            .send(PendingDnsQuery {
                message,
                transport,
                binary_identity: Err(IdentityResolveError::Failed("test".to_string())),
                timing,
                response,
            })
            .unwrap();
        let raw = tokio::time::timeout(relay_deadline, reply)
            .await
            .expect("mediated DNS reply must arrive before relay deadline")
            .unwrap()
            .unwrap();
        let payload = if transport == DnsTransport::Tcp {
            let declared = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
            assert_eq!(declared, raw.len() - 2);
            &raw[2..]
        } else {
            &raw
        };
        hickory_proto::op::Message::from_vec(payload).unwrap()
    }

    #[tokio::test]
    async fn mediated_relay_failover_and_servfail_finish_within_relay_deadline() {
        use crate::opa::OpaEngine;
        use hickory_proto::op::{Message, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{RData, Record, RecordType};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Keep the exact production ratio (exchange 2s : lookup 8s : relay 10s)
        // scaled down so the test exercises real UDP/TCP mediation quickly.
        let exchange_timeout = std::time::Duration::from_millis(300);
        let lookup_timeout = std::time::Duration::from_millis(1200);
        let relay_deadline = std::time::Duration::from_millis(1500);

        let policy_yaml = r"
version: 1
network_policies:
  allow_test:
    name: allow_test
    endpoints:
      - host: db.example
        port: 443
    binaries:
      - path: /usr/bin/curl
filesystem_policy:
  include_workdir: false
  read_only: []
  read_write: []
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
";
        let engine = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), policy_yaml)
                .unwrap(),
        );

        let silent_1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_1_addr = silent_1.local_addr().unwrap();
        let silent_2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_2_addr = silent_2.local_addr().unwrap();

        // Scenario 1: first two servers are silent, third answers only on retry.
        let retry_third = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let retry_third_addr = retry_third.local_addr().unwrap();
        let third_hits = Arc::new(AtomicUsize::new(0));
        let third_hits_task = Arc::clone(&third_hits);
        let third_task = tokio::spawn(async move {
            let mut buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((len, peer)) = retry_third.recv_from(&mut buf).await {
                let hit = third_hits_task.fetch_add(1, Ordering::AcqRel) + 1;
                if hit % 2 == 1 {
                    // Drop the first attempt of each query so the reply only
                    // succeeds on retry.
                    continue;
                }
                let request = Message::from_vec(&buf[..len]).unwrap();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                response.add_answer(Record::from_rdata(
                    request.queries[0].name.clone(),
                    30,
                    RData::A(A::new(203, 0, 113, 44)),
                ));
                let _ = retry_third.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        let (dns_tx, dns_rx) = tokio::sync::mpsc::unbounded_channel();
        let source = rpc_test::network(Arc::new(ChannelMediationSource {
            dns: tokio::sync::Mutex::new(dns_rx),
        }));
        let (_ready_tx, ready_rx) = tokio::sync::watch::channel(true);
        let runtime = PolicyDnsRuntime::start_mediated(
            PolicyEngine::from(engine.clone()),
            source,
            None,
            PolicyDnsRuntimeConfig::for_epoch(12)
                .unwrap()
                .with_test_servers(
                    vec![silent_1_addr, silent_2_addr, retry_third_addr],
                    exchange_timeout,
                    lookup_timeout,
                )
                .with_test_relay_budget(relay_deadline, std::time::Duration::from_millis(300)),
            ready_rx,
        )
        .unwrap();

        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            let reply = send_mediated_query(
                &dns_tx,
                "db.example.",
                RecordType::A,
                transport,
                relay_deadline,
            )
            .await;
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "third-server retry over {transport:?} must answer before relay deadline"
            );
            let synth = match reply.answers[0].data {
                RData::A(a) => IpAddr::V4(a.0),
                ref other => panic!("expected synthetic A record, got {other:?}"),
            };
            let lookup = runtime
                .service
                .store()
                .lookup_intent(synth, 443, std::time::Instant::now())
                .unwrap();
            assert_eq!(
                lookup.record.pinned_addresses,
                vec!["203.0.113.44".parse::<IpAddr>().unwrap()]
            );
        }
        drop(runtime);
        third_task.abort();

        // Scenario 2: all three upstreams are silent -> SERVFAIL reaches client before relay deadline.
        let silent_3 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_3_addr = silent_3.local_addr().unwrap();
        let (silent_sender, silent_receiver) = tokio::sync::mpsc::unbounded_channel();
        let source2 = rpc_test::network(Arc::new(ChannelMediationSource {
            dns: tokio::sync::Mutex::new(silent_receiver),
        }));
        let (_ready_tx2, ready_rx2) = tokio::sync::watch::channel(true);
        let runtime2 = PolicyDnsRuntime::start_mediated(
            PolicyEngine::from(engine),
            source2,
            None,
            PolicyDnsRuntimeConfig::for_epoch(13)
                .unwrap()
                .with_test_servers(
                    vec![silent_1_addr, silent_2_addr, silent_3_addr],
                    exchange_timeout,
                    lookup_timeout,
                )
                .with_test_relay_budget(relay_deadline, std::time::Duration::from_millis(300)),
            ready_rx2,
        )
        .unwrap();

        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            let reply = send_mediated_query(
                &silent_sender,
                "db.example.",
                RecordType::A,
                transport,
                relay_deadline,
            )
            .await;
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "three silent upstreams over {transport:?} must return SERVFAIL before relay deadline"
            );
            assert_eq!(reply.answers.len(), 0);
        }

        drop(runtime2);
        drop((silent_1, silent_2, silent_3));
    }

    #[tokio::test]
    async fn mediated_ipv6_dns64_enforces_ipv4_denials_across_reload_and_failover() {
        use crate::opa::OpaEngine;
        use hickory_proto::op::{Message, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::{A, AAAA};
        use hickory_proto::rr::{RData, Record, RecordType};
        use openshell_core::net::nat64::{self, Nat64Prefix};
        use std::sync::Mutex;

        struct Dns64Upstream {
            active: bool,
            prefix: Nat64Prefix,
            fail_discovery: bool,
        }

        fn embed_v4(prefix: Nat64Prefix, v4: Ipv4Addr) -> Ipv6Addr {
            let mut octets = prefix.net().network().octets();
            octets[12..16].copy_from_slice(&v4.octets());
            Ipv6Addr::from(octets)
        }

        async fn spawn_dns64(
            prefix: &str,
        ) -> (SocketAddr, Arc<Mutex<Dns64Upstream>>, JoinHandle<()>) {
            let state = Arc::new(Mutex::new(Dns64Upstream {
                active: true,
                prefix: prefix.parse().unwrap(),
                fail_discovery: false,
            }));
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            let task_state = Arc::clone(&state);
            let task = tokio::spawn(async move {
                let mut buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
                while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
                    let (active, prefix, fail_discovery) = {
                        let guard = task_state.lock().unwrap();
                        (guard.active, guard.prefix, guard.fail_discovery)
                    };
                    if !active {
                        continue;
                    }
                    let request = Message::from_vec(&buf[..len]).unwrap();
                    let query = request.queries[0].clone();
                    let name = query.name.to_ascii().to_ascii_lowercase();
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    if name == "ipv4only.arpa." && query.query_type == RecordType::AAAA {
                        if fail_discovery {
                            response.metadata.response_code = ResponseCode::ServFail;
                        } else {
                            response.add_answer(Record::from_rdata(
                                query.name.clone(),
                                60,
                                RData::AAAA(AAAA(embed_v4(prefix, Ipv4Addr::new(192, 0, 0, 170)))),
                            ));
                        }
                    } else if query.query_type == RecordType::AAAA {
                        let v4 = match name.as_str() {
                            "private.wild.example." => Some(Ipv4Addr::new(10, 0, 0, 5)),
                            "public.wild.example." => Some(Ipv4Addr::new(104, 16, 132, 229)),
                            _ => None,
                        };
                        if let Some(v4) = v4 {
                            response.add_answer(Record::from_rdata(
                                query.name.clone(),
                                30,
                                RData::AAAA(AAAA(embed_v4(prefix, v4))),
                            ));
                        }
                    } else if query.query_type == RecordType::A && name == "public.wild.example." {
                        response.add_answer(Record::from_rdata(
                            query.name.clone(),
                            30,
                            RData::A(A::new(104, 16, 132, 229)),
                        ));
                    }
                    let _ = udp.send_to(&response.to_vec().unwrap(), peer).await;
                }
            });
            (addr, state, task)
        }

        let policy_yaml = r"
version: 1
network_policies:
  dns64_mediated:
    name: dns64_mediated
    endpoints:
      - host: '*.wild.example'
        port: 443
        protocol: tcp
    binaries:
      - path: /usr/bin/curl
filesystem_policy:
  include_workdir: false
  read_only: []
  read_write: []
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
";
        let engine = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), policy_yaml)
                .unwrap(),
        );

        for probe in [
            "3fff:6410:11::a00:5",
            "3fff:6410:12::a00:5",
            "3fff:6410:13::a00:5",
            "3fff:6410:14::a00:5",
        ] {
            assert_eq!(nat64::embedded_ipv4(probe.parse().unwrap()), None);
        }

        let (addr_a, _state_a, task_a) = spawn_dns64("3fff:6410:11::/96").await;
        let (addr_b, state_b, task_b) = spawn_dns64("3fff:6410:12::/96").await;
        let (addr_c, _state_c, task_c) = spawn_dns64("3fff:6410:13::/96").await;
        let (addr_d, state_d, task_d) = spawn_dns64("3fff:6410:14::/96").await;
        state_d.lock().unwrap().fail_discovery = true;

        let dir = tempfile::tempdir().unwrap();
        let resolv_path = dir.path().join("resolv.conf");
        std::fs::write(&resolv_path, format!("nameserver {addr_a}\n")).unwrap();

        let (dns_tx, dns_rx) = tokio::sync::mpsc::unbounded_channel();
        let source = rpc_test::network(Arc::new(ChannelMediationSource {
            dns: tokio::sync::Mutex::new(dns_rx),
        }));
        let (_ready_tx, ready_rx) = tokio::sync::watch::channel(true);
        let runtime = PolicyDnsRuntime::start_mediated(
            PolicyEngine::from(engine),
            source,
            None,
            PolicyDnsRuntimeConfig::for_epoch(14)
                .unwrap()
                .with_ipv6_egress(true)
                .with_test_resolv_conf_timeouts(
                    resolv_path.clone(),
                    std::time::Duration::from_millis(50),
                    std::time::Duration::from_millis(500),
                ),
            ready_rx,
        )
        .unwrap();
        let deadline = std::time::Duration::from_secs(2);

        // Startup (server A), reload (server B), failover (server C).
        for (phase, expected_public) in [
            ("startup", "3fff:6410:11::6810:84e5"),
            ("reload", "3fff:6410:12::6810:84e5"),
            ("failover", "3fff:6410:13::6810:84e5"),
        ] {
            match phase {
                "reload" => {
                    std::fs::write(
                        &resolv_path,
                        format!("nameserver {addr_b}\nnameserver {addr_c}\n"),
                    )
                    .unwrap();
                }
                "failover" => {
                    state_b.lock().unwrap().active = false;
                }
                _ => {}
            }
            for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
                let denied = send_mediated_query(
                    &dns_tx,
                    "private.wild.example.",
                    RecordType::AAAA,
                    transport,
                    deadline,
                )
                .await;
                assert_eq!(
                    denied.metadata.response_code,
                    ResponseCode::ServFail,
                    "{phase}/{transport:?}: embedded RFC 1918 IPv4 must be denied on wildcard"
                );
                assert_eq!(denied.answers.len(), 0);

                let allowed = send_mediated_query(
                    &dns_tx,
                    "public.wild.example.",
                    RecordType::AAAA,
                    transport,
                    deadline,
                )
                .await;
                assert_eq!(
                    allowed.metadata.response_code,
                    ResponseCode::NoError,
                    "{phase}/{transport:?}: embedded public IPv4 must be allowed"
                );
                let synth = match allowed.answers[0].data {
                    RData::AAAA(aaaa) => IpAddr::V6(aaaa.0),
                    ref other => panic!("expected synthetic AAAA answer, got {other:?}"),
                };
                let lookup = runtime
                    .service
                    .store()
                    .lookup_intent(synth, 443, std::time::Instant::now())
                    .unwrap();
                assert_eq!(
                    lookup.record.pinned_addresses,
                    vec![expected_public.parse::<IpAddr>().unwrap()]
                );
            }
        }

        // Reload to server D whose NAT64 discovery fails: IPv6 fails closed while IPv4 continues.
        std::fs::write(&resolv_path, format!("nameserver {addr_d}\n")).unwrap();
        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            let v6_failed = send_mediated_query(
                &dns_tx,
                "public.wild.example.",
                RecordType::AAAA,
                transport,
                deadline,
            )
            .await;
            assert_eq!(
                v6_failed.metadata.response_code,
                ResponseCode::ServFail,
                "discovery failure over {transport:?} must fail closed for IPv6"
            );
            assert_eq!(v6_failed.answers.len(), 0);

            let v4_ok = send_mediated_query(
                &dns_tx,
                "public.wild.example.",
                RecordType::A,
                transport,
                deadline,
            )
            .await;
            assert_eq!(
                v4_ok.metadata.response_code,
                ResponseCode::NoError,
                "IPv4 must continue working over {transport:?} when IPv6 NAT64 discovery fails"
            );
            assert_eq!(v4_ok.answers.len(), 1);
        }

        drop(runtime);
        task_a.abort();
        task_b.abort();
        task_c.abort();
        task_d.abort();
    }

    #[tokio::test]
    async fn mediated_explicit_nat64_prefix_works_when_discovery_is_refused_over_udp_and_tcp() {
        use crate::opa::OpaEngine;
        use crate::proxy::destination::{AddressAuthorization, DestinationValidationPlan};
        use hickory_proto::op::{Message, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::AAAA;
        use hickory_proto::rr::{RData, Record, RecordType};

        let configured_prefix: Nat64Prefix = "3fff:6430:1::/96".parse().unwrap();
        let permitted_covered: Ipv6Addr = "3fff:6430:1::6810:84e5".parse().unwrap();
        let private_covered: Ipv6Addr = "3fff:6430:1::a00:5".parse().unwrap();
        let metadata_covered: Ipv6Addr = "3fff:6430:1::a9fe:a9fe".parse().unwrap();
        let uncovered_native: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        let uncovered_other_nsp: Ipv6Addr = "3fff:6430:99::6810:84e5".parse().unwrap();
        let uncovered_wkp: Ipv6Addr = "64:ff9b::6810:84e5".parse().unwrap();

        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = udp.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
                let request = Message::from_vec(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let name = query.name.to_ascii().to_ascii_lowercase();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if name == "ipv4only.arpa." && query.query_type == RecordType::AAAA {
                    response.metadata.response_code = ResponseCode::Refused;
                } else if query.query_type == RecordType::AAAA {
                    let addrs: &[Ipv6Addr] = match name.as_str() {
                        "permitted.wild.example." => &[permitted_covered],
                        "private.wild.example." | "private.allowed.example." => &[private_covered],
                        "metadata.example." => &[metadata_covered],
                        "uncovered.wild.example." => &[uncovered_native],
                        "other-nsp.wild.example." => &[uncovered_other_nsp],
                        "wkp.wild.example." => &[uncovered_wkp],
                        "mixed.wild.example." => &[uncovered_native, permitted_covered],
                        _ => &[],
                    };
                    for &ip in addrs {
                        response.add_answer(Record::from_rdata(
                            query.name.clone(),
                            30,
                            RData::AAAA(AAAA(ip)),
                        ));
                    }
                }
                let _ = udp.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        let policy_yaml = r"
version: 1
network_policies:
  explicit_nat64:
    name: explicit_nat64
    endpoints:
      - host: '*.wild.example'
        port: 443
        protocol: tcp
      - host: metadata.example
        port: 443
        protocol: tcp
      - host: private.allowed.example
        port: 443
        protocol: tcp
        allowed_ips: [10.0.0.0/8]
    binaries:
      - path: /usr/bin/curl
filesystem_policy:
  include_workdir: false
  read_only: []
  read_write: []
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
";
        let engine = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), policy_yaml)
                .unwrap(),
        );
        let (dns_tx, dns_rx) = tokio::sync::mpsc::unbounded_channel();
        let source = rpc_test::network(Arc::new(ChannelMediationSource {
            dns: tokio::sync::Mutex::new(dns_rx),
        }));
        let (_ready_tx, ready_rx) = tokio::sync::watch::channel(true);
        let runtime = PolicyDnsRuntime::start_mediated(
            PolicyEngine::from(engine),
            source,
            None,
            PolicyDnsRuntimeConfig::for_epoch(15)
                .unwrap()
                .with_ipv6_egress(true)
                .with_nat64_prefixes(vec![configured_prefix])
                .with_test_servers(
                    vec![upstream_addr],
                    std::time::Duration::from_millis(100),
                    std::time::Duration::from_millis(500),
                ),
            ready_rx,
        )
        .unwrap();

        let deadline = std::time::Duration::from_secs(2);
        let wildcard_plan = DestinationValidationPlan {
            address_authorization: AddressAuthorization::DefaultPublicOnly,
        };

        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            // 1. Permitted destination inside explicitly configured prefix gets a mapping
            // and passes live connection recheck even while ipv4only.arpa is refused.
            let permitted = send_mediated_query(
                &dns_tx,
                "permitted.wild.example.",
                RecordType::AAAA,
                transport,
                deadline,
            )
            .await;
            assert_eq!(
                permitted.metadata.response_code,
                ResponseCode::NoError,
                "{transport:?}: permitted destination inside explicit nat64_prefixes must get a mapping"
            );
            let synth = match permitted.answers[0].data {
                RData::AAAA(aaaa) => IpAddr::V6(aaaa.0),
                ref other => panic!("expected synthetic AAAA, got {other:?}"),
            };
            let pinned = runtime
                .service
                .lookup_for_pin(synth, 443)
                .await
                .expect("live mapping lookup must succeed")
                .pinned_plan(&wildcard_plan)
                .expect("permitted destination covered by explicit prefix must pass recheck");
            assert_eq!(
                pinned.address_authorization,
                AddressAuthorization::PinnedResolved(vec![IpAddr::V6(permitted_covered)])
            );

            // 2. Allowed private destination inside configured prefix is permitted by allowed_ips.
            let allowed_private = send_mediated_query(
                &dns_tx,
                "private.allowed.example.",
                RecordType::AAAA,
                transport,
                deadline,
            )
            .await;
            assert_eq!(
                allowed_private.metadata.response_code,
                ResponseCode::NoError,
                "{transport:?}: allowed_ips private destination inside explicit prefix must succeed"
            );

            // 3. Denied destinations inside configured prefix (private on wildcard, always-blocked metadata)
            // are rejected through normal destination filtering.
            for denied_host in ["private.wild.example.", "metadata.example."] {
                let denied = send_mediated_query(
                    &dns_tx,
                    denied_host,
                    RecordType::AAAA,
                    transport,
                    deadline,
                )
                .await;
                assert_eq!(
                    denied.metadata.response_code,
                    ResponseCode::ServFail,
                    "{transport:?}: {denied_host} must be rejected under explicit nat64_prefixes"
                );
                assert_eq!(denied.answers.len(), 0);
            }

            // 4. Addresses outside trusted coverage fail closed when discovery is refused.
            for uncovered_host in [
                "uncovered.wild.example.",
                "other-nsp.wild.example.",
                "wkp.wild.example.",
            ] {
                let failed = send_mediated_query(
                    &dns_tx,
                    uncovered_host,
                    RecordType::AAAA,
                    transport,
                    deadline,
                )
                .await;
                assert_eq!(
                    failed.metadata.response_code,
                    ResponseCode::ServFail,
                    "{transport:?}: {uncovered_host} outside explicit coverage must fail closed"
                );
                assert_eq!(failed.answers.len(), 0);
            }

            // 5. Mixed answer retains only the permitted address inside configured coverage.
            let mixed = send_mediated_query(
                &dns_tx,
                "mixed.wild.example.",
                RecordType::AAAA,
                transport,
                deadline,
            )
            .await;
            assert_eq!(mixed.metadata.response_code, ResponseCode::NoError);
            let mixed_synth = match mixed.answers[0].data {
                RData::AAAA(aaaa) => IpAddr::V6(aaaa.0),
                ref other => panic!("expected synthetic AAAA, got {other:?}"),
            };
            let mixed_lookup = runtime
                .service
                .store()
                .lookup_intent(mixed_synth, 443, std::time::Instant::now())
                .unwrap();
            assert_eq!(
                mixed_lookup.record.pinned_addresses,
                vec![IpAddr::V6(permitted_covered)]
            );
        }

        drop(runtime);
        upstream_task.abort();
    }

    #[test]
    fn mediated_lookup_deadline_deducts_sandbox_supervisor_transport_and_delivery() {
        let lookup_timeout = std::time::Duration::from_millis(1000);
        let relay_timeout = std::time::Duration::from_millis(1400);
        let delivery_reserve = std::time::Duration::from_millis(400);
        let timing = MediationTiming {
            sandbox_notification_to_queue: std::time::Duration::from_millis(150),
            sandbox_queue_wait: std::time::Duration::from_millis(450),
            relay_transport_rtt: std::time::Duration::ZERO,
            supervisor_received_at: std::time::Instant::now()
                .checked_sub(std::time::Duration::from_millis(200))
                .unwrap(),
        };
        let deadline =
            mediated_lookup_deadline(lookup_timeout, relay_timeout, delivery_reserve, &timing);
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            remaining <= std::time::Duration::from_millis(210),
            "remaining budget should deduct all mediation delays, got {remaining:?}"
        );
        assert!(
            remaining >= std::time::Duration::from_millis(120),
            "remaining budget should preserve ~200ms headroom, got {remaining:?}"
        );

        // Even when lookup_timeout equals or exceeds relay_timeout, the relay
        // transport and delivery reserve stays protected inside relay_timeout.
        let oversized_lookup = std::time::Duration::from_secs(12);
        let with_rtt = MediationTiming {
            sandbox_notification_to_queue: std::time::Duration::from_millis(50),
            sandbox_queue_wait: std::time::Duration::from_millis(100),
            relay_transport_rtt: std::time::Duration::from_millis(500),
            supervisor_received_at: std::time::Instant::now(),
        };
        // transport_and_delivery = max(400ms, 500ms + 200ms) = 700ms;
        // relay_remaining = 1400ms - 700ms - 150ms = 550ms.
        let rtt_deadline =
            mediated_lookup_deadline(oversized_lookup, relay_timeout, delivery_reserve, &with_rtt);
        let rtt_remaining = rtt_deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            rtt_remaining <= std::time::Duration::from_millis(560),
            "relay transport RTT and delivery reserve must cap lookup budget, got {rtt_remaining:?}"
        );
        assert!(
            rtt_remaining >= std::time::Duration::from_millis(450),
            "relay transport RTT should leave ~550ms for lookup, got {rtt_remaining:?}"
        );

        let exhausted = MediationTiming {
            sandbox_notification_to_queue: std::time::Duration::from_millis(400),
            sandbox_queue_wait: std::time::Duration::from_millis(500),
            relay_transport_rtt: std::time::Duration::from_millis(200),
            supervisor_received_at: std::time::Instant::now()
                .checked_sub(std::time::Duration::from_millis(200))
                .unwrap(),
        };
        let exhausted_deadline =
            mediated_lookup_deadline(lookup_timeout, relay_timeout, delivery_reserve, &exhausted);
        assert!(
            exhausted_deadline <= tokio::time::Instant::now() + std::time::Duration::from_millis(5),
            "exhausted mediation timing must clamp remaining lookup budget to zero"
        );
    }

    #[tokio::test]
    async fn mediated_lookup_budget_accounts_for_elapsed_mediation_timing() {
        use crate::opa::OpaEngine;
        use hickory_proto::op::{Message, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{RData, Record, RecordType};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        let exchange_timeout = Duration::from_millis(600);
        let lookup_timeout = Duration::from_millis(2400);
        // Pre-elapsed mediation time leaves 800ms of the 2400ms lookup budget,
        // while keeping a wide scheduling margin strictly below lookup_timeout.
        let elapsed_notification = Duration::from_millis(200);
        let elapsed_queue_wait = Duration::from_millis(1400);
        let remaining_window = Duration::from_millis(1800);

        let policy_yaml = r"
version: 1
network_policies:
  timing_test:
    name: timing_test
    endpoints:
      - host: db.example
        port: 443
    binaries:
      - path: /usr/bin/curl
filesystem_policy:
  include_workdir: false
  read_only: []
  read_write: []
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
";
        let engine = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), policy_yaml)
                .unwrap(),
        );

        let silent_1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_1_addr = silent_1.local_addr().unwrap();
        let silent_2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_2_addr = silent_2.local_addr().unwrap();

        let retry_third = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let retry_third_addr = retry_third.local_addr().unwrap();
        let third_hits = Arc::new(AtomicUsize::new(0));
        let third_hits_task = Arc::clone(&third_hits);
        let third_task = tokio::spawn(async move {
            let mut buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((len, peer)) = retry_third.recv_from(&mut buf).await {
                let hit = third_hits_task.fetch_add(1, Ordering::AcqRel) + 1;
                if hit % 2 == 1 {
                    continue;
                }
                let request = Message::from_vec(&buf[..len]).unwrap();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                response.add_answer(Record::from_rdata(
                    request.queries[0].name.clone(),
                    30,
                    RData::A(A::new(198, 51, 100, 77)),
                ));
                let _ = retry_third.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        // 1. Pre-elapsed timing still reaches third-server retry within remaining budget.
        let (dns_tx, dns_rx) = tokio::sync::mpsc::unbounded_channel();
        let source = rpc_test::network(Arc::new(ChannelMediationSource {
            dns: tokio::sync::Mutex::new(dns_rx),
        }));
        let (_ready_tx, ready_rx) = tokio::sync::watch::channel(true);
        let runtime = PolicyDnsRuntime::start_mediated(
            PolicyEngine::from(engine.clone()),
            source,
            None,
            PolicyDnsRuntimeConfig::for_epoch(16)
                .unwrap()
                .with_test_servers(
                    vec![silent_1_addr, silent_2_addr, retry_third_addr],
                    exchange_timeout,
                    lookup_timeout,
                ),
            ready_rx,
        )
        .unwrap();

        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            let timing = MediationTiming {
                sandbox_notification_to_queue: elapsed_notification,
                sandbox_queue_wait: elapsed_queue_wait,
                relay_transport_rtt: Duration::ZERO,
                supervisor_received_at: Instant::now(),
            };
            let started = Instant::now();
            let reply = send_mediated_query_with_timing(
                &dns_tx,
                "db.example.",
                RecordType::A,
                transport,
                timing,
                remaining_window,
            )
            .await;
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "{transport:?}: third-server retry must complete inside remaining mediation budget"
            );
            assert!(
                started.elapsed() < remaining_window,
                "{transport:?}: lookup ignored elapsed mediation time: {:?}",
                started.elapsed()
            );
        }
        drop(runtime);
        third_task.abort();

        // 2. Three silent servers with pre-elapsed timing return SERVFAIL within remaining budget,
        // and an exhausted budget fails immediately without hitting any upstream.
        let silent_3 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_3_addr = silent_3.local_addr().unwrap();
        let silent_hits = Arc::new(AtomicUsize::new(0));
        let silent_hits_task = Arc::clone(&silent_hits);
        let silent_counter_task = tokio::spawn(async move {
            let mut buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while silent_3.recv_from(&mut buf).await.is_ok() {
                silent_hits_task.fetch_add(1, Ordering::AcqRel);
            }
        });

        let (silent_tx, silent_rx) = tokio::sync::mpsc::unbounded_channel();
        let source2 = rpc_test::network(Arc::new(ChannelMediationSource {
            dns: tokio::sync::Mutex::new(silent_rx),
        }));
        let (_ready_tx2, ready_rx2) = tokio::sync::watch::channel(true);
        let runtime2 = PolicyDnsRuntime::start_mediated(
            PolicyEngine::from(engine),
            source2,
            None,
            PolicyDnsRuntimeConfig::for_epoch(17)
                .unwrap()
                .with_test_servers(
                    vec![silent_3_addr, silent_1_addr, silent_2_addr],
                    exchange_timeout,
                    lookup_timeout,
                ),
            ready_rx2,
        )
        .unwrap();

        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            let timing = MediationTiming {
                sandbox_notification_to_queue: elapsed_notification,
                sandbox_queue_wait: elapsed_queue_wait,
                relay_transport_rtt: Duration::ZERO,
                supervisor_received_at: Instant::now(),
            };
            let started = Instant::now();
            let reply = send_mediated_query_with_timing(
                &silent_tx,
                "db.example.",
                RecordType::A,
                transport,
                timing,
                remaining_window,
            )
            .await;
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
            assert!(
                started.elapsed() < remaining_window,
                "{transport:?}: silent failover ignored elapsed mediation time: {:?}",
                started.elapsed()
            );
        }

        // Exhausted budget must return SERVFAIL immediately with zero upstream attempts.
        let hits_before_exhausted = silent_hits.load(Ordering::Acquire);
        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            let exhausted = MediationTiming {
                sandbox_notification_to_queue: Duration::from_millis(200),
                sandbox_queue_wait: lookup_timeout,
                relay_transport_rtt: Duration::ZERO,
                supervisor_received_at: Instant::now(),
            };
            let started = Instant::now();
            let reply = send_mediated_query_with_timing(
                &silent_tx,
                "db.example.",
                RecordType::A,
                transport,
                exhausted,
                Duration::from_millis(1000),
            )
            .await;
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
            assert!(
                started.elapsed() < Duration::from_millis(800),
                "{transport:?}: exhausted mediation budget should fail immediately, took {:?}",
                started.elapsed()
            );
        }
        assert_eq!(
            silent_hits.load(Ordering::Acquire),
            hits_before_exhausted,
            "exhausted mediation budget must not send upstream DNS queries"
        );

        drop(runtime2);
        silent_counter_task.abort();
        drop((silent_1, silent_2));
    }

    #[tokio::test]
    async fn mediated_relay_budget_accounts_for_transport_rtt_and_response_delivery() {
        use crate::opa::OpaEngine;
        use hickory_proto::op::{Message, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{Name, RData, Record, RecordType};
        use std::time::{Duration, Instant};

        let policy_yaml = r"
network_policies:
  database:
    name: database
    endpoints:
      - { host: db.example, port: 5432, protocol: tcp }
    binaries: [{ path: /usr/bin/dig }]
filesystem_policy: { include_workdir: true, read_only: [], read_write: [] }
landlock: { compatibility: best_effort }
process: { run_as_user: sandbox, run_as_group: sandbox }
";
        let engine = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), policy_yaml)
                .unwrap(),
        );

        let silent_1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_1_addr = silent_1.local_addr().unwrap();
        let silent_2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_2_addr = silent_2.local_addr().unwrap();
        let silent_3 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_3_addr = silent_3.local_addr().unwrap();

        let retry_third = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let retry_third_addr = retry_third.local_addr().unwrap();
        let third_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let third_attempts_task = Arc::clone(&third_attempts);
        let third_task = tokio::spawn(async move {
            let mut buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((len, peer)) = retry_third.recv_from(&mut buf).await {
                let attempt = third_attempts_task.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                // Drop the first attempt on the third server so only its retry
                // (6th overall attempt) answers.
                if attempt == 0 {
                    continue;
                }
                let req = Message::from_vec(&buf[..len]).unwrap();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.queries = req.queries.clone();
                resp.add_answer(Record::from_rdata(
                    Name::from_ascii("db.example.").unwrap(),
                    60,
                    RData::A(A(Ipv4Addr::new(8, 8, 8, 8))),
                ));
                let _ = retry_third.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        // Simulate a 1200ms end-to-end relay window with a 250ms transport RTT
        // (125ms request flight + 125ms response return) and an oversized
        // exchange_timeout (450ms * 6 = 2700ms > 1200ms) like production's
        // 2s/10s ratio so retries must share the bounded lookup deadline.
        let relay_timeout = Duration::from_millis(1200);
        let delivery_reserve = Duration::from_millis(250);
        let one_way_delay = Duration::from_millis(125);
        let observed_rtt = Duration::from_millis(250);
        let exchange_timeout = Duration::from_millis(450);

        let (dns_tx, dns_rx) = tokio::sync::mpsc::unbounded_channel();
        let source = rpc_test::network(Arc::new(ChannelMediationSource {
            dns: tokio::sync::Mutex::new(dns_rx),
        }));
        let (_ready_tx, ready_rx) = tokio::sync::watch::channel(true);
        let runtime = PolicyDnsRuntime::start_mediated(
            PolicyEngine::from(Arc::clone(&engine)),
            source,
            None,
            PolicyDnsRuntimeConfig::for_epoch(18)
                .unwrap()
                .with_test_servers(
                    vec![silent_1_addr, silent_2_addr, retry_third_addr],
                    exchange_timeout,
                    relay_timeout,
                )
                .with_test_relay_budget(relay_timeout, delivery_reserve),
            ready_rx,
        )
        .unwrap();

        // 1. [silent_1, silent_2, retry_third]: third server answers only on
        // retry (6th overall attempt); client must receive NoError strictly
        // inside relay_timeout even after request+response transport delays.
        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            third_attempts.store(0, std::sync::atomic::Ordering::Release);
            let client_started = Instant::now();
            tokio::time::sleep(one_way_delay).await;
            let timing = MediationTiming {
                sandbox_notification_to_queue: Duration::from_millis(20),
                sandbox_queue_wait: Duration::from_millis(30),
                relay_transport_rtt: observed_rtt,
                supervisor_received_at: Instant::now(),
            };
            let reply = send_mediated_query_with_timing(
                &dns_tx,
                "db.example.",
                RecordType::A,
                transport,
                timing,
                relay_timeout,
            )
            .await;
            tokio::time::sleep(one_way_delay).await;
            assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
            assert_eq!(
                third_attempts.load(std::sync::atomic::Ordering::Acquire),
                2,
                "{transport:?}: third server must answer on its retry after dropping the first attempt"
            );
            assert!(
                client_started.elapsed() < relay_timeout,
                "{transport:?}: delayed relay reply exceeded relay_timeout ({relay_timeout:?}): {:?}",
                client_started.elapsed()
            );
        }
        drop(runtime);
        third_task.abort();

        // 2. [silent_1, silent_2, silent_3]: client must receive SERVFAIL strictly
        // inside relay_timeout even with delayed request+response transport.
        let (silent_tx, silent_rx) = tokio::sync::mpsc::unbounded_channel();
        let source2 = rpc_test::network(Arc::new(ChannelMediationSource {
            dns: tokio::sync::Mutex::new(silent_rx),
        }));
        let (_ready_tx2, ready_rx2) = tokio::sync::watch::channel(true);
        let runtime2 = PolicyDnsRuntime::start_mediated(
            PolicyEngine::from(engine),
            source2,
            None,
            PolicyDnsRuntimeConfig::for_epoch(19)
                .unwrap()
                .with_test_servers(
                    vec![silent_1_addr, silent_2_addr, silent_3_addr],
                    Duration::from_millis(450),
                    relay_timeout,
                )
                .with_test_relay_budget(relay_timeout, delivery_reserve),
            ready_rx2,
        )
        .unwrap();

        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            let client_started = Instant::now();
            tokio::time::sleep(one_way_delay).await;
            let timing = MediationTiming {
                sandbox_notification_to_queue: Duration::from_millis(20),
                sandbox_queue_wait: Duration::from_millis(30),
                relay_transport_rtt: observed_rtt,
                supervisor_received_at: Instant::now(),
            };
            let reply = send_mediated_query_with_timing(
                &silent_tx,
                "db.example.",
                RecordType::A,
                transport,
                timing,
                relay_timeout,
            )
            .await;
            tokio::time::sleep(one_way_delay).await;
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
            assert!(
                client_started.elapsed() < relay_timeout,
                "{transport:?}: delayed relay SERVFAIL exceeded relay_timeout ({relay_timeout:?}): {:?}",
                client_started.elapsed()
            );
        }

        drop(runtime2);
        drop((silent_1, silent_2, silent_3));
    }

    #[tokio::test]
    async fn mediated_lookup_timeout_enforces_hard_deadline_and_preserves_delivery_reserve() {
        use crate::opa::OpaEngine;
        use hickory_proto::op::ResponseCode;
        use hickory_proto::rr::RecordType;
        use std::time::{Duration, Instant};

        // Configure a relay budget with a large delivery_reserve (600ms out of
        // 1000ms) and an oversized resolver lookup_timeout (5s). Even with a
        // silent upstream, the mediated handler must cut off at lookup_deadline
        // (~400ms) and deliver a valid SERVFAIL for both UDP and TCP while the
        // delivery reserve remains intact.
        let relay_timeout = Duration::from_millis(1000);
        let delivery_reserve = Duration::from_millis(600);
        let oversized_lookup = Duration::from_secs(5);
        let exchange_timeout = Duration::from_secs(2);

        let policy_yaml = r"
version: 1
network_policies:
  hard_deadline_test:
    name: hard_deadline_test
    endpoints:
      - host: db.example
        port: 443
    binaries:
      - path: /usr/bin/curl
filesystem_policy:
  include_workdir: false
  read_only: []
  read_write: []
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
";
        let engine = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), policy_yaml)
                .unwrap(),
        );
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();

        let (dns_tx, dns_rx) = tokio::sync::mpsc::unbounded_channel();
        let source = rpc_test::network(Arc::new(ChannelMediationSource {
            dns: tokio::sync::Mutex::new(dns_rx),
        }));
        let (_ready_tx, ready_rx) = tokio::sync::watch::channel(true);
        let runtime = PolicyDnsRuntime::start_mediated(
            PolicyEngine::from(engine),
            source,
            None,
            PolicyDnsRuntimeConfig::for_epoch(20)
                .unwrap()
                .with_test_servers(vec![silent_addr], exchange_timeout, oversized_lookup)
                .with_test_relay_budget(relay_timeout, delivery_reserve),
            ready_rx,
        )
        .unwrap();

        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            let started = Instant::now();
            let timing = MediationTiming {
                sandbox_notification_to_queue: Duration::from_millis(20),
                sandbox_queue_wait: Duration::from_millis(30),
                relay_transport_rtt: Duration::from_millis(50),
                supervisor_received_at: Instant::now(),
            };
            let reply = send_mediated_query_with_timing(
                &dns_tx,
                "db.example.",
                RecordType::A,
                transport,
                timing,
                relay_timeout,
            )
            .await;
            let elapsed = started.elapsed();
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
            assert!(
                elapsed <= Duration::from_millis(650),
                "{transport:?}: mediated query must return SERVFAIL near lookup_deadline (~350ms) leaving delivery_reserve intact, took {elapsed:?}"
            );
        }

        // Already-exhausted timing must immediately yield SERVFAIL without
        // waiting on upstream exchanges.
        for transport in [DnsTransport::Udp, DnsTransport::Tcp] {
            let started = Instant::now();
            let exhausted = MediationTiming {
                sandbox_notification_to_queue: Duration::from_millis(200),
                sandbox_queue_wait: Duration::from_millis(300),
                relay_transport_rtt: Duration::from_millis(100),
                supervisor_received_at: Instant::now(),
            };
            let reply = send_mediated_query_with_timing(
                &dns_tx,
                "db.example.",
                RecordType::A,
                transport,
                exhausted,
                relay_timeout,
            )
            .await;
            let elapsed = started.elapsed();
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
            assert!(
                elapsed <= Duration::from_millis(200),
                "{transport:?}: exhausted mediation timing must immediately emit SERVFAIL, took {elapsed:?}"
            );
        }

        drop(runtime);
        drop(silent);
    }
}
