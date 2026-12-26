// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Runtime-owned policy DNS listeners for combined Linux supervisors.

#[cfg(test)]
use openshell_sandbox_backend::test_support as rpc_test;

use crate::policy_dns::GatewayPin;
use crate::policy_dns::resolver::{
    MAX_DNS_MESSAGE_BYTES, is_unscoped_link_local, is_usable_resolver_ip,
};
use crate::policy_dns::store::{ResolvedEndpointStore, StoreConfig, SyntheticPools};
use crate::policy_dns::{POLICY_LOCAL_ADDRESS, PolicyDnsService, SocketTrustedResolver, wire};
use crate::policy_engine::PolicyEngine;
use futures::{FutureExt as _, StreamExt as _, stream::FuturesUnordered};
use miette::{IntoDiagnostic, Result};
use openshell_core::net::set_tcp_nodelay_best_effort;
use openshell_isolation_interface::contract::{DnsTransport, MediationTiming, PendingDnsQuery};
use openshell_ocsf::{ConfigStateChangeBuilder, OcsfEvent, SeverityId, StateId, StatusId};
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

#[derive(Debug, Clone)]
pub(crate) struct PolicyDnsRuntimeConfig {
    pub(crate) ipv4_cidr: ipnet::Ipv4Net,
    pub(crate) ipv6_cidr: ipnet::Ipv6Net,
    mcp_door: crate::gateway_mcp_door::DoorSwitch,
    pools: SyntheticPools,
    ipv6_egress: bool,
    resolver: Option<SocketTrustedResolver>,
}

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
            mcp_door: crate::gateway_mcp_door::DoorSwitch::default(),
            pools,
            ipv6_egress: false,
            resolver: None,
        })
    }

    /// Answer `openshell.local` while the sandbox's door `switch` is on.
    #[must_use]
    pub(crate) fn with_mcp_door(mut self, switch: crate::gateway_mcp_door::DoorSwitch) -> Self {
        self.mcp_door = switch;
        self
    }

    /// Answer AAAA queries from the synthetic IPv6 pool instead of returning
    /// NOERROR/NODATA.
    #[must_use]
    pub(crate) fn with_ipv6_egress(mut self, enabled: bool) -> Self {
        self.ipv6_egress = enabled;
        self
    }

    /// Share the startup-probed trusted resolver so steady-state lookups reuse
    /// its cached NAT64 discovery without re-probing.
    #[must_use]
    pub(crate) fn with_resolver(mut self, resolver: Option<SocketTrustedResolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Use `server` instead of the resolver chosen by [`trusted_resolver`].
    #[cfg(test)]
    pub(crate) fn with_trusted_resolver(mut self, server: SocketAddr) -> Self {
        self.resolver = Some(SocketTrustedResolver::new(server));
        self
    }

    fn upstream(&self) -> Result<SocketTrustedResolver> {
        self.resolver.clone().map_or_else(trusted_resolver, Ok)
    }

    fn service(
        self,
        policy: PolicyEngine,
        resolver: SocketTrustedResolver,
        trusted_host_gateway: Option<GatewayPin>,
    ) -> Result<Arc<PolicyDnsService>> {
        let config = StoreConfig::new(self.pools, MAX_MAPPINGS)
            .map_err(|error| miette::miette!(error.to_string()))?;
        Ok(Arc::new(
            PolicyDnsService::new(
                policy,
                resolver,
                Arc::new(ResolvedEndpointStore::new(config)),
                trusted_host_gateway,
            )
            .with_mcp_door(self.mcp_door),
        ))
    }
}

impl PolicyDnsService {
    /// Explicit proxies also need fresh NAT64 verification. Without a DNS
    /// runtime, use the startup resolver without binding any DNS listeners.
    pub(crate) fn for_proxy(
        runtime_service: Option<Arc<Self>>,
        policy: &PolicyEngine,
        resolver: Option<SocketTrustedResolver>,
    ) -> Result<Option<Arc<Self>>> {
        if runtime_service.is_some() {
            return Ok(runtime_service);
        }
        resolver
            .map(|resolver| {
                PolicyDnsRuntimeConfig::for_epoch(0)?.service(policy.clone(), resolver, None)
            })
            .transpose()
    }
}

fn startup_ready_event(
    ipv6_egress: bool,
    upstream_servers: &[SocketAddr],
    message: impl FnOnce(&str) -> String,
) -> OcsfEvent {
    let servers = upstream_servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    ConfigStateChangeBuilder::new(openshell_ocsf::ctx::ctx())
        .severity(SeverityId::Informational)
        .status(StatusId::Success)
        .state(StateId::Enabled, "ready")
        .unmapped("ipv6_egress", ipv6_egress)
        .unmapped("upstream_servers", serde_json::json!(servers))
        .message(message(&servers.join(", ")))
        .build()
}

fn mediated_lookup_deadline(
    timing: &MediationTiming,
    lookup_timeout: std::time::Duration,
) -> tokio::time::Instant {
    let elapsed = timing
        .sandbox_notification_to_queue
        .saturating_add(timing.sandbox_queue_wait)
        .saturating_add(timing.supervisor_received_at.elapsed());
    tokio::time::Instant::now() + lookup_timeout.saturating_sub(elapsed)
}

async fn handle_mediated_query<R: crate::policy_dns::TrustedResolver>(
    service: &PolicyDnsService<R>,
    transport: DnsTransport,
    message: &[u8],
    ipv6_egress: bool,
    lookup_deadline: tokio::time::Instant,
) -> std::result::Result<Vec<u8>, openshell_isolation_interface::contract::BackendError> {
    let is_tcp = matches!(transport, DnsTransport::Tcp);
    let now = tokio::time::Instant::now();
    let headroom = (service.lookup_timeout() / 16).min(std::time::Duration::from_millis(50));
    let resolve_deadline = lookup_deadline
        .checked_sub(headroom)
        .filter(|deadline| *deadline > now)
        .unwrap_or(lookup_deadline);
    let result = tokio::time::timeout_at(lookup_deadline, async {
        if is_tcp {
            wire::handle_tcp_query_with_options(
                service,
                message,
                ipv6_egress,
                Some(resolve_deadline),
            )
            .await
        } else {
            wire::handle_udp_query_with_options(
                service,
                message,
                ipv6_egress,
                Some(resolve_deadline),
            )
            .await
        }
    })
    .await
    .unwrap_or_else(|_| wire::servfail_response(message, is_tcp));
    result.map_err(|error| {
        openshell_isolation_interface::contract::BackendError::Process(format!(
            "policy DNS response failed: {error}"
        ))
    })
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
        let resolver = config.upstream()?;
        let upstream_servers = resolver.servers_snapshot();
        let ipv6_egress = config.ipv6_egress;
        let service = config.service(
            policy,
            resolver,
            trusted_host_gateway.map(GatewayPin::Backend),
        )?;
        let store = service.store.clone();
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
                    let lookup_deadline =
                        mediated_lookup_deadline(&timing, service.lookup_timeout());
                    let response = handle_mediated_query(
                        &service,
                        query.transport,
                        &query.message,
                        ipv6_egress,
                        lookup_deadline,
                    )
                    .await;
                    if query.response.send(response).is_err() {
                        tracing::warn!("sandbox DNS response channel closed before delivery");
                    }
                    tracing::debug!(
                        target: "openshell::dns_timing",
                        notification_to_queue_us = timing
                            .sandbox_notification_to_queue
                            .as_micros(),
                        queue_wait_us = timing.sandbox_queue_wait.as_micros(),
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
        crate::telemetry::egress_emit!(startup_ready_event(
            ipv6_egress,
            &upstream_servers,
            |servers| format!(
                "Policy DNS connected to isolation boundary (IPv6 egress {}, upstream {servers})",
                if ipv6_egress { "enabled" } else { "disabled" },
            ),
        ));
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
        let resolver = config.upstream()?;
        let upstream_servers = resolver.servers_snapshot();
        let ipv6_egress = config.ipv6_egress;
        let service = config.service(
            policy,
            resolver,
            trusted_host_gateway.map(GatewayPin::Hosts),
        )?;
        let store = service.store.clone();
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

        crate::telemetry::egress_emit!(startup_ready_event(
            ipv6_egress,
            &upstream_servers,
            |servers| format!("Policy DNS listening on {address} (upstream {servers})"),
        ));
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
/// effect without restarting the supervisor. Link-local IPv6 resolvers need
/// an interface scope, which only the explicit setting can provide.
pub(crate) fn trusted_resolver() -> Result<SocketTrustedResolver> {
    static HOST: std::sync::Mutex<Option<SocketTrustedResolver>> = std::sync::Mutex::new(None);
    SocketTrustedResolver::for_host(&HOST, || {
        resolve_trusted_resolver(
            std::env::var_os(openshell_core::sandbox_env::TRUSTED_DNS_SERVER),
            || SocketTrustedResolver::from_resolv_conf("/etc/resolv.conf"),
        )
    })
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
    // A link-local IPv6 address only names a host relative to one network interface. With
    // scope id 0 it is ambiguous on a host with several interfaces, so policy DNS could
    // query a different resolver than the operator meant. Require an explicit scope.
    if is_unscoped_link_local(address) {
        return Err(miette::miette!(
            "{} is an IPv6 link-local address and needs an interface scope such as [fe80::1%5]:53, got {value:?}",
            openshell_core::sandbox_env::TRUSTED_DNS_SERVER
        ));
    }
    if !is_usable_resolver_ip(address.ip()) || address.port() == 0 {
        return Err(miette::miette!(
            "{} must name a usable resolver address (not unspecified, multicast or broadcast, and a non-zero port), got {value:?}",
            openshell_core::sandbox_env::TRUSTED_DNS_SERVER
        ));
    }
    Ok(address)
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
        // The scope is kept, not dropped or rewritten.
        match scoped {
            SocketAddr::V6(v6) => assert_eq!(v6.scope_id(), 5),
            SocketAddr::V4(_) => panic!("expected an IPv6 address"),
        }
    }

    #[test]
    fn a_link_local_resolver_without_a_scope_is_rejected() {
        for value in [
            "fe80::1",
            "[fe80::1]:53",
            "[fe80::1]:5353",
            "[fe80::1%0]:53",
            "febf::1",
        ] {
            let error = parse_trusted_resolver(value).unwrap_err().to_string();
            assert!(
                error.contains("interface scope"),
                "input {value:?}: {error}"
            );
        }
        // Controls: a scoped link-local, a global IPv6 and a unique-local address stay accepted.
        for (value, expected) in [
            ("[fe80::1%5]:53", "[fe80::1%5]:53"),
            ("[2001:db8::1]:53", "[2001:db8::1]:53"),
            ("fd00::1", "[fd00::1]:53"),
            ("::1", "[::1]:53"),
        ] {
            let parsed = parse_trusted_resolver(value)
                .unwrap_or_else(|error| panic!("input {value:?}: {error}"));
            assert_eq!(parsed.to_string(), expected, "input {value:?}");
        }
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

    #[test]
    fn startup_ready_event_records_upstream_servers_and_ipv6_egress() {
        let servers = [
            "192.0.2.1:53".parse::<SocketAddr>().unwrap(),
            "198.51.100.2:53".parse::<SocketAddr>().unwrap(),
        ];
        let event = startup_ready_event(true, &servers, |list| {
            format!("Policy DNS ready (upstream {list})")
        });
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["unmapped"]["ipv6_egress"], true);
        assert_eq!(
            json["unmapped"]["upstream_servers"],
            serde_json::json!(["192.0.2.1:53", "198.51.100.2:53"])
        );
    }

    #[test]
    fn mediated_lookup_deadline_deducts_prior_mediation_wait() {
        let timeout = std::time::Duration::from_secs(8);
        let timing = MediationTiming {
            sandbox_notification_to_queue: std::time::Duration::from_secs(2),
            sandbox_queue_wait: std::time::Duration::from_secs(3),
            supervisor_received_at: std::time::Instant::now(),
        };
        let deadline = mediated_lookup_deadline(&timing, timeout);
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            remaining <= std::time::Duration::from_secs(3)
                && remaining >= std::time::Duration::from_secs(2),
            "expected ~3s remaining budget, got {remaining:?}"
        );

        let exhausted = MediationTiming {
            sandbox_notification_to_queue: std::time::Duration::from_secs(5),
            sandbox_queue_wait: std::time::Duration::from_secs(5),
            supervisor_received_at: std::time::Instant::now(),
        };
        let exhausted_deadline = mediated_lookup_deadline(&exhausted, timeout);
        assert!(
            exhausted_deadline.saturating_duration_since(tokio::time::Instant::now())
                <= std::time::Duration::from_millis(50)
        );
    }

    #[tokio::test]
    async fn ipv6_gateway_alias_rechecks_failed_startup_discovery_before_publishing() {
        use crate::policy_dns::resolver::tests::{dns_response, spawn_mock_dns};
        use hickory_proto::op::{Message, Query, ResponseCode};
        use hickory_proto::rr::{Name, RData, RecordType, rdata::AAAA};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let _guard = crate::test_support::lock_nat64_test().await;
        let gateway: IpAddr = "fd00:10::5054:ff:fe12:3456".parse().unwrap();
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("host.openshell.internal.").unwrap(),
            RecordType::AAAA,
        ));
        let wire = query.to_vec().unwrap();

        for recovered in [false, true] {
            let ready = Arc::new(AtomicBool::new(false));
            let upstream = Arc::clone(&ready);
            let (server, hits, task) = spawn_mock_dns(move |request| {
                // The gateway is pinned by the backend. Only discovery may go upstream.
                assert_eq!(request.queries[0].name.to_ascii(), "ipv4only.arpa.");
                let code = if upstream.load(Ordering::Acquire) {
                    ResponseCode::NoError
                } else {
                    ResponseCode::ServFail
                };
                Some(dns_response(request, code, Vec::new()))
            })
            .await;
            let resolver = SocketTrustedResolver::new(server);
            assert!(resolver.discover_nat64().await.is_err());
            ready.store(recovered, Ordering::Release);
            let config = PolicyDnsRuntimeConfig::for_epoch(0).unwrap();
            let policy = PolicyEngine::from(Arc::new(
                crate::opa::OpaEngine::from_strings(
                    include_str!("../../data/sandbox-policy.rego"),
                    r"
network_policies:
  gateway:
    name: gateway
    endpoints:
      - { host: host.openshell.internal, port: 8080, protocol: tcp }
    binaries: [{ path: /usr/bin/python3 }]
",
                )
                .unwrap(),
            ));
            let store = Arc::new(ResolvedEndpointStore::new(
                StoreConfig::new(config.pools, MAX_MAPPINGS).unwrap(),
            ));
            let service =
                PolicyDnsService::new(policy, resolver, store, Some(GatewayPin::Backend(gateway)));
            let mut framed = u16::try_from(wire.len()).unwrap().to_be_bytes().to_vec();
            framed.extend_from_slice(&wire);
            let mut synthetic = None;
            for (transport, request, offset) in [
                (DnsTransport::Udp, &wire, 0),
                (DnsTransport::Tcp, &framed, 2),
            ] {
                let bytes = handle_mediated_query(
                    &service,
                    transport,
                    request,
                    true,
                    tokio::time::Instant::now() + Duration::from_secs(1),
                )
                .await
                .unwrap();
                if offset == 2 {
                    assert_eq!(
                        usize::from(u16::from_be_bytes([bytes[0], bytes[1]])),
                        bytes.len() - 2
                    );
                }
                let response = Message::from_vec(&bytes[offset..]).unwrap();
                assert_eq!(response.metadata.response_code, ResponseCode::NoError);
                let RData::AAAA(AAAA(address)) = response.answers[0].data else {
                    panic!("expected a synthetic IPv6 gateway address");
                };
                assert!(config.ipv6_cidr.contains(&address));
                assert_eq!(*synthetic.get_or_insert(address), address);
                let pinned = service.lookup_for_pin(address.into(), 8080).await.unwrap();
                assert_eq!(pinned.record.pinned_addresses, [gateway]);
                assert_eq!(pinned.record.nat64_epoch, Some(service.nat64_epoch()));
            }
            assert_eq!(
                openshell_core::net::nat64::is_discovery_unverified(),
                !recovered
            );
            assert_eq!(hits.load(Ordering::Acquire), 2);
            let address = IpAddr::V6(synthetic.unwrap());
            let stale = service.lookup_for_pin(address, 8080).await.unwrap();
            service.store().expire(stale.record.expires_at).unwrap();
            let refreshed = service.lookup_for_pin(address, 8080).await.unwrap();
            assert!(refreshed.record.mapping_generation > stale.record.mapping_generation);
            assert_eq!(refreshed.record.pinned_addresses, [gateway]);
            assert_eq!(refreshed.record.nat64_epoch, Some(service.nat64_epoch()));
            task.abort();
        }
    }

    #[tokio::test]
    async fn handle_mediated_query_reserves_headroom_for_configured_fallback() {
        use crate::policy_dns::{
            AddressFamily, NormalizedName, TrustedAnswer, TrustedResolveError,
        };
        use hickory_proto::op::{Message, Query, ResponseCode};
        use hickory_proto::rr::{Name, RecordType};

        struct DeadlineFallbackResolver(std::time::Duration);

        impl crate::policy_dns::TrustedResolver for DeadlineFallbackResolver {
            async fn resolve(
                &self,
                _: &NormalizedName,
                _: AddressFamily,
            ) -> std::result::Result<TrustedAnswer, TrustedResolveError> {
                Err(TrustedResolveError::Timeout)
            }

            async fn resolve_with_deadline(
                &self,
                _: &NormalizedName,
                _: AddressFamily,
                deadline: Option<tokio::time::Instant>,
            ) -> std::result::Result<TrustedAnswer, TrustedResolveError> {
                let deadline = deadline.expect("mediated query supplies resolve deadline");
                tokio::time::sleep_until(deadline).await;
                Ok(TrustedAnswer {
                    addresses: vec!["2001:db8:44::1".parse().unwrap()],
                    ttl: std::time::Duration::from_mins(1),
                    config_epoch: None,
                    nat64_epoch: Some(1),
                })
            }

            fn nat64_epoch(&self) -> u64 {
                1
            }

            fn lookup_timeout(&self) -> std::time::Duration {
                self.0
            }
        }

        let _guard = crate::test_support::lock_nat64_test().await;
        openshell_core::net::nat64::replace_discovered_prefixes(Vec::new());
        let policy = PolicyEngine::from(Arc::new(
            crate::opa::OpaEngine::from_strings(
                include_str!("../../data/sandbox-policy.rego"),
                r"
network_policies:
  api:
    name: api
    endpoints:
      - host: fallback.example
        port: 443
    binaries:
      - path: /usr/bin/curl
",
            )
            .unwrap(),
        ));
        let store = Arc::new(ResolvedEndpointStore::new(
            StoreConfig::new(
                PolicyDnsRuntimeConfig::for_epoch(0).unwrap().pools,
                MAX_MAPPINGS,
            )
            .unwrap(),
        ));
        let service = PolicyDnsService::new(
            policy,
            DeadlineFallbackResolver(std::time::Duration::from_millis(80)),
            store,
            None,
        );
        let mut query = Message::query();
        query.metadata.id = 0x4242;
        query.add_query(Query::query(
            Name::from_ascii("fallback.example.").unwrap(),
            RecordType::AAAA,
        ));
        let wire = query.to_vec().unwrap();
        let response_wire = handle_mediated_query(
            &service,
            DnsTransport::Udp,
            &wire,
            true,
            tokio::time::Instant::now() + std::time::Duration::from_millis(80),
        )
        .await
        .unwrap();
        let response = Message::from_vec(&response_wire).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
    }
}
