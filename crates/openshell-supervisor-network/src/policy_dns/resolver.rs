// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Bounded DNS exchange with explicitly configured or dynamically tracked
//! trusted upstream resolvers.
//!
//! This module never reads sandbox resolver state or `/etc/hosts`. The caller
//! supplies either a pinned upstream socket address or a host `resolv.conf`
//! path, and Hickory owns all DNS wire encoding and decoding.

use super::name::NormalizedName;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use miette::{IntoDiagnostic, WrapErr};
use openshell_core::net::connect_tcp_nodelay_best_effort;
use openshell_core::net::nat64::{self, Nat64Prefix};
use openshell_ocsf::{ConfigStateChangeBuilder, SeverityId, StateId, StatusId};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout_at;

pub(crate) const DEFAULT_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(2);
/// End-to-end budget for one trusted DNS lookup (retries, failover, TCP
/// fallback, CNAME follow-ups, and on-demand NAT64 discovery).
///
/// Leaves headroom inside the Linux mediated DNS relay's 10-second query
/// timeout (`DNS_QUERY_TIMEOUT` in `openshell-sandbox`) so successful retries
/// and `SERVFAIL` replies reach the sandbox before the relay times out.
pub(crate) const DEFAULT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
pub(crate) const MAX_DNS_MESSAGE_BYTES: usize = 8 * 1024;
pub(crate) const MAX_RETAINED_ADDRESSES: usize = 16;
pub(crate) const MAX_CNAME_HOPS: usize = 8;
/// Maximum number of `nameserver` entries retained from `resolv.conf`,
/// matching the POSIX `MAXNS` bound so failover stays bounded.
pub(crate) const MAX_UPSTREAM_SERVERS: usize = 3;
/// Attempts against a single upstream server before advancing to the next
/// server (initial query plus one retry).
pub(crate) const ATTEMPTS_PER_SERVER: usize = 2;
/// Hard ceiling on total upstream attempts for one DNS exchange, even when
/// `resolv.conf` changes mid-query.
const MAX_TOTAL_ATTEMPTS: usize = MAX_UPSTREAM_SERVERS * ATTEMPTS_PER_SERVER;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl AddressFamily {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }

    pub(crate) fn record_type(self) -> RecordType {
        match self {
            Self::Ipv4 => RecordType::A,
            Self::Ipv6 => RecordType::AAAA,
        }
    }

    pub(crate) fn accepts(self, address: IpAddr) -> bool {
        matches!(
            (self, address),
            (Self::Ipv4, IpAddr::V4(_)) | (Self::Ipv6, IpAddr::V6(_))
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrustedAnswer {
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) ttl: Duration,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ResolveError {
    #[error("trusted DNS exchange timed out")]
    Timeout,
    #[error("trusted DNS I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("trusted DNS response exceeded the configured size bound")]
    Oversized,
    #[error("trusted DNS response was malformed or did not match the query")]
    Malformed,
    #[error("trusted DNS returned NXDOMAIN")]
    NxDomain,
    #[error("trusted DNS returned response code {0:?}")]
    Response(ResponseCode),
    #[error("trusted DNS returned no usable address records")]
    NoData,
    #[error("trusted DNS CNAME chain looped or exceeded the hop limit")]
    CnameLimit,
}

pub(crate) trait TrustedResolver: Send + Sync {
    fn resolve(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
    ) -> impl Future<Output = Result<TrustedAnswer, ResolveError>> + Send;
}

struct ResolvConfSource {
    path: PathBuf,
    #[cfg(test)]
    parse: fn(&str) -> Vec<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvConfFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl ResolvConfFingerprint {
    fn from_path(path: &Path) -> Option<Self> {
        let metadata = std::fs::metadata(path).ok()?;
        #[cfg(unix)]
        let (dev, ino, ctime, ctime_nsec) = {
            use std::os::unix::fs::MetadataExt as _;
            (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            )
        };
        Some(Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
            #[cfg(unix)]
            ctime,
            #[cfg(unix)]
            ctime_nsec,
        })
    }
}

struct ResolverState {
    servers: Vec<SocketAddr>,
    fingerprint: Option<ResolvConfFingerprint>,
    generation: u64,
}

struct Nat64SyncState {
    generation: u64,
    verified_servers: HashSet<SocketAddr>,
}

/// A DNS client backed by either a pinned upstream address or a host
/// `resolv.conf` file reloaded dynamically before queries.
pub(crate) struct SocketTrustedResolver {
    state: Mutex<ResolverState>,
    nat64_sync: Mutex<Nat64SyncState>,
    conf_source: Option<ResolvConfSource>,
    exchange_timeout: Duration,
    lookup_timeout: Duration,
}

impl std::fmt::Debug for SocketTrustedResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketTrustedResolver")
            .field("servers", &self.servers_snapshot())
            .field(
                "conf_path",
                &self.conf_source.as_ref().map(|source| &source.path),
            )
            .field("exchange_timeout", &self.exchange_timeout)
            .field("lookup_timeout", &self.lookup_timeout)
            .finish()
    }
}

impl SocketTrustedResolver {
    pub(crate) fn new(server: SocketAddr) -> Self {
        Self::with_servers(
            vec![server],
            None,
            None,
            DEFAULT_EXCHANGE_TIMEOUT,
            DEFAULT_LOOKUP_TIMEOUT,
        )
    }

    pub(crate) fn from_resolv_conf(path: impl Into<PathBuf>) -> miette::Result<Self> {
        Self::from_resolv_conf_inner(
            path.into(),
            #[cfg(test)]
            parse_resolv_conf,
            DEFAULT_EXCHANGE_TIMEOUT,
            DEFAULT_LOOKUP_TIMEOUT,
        )
    }

    fn from_resolv_conf_inner(
        path: PathBuf,
        #[cfg(test)] parse: fn(&str) -> Vec<SocketAddr>,
        exchange_timeout: Duration,
        lookup_timeout: Duration,
    ) -> miette::Result<Self> {
        let fingerprint = ResolvConfFingerprint::from_path(&path);
        let contents = std::fs::read_to_string(&path)
            .into_diagnostic()
            .wrap_err("failed to read trusted supervisor resolver configuration")?;
        #[cfg(test)]
        let servers = parse(&contents);
        #[cfg(not(test))]
        let servers = parse_resolv_conf(&contents);
        if servers.is_empty() {
            return Err(miette::miette!(
                "no literal nameserver is configured in supervisor {}",
                path.display()
            ));
        }
        Ok(Self::with_servers(
            servers,
            fingerprint,
            Some(ResolvConfSource {
                path,
                #[cfg(test)]
                parse,
            }),
            exchange_timeout,
            lookup_timeout,
        ))
    }

    fn with_servers(
        servers: Vec<SocketAddr>,
        fingerprint: Option<ResolvConfFingerprint>,
        conf_source: Option<ResolvConfSource>,
        exchange_timeout: Duration,
        lookup_timeout: Duration,
    ) -> Self {
        Self {
            state: Mutex::new(ResolverState {
                servers,
                fingerprint,
                generation: 1,
            }),
            nat64_sync: Mutex::new(Nat64SyncState {
                generation: 0,
                verified_servers: HashSet::new(),
            }),
            conf_source,
            exchange_timeout,
            lookup_timeout,
        }
    }

    pub(super) fn servers_snapshot(&self) -> Vec<SocketAddr> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .servers
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn with_timeout(server: SocketAddr, exchange_timeout: Duration) -> Self {
        Self::with_servers(
            vec![server],
            None,
            None,
            exchange_timeout,
            DEFAULT_LOOKUP_TIMEOUT,
        )
    }

    #[cfg(test)]
    pub(super) fn with_servers_and_timeout(
        servers: Vec<SocketAddr>,
        exchange_timeout: Duration,
    ) -> Self {
        Self::with_servers(
            servers,
            None,
            None,
            exchange_timeout,
            DEFAULT_LOOKUP_TIMEOUT,
        )
    }

    #[cfg(test)]
    pub(super) fn with_servers_and_timeouts(
        servers: Vec<SocketAddr>,
        exchange_timeout: Duration,
        lookup_timeout: Duration,
    ) -> Self {
        Self::with_servers(servers, None, None, exchange_timeout, lookup_timeout)
    }

    #[cfg(test)]
    pub(super) fn from_resolv_conf_with_socket_addrs(
        path: impl Into<PathBuf>,
        exchange_timeout: Duration,
    ) -> miette::Result<Self> {
        Self::from_resolv_conf_inner(
            path.into(),
            parse_resolv_conf_with_optional_port,
            exchange_timeout,
            DEFAULT_LOOKUP_TIMEOUT,
        )
    }

    #[cfg(test)]
    pub(super) fn from_resolv_conf_with_socket_addrs_and_timeouts(
        path: impl Into<PathBuf>,
        exchange_timeout: Duration,
        lookup_timeout: Duration,
    ) -> miette::Result<Self> {
        Self::from_resolv_conf_inner(
            path.into(),
            parse_resolv_conf_with_optional_port,
            exchange_timeout,
            lookup_timeout,
        )
    }

    #[cfg(test)]
    fn current_servers(&self) -> Vec<SocketAddr> {
        self.current_servers_with_generation().0
    }

    fn current_servers_with_generation(&self) -> (Vec<SocketAddr>, u64) {
        let mut change = None;
        let result = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(source) = &self.conf_source {
                let fingerprint = ResolvConfFingerprint::from_path(&source.path);
                match std::fs::read_to_string(&source.path) {
                    Ok(contents) => {
                        #[cfg(test)]
                        let fresh = (source.parse)(&contents);
                        #[cfg(not(test))]
                        let fresh = parse_resolv_conf(&contents);
                        if fresh.is_empty() {
                            tracing::debug!(
                                path = %source.path.display(),
                                "policy DNS resolver configuration has no usable literal nameserver; keeping previous upstream servers"
                            );
                        } else if fresh != state.servers {
                            let previous = std::mem::replace(&mut state.servers, fresh);
                            state.fingerprint = fingerprint;
                            state.generation = state.generation.saturating_add(1);
                            change = Some((previous, state.servers.clone()));
                        } else if fingerprint != state.fingerprint {
                            // Even when the server IP stays the same (for example a local stub
                            // resolver across a VPN switch), a rewritten resolv.conf advances the
                            // generation so NAT64 discovery re-verifies the active prefix.
                            state.fingerprint = fingerprint;
                            state.generation = state.generation.saturating_add(1);
                        }
                    }
                    Err(error) => {
                        tracing::debug!(
                            path = %source.path.display(),
                            %error,
                            "failed to reread policy DNS resolver configuration; keeping previous upstream servers"
                        );
                    }
                }
            }
            (state.servers.clone(), state.generation)
        };
        if let Some((previous, current)) = change {
            crate::telemetry::egress_emit!(build_upstream_change_event(&previous, &current));
        }
        result
    }

    fn is_nat64_synced(&self, generation: u64, server: SocketAddr) -> bool {
        let sync = self
            .nat64_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sync.generation == generation && sync.verified_servers.contains(&server)
    }

    fn mark_nat64_synced(&self, generation: u64, server: SocketAddr) {
        let mut sync = self
            .nat64_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if generation < sync.generation {
            return;
        }
        if generation > sync.generation {
            sync.generation = generation;
            sync.verified_servers.clear();
        }
        sync.verified_servers.insert(server);
    }

    fn compute_attempt_deadline(
        &self,
        lookup_deadline: tokio::time::Instant,
        remaining_attempts: usize,
    ) -> Result<tokio::time::Instant, ResolveError> {
        let now = tokio::time::Instant::now();
        let Some(remaining) = lookup_deadline.checked_duration_since(now) else {
            return Err(ResolveError::Timeout);
        };
        if remaining.is_zero() {
            return Err(ResolveError::Timeout);
        }
        let divisor = u32::try_from(remaining_attempts.max(1)).unwrap_or(u32::MAX);
        let share = (remaining / divisor).max(Duration::from_nanos(1));
        let budget = self.exchange_timeout.min(share);
        Ok((now + budget).min(lookup_deadline))
    }

    async fn exchange(
        &self,
        name: Name,
        record_type: RecordType,
        preferred_server: Option<SocketAddr>,
        lookup_deadline: tokio::time::Instant,
    ) -> Result<(Message, SocketAddr, u64), ResolveError> {
        let query = Query::query(name, record_type);
        let (mut base_servers, mut generation) = self.current_servers_with_generation();
        let mut servers = base_servers.clone();
        if let Some(preferred) = preferred_server
            && let Some(position) = servers.iter().position(|&server| server == preferred)
            && position > 0
        {
            servers.remove(position);
            servers.insert(0, preferred);
        }
        let mut server_index = 0;
        let mut attempt_on_server = 0;
        let mut total_attempts = 0;
        let mut refreshed_after_failure = false;
        let mut last_failure = ResolveError::Timeout;

        while server_index < servers.len() && total_attempts < MAX_TOTAL_ATTEMPTS {
            let planned_remaining =
                (servers.len() - server_index) * ATTEMPTS_PER_SERVER - attempt_on_server;
            let remaining_attempts = planned_remaining
                .min(MAX_TOTAL_ATTEMPTS - total_attempts)
                .max(1);
            let attempt_deadline =
                self.compute_attempt_deadline(lookup_deadline, remaining_attempts)?;

            let server = servers[server_index];
            attempt_on_server += 1;
            total_attempts += 1;

            match self.exchange_with(server, &query, attempt_deadline).await {
                Ok(response) => return Ok((response, server, generation)),
                Err(error @ (ResolveError::Timeout | ResolveError::Io(_))) => {
                    last_failure = error;
                    // Re-read resolv.conf once on failure so a VPN or network
                    // switch during a timeout switches to the new servers right
                    // away instead of retrying the unreachable one.
                    if !refreshed_after_failure && self.conf_source.is_some() {
                        let (fresh, fresh_generation) = self.current_servers_with_generation();
                        generation = fresh_generation;
                        if fresh != base_servers {
                            base_servers = fresh.clone();
                            servers = fresh;
                            server_index = 0;
                            attempt_on_server = 0;
                            refreshed_after_failure = true;
                            continue;
                        }
                    }
                    if attempt_on_server >= ATTEMPTS_PER_SERVER {
                        server_index += 1;
                        attempt_on_server = 0;
                    }
                }
                Err(error) => return Err(error),
            }
        }

        Err(last_failure)
    }

    async fn exchange_on_server(
        &self,
        server: SocketAddr,
        name: Name,
        record_type: RecordType,
        lookup_deadline: tokio::time::Instant,
    ) -> Result<Message, ResolveError> {
        let query = Query::query(name, record_type);
        let mut last_failure = ResolveError::Timeout;

        for attempt in 0..ATTEMPTS_PER_SERVER {
            let remaining_attempts = ATTEMPTS_PER_SERVER - attempt;
            let attempt_deadline =
                self.compute_attempt_deadline(lookup_deadline, remaining_attempts)?;

            match self.exchange_with(server, &query, attempt_deadline).await {
                Ok(response) => return Ok(response),
                Err(error @ (ResolveError::Timeout | ResolveError::Io(_))) => {
                    last_failure = error;
                }
                Err(error) => return Err(error),
            }
        }

        Err(last_failure)
    }

    async fn resolve_on_server(
        &self,
        server: SocketAddr,
        name: &NormalizedName,
        family: AddressFamily,
        lookup_deadline: tokio::time::Instant,
    ) -> Result<TrustedAnswer, ResolveError> {
        let mut current = name.as_absolute_name();
        let mut visited = BTreeSet::new();
        let mut chain_ttl = u32::MAX;
        let mut cname_hops = 0;
        visited.insert(canonical_name(&current));

        for _ in 0..=MAX_CNAME_HOPS {
            let current_key = canonical_name(&current);
            let response = self
                .exchange_on_server(
                    server,
                    current.clone(),
                    family.record_type(),
                    lookup_deadline,
                )
                .await?;
            match advance_cname_chain(
                &response,
                family,
                current_key,
                &mut visited,
                &mut chain_ttl,
                &mut cname_hops,
            )? {
                ChainStep::Answer(answer) => return Ok(answer),
                ChainStep::Follow(next) => current = next,
            }
        }

        Err(ResolveError::CnameLimit)
    }

    /// Ensure the NAT64 prefix used by `server` is registered in
    /// [`openshell_core::net::nat64`] before accepting any AAAA answer from
    /// that upstream. Fails closed if discovery cannot complete.
    async fn ensure_nat64_synced(
        &self,
        server: SocketAddr,
        generation: u64,
        lookup_deadline: tokio::time::Instant,
    ) -> Result<(), ResolveError> {
        if self.is_nat64_synced(generation, server) {
            return Ok(());
        }
        let ipv4only = NormalizedName::parse("ipv4only.arpa").expect("static name is valid");
        match self
            .resolve_on_server(server, &ipv4only, AddressFamily::Ipv6, lookup_deadline)
            .await
        {
            Ok(answer) => {
                let mut discovered = Vec::new();
                let mut newly_registered = Vec::new();
                for address in answer.addresses {
                    if let IpAddr::V6(v6) = address
                        && let Some(prefix) = Nat64Prefix::from_ipv4only_arpa_answer(v6)
                    {
                        if !discovered.contains(&prefix) {
                            discovered.push(prefix);
                        }
                        if nat64::register_network_prefix(prefix) {
                            newly_registered.push(prefix);
                        }
                    }
                }
                if discovered.is_empty() {
                    tracing::warn!(
                        upstream = %server,
                        "NAT64 discovery returned AAAA records for ipv4only.arpa without a valid RFC 6052 prefix; failing closed for IPv6"
                    );
                    return Err(ResolveError::Malformed);
                }
                // Publish discovered prefixes before marking the upstream synced
                // so concurrent AAAA queries never filter without them.
                self.mark_nat64_synced(generation, server);
                if !newly_registered.is_empty() {
                    let setup = super::Nat64Setup {
                        configured: Vec::new(),
                        discovered: newly_registered,
                        discovery_error: None,
                    };
                    crate::telemetry::egress_emit!(setup.event());
                }
                Ok(())
            }
            // RFC 7050: no AAAA for ipv4only.arpa means this resolver does not
            // synthesize DNS64 answers.
            Err(ResolveError::NoData | ResolveError::NxDomain) => {
                self.mark_nat64_synced(generation, server);
                Ok(())
            }
            Err(error) => {
                tracing::warn!(
                    upstream = %server,
                    %error,
                    "NAT64 prefix discovery failed for selected upstream; failing closed for IPv6"
                );
                Err(error)
            }
        }
    }

    async fn exchange_with(
        &self,
        server: SocketAddr,
        query: &Query,
        attempt_deadline: tokio::time::Instant,
    ) -> Result<Message, ResolveError> {
        let mut request = Message::query();
        let id = request.metadata.id;
        request.metadata.recursion_desired = true;
        request.queries.push(query.clone());
        let wire = request.to_vec().map_err(|_| ResolveError::Malformed)?;

        let udp_response = self.udp_exchange(server, &wire, attempt_deadline).await?;
        let response = parse_response(&udp_response, id, query)?;
        if response.metadata.truncation {
            let tcp_response = self.tcp_exchange(server, &wire, attempt_deadline).await?;
            parse_response(&tcp_response, id, query)
        } else {
            Ok(response)
        }
    }

    async fn udp_exchange(
        &self,
        server: SocketAddr,
        request: &[u8],
        attempt_deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, ResolveError> {
        if tokio::time::Instant::now() >= attempt_deadline {
            return Err(ResolveError::Timeout);
        }
        timeout_at(attempt_deadline, async {
            let bind = if server.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(server).await?;
            socket.send(request).await?;
            let mut response = vec![0_u8; MAX_DNS_MESSAGE_BYTES + 1];
            let received = socket.recv(&mut response).await?;
            if received > MAX_DNS_MESSAGE_BYTES {
                return Err(ResolveError::Oversized);
            }
            response.truncate(received);
            Ok(response)
        })
        .await
        .map_err(|_| ResolveError::Timeout)?
    }

    async fn tcp_exchange(
        &self,
        server: SocketAddr,
        request: &[u8],
        attempt_deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, ResolveError> {
        if tokio::time::Instant::now() >= attempt_deadline {
            return Err(ResolveError::Timeout);
        }
        let request_len = u16::try_from(request.len()).map_err(|_| ResolveError::Oversized)?;
        timeout_at(attempt_deadline, async {
            let mut stream = connect_tcp_nodelay_best_effort(server).await?;
            stream.write_u16(request_len).await?;
            stream.write_all(request).await?;
            let response_len = usize::from(stream.read_u16().await?);
            if response_len > MAX_DNS_MESSAGE_BYTES {
                return Err(ResolveError::Oversized);
            }
            let mut response = vec![0_u8; response_len];
            stream.read_exact(&mut response).await?;
            Ok(response)
        })
        .await
        .map_err(|_| ResolveError::Timeout)?
    }
}

pub(super) fn is_usable_resolver_ip(ip: IpAddr) -> bool {
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    !(ip.is_unspecified() || ip.is_multicast() || broadcast)
}

fn parse_resolv_conf(contents: &str) -> Vec<SocketAddr> {
    parse_resolv_conf_entries(contents, |value| {
        let ip = value.parse::<IpAddr>().ok()?.to_canonical();
        is_usable_resolver_ip(ip).then(|| SocketAddr::new(ip, 53))
    })
}

#[cfg(test)]
fn parse_resolv_conf_with_optional_port(contents: &str) -> Vec<SocketAddr> {
    parse_resolv_conf_entries(contents, |value| {
        let address = value
            .parse::<SocketAddr>()
            .or_else(|_| value.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
            .ok()?;
        let address = match address.ip().to_canonical() {
            ip @ IpAddr::V4(_) => SocketAddr::new(ip, address.port()),
            IpAddr::V6(_) => address,
        };
        (address.port() != 0 && is_usable_resolver_ip(address.ip())).then_some(address)
    })
}

fn parse_resolv_conf_entries(
    contents: &str,
    parse_entry: impl Fn(&str) -> Option<SocketAddr>,
) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let Some(value) = fields.next() else {
            continue;
        };
        let Some(server) = parse_entry(value) else {
            continue;
        };
        if !servers.contains(&server) {
            servers.push(server);
            if servers.len() == MAX_UPSTREAM_SERVERS {
                break;
            }
        }
    }
    servers
}

fn build_upstream_change_event(
    previous: &[SocketAddr],
    current: &[SocketAddr],
) -> openshell_ocsf::OcsfEvent {
    let previous_values = previous.iter().map(ToString::to_string).collect::<Vec<_>>();
    let current_values = current.iter().map(ToString::to_string).collect::<Vec<_>>();
    ConfigStateChangeBuilder::new(openshell_ocsf::ctx::ctx())
        .severity(SeverityId::Informational)
        .status(StatusId::Success)
        .state(StateId::Enabled, "upstream_updated")
        .unmapped(
            "previous_upstream_servers",
            serde_json::json!(previous_values),
        )
        .unmapped("upstream_servers", serde_json::json!(current_values))
        .message(format!(
            "Policy DNS upstream servers changed from {} to {}",
            previous_values.join(", "),
            current_values.join(", "),
        ))
        .build()
}

enum ChainStep {
    Answer(TrustedAnswer),
    Follow(Name),
}

fn advance_cname_chain(
    response: &Message,
    family: AddressFamily,
    current_key: String,
    visited: &mut BTreeSet<String>,
    chain_ttl: &mut u32,
    cname_hops: &mut usize,
) -> Result<ChainStep, ResolveError> {
    let parsed = parse_answer_records(response, family);
    let mut cursor = current_key;

    loop {
        if let Some(records) = parsed.addresses.get(&cursor) {
            let mut addresses = records
                .iter()
                .map(|(address, _)| *address)
                .collect::<Vec<_>>();
            retain_first_addresses(&mut addresses);
            addresses.truncate(MAX_RETAINED_ADDRESSES);
            let address_ttl = records.iter().map(|(_, ttl)| *ttl).min().unwrap_or(1);
            return Ok(ChainStep::Answer(TrustedAnswer {
                addresses,
                ttl: Duration::from_secs(u64::from((*chain_ttl).min(address_ttl))),
            }));
        }

        let Some((target, ttl)) = parsed.cnames.get(&cursor) else {
            return Err(ResolveError::NoData);
        };
        *cname_hops += 1;
        if *cname_hops > MAX_CNAME_HOPS {
            return Err(ResolveError::CnameLimit);
        }
        *chain_ttl = (*chain_ttl).min(*ttl);
        let target_key = canonical_name(target);
        if !visited.insert(target_key.clone()) {
            return Err(ResolveError::CnameLimit);
        }
        cursor = target_key;

        if !parsed.addresses.contains_key(&cursor) && !parsed.cnames.contains_key(&cursor) {
            return Ok(ChainStep::Follow(target.clone()));
        }
    }
}

impl TrustedResolver for SocketTrustedResolver {
    async fn resolve(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
    ) -> Result<TrustedAnswer, ResolveError> {
        let lookup_deadline = tokio::time::Instant::now() + self.lookup_timeout;
        let mut current = name.as_absolute_name();
        let mut visited = BTreeSet::new();
        let mut chain_ttl = u32::MAX;
        let mut cname_hops = 0;
        let mut preferred_server = None;
        visited.insert(canonical_name(&current));

        for _ in 0..=MAX_CNAME_HOPS {
            let current_key = canonical_name(&current);
            let (response, answering_server, response_generation) = self
                .exchange(
                    current.clone(),
                    family.record_type(),
                    preferred_server,
                    lookup_deadline,
                )
                .await?;
            preferred_server = Some(answering_server);
            match advance_cname_chain(
                &response,
                family,
                current_key,
                &mut visited,
                &mut chain_ttl,
                &mut cname_hops,
            )? {
                ChainStep::Answer(answer) => {
                    if family == AddressFamily::Ipv6 && name.as_str() != "ipv4only.arpa" {
                        self.ensure_nat64_synced(
                            answering_server,
                            response_generation,
                            lookup_deadline,
                        )
                        .await?;
                    }
                    return Ok(answer);
                }
                ChainStep::Follow(next) => current = next,
            }
        }

        Err(ResolveError::CnameLimit)
    }
}

fn retain_first_addresses(addresses: &mut Vec<IpAddr>) {
    let mut seen = HashSet::new();
    addresses.retain(|address| seen.insert(*address));
}

fn parse_response(wire: &[u8], id: u16, query: &Query) -> Result<Message, ResolveError> {
    if wire.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(ResolveError::Oversized);
    }
    let response = Message::from_vec(wire).map_err(|_| ResolveError::Malformed)?;
    if response.metadata.id != id
        || response.metadata.message_type != MessageType::Response
        || response.metadata.op_code != OpCode::Query
        || response.queries.len() != 1
        || response.queries.first() != Some(query)
    {
        return Err(ResolveError::Malformed);
    }
    match response.metadata.response_code {
        ResponseCode::NoError => Ok(response),
        ResponseCode::NXDomain => Err(ResolveError::NxDomain),
        code => Err(ResolveError::Response(code)),
    }
}

struct ParsedRecords {
    addresses: BTreeMap<String, Vec<(IpAddr, u32)>>,
    cnames: BTreeMap<String, (Name, u32)>,
}

fn parse_answer_records(message: &Message, family: AddressFamily) -> ParsedRecords {
    let mut parsed = ParsedRecords {
        addresses: BTreeMap::new(),
        cnames: BTreeMap::new(),
    };

    for record in &message.answers {
        let owner = canonical_name(&record.name);
        match &record.data {
            RData::A(value) if family == AddressFamily::Ipv4 => {
                parsed
                    .addresses
                    .entry(owner)
                    .or_default()
                    .push((IpAddr::V4(value.0), record.ttl));
            }
            RData::AAAA(value) if family == AddressFamily::Ipv6 => {
                parsed
                    .addresses
                    .entry(owner)
                    .or_default()
                    .push((IpAddr::V6(value.0), record.ttl));
            }
            RData::CNAME(target) => {
                parsed
                    .cnames
                    .entry(owner)
                    .or_insert_with(|| (target.0.clone(), record.ttl));
            }
            _ => {}
        }
    }
    parsed
}

fn canonical_name(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::Record;
    use hickory_proto::rr::rdata::{A, CNAME};
    use openshell_core::net::set_tcp_nodelay_best_effort;
    use tokio::net::TcpListener;

    async fn bind_dns_test_server() -> (UdpSocket, TcpListener, SocketAddr) {
        const MAX_BIND_ATTEMPTS: usize = 100;

        for _ in 0..MAX_BIND_ATTEMPTS {
            // Port zero only guarantees availability for the protocol being bound.
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server = tcp.local_addr().unwrap();
            match UdpSocket::bind(server).await {
                Ok(udp) => return (udp, tcp, server),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("failed to bind DNS test UDP socket: {error}"),
            }
        }

        panic!("failed to bind DNS test TCP and UDP sockets to the same port");
    }

    #[test]
    fn resolver_address_deduplication_preserves_answer_order() {
        let mut addresses = vec![
            "203.0.113.20".parse().unwrap(),
            "203.0.113.10".parse().unwrap(),
            "203.0.113.20".parse().unwrap(),
        ];

        retain_first_addresses(&mut addresses);

        assert_eq!(
            addresses,
            vec![
                "203.0.113.20".parse::<IpAddr>().unwrap(),
                "203.0.113.10".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn answer_parser_keeps_only_requested_family_and_bounds_are_constants() {
        let owner = Name::from_ascii("db.example.").unwrap();
        let mut message = Message::response(1, OpCode::Query);
        message.add_answer(Record::from_rdata(
            owner.clone(),
            120,
            RData::A(A::new(203, 0, 113, 10)),
        ));
        message.add_answer(Record::from_rdata(
            owner,
            120,
            RData::AAAA("2001:db8::10".parse::<std::net::Ipv6Addr>().unwrap().into()),
        ));

        let parsed = parse_answer_records(&message, AddressFamily::Ipv4);
        assert_eq!(parsed.addresses["db.example"].len(), 1);
        assert_eq!(MAX_RETAINED_ADDRESSES, 16);
        assert_eq!(MAX_DNS_MESSAGE_BYTES, 8192);
    }

    #[test]
    fn parser_retains_cname_owner_target_and_ttl() {
        let owner = Name::from_ascii("db.example.").unwrap();
        let target = Name::from_ascii("target.example.").unwrap();
        let mut message = Message::response(1, OpCode::Query);
        message.add_answer(Record::from_rdata(
            owner,
            17,
            RData::CNAME(CNAME(target.clone())),
        ));
        let parsed = parse_answer_records(&message, AddressFamily::Ipv4);
        assert_eq!(parsed.cnames["db.example"], (target, 17));
    }

    #[test]
    fn response_validation_rejects_wrong_transaction_or_question() {
        let query = Query::query(Name::from_ascii("db.example.").unwrap(), RecordType::A);
        let mut response = Message::response(9, OpCode::Query);
        response.queries.push(query.clone());
        let wire = response.to_vec().unwrap();
        assert!(matches!(
            parse_response(&wire, 10, &query),
            Err(ResolveError::Malformed)
        ));
    }

    #[tokio::test]
    async fn truncated_udp_retries_over_tcp_and_follows_cname() {
        let (udp, tcp, server) = bind_dns_test_server().await;

        let udp_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            let (length, peer) = udp.recv_from(&mut wire).await.unwrap();
            let request = Message::from_vec(&wire[..length]).unwrap();
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.metadata.truncation = true;
            response.queries = request.queries;
            udp.send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            set_tcp_nodelay_best_effort(&stream);
            let length = stream.read_u16().await.unwrap() as usize;
            let mut wire = vec![0_u8; length];
            stream.read_exact(&mut wire).await.unwrap();
            let request = Message::from_vec(&wire).unwrap();
            let requested = request.queries[0].name.clone();
            let canonical = Name::from_ascii("canonical.example.").unwrap();
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.queries = request.queries;
            response.add_answer(Record::from_rdata(
                requested,
                12,
                RData::CNAME(CNAME(canonical.clone())),
            ));
            response.add_answer(Record::from_rdata(
                canonical,
                20,
                RData::A(A::new(8, 8, 8, 8)),
            ));
            let wire = response.to_vec().unwrap();
            stream
                .write_u16(u16::try_from(wire.len()).unwrap())
                .await
                .unwrap();
            stream.write_all(&wire).await.unwrap();
        });

        let resolver = SocketTrustedResolver::new(server);
        let answer = resolver
            .resolve(
                &NormalizedName::parse("db.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .unwrap();
        assert_eq!(answer.addresses, ["8.8.8.8".parse::<IpAddr>().unwrap()]);
        assert_eq!(answer.ttl, Duration::from_secs(12));
        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }

    #[tokio::test]
    async fn cname_hop_overflow_fails_closed() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            let (length, peer) = udp.recv_from(&mut wire).await.unwrap();
            let request = Message::from_vec(&wire[..length]).unwrap();
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.queries = request.queries.clone();
            let mut owner = request.queries[0].name.clone();
            for index in 0..=MAX_CNAME_HOPS {
                let target = Name::from_ascii(format!("hop{index}.example.")).unwrap();
                response.add_answer(Record::from_rdata(
                    owner,
                    10,
                    RData::CNAME(CNAME(target.clone())),
                ));
                owner = target;
            }
            response.add_answer(Record::from_rdata(owner, 10, RData::A(A::new(8, 8, 8, 8))));
            udp.send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let resolver = SocketTrustedResolver::new(server);
        assert!(matches!(
            resolver
                .resolve(
                    &NormalizedName::parse("db.example").unwrap(),
                    AddressFamily::Ipv4
                )
                .await,
            Err(ResolveError::CnameLimit)
        ));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn trusted_exchange_timeout_is_bounded() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = SocketTrustedResolver::with_timeout(
            udp.local_addr().unwrap(),
            Duration::from_millis(10),
        );
        assert!(matches!(
            resolver
                .resolve(
                    &NormalizedName::parse("db.example").unwrap(),
                    AddressFamily::Ipv4
                )
                .await,
            Err(ResolveError::Timeout)
        ));
        drop(udp);
    }

    #[test]
    fn oversized_response_is_rejected_before_decode() {
        let query = Query::query(Name::from_ascii("db.example.").unwrap(), RecordType::A);
        assert!(matches!(
            parse_response(&vec![0; MAX_DNS_MESSAGE_BYTES + 1], 1, &query),
            Err(ResolveError::Oversized)
        ));
    }

    async fn spawn_counting_dns_server(
        ip: Option<[u8; 4]>,
        response_code: ResponseCode,
    ) -> (
        SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task_hits = std::sync::Arc::clone(&hits);
        let task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp.recv_from(&mut wire).await {
                task_hits.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.metadata.response_code = response_code;
                response.queries = request.queries.clone();
                if let Some([a, b, c, d]) = ip {
                    response.add_answer(Record::from_rdata(
                        request.queries[0].name.clone(),
                        30,
                        RData::A(A::new(a, b, c, d)),
                    ));
                }
                let _ = udp.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });
        (addr, hits, task)
    }

    #[test]
    fn parse_resolv_conf_keeps_usable_literal_servers_in_order_up_to_cap() {
        let contents = "\
            # comment line\n\
            ; semicolon comment\n\
            search corp.example\n\
            nameserver dns.example.com\n\
            nameserver 0.0.0.0\n\
            nameserver ::\n\
            nameserver 224.0.0.1\n\
            nameserver 255.255.255.255\n\
            nameserver ::ffff:192.0.2.10 # inline comment\n\
            nameserver 192.0.2.10 ; duplicate after canonicalization\n\
            nameserver 2001:db8::53\n\
            nameserver 198.51.100.53\n\
            nameserver 203.0.113.53\n\
        ";
        assert_eq!(
            parse_resolv_conf(contents),
            vec![
                "192.0.2.10:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::53]:53".parse::<SocketAddr>().unwrap(),
                "198.51.100.53:53".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn resolv_conf_reload_picks_up_changes_and_retains_last_good_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");

        assert!(SocketTrustedResolver::from_resolv_conf(&path).is_err());

        std::fs::write(&path, "# empty\n").unwrap();
        assert!(SocketTrustedResolver::from_resolv_conf(&path).is_err());

        std::fs::write(&path, "nameserver 192.0.2.10\n").unwrap();
        let resolver = SocketTrustedResolver::from_resolv_conf(&path).unwrap();
        assert_eq!(
            resolver.current_servers(),
            vec!["192.0.2.10:53".parse::<SocketAddr>().unwrap()]
        );

        std::fs::write(&path, "nameserver 198.51.100.53\nnameserver 192.0.2.10\n").unwrap();
        let updated = vec![
            "198.51.100.53:53".parse::<SocketAddr>().unwrap(),
            "192.0.2.10:53".parse::<SocketAddr>().unwrap(),
        ];
        assert_eq!(resolver.current_servers(), updated);

        // Transient empty file or deletion keeps the last known good servers.
        std::fs::write(&path, "").unwrap();
        assert_eq!(resolver.current_servers(), updated);

        std::fs::remove_file(&path).unwrap();
        assert_eq!(resolver.current_servers(), updated);

        std::fs::write(&path, "nameserver 203.0.113.53\n").unwrap();
        assert_eq!(
            resolver.current_servers(),
            vec!["203.0.113.53:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn primary_server_is_retried_before_failing() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            // Drop the first query to simulate a lost UDP packet or brief hiccup.
            let _ = udp.recv_from(&mut wire).await.unwrap();
            let (length, peer) = udp.recv_from(&mut wire).await.unwrap();
            let request = Message::from_vec(&wire[..length]).unwrap();
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.queries = request.queries.clone();
            response.add_answer(Record::from_rdata(
                request.queries[0].name.clone(),
                30,
                RData::A(A::new(198, 51, 100, 7)),
            ));
            udp.send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });

        let resolver = SocketTrustedResolver::with_timeout(server, Duration::from_millis(25));
        let answer = resolver
            .resolve(
                &NormalizedName::parse("db.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .expect("resolver must retry the server after a single timeout");
        assert_eq!(
            answer.addresses,
            ["198.51.100.7".parse::<IpAddr>().unwrap()]
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn unresponsive_primary_retries_then_fails_over_and_returns_to_primary_on_recovery() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let primary_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary_udp.local_addr().unwrap();
        let primary_healthy = Arc::new(AtomicBool::new(false));
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let task_healthy = Arc::clone(&primary_healthy);
        let task_hits = Arc::clone(&primary_hits);
        let primary_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = primary_udp.recv_from(&mut wire).await {
                task_hits.fetch_add(1, Ordering::AcqRel);
                if !task_healthy.load(Ordering::Acquire) {
                    continue;
                }
                let request = Message::from_vec(&wire[..length]).unwrap();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                response.add_answer(Record::from_rdata(
                    request.queries[0].name.clone(),
                    30,
                    RData::A(A::new(198, 51, 100, 10)),
                ));
                let _ = primary_udp.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        let (fallback_addr, fallback_hits, fallback_task) =
            spawn_counting_dns_server(Some([198, 51, 100, 20]), ResponseCode::NoError).await;

        let resolver = SocketTrustedResolver::with_servers_and_timeout(
            vec![primary_addr, fallback_addr],
            Duration::from_millis(25),
        );

        let first = resolver
            .resolve(
                &NormalizedName::parse("db.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .expect("secondary must answer after primary retries time out");
        assert_eq!(
            first.addresses,
            ["198.51.100.20".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(primary_hits.load(Ordering::Acquire), ATTEMPTS_PER_SERVER);
        assert_eq!(fallback_hits.load(Ordering::Acquire), 1);

        // Once the primary responds again, the next query must use it directly
        // rather than sticking to the secondary.
        primary_healthy.store(true, Ordering::Release);
        let second = resolver
            .resolve(
                &NormalizedName::parse("db.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .expect("recovered primary must answer the next query");
        assert_eq!(
            second.addresses,
            ["198.51.100.10".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            primary_hits.load(Ordering::Acquire),
            ATTEMPTS_PER_SERVER + 1
        );
        assert_eq!(fallback_hits.load(Ordering::Acquire), 1);

        primary_task.abort();
        fallback_task.abort();
    }

    #[tokio::test]
    async fn explicit_dns_errors_do_not_retry_or_fail_over() {
        use std::sync::atomic::Ordering;

        let (fallback_addr, fallback_hits, fallback_task) =
            spawn_counting_dns_server(Some([198, 51, 100, 20]), ResponseCode::NoError).await;

        for (code, expected_nxdomain) in [
            (ResponseCode::NXDomain, true),
            (ResponseCode::Refused, false),
        ] {
            let (primary_addr, primary_hits, primary_task) =
                spawn_counting_dns_server(None, code).await;
            let resolver = SocketTrustedResolver::with_servers_and_timeout(
                vec![primary_addr, fallback_addr],
                Duration::from_millis(25),
            );
            let result = resolver
                .resolve(
                    &NormalizedName::parse("missing.example").unwrap(),
                    AddressFamily::Ipv4,
                )
                .await;
            if expected_nxdomain {
                assert!(matches!(result, Err(ResolveError::NxDomain)));
            } else {
                assert!(matches!(result, Err(ResolveError::Response(c)) if c == code));
            }
            assert_eq!(primary_hits.load(Ordering::Acquire), 1);
            assert_eq!(fallback_hits.load(Ordering::Acquire), 0);
            primary_task.abort();
        }

        fallback_task.abort();
    }

    #[tokio::test]
    async fn all_failing_servers_terminate_within_bounded_attempts() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut servers = Vec::new();
        let mut hit_counters = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..MAX_UPSTREAM_SERVERS {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            servers.push(udp.local_addr().unwrap());
            let hits = Arc::new(AtomicUsize::new(0));
            let task_hits = Arc::clone(&hits);
            let task = tokio::spawn(async move {
                let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
                while udp.recv_from(&mut wire).await.is_ok() {
                    task_hits.fetch_add(1, Ordering::AcqRel);
                }
            });
            hit_counters.push(hits);
            tasks.push(task);
        }

        let resolver =
            SocketTrustedResolver::with_servers_and_timeout(servers, Duration::from_millis(15));
        assert!(matches!(
            resolver
                .resolve(
                    &NormalizedName::parse("db.example").unwrap(),
                    AddressFamily::Ipv4,
                )
                .await,
            Err(ResolveError::Timeout)
        ));
        for hits in &hit_counters {
            assert_eq!(hits.load(Ordering::Acquire), ATTEMPTS_PER_SERVER);
        }
        for task in tasks {
            task.abort();
        }
    }

    #[tokio::test]
    async fn resolv_conf_prepend_and_mid_query_switch_use_new_primary() {
        use std::sync::atomic::Ordering;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        let (server_a, hits_a, task_a) =
            spawn_counting_dns_server(Some([198, 51, 100, 11]), ResponseCode::NoError).await;
        let (server_b, hits_b, task_b) =
            spawn_counting_dns_server(Some([198, 51, 100, 22]), ResponseCode::NoError).await;

        std::fs::write(&path, format!("nameserver {server_a}\n")).unwrap();
        let resolver = SocketTrustedResolver::from_resolv_conf_with_socket_addrs(
            &path,
            Duration::from_millis(40),
        )
        .unwrap();

        let first = resolver
            .resolve(
                &NormalizedName::parse("db.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .unwrap();
        assert_eq!(
            first.addresses,
            ["198.51.100.11".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(hits_a.load(Ordering::Acquire), 1);

        // Prepending server_b while keeping server_a must query server_b first.
        std::fs::write(
            &path,
            format!("nameserver {server_b}\nnameserver {server_a}\n"),
        )
        .unwrap();
        let second = resolver
            .resolve(
                &NormalizedName::parse("db.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .unwrap();
        assert_eq!(
            second.addresses,
            ["198.51.100.22".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(hits_a.load(Ordering::Acquire), 1);
        assert_eq!(hits_b.load(Ordering::Acquire), 1);

        // Switching resolv.conf while a query is timing out on a dead primary
        // must let that in-flight query recover on the new server.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        std::fs::write(&path, format!("nameserver {silent_addr}\n")).unwrap();

        let switch_path = path.clone();
        let switcher = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            let _ = silent.recv_from(&mut wire).await.unwrap();
            std::fs::write(&switch_path, format!("nameserver {server_b}\n")).unwrap();
            silent
        });

        let third = resolver
            .resolve(
                &NormalizedName::parse("db.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .expect("mid-query resolv.conf switch must recover");
        assert_eq!(
            third.addresses,
            ["198.51.100.22".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(hits_b.load(Ordering::Acquire), 2);
        let _silent = switcher.await.unwrap();

        task_a.abort();
        task_b.abort();
    }

    #[test]
    fn upstream_change_event_is_valid_ocsf_and_records_addresses() {
        let previous = vec!["192.0.2.10:53".parse::<SocketAddr>().unwrap()];
        let current = vec![
            "198.51.100.53:53".parse::<SocketAddr>().unwrap(),
            "192.0.2.10:53".parse::<SocketAddr>().unwrap(),
        ];
        let event = build_upstream_change_event(&previous, &current);
        let json = serde_json::to_value(&event).unwrap();
        openshell_ocsf_validate::validate_event(&json)
            .expect("upstream change event must satisfy OCSF schema");

        let shorthand = event.format_shorthand();
        assert!(shorthand.contains("192.0.2.10:53"), "{shorthand}");
        assert!(shorthand.contains("198.51.100.53:53"), "{shorthand}");

        assert_eq!(
            json["unmapped"]["previous_upstream_servers"],
            serde_json::json!(["192.0.2.10:53"])
        );
        assert_eq!(
            json["unmapped"]["upstream_servers"],
            serde_json::json!(["198.51.100.53:53", "192.0.2.10:53"])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn production_lookup_deadline_reserves_budget_across_all_attempts_inside_relay_window() {
        // Linux mediated DNS relay enforces a 10s query deadline. Verify that
        // the production lookup budget stays strictly inside it with headroom
        // for reply delivery while giving all 6 attempts an even share.
        const RELAY_TIMEOUT: Duration = Duration::from_secs(10);
        assert!(DEFAULT_LOOKUP_TIMEOUT < RELAY_TIMEOUT);
        assert!(RELAY_TIMEOUT.saturating_sub(DEFAULT_LOOKUP_TIMEOUT) >= Duration::from_secs(2));

        let resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![
                "192.0.2.1:53".parse().unwrap(),
                "192.0.2.2:53".parse().unwrap(),
                "192.0.2.3:53".parse().unwrap(),
            ],
            DEFAULT_EXCHANGE_TIMEOUT,
            DEFAULT_LOOKUP_TIMEOUT,
        );
        let started = tokio::time::Instant::now();
        let lookup_deadline = started + DEFAULT_LOOKUP_TIMEOUT;

        for remaining_attempts in (1..=MAX_TOTAL_ATTEMPTS).rev() {
            let attempt_deadline = resolver
                .compute_attempt_deadline(lookup_deadline, remaining_attempts)
                .expect("every planned attempt must receive positive budget");
            let slice = attempt_deadline.duration_since(tokio::time::Instant::now());
            assert!(slice <= DEFAULT_EXCHANGE_TIMEOUT);
            assert!(
                slice >= Duration::from_secs(1),
                "remaining_attempts={remaining_attempts} got unexpectedly tiny slice {slice:?}"
            );
            assert!(attempt_deadline <= lookup_deadline);
            tokio::time::advance(slice).await;
        }

        assert_eq!(started.elapsed(), DEFAULT_LOOKUP_TIMEOUT);
        assert!(matches!(
            resolver.compute_attempt_deadline(lookup_deadline, 1),
            Err(ResolveError::Timeout)
        ));
    }

    #[tokio::test]
    async fn lookup_deadline_reaches_third_server_retry_within_relay_window() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Keep the exact 2s : 8s : 10s production ratio (exchange : lookup : relay).
        // Without a shared lookup deadline, two silent upstreams would spend
        // 4 * 200ms = 800ms and the third server's retry would miss the 1000ms window.
        let exchange_timeout = Duration::from_millis(200);
        let lookup_timeout = Duration::from_millis(800);
        let relay_window = Duration::from_millis(1000);

        let mut servers = Vec::new();
        let mut hit_counters = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            servers.push(udp.local_addr().unwrap());
            let hits = Arc::new(AtomicUsize::new(0));
            let task_hits = Arc::clone(&hits);
            let task = tokio::spawn(async move {
                let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
                while udp.recv_from(&mut wire).await.is_ok() {
                    task_hits.fetch_add(1, Ordering::AcqRel);
                }
            });
            hit_counters.push(hits);
            tasks.push(task);
        }

        // Third upstream drops its first query and answers only on retry.
        let third_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        servers.push(third_udp.local_addr().unwrap());
        let third_hits = Arc::new(AtomicUsize::new(0));
        let third_task_hits = Arc::clone(&third_hits);
        let third_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = third_udp.recv_from(&mut wire).await {
                let attempt = third_task_hits.fetch_add(1, Ordering::AcqRel) + 1;
                if attempt == 1 {
                    continue;
                }
                let request = Message::from_vec(&wire[..length]).unwrap();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                response.add_answer(Record::from_rdata(
                    request.queries[0].name.clone(),
                    30,
                    RData::A(A::new(198, 51, 100, 33)),
                ));
                let _ = third_udp.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });
        hit_counters.push(third_hits);
        tasks.push(third_task);

        let resolver = SocketTrustedResolver::with_servers_and_timeouts(
            servers,
            exchange_timeout,
            lookup_timeout,
        );
        let started = tokio::time::Instant::now();
        let answer = resolver
            .resolve(
                &NormalizedName::parse("db.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .expect("third upstream retry must complete within the lookup deadline");
        let elapsed = started.elapsed();

        assert_eq!(
            answer.addresses,
            ["198.51.100.33".parse::<IpAddr>().unwrap()]
        );
        assert!(
            elapsed < relay_window,
            "third server retry elapsed {elapsed:?} exceeded relay window {relay_window:?}"
        );
        for hits in &hit_counters {
            assert_eq!(hits.load(Ordering::Acquire), ATTEMPTS_PER_SERVER);
        }
        for task in tasks {
            task.abort();
        }
    }

    #[tokio::test]
    async fn lookup_deadline_returns_timeout_for_three_silent_servers_within_relay_window() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let exchange_timeout = Duration::from_millis(200);
        let lookup_timeout = Duration::from_millis(800);
        let relay_window = Duration::from_millis(1000);

        let mut servers = Vec::new();
        let mut hit_counters = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..MAX_UPSTREAM_SERVERS {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            servers.push(udp.local_addr().unwrap());
            let hits = Arc::new(AtomicUsize::new(0));
            let task_hits = Arc::clone(&hits);
            let task = tokio::spawn(async move {
                let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
                while udp.recv_from(&mut wire).await.is_ok() {
                    task_hits.fetch_add(1, Ordering::AcqRel);
                }
            });
            hit_counters.push(hits);
            tasks.push(task);
        }

        let resolver = SocketTrustedResolver::with_servers_and_timeouts(
            servers,
            exchange_timeout,
            lookup_timeout,
        );
        let started = tokio::time::Instant::now();
        let result = resolver
            .resolve(
                &NormalizedName::parse("db.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await;
        let elapsed = started.elapsed();

        assert!(matches!(result, Err(ResolveError::Timeout)));
        assert!(
            elapsed < relay_window,
            "three silent upstreams elapsed {elapsed:?}, exceeding relay window {relay_window:?}"
        );
        for hits in &hit_counters {
            assert_eq!(hits.load(Ordering::Acquire), ATTEMPTS_PER_SERVER);
        }
        for task in tasks {
            task.abort();
        }
    }

    #[tokio::test]
    async fn lookup_deadline_bounds_tcp_fallback_and_cname_followups() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Part 1: Truncated UDP with stalling TCP fallback stays inside lookup_timeout.
        let (trunc_udp, trunc_tcp, trunc_addr) = bind_dns_test_server().await;
        let trunc_udp_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = trunc_udp.recv_from(&mut wire).await {
                let request = Message::from_vec(&wire[..length]).unwrap();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.metadata.truncation = true;
                response.queries = request.queries;
                let _ = trunc_udp.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });
        let trunc_tcp_task = tokio::spawn(async move {
            let mut request_buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((mut stream, _)) = trunc_tcp.accept().await {
                // Consume the request frame and keep the socket open without replying
                // until the client closes on timeout.
                while matches!(stream.read(&mut request_buf).await, Ok(n) if n > 0) {}
            }
        });

        let trunc_resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![trunc_addr],
            Duration::from_millis(200),
            Duration::from_millis(300),
        );
        let started = tokio::time::Instant::now();
        assert!(matches!(
            trunc_resolver
                .resolve(
                    &NormalizedName::parse("trunc.example").unwrap(),
                    AddressFamily::Ipv4,
                )
                .await,
            Err(ResolveError::Timeout)
        ));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "TCP fallback exceeded lookup deadline: {:?}",
            started.elapsed()
        );
        trunc_udp_task.abort();
        trunc_tcp_task.abort();

        // Part 2: CNAME follow-up prefers the server that answered the first hop
        // rather than re-burning budget on a silent primary, and stalls stay bounded.
        let silent_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_udp.local_addr().unwrap();
        let silent_hits = Arc::new(AtomicUsize::new(0));
        let silent_task_hits = Arc::clone(&silent_hits);
        let silent_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while silent_udp.recv_from(&mut wire).await.is_ok() {
                silent_task_hits.fetch_add(1, Ordering::AcqRel);
            }
        });

        let cname_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cname_addr = cname_udp.local_addr().unwrap();
        let cname_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = cname_udp.recv_from(&mut wire).await {
                let request = Message::from_vec(&wire[..length]).unwrap();
                let qname = canonical_name(&request.queries[0].name);
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                match qname.as_str() {
                    "alias.example" => {
                        response.add_answer(Record::from_rdata(
                            request.queries[0].name.clone(),
                            30,
                            RData::CNAME(CNAME(Name::from_ascii("target.example.").unwrap())),
                        ));
                    }
                    "target.example" => {
                        response.add_answer(Record::from_rdata(
                            request.queries[0].name.clone(),
                            30,
                            RData::A(A::new(198, 51, 100, 44)),
                        ));
                    }
                    "stalled-alias.example" => {
                        response.add_answer(Record::from_rdata(
                            request.queries[0].name.clone(),
                            30,
                            RData::CNAME(CNAME(Name::from_ascii("stalled.example.").unwrap())),
                        ));
                    }
                    _ => continue,
                }
                let _ = cname_udp.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        let cname_resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![silent_addr, cname_addr],
            Duration::from_millis(120),
            Duration::from_millis(480),
        );
        let started = tokio::time::Instant::now();
        let answer = cname_resolver
            .resolve(
                &NormalizedName::parse("alias.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .expect("CNAME follow-up must reuse the answering secondary");
        assert_eq!(
            answer.addresses,
            ["198.51.100.44".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            silent_hits.load(Ordering::Acquire),
            ATTEMPTS_PER_SERVER,
            "CNAME follow-up must not retry the silent primary before the answering secondary"
        );
        assert!(started.elapsed() < Duration::from_millis(480));

        let stall_start = tokio::time::Instant::now();
        assert!(matches!(
            cname_resolver
                .resolve(
                    &NormalizedName::parse("stalled-alias.example").unwrap(),
                    AddressFamily::Ipv4,
                )
                .await,
            Err(ResolveError::Timeout)
        ));
        assert!(
            stall_start.elapsed() < Duration::from_millis(700),
            "stalled CNAME follow-up exceeded lookup deadline: {:?}",
            stall_start.elapsed()
        );

        silent_task.abort();
        cname_task.abort();
    }

    #[derive(Clone)]
    enum Ipv4OnlyMode {
        Prefix(Nat64Prefix),
        ServFail,
        Silent,
        InvalidAaaa,
    }

    struct ScriptedDns64State {
        active: bool,
        prefix: Nat64Prefix,
        ipv4only_mode: Ipv4OnlyMode,
        ipv4only_queries: usize,
    }

    fn embed_ipv4_under_96(prefix: Nat64Prefix, ipv4: std::net::Ipv4Addr) -> std::net::Ipv6Addr {
        let mut octets = prefix.net().network().octets();
        octets[12..16].copy_from_slice(&ipv4.octets());
        std::net::Ipv6Addr::from(octets)
    }

    async fn spawn_scripted_dns64_server(
        prefix: &str,
    ) -> (
        SocketAddr,
        std::sync::Arc<Mutex<ScriptedDns64State>>,
        tokio::task::JoinHandle<()>,
    ) {
        use hickory_proto::rr::rdata::AAAA;

        let parsed_prefix: Nat64Prefix = prefix.parse().unwrap();
        let state = std::sync::Arc::new(Mutex::new(ScriptedDns64State {
            active: true,
            prefix: parsed_prefix,
            ipv4only_mode: Ipv4OnlyMode::Prefix(parsed_prefix),
            ipv4only_queries: 0,
        }));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let task_state = std::sync::Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let (active, prefix, ipv4only_mode) = {
                    let mut guard = task_state.lock().unwrap();
                    if name == "ipv4only.arpa" && query.query_type == RecordType::AAAA {
                        guard.ipv4only_queries += 1;
                    }
                    (guard.active, guard.prefix, guard.ipv4only_mode.clone())
                };
                if !active {
                    continue;
                }
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if name == "ipv4only.arpa" && query.query_type == RecordType::AAAA {
                    match ipv4only_mode {
                        Ipv4OnlyMode::Prefix(nat64_prefix) => {
                            let synth = embed_ipv4_under_96(
                                nat64_prefix,
                                std::net::Ipv4Addr::new(192, 0, 0, 170),
                            );
                            response.add_answer(Record::from_rdata(
                                query.name.clone(),
                                60,
                                RData::AAAA(AAAA(synth)),
                            ));
                        }
                        Ipv4OnlyMode::ServFail => {
                            response.metadata.response_code = ResponseCode::ServFail;
                        }
                        Ipv4OnlyMode::Silent => continue,
                        Ipv4OnlyMode::InvalidAaaa => {
                            response.add_answer(Record::from_rdata(
                                query.name.clone(),
                                60,
                                RData::AAAA(AAAA("2001:db8::1".parse().unwrap())),
                            ));
                        }
                    }
                } else if query.query_type == RecordType::AAAA {
                    let v4 = match name.as_str() {
                        "private.wild.example" | "private.allowed.example" => {
                            Some(std::net::Ipv4Addr::new(10, 0, 0, 5))
                        }
                        "metadata.example" => Some(std::net::Ipv4Addr::new(169, 254, 169, 254)),
                        "public.wild.example" => Some(std::net::Ipv4Addr::new(104, 16, 132, 229)),
                        _ => None,
                    };
                    if let Some(v4) = v4 {
                        let synth = embed_ipv4_under_96(prefix, v4);
                        response.add_answer(Record::from_rdata(
                            query.name.clone(),
                            30,
                            RData::AAAA(AAAA(synth)),
                        ));
                    }
                } else if query.query_type == RecordType::A && name == "public.wild.example" {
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

    fn dns64_policy_service(
        resolver: SocketTrustedResolver,
    ) -> super::super::PolicyDnsService<SocketTrustedResolver> {
        use crate::opa::OpaEngine;
        use crate::policy_dns::{
            PolicyDnsService, ResolvedEndpointStore, StoreConfig, SyntheticPools,
        };
        use std::net::{Ipv4Addr, Ipv6Addr};

        const POLICY: &str = r"
version: 1
network_policies:
  dns64_test:
    name: dns64_test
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
        let engine = std::sync::Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), POLICY)
                .unwrap(),
        );
        let pools = SyntheticPools::new(
            Ipv4Addr::new(198, 18, 0, 10)..=Ipv4Addr::new(198, 18, 0, 50),
            "fd00:64::10".parse::<Ipv6Addr>().unwrap()..="fd00:64::50".parse::<Ipv6Addr>().unwrap(),
        )
        .unwrap();
        let store = std::sync::Arc::new(ResolvedEndpointStore::new(
            StoreConfig::new(pools, 64).unwrap(),
        ));
        PolicyDnsService::new(engine, resolver, store, None)
    }

    #[tokio::test]
    async fn dns64_prefix_syncs_before_filtering_across_startup_reload_and_failover() {
        use crate::policy_dns::PolicyDnsError;

        let prefix_a = "3fff:6410:1::/96";
        let prefix_b = "3fff:6410:2::/96";
        let prefix_c = "3fff:6410:3::/96";
        let prefix_a2 = "3fff:6410:4::/96";

        for probe in [
            "3fff:6410:1::a00:5",
            "3fff:6410:2::a00:5",
            "3fff:6410:3::a00:5",
            "3fff:6410:4::a00:5",
        ] {
            let v6: std::net::Ipv6Addr = probe.parse().unwrap();
            assert_eq!(
                nat64::embedded_ipv4(v6),
                None,
                "test prefix must not be pre-registered before startup: {probe}"
            );
        }

        let (addr_a, state_a, task_a) = spawn_scripted_dns64_server(prefix_a).await;
        let (addr_b, state_b, task_b) = spawn_scripted_dns64_server(prefix_b).await;
        let (addr_c, state_c, task_c) = spawn_scripted_dns64_server(prefix_c).await;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        std::fs::write(&path, format!("nameserver {addr_a}\n")).unwrap();

        let resolver = SocketTrustedResolver::from_resolv_conf_with_socket_addrs_and_timeouts(
            &path,
            Duration::from_millis(40),
            Duration::from_millis(500),
        )
        .unwrap();
        let service = dns64_policy_service(resolver);

        // 1. Startup on server A: prefix A is discovered before filtering the first AAAA answer.
        let now = std::time::Instant::now();
        assert!(matches!(
            service
                .answer_query("private.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        assert_eq!(
            nat64::embedded_ipv4("3fff:6410:1::a00:5".parse().unwrap()),
            Some(std::net::Ipv4Addr::new(10, 0, 0, 5))
        );
        assert!(matches!(
            service
                .answer_query("metadata.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        let allowed_a = service
            .answer_query("private.allowed.example", AddressFamily::Ipv6, now)
            .await
            .expect("IPv4 allowed_ips must cover DNS64-embedded address on startup");
        assert_eq!(
            service
                .store()
                .lookup(allowed_a.address, 443, now)
                .unwrap()
                .record
                .pinned_addresses,
            vec!["3fff:6410:1::a00:5".parse::<IpAddr>().unwrap()]
        );
        let public_a = service
            .answer_query("public.wild.example", AddressFamily::Ipv6, now)
            .await
            .expect("public embedded IPv4 must remain allowed");
        assert_eq!(
            service
                .store()
                .lookup(public_a.address, 443, now)
                .unwrap()
                .record
                .pinned_addresses,
            vec!["3fff:6410:1::6810:84e5".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(state_a.lock().unwrap().ipv4only_queries, 1);

        // 2. Reload resolv.conf to [server B, server C]: server B uses a new NAT64 prefix.
        std::fs::write(&path, format!("nameserver {addr_b}\nnameserver {addr_c}\n")).unwrap();
        assert!(matches!(
            service
                .answer_query("private.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        assert_eq!(
            nat64::embedded_ipv4("3fff:6410:2::a00:5".parse().unwrap()),
            Some(std::net::Ipv4Addr::new(10, 0, 0, 5))
        );
        assert!(matches!(
            service
                .answer_query("metadata.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        let allowed_b = service
            .answer_query("private.allowed.example", AddressFamily::Ipv6, now)
            .await
            .expect("IPv4 allowed_ips must hold after resolv.conf reload");
        assert_eq!(
            service
                .store()
                .lookup(allowed_b.address, 443, now)
                .unwrap()
                .record
                .pinned_addresses,
            vec!["3fff:6410:2::a00:5".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(state_b.lock().unwrap().ipv4only_queries, 1);

        // 3. Failover to server C while server B is silent: server C uses prefix C.
        state_b.lock().unwrap().active = false;
        assert!(matches!(
            service
                .answer_query("private.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        assert_eq!(
            nat64::embedded_ipv4("3fff:6410:3::a00:5".parse().unwrap()),
            Some(std::net::Ipv4Addr::new(10, 0, 0, 5))
        );
        assert!(matches!(
            service
                .answer_query("metadata.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        let public_c = service
            .answer_query("public.wild.example", AddressFamily::Ipv6, now)
            .await
            .expect("public embedded IPv4 must resolve after failover");
        assert_eq!(
            service
                .store()
                .lookup(public_c.address, 443, now)
                .unwrap()
                .record
                .pinned_addresses,
            vec!["3fff:6410:3::6810:84e5".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(state_c.lock().unwrap().ipv4only_queries, 1);

        // 4. Reload back to server A after its NAT64 prefix rotated to prefix_a2.
        {
            let mut guard = state_a.lock().unwrap();
            let rotated: Nat64Prefix = prefix_a2.parse().unwrap();
            guard.prefix = rotated;
            guard.ipv4only_mode = Ipv4OnlyMode::Prefix(rotated);
        }
        std::fs::write(&path, format!("nameserver {addr_a}\n")).unwrap();
        assert!(matches!(
            service
                .answer_query("private.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        assert_eq!(
            nat64::embedded_ipv4("3fff:6410:4::a00:5".parse().unwrap()),
            Some(std::net::Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(state_a.lock().unwrap().ipv4only_queries, 2);

        task_a.abort();
        task_b.abort();
        task_c.abort();
    }

    #[tokio::test]
    async fn dns64_discovery_failure_fails_closed_for_ipv6_while_ipv4_continues() {
        use crate::policy_dns::PolicyDnsError;

        let prefix = "3fff:6410:5::/96";
        assert_eq!(
            nat64::embedded_ipv4("3fff:6410:5::a00:5".parse().unwrap()),
            None
        );

        let (addr, state, task) = spawn_scripted_dns64_server(prefix).await;
        let resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![addr],
            Duration::from_millis(30),
            Duration::from_millis(120),
        );
        let service = dns64_policy_service(resolver);
        let now = std::time::Instant::now();

        for (label, mode) in [
            ("servfail", Ipv4OnlyMode::ServFail),
            ("timeout", Ipv4OnlyMode::Silent),
            ("invalid_aaaa", Ipv4OnlyMode::InvalidAaaa),
        ] {
            state.lock().unwrap().ipv4only_mode = mode;

            assert!(
                matches!(
                    service
                        .answer_query("private.wild.example", AddressFamily::Ipv6, now)
                        .await,
                    Err(PolicyDnsError::Resolver(_))
                ),
                "{label}: IPv6 private query must fail closed when NAT64 discovery fails"
            );
            assert!(
                matches!(
                    service
                        .answer_query("public.wild.example", AddressFamily::Ipv6, now)
                        .await,
                    Err(PolicyDnsError::Resolver(_))
                ),
                "{label}: IPv6 public query must fail closed when NAT64 discovery fails"
            );
            // IPv4 resolution does not depend on NAT64 discovery and continues working.
            let v4 = service
                .answer_query("public.wild.example", AddressFamily::Ipv4, now)
                .await
                .expect("IPv4 must continue while IPv6 NAT64 discovery fails");
            assert_eq!(
                service
                    .store()
                    .lookup(v4.address, 443, now)
                    .unwrap()
                    .record
                    .pinned_addresses,
                vec!["104.16.132.229".parse::<IpAddr>().unwrap()]
            );
        }

        // Once ipv4only.arpa succeeds, the prefix is registered and IPv6 filtering resumes.
        state.lock().unwrap().ipv4only_mode = Ipv4OnlyMode::Prefix(prefix.parse().unwrap());
        assert!(matches!(
            service
                .answer_query("private.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        let recovered = service
            .answer_query("public.wild.example", AddressFamily::Ipv6, now)
            .await
            .expect("IPv6 must recover once NAT64 discovery succeeds");
        assert_eq!(
            service
                .store()
                .lookup(recovered.address, 443, now)
                .unwrap()
                .record
                .pinned_addresses,
            vec!["3fff:6410:5::6810:84e5".parse::<IpAddr>().unwrap()]
        );

        task.abort();
    }

    #[tokio::test]
    async fn dns64_in_place_resolv_conf_rewrite_revalidates_nat64_prefix() {
        use crate::policy_dns::PolicyDnsError;

        let prefix_1 = "3fff:6410:6::/96";
        let prefix_2 = "3fff:6410:7::/96";
        let (addr, state, task) = spawn_scripted_dns64_server(prefix_1).await;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        std::fs::write(&path, format!("nameserver {addr}\n")).unwrap();

        let resolver = SocketTrustedResolver::from_resolv_conf_with_socket_addrs_and_timeouts(
            &path,
            Duration::from_millis(40),
            Duration::from_millis(400),
        )
        .unwrap();
        let service = dns64_policy_service(resolver);
        let now = std::time::Instant::now();

        assert!(matches!(
            service
                .answer_query("private.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        assert_eq!(state.lock().unwrap().ipv4only_queries, 1);

        // Same nameserver IP, new NAT64 prefix behind a rewritten resolv.conf.
        {
            let mut guard = state.lock().unwrap();
            let rotated: Nat64Prefix = prefix_2.parse().unwrap();
            guard.prefix = rotated;
            guard.ipv4only_mode = Ipv4OnlyMode::Prefix(rotated);
        }
        std::fs::write(&path, format!("# network switched\nnameserver {addr}\n")).unwrap();

        assert!(matches!(
            service
                .answer_query("private.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        assert_eq!(
            nat64::embedded_ipv4("3fff:6410:7::a00:5".parse().unwrap()),
            Some(std::net::Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(state.lock().unwrap().ipv4only_queries, 2);

        task.abort();
    }
}
