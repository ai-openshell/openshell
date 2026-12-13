// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Bounded DNS exchange with trusted upstream resolvers.
//!
//! Tracks up to [`MAX_UPSTREAM_SERVERS`] usable literal `nameserver` entries
//! from `/etc/resolv.conf` (reloading on metadata change while retaining the
//! last valid list) or an explicitly pinned resolver, retries timeouts and
//! transport failures primary-first within a bounded shared lookup deadline,
//! and caches RFC 7050 (`ipv4only.arpa`) NAT64 discovery per
//! `(generation, active_server)`.

use super::name::NormalizedName;
use crate::identity::FileFingerprint;
use crate::telemetry::egress_emit;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use miette::Result;
use openshell_core::net::connect_tcp_nodelay_best_effort;
use openshell_core::net::nat64::{self, Nat64Prefix};
use openshell_ocsf::{ConfigStateChangeBuilder, SeverityId, StateId, StatusId};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout, timeout_at};

pub(crate) const DEFAULT_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(2);
/// Shared deadline across retries and failover for a single policy DNS lookup,
/// leaving delivery headroom inside the 10-second mediated DNS relay timeout.
pub(crate) const DEFAULT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
pub(crate) const MAX_DNS_MESSAGE_BYTES: usize = 8 * 1024;
pub(crate) const MAX_RETAINED_ADDRESSES: usize = 16;
pub(crate) const MAX_CNAME_HOPS: usize = 8;
pub(crate) const MAX_UPSTREAM_SERVERS: usize = 3;
pub(crate) const ATTEMPTS_PER_SERVER: usize = 2;
pub(crate) const MAX_TOTAL_ATTEMPTS: usize = MAX_UPSTREAM_SERVERS * ATTEMPTS_PER_SERVER;
const STAT_COOLDOWN: Duration = Duration::from_secs(1);
const MIN_NAT64_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_NAT64_CACHE_TTL: Duration = Duration::from_secs(300);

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
    #[error("trusted DNS upstream changed during resolution")]
    UpstreamChanged,
}

fn apply_nat64_probe(
    result: Result<TrustedAnswer, ResolveError>,
) -> Result<(Vec<Nat64Prefix>, Duration), ResolveError> {
    let parsed = match result {
        Ok(answer) => extract_discovered_prefixes(&answer.addresses).map(|prefixes| {
            (
                prefixes,
                answer.ttl.clamp(MIN_NAT64_CACHE_TTL, MAX_NAT64_CACHE_TTL),
            )
        }),
        Err(ResolveError::NoData | ResolveError::NxDomain) => Ok((Vec::new(), MAX_NAT64_CACHE_TTL)),
        Err(error) => Err(error),
    };
    match parsed {
        Ok((prefixes, ttl)) => {
            nat64::replace_discovered_prefixes(prefixes.clone());
            Ok((prefixes, ttl))
        }
        Err(error) => {
            nat64::mark_discovery_unverified();
            Err(error)
        }
    }
}

pub(crate) trait TrustedResolver: Send + Sync {
    fn resolve(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
    ) -> impl Future<Output = Result<TrustedAnswer, ResolveError>> + Send;

    fn discover_nat64(
        &self,
    ) -> impl Future<Output = Result<Vec<Nat64Prefix>, ResolveError>> + Send {
        async move {
            let name = NormalizedName::parse("ipv4only.arpa").expect("static name is valid");
            apply_nat64_probe(self.resolve(&name, AddressFamily::Ipv6).await)
                .map(|(prefixes, _)| prefixes)
        }
    }

    fn ensure_nat64_current(&self) -> impl Future<Output = Result<u64, ResolveError>> + Send {
        std::future::ready(Ok(self.upstream_epoch()))
    }

    fn upstream_epoch(&self) -> u64 {
        0
    }

    fn lookup_timeout(&self) -> Duration {
        DEFAULT_LOOKUP_TIMEOUT
    }
}

#[derive(Debug)]
struct ResolverState {
    servers: Arc<[SocketAddr]>,
    fingerprint: Option<FileFingerprint>,
    last_stat_at: Option<Instant>,
    upstream_epoch: u64,
    active_server: Option<SocketAddr>,
    verified_until: Option<Instant>,
    discovered_prefixes: Vec<Nat64Prefix>,
}

impl ResolverState {
    fn advance_upstream(&mut self, active_server: Option<SocketAddr>) {
        self.upstream_epoch = self.upstream_epoch.saturating_add(1);
        self.active_server = active_server;
        self.verified_until = None;
        self.discovered_prefixes.clear();
        nat64::mark_discovery_unverified();
    }

    fn nat64_is_fresh(&self, pinned: Option<SocketAddr>, now: Instant) -> bool {
        let server_matches = pinned.map_or_else(
            || self.active_server.is_some(),
            |s| self.active_server == Some(s),
        );
        server_matches
            && self.verified_until.is_some_and(|until| now < until)
            && !nat64::is_discovery_unverified()
    }

    fn check_nat64_cache(
        &self,
        pinned: Option<SocketAddr>,
        now: Instant,
    ) -> Result<bool, ResolveError> {
        if pinned.is_some_and(|server| !self.servers.contains(&server)) {
            return Err(ResolveError::UpstreamChanged);
        }
        Ok(self.nat64_is_fresh(pinned, now))
    }
}

#[derive(Debug)]
enum Nat64Check {
    Verified,
    Unverified(ResolveError),
}

/// Trusted DNS client using host `/etc/resolv.conf` upstreams or one
/// operator-supplied upstream socket address.
#[derive(Debug, Clone)]
pub(crate) struct SocketTrustedResolver(Arc<SocketTrustedResolverInner>);

#[derive(Debug)]
struct SocketTrustedResolverInner {
    resolv_conf_path: Option<PathBuf>,
    reload_gate: tokio::sync::Mutex<()>,
    nat64_gate: tokio::sync::Mutex<()>,
    state: Mutex<ResolverState>,
    exchange_timeout: Duration,
    lookup_timeout: Duration,
}

impl SocketTrustedResolver {
    pub(crate) fn new(server: SocketAddr) -> Self {
        Self::from_parts(
            vec![server],
            None,
            None,
            DEFAULT_EXCHANGE_TIMEOUT,
            DEFAULT_LOOKUP_TIMEOUT,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_timeout(server: SocketAddr, exchange_timeout: Duration) -> Self {
        let lookup_timeout =
            exchange_timeout.saturating_mul(u32::try_from(MAX_TOTAL_ATTEMPTS).unwrap());
        Self::from_parts(vec![server], None, None, exchange_timeout, lookup_timeout)
    }

    async fn exchange(
        &self,
        server: SocketAddr,
        name: Name,
        record_type: RecordType,
        attempt_timeout: Duration,
    ) -> Result<Message, ResolveError> {
        let query = Query::query(name, record_type);
        let mut request = Message::query();
        let id = request.metadata.id;
        request.metadata.recursion_desired = true;
        request.queries.push(query.clone());
        let wire = request.to_vec().map_err(|_| ResolveError::Malformed)?;

        let deadline = Instant::now() + attempt_timeout;
        let udp_response = self.udp_exchange(server, &wire, deadline).await?;
        let response = parse_response(&udp_response, id, &query)?;
        if response.metadata.truncation {
            let tcp_response = self.tcp_exchange(server, &wire, deadline).await?;
            parse_response(&tcp_response, id, &query)
        } else {
            Ok(response)
        }
    }

    async fn udp_exchange(
        &self,
        server: SocketAddr,
        request: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>, ResolveError> {
        let bind = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(server).await?;

        let rem = || deadline.saturating_duration_since(Instant::now());
        timeout(rem(), socket.send(request))
            .await
            .map_err(|_| ResolveError::Timeout)??;
        let mut response = vec![0_u8; MAX_DNS_MESSAGE_BYTES + 1];
        let received = timeout(rem(), socket.recv(&mut response))
            .await
            .map_err(|_| ResolveError::Timeout)??;
        if received > MAX_DNS_MESSAGE_BYTES {
            return Err(ResolveError::Oversized);
        }
        response.truncate(received);
        Ok(response)
    }

    async fn tcp_exchange(
        &self,
        server: SocketAddr,
        request: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>, ResolveError> {
        let rem = || deadline.saturating_duration_since(Instant::now());
        let mut stream = timeout(rem(), connect_tcp_nodelay_best_effort(server))
            .await
            .map_err(|_| ResolveError::Timeout)??;

        let request_len = u16::try_from(request.len()).map_err(|_| ResolveError::Oversized)?;
        timeout(rem(), stream.write_u16(request_len))
            .await
            .map_err(|_| ResolveError::Timeout)??;
        timeout(rem(), stream.write_all(request))
            .await
            .map_err(|_| ResolveError::Timeout)??;

        let response_len = timeout(rem(), stream.read_u16())
            .await
            .map_err(|_| ResolveError::Timeout)?? as usize;
        if response_len > MAX_DNS_MESSAGE_BYTES {
            return Err(ResolveError::Oversized);
        }
        let mut response = vec![0_u8; response_len];
        timeout(rem(), stream.read_exact(&mut response))
            .await
            .map_err(|_| ResolveError::Timeout)??;
        Ok(response)
    }

    pub(crate) fn from_resolv_conf(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let metadata = std::fs::metadata(&path)
            .map_err(|error| miette::miette!("failed to stat {}: {error}", path.display()))?;
        let contents = std::fs::read_to_string(&path)
            .map_err(|error| miette::miette!("failed to read {}: {error}", path.display()))?;
        let servers = parse_resolv_conf(&contents);
        if servers.is_empty() {
            return Err(miette::miette!(
                "no usable nameserver entries found in {}",
                path.display()
            ));
        }
        Ok(Self::from_parts(
            servers,
            Some(path),
            Some(FileFingerprint::from_metadata(&metadata)),
            DEFAULT_EXCHANGE_TIMEOUT,
            DEFAULT_LOOKUP_TIMEOUT,
        ))
    }

    pub(crate) fn servers_snapshot(&self) -> Vec<SocketAddr> {
        self.lock_state().servers.to_vec()
    }

    fn from_parts(
        servers: Vec<SocketAddr>,
        resolv_conf_path: Option<PathBuf>,
        fingerprint: Option<FileFingerprint>,
        exchange_timeout: Duration,
        lookup_timeout: Duration,
    ) -> Self {
        let last_stat_at = fingerprint.as_ref().map(|_| Instant::now());
        Self(Arc::new(SocketTrustedResolverInner {
            resolv_conf_path,
            reload_gate: tokio::sync::Mutex::new(()),
            nat64_gate: tokio::sync::Mutex::new(()),
            state: Mutex::new(ResolverState {
                servers: servers.into(),
                fingerprint,
                last_stat_at,
                upstream_epoch: 1,
                active_server: None,
                verified_until: None,
                discovered_prefixes: Vec::new(),
            }),
            exchange_timeout,
            lookup_timeout,
        }))
    }

    fn lock_state(&self) -> MutexGuard<'_, ResolverState> {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn current_servers(&self) -> (Arc<[SocketAddr]>, u64) {
        let state = self.lock_state();
        (Arc::clone(&state.servers), state.upstream_epoch)
    }

    async fn stat_resolv_conf(&self, path: &Path, now: Instant) -> Option<FileFingerprint> {
        let Ok(metadata) = tokio::fs::metadata(path).await else {
            self.lock_state().last_stat_at = Some(now);
            tracing::warn!(path = %path.display(), "failed to stat resolv.conf; retaining previous upstreams");
            return None;
        };
        let fingerprint = FileFingerprint::from_metadata(&metadata);
        let mut state = self.lock_state();
        state.last_stat_at = Some(now);
        (state.fingerprint.as_ref() != Some(&fingerprint)).then_some(fingerprint)
    }

    /// Check `/etc/resolv.conf` metadata asynchronously with a steady-path
    /// cooldown (bypassed when `force` is true on failover) and reload only
    /// when changed, retaining the last valid list on transient errors.
    async fn refresh_resolv_conf(&self, force: bool) -> (Arc<[SocketAddr]>, u64) {
        let Some(path) = self.0.resolv_conf_path.as_ref() else {
            return self.current_servers();
        };
        let now = Instant::now();
        {
            let state = self.lock_state();
            if !force
                && state
                    .last_stat_at
                    .is_some_and(|checked| now.saturating_duration_since(checked) < STAT_COOLDOWN)
            {
                return (Arc::clone(&state.servers), state.upstream_epoch);
            }
        }
        if self.stat_resolv_conf(path, now).await.is_none() {
            return self.current_servers();
        }
        let _reload_guard = self.0.reload_gate.lock().await;
        let Some(fingerprint) = self.stat_resolv_conf(path, Instant::now()).await else {
            return self.current_servers();
        };
        let Ok(contents) = tokio::fs::read_to_string(path).await else {
            tracing::warn!(path = %path.display(), "failed to read resolv.conf; retaining previous upstreams");
            return self.current_servers();
        };
        let parsed: Arc<[SocketAddr]> = parse_resolv_conf(&contents).into();
        let (servers, epoch) = {
            let mut state = self.lock_state();
            state.fingerprint = Some(fingerprint);
            if parsed.is_empty() {
                tracing::warn!(path = %path.display(), "resolv.conf had no usable nameservers; retaining previous upstreams");
                return (Arc::clone(&state.servers), state.upstream_epoch);
            }
            if parsed.as_ref() == state.servers.as_ref() {
                return (Arc::clone(&state.servers), state.upstream_epoch);
            }
            state.servers = Arc::clone(&parsed);
            state.advance_upstream(None);
            (Arc::clone(&state.servers), state.upstream_epoch)
        };
        emit_upstream_updated(&servers);
        (servers, epoch)
    }

    async fn ensure_nat64(
        &self,
        pinned_server: Option<SocketAddr>,
        deadline: Instant,
    ) -> Result<Nat64Check, ResolveError> {
        if self
            .lock_state()
            .check_nat64_cache(pinned_server, Instant::now())?
        {
            return Ok(Nat64Check::Verified);
        }

        // Serialize RFC 7050 re-discovery under one probe mutex bounded by the caller deadline.
        let _gate = timeout_at(deadline, self.0.nat64_gate.lock())
            .await
            .map_err(|_| ResolveError::Timeout)?;

        let (servers, start_epoch) = {
            let mut state = self.lock_state();
            let now = Instant::now();
            if state.check_nat64_cache(pinned_server, now)? {
                return Ok(Nat64Check::Verified);
            }
            if deadline <= now {
                return Err(ResolveError::Timeout);
            }
            if let Some(server) = pinned_server
                && state.active_server != Some(server)
            {
                state.advance_upstream(Some(server));
            }
            let servers = pinned_server
                .map_or_else(|| Arc::clone(&state.servers), |server| Arc::from([server]));
            (servers, state.upstream_epoch)
        };

        let probe_budget = self
            .0
            .exchange_timeout
            .saturating_mul(u32::try_from(ATTEMPTS_PER_SERVER).unwrap())
            .min(self.0.lookup_timeout);
        let ipv4only = NormalizedName::parse("ipv4only.arpa").expect("static name is valid");

        // Bound wait by caller deadline without letting a caller-starved cutoff
        // mark shared discovery unverified.
        let probe_result = timeout_at(
            deadline,
            self.resolve_chain(
                &ipv4only,
                AddressFamily::Ipv6,
                servers,
                start_epoch,
                pinned_server.is_some(),
                Instant::now() + probe_budget,
            ),
        )
        .await
        .map_err(|_| ResolveError::Timeout)?;

        let (probe_answer, answered_server, answered_epoch) = match probe_result {
            Ok((answer, server, epoch)) => (answer, Some(server), epoch),
            Err(error) => (Err(error), pinned_server, start_epoch),
        };

        let mut state = self.lock_state();
        if state.upstream_epoch != answered_epoch
            || answered_server.is_some_and(|server| !state.servers.contains(&server))
        {
            return Err(ResolveError::UpstreamChanged);
        }
        if let Some(server) = answered_server
            && state.active_server != Some(server)
        {
            state.upstream_epoch = state.upstream_epoch.saturating_add(1);
            state.active_server = Some(server);
        }
        match apply_nat64_probe(probe_answer) {
            Ok((prefixes, ttl)) => {
                state.verified_until = Some(Instant::now() + ttl);
                state.discovered_prefixes = prefixes;
                Ok(Nat64Check::Verified)
            }
            Err(error) => {
                state.verified_until = None;
                state.discovered_prefixes.clear();
                Ok(Nat64Check::Unverified(error))
            }
        }
    }

    async fn exchange_raw(
        &self,
        name: Name,
        record_type: RecordType,
        servers: &mut Arc<[SocketAddr]>,
        start_upstream_epoch: &mut u64,
        pinned: bool,
        deadline: Instant,
    ) -> Result<(Option<Message>, SocketAddr), ResolveError> {
        let mut last_failure = ResolveError::Timeout;
        let (mut total_attempts, mut server_idx, mut server_attempts) = (0, 0, 0);
        let mut reloaded_on_failure = false;

        while server_idx < servers.len() && total_attempts < MAX_TOTAL_ATTEMPTS {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ResolveError::Timeout);
            }
            let attempt_timeout = self.0.exchange_timeout.min(remaining);
            let server = servers[server_idx];
            total_attempts += 1;
            server_attempts += 1;

            match self
                .exchange(server, name.clone(), record_type, attempt_timeout)
                .await
            {
                Ok(message) => return Ok((Some(message), server)),
                Err(ResolveError::NxDomain) => return Ok((None, server)),
                Err(error @ (ResolveError::Timeout | ResolveError::Io(_))) => {
                    last_failure = error;
                    if !pinned && !reloaded_on_failure {
                        reloaded_on_failure = true;
                        let (fresh_servers, fresh_epoch) = self.refresh_resolv_conf(true).await;
                        if fresh_epoch != *start_upstream_epoch
                            && fresh_servers.as_ref() != servers.as_ref()
                        {
                            *servers = fresh_servers;
                            *start_upstream_epoch = fresh_epoch;
                            server_idx = 0;
                            server_attempts = 0;
                            continue;
                        }
                    }
                    if server_attempts >= ATTEMPTS_PER_SERVER {
                        server_idx += 1;
                        server_attempts = 0;
                    }
                }
                Err(error) => return Err(error),
            }
        }

        Err(last_failure)
    }

    async fn resolve_chain(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
        mut servers: Arc<[SocketAddr]>,
        mut start_upstream_epoch: u64,
        pinned: bool,
        deadline: Instant,
    ) -> Result<(Result<TrustedAnswer, ResolveError>, SocketAddr, u64), ResolveError> {
        let mut current = name.as_absolute_name();
        let mut visited = BTreeSet::from([canonical_name(&current)]);
        let mut chain_ttl = u32::MAX;
        let mut cname_hops = 0;

        for _ in 0..=MAX_CNAME_HOPS {
            let current_key = canonical_name(&current);
            let (response, server) = self
                .exchange_raw(
                    current.clone(),
                    family.record_type(),
                    &mut servers,
                    &mut start_upstream_epoch,
                    pinned,
                    deadline,
                )
                .await?;
            let Some(response) = response else {
                return Ok((Err(ResolveError::NxDomain), server, start_upstream_epoch));
            };
            let parsed = parse_answer_records(&response, family);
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
                    return Ok((
                        Ok(TrustedAnswer {
                            addresses,
                            ttl: Duration::from_secs(u64::from(chain_ttl.min(address_ttl))),
                        }),
                        server,
                        start_upstream_epoch,
                    ));
                }

                let Some((target, ttl)) = parsed.cnames.get(&cursor) else {
                    return Ok((Err(ResolveError::NoData), server, start_upstream_epoch));
                };
                cname_hops += 1;
                if cname_hops > MAX_CNAME_HOPS {
                    return Err(ResolveError::CnameLimit);
                }
                chain_ttl = chain_ttl.min(*ttl);
                let target_key = canonical_name(target);
                if !visited.insert(target_key.clone()) {
                    return Err(ResolveError::CnameLimit);
                }
                cursor = target_key;

                if !parsed.addresses.contains_key(&cursor) && !parsed.cnames.contains_key(&cursor) {
                    current = target.clone();
                    break;
                }
            }
        }

        Err(ResolveError::CnameLimit)
    }
}

impl TrustedResolver for SocketTrustedResolver {
    async fn resolve(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
    ) -> Result<TrustedAnswer, ResolveError> {
        let deadline = Instant::now() + self.0.lookup_timeout;
        let (servers, start_epoch) = self.refresh_resolv_conf(false).await;
        let (answer, server, _) = self
            .resolve_chain(name, family, servers, start_epoch, false, deadline)
            .await?;
        let answer = answer?;
        if family == AddressFamily::Ipv6 {
            self.ensure_nat64(Some(server), deadline).await?;
        }
        Ok(answer)
    }

    async fn discover_nat64(&self) -> Result<Vec<Nat64Prefix>, ResolveError> {
        let _ = self.refresh_resolv_conf(false).await;
        let deadline = Instant::now() + self.0.lookup_timeout;
        match self.ensure_nat64(None, deadline).await? {
            Nat64Check::Verified => Ok(self.lock_state().discovered_prefixes.clone()),
            Nat64Check::Unverified(error) => Err(error),
        }
    }

    async fn ensure_nat64_current(&self) -> Result<u64, ResolveError> {
        let now = Instant::now();
        {
            let state = self.lock_state();
            let stat_fresh = self.0.resolv_conf_path.is_none()
                || state
                    .last_stat_at
                    .is_some_and(|checked| now.saturating_duration_since(checked) < STAT_COOLDOWN);
            if stat_fresh && state.nat64_is_fresh(None, now) {
                return Ok(state.upstream_epoch);
            }
        }
        let _ = self.refresh_resolv_conf(false).await;
        let deadline = Instant::now() + self.0.lookup_timeout;
        self.ensure_nat64(None, deadline).await?;
        Ok(self.upstream_epoch())
    }

    fn upstream_epoch(&self) -> u64 {
        self.lock_state().upstream_epoch
    }

    fn lookup_timeout(&self) -> Duration {
        self.0.lookup_timeout
    }
}

/// Extract RFC 7050 NAT64 prefixes from an `ipv4only.arpa` AAAA answer,
/// failing closed on empty or non-matching records.
pub(crate) fn extract_discovered_prefixes(
    addresses: &[IpAddr],
) -> Result<Vec<Nat64Prefix>, ResolveError> {
    let mut discovered = Vec::new();
    for &address in addresses {
        let IpAddr::V6(v6) = address else {
            return Err(ResolveError::Malformed);
        };
        let prefix = Nat64Prefix::from_ipv4only_arpa_answer(v6).ok_or(ResolveError::Malformed)?;
        if !discovered.contains(&prefix) {
            discovered.push(prefix);
        }
    }
    if discovered.is_empty() {
        return Err(ResolveError::Malformed);
    }
    Ok(discovered)
}

pub(crate) const fn is_usable_resolver_ip(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_broadcast(),
        IpAddr::V6(_) => true,
    }
}

pub(crate) fn parse_resolv_conf(contents: &str) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut tokens = line.split_ascii_whitespace();
        let (Some("nameserver"), Some(raw_ip)) = (tokens.next(), tokens.next()) else {
            continue;
        };
        let Ok(ip) = raw_ip.parse::<IpAddr>() else {
            continue;
        };
        let ip = ip.to_canonical();
        if !is_usable_resolver_ip(ip) {
            continue;
        }
        let server = SocketAddr::new(ip, 53);
        if !servers.contains(&server) {
            servers.push(server);
            if servers.len() >= MAX_UPSTREAM_SERVERS {
                break;
            }
        }
    }
    servers
}

fn emit_upstream_updated(servers: &[SocketAddr]) {
    let list = servers.iter().map(ToString::to_string).collect::<Vec<_>>();
    egress_emit!(
        ConfigStateChangeBuilder::new(openshell_ocsf::ctx::ctx())
            .severity(SeverityId::Informational)
            .status(StatusId::Success)
            .state(StateId::Enabled, "upstream_updated")
            .unmapped("upstream_servers", serde_json::json!(list))
            .message(format!(
                "Policy DNS upstream resolvers updated from resolv.conf: {}",
                list.join(", "),
            ))
            .build()
    );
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
    use hickory_proto::rr::rdata::{A, AAAA, CNAME};
    use openshell_core::net::set_tcp_nodelay_best_effort;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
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
            RData::AAAA("2001:db8::10".parse::<Ipv6Addr>().unwrap().into()),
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

    async fn spawn_mock_dns<F>(
        handler: F,
    ) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
    where
        F: Fn(&Message) -> Option<Message> + Send + Sync + 'static,
    {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let task_hits = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp.recv_from(&mut wire).await {
                task_hits.fetch_add(1, Ordering::AcqRel);
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                if let Some(response) = handler(&request)
                    && let Ok(bytes) = response.to_vec()
                {
                    let _ = udp.send_to(&bytes, peer).await;
                }
            }
        });
        (addr, hits, task)
    }

    fn dns_response(request: &Message, code: ResponseCode, records: Vec<Record>) -> Message {
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.metadata.response_code = code;
        response.queries = request.queries.clone();
        for record in records {
            response.add_answer(record);
        }
        response
    }

    fn write_resolv_conf_atomic(path: &Path, contents: &str) {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, contents).unwrap();
        std::fs::rename(&tmp, path).unwrap();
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

    #[tokio::test]
    async fn resolv_conf_reload_picks_up_changes_and_retains_last_good_list() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        assert!(SocketTrustedResolver::from_resolv_conf(&path).is_err());

        std::fs::write(&path, "# empty\nnameserver 0.0.0.0\n").unwrap();
        assert!(SocketTrustedResolver::from_resolv_conf(&path).is_err());

        std::fs::write(&path, "nameserver 192.0.2.1\nnameserver 192.0.2.2\n").unwrap();
        let resolver = SocketTrustedResolver::from_resolv_conf(&path).unwrap();
        assert_eq!(
            resolver.servers_snapshot(),
            vec![
                "192.0.2.1:53".parse::<SocketAddr>().unwrap(),
                "192.0.2.2:53".parse::<SocketAddr>().unwrap(),
            ]
        );

        write_resolv_conf_atomic(&path, "nameserver 198.51.100.9\n");
        // Steady-path refresh honors the stat cooldown; forced failover refresh reloads immediately.
        assert_eq!(resolver.refresh_resolv_conf(false).await.1, 1);
        assert_eq!(resolver.refresh_resolv_conf(true).await.1, 2);
        assert_eq!(
            resolver.servers_snapshot(),
            vec!["198.51.100.9:53".parse::<SocketAddr>().unwrap()]
        );

        // Empty or missing resolv.conf retains the last valid list.
        write_resolv_conf_atomic(&path, "# transiently empty during VPN switch\n");
        assert_eq!(resolver.refresh_resolv_conf(true).await.1, 2);
        assert_eq!(
            resolver.servers_snapshot(),
            vec!["198.51.100.9:53".parse::<SocketAddr>().unwrap()]
        );

        std::fs::remove_file(&path).unwrap();
        assert_eq!(resolver.refresh_resolv_conf(true).await.1, 2);
        assert_eq!(
            resolver.servers_snapshot(),
            vec!["198.51.100.9:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn primary_first_retry_failover_and_immediate_explicit_errors() {
        let name = NormalizedName::parse("api.example").unwrap();
        let (silent, silent_hits, silent_task) = spawn_mock_dns(|_| None).await;
        let (healthy, healthy_hits, healthy_task) = spawn_mock_dns(|req| {
            Some(dns_response(
                req,
                ResponseCode::NoError,
                vec![Record::from_rdata(
                    req.queries[0].name.clone(),
                    30,
                    RData::A(A::new(203, 0, 113, 42)),
                )],
            ))
        })
        .await;

        let resolver = SocketTrustedResolver::from_parts(
            vec![silent, healthy],
            None,
            None,
            Duration::from_millis(20),
            Duration::from_millis(500),
        );
        let answer = resolver.resolve(&name, AddressFamily::Ipv4).await.unwrap();
        assert_eq!(
            answer.addresses,
            [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]
        );
        assert_eq!(silent_hits.load(Ordering::Acquire), ATTEMPTS_PER_SERVER);
        assert_eq!(healthy_hits.load(Ordering::Acquire), 1);

        // Explicit DNS errors return immediately without failing over.
        for code in [
            ResponseCode::NXDomain,
            ResponseCode::Refused,
            ResponseCode::ServFail,
        ] {
            let (err_srv, err_hits, err_task) =
                spawn_mock_dns(move |req| Some(dns_response(req, code, Vec::new()))).await;
            let before_secondary = healthy_hits.load(Ordering::Acquire);
            let resolver = SocketTrustedResolver::from_parts(
                vec![err_srv, healthy],
                None,
                None,
                Duration::from_millis(50),
                Duration::from_millis(500),
            );
            let result = resolver.resolve(&name, AddressFamily::Ipv4).await;
            if code == ResponseCode::NXDomain {
                assert!(matches!(result, Err(ResolveError::NxDomain)));
            } else {
                assert!(matches!(result, Err(ResolveError::Response(c)) if c == code));
            }
            assert_eq!(err_hits.load(Ordering::Acquire), 1);
            assert_eq!(healthy_hits.load(Ordering::Acquire), before_secondary);
            err_task.abort();
        }

        silent_task.abort();
        healthy_task.abort();
    }

    #[tokio::test]
    async fn shared_lookup_deadline_bounds_failover_within_budget() {
        assert_eq!(DEFAULT_EXCHANGE_TIMEOUT, Duration::from_secs(2));
        assert_eq!(DEFAULT_LOOKUP_TIMEOUT, Duration::from_secs(8));

        let name = NormalizedName::parse("budget.example").unwrap();
        let (silent1, hits1, task1) = spawn_mock_dns(|_| None).await;
        let (silent2, hits2, task2) = spawn_mock_dns(|_| None).await;
        let (silent3, hits3, task3) = spawn_mock_dns(|_| None).await;

        let resolver = SocketTrustedResolver::from_parts(
            vec![silent1, silent2, silent3],
            None,
            None,
            Duration::from_millis(30),
            Duration::from_millis(120),
        );
        let started = Instant::now();
        let err = resolver
            .resolve(&name, AddressFamily::Ipv4)
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(matches!(err, ResolveError::Timeout));
        assert!(elapsed >= Duration::from_millis(90), "elapsed={elapsed:?}");
        assert!(elapsed < Duration::from_millis(400), "elapsed={elapsed:?}");
        let total = hits1.load(Ordering::Acquire)
            + hits2.load(Ordering::Acquire)
            + hits3.load(Ordering::Acquire);
        assert!((2..=MAX_TOTAL_ATTEMPTS).contains(&total), "total={total}");

        task1.abort();
        task2.abort();
        task3.abort();
    }

    async fn spawn_nat64_mock(
        ipv4only_ip: Option<Ipv6Addr>,
        answer_ip: Ipv6Addr,
    ) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        spawn_mock_dns(move |req| {
            let is_probe = req.queries[0]
                .name
                .to_ascii()
                .eq_ignore_ascii_case("ipv4only.arpa.");
            if is_probe {
                let Some(ip) = ipv4only_ip else {
                    return Some(dns_response(req, ResponseCode::ServFail, Vec::new()));
                };
                return Some(dns_response(
                    req,
                    ResponseCode::NoError,
                    vec![Record::from_rdata(
                        req.queries[0].name.clone(),
                        120,
                        RData::AAAA(AAAA(ip)),
                    )],
                ));
            }
            Some(dns_response(
                req,
                ResponseCode::NoError,
                vec![Record::from_rdata(
                    req.queries[0].name.clone(),
                    120,
                    RData::AAAA(AAAA(answer_ip)),
                )],
            ))
        })
        .await
    }

    #[tokio::test]
    async fn nat64_discovery_caches_reprobes_on_failover_and_recovers_after_failure() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let target = NormalizedName::parse("svc.example").unwrap();
        let p1: Nat64Prefix = "3fff:7101::/96".parse().unwrap();
        let p2: Nat64Prefix = "3fff:7102::/96".parse().unwrap();
        let configured: Nat64Prefix = "3fff:7109::/96".parse().unwrap();
        nat64::register_network_prefix(configured);

        let (srv1, hits1, task1) = spawn_nat64_mock(
            Some("3fff:7101::c000:aa".parse().unwrap()),
            "3fff:7101::6810:84e5".parse().unwrap(),
        )
        .await;
        let (srv2, hits2, task2) = spawn_nat64_mock(
            Some("3fff:7102::c000:aa".parse().unwrap()),
            "3fff:7102::6810:84e5".parse().unwrap(),
        )
        .await;
        let (srv_fail, _, task_fail) =
            spawn_nat64_mock(None, "2001:4860:4860::8888".parse().unwrap()).await;

        // 1. Startup discover_nat64 primes cache; subsequent IPv6 resolve and check reuse it.
        let resolver = SocketTrustedResolver::from_parts(
            vec![srv1, srv2],
            None,
            None,
            Duration::from_millis(25),
            Duration::from_millis(400),
        );
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p1]);
        let epoch1 = resolver.upstream_epoch();
        resolver
            .resolve(&target, AddressFamily::Ipv6)
            .await
            .unwrap();
        resolver.ensure_nat64_current().await.unwrap();
        assert_eq!(hits1.load(Ordering::Acquire), 2);
        assert_eq!(
            nat64::classify("3fff:7101::a9fe:a9fe".parse().unwrap()),
            nat64::Classification::Translated(Ipv4Addr::new(169, 254, 169, 254))
        );

        // 2. Failover to srv2 re-probes once, bumps epoch, and replaces p1 with p2.
        task1.abort();
        let (silent_srv1, _, task_silent1) = spawn_mock_dns(|_| None).await;
        resolver.lock_state().servers = Arc::from([silent_srv1, srv2]);
        resolver
            .resolve(&target, AddressFamily::Ipv6)
            .await
            .unwrap();
        assert!(resolver.upstream_epoch() > epoch1);
        assert_eq!(hits2.load(Ordering::Acquire), 2);
        resolver.ensure_nat64_current().await.unwrap();
        assert_eq!(hits2.load(Ordering::Acquire), 2);
        assert_eq!(
            nat64::classify("3fff:7101::a9fe:a9fe".parse().unwrap()),
            nat64::Classification::Native
        );
        assert_eq!(
            nat64::classify("3fff:7102::a9fe:a9fe".parse().unwrap()),
            nat64::Classification::Translated(Ipv4Addr::new(169, 254, 169, 254))
        );

        // 3. Caller-starved deadline returns Timeout without marking shared NAT64 unverified.
        let (drop_probe, _, task_drop) = spawn_mock_dns(|_| None).await;
        let starved = SocketTrustedResolver::from_parts(
            vec![drop_probe],
            None,
            None,
            Duration::from_millis(200),
            Duration::from_secs(1),
        );
        {
            let mut state = starved.lock_state();
            state.active_server = Some(drop_probe);
            state.verified_until = Some(Instant::now() - Duration::from_secs(1));
        }
        let err = starved
            .ensure_nat64(Some(drop_probe), Instant::now() + Duration::from_millis(20))
            .await
            .unwrap_err();
        assert!(matches!(err, ResolveError::Timeout));
        assert!(!nat64::is_discovery_unverified());

        // 4. Failed ipv4only.arpa marks Unverified (keeping configured prefixes), then recovers.
        {
            let mut state = resolver.lock_state();
            state.servers = Arc::from([srv_fail]);
            state.advance_upstream(None);
        }
        resolver
            .resolve(&target, AddressFamily::Ipv6)
            .await
            .unwrap();
        assert!(nat64::is_discovery_unverified());
        assert_eq!(
            nat64::classify("2001:4860:4860::8888".parse().unwrap()),
            nat64::Classification::Unverified
        );
        assert_eq!(
            nat64::classify("3fff:7109::6810:84e5".parse().unwrap()),
            nat64::Classification::Translated(Ipv4Addr::new(104, 16, 132, 229))
        );

        {
            let mut state = resolver.lock_state();
            state.servers = Arc::from([srv2]);
            state.advance_upstream(None);
        }
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p2]);
        assert!(!nat64::is_discovery_unverified());

        task_silent1.abort();
        task_drop.abort();
        task2.abort();
        task_fail.abort();
    }
}
