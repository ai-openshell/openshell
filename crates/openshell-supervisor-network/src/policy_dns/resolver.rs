// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Bounded DNS exchange with trusted upstream resolvers.
//!
//! Tracks up to [`MAX_UPSTREAM_SERVERS`] usable literal `nameserver` entries
//! from `/etc/resolv.conf` (reloading on metadata change while retaining the
//! last valid list) or an explicitly pinned resolver, retries timeouts and
//! transport failures within a shared deadline, prefers a responsive fallback,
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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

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
const MAX_NAT64_CACHE_TTL: Duration = Duration::from_mins(5);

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
    /// Configuration that supplied the answer. Backend-pinned addresses and
    /// fixed test resolvers do not depend on the host nameserver list.
    pub(crate) config_epoch: Option<u64>,
    /// Resolver NAT64 verification revision active when an IPv6 answer was
    /// verified; `None` for IPv4 and fixed test mocks.
    pub(crate) nat64_epoch: Option<u64>,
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

fn parse_nat64_probe(
    result: Result<TrustedAnswer, ResolveError>,
) -> Result<(Vec<Nat64Prefix>, Duration), ResolveError> {
    match result {
        Ok(answer) => {
            let mut discovered = Vec::new();
            for &address in &answer.addresses {
                let IpAddr::V6(v6) = address else {
                    return Err(ResolveError::Malformed);
                };
                let prefix =
                    Nat64Prefix::from_ipv4only_arpa_answer(v6).ok_or(ResolveError::Malformed)?;
                if !discovered.contains(&prefix) {
                    discovered.push(prefix);
                }
            }
            if discovered.is_empty() {
                return Err(ResolveError::Malformed);
            }
            Ok((
                discovered,
                answer.ttl.clamp(MIN_NAT64_CACHE_TTL, MAX_NAT64_CACHE_TTL),
            ))
        }
        Err(ResolveError::NoData | ResolveError::NxDomain) => Ok((Vec::new(), MAX_NAT64_CACHE_TTL)),
        Err(error) => Err(error),
    }
}

pub(crate) trait TrustedResolver: Send + Sync {
    fn resolve(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
    ) -> impl Future<Output = Result<TrustedAnswer, ResolveError>> + Send;

    fn resolve_with_deadline(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
        _deadline: Option<Instant>,
    ) -> impl Future<Output = Result<TrustedAnswer, ResolveError>> + Send {
        self.resolve(name, family)
    }

    fn ensure_nat64_current(&self) -> impl Future<Output = Result<u64, ResolveError>> + Send {
        std::future::ready(Ok(self.nat64_epoch()))
    }

    /// Only a failed probe on the original upstream, before any verification,
    /// can qualify a backend pin for the startup metadata check.
    fn startup_servfail_epoch(&self) -> Option<u64> {
        None
    }

    fn nat64_epoch(&self) -> u64 {
        0
    }

    /// Only a resolver that can check its configuration can publish a
    /// versioned IPv4 answer. Fixed resolvers return unversioned answers.
    fn with_current_config_epoch<T>(&self, _expected: u64, _f: impl FnOnce() -> T) -> Option<T> {
        None
    }

    /// Execute `f` only while `expected` remains the active NAT64 verification
    /// epoch. Production resolvers hold a shared read lock over resolver state
    /// across `f` so NAT64 transitions cannot race filtering or publication.
    fn with_current_nat64_epoch<T>(&self, expected: u64, f: impl FnOnce() -> T) -> Option<T> {
        (self.nat64_epoch() == expected)
            .then(f)
            .filter(|_| self.nat64_epoch() == expected)
    }

    fn lookup_timeout(&self) -> Duration {
        DEFAULT_LOOKUP_TIMEOUT
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProbeEpochs {
    config: u64,
    nat64: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainMode {
    Lookup,
    UnpinnedNat64Probe,
    PinnedNat64Probe,
}

impl ChainMode {
    const fn allows_reload(self) -> bool {
        !matches!(self, Self::PinnedNat64Probe)
    }

    const fn is_nat64_probe(self) -> bool {
        matches!(self, Self::UnpinnedNat64Probe | Self::PinnedNat64Probe)
    }
}

#[derive(Debug)]
struct ResolverState {
    servers: Arc<[SocketAddr]>,
    fingerprint: Option<FileFingerprint>,
    last_stat_at: Option<Instant>,
    /// Incremented whenever the configured upstream server list changes.
    config_epoch: u64,
    active_server: Option<SocketAddr>,
    /// Retired permanently on success, reload, or a different upstream.
    startup_server: Option<SocketAddr>,
    verified_until: Option<Instant>,
    unverified_retry_until: Option<Instant>,
    discovered_prefixes: Vec<Nat64Prefix>,
}

impl ResolverState {
    fn probe_epochs(&self, nat64_epoch: &AtomicU64) -> ProbeEpochs {
        ProbeEpochs {
            config: self.config_epoch,
            nat64: nat64_epoch.load(Ordering::Acquire),
        }
    }

    fn servers_with_epochs(&self, nat64_epoch: &AtomicU64) -> (Arc<[SocketAddr]>, ProbeEpochs) {
        (Arc::clone(&self.servers), self.probe_epochs(nat64_epoch))
    }

    fn invalidate_nat64(
        &mut self,
        next_active: Option<SocketAddr>,
        nat64_epoch: &AtomicU64,
    ) -> u64 {
        let was_verified = !nat64::is_discovery_unverified()
            || self.verified_until.is_some()
            || !self.discovered_prefixes.is_empty();
        let switched_server = next_active.is_some() && self.active_server != next_active;
        if next_active.is_some() && next_active != self.startup_server {
            self.startup_server = None;
        }
        nat64::mark_discovery_unverified();
        if next_active.is_some() || was_verified {
            self.active_server = next_active;
        }
        self.verified_until = None;
        self.unverified_retry_until = None;
        self.discovered_prefixes.clear();
        if was_verified || switched_server {
            nat64_epoch.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            nat64_epoch.load(Ordering::Acquire)
        }
    }

    fn invalidate_on_server_switch(
        &mut self,
        server: SocketAddr,
        nat64_epoch: &AtomicU64,
    ) -> Option<u64> {
        (self.active_server != Some(server))
            .then(|| self.invalidate_nat64(Some(server), nat64_epoch))
    }

    fn advance_config(
        &mut self,
        servers: Arc<[SocketAddr]>,
        nat64_epoch: &AtomicU64,
        config_epoch_tx: &tokio::sync::watch::Sender<u64>,
    ) {
        self.startup_server = None;
        self.servers = servers;
        self.config_epoch = self.config_epoch.saturating_add(1);
        nat64::mark_discovery_unverified();
        self.active_server = None;
        self.verified_until = None;
        self.unverified_retry_until = None;
        self.discovered_prefixes.clear();
        nat64_epoch.fetch_add(1, Ordering::AcqRel);
        config_epoch_tx.send_replace(self.config_epoch);
    }

    /// Check the NAT64 cache under write access; whenever the next probe
    /// targets a different upstream (failover, return to primary, or initial
    /// selection after reload), immediately record that upstream and enter the
    /// guarded unverified state before probing so pending, overlapping, or
    /// canceled probes never leave stale verification live.
    fn check_or_invalidate_nat64(
        &mut self,
        pinned: Option<(SocketAddr, u64)>,
        now: Instant,
        allow_unverified_cooldown: bool,
        nat64_epoch: &AtomicU64,
    ) -> Result<Option<u64>, ResolveError> {
        if self.nat64_cache_hit(pinned, now, allow_unverified_cooldown)? {
            return Ok(Some(nat64_epoch.load(Ordering::Acquire)));
        }
        let target = pinned
            .map(|(server, _)| server)
            .or_else(|| self.servers.first().copied());
        if let Some(server) = target {
            self.invalidate_on_server_switch(server, nat64_epoch);
        }
        Ok(None)
    }

    fn stat_cooldown_active(&self, now: Instant) -> bool {
        self.last_stat_at
            .is_some_and(|checked| now.saturating_duration_since(checked) < STAT_COOLDOWN)
    }

    fn nat64_cache_hit(
        &self,
        pinned: Option<(SocketAddr, u64)>,
        now: Instant,
        allow_unverified_cooldown: bool,
    ) -> Result<bool, ResolveError> {
        if let Some((server, expected_config_epoch)) = pinned
            && (self.config_epoch != expected_config_epoch || !self.servers.contains(&server))
        {
            return Err(ResolveError::UpstreamChanged);
        }
        let server_matches = match pinned {
            Some((server, _)) => self.active_server == Some(server),
            None => self
                .active_server
                .is_some_and(|active| self.servers.first() == Some(&active)),
        };
        if !server_matches {
            return Ok(false);
        }
        let verified_fresh = self.verified_until.is_some_and(|until| now < until)
            && !nat64::is_discovery_unverified();
        let unverified_cooling = allow_unverified_cooldown
            && nat64::is_discovery_unverified()
            && self.unverified_retry_until.is_some_and(|until| now < until);
        Ok(verified_fresh || unverified_cooling)
    }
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
    /// Monotonically incremented on every NAT64 verification or prefix state
    /// transition while holding exclusive `state` write access.
    nat64_epoch: AtomicU64,
    /// Broadcasts `config_epoch` transitions so in-flight NAT64 probes abort
    /// promptly on reload and release `nat64_gate` for the replacement upstream.
    config_epoch_tx: tokio::sync::watch::Sender<u64>,
    state: RwLock<ResolverState>,
    exchange_timeout: Duration,
    lookup_timeout: Duration,
}

impl SocketTrustedResolver {
    /// Prefix classification is process-wide. All sandboxes on the same
    /// supervisor must share the lock and epoch guarding that classification.
    pub(super) fn for_host(
        host: &Mutex<Option<Self>>,
        init: impl FnOnce() -> Result<Self>,
    ) -> Result<Self> {
        let mut slot = host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(resolver) = slot.as_ref() {
            return Ok(resolver.clone());
        }
        // Leave the slot empty on error so a later startup can retry. Mark
        // discovery unavailable before any successful startup can race us.
        let resolver = init().inspect_err(|_| nat64::mark_discovery_unverified())?;
        *slot = Some(resolver.clone());
        Ok(resolver)
    }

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
        query: &Query,
        attempt_timeout: Duration,
    ) -> Result<Message, ResolveError> {
        let mut request = Message::query();
        let id = request.metadata.id;
        request.metadata.recursion_desired = true;
        request.queries.push(query.clone());
        let wire = request.to_vec().map_err(|_| ResolveError::Malformed)?;

        let deadline = Instant::now() + attempt_timeout;
        let udp_response = self.udp_exchange(server, &wire, deadline).await?;
        let mut response = parse_response(&udp_response, id, query)?;
        // A truncated negative reply cannot establish the absence of a
        // NAT64 prefix. Only interpret the code on a complete response.
        if response.metadata.truncation {
            let tcp_response = self.tcp_exchange(server, &wire, deadline).await?;
            response = parse_response(&tcp_response, id, query)?;
            if response.metadata.truncation {
                return Err(ResolveError::Malformed);
            }
        }
        match response.metadata.response_code {
            ResponseCode::NoError => Ok(response),
            ResponseCode::NXDomain => Err(ResolveError::NxDomain),
            code => Err(ResolveError::Response(code)),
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

        timeout_at(deadline, socket.send(request))
            .await
            .map_err(|_| ResolveError::Timeout)??;
        let mut response = vec![0_u8; MAX_DNS_MESSAGE_BYTES + 1];
        let received = timeout_at(deadline, socket.recv(&mut response))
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
        let mut stream = timeout_at(deadline, connect_tcp_nodelay_best_effort(server))
            .await
            .map_err(|_| ResolveError::Timeout)??;

        let request_len = u16::try_from(request.len()).map_err(|_| ResolveError::Oversized)?;
        timeout_at(deadline, stream.write_u16(request_len))
            .await
            .map_err(|_| ResolveError::Timeout)??;
        timeout_at(deadline, stream.write_all(request))
            .await
            .map_err(|_| ResolveError::Timeout)??;

        let response_len = timeout_at(deadline, stream.read_u16())
            .await
            .map_err(|_| ResolveError::Timeout)?? as usize;
        if response_len > MAX_DNS_MESSAGE_BYTES {
            return Err(ResolveError::Oversized);
        }
        let mut response = vec![0_u8; response_len];
        timeout_at(deadline, stream.read_exact(&mut response))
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
        let servers = parse_resolv_conf(&contents)?;
        Ok(Self::from_parts(
            servers,
            Some(path),
            Some(FileFingerprint::from_metadata(&metadata)),
            DEFAULT_EXCHANGE_TIMEOUT,
            DEFAULT_LOOKUP_TIMEOUT,
        ))
    }

    pub(crate) fn servers_snapshot(&self) -> Vec<SocketAddr> {
        self.read_state().servers.to_vec()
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
            nat64_epoch: AtomicU64::new(1),
            config_epoch_tx: tokio::sync::watch::channel(1).0,
            state: RwLock::new(ResolverState {
                startup_server: servers.first().copied(),
                servers: servers.into(),
                fingerprint,
                last_stat_at,
                config_epoch: 1,
                active_server: None,
                verified_until: None,
                unverified_retry_until: None,
                discovered_prefixes: Vec::new(),
            }),
            exchange_timeout,
            lookup_timeout,
        }))
    }

    fn read_state(&self) -> RwLockReadGuard<'_, ResolverState> {
        self.0
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, ResolverState> {
        self.0
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn current_servers(&self) -> (Arc<[SocketAddr]>, ProbeEpochs) {
        self.read_state().servers_with_epochs(&self.0.nat64_epoch)
    }

    /// Check `/etc/resolv.conf` metadata asynchronously with a steady-path
    /// cooldown (bypassed when `force` is true on failover) and reload only
    /// when changed, retaining the last valid list on transient errors.
    async fn refresh_resolv_conf(&self, force: bool) -> (Arc<[SocketAddr]>, ProbeEpochs) {
        let Some(path) = self.0.resolv_conf_path.as_ref() else {
            return self.current_servers();
        };
        let cooldown_snapshot = |now: Instant| {
            let state = self.read_state();
            (!force && state.stat_cooldown_active(now))
                .then(|| state.servers_with_epochs(&self.0.nat64_epoch))
        };
        if let Some(snapshot) = cooldown_snapshot(Instant::now()) {
            return snapshot;
        }
        let _reload_guard = self.0.reload_gate.lock().await;
        let now = Instant::now();
        if let Some(snapshot) = cooldown_snapshot(now) {
            return snapshot;
        }
        let Ok(metadata) = tokio::fs::metadata(path).await else {
            let mut state = self.write_state();
            state.last_stat_at = Some(now);
            tracing::warn!(path = %path.display(), "failed to stat resolv.conf; retaining previous upstreams");
            return state.servers_with_epochs(&self.0.nat64_epoch);
        };
        let fingerprint = FileFingerprint::from_metadata(&metadata);
        {
            let mut state = self.write_state();
            state.last_stat_at = Some(now);
            if state.fingerprint.as_ref() == Some(&fingerprint) {
                return state.servers_with_epochs(&self.0.nat64_epoch);
            }
        }
        let Ok(contents) = tokio::fs::read_to_string(path).await else {
            tracing::warn!(path = %path.display(), "failed to read resolv.conf; retaining previous upstreams");
            return self.current_servers();
        };
        let parsed = parse_resolv_conf(&contents);
        let (servers, epochs, servers_changed) = {
            let mut state = self.write_state();
            state.fingerprint = Some(fingerprint);
            let Ok(parsed) = parsed else {
                tracing::warn!(path = %path.display(), "resolv.conf had no usable nameservers; retaining previous upstreams");
                return state.servers_with_epochs(&self.0.nat64_epoch);
            };
            let parsed: Arc<[SocketAddr]> = parsed.into();
            let servers_changed = parsed.as_ref() != state.servers.as_ref();
            state.advance_config(
                Arc::clone(&parsed),
                &self.0.nat64_epoch,
                &self.0.config_epoch_tx,
            );
            let (servers, epochs) = state.servers_with_epochs(&self.0.nat64_epoch);
            (servers, epochs, servers_changed)
        };
        if servers_changed {
            emit_upstream_updated(&servers);
        }
        (servers, epochs)
    }

    async fn ensure_nat64(
        &self,
        pinned: Option<(SocketAddr, u64)>,
        caller_deadline: Option<Instant>,
        allow_unverified_cooldown: bool,
    ) -> Result<(u64, Option<ResolveError>), ResolveError> {
        {
            let state = self.read_state();
            if state.nat64_cache_hit(pinned, Instant::now(), allow_unverified_cooldown)? {
                return Ok((self.0.nat64_epoch.load(Ordering::Acquire), None));
            }
        }
        if pinned.is_some()
            && let Some(epoch) = self.write_state().check_or_invalidate_nat64(
                pinned,
                Instant::now(),
                allow_unverified_cooldown,
                &self.0.nat64_epoch,
            )?
        {
            return Ok((epoch, None));
        }

        // Serialize RFC 7050 re-discovery under one probe mutex bounded by the
        // caller deadline (or lookup timeout when called without a caller cap).
        let gate_deadline =
            caller_deadline.unwrap_or_else(|| Instant::now() + self.0.lookup_timeout);
        let _gate = timeout_at(gate_deadline, self.0.nat64_gate.lock())
            .await
            .map_err(|_| ResolveError::Timeout)?;

        let (servers, mut probe_epochs, mut config_rx) = {
            let mut state = self.write_state();
            let now = Instant::now();
            if let Some(epoch) = state.check_or_invalidate_nat64(
                pinned,
                now,
                allow_unverified_cooldown,
                &self.0.nat64_epoch,
            )? {
                return Ok((epoch, None));
            }
            if caller_deadline.is_some_and(|deadline| deadline <= now) {
                return Err(ResolveError::Timeout);
            }
            let servers = match pinned {
                Some((server, _)) => Arc::from([server]),
                None => Arc::clone(&state.servers),
            };
            (
                servers,
                state.probe_epochs(&self.0.nat64_epoch),
                self.0.config_epoch_tx.subscribe(),
            )
        };

        let ipv4only = NormalizedName::parse("ipv4only.arpa").expect("static name is valid");
        let probe_deadline = Instant::now() + self.0.lookup_timeout;
        let initial_config_epoch = probe_epochs.config;
        let mode = if pinned.is_some() {
            ChainMode::PinnedNat64Probe
        } else {
            ChainMode::UnpinnedNat64Probe
        };
        let probe_fut = self.resolve_chain(
            &ipv4only,
            AddressFamily::Ipv6,
            servers,
            &mut probe_epochs,
            mode,
            probe_deadline,
        );

        // Keep a caller-starved cutoff local to that lookup without clearing
        // same-upstream verification; failover lookups already entered the
        // guarded unverified state above. Abort promptly if resolv.conf reloads
        // mid-probe so obsolete work releases `nat64_gate` for the new upstream.
        let probe = async {
            match caller_deadline {
                Some(deadline) => timeout_at(deadline, probe_fut).await.ok(),
                None => Some(probe_fut.await),
            }
        };
        let Some(probe_result) = (tokio::select! {
            biased;
            _ = config_rx.wait_for(|&epoch| epoch != initial_config_epoch) => {
                return Err(ResolveError::UpstreamChanged);
            }
            res = probe => res,
        }) else {
            return Err(ResolveError::Timeout);
        };

        let (probe_answer, answered_server) = match probe_result {
            Ok((answer, server)) => (answer, Some(server)),
            Err(error) => (Err(error), pinned.map(|(server, _)| server)),
        };

        let mut state = self.write_state();
        if state.config_epoch != probe_epochs.config
            || self.0.nat64_epoch.load(Ordering::Acquire) != probe_epochs.nat64
            || answered_server.is_some_and(|server| {
                !state.servers.contains(&server)
                    || state.active_server.is_some_and(|active| active != server)
            })
        {
            return Err(ResolveError::UpstreamChanged);
        }

        match parse_nat64_probe(probe_answer) {
            Ok((prefixes, ttl)) => {
                let changed = state.active_server != answered_server
                    || state.discovered_prefixes != prefixes
                    || nat64::is_discovery_unverified();
                state.startup_server = None;
                state.discovered_prefixes.clone_from(&prefixes);
                nat64::replace_discovered_prefixes(prefixes);
                state.active_server = answered_server;
                state.verified_until = Some(Instant::now() + ttl);
                state.unverified_retry_until = None;
                let epoch = if changed {
                    self.0.nat64_epoch.fetch_add(1, Ordering::AcqRel) + 1
                } else {
                    self.0.nat64_epoch.load(Ordering::Acquire)
                };
                Ok((epoch, None))
            }
            Err(error) => {
                if !matches!(error, ResolveError::Response(ResponseCode::ServFail))
                    && state.startup_server.take().is_some()
                {
                    // Revoke outstanding startup pins even if discovery was
                    // already unverified and the server did not change.
                    self.0.nat64_epoch.fetch_add(1, Ordering::AcqRel);
                }
                let epoch = state.invalidate_nat64(answered_server, &self.0.nat64_epoch);
                // A failed startup probe must not suppress the first live lookup.
                // Back off only after an on-demand probe has also failed.
                if allow_unverified_cooldown && state.active_server.is_some() {
                    state.unverified_retry_until = Some(Instant::now() + MIN_NAT64_CACHE_TTL);
                }
                Ok((epoch, Some(error)))
            }
        }
    }

    async fn refresh_and_ensure_nat64(
        &self,
        allow_unverified_cooldown: bool,
    ) -> Result<(u64, Option<ResolveError>), ResolveError> {
        {
            let now = Instant::now();
            let state = self.read_state();
            if (self.0.resolv_conf_path.is_none() || state.stat_cooldown_active(now))
                && state.nat64_cache_hit(None, now, allow_unverified_cooldown)?
            {
                return Ok((self.0.nat64_epoch.load(Ordering::Acquire), None));
            }
        }
        for attempt in 0..3 {
            let _ = self.refresh_resolv_conf(false).await;
            match self
                .ensure_nat64(None, None, allow_unverified_cooldown)
                .await
            {
                Ok(result) => return Ok(result),
                Err(ResolveError::UpstreamChanged) if attempt < 2 => {}
                Err(error) => return Err(error),
            }
        }
        Err(ResolveError::UpstreamChanged)
    }

    pub(crate) async fn discover_nat64(&self) -> Result<Vec<Nat64Prefix>, ResolveError> {
        match self.refresh_and_ensure_nat64(false).await? {
            (_, Some(error)) => Err(error),
            (epoch, None) => {
                let state = self.read_state();
                (self.0.nat64_epoch.load(Ordering::Acquire) == epoch)
                    .then(|| state.discovered_prefixes.clone())
                    .ok_or(ResolveError::UpstreamChanged)
            }
        }
    }

    fn record_aaaa_upstream_selection(
        &self,
        server: SocketAddr,
        probe_epochs: &mut ProbeEpochs,
        mode: ChainMode,
    ) -> Result<(), ResolveError> {
        {
            let state = self.read_state();
            if state.config_epoch != probe_epochs.config || !state.servers.contains(&server) {
                return Err(ResolveError::UpstreamChanged);
            }
            if mode.is_nat64_probe()
                && self.0.nat64_epoch.load(Ordering::Acquire) != probe_epochs.nat64
            {
                return Err(ResolveError::UpstreamChanged);
            }
            if state.active_server == Some(server) {
                return Ok(());
            }
        }
        let mut state = self.write_state();
        if state.config_epoch != probe_epochs.config || !state.servers.contains(&server) {
            return Err(ResolveError::UpstreamChanged);
        }
        if mode.is_nat64_probe() && self.0.nat64_epoch.load(Ordering::Acquire) != probe_epochs.nat64
        {
            return Err(ResolveError::UpstreamChanged);
        }
        if let Some(next_epoch) = state.invalidate_on_server_switch(server, &self.0.nat64_epoch) {
            probe_epochs.nat64 = next_epoch;
        }
        Ok(())
    }

    fn configured_fallback_epoch(
        &self,
        server: SocketAddr,
        expected_config_epoch: u64,
        addresses: &mut Vec<IpAddr>,
    ) -> Option<u64> {
        let state = self.read_state();
        if state.config_epoch != expected_config_epoch
            || !state.servers.contains(&server)
            || state.active_server != Some(server)
        {
            return None;
        }
        addresses
            .retain(|ip| matches!(ip, IpAddr::V6(v6) if nat64::is_unambiguously_configured(*v6)));
        (!addresses.is_empty()).then(|| self.0.nat64_epoch.load(Ordering::Acquire))
    }

    async fn exchange_raw(
        &self,
        query: &mut Query,
        original: &NormalizedName,
        servers: &mut Arc<[SocketAddr]>,
        probe_epochs: &mut ProbeEpochs,
        mode: ChainMode,
        deadline: Instant,
    ) -> Result<(Option<Message>, SocketAddr), ResolveError> {
        let record_type = query.query_type;
        let mut last_failure = ResolveError::Timeout;
        let (mut total_attempts, mut server_idx, mut server_attempts) = (0, 0, 0);
        let mut reloaded_on_failure = false;

        while server_idx < servers.len() && total_attempts < MAX_TOTAL_ATTEMPTS {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ResolveError::Timeout);
            }
            // Reserve a share for every remaining attempt, even with three
            // servers or a shortened mediation budget. A fast failure leaves
            // its unused time for the next attempt.
            let attempts_left = ((servers.len() - server_idx) * ATTEMPTS_PER_SERVER
                - server_attempts)
                .min(MAX_TOTAL_ATTEMPTS - total_attempts);
            let share = remaining / u32::try_from(attempts_left).expect("bounded DNS attempts");
            let attempt_timeout = self.0.exchange_timeout.min(share);
            let server = servers[server_idx];
            if record_type == RecordType::AAAA && server_attempts == 0 {
                self.record_aaaa_upstream_selection(server, probe_epochs, mode)?;
            }
            total_attempts += 1;
            server_attempts += 1;

            match self.exchange(server, query, attempt_timeout).await {
                reply @ (Ok(_) | Err(ResolveError::NxDomain)) => {
                    if record_type == RecordType::AAAA {
                        self.record_aaaa_upstream_selection(server, probe_epochs, mode)?;
                    }
                    if server_idx != 0 {
                        // Keep CNAME hops on the responding server. Promote it for
                        // later lookups only if no reload or concurrent failover
                        // has replaced the snapshot we started with.
                        let mut state = self.write_state();
                        let current = state.config_epoch == probe_epochs.config
                            && Arc::ptr_eq(&state.servers, servers);
                        Arc::make_mut(servers).rotate_left(server_idx);
                        if current {
                            // A queries do not select an AAAA upstream before sending.
                            // Retire any previous verification before exposing the
                            // new preference to IPv6 pins or gateway lookups.
                            if record_type == RecordType::A && state.active_server.is_some() {
                                let _ =
                                    state.invalidate_on_server_switch(server, &self.0.nat64_epoch);
                            }
                            state.startup_server = None;
                            state.servers = Arc::clone(servers);
                        }
                    }
                    return Ok((reply.ok(), server));
                }
                Err(error @ (ResolveError::Timeout | ResolveError::Io(_))) => {
                    last_failure = error;
                    if mode.allows_reload() && !reloaded_on_failure {
                        reloaded_on_failure = true;
                        let (fresh_servers, fresh_epochs) = self.refresh_resolv_conf(true).await;
                        if fresh_epochs.config != probe_epochs.config {
                            // An alias belongs to the old configuration. Restart at
                            // the original name under the same lookup deadline.
                            if query.name != original.as_absolute_name() {
                                return Err(ResolveError::UpstreamChanged);
                            }
                            *servers = fresh_servers;
                            *probe_epochs = fresh_epochs;
                            server_idx = 0;
                            server_attempts = 0;
                            continue;
                        }
                    }
                    if server_attempts >= ATTEMPTS_PER_SERVER {
                        server_idx += 1;
                        server_attempts = 0;
                        // The replacement resolver may not know this server's
                        // alias. Its negative reply must describe the original
                        // name, especially for an ipv4only.arpa probe.
                        if server_idx < servers.len() {
                            query.name = original.as_absolute_name();
                        }
                    }
                }
                Err(error) => {
                    if record_type == RecordType::AAAA {
                        self.record_aaaa_upstream_selection(server, probe_epochs, mode)?;
                    }
                    return Err(error);
                }
            }
        }

        Err(last_failure)
    }

    async fn resolve_chain(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
        mut servers: Arc<[SocketAddr]>,
        probe_epochs: &mut ProbeEpochs,
        mode: ChainMode,
        deadline: Instant,
    ) -> Result<(Result<TrustedAnswer, ResolveError>, SocketAddr), ResolveError> {
        let mut current = name.as_absolute_name();
        let mut visited = BTreeSet::from([canonical_name(&current)]);
        let mut chain_ttl = u32::MAX;
        let mut cname_hops = 0;

        for _ in 0..=MAX_CNAME_HOPS {
            let current_key = canonical_name(&current);
            let mut query = Query::query(current, family.record_type());
            let (response, server) = self
                .exchange_raw(&mut query, name, &mut servers, probe_epochs, mode, deadline)
                .await?;
            let Some(response) = response else {
                return Ok((Err(ResolveError::NxDomain), server));
            };
            let parsed = parse_answer_records(&response, family);
            let mut cursor = canonical_name(&query.name);
            if cursor != current_key {
                // Drop the previous resolver's chain but keep the global
                // hop limit, retry budget and absolute lookup deadline.
                visited.clear();
                visited.insert(cursor.clone());
                chain_ttl = u32::MAX;
            }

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
                            config_epoch: Some(probe_epochs.config),
                            nat64_epoch: None,
                        }),
                        server,
                    ));
                }

                let Some((target, ttl)) = parsed.cnames.get(&cursor) else {
                    return Ok((Err(ResolveError::NoData), server));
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
        self.resolve_with_deadline(name, family, None).await
    }

    async fn resolve_with_deadline(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
        caller_deadline: Option<Instant>,
    ) -> Result<TrustedAnswer, ResolveError> {
        let deadline = caller_deadline.unwrap_or_else(|| Instant::now() + self.0.lookup_timeout);
        for attempt in 0..3 {
            let (servers, mut probe_epochs) = self.refresh_resolv_conf(false).await;
            let (answer, server) = match self
                .resolve_chain(
                    name,
                    family,
                    servers,
                    &mut probe_epochs,
                    ChainMode::Lookup,
                    deadline,
                )
                .await
            {
                Ok(result) => result,
                Err(ResolveError::UpstreamChanged) if attempt < 2 && Instant::now() < deadline => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut answer = answer?;
            if family == AddressFamily::Ipv6 {
                match self
                    .ensure_nat64(Some((server, probe_epochs.config)), Some(deadline), true)
                    .await
                {
                    Ok((_, Some(ResolveError::Timeout))) | Err(ResolveError::Timeout) => {
                        if let Some(epoch) = self.configured_fallback_epoch(
                            server,
                            probe_epochs.config,
                            &mut answer.addresses,
                        ) {
                            answer.nat64_epoch = Some(epoch);
                        } else {
                            return Err(ResolveError::Timeout);
                        }
                    }
                    Ok((epoch, _)) => {
                        answer.nat64_epoch = Some(epoch);
                    }
                    Err(ResolveError::UpstreamChanged)
                        if attempt < 2 && Instant::now() < deadline =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            return Ok(answer);
        }
        Err(ResolveError::UpstreamChanged)
    }

    async fn ensure_nat64_current(&self) -> Result<u64, ResolveError> {
        self.refresh_and_ensure_nat64(true)
            .await
            .map(|(epoch, _)| epoch)
    }

    fn with_current_config_epoch<T>(&self, expected: u64, f: impl FnOnce() -> T) -> Option<T> {
        let state = self.read_state();
        (state.config_epoch == expected).then(f)
    }

    fn startup_servfail_epoch(&self) -> Option<u64> {
        let state = self.read_state();
        (state.startup_server.is_some()
            && state.active_server == state.startup_server
            && state.unverified_retry_until.is_some()
            && nat64::is_discovery_unverified())
        .then(|| self.0.nat64_epoch.load(Ordering::Acquire))
    }

    fn nat64_epoch(&self) -> u64 {
        self.0.nat64_epoch.load(Ordering::Acquire)
    }

    fn with_current_nat64_epoch<T>(&self, expected: u64, f: impl FnOnce() -> T) -> Option<T> {
        let _state = self.read_state();
        (self.0.nat64_epoch.load(Ordering::Acquire) == expected).then(f)
    }

    fn lookup_timeout(&self) -> Duration {
        self.0.lookup_timeout
    }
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

/// An IPv6 link-local address with scope id 0 does not say which interface it is on.
pub(super) fn is_unscoped_link_local(address: SocketAddr) -> bool {
    matches!(address, SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() && v6.scope_id() == 0)
}

fn parse_resolv_conf(contents: &str) -> Result<Vec<SocketAddr>> {
    let mut skipped_link_local = None;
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
        if is_unscoped_link_local(server) {
            skipped_link_local.get_or_insert(ip);
            continue;
        }
        if !servers.contains(&server) {
            servers.push(server);
            if servers.len() >= MAX_UPSTREAM_SERVERS {
                break;
            }
        }
    }
    if !servers.is_empty() {
        return Ok(servers);
    }
    if let Some(ip) = skipped_link_local {
        // The file does have a literal nameserver; it was rejected for the missing scope, so
        // saying that none is configured would send the operator looking for the wrong problem.
        return Err(miette::miette!(
            "the nameserver {ip} in supervisor /etc/resolv.conf is an IPv6 link-local address \
             and needs an interface scope, and no other usable nameserver is listed. Add a \
             nameserver with an IPv4 or global IPv6 address to /etc/resolv.conf, or set {} to \
             the scoped address, for example [{ip}%5]:53 (5 is an interface index)",
            openshell_core::sandbox_env::TRUSTED_DNS_SERVER
        ));
    }
    Err(miette::miette!(
        "no literal nameserver is configured in supervisor /etc/resolv.conf"
    ))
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
    Ok(response)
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
pub(in crate::policy_dns) mod tests {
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
            response.metadata.response_code = ResponseCode::NXDomain;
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
    async fn truncated_tcp_cannot_clear_nat64_verification_guards() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let (udp, tcp, server) = bind_dns_test_server().await;
        let task = tokio::spawn(async move {
            let mut wire = [0u8; MAX_DNS_MESSAGE_BYTES];
            let (length, peer) = udp.recv_from(&mut wire).await.unwrap();
            let request = Message::from_vec(&wire[..length]).unwrap();
            let mut response = dns_response(&request, ResponseCode::NoError, vec![]);
            response.metadata.truncation = true;
            let reply = response.to_vec().unwrap();
            udp.send_to(&reply, peer).await.unwrap();

            // An incomplete TCP response is not proof that the network
            // has no NAT64 prefix, even when its answer section is empty.
            let (mut stream, _) = tcp.accept().await.unwrap();
            set_tcp_nodelay_best_effort(&stream);
            let len = usize::from(stream.read_u16().await.unwrap());
            stream.read_exact(&mut wire[..len]).await.unwrap();
            stream
                .write_u16(u16::try_from(reply.len()).unwrap())
                .await
                .unwrap();
            stream.write_all(&reply).await.unwrap();
        });
        nat64::replace_discovered_prefixes(vec!["3fff:7101::/96".parse().unwrap()]);
        let resolver = SocketTrustedResolver::new(server);
        let result = resolver.discover_nat64().await;
        task.await.unwrap();
        assert!(matches!(result, Err(ResolveError::Malformed)), "{result:?}");
        assert!(nat64::is_discovery_unverified());
        assert!(openshell_core::net::is_always_blocked_ip(
            "3fff:7101::a9fe:a9fe".parse().unwrap()
        ));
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

    async fn spawn_async_mock_dns<F, Fut>(
        handler: F,
    ) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
    where
        F: Fn(Message) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<Message>> + Send,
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
                if let Some(response) = handler(request).await
                    && let Ok(bytes) = response.to_vec()
                {
                    let _ = udp.send_to(&bytes, peer).await;
                }
            }
        });
        (addr, hits, task)
    }

    pub(crate) async fn spawn_mock_dns<F>(
        handler: F,
    ) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
    where
        F: Fn(&Message) -> Option<Message> + Send + Sync + 'static,
    {
        spawn_async_mock_dns(move |request| std::future::ready(handler(&request))).await
    }

    pub(crate) fn dns_response(
        request: &Message,
        code: ResponseCode,
        records: Vec<Record>,
    ) -> Message {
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
    fn resolv_conf_skips_an_unscoped_link_local_nameserver_and_keeps_the_next() {
        let contents = "nameserver fe80::1\nnameserver 10.0.0.2\n";
        assert_eq!(
            parse_resolv_conf(contents).unwrap()[0].to_string(),
            "10.0.0.2:53"
        );
        // A global IPv6 nameserver listed first is still used.
        assert_eq!(
            parse_resolv_conf("nameserver 2001:db8::1\n").unwrap()[0].to_string(),
            "[2001:db8::1]:53"
        );
    }

    #[test]
    fn resolv_conf_with_only_an_unscoped_link_local_nameserver_is_an_error() {
        let message = parse_resolv_conf("nameserver fe80::1\n")
            .unwrap_err()
            .to_string();

        // The error names the rejected nameserver and the missing scope, and says what to do,
        // instead of claiming that no nameserver is configured.
        assert!(message.contains("fe80::1"), "{message}");
        assert!(message.contains("interface scope"), "{message}");
        assert!(
            message.contains(openshell_core::sandbox_env::TRUSTED_DNS_SERVER),
            "{message}"
        );
        assert!(message.contains("[fe80::1%5]:53"), "{message}");
        assert!(!message.contains("no literal nameserver"), "{message}");
    }

    #[test]
    fn resolv_conf_without_any_nameserver_still_reports_that_none_is_configured() {
        // Control: the scope message is only for a rejected link-local nameserver.
        for contents in [
            "",
            "# no nameservers\nsearch example.test\n",
            "nameserver ns.test\n",
        ] {
            let message = parse_resolv_conf(contents).unwrap_err().to_string();
            assert!(message.contains("no literal nameserver"), "{message}");
            assert!(!message.contains("interface scope"), "{message}");
        }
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
            parse_resolv_conf(contents).unwrap(),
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

        write_resolv_conf_atomic(&path, "nameserver fe80::1\nnameserver 198.51.100.9\n");
        // Steady-path refresh honors the stat cooldown; forced failover refresh reloads immediately.
        assert_eq!(resolver.refresh_resolv_conf(false).await.1.config, 1);
        assert_eq!(resolver.refresh_resolv_conf(true).await.1.config, 2);
        assert_eq!(
            resolver.servers_snapshot(),
            vec!["198.51.100.9:53".parse::<SocketAddr>().unwrap()]
        );

        // An unscoped link-local address cannot replace a working resolver.
        write_resolv_conf_atomic(&path, "nameserver fe80::1\n");
        assert_eq!(resolver.refresh_resolv_conf(true).await.1.config, 2);
        assert_eq!(
            resolver.servers_snapshot(),
            vec!["198.51.100.9:53".parse::<SocketAddr>().unwrap()]
        );

        // Empty or missing resolv.conf retains the last valid list.
        write_resolv_conf_atomic(&path, "# transiently empty during VPN switch\n");
        assert_eq!(resolver.refresh_resolv_conf(true).await.1.config, 2);
        assert_eq!(
            resolver.servers_snapshot(),
            vec!["198.51.100.9:53".parse::<SocketAddr>().unwrap()]
        );

        std::fs::remove_file(&path).unwrap();
        assert_eq!(resolver.refresh_resolv_conf(true).await.1.config, 2);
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

    struct Nat64ProbeGate {
        pause: std::sync::atomic::AtomicBool,
        fail: std::sync::atomic::AtomicBool,
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl Nat64ProbeGate {
        fn new(pause: bool) -> Arc<Self> {
            Arc::new(Self {
                pause: std::sync::atomic::AtomicBool::new(pause),
                fail: std::sync::atomic::AtomicBool::new(false),
                started: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            })
        }
    }

    struct Nat64Mock {
        addr: SocketAddr,
        hits: Arc<AtomicUsize>,
        probe_hits: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Nat64Mock {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn spawn_nat64_mock(
        ipv4only_ip: Option<Ipv6Addr>,
        answer_ip: Ipv6Addr,
        gate: Option<(Arc<Nat64ProbeGate>, bool)>,
    ) -> Nat64Mock {
        let probe_hits = Arc::new(AtomicUsize::new(0));
        let task_probe_hits = Arc::clone(&probe_hits);
        let (addr, hits, task) = spawn_async_mock_dns(move |req| {
            let gate = gate.clone();
            let probe_hits = Arc::clone(&task_probe_hits);
            async move {
                let query = &req.queries[0];
                let is_probe = query.name.to_ascii().eq_ignore_ascii_case("ipv4only.arpa.");
                if is_probe {
                    probe_hits.fetch_add(1, Ordering::AcqRel);
                }
                if let Some((gate, pause_on_probe)) = &gate
                    && is_probe == *pause_on_probe
                    && gate.pause.load(Ordering::Acquire)
                {
                    gate.started.notify_one();
                    gate.release.notified().await;
                }
                let ip = if is_probe {
                    let fail = gate
                        .as_ref()
                        .is_some_and(|(g, _)| g.fail.load(Ordering::Acquire));
                    match ipv4only_ip {
                        Some(ip) if !fail => ip,
                        _ => return Some(dns_response(&req, ResponseCode::ServFail, Vec::new())),
                    }
                } else {
                    answer_ip
                };
                let rec = Record::from_rdata(query.name.clone(), 120, RData::AAAA(AAAA(ip)));
                Some(dns_response(&req, ResponseCode::NoError, vec![rec]))
            }
        })
        .await;
        Nat64Mock {
            addr,
            hits,
            probe_hits,
            task,
        }
    }

    #[tokio::test]
    async fn failover_during_cname_restarts_discovery_at_original_name() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let (primary, _, primary_task) = spawn_mock_dns(|request| {
            let name = &request.queries[0].name;
            (name.to_ascii() == "ipv4only.arpa.").then(|| {
                dns_response(
                    request,
                    ResponseCode::NoError,
                    vec![Record::from_rdata(
                        name.clone(),
                        30,
                        RData::CNAME(CNAME(Name::from_ascii("primary.local.").unwrap())),
                    )],
                )
            })
        })
        .await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (backup, _, backup_task) = spawn_mock_dns({
            let seen = seen.clone();
            move |request| {
                let name = &request.queries[0].name;
                seen.lock().unwrap().push(name.to_ascii());
                let address = match name.to_ascii().as_str() {
                    "ipv4only.arpa." => "3fff:7101::c000:aa",
                    "svc.example." => "3fff:7101::a9fe:a9fe",
                    _ => return Some(dns_response(request, ResponseCode::NXDomain, vec![])),
                };
                Some(dns_response(
                    request,
                    ResponseCode::NoError,
                    vec![Record::from_rdata(
                        name.clone(),
                        60,
                        RData::AAAA(AAAA(address.parse().unwrap())),
                    )],
                ))
            }
        })
        .await;
        let resolver = SocketTrustedResolver::from_parts(
            vec![primary, backup],
            None,
            None,
            Duration::from_millis(50),
            Duration::from_millis(400),
        );
        let prefixes = resolver.discover_nat64().await.unwrap();
        let answer = resolver
            .resolve(
                &NormalizedName::parse("svc.example").unwrap(),
                AddressFamily::Ipv6,
            )
            .await
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), ["ipv4only.arpa.", "svc.example."]);
        assert_eq!(prefixes, ["3fff:7101::/96".parse::<Nat64Prefix>().unwrap()]);
        assert!(openshell_core::net::is_always_blocked_ip(
            answer.addresses[0]
        ));
        primary_task.abort();
        backup_task.abort();
    }

    #[tokio::test]
    async fn reload_during_cname_restarts_with_original_name() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let alias_queried = Arc::new(tokio::sync::Notify::new());
        let (old, _, old_task) = spawn_mock_dns({
            let alias_queried = alias_queried.clone();
            move |request| {
                let name = &request.queries[0].name;
                if name.to_ascii() == "db.vpn.internal." {
                    alias_queried.notify_one();
                    return None;
                }
                Some(dns_response(
                    request,
                    ResponseCode::NoError,
                    vec![Record::from_rdata(
                        name.clone(),
                        30,
                        RData::CNAME(CNAME(Name::from_ascii("db.vpn.internal.").unwrap())),
                    )],
                ))
            }
        })
        .await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (new, _, new_task) = spawn_mock_dns({
            let seen = seen.clone();
            move |request| {
                let name = &request.queries[0].name;
                seen.lock().unwrap().push(name.to_ascii());
                if name.to_ascii() != "db.example." {
                    return Some(dns_response(request, ResponseCode::Refused, Vec::new()));
                }
                Some(dns_response(
                    request,
                    ResponseCode::NoError,
                    vec![Record::from_rdata(
                        name.clone(),
                        30,
                        RData::A(A::new(203, 0, 113, 22)),
                    )],
                ))
            }
        })
        .await;
        let resolver = SocketTrustedResolver::with_timeout(old, Duration::from_millis(150));
        let pending = tokio::spawn({
            let resolver = resolver.clone();
            async move {
                resolver
                    .resolve(
                        &NormalizedName::parse("db.example").unwrap(),
                        AddressFamily::Ipv4,
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), alias_queried.notified())
            .await
            .expect("old server saw its own alias");
        resolver.write_state().advance_config(
            Arc::from([new]),
            &resolver.0.nat64_epoch,
            &resolver.0.config_epoch_tx,
        );
        let result = pending.await.unwrap();
        old_task.abort();
        new_task.abort();
        assert_eq!(
            *seen.lock().unwrap(),
            ["db.example."],
            "replacement received the retired alias: {result:?}"
        );
        assert_eq!(
            result.unwrap().addresses,
            [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22))]
        );
    }

    #[tokio::test]
    async fn resolver_reload_rejects_delayed_a_from_retired_server() {
        use crate::policy_dns::tests::service_with_resolver;
        let _guard = crate::test_support::lock_nat64_test().await;
        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let respond = |req: &Message, suffix: u8| {
            dns_response(
                req,
                ResponseCode::NoError,
                vec![Record::from_rdata(
                    req.queries[0].name.clone(),
                    30,
                    RData::A(A::new(203, 0, 113, suffix)),
                )],
            )
        };
        let (old, _, task1) = spawn_async_mock_dns({
            let arrived = arrived.clone();
            let release = release.clone();
            move |req| {
                let arrived = arrived.clone();
                let release = release.clone();
                async move {
                    arrived.notify_one();
                    release.notified().await;
                    Some(respond(&req, 11))
                }
            }
        })
        .await;
        let (new, _, task2) = spawn_mock_dns(move |req| Some(respond(req, 22))).await;
        let resolver = SocketTrustedResolver::new(old);
        let service = Arc::new(service_with_resolver(resolver.clone()));
        let first = tokio::spawn({
            let dns = service.clone();
            async move {
                dns.answer_query("db.example", AddressFamily::Ipv4, std::time::Instant::now())
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), arrived.notified())
            .await
            .expect("first DNS query");
        resolver.write_state().advance_config(
            Arc::from([new]),
            &resolver.0.nat64_epoch,
            &resolver.0.config_epoch_tx,
        );
        let second = service
            .answer_query("db.example", AddressFamily::Ipv4, std::time::Instant::now())
            .await
            .unwrap();
        let expected: IpAddr = "203.0.113.22".parse().unwrap();
        assert_eq!(
            service
                .lookup_for_pin(second.address, 5432)
                .await
                .unwrap()
                .record
                .pinned_addresses,
            [expected]
        );
        release.notify_one();
        let late = first.await.unwrap();
        let pin = service.lookup_for_pin(second.address, 5432).await.unwrap();
        task1.abort();
        task2.abort();
        assert!(matches!(
            late,
            Err(crate::policy_dns::PolicyDnsError::Resolver(
                ResolveError::UpstreamChanged
            ))
        ));
        assert_eq!(
            pin.record.pinned_addresses,
            [expected],
            "late A from retired server replaced the new mapping"
        );
    }

    #[tokio::test]
    async fn shared_host_retires_verification_across_sandboxes() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let metadata: Ipv6Addr = "3fff:7101::a9fe:a9fe".parse().unwrap();
        let original =
            spawn_nat64_mock(Some("3fff:7101::c000:aa".parse().unwrap()), metadata, None).await;
        let (replacement, _, task) =
            spawn_mock_dns(|req| Some(dns_response(req, ResponseCode::NoError, Vec::new()))).await;
        let host = Mutex::new(None);
        assert!(
            SocketTrustedResolver::for_host(&host, || Err(miette::miette!("no server"))).is_err()
        );
        assert!(nat64::is_discovery_unverified());
        let open = |addr| {
            SocketTrustedResolver::for_host(&host, || Ok(SocketTrustedResolver::new(addr))).unwrap()
        };
        let first = open(original.addr);
        let prefix: Nat64Prefix = "3fff:7101::/96".parse().unwrap();
        assert_eq!(first.discover_nat64().await.unwrap(), vec![prefix]);
        let epoch = first.nat64_epoch();
        let blocked = || openshell_core::net::is_always_blocked_ip(IpAddr::V6(metadata));
        assert!(blocked());

        // The second sandbox starts after the host switches to a server
        // without DNS64. Its discovery must retire the first sandbox's pins.
        let second = open(replacement);
        second.write_state().advance_config(
            Arc::from([replacement]),
            &second.0.nat64_epoch,
            &second.0.config_epoch_tx,
        );
        assert!(second.discover_nat64().await.unwrap().is_empty());
        let current = first.ensure_nat64_current().await.unwrap();
        assert_eq!(first.with_current_nat64_epoch(epoch, blocked), None);
        assert!(current > epoch);
        assert_eq!(current, second.nat64_epoch());
        task.abort();
    }

    #[tokio::test]
    async fn nat64_discovery_caches_reprobes_on_failover_and_recovers_after_failure() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let target = NormalizedName::parse("svc.example").unwrap();
        let p1: Nat64Prefix = "3fff:7101::/96".parse().unwrap();
        let p2: Nat64Prefix = "3fff:7102::/96".parse().unwrap();

        let srv1 = spawn_nat64_mock(
            Some("3fff:7101::c000:aa".parse().unwrap()),
            "3fff:7101::6810:84e5".parse().unwrap(),
            None,
        )
        .await;
        let srv2 = spawn_nat64_mock(
            Some("3fff:7102::c000:aa".parse().unwrap()),
            "3fff:7102::6810:84e5".parse().unwrap(),
            None,
        )
        .await;
        let srv_fail = spawn_nat64_mock(None, "2001:4860:4860::8888".parse().unwrap(), None).await;

        // 1. Startup discover_nat64 primes cache; subsequent IPv6 resolve and check reuse it.
        let resolver = SocketTrustedResolver::from_parts(
            vec![srv1.addr, srv2.addr],
            None,
            None,
            Duration::from_millis(25),
            Duration::from_millis(400),
        );
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p1]);
        let rev1 = resolver.nat64_epoch();
        let answer = resolver
            .resolve(&target, AddressFamily::Ipv6)
            .await
            .unwrap();
        assert_eq!(answer.nat64_epoch, Some(rev1));
        assert_eq!(resolver.ensure_nat64_current().await.unwrap(), rev1);
        assert_eq!(srv1.hits.load(Ordering::Acquire), 2);
        assert_eq!(
            nat64::classify("3fff:7101::a9fe:a9fe".parse().unwrap()),
            nat64::Classification::Translated(Ipv4Addr::new(169, 254, 169, 254))
        );

        // 2. Failover to srv2 re-probes once, bumps epoch, and replaces p1 with p2.
        drop(srv1);
        let (silent_srv1, _, task_silent1) = spawn_mock_dns(|_| None).await;
        resolver.write_state().servers = Arc::from([silent_srv1, srv2.addr]);
        let failover_answer = resolver
            .resolve(&target, AddressFamily::Ipv6)
            .await
            .unwrap();
        let rev2 = resolver.nat64_epoch();
        assert!(rev2 > rev1);
        assert_eq!(failover_answer.nat64_epoch, Some(rev2));
        assert_eq!(srv2.hits.load(Ordering::Acquire), 2);
        assert_eq!(resolver.ensure_nat64_current().await.unwrap(), rev2);
        assert_eq!(srv2.hits.load(Ordering::Acquire), 2);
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
            let mut state = starved.write_state();
            state.active_server = Some(drop_probe);
            state.verified_until = Some(Instant::now() - Duration::from_secs(1));
        }
        let starved_rev = starved.nat64_epoch();
        let err = starved
            .ensure_nat64(
                Some((drop_probe, 1)),
                Some(Instant::now() + Duration::from_millis(20)),
                true,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ResolveError::Timeout));
        assert_eq!(starved.nat64_epoch(), starved_rev);
        assert!(!nat64::is_discovery_unverified());

        // 4. Failed ipv4only.arpa marks Unverified, then recovers and an
        //    unchanged expired re-probe leaves nat64_epoch stable.
        resolver.write_state().advance_config(
            Arc::from([srv_fail.addr]),
            &resolver.0.nat64_epoch,
            &resolver.0.config_epoch_tx,
        );
        resolver
            .resolve(&target, AddressFamily::Ipv6)
            .await
            .unwrap();
        assert!(nat64::is_discovery_unverified());

        resolver.write_state().advance_config(
            Arc::from([srv2.addr]),
            &resolver.0.nat64_epoch,
            &resolver.0.config_epoch_tx,
        );
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p2]);
        assert!(!nat64::is_discovery_unverified());
        let rev_recovered = resolver.nat64_epoch();
        resolver.write_state().verified_until = Some(Instant::now() - Duration::from_secs(1));
        assert_eq!(
            resolver.ensure_nat64_current().await.unwrap(),
            rev_recovered
        );

        task_silent1.abort();
        task_drop.abort();
    }

    #[tokio::test]
    async fn obsolete_nat64_probe_cannot_overwrite_or_clear_newer_verification() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let p1: Nat64Prefix = "3fff:7301::/96".parse().unwrap();
        let p2: Nat64Prefix = "3fff:7302::/96".parse().unwrap();

        let gate = Nat64ProbeGate::new(false);
        let srv1 = spawn_nat64_mock(
            Some("3fff:7301::c000:aa".parse().unwrap()),
            "3fff:7301::6810:84e5".parse().unwrap(),
            Some((Arc::clone(&gate), true)),
        )
        .await;
        let srv2 = spawn_nat64_mock(
            Some("3fff:7302::c000:aa".parse().unwrap()),
            "3fff:7302::6810:84e5".parse().unwrap(),
            None,
        )
        .await;

        let resolver = SocketTrustedResolver::from_parts(
            vec![srv1.addr],
            None,
            None,
            Duration::from_millis(100),
            Duration::from_secs(2),
        );
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p1]);
        gate.pause.store(true, Ordering::Release);

        for fail_obsolete in [false, true] {
            gate.fail.store(fail_obsolete, Ordering::Release);
            resolver.write_state().verified_until = Some(Instant::now() - Duration::from_secs(1));
            let old_epoch = resolver.read_state().config_epoch;
            let r = resolver.clone();
            let srv1_addr = srv1.addr;
            let in_flight = tokio::spawn(async move {
                r.ensure_nat64(Some((srv1_addr, old_epoch)), None, true)
                    .await
            });
            gate.started.notified().await;

            // Upstream switches while srv1's probe is still in flight; the obsolete
            // probe aborts immediately and releases nat64_gate without waiting for srv1.
            resolver.write_state().advance_config(
                Arc::from([srv2.addr]),
                &resolver.0.nat64_epoch,
                &resolver.0.config_epoch_tx,
            );
            let rev_after_switch = resolver.nat64_epoch();
            assert!(nat64::is_discovery_unverified());
            assert!(matches!(
                in_flight.await.unwrap(),
                Err(ResolveError::UpstreamChanged)
            ));
            assert_eq!(resolver.nat64_epoch(), rev_after_switch);
            assert!(nat64::is_discovery_unverified());

            // srv2 commits cleanly even before srv1's stale mock response unblocks;
            // releasing srv1 afterwards and retrying an obsolete pinned srv1 check
            // cannot touch srv2's verified cache.
            assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p2]);
            let rev_srv2 = resolver.nat64_epoch();
            gate.release.notify_one();
            tokio::task::yield_now().await;
            assert!(matches!(
                resolver
                    .ensure_nat64(Some((srv1.addr, old_epoch)), None, true)
                    .await,
                Err(ResolveError::UpstreamChanged)
            ));
            assert_eq!(resolver.nat64_epoch(), rev_srv2);
            assert!(!nat64::is_discovery_unverified());
            assert_eq!(
                nat64::classify("3fff:7302::a9fe:a9fe".parse().unwrap()),
                nat64::Classification::Translated(Ipv4Addr::new(169, 254, 169, 254))
            );
            resolver.write_state().advance_config(
                Arc::from([srv1.addr]),
                &resolver.0.nat64_epoch,
                &resolver.0.config_epoch_tx,
            );
        }
    }

    #[tokio::test]
    async fn within_list_failover_enters_guarded_unverified_state_before_probe_completes() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let target = NormalizedName::parse("svc.example").unwrap();
        let p1: Nat64Prefix = "3fff:7500:1::/96".parse().unwrap();
        let p2: Nat64Prefix = "3fff:7500:2::/96".parse().unwrap();

        let srv1_gate = Nat64ProbeGate::new(false);
        let srv1 = spawn_nat64_mock(
            Some("3fff:7500:1::c000:aa".parse().unwrap()),
            "3fff:7500:1::6810:84e5".parse().unwrap(),
            Some((Arc::clone(&srv1_gate), true)),
        )
        .await;
        let srv2_gate = Nat64ProbeGate::new(true);
        let srv2 = spawn_nat64_mock(
            Some("3fff:7500:2::c000:aa".parse().unwrap()),
            "3fff:7500:2::6810:84e5".parse().unwrap(),
            Some((Arc::clone(&srv2_gate), true)),
        )
        .await;
        let lookup_gate = Nat64ProbeGate::new(true);
        let srv_lookup_paused = spawn_nat64_mock(
            Some("3fff:7500:2::c000:aa".parse().unwrap()),
            "3fff:7500:2::6810:84e5".parse().unwrap(),
            Some((Arc::clone(&lookup_gate), false)),
        )
        .await;
        let (silent_srv1, _, silent_task) = spawn_mock_dns(|_| None).await;

        let resolver = SocketTrustedResolver::from_parts(
            vec![srv1.addr, srv2.addr],
            None,
            None,
            Duration::from_millis(25),
            Duration::from_secs(2),
        );

        // 1. Caller deadline timeout during within-list failover leaves guarded unverified
        //    state and rejects an in-flight same-config-epoch probe from srv1.
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p1]);
        let rev_srv1 = resolver.nat64_epoch();
        let cfg = resolver.read_state().config_epoch;
        srv1_gate.pause.store(true, Ordering::Release);
        resolver.write_state().verified_until = Some(Instant::now() - Duration::from_secs(1));
        let r = resolver.clone();
        let srv1_addr = srv1.addr;
        let in_flight =
            tokio::spawn(async move { r.ensure_nat64(Some((srv1_addr, cfg)), None, true).await });
        srv1_gate.started.notified().await;
        let err = resolver
            .ensure_nat64(
                Some((srv2.addr, cfg)),
                Some(Instant::now() + Duration::from_millis(15)),
                true,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ResolveError::Timeout));
        let rev_failover = resolver.nat64_epoch();
        assert!(rev_failover > rev_srv1);
        assert!(nat64::is_discovery_unverified());
        srv1_gate.pause.store(false, Ordering::Release);
        srv1_gate.release.notify_one();
        assert!(matches!(
            in_flight.await.unwrap(),
            Err(ResolveError::UpstreamChanged)
        ));
        assert_eq!(resolver.nat64_epoch(), rev_failover);
        assert!(nat64::is_discovery_unverified());

        // 2. Unpinned ensure_nat64_current within-list failover enters guarded
        //    unverified state as soon as the primary server times out, then recovers on srv2.
        resolver.write_state().servers = Arc::from([srv1.addr, srv2.addr]);
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p1]);
        let rev_before_unpinned = resolver.nat64_epoch();
        resolver.write_state().servers = Arc::from([silent_srv1, srv2.addr]);
        resolver.write_state().verified_until = Some(Instant::now() - Duration::from_secs(1));
        let r = resolver.clone();
        let unpinned = tokio::spawn(async move { r.ensure_nat64_current().await });
        srv2_gate.started.notified().await;
        assert!(resolver.nat64_epoch() > rev_before_unpinned);
        assert!(nat64::is_discovery_unverified());
        srv2_gate.release.notify_one();
        let recovered_epoch = unpinned.await.unwrap().unwrap();
        assert!(recovered_epoch > rev_before_unpinned);
        assert!(!nat64::is_discovery_unverified());
        assert_eq!(resolver.read_state().discovered_prefixes, vec![p2]);

        // 3. Lookup failover invalidates prior verification at the moment the
        //    failover server is selected, even before the replacement AAAA
        //    query itself answers, and keeps it when the caller is canceled.
        resolver.write_state().advance_config(
            Arc::from([srv1.addr, srv_lookup_paused.addr]),
            &resolver.0.nat64_epoch,
            &resolver.0.config_epoch_tx,
        );
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p1]);
        let rev_before_lookup_failover = resolver.nat64_epoch();
        resolver.write_state().servers = Arc::from([silent_srv1, srv_lookup_paused.addr]);
        let r = resolver.clone();
        let t = target.clone();
        let lookup_failover = tokio::spawn(async move { r.resolve(&t, AddressFamily::Ipv6).await });
        lookup_gate.started.notified().await;
        let rev_pending = resolver.nat64_epoch();
        assert!(rev_pending > rev_before_lookup_failover);
        assert!(nat64::is_discovery_unverified());
        lookup_failover.abort();
        let _ = lookup_failover.await;
        assert!(nat64::is_discovery_unverified());
        assert_eq!(resolver.nat64_epoch(), rev_pending);

        silent_task.abort();
    }

    #[tokio::test]
    async fn repeated_unverified_nat64_probes_keep_epoch_stable_until_state_changes() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let target = NormalizedName::parse("manual.example").unwrap();
        let configured: Nat64Prefix = "3fff:7510::/96".parse().unwrap();
        let target_ip: Ipv6Addr = "3fff:7510::6810:84e5".parse().unwrap();
        nat64::register_network_prefix(configured);

        let srv1 = spawn_nat64_mock(None, target_ip, None).await;
        let srv2 = spawn_nat64_mock(None, target_ip, None).await;

        let resolver = SocketTrustedResolver::from_parts(
            vec![srv1.addr],
            None,
            None,
            Duration::from_millis(50),
            Duration::from_secs(2),
        );
        // Initial unverified resolution records srv1 and starts the negative-probe cooldown.
        let first = resolver
            .resolve(&target, AddressFamily::Ipv6)
            .await
            .unwrap();
        let epoch1 = first.nat64_epoch.unwrap();
        assert!(nat64::is_discovery_unverified());
        assert_eq!(resolver.nat64_epoch(), epoch1);
        assert_eq!(srv1.probe_hits.load(Ordering::Acquire), 1);

        // Subsequent ensure_nat64_current() and AAAA resolutions on the same
        // unverified server hit the cooldown without extra probes or epoch churn.
        assert_eq!(resolver.ensure_nat64_current().await.unwrap(), epoch1);
        let second = resolver
            .resolve(&target, AddressFamily::Ipv6)
            .await
            .unwrap();
        assert_eq!(second.nat64_epoch, Some(epoch1));
        assert_eq!(resolver.nat64_epoch(), epoch1);
        assert_eq!(srv1.probe_hits.load(Ordering::Acquire), 1);

        // Explicit discover_nat64() bypasses the negative-probe cooldown while
        // keeping nat64_epoch stable on a repeated failure against the same server.
        assert!(resolver.discover_nat64().await.is_err());
        assert_eq!(srv1.probe_hits.load(Ordering::Acquire), 2);
        assert_eq!(resolver.nat64_epoch(), epoch1);

        // Failing over to a different server bypasses cooldown and bumps nat64_epoch.
        resolver.write_state().servers = Arc::from([srv2.addr]);
        let third = resolver
            .resolve(&target, AddressFamily::Ipv6)
            .await
            .unwrap();
        let epoch2 = third.nat64_epoch.unwrap();
        assert!(epoch2 > epoch1);
        assert_eq!(srv2.probe_hits.load(Ordering::Acquire), 1);
        assert_eq!(resolver.ensure_nat64_current().await.unwrap(), epoch2);
        assert_eq!(srv2.probe_hits.load(Ordering::Acquire), 1);

        // A resolv.conf config transition also clears cooldown and bumps nat64_epoch.
        let srv3 = spawn_nat64_mock(None, target_ip, None).await;
        resolver.write_state().advance_config(
            Arc::from([srv3.addr]),
            &resolver.0.nat64_epoch,
            &resolver.0.config_epoch_tx,
        );
        assert!(resolver.nat64_epoch() > epoch2);
    }

    #[tokio::test]
    async fn reload_overlapping_probe_and_primary_return_follow_upstream_selection() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let target = NormalizedName::parse("reload.example").unwrap();
        let p1: Nat64Prefix = "3fff:7520:1::/96".parse().unwrap();
        let p2: Nat64Prefix = "3fff:7520:2::/96".parse().unwrap();

        let srv1_gate = Nat64ProbeGate::new(true);
        let srv1 = spawn_nat64_mock(
            Some("3fff:7520:1::c000:aa".parse().unwrap()),
            "3fff:7520:1::6810:84e5".parse().unwrap(),
            Some((Arc::clone(&srv1_gate), true)),
        )
        .await;
        let srv2 = spawn_nat64_mock(
            Some("3fff:7520:2::c000:aa".parse().unwrap()),
            "3fff:7520:2::6810:84e5".parse().unwrap(),
            None,
        )
        .await;
        let (silent_srv1, _, silent_task) = spawn_mock_dns(|_| None).await;
        let (nodata_srv1, _, nodata_task) =
            spawn_mock_dns(|req| Some(dns_response(req, ResponseCode::NoError, Vec::new()))).await;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        let resolver = SocketTrustedResolver::from_parts(
            vec![srv1.addr, srv2.addr],
            Some(path.clone()),
            None,
            Duration::from_millis(25),
            Duration::from_secs(2),
        );

        // 1. After reload (active_server = None, unverified), an unpinned probe
        //    on srv1 records srv1 before probing; if a concurrent failover
        //    selects srv2, srv1's overlapping probe cannot publish p1.
        resolver.write_state().advance_config(
            Arc::from([srv1.addr, srv2.addr]),
            &resolver.0.nat64_epoch,
            &resolver.0.config_epoch_tx,
        );
        let cfg = resolver.read_state().config_epoch;
        assert_eq!(resolver.read_state().active_server, None);
        assert!(nat64::is_discovery_unverified());
        let r = resolver.clone();
        let overlapping = tokio::spawn(async move { r.ensure_nat64(None, None, true).await });
        srv1_gate.started.notified().await;
        assert_eq!(resolver.read_state().active_server, Some(srv1.addr));

        let err = resolver
            .ensure_nat64(
                Some((srv2.addr, cfg)),
                Some(Instant::now() + Duration::from_millis(15)),
                true,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ResolveError::Timeout));
        let rev_after_failover = resolver.nat64_epoch();
        assert_eq!(resolver.read_state().active_server, Some(srv2.addr));
        assert!(nat64::is_discovery_unverified());

        srv1_gate.pause.store(false, Ordering::Release);
        srv1_gate.release.notify_one();
        assert!(matches!(
            overlapping.await.unwrap(),
            Err(ResolveError::UpstreamChanged)
        ));
        assert_eq!(resolver.nat64_epoch(), rev_after_failover);
        assert!(nat64::is_discovery_unverified());
        assert_eq!(resolver.read_state().active_server, Some(srv2.addr));

        // 2. Verify srv2 after failing over from a silent primary, then have a
        //    subsequent lookup wait on a slow primary: backup verification must
        //    be invalidated immediately before waiting on primary, and stay
        //    invalidated if that lookup is canceled.
        let primary_lookup_gate = Nat64ProbeGate::new(true);
        let paused_primary = spawn_nat64_mock(
            Some("3fff:7520:1::c000:aa".parse().unwrap()),
            "3fff:7520:1::6810:84e5".parse().unwrap(),
            Some((Arc::clone(&primary_lookup_gate), false)),
        )
        .await;
        resolver.write_state().advance_config(
            Arc::from([silent_srv1, srv2.addr]),
            &resolver.0.nat64_epoch,
            &resolver.0.config_epoch_tx,
        );
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p2]);
        assert_eq!(resolver.read_state().active_server, Some(srv2.addr));
        let rev_srv2 = resolver.nat64_epoch();
        assert!(!nat64::is_discovery_unverified());

        resolver.write_state().servers = Arc::from([paused_primary.addr, srv2.addr]);
        let r = resolver.clone();
        let t = target.clone();
        let pending_primary = tokio::spawn(async move { r.resolve(&t, AddressFamily::Ipv6).await });
        primary_lookup_gate.started.notified().await;
        let rev_waiting_primary = resolver.nat64_epoch();
        assert_eq!(
            resolver.read_state().active_server,
            Some(paused_primary.addr)
        );
        assert!(nat64::is_discovery_unverified());
        assert!(rev_waiting_primary > rev_srv2);
        assert_eq!(
            nat64::classify("3fff:7520:2::a9fe:a9fe".parse().unwrap()),
            nat64::Classification::Unverified
        );
        pending_primary.abort();
        let _ = pending_primary.await;
        assert!(nat64::is_discovery_unverified());
        assert_eq!(resolver.nat64_epoch(), rev_waiting_primary);
        assert_eq!(
            resolver.read_state().active_server,
            Some(paused_primary.addr)
        );

        // 2b. Verify srv2 again, expire its cache, and start an unpinned
        //     ensure_nat64_current() while primary is paused: backup verification
        //     must also be invalidated before probing primary.
        resolver.write_state().advance_config(
            Arc::from([silent_srv1, srv2.addr]),
            &resolver.0.nat64_epoch,
            &resolver.0.config_epoch_tx,
        );
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p2]);
        let rev_srv2_before_unpinned = resolver.nat64_epoch();
        srv1_gate.pause.store(true, Ordering::Release);
        {
            let mut state = resolver.write_state();
            state.servers = Arc::from([srv1.addr, srv2.addr]);
            state.verified_until = Some(Instant::now() - Duration::from_secs(1));
        }
        let r = resolver.clone();
        let unpinned_return = tokio::spawn(async move { r.ensure_nat64_current().await });
        srv1_gate.started.notified().await;
        assert_eq!(resolver.read_state().active_server, Some(srv1.addr));
        assert!(nat64::is_discovery_unverified());
        assert!(resolver.nat64_epoch() > rev_srv2_before_unpinned);
        srv1_gate.pause.store(false, Ordering::Release);
        srv1_gate.release.notify_one();
        let _ = unpinned_return.await.unwrap().unwrap();
        assert_eq!(resolver.read_state().discovered_prefixes, vec![p1]);

        // 2c. Verify srv2 after failing over from a silent primary, then have
        //     the primary recover and return NoData: returning to primary must
        //     immediately invalidate srv2's verification and advance nat64_epoch.
        resolver.write_state().advance_config(
            Arc::from([silent_srv1, srv2.addr]),
            &resolver.0.nat64_epoch,
            &resolver.0.config_epoch_tx,
        );
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p2]);
        assert_eq!(resolver.read_state().active_server, Some(srv2.addr));
        let rev_srv2 = resolver.nat64_epoch();
        assert!(!nat64::is_discovery_unverified());

        resolver.write_state().servers = Arc::from([nodata_srv1, srv2.addr]);
        assert!(matches!(
            resolver.resolve(&target, AddressFamily::Ipv6).await,
            Err(ResolveError::NoData)
        ));
        assert_eq!(resolver.read_state().active_server, Some(nodata_srv1));
        assert!(nat64::is_discovery_unverified());
        assert!(resolver.nat64_epoch() > rev_srv2);

        // 3. Rewriting resolv.conf on disk with the same nameserver IP still
        //    advances config_epoch and invalidates cached NAT64 verification.
        std::fs::write(&path, format!("nameserver {}\n", srv1.addr.ip())).unwrap();
        let (_, before) = resolver.refresh_resolv_conf(true).await;
        resolver.write_state().servers = Arc::from([srv1.addr]);
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p1]);
        assert!(!nat64::is_discovery_unverified());
        write_resolv_conf_atomic(
            &path,
            &format!("nameserver {}\n# network switched\n", srv1.addr.ip()),
        );
        let (_, after) = resolver.refresh_resolv_conf(true).await;
        assert!(after.config > before.config);
        assert!(nat64::is_discovery_unverified());

        silent_task.abort();
        nodata_task.abort();
    }

    #[tokio::test]
    async fn configured_prefix_fallback_succeeds_when_discovery_hits_lookup_deadline() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let configured_name = NormalizedName::parse("configured.example").unwrap();
        let unconfigured_name = NormalizedName::parse("native.example").unwrap();
        let configured: Nat64Prefix = "3fff:7530::/96".parse().unwrap();
        let configured_ip: Ipv6Addr = "3fff:7530::cb00:712a".parse().unwrap();
        let unconfigured_ip: Ipv6Addr = "2001:db8:99::1".parse().unwrap();
        nat64::register_network_prefix(configured);

        let (silent_primary, _, silent_task) = spawn_mock_dns(|_| None).await;
        let (fallback_srv, _, fallback_task) = spawn_mock_dns(move |req| {
            let qname = req.queries[0].name.to_ascii().to_ascii_lowercase();
            if qname == "ipv4only.arpa." {
                return None;
            }
            let ip = if qname.starts_with("configured.example") {
                configured_ip
            } else {
                unconfigured_ip
            };
            Some(dns_response(
                req,
                ResponseCode::NoError,
                vec![Record::from_rdata(
                    req.queries[0].name.clone(),
                    60,
                    RData::AAAA(AAAA(ip)),
                )],
            ))
        })
        .await;

        // Two of four attempts go to the silent primary, leaving less
        // than two full exchanges for the pinned discovery probe.
        let resolver = SocketTrustedResolver::from_parts(
            vec![silent_primary, fallback_srv],
            None,
            None,
            Duration::from_millis(35),
            Duration::from_millis(100),
        );
        nat64::mark_discovery_unverified();

        let answer = resolver
            .resolve(&configured_name, AddressFamily::Ipv6)
            .await
            .expect("unambiguous configured-prefix fallback should survive discovery timeout");
        assert_eq!(answer.addresses, vec![IpAddr::V6(configured_ip)]);
        assert_eq!(answer.nat64_epoch, Some(resolver.nat64_epoch()));
        assert!(nat64::is_discovery_unverified());

        // An unconfigured IPv6 address must still fail closed on the same timeout.
        assert!(matches!(
            resolver
                .resolve(&unconfigured_name, AddressFamily::Ipv6)
                .await,
            Err(ResolveError::Timeout)
        ));

        // 2. Same-upstream expired verification hitting the caller deadline must
        //    still allow unambiguous configured-prefix answers, drop unconfigured
        //    IPv6 addresses from mixed answers, and keep verification local.
        let mixed_name = NormalizedName::parse("mixed.example").unwrap();
        let drop_probe = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let drop_probe_srv = Arc::clone(&drop_probe);
        let other_discovered: Ipv6Addr = "3fff:7531::c000:aa".parse().unwrap();
        let (same_srv, _, same_task) = spawn_mock_dns(move |req| {
            let qname = req.queries[0].name.to_ascii().to_ascii_lowercase();
            if qname == "ipv4only.arpa." {
                if drop_probe_srv.load(Ordering::Acquire) {
                    return None;
                }
                return Some(dns_response(
                    req,
                    ResponseCode::NoError,
                    vec![Record::from_rdata(
                        req.queries[0].name.clone(),
                        60,
                        RData::AAAA(AAAA(other_discovered)),
                    )],
                ));
            }
            let ips = if qname.starts_with("mixed.example") {
                vec![configured_ip, unconfigured_ip]
            } else if qname.starts_with("configured.example") {
                vec![configured_ip]
            } else {
                vec![unconfigured_ip]
            };
            let records = ips
                .into_iter()
                .map(|ip| {
                    Record::from_rdata(req.queries[0].name.clone(), 60, RData::AAAA(AAAA(ip)))
                })
                .collect();
            Some(dns_response(req, ResponseCode::NoError, records))
        })
        .await;

        let same_resolver = SocketTrustedResolver::from_parts(
            vec![same_srv],
            None,
            None,
            Duration::from_millis(80),
            Duration::from_secs(1),
        );
        assert_eq!(
            same_resolver.discover_nat64().await.unwrap(),
            vec!["3fff:7531::/96".parse::<Nat64Prefix>().unwrap()]
        );
        assert!(!nat64::is_discovery_unverified());
        let verified_epoch = same_resolver.nat64_epoch();

        drop_probe.store(true, Ordering::Release);
        same_resolver.write_state().verified_until = Some(Instant::now() - Duration::from_secs(1));
        let mixed = same_resolver
            .resolve_with_deadline(
                &mixed_name,
                AddressFamily::Ipv6,
                Some(Instant::now() + Duration::from_millis(30)),
            )
            .await
            .expect("same-upstream expired timeout should keep unambiguous configured fallback");
        assert_eq!(mixed.addresses, vec![IpAddr::V6(configured_ip)]);
        assert_eq!(mixed.nat64_epoch, Some(verified_epoch));
        assert!(!nat64::is_discovery_unverified());
        assert_eq!(same_resolver.nat64_epoch(), verified_epoch);

        assert!(matches!(
            same_resolver
                .resolve_with_deadline(
                    &unconfigured_name,
                    AddressFamily::Ipv6,
                    Some(Instant::now() + Duration::from_millis(30)),
                )
                .await,
            Err(ResolveError::Timeout)
        ));
        assert!(!nat64::is_discovery_unverified());
        assert_eq!(same_resolver.nat64_epoch(), verified_epoch);

        same_task.abort();
        silent_task.abort();
        fallback_task.abort();
    }

    pub(crate) async fn startup_servfail_resolver() -> (
        SocketTrustedResolver,
        SocketAddr,
        [tokio::task::JoinHandle<()>; 2],
    ) {
        let (primary, _, task1) = spawn_mock_dns(|req| {
            (req.queries[0].query_type == RecordType::AAAA)
                .then(|| dns_response(req, ResponseCode::ServFail, vec![]))
        })
        .await;
        let (backup, _, task2) = spawn_mock_dns(|req| {
            let query = &req.queries[0];
            Some(if query.query_type == RecordType::A {
                dns_response(
                    req,
                    ResponseCode::NoError,
                    vec![Record::from_rdata(
                        query.name.clone(),
                        60,
                        RData::A(A::new(203, 0, 113, 7)),
                    )],
                )
            } else {
                dns_response(req, ResponseCode::ServFail, vec![])
            })
        })
        .await;
        let resolver = SocketTrustedResolver::from_parts(
            vec![primary, backup],
            None,
            None,
            Duration::from_millis(40),
            Duration::from_millis(400),
        );
        assert!(resolver.discover_nat64().await.is_err());
        (resolver, backup, [task1, task2])
    }

    #[tokio::test]
    async fn startup_servfail_pin_is_retired_on_real_failover() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let (resolver, backup, [task1, task2]) = startup_servfail_resolver().await;
        let epoch = resolver.ensure_nat64_current().await.unwrap();
        assert_eq!(resolver.startup_servfail_epoch(), Some(epoch));
        resolver
            .resolve(
                &NormalizedName::parse("svc.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .unwrap();
        assert_eq!(resolver.servers_snapshot()[0], backup);
        assert_ne!(resolver.ensure_nat64_current().await.unwrap(), epoch);
        assert!(resolver.startup_servfail_epoch().is_none());
        assert!(resolver.with_current_nat64_epoch(epoch, || ()).is_none());
        assert!(nat64::is_discovery_unverified());
        task1.abort();
        task2.abort();
    }

    #[tokio::test]
    async fn sustained_primary_outage_keeps_backup_nat64_and_connections_available() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let svc = NormalizedName::parse("svc.example").unwrap();
        let alias = NormalizedName::parse("alias.example").unwrap();
        let p1: Nat64Prefix = "3fff:7540:1::/96".parse().unwrap();
        let p2: Nat64Prefix = "3fff:7540:2::/96".parse().unwrap();

        let primary_silent = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let backup_silent = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let primary_flag = Arc::clone(&primary_silent);
        let (primary_addr, primary_hits, primary_task) = spawn_mock_dns(move |req| {
            if primary_flag.load(Ordering::Acquire) {
                return None;
            }
            let query = &req.queries[0];
            let qname = query.name.to_ascii().to_ascii_lowercase();
            let rdata = match (qname.as_str(), query.query_type) {
                ("ipv4only.arpa.", RecordType::AAAA) => {
                    RData::AAAA(AAAA("3fff:7540:1::c000:aa".parse().unwrap()))
                }
                ("svc.example.", RecordType::AAAA) => {
                    RData::AAAA(AAAA("3fff:7540:1::6810:84e5".parse().unwrap()))
                }
                ("svc.example.", RecordType::A) => RData::A(A::new(203, 0, 113, 11)),
                _ => return Some(dns_response(req, ResponseCode::NXDomain, Vec::new())),
            };
            Some(dns_response(
                req,
                ResponseCode::NoError,
                vec![Record::from_rdata(query.name.clone(), 120, rdata)],
            ))
        })
        .await;

        let backup_flag = Arc::clone(&backup_silent);
        let (backup_addr, backup_hits, backup_task) = spawn_mock_dns(move |req| {
            if backup_flag.load(Ordering::Acquire) {
                return None;
            }
            let query = &req.queries[0];
            let qname = query.name.to_ascii().to_ascii_lowercase();
            let rdata = match (qname.as_str(), query.query_type) {
                ("ipv4only.arpa.", RecordType::AAAA) => {
                    RData::AAAA(AAAA("3fff:7540:2::c000:aa".parse().unwrap()))
                }
                ("alias.example.", RecordType::A | RecordType::AAAA) => {
                    RData::CNAME(CNAME(Name::from_ascii("svc.example.").unwrap()))
                }
                ("svc.example.", RecordType::AAAA) => {
                    RData::AAAA(AAAA("3fff:7540:2::6810:84e5".parse().unwrap()))
                }
                ("svc.example.", RecordType::A) => RData::A(A::new(203, 0, 113, 22)),
                _ => return Some(dns_response(req, ResponseCode::NXDomain, Vec::new())),
            };
            Some(dns_response(
                req,
                ResponseCode::NoError,
                vec![Record::from_rdata(query.name.clone(), 120, rdata)],
            ))
        })
        .await;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        std::fs::write(&path, "nameserver 192.0.2.1\nnameserver 192.0.2.2\n").unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        // Match the production 1:4 exchange-to-lookup timeout ratio (2s / 8s).
        let resolver = SocketTrustedResolver::from_parts(
            vec![primary_addr, backup_addr],
            Some(path.clone()),
            Some(FileFingerprint::from_metadata(&metadata)),
            Duration::from_millis(35),
            Duration::from_millis(140),
        );

        // Initial discovery fails over from the silent primary to the backup.
        assert_eq!(resolver.discover_nat64().await.unwrap(), vec![p2]);
        let epoch1 = resolver.nat64_epoch();
        assert!(!nat64::is_discovery_unverified());
        let primary_hits_after_failover = primary_hits.load(Ordering::Acquire);
        assert_eq!(primary_hits_after_failover, ATTEMPTS_PER_SERVER);

        // Lookups, CNAME hops and discovery refreshes should all use the
        // responding server without invalidating existing connections.
        let aaaa = resolver.resolve(&svc, AddressFamily::Ipv6).await.unwrap();
        assert_eq!(aaaa.nat64_epoch, Some(epoch1));
        assert_eq!(resolver.nat64_epoch(), epoch1);
        assert!(!nat64::is_discovery_unverified());
        assert_eq!(
            primary_hits.load(Ordering::Acquire),
            primary_hits_after_failover
        );

        let a = resolver.resolve(&svc, AddressFamily::Ipv4).await.unwrap();
        assert_eq!(a.addresses, [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22))]);
        assert_eq!(
            primary_hits.load(Ordering::Acquire),
            primary_hits_after_failover
        );

        let cname_aaaa = resolver.resolve(&alias, AddressFamily::Ipv6).await.unwrap();
        assert_eq!(cname_aaaa.nat64_epoch, Some(epoch1));
        assert_eq!(
            primary_hits.load(Ordering::Acquire),
            primary_hits_after_failover
        );

        let (c1, c2) = tokio::join!(
            resolver.resolve(&svc, AddressFamily::Ipv6),
            resolver.resolve(&alias, AddressFamily::Ipv6),
        );
        assert_eq!(c1.unwrap().nat64_epoch, Some(epoch1));
        assert_eq!(c2.unwrap().nat64_epoch, Some(epoch1));
        assert_eq!(
            resolver.with_current_nat64_epoch(epoch1, || true),
            Some(true)
        );
        assert_eq!(
            primary_hits.load(Ordering::Acquire),
            primary_hits_after_failover
        );

        resolver.write_state().verified_until = Some(Instant::now() - Duration::from_secs(1));
        assert_eq!(resolver.ensure_nat64_current().await.unwrap(), epoch1);
        assert!(!nat64::is_discovery_unverified());
        assert_eq!(
            primary_hits.load(Ordering::Acquire),
            primary_hits_after_failover
        );

        // When the backup fails and the primary has recovered, lookup wraps
        //    around to primary, re-verifies primary's prefix, and stays on primary.
        primary_silent.store(false, Ordering::Release);
        backup_silent.store(true, Ordering::Release);
        let recovered = resolver.resolve(&svc, AddressFamily::Ipv6).await.unwrap();
        let epoch2 = resolver.nat64_epoch();
        assert!(epoch2 > epoch1);
        assert_eq!(recovered.nat64_epoch, Some(epoch2));
        assert_eq!(resolver.read_state().discovered_prefixes, vec![p1]);
        assert!(!nat64::is_discovery_unverified());

        let backup_hits_after_failback = backup_hits.load(Ordering::Acquire);
        let steady_primary = resolver.resolve(&svc, AddressFamily::Ipv6).await.unwrap();
        assert_eq!(steady_primary.nat64_epoch, Some(epoch2));
        assert_eq!(
            backup_hits.load(Ordering::Acquire),
            backup_hits_after_failback
        );

        // An A response can also promote a fallback. A cached IPv6 mapping
        // must lose its verification before an alias lookup or dial uses it.
        primary_silent.store(true, Ordering::Release);
        backup_silent.store(false, Ordering::Release);
        let switched = resolver.resolve(&svc, AddressFamily::Ipv4).await.unwrap();
        assert_eq!(
            switched.addresses,
            [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22))]
        );
        assert_eq!(resolver.with_current_nat64_epoch(epoch2, || true), None);
        assert!(nat64::is_discovery_unverified());
        let refreshed = resolver.ensure_nat64_current().await.unwrap();
        assert!(refreshed > epoch2);
        assert_eq!(resolver.read_state().discovered_prefixes, vec![p2]);
        assert!(!nat64::is_discovery_unverified());

        // A configuration reload restores the order from the file.
        write_resolv_conf_atomic(
            &path,
            "nameserver 192.0.2.2\nnameserver 192.0.2.1\n# reload\n",
        );
        let (reloaded_servers, reloaded_epochs) = resolver.refresh_resolv_conf(true).await;
        assert!(reloaded_epochs.config > 1);
        assert_eq!(
            reloaded_servers[0],
            "192.0.2.2:53".parse::<SocketAddr>().unwrap()
        );

        primary_task.abort();
        backup_task.abort();
    }

    #[tokio::test]
    async fn fallback_nxdomain_keeps_negative_nat64_discovery_current() {
        let _guard = crate::test_support::lock_nat64_test().await;
        let (silent, hits, silent_task) = spawn_mock_dns(|_| None).await;
        let (backup, backup_hits, backup_task) =
            spawn_mock_dns(|req| Some(dns_response(req, ResponseCode::NXDomain, Vec::new()))).await;
        let resolver = SocketTrustedResolver::from_parts(
            vec![silent, backup],
            None,
            None,
            Duration::from_millis(35),
            Duration::from_millis(140),
        );

        assert!(resolver.discover_nat64().await.unwrap().is_empty());
        let verified = resolver.nat64_epoch();
        assert_eq!(resolver.ensure_nat64_current().await.unwrap(), verified);
        assert!(!nat64::is_discovery_unverified());
        assert_eq!(hits.load(Ordering::Acquire), ATTEMPTS_PER_SERVER);
        assert_eq!(backup_hits.load(Ordering::Acquire), 1);
        silent_task.abort();
        backup_task.abort();
    }

    #[tokio::test]
    async fn three_server_failover_reaches_third_server_within_default_timeout_ratio() {
        let name = NormalizedName::parse("third.example").unwrap();
        let (silent1, hits1, task1) = spawn_mock_dns(|_| None).await;
        let (silent2, hits2, task2) = spawn_mock_dns(|_| None).await;
        let (healthy3, hits3, task3) = spawn_mock_dns(|req| {
            let query = &req.queries[0];
            let data = match query.name.to_ascii().as_str() {
                "first.example." => {
                    RData::CNAME(CNAME(Name::from_ascii("second.example.").unwrap()))
                }
                "second.example." => {
                    RData::CNAME(CNAME(Name::from_ascii("third.example.").unwrap()))
                }
                _ => RData::A(A::new(203, 0, 113, 33)),
            };
            Some(dns_response(
                req,
                ResponseCode::NoError,
                vec![Record::from_rdata(query.name.clone(), 60, data)],
            ))
        })
        .await;

        // Exact 1:4 exchange-to-lookup timeout ratio matching DEFAULT_EXCHANGE_TIMEOUT (2s)
        // and DEFAULT_LOOKUP_TIMEOUT (8s).
        let resolver = SocketTrustedResolver::from_parts(
            vec![silent1, silent2, healthy3],
            None,
            None,
            Duration::from_millis(35),
            Duration::from_millis(140),
        );

        let first = resolver.resolve(&name, AddressFamily::Ipv4).await.unwrap();
        assert_eq!(
            first.addresses,
            [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 33))]
        );
        assert_eq!(hits3.load(Ordering::Acquire), 1);

        assert_eq!(hits1.load(Ordering::Acquire), ATTEMPTS_PER_SERVER);
        assert_eq!(hits2.load(Ordering::Acquire), ATTEMPTS_PER_SERVER);
        let second = resolver.resolve(&name, AddressFamily::Ipv4).await.unwrap();
        assert_eq!(
            second.addresses,
            [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 33))]
        );
        assert_eq!(hits1.load(Ordering::Acquire), ATTEMPTS_PER_SERVER);
        assert_eq!(hits2.load(Ordering::Acquire), ATTEMPTS_PER_SERVER);
        assert_eq!(hits3.load(Ordering::Acquire), 2);

        // Start cold so the first CNAME itself has to fail over.
        let cold = SocketTrustedResolver::from_parts(
            vec![silent1, silent2, healthy3],
            None,
            None,
            Duration::from_millis(35),
            Duration::from_millis(140),
        );
        let alias = NormalizedName::parse("first.example").unwrap();
        let chained = cold.resolve(&alias, AddressFamily::Ipv4).await.unwrap();
        assert_eq!(chained.addresses, first.addresses);
        assert_eq!(hits1.load(Ordering::Acquire), 2 * ATTEMPTS_PER_SERVER);
        assert_eq!(hits2.load(Ordering::Acquire), 2 * ATTEMPTS_PER_SERVER);
        assert_eq!(hits3.load(Ordering::Acquire), 5);

        task1.abort();
        task2.abort();
        task3.abort();
    }
}
