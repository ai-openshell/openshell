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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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

/// Active NAT64 classification outcome for one IPv6 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Nat64Classification {
    /// Not inside any active NAT64 prefix (native IPv6).
    Native,
    /// Unambiguously translates to one IPv4 address under the active NAT64 prefixes.
    Translated(Ipv4Addr),
    /// Multiple active prefixes overlap and embed distinct IPv4 addresses, or
    /// discovery is unavailable and the address has no explicit configured coverage.
    /// Callers must fail closed and reject the destination.
    Ambiguous,
}

/// Active upstream RFC 7050 (`ipv4only.arpa`) discovery state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Nat64DiscoveryState {
    /// Active upstream was verified via `ipv4only.arpa` (empty means `NoData` or
    /// `NxDomain`, indicating no DNS64 synthesis on this upstream).
    Verified(Vec<Nat64Prefix>),
    /// Active upstream discovery could not complete; only explicitly configured
    /// prefixes provide trusted NAT64 coverage.
    Unavailable,
}

/// NAT64 classification state scoped to one active upstream or process defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Nat64Context {
    pub(crate) configured: Vec<Nat64Prefix>,
    pub(crate) discovery: Nat64DiscoveryState,
    /// Active or pre-transition discovered prefixes preserved while `discovery`
    /// is [`Nat64DiscoveryState::Unavailable`] so overlapping-prefix ambiguity
    /// continues to fail closed while unambiguous operator fallback works.
    pub(crate) guard_prefixes: Vec<Nat64Prefix>,
}

impl Nat64Context {
    /// Default process-wide classification context for non-socket resolvers and
    /// unit tests that do not perform per-upstream RFC 7050 discovery.
    pub(crate) fn from_process_defaults() -> Self {
        let (discovery, guard_prefixes) = match nat64::discovery_snapshot() {
            (nat64::DiscoveryState::Verified(prefixes), _) => {
                (Nat64DiscoveryState::Verified(prefixes), Vec::new())
            }
            (nat64::DiscoveryState::Unverified, guard) => (Nat64DiscoveryState::Unavailable, guard),
        };
        Self {
            configured: nat64::network_prefixes(),
            discovery,
            guard_prefixes,
        }
    }

    /// Classify `addr` under the configured and active discovered NAT64 prefixes.
    ///
    /// Returns [`Nat64Classification::Ambiguous`] when overlapping active
    /// prefixes extract different IPv4 addresses or when discovery failed and
    /// `addr` is not covered by an explicitly configured prefix (or disagrees
    /// with any active/pre-transition guard prefix).
    pub(crate) fn classify(&self, addr: Ipv6Addr) -> Nat64Classification {
        let mut embedded: Option<Ipv4Addr> = None;
        let check = |prefix: Nat64Prefix, embedded: &mut Option<Ipv4Addr>| -> bool {
            if let Some(v4) = prefix.embedded_ipv4(addr) {
                if let Some(prev) = *embedded {
                    if prev != v4 {
                        return false;
                    }
                } else {
                    *embedded = Some(v4);
                }
            }
            true
        };

        match &self.discovery {
            Nat64DiscoveryState::Verified(discovered) => {
                for &prefix in std::iter::once(&nat64::WELL_KNOWN_PREFIX)
                    .chain(self.configured.iter())
                    .chain(discovered.iter())
                {
                    if !check(prefix, &mut embedded) {
                        return Nat64Classification::Ambiguous;
                    }
                }
                embedded.map_or(Nat64Classification::Native, Nat64Classification::Translated)
            }
            Nat64DiscoveryState::Unavailable => {
                if !self
                    .configured
                    .iter()
                    .any(|prefix| prefix.net().contains(&addr))
                {
                    return Nat64Classification::Ambiguous;
                }
                for &prefix in std::iter::once(&nat64::WELL_KNOWN_PREFIX)
                    .chain(self.configured.iter())
                    .chain(self.guard_prefixes.iter())
                {
                    if !check(prefix, &mut embedded) {
                        return Nat64Classification::Ambiguous;
                    }
                }
                embedded.map_or(
                    Nat64Classification::Ambiguous,
                    Nat64Classification::Translated,
                )
            }
        }
    }
}

/// Active NAT64 classification context together with the upstream token that
/// produced it, so callers can reject connection pins if the active upstream or
/// NAT64 state changes before pinning completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveNat64Context {
    pub(crate) nat64: Nat64Context,
    pub(crate) upstream_token: Option<UpstreamToken>,
}

/// Identifies the active upstream and NAT64 epoch used to evaluate an answer
/// or connection-time mapping pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UpstreamToken {
    generation: u64,
    active_epoch: u64,
    active_server: Option<SocketAddr>,
}

#[cfg(test)]
impl UpstreamToken {
    pub(crate) fn for_test(
        generation: u64,
        active_epoch: u64,
        active_server: Option<SocketAddr>,
    ) -> Self {
        Self {
            generation,
            active_epoch,
            active_server,
        }
    }
}

/// Internal token anchored to a concrete answering upstream server and
/// monotonic probe sequence before committing NAT64 discovery results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AnsweringToken {
    generation: u64,
    active_epoch: u64,
    server: SocketAddr,
    probe_seq: u64,
}

impl AnsweringToken {
    fn into_upstream_token(self) -> UpstreamToken {
        UpstreamToken {
            generation: self.generation,
            active_epoch: self.active_epoch,
            active_server: Some(self.server),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrustedAnswer {
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) ttl: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedAnswer {
    pub(crate) answer: TrustedAnswer,
    pub(crate) nat64: Nat64Context,
    pub(crate) upstream_token: Option<UpstreamToken>,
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
    #[error("trusted DNS upstream changed during lookup")]
    UpstreamChanged,
}

pub(crate) trait TrustedResolver: Send + Sync {
    fn resolve(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
    ) -> impl Future<Output = Result<TrustedAnswer, ResolveError>> + Send;

    /// Resolve `name` within an optional end-to-end deadline, returning the
    /// NAT64 classification context active for the answering upstream.
    fn resolve_with_context(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
        _deadline: Option<tokio::time::Instant>,
    ) -> impl Future<Output = Result<ResolvedAnswer, ResolveError>> + Send {
        async move {
            let answer = self.resolve(name, family).await?;
            Ok(ResolvedAnswer {
                answer,
                nat64: Nat64Context::from_process_defaults(),
                upstream_token: None,
            })
        }
    }

    /// Re-verify and return the NAT64 classification context of the currently
    /// active upstream for live IPv6 mapping connection rechecks.
    fn active_nat64_context(&self) -> impl Future<Output = Nat64Context> + Send {
        async { Nat64Context::from_process_defaults() }
    }

    /// Re-verify and return the NAT64 classification context of the currently
    /// active upstream together with the upstream token that produced it so
    /// callers can reject pins if the active upstream or NAT64 state changes
    /// before pinning completes.
    fn active_nat64_context_with_token(
        &self,
    ) -> impl Future<Output = Result<ActiveNat64Context, ResolveError>> + Send {
        async {
            Ok(ActiveNat64Context {
                nat64: self.active_nat64_context().await,
                upstream_token: None,
            })
        }
    }

    /// Return whether `token` still matches the currently active upstream and
    /// generation before publishing a resolved IPv6 mapping.
    fn is_upstream_current(&self, _token: UpstreamToken) -> bool {
        true
    }

    /// End-to-end lookup timeout budget configured for this resolver.
    fn lookup_timeout(&self) -> Duration {
        DEFAULT_LOOKUP_TIMEOUT
    }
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
    active_epoch: u64,
    active_server: Option<SocketAddr>,
    next_probe_seq: u64,
    last_committed_probe_seq: u64,
    active_nat64: Option<ActiveNat64State>,
    transition_guard_prefixes: Vec<Nat64Prefix>,
}

struct ActiveNat64State {
    generation: u64,
    server: SocketAddr,
    discovery: Nat64DiscoveryState,
}

enum ProcessNat64Sync {
    Disabled,
    ProcessRegistry,
    #[cfg(test)]
    Local(std::sync::Arc<nat64::Nat64Registry>),
}

impl ProcessNat64Sync {
    fn replace_discovered(&self, prefixes: Vec<Nat64Prefix>) {
        match self {
            Self::Disabled => {}
            Self::ProcessRegistry => nat64::replace_discovered_prefixes(prefixes),
            #[cfg(test)]
            Self::Local(registry) => registry.replace_discovered_prefixes(prefixes),
        }
    }

    fn mark_unverified(&self) {
        match self {
            Self::Disabled => {}
            Self::ProcessRegistry => nat64::mark_discovery_unverified(),
            #[cfg(test)]
            Self::Local(registry) => registry.mark_discovery_unverified(),
        }
    }

    fn is_unverified(&self) -> bool {
        match self {
            Self::Disabled => true,
            Self::ProcessRegistry => {
                matches!(nat64::discovery_state(), nat64::DiscoveryState::Unverified)
            }
            #[cfg(test)]
            Self::Local(registry) => {
                matches!(
                    registry.discovery_state(),
                    nat64::DiscoveryState::Unverified
                )
            }
        }
    }

    fn network_prefixes(&self) -> Vec<Nat64Prefix> {
        match self {
            Self::Disabled | Self::ProcessRegistry => nat64::network_prefixes(),
            #[cfg(test)]
            Self::Local(registry) => registry.network_prefixes(),
        }
    }

    fn discovered_prefixes(&self) -> Vec<Nat64Prefix> {
        match self {
            Self::Disabled => Vec::new(),
            Self::ProcessRegistry => nat64::discovered_prefixes(),
            #[cfg(test)]
            Self::Local(registry) => registry.discovered_prefixes(),
        }
    }

    fn guard_prefixes(&self) -> Vec<Nat64Prefix> {
        match self {
            Self::Disabled => Vec::new(),
            Self::ProcessRegistry => match nat64::discovery_snapshot() {
                (nat64::DiscoveryState::Verified(prefixes), _) => prefixes,
                (nat64::DiscoveryState::Unverified, guard) => guard,
            },
            #[cfg(test)]
            Self::Local(registry) => match registry.discovery_snapshot() {
                (nat64::DiscoveryState::Verified(prefixes), _) => prefixes,
                (nat64::DiscoveryState::Unverified, guard) => guard,
            },
        }
    }
}

enum ExchangeOutcome {
    Response(Message),
    NxDomain,
}

#[derive(Debug, Clone, Copy)]
struct AttemptDeadline {
    deadline: tokio::time::Instant,
    caller_limited: bool,
}

#[derive(Debug)]
enum ExchangeError {
    CallerDeadline,
    Resolve(ResolveError),
}

impl ExchangeError {
    fn into_resolve_error(self) -> ResolveError {
        match self {
            Self::CallerDeadline => ResolveError::Timeout,
            Self::Resolve(error) => error,
        }
    }
}

enum ProbeOutcome {
    Verified {
        discovery: Nat64DiscoveryState,
        token: AnsweringToken,
    },
    Unavailable {
        error: ResolveError,
        token: AnsweringToken,
        guard_prefixes: Vec<Nat64Prefix>,
    },
}

enum ActiveProbeOutcome {
    Verified {
        discovery: Nat64DiscoveryState,
        token: UpstreamToken,
    },
    Unavailable {
        error: ResolveError,
        token: UpstreamToken,
        guard_prefixes: Vec<Nat64Prefix>,
    },
}

/// A DNS client backed by either a pinned upstream address or a host
/// `resolv.conf` file reloaded dynamically before queries.
pub(crate) struct SocketTrustedResolver {
    state: Mutex<ResolverState>,
    conf_source: Option<ResolvConfSource>,
    configured_nat64_prefixes: Vec<Nat64Prefix>,
    process_nat64: ProcessNat64Sync,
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
        let active_server = servers.first().copied();
        Self {
            state: Mutex::new(ResolverState {
                servers,
                fingerprint,
                generation: 1,
                active_epoch: 1,
                active_server,
                next_probe_seq: 0,
                last_committed_probe_seq: 0,
                active_nat64: None,
                transition_guard_prefixes: Vec::new(),
            }),
            conf_source,
            configured_nat64_prefixes: Vec::new(),
            process_nat64: ProcessNat64Sync::Disabled,
            exchange_timeout,
            lookup_timeout,
        }
    }

    /// Attach operator-configured NAT64 prefixes (`--nat64-prefix`) to preserve
    /// across upstream switches and honor when automatic discovery is unavailable.
    #[must_use]
    pub(crate) fn with_nat64_prefixes(mut self, prefixes: Vec<Nat64Prefix>) -> Self {
        self.configured_nat64_prefixes.clear();
        for prefix in prefixes {
            if !self.configured_nat64_prefixes.contains(&prefix) {
                self.configured_nat64_prefixes.push(prefix);
            }
        }
        self
    }

    /// Mirror this resolver's active discovered NAT64 prefixes into the
    /// process-wide `openshell_core::net::nat64` registry. Enabled for the
    /// production supervisor runtime; left off in isolated unit tests.
    #[must_use]
    pub(crate) fn with_process_nat64_sync(mut self, enabled: bool) -> Self {
        self.process_nat64 = if enabled {
            ProcessNat64Sync::ProcessRegistry
        } else {
            ProcessNat64Sync::Disabled
        };
        self
    }

    #[cfg(test)]
    #[must_use]
    fn with_local_nat64_registry(mut self, registry: std::sync::Arc<nat64::Nat64Registry>) -> Self {
        self.process_nat64 = ProcessNat64Sync::Local(registry);
        self
    }

    fn configured_prefixes(&self) -> Vec<Nat64Prefix> {
        let mut prefixes = self.configured_nat64_prefixes.clone();
        for prefix in self.process_nat64.network_prefixes() {
            if !prefixes.contains(&prefix) {
                prefixes.push(prefix);
            }
        }
        prefixes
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
                            if let Some(prefixes) =
                                self.verified_prefixes_for_current_generation(&state)
                            {
                                state.transition_guard_prefixes = prefixes;
                            }
                            let previous = std::mem::replace(&mut state.servers, fresh);
                            state.fingerprint = fingerprint;
                            state.generation = state.generation.saturating_add(1);
                            state.active_epoch = state.active_epoch.saturating_add(1);
                            state.active_server = state.servers.first().copied();
                            state.last_committed_probe_seq = state.next_probe_seq;
                            state.active_nat64 = None;
                            // Mark process-wide NAT64 classification unverified
                            // inside the guarded transition lock so registry
                            // consumers fail closed until a verified replacement
                            // is published.
                            self.process_nat64.mark_unverified();
                            change = Some((previous, state.servers.clone()));
                        } else if fingerprint != state.fingerprint {
                            // Even when the server IP stays the same (for example a local stub
                            // resolver across a VPN switch), a rewritten resolv.conf advances the
                            // generation so active NAT64 state is refreshed immediately.
                            if let Some(prefixes) =
                                self.verified_prefixes_for_current_generation(&state)
                            {
                                state.transition_guard_prefixes = prefixes;
                            }
                            state.fingerprint = fingerprint;
                            state.generation = state.generation.saturating_add(1);
                            state.active_epoch = state.active_epoch.saturating_add(1);
                            state.active_server = state.servers.first().copied();
                            state.last_committed_probe_seq = state.next_probe_seq;
                            state.active_nat64 = None;
                            self.process_nat64.mark_unverified();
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

    /// Snapshot the active epoch for `server` inside `expected_generation`
    /// before starting a wire exchange so a concurrent in-place NAT64 rotation
    /// cannot promote a pre-rotation reply onto the post-rotation epoch.
    fn snapshot_attempt_epoch(&self, server: SocketAddr, expected_generation: u64) -> Option<u64> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.generation == expected_generation && state.servers.contains(&server))
            .then_some(state.active_epoch)
    }

    /// Validate that `server` still belongs to `observed_generation` and issue
    /// a monotonic token anchored to the `observed_active_epoch` sampled before
    /// the wire exchange started.
    ///
    /// Ordinary DNS responses (such as `A` queries from another configured
    /// resolver) must not invalidate `active_nat64` or the process-wide NAT64
    /// registry; only genuine `resolv.conf` transitions or completed
    /// `ipv4only.arpa` probes transition NAT64 classification.
    fn confirm_answering_server(
        &self,
        server: SocketAddr,
        observed_generation: u64,
        observed_active_epoch: u64,
    ) -> Option<AnsweringToken> {
        let _ = self.current_servers_with_generation();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation != observed_generation || !state.servers.contains(&server) {
            return None;
        }
        state.next_probe_seq = state.next_probe_seq.saturating_add(1);
        Some(AnsweringToken {
            generation: state.generation,
            active_epoch: observed_active_epoch,
            server,
            probe_seq: state.next_probe_seq,
        })
    }

    fn begin_active_probe(&self) -> (u64, u64, u64, Option<SocketAddr>) {
        let _ = self.current_servers_with_generation();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.next_probe_seq = state.next_probe_seq.saturating_add(1);
        (
            state.generation,
            state.active_epoch,
            state.next_probe_seq,
            state.active_server,
        )
    }

    fn verified_prefixes_for_current_generation(
        &self,
        state: &ResolverState,
    ) -> Option<Vec<Nat64Prefix>> {
        if let Some(entry) = state.active_nat64.as_ref()
            && entry.generation == state.generation
            && let Nat64DiscoveryState::Verified(prefixes) = &entry.discovery
        {
            return Some(prefixes.clone());
        }
        // Before the first resolver-driven probe or any resolv.conf transition,
        // startup NAT64 setup may already have published verified prefixes into
        // the synced registry for generation 1.
        if state.generation == 1 && state.active_nat64.is_none() {
            let discovered = self.process_nat64.discovered_prefixes();
            if !discovered.is_empty() {
                return Some(discovered);
            }
        }
        None
    }

    fn guard_prefixes_locked(&self, state: &ResolverState) -> Vec<Nat64Prefix> {
        if let Some(prefixes) = self.verified_prefixes_for_current_generation(state) {
            return prefixes;
        }
        if !state.transition_guard_prefixes.is_empty() {
            return state.transition_guard_prefixes.clone();
        }
        self.process_nat64.guard_prefixes()
    }

    fn current_guard_prefixes(&self) -> Vec<Nat64Prefix> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.guard_prefixes_locked(&state)
    }

    fn verified_nat64_snapshot(&self) -> Option<(u64, u64, SocketAddr)> {
        let _ = self.current_servers_with_generation();
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let server = state.active_server?;
        let entry = state.active_nat64.as_ref()?;
        if entry.generation == state.generation
            && entry.server == server
            && matches!(entry.discovery, Nat64DiscoveryState::Verified(_))
        {
            Some((state.generation, state.active_epoch, server))
        } else {
            None
        }
    }

    fn commit_active_probe_unavailable(
        &self,
        observed_generation: u64,
        observed_active_epoch: u64,
        probe_seq: u64,
    ) -> Option<(UpstreamToken, Vec<Nat64Prefix>)> {
        let _ = self.current_servers_with_generation();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation != observed_generation
            || state.active_epoch != observed_active_epoch
            || probe_seq <= state.last_committed_probe_seq
        {
            return None;
        }
        // Preserve the last verified prefixes as transition guards before
        // invalidating process-wide discovery so overlapping-prefix ambiguity
        // stays denied while unambiguous operator-configured fallback works.
        if let Some(prefixes) = self.verified_prefixes_for_current_generation(&state) {
            state.transition_guard_prefixes = prefixes;
        }
        let state_changed = state.active_nat64.as_ref().map_or_else(
            || !self.process_nat64.is_unverified(),
            |entry| {
                entry.generation != state.generation
                    || entry.discovery != Nat64DiscoveryState::Unavailable
            },
        );
        if state_changed {
            state.active_epoch = state.active_epoch.saturating_add(1);
        }
        // Advance past every probe already in flight so an overlapping probe
        // that sampled pre-transition state on the wire cannot overwrite this commit.
        state.last_committed_probe_seq = state.next_probe_seq;
        let active_server = state.active_server;
        state.active_nat64 = active_server.map(|server| ActiveNat64State {
            generation: state.generation,
            server,
            discovery: Nat64DiscoveryState::Unavailable,
        });
        self.process_nat64.mark_unverified();
        let guard_prefixes = self.guard_prefixes_locked(&state);
        Some((
            UpstreamToken {
                generation: state.generation,
                active_epoch: state.active_epoch,
                active_server,
            },
            guard_prefixes,
        ))
    }

    fn commit_nat64_discovery(
        &self,
        token: AnsweringToken,
        discovery: Nat64DiscoveryState,
    ) -> Result<(AnsweringToken, Vec<Nat64Prefix>), ResolveError> {
        let _ = self.current_servers_with_generation();
        let (committed, guard_prefixes, emit_prefixes) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.generation != token.generation || !state.servers.contains(&token.server) {
                return Err(ResolveError::UpstreamChanged);
            }
            let is_unavailable = matches!(discovery, Nat64DiscoveryState::Unavailable);
            if token.probe_seq <= state.last_committed_probe_seq {
                // Another probe already committed after this probe started.
                // Never let an obsolete or overlapping probe overwrite
                // committed state, invalidate verified replacement state, or
                // restore retired prefixes. If the active server, generation,
                // and discovery state are identical (and for Unavailable, the
                // active_epoch also matches), concurrent lookups on the same
                // upstream can proceed without modifying state.
                if state.active_server == Some(token.server)
                    && (!is_unavailable || state.active_epoch == token.active_epoch)
                    && state.active_nat64.as_ref().is_some_and(|entry| {
                        entry.generation == token.generation
                            && entry.server == token.server
                            && entry.discovery == discovery
                    })
                {
                    let guard_prefixes = if is_unavailable {
                        self.guard_prefixes_locked(&state)
                    } else {
                        Vec::new()
                    };
                    return Ok((
                        AnsweringToken {
                            generation: state.generation,
                            active_epoch: state.active_epoch,
                            server: token.server,
                            probe_seq: token.probe_seq,
                        },
                        guard_prefixes,
                    ));
                }
                return Err(ResolveError::UpstreamChanged);
            }
            if state.active_epoch != token.active_epoch {
                // An in-place rotation, failover, or probe transition already
                // advanced the active epoch since this lookup sampled the
                // upstream. Never let a pre-transition lookup overwrite
                // committed state or invalidate verified replacement state;
                // only allow a matching Verified read to proceed without
                // mutating state.
                if !is_unavailable
                    && state.active_server == Some(token.server)
                    && state.active_nat64.as_ref().is_some_and(|entry| {
                        entry.generation == token.generation
                            && entry.server == token.server
                            && entry.discovery == discovery
                    })
                {
                    return Ok((
                        AnsweringToken {
                            generation: state.generation,
                            active_epoch: state.active_epoch,
                            server: token.server,
                            probe_seq: token.probe_seq,
                        },
                        Vec::new(),
                    ));
                }
                return Err(ResolveError::UpstreamChanged);
            }
            if is_unavailable
                && state.active_server != Some(token.server)
                && self
                    .verified_prefixes_for_current_generation(&state)
                    .is_some()
            {
                // A failed ipv4only.arpa probe against a non-active server in
                // the same generation must not replace the currently active
                // server or clear its verified NAT64 classification.
                return Err(ResolveError::UpstreamChanged);
            }
            // Preserve the last verified prefixes as transition guards before
            // marking discovery unverified so overlapping-prefix ambiguity
            // continues to fail closed while unambiguous operator fallback works.
            if is_unavailable
                && let Some(prefixes) = self.verified_prefixes_for_current_generation(&state)
            {
                state.transition_guard_prefixes = prefixes;
            }
            let previous_discovered =
                state
                    .active_nat64
                    .as_ref()
                    .and_then(|entry| match &entry.discovery {
                        Nat64DiscoveryState::Verified(prefixes) => Some(prefixes.clone()),
                        Nat64DiscoveryState::Unavailable => None,
                    });
            let state_changed = state.active_server != Some(token.server)
                || state.active_nat64.as_ref().is_none_or(|entry| {
                    entry.generation != token.generation
                        || entry.server != token.server
                        || entry.discovery != discovery
                });
            if state_changed {
                state.active_epoch = state.active_epoch.saturating_add(1);
            }
            state.active_server = Some(token.server);
            // Advance past every probe already in flight so a concurrent probe
            // with a higher sequence number that observed retired prefix state
            // on the wire cannot overwrite this commit.
            state.last_committed_probe_seq = state.next_probe_seq;
            let emit_prefixes = match &discovery {
                Nat64DiscoveryState::Verified(prefixes) => {
                    // Publish verified replacement inside the guarded lock so
                    // late discoveries cannot race past this transition.
                    state.transition_guard_prefixes.clear();
                    self.process_nat64.replace_discovered(prefixes.clone());
                    (!prefixes.is_empty() && previous_discovered.as_ref() != Some(prefixes))
                        .then(|| prefixes.clone())
                }
                Nat64DiscoveryState::Unavailable => {
                    self.process_nat64.mark_unverified();
                    None
                }
            };
            state.active_nat64 = Some(ActiveNat64State {
                generation: token.generation,
                server: token.server,
                discovery,
            });
            let guard_prefixes = if is_unavailable {
                self.guard_prefixes_locked(&state)
            } else {
                Vec::new()
            };
            let committed = AnsweringToken {
                generation: state.generation,
                active_epoch: state.active_epoch,
                server: token.server,
                probe_seq: token.probe_seq,
            };
            (committed, guard_prefixes, emit_prefixes)
        };
        if let Some(discovered) = emit_prefixes {
            let setup = super::Nat64Setup {
                configured: Vec::new(),
                discovered,
                discovery_error: None,
            };
            crate::telemetry::egress_emit!(setup.event());
        }
        Ok((committed, guard_prefixes))
    }

    fn compute_attempt_deadline(
        &self,
        own_deadline: tokio::time::Instant,
        caller_deadline: Option<tokio::time::Instant>,
        remaining_attempts: usize,
    ) -> Result<AttemptDeadline, ExchangeError> {
        let now = tokio::time::Instant::now();
        let effective_deadline = caller_deadline.map_or(own_deadline, |d| own_deadline.min(d));
        let Some(remaining) = effective_deadline
            .checked_duration_since(now)
            .filter(|remaining| !remaining.is_zero())
        else {
            return Err(if caller_deadline.is_some_and(|d| d <= now) {
                ExchangeError::CallerDeadline
            } else {
                ExchangeError::Resolve(ResolveError::Timeout)
            });
        };
        let divisor = u32::try_from(remaining_attempts.max(1)).unwrap_or(u32::MAX);
        let share = (remaining / divisor).max(Duration::from_nanos(1));
        let budget = self.exchange_timeout.min(share);
        let caller_limited = caller_deadline.is_some_and(|caller| {
            let own_remaining = own_deadline.saturating_duration_since(now);
            let own_share = (own_remaining / divisor).max(Duration::from_nanos(1));
            let own_budget = self.exchange_timeout.min(own_share);
            budget < own_budget || now.checked_add(budget).is_none_or(|d| d > caller)
        });
        Ok(AttemptDeadline {
            deadline: (now + budget).min(effective_deadline),
            caller_limited,
        })
    }

    async fn exchange(
        &self,
        name: Name,
        record_type: RecordType,
        preferred_server: Option<SocketAddr>,
        lookup_deadline: tokio::time::Instant,
    ) -> Result<(Message, AnsweringToken), ResolveError> {
        match self
            .exchange_raw(name, record_type, preferred_server, lookup_deadline)
            .await?
        {
            (ExchangeOutcome::Response(response), token) => Ok((response, token)),
            (ExchangeOutcome::NxDomain, _) => Err(ResolveError::NxDomain),
        }
    }

    async fn exchange_raw(
        &self,
        name: Name,
        record_type: RecordType,
        preferred_server: Option<SocketAddr>,
        lookup_deadline: tokio::time::Instant,
    ) -> Result<(ExchangeOutcome, AnsweringToken), ResolveError> {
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
            let attempt = self
                .compute_attempt_deadline(lookup_deadline, None, remaining_attempts)
                .map_err(ExchangeError::into_resolve_error)?;

            let server = servers[server_index];
            let Some(attempt_epoch) = self.snapshot_attempt_epoch(server, generation) else {
                last_failure = ResolveError::UpstreamChanged;
                let (fresh, fresh_generation) = self.current_servers_with_generation();
                generation = fresh_generation;
                base_servers = fresh.clone();
                servers = fresh;
                server_index = 0;
                attempt_on_server = 0;
                total_attempts += 1;
                continue;
            };
            attempt_on_server += 1;
            total_attempts += 1;

            match self.exchange_with(server, &query, attempt.deadline).await {
                Ok(response) => {
                    if let Some(token) =
                        self.confirm_answering_server(server, generation, attempt_epoch)
                    {
                        return Ok((ExchangeOutcome::Response(response), token));
                    }
                    last_failure = ResolveError::UpstreamChanged;
                    let (fresh, fresh_generation) = self.current_servers_with_generation();
                    generation = fresh_generation;
                    base_servers = fresh.clone();
                    servers = fresh;
                    server_index = 0;
                    attempt_on_server = 0;
                }
                Err(ResolveError::NxDomain) => {
                    if let Some(token) =
                        self.confirm_answering_server(server, generation, attempt_epoch)
                    {
                        return Ok((ExchangeOutcome::NxDomain, token));
                    }
                    last_failure = ResolveError::UpstreamChanged;
                    let (fresh, fresh_generation) = self.current_servers_with_generation();
                    generation = fresh_generation;
                    base_servers = fresh.clone();
                    servers = fresh;
                    server_index = 0;
                    attempt_on_server = 0;
                }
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

    async fn exchange_on_server_with_cause(
        &self,
        server: SocketAddr,
        name: Name,
        record_type: RecordType,
        own_deadline: tokio::time::Instant,
        caller_deadline: Option<tokio::time::Instant>,
    ) -> Result<Message, ExchangeError> {
        let query = Query::query(name, record_type);
        let mut last_failure = ExchangeError::Resolve(ResolveError::Timeout);

        for attempt_index in 0..ATTEMPTS_PER_SERVER {
            let remaining_attempts = ATTEMPTS_PER_SERVER - attempt_index;
            let attempt =
                self.compute_attempt_deadline(own_deadline, caller_deadline, remaining_attempts)?;

            match self.exchange_with(server, &query, attempt.deadline).await {
                Ok(response) => return Ok(response),
                Err(ResolveError::Timeout) => {
                    last_failure = if attempt.caller_limited {
                        ExchangeError::CallerDeadline
                    } else {
                        ExchangeError::Resolve(ResolveError::Timeout)
                    };
                }
                Err(error @ ResolveError::Io(_)) => {
                    last_failure = ExchangeError::Resolve(error);
                }
                Err(error) => return Err(ExchangeError::Resolve(error)),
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
        self.resolve_on_server_inner(server, name, family, Some(lookup_deadline), None)
            .await
            .map_err(ExchangeError::into_resolve_error)
    }

    async fn resolve_on_server_with_cause(
        &self,
        server: SocketAddr,
        name: &NormalizedName,
        family: AddressFamily,
        caller_deadline: tokio::time::Instant,
    ) -> Result<TrustedAnswer, ExchangeError> {
        self.resolve_on_server_inner(server, name, family, None, Some(caller_deadline))
            .await
    }

    async fn resolve_on_server_inner(
        &self,
        server: SocketAddr,
        name: &NormalizedName,
        family: AddressFamily,
        fixed_own_deadline: Option<tokio::time::Instant>,
        caller_deadline: Option<tokio::time::Instant>,
    ) -> Result<TrustedAnswer, ExchangeError> {
        let mut current = name.as_absolute_name();
        let mut visited = BTreeSet::new();
        let mut chain_ttl = u32::MAX;
        let mut cname_hops = 0;
        visited.insert(canonical_name(&current));

        for _ in 0..=MAX_CNAME_HOPS {
            let current_key = canonical_name(&current);
            let own_deadline = fixed_own_deadline
                .unwrap_or_else(|| tokio::time::Instant::now() + self.lookup_timeout);
            let response = self
                .exchange_on_server_with_cause(
                    server,
                    current.clone(),
                    family.record_type(),
                    own_deadline,
                    caller_deadline,
                )
                .await?;
            match advance_cname_chain(
                &response,
                family,
                current_key,
                &mut visited,
                &mut chain_ttl,
                &mut cname_hops,
            )
            .map_err(ExchangeError::Resolve)?
            {
                ChainStep::Answer(answer) => return Ok(answer),
                ChainStep::Follow(next) => current = next,
            }
        }

        Err(ExchangeError::Resolve(ResolveError::CnameLimit))
    }

    fn extract_discovered_prefixes(
        answer: &TrustedAnswer,
    ) -> Result<Vec<Nat64Prefix>, ResolveError> {
        let mut discovered = Vec::new();
        for address in &answer.addresses {
            if let IpAddr::V6(v6) = address
                && let Some(prefix) = Nat64Prefix::from_ipv4only_arpa_answer(*v6)
                && !discovered.contains(&prefix)
            {
                discovered.push(prefix);
            }
        }
        if discovered.is_empty() {
            return Err(ResolveError::Malformed);
        }
        Ok(discovered)
    }

    /// Re-verify the active NAT64 prefix used by `token.server` via RFC 7050
    /// (`ipv4only.arpa`) and commit it only if `token` is still current.
    async fn probe_nat64_on_server(
        &self,
        token: AnsweringToken,
        lookup_deadline: tokio::time::Instant,
    ) -> Result<ProbeOutcome, ResolveError> {
        let ipv4only = NormalizedName::parse("ipv4only.arpa").expect("static name is valid");
        match self
            .resolve_on_server_with_cause(
                token.server,
                &ipv4only,
                AddressFamily::Ipv6,
                lookup_deadline,
            )
            .await
        {
            Ok(answer) => match Self::extract_discovered_prefixes(&answer) {
                Ok(discovered) => {
                    let discovery = Nat64DiscoveryState::Verified(discovered);
                    let (committed, _) = self.commit_nat64_discovery(token, discovery.clone())?;
                    Ok(ProbeOutcome::Verified {
                        discovery,
                        token: committed,
                    })
                }
                Err(error) => {
                    tracing::warn!(
                        upstream = %token.server,
                        "NAT64 discovery returned AAAA records for ipv4only.arpa without a valid RFC 6052 prefix; restricting IPv6 to explicitly configured prefixes"
                    );
                    let (committed, guard_prefixes) =
                        self.commit_nat64_discovery(token, Nat64DiscoveryState::Unavailable)?;
                    Ok(ProbeOutcome::Unavailable {
                        error,
                        token: committed,
                        guard_prefixes,
                    })
                }
            },
            // RFC 7050: no AAAA for ipv4only.arpa means this resolver does not
            // synthesize DNS64 answers.
            Err(ExchangeError::Resolve(ResolveError::NoData | ResolveError::NxDomain)) => {
                let discovery = Nat64DiscoveryState::Verified(Vec::new());
                let (committed, _) = self.commit_nat64_discovery(token, discovery.clone())?;
                Ok(ProbeOutcome::Verified {
                    discovery,
                    token: committed,
                })
            }
            Err(ExchangeError::CallerDeadline) => {
                // Caller-deadline cutoff interrupted the failing ipv4only.arpa
                // exchange; fail this lookup closed without clearing verified
                // process-wide NAT64 classification.
                Err(ResolveError::Timeout)
            }
            Err(ExchangeError::Resolve(error)) => {
                tracing::warn!(
                    upstream = %token.server,
                    %error,
                    "NAT64 prefix discovery failed for selected upstream; restricting IPv6 to explicitly configured prefixes"
                );
                let (committed, guard_prefixes) =
                    self.commit_nat64_discovery(token, Nat64DiscoveryState::Unavailable)?;
                Ok(ProbeOutcome::Unavailable {
                    error,
                    token: committed,
                    guard_prefixes,
                })
            }
        }
    }

    /// Probe `ipv4only.arpa` against the currently active upstream (reloading
    /// `resolv.conf` and failing over if needed) for live-mapping connection
    /// rechecks.
    async fn probe_active_nat64(&self) -> Result<ActiveProbeOutcome, ResolveError> {
        let probe_deadline = tokio::time::Instant::now() + self.lookup_timeout;
        let ipv4only = NormalizedName::parse("ipv4only.arpa").expect("static name is valid");
        let (start_generation, start_active_epoch, start_probe_seq, active_server) =
            self.begin_active_probe();
        let (first_outcome, mut token) = match self
            .exchange_raw(
                ipv4only.as_absolute_name(),
                RecordType::AAAA,
                active_server,
                probe_deadline,
            )
            .await
        {
            Ok(result) => result,
            Err(ResolveError::UpstreamChanged) => {
                return Err(ResolveError::UpstreamChanged);
            }
            Err(error) => {
                let Some((committed, guard_prefixes)) = self.commit_active_probe_unavailable(
                    start_generation,
                    start_active_epoch,
                    start_probe_seq,
                ) else {
                    return Err(ResolveError::UpstreamChanged);
                };
                return Ok(ActiveProbeOutcome::Unavailable {
                    error,
                    token: committed,
                    guard_prefixes,
                });
            }
        };
        if token.generation != start_generation {
            return Err(ResolveError::UpstreamChanged);
        }
        // Anchor commit ordering and epoch to the snapshot taken before the
        // `ipv4only.arpa` wire probe started so a delayed older probe cannot
        // overwrite a newer probe or forge a post-rotation epoch on failure.
        token.active_epoch = start_active_epoch;
        token.probe_seq = start_probe_seq;

        let first_response = match first_outcome {
            ExchangeOutcome::NxDomain => {
                let discovery = Nat64DiscoveryState::Verified(Vec::new());
                let (committed, _) = self.commit_nat64_discovery(token, discovery.clone())?;
                return Ok(ActiveProbeOutcome::Verified {
                    discovery,
                    token: committed.into_upstream_token(),
                });
            }
            ExchangeOutcome::Response(response) => response,
        };

        let mut current = ipv4only.as_absolute_name();
        let mut visited = BTreeSet::new();
        let mut chain_ttl = u32::MAX;
        let mut cname_hops = 0;
        visited.insert(canonical_name(&current));

        let mut response = first_response;
        for hop in 0..=MAX_CNAME_HOPS {
            if hop > 0 {
                let hop_own_deadline = tokio::time::Instant::now() + self.lookup_timeout;
                response = match self
                    .exchange_on_server_with_cause(
                        token.server,
                        current.clone(),
                        RecordType::AAAA,
                        hop_own_deadline,
                        Some(probe_deadline),
                    )
                    .await
                {
                    Ok(response) => response,
                    Err(ExchangeError::Resolve(ResolveError::NxDomain)) => {
                        let discovery = Nat64DiscoveryState::Verified(Vec::new());
                        let (committed, _) =
                            self.commit_nat64_discovery(token, discovery.clone())?;
                        return Ok(ActiveProbeOutcome::Verified {
                            discovery,
                            token: committed.into_upstream_token(),
                        });
                    }
                    Err(ExchangeError::CallerDeadline) => {
                        return Err(ResolveError::Timeout);
                    }
                    Err(ExchangeError::Resolve(error)) => {
                        let (committed, guard_prefixes) =
                            self.commit_nat64_discovery(token, Nat64DiscoveryState::Unavailable)?;
                        return Ok(ActiveProbeOutcome::Unavailable {
                            error,
                            token: committed.into_upstream_token(),
                            guard_prefixes,
                        });
                    }
                };
            }
            let current_key = canonical_name(&current);
            match advance_cname_chain(
                &response,
                AddressFamily::Ipv6,
                current_key,
                &mut visited,
                &mut chain_ttl,
                &mut cname_hops,
            ) {
                Ok(ChainStep::Answer(answer)) => {
                    return match Self::extract_discovered_prefixes(&answer) {
                        Ok(discovered) => {
                            let discovery = Nat64DiscoveryState::Verified(discovered);
                            let (committed, _) =
                                self.commit_nat64_discovery(token, discovery.clone())?;
                            Ok(ActiveProbeOutcome::Verified {
                                discovery,
                                token: committed.into_upstream_token(),
                            })
                        }
                        Err(error) => {
                            let (committed, guard_prefixes) = self
                                .commit_nat64_discovery(token, Nat64DiscoveryState::Unavailable)?;
                            Ok(ActiveProbeOutcome::Unavailable {
                                error,
                                token: committed.into_upstream_token(),
                                guard_prefixes,
                            })
                        }
                    };
                }
                Ok(ChainStep::Follow(next)) => current = next,
                Err(ResolveError::NoData) => {
                    let discovery = Nat64DiscoveryState::Verified(Vec::new());
                    let (committed, _) = self.commit_nat64_discovery(token, discovery.clone())?;
                    return Ok(ActiveProbeOutcome::Verified {
                        discovery,
                        token: committed.into_upstream_token(),
                    });
                }
                Err(error) => {
                    let (committed, guard_prefixes) =
                        self.commit_nat64_discovery(token, Nat64DiscoveryState::Unavailable)?;
                    return Ok(ActiveProbeOutcome::Unavailable {
                        error,
                        token: committed.into_upstream_token(),
                        guard_prefixes,
                    });
                }
            }
        }

        let (committed, guard_prefixes) =
            self.commit_nat64_discovery(token, Nat64DiscoveryState::Unavailable)?;
        Ok(ActiveProbeOutcome::Unavailable {
            error: ResolveError::CnameLimit,
            token: committed.into_upstream_token(),
            guard_prefixes,
        })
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
        self.resolve_with_context(name, family, None)
            .await
            .map(|resolved| resolved.answer)
    }

    async fn resolve_with_context(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ResolvedAnswer, ResolveError> {
        let lookup_deadline =
            deadline.unwrap_or_else(|| tokio::time::Instant::now() + self.lookup_timeout);
        if tokio::time::Instant::now() >= lookup_deadline {
            return Err(ResolveError::Timeout);
        }
        let verify_nat64 = family == AddressFamily::Ipv6 && name.as_str() != "ipv4only.arpa";
        let pre_verified = verify_nat64
            .then(|| self.verified_nat64_snapshot())
            .flatten();
        let mut current = name.as_absolute_name();
        let mut visited = BTreeSet::new();
        let mut chain_ttl = u32::MAX;
        let mut cname_hops = 0;
        let mut preferred_server = None;
        visited.insert(canonical_name(&current));

        for _ in 0..=MAX_CNAME_HOPS {
            let current_key = canonical_name(&current);
            let (response, token) = self
                .exchange(
                    current.clone(),
                    family.record_type(),
                    preferred_server,
                    lookup_deadline,
                )
                .await?;
            preferred_server = Some(token.server);
            match advance_cname_chain(
                &response,
                family,
                current_key,
                &mut visited,
                &mut chain_ttl,
                &mut cname_hops,
            )? {
                ChainStep::Answer(answer) => {
                    if verify_nat64 {
                        let configured = self.configured_prefixes();
                        match self.probe_nat64_on_server(token, lookup_deadline).await? {
                            ProbeOutcome::Verified {
                                discovery,
                                token: committed,
                            } => {
                                if pre_verified
                                    == Some((
                                        committed.generation,
                                        committed.active_epoch,
                                        committed.server,
                                    ))
                                {
                                    return Ok(ResolvedAnswer {
                                        answer,
                                        nat64: Nat64Context {
                                            configured,
                                            discovery,
                                            guard_prefixes: Vec::new(),
                                        },
                                        upstream_token: Some(committed.into_upstream_token()),
                                    });
                                }
                                // The verified NAT64 state changed (or was not yet established)
                                // before the probe ran, so `answer` could have been synthesized
                                // under a retired prefix. Re-resolve `name` once on the verified
                                // upstream and confirm the NAT64 state stays unchanged across it.
                                let re_answer = self
                                    .resolve_on_server(
                                        committed.server,
                                        name,
                                        AddressFamily::Ipv6,
                                        lookup_deadline,
                                    )
                                    .await?;
                                let recheck_token = self
                                    .confirm_answering_server(
                                        committed.server,
                                        committed.generation,
                                        committed.active_epoch,
                                    )
                                    .ok_or(ResolveError::UpstreamChanged)?;
                                match self
                                    .probe_nat64_on_server(recheck_token, lookup_deadline)
                                    .await?
                                {
                                    ProbeOutcome::Verified {
                                        discovery: re_discovery,
                                        token: re_committed,
                                    } => {
                                        if (
                                            re_committed.generation,
                                            re_committed.active_epoch,
                                            re_committed.server,
                                        ) != (
                                            committed.generation,
                                            committed.active_epoch,
                                            committed.server,
                                        ) {
                                            return Err(ResolveError::UpstreamChanged);
                                        }
                                        return Ok(ResolvedAnswer {
                                            answer: re_answer,
                                            nat64: Nat64Context {
                                                configured,
                                                discovery: re_discovery,
                                                guard_prefixes: Vec::new(),
                                            },
                                            upstream_token: Some(
                                                re_committed.into_upstream_token(),
                                            ),
                                        });
                                    }
                                    ProbeOutcome::Unavailable { error, .. } => {
                                        // Never fall back to configured-only prefixes when
                                        // confirmation fails after an earlier verified probe,
                                        // because doing so could discard denials established
                                        // under the verified context or accept an unconfirmed
                                        // post-rotation answer.
                                        return Err(error);
                                    }
                                }
                            }
                            ProbeOutcome::Unavailable {
                                error,
                                token,
                                guard_prefixes,
                            } => {
                                return retain_configured_nat64_answer(
                                    answer,
                                    configured,
                                    guard_prefixes,
                                    error,
                                    token.into_upstream_token(),
                                );
                            }
                        }
                    }
                    return Ok(ResolvedAnswer {
                        answer,
                        nat64: Nat64Context {
                            configured: self.configured_prefixes(),
                            discovery: Nat64DiscoveryState::Verified(Vec::new()),
                            guard_prefixes: Vec::new(),
                        },
                        upstream_token: Some(token.into_upstream_token()),
                    });
                }
                ChainStep::Follow(next) => current = next,
            }
        }

        Err(ResolveError::CnameLimit)
    }

    async fn active_nat64_context(&self) -> Nat64Context {
        match self.active_nat64_context_with_token().await {
            Ok(active) => active.nat64,
            Err(_) => Nat64Context {
                configured: self.configured_prefixes(),
                discovery: Nat64DiscoveryState::Unavailable,
                guard_prefixes: self.current_guard_prefixes(),
            },
        }
    }

    async fn active_nat64_context_with_token(&self) -> Result<ActiveNat64Context, ResolveError> {
        const MAX_PROBE_ATTEMPTS: usize = 3;

        let mut last_error = ResolveError::UpstreamChanged;
        for attempt in 0..MAX_PROBE_ATTEMPTS {
            // Give each retry after an upstream or epoch transition a fresh
            // probe deadline so an obsolete timeout probe never retries with an
            // already-expired deadline against a verified replacement's epoch.
            match self.probe_active_nat64().await {
                Ok(ActiveProbeOutcome::Verified { discovery, token }) => {
                    return Ok(ActiveNat64Context {
                        nat64: Nat64Context {
                            configured: self.configured_prefixes(),
                            discovery,
                            guard_prefixes: Vec::new(),
                        },
                        upstream_token: Some(token),
                    });
                }
                Ok(ActiveProbeOutcome::Unavailable {
                    error,
                    token,
                    guard_prefixes,
                }) => {
                    tracing::warn!(
                        %error,
                        "active NAT64 verification failed during live-mapping recheck; restricting IPv6 to explicitly configured prefixes"
                    );
                    return Ok(ActiveNat64Context {
                        nat64: Nat64Context {
                            configured: self.configured_prefixes(),
                            discovery: Nat64DiscoveryState::Unavailable,
                            guard_prefixes,
                        },
                        upstream_token: Some(token),
                    });
                }
                Err(ResolveError::UpstreamChanged) if attempt + 1 < MAX_PROBE_ATTEMPTS => {
                    last_error = ResolveError::UpstreamChanged;
                }
                Err(error) => {
                    last_error = error;
                    break;
                }
            }
        }
        tracing::warn!(
            error = %last_error,
            "active NAT64 verification did not settle on a current upstream during live-mapping recheck"
        );
        Err(last_error)
    }

    fn is_upstream_current(&self, token: UpstreamToken) -> bool {
        let _ = self.current_servers_with_generation();
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.generation == token.generation
            && state.active_epoch == token.active_epoch
            && state.active_server == token.active_server
    }

    fn lookup_timeout(&self) -> Duration {
        self.lookup_timeout
    }
}

fn retain_configured_nat64_answer(
    mut answer: TrustedAnswer,
    configured: Vec<Nat64Prefix>,
    guard_prefixes: Vec<Nat64Prefix>,
    error: ResolveError,
    token: UpstreamToken,
) -> Result<ResolvedAnswer, ResolveError> {
    answer.addresses.retain(|ip| match ip {
        IpAddr::V6(v6) => configured.iter().any(|prefix| prefix.net().contains(v6)),
        IpAddr::V4(_) => false,
    });
    if answer.addresses.is_empty() {
        return Err(error);
    }
    Ok(ResolvedAnswer {
        answer,
        nat64: Nat64Context {
            configured,
            discovery: Nat64DiscoveryState::Unavailable,
            guard_prefixes,
        },
        upstream_token: Some(token),
    })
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
            SocketTrustedResolver::with_servers_and_timeout(servers, Duration::from_millis(40));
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
            let attempt = resolver
                .compute_attempt_deadline(lookup_deadline, None, remaining_attempts)
                .expect("every planned attempt must receive positive budget");
            assert!(!attempt.caller_limited);
            let slice = attempt.deadline.duration_since(tokio::time::Instant::now());
            assert!(slice <= DEFAULT_EXCHANGE_TIMEOUT);
            assert!(
                slice >= Duration::from_secs(1),
                "remaining_attempts={remaining_attempts} got unexpectedly tiny slice {slice:?}"
            );
            assert!(attempt.deadline <= lookup_deadline);
            tokio::time::advance(slice).await;
        }

        assert_eq!(started.elapsed(), DEFAULT_LOOKUP_TIMEOUT);
        assert!(matches!(
            resolver.compute_attempt_deadline(lookup_deadline, None, 1),
            Err(ExchangeError::Resolve(ResolveError::Timeout))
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
            Duration::from_millis(180),
            Duration::from_millis(720),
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
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "CNAME reuse took too long: {:?}",
            started.elapsed()
        );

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
            stall_start.elapsed() < Duration::from_millis(1200),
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

    fn embed_ipv4_under_96(prefix: Nat64Prefix, ipv4: Ipv4Addr) -> Ipv6Addr {
        embed_ipv4_under_prefix(prefix, ipv4)
    }

    fn embed_ipv4_under_prefix(prefix: Nat64Prefix, ipv4: Ipv4Addr) -> Ipv6Addr {
        let mut octets = prefix.net().network().octets();
        let v4 = ipv4.octets();
        match prefix.net().prefix_len() {
            32 => octets[4..8].copy_from_slice(&v4),
            40 => {
                octets[5..8].copy_from_slice(&v4[0..3]);
                octets[9] = v4[3];
            }
            48 => {
                octets[6..8].copy_from_slice(&v4[0..2]);
                octets[9..11].copy_from_slice(&v4[2..4]);
            }
            56 => {
                octets[7] = v4[0];
                octets[9..12].copy_from_slice(&v4[1..4]);
            }
            64 => octets[9..13].copy_from_slice(&v4),
            _ => octets[12..16].copy_from_slice(&v4),
        }
        Ipv6Addr::from(octets)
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
                            let synth =
                                embed_ipv4_under_96(nat64_prefix, Ipv4Addr::new(192, 0, 0, 170));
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
                            Some(Ipv4Addr::new(10, 0, 0, 5))
                        }
                        "metadata.example" => Some(Ipv4Addr::new(169, 254, 169, 254)),
                        "public.wild.example" => Some(Ipv4Addr::new(104, 16, 132, 229)),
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
            let v6: Ipv6Addr = probe.parse().unwrap();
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
        // Scoped runtime discovery must not leak into the append-only global registry.
        assert_eq!(
            nat64::embedded_ipv4("3fff:6410:1::a00:5".parse().unwrap()),
            None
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
        assert!(state_a.lock().unwrap().ipv4only_queries >= 1);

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
            None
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
        assert!(state_b.lock().unwrap().ipv4only_queries >= 1);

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
            None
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
        assert!(state_c.lock().unwrap().ipv4only_queries >= 1);

        // 4. Reload back to server A after its NAT64 prefix rotated to prefix_a2.
        let queries_before_reload = state_a.lock().unwrap().ipv4only_queries;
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
        assert!(state_a.lock().unwrap().ipv4only_queries > queries_before_reload);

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
        let queries_before_rewrite = state.lock().unwrap().ipv4only_queries;
        assert_eq!(queries_before_rewrite, 2);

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
            None
        );
        assert_eq!(
            state.lock().unwrap().ipv4only_queries,
            queries_before_rewrite + 2
        );

        task.abort();
    }

    #[tokio::test]
    async fn dns64_overlapping_prefixes_retire_on_switch_back_and_discard_late_discovery() {
        use crate::policy_dns::{MappingLookupError, PolicyDnsError};
        use crate::proxy::destination::{AddressAuthorization, DestinationValidationPlan};
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;
        use tokio::sync::Notify;

        // Server A uses /32 (3fff:6420::/32). Server B uses an overlapping nested
        // /96 (3fff:6420:a00:500::/96). For X = 3fff:6420:a00:500::6810:84e5:
        //   - under A (/32): embeds 10.0.5.0 (RFC 1918 private -> DENIED on wildcard)
        //   - under B (/96): embeds 104.16.132.229 (public -> ALLOWED on wildcard)
        let overlap_addr: Ipv6Addr = "3fff:6420:a00:500::6810:84e5".parse().unwrap();
        let public_a_addr: Ipv6Addr = "3fff:6420:6810:84e5::".parse().unwrap();
        let ipv4only_a: Ipv6Addr = "3fff:6420:c000:aa::".parse().unwrap();
        let ipv4only_b: Ipv6Addr = "3fff:6420:a00:500::c000:aa".parse().unwrap();

        let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = udp_a.local_addr().unwrap();
        let task_a = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_a.recv_from(&mut wire).await {
                let request = Message::from_vec(&wire[..length]).unwrap();
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if query.query_type == RecordType::AAAA {
                    let answer = match name.as_str() {
                        "ipv4only.arpa" => Some(ipv4only_a),
                        "overlap.wild.example" | "overlap2.wild.example" => Some(overlap_addr),
                        "public.wild.example" => Some(public_a_addr),
                        _ => None,
                    };
                    if let Some(ip) = answer {
                        response.add_answer(Record::from_rdata(
                            query.name.clone(),
                            30,
                            RData::AAAA(AAAA(ip)),
                        ));
                    }
                }
                let _ = udp_a.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        let gate_active = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let discovery_entered = Arc::new(Notify::new());
        let discovery_release = Arc::new(Notify::new());
        let gate_active_task = Arc::clone(&gate_active);
        let discovery_entered_task = Arc::clone(&discovery_entered);
        let discovery_release_task = Arc::clone(&discovery_release);

        let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = udp_b.local_addr().unwrap();
        let task_b = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_b.recv_from(&mut wire).await {
                let request = Message::from_vec(&wire[..length]).unwrap();
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if name == "ipv4only.arpa" && query.query_type == RecordType::AAAA {
                    response.add_answer(Record::from_rdata(
                        query.name.clone(),
                        30,
                        RData::AAAA(AAAA(ipv4only_b)),
                    ));
                    let payload = response.to_vec().unwrap();
                    if gate_active_task.load(std::sync::atomic::Ordering::Acquire) {
                        discovery_entered_task.notify_one();
                        discovery_release_task.notified().await;
                    }
                    let _ = udp_b.send_to(&payload, peer).await;
                    continue;
                }
                if query.query_type == RecordType::AAAA {
                    let answer = match name.as_str() {
                        "overlap.wild.example"
                        | "inflight.wild.example"
                        | "recheck.wild.example" => Some(overlap_addr),
                        _ => None,
                    };
                    if let Some(ip) = answer {
                        response.add_answer(Record::from_rdata(
                            query.name.clone(),
                            30,
                            RData::AAAA(AAAA(ip)),
                        ));
                    }
                }
                let _ = udp_b.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        std::fs::write(&path, format!("nameserver {addr_a}\n")).unwrap();

        let resolver = SocketTrustedResolver::from_resolv_conf_with_socket_addrs_and_timeouts(
            &path,
            Duration::from_millis(200),
            Duration::from_secs(2),
        )
        .unwrap();
        let service = Arc::new(dns64_policy_service(resolver));
        let wildcard_plan = DestinationValidationPlan {
            address_authorization: AddressAuthorization::DefaultPublicOnly,
        };
        let now = std::time::Instant::now();

        // 1. Start on A (/32): overlap_addr embeds 10.0.5.0 -> rejected.
        assert!(matches!(
            service
                .answer_query("overlap.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        service
            .answer_query("public.wild.example", AddressFamily::Ipv6, now)
            .await
            .expect("public destination under /32 must be permitted");

        // 2. Switch away to B (/96): overlap_addr now embeds 104.16.132.229 -> live mapping published.
        std::fs::write(&path, format!("nameserver {addr_b}\n")).unwrap();
        let live_b = service
            .answer_query("overlap.wild.example", AddressFamily::Ipv6, now)
            .await
            .expect("overlap_addr is public under active /96");
        let pinned_on_b = service
            .lookup_for_pin(live_b.address, 443)
            .await
            .expect("live mapping lookup on B must succeed")
            .pinned_plan(&wildcard_plan)
            .expect("live mapping must pass connection recheck while B (/96) is active");
        assert_eq!(
            pinned_on_b.address_authorization,
            AddressAuthorization::PinnedResolved(vec![IpAddr::V6(overlap_addr)])
        );

        // 3. Start an in-flight lookup on B whose ipv4only.arpa discovery is paused.
        gate_active.store(true, std::sync::atomic::Ordering::Release);
        let inflight_service = Arc::clone(&service);
        let inflight = tokio::spawn(async move {
            inflight_service
                .answer_query("inflight.wild.example", AddressFamily::Ipv6, now)
                .await
        });
        discovery_entered.notified().await;

        // 4. Switch BACK to A (/32) while B's discovery is still in flight, then
        // let A serve a query so A's /32 is active.
        std::fs::write(&path, format!("nameserver {addr_a}\n")).unwrap();
        service
            .answer_query("public.wild.example", AddressFamily::Ipv6, now)
            .await
            .expect("A (/32) must serve public queries immediately after switch-back");

        // 5. Release B's late /96 discovery after switching back to A: it must be
        // discarded and must not publish a mapping or poison A's /32 classification.
        discovery_release.notify_one();
        let inflight_result = inflight.await.unwrap();
        assert!(
            matches!(
                inflight_result,
                Err(PolicyDnsError::Resolver(ResolveError::UpstreamChanged))
            ),
            "late discovery from retired upstream must fail closed: {inflight_result:?}"
        );

        // 6. Verify BOTH mapping publication AND live-mapping connection rechecks
        // reject overlap_addr under active A (/32).
        assert!(matches!(
            service
                .answer_query("overlap2.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        let recheck_after_switch_back = service
            .lookup_for_pin(live_b.address, 443)
            .await
            .expect("live mapping still exists until TTL expiry")
            .pinned_plan(&wildcard_plan);
        assert_eq!(
            recheck_after_switch_back,
            Err(MappingLookupError::InvalidMapping),
            "live mapping published under retired /96 must be rejected under active /32"
        );

        // 7. Also verify live-mapping recheck detects a switch back to A even with
        // ZERO intervening DNS queries before lookup_for_pin.
        gate_active.store(false, std::sync::atomic::Ordering::Release);
        std::fs::write(&path, format!("nameserver {addr_b}\n")).unwrap();
        let live_b2 = service
            .answer_query("recheck.wild.example", AddressFamily::Ipv6, now)
            .await
            .expect("fresh mapping on B (/96) must succeed");
        std::fs::write(&path, format!("nameserver {addr_a}\n")).unwrap();
        let direct_recheck = service
            .lookup_for_pin(live_b2.address, 443)
            .await
            .expect("live mapping still exists")
            .pinned_plan(&wildcard_plan);
        assert_eq!(
            direct_recheck,
            Err(MappingLookupError::InvalidMapping),
            "live mapping recheck must refresh active NAT64 state directly on switch-back"
        );

        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn dns64_ambiguous_overlapping_active_prefixes_deny_destination() {
        use crate::policy_dns::PolicyDnsError;
        use hickory_proto::rr::rdata::AAAA;

        let overlap_addr: Ipv6Addr = "3fff:6421:a00:500::6810:84e5".parse().unwrap();
        let unambiguous_public: Ipv6Addr = "3fff:6421:6810:84e5::".parse().unwrap();
        let ipv4only_96: Ipv6Addr = "3fff:6421:a00:500::c000:aa".parse().unwrap();

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp.recv_from(&mut wire).await {
                let request = Message::from_vec(&wire[..length]).unwrap();
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if query.query_type == RecordType::AAAA {
                    let answer = match name.as_str() {
                        "ipv4only.arpa" => Some(ipv4only_96),
                        "overlap.wild.example" => Some(overlap_addr),
                        "public.wild.example" => Some(unambiguous_public),
                        _ => None,
                    };
                    if let Some(ip) = answer {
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

        // Operator configured broad /32 while the active upstream discovers overlapping /96.
        // overlap_addr embeds 10.0.5.0 under /32 and 104.16.132.229 under /96 -> ambiguous -> deny.
        let resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![addr],
            Duration::from_millis(100),
            Duration::from_millis(500),
        )
        .with_nat64_prefixes(vec!["3fff:6421::/32".parse().unwrap()]);
        let service = dns64_policy_service(resolver);
        let now = std::time::Instant::now();

        assert!(matches!(
            service
                .answer_query("overlap.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        service
            .answer_query("public.wild.example", AddressFamily::Ipv6, now)
            .await
            .expect("unambiguous public destination outside the overlap must be permitted");

        task.abort();
    }

    #[tokio::test]
    async fn dns64_same_address_rotation_updates_without_resolv_conf_change() {
        use crate::policy_dns::{MappingLookupError, PolicyDnsError};
        use crate::proxy::destination::{AddressAuthorization, DestinationValidationPlan};
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;

        // Single pinned upstream (no resolv.conf) rotates from /96 to overlapping /32
        // behind the same IP address (simulating a local stub resolver or pinned server).
        let overlap_addr: Ipv6Addr = "3fff:6422:a00:500::6810:84e5".parse().unwrap();
        let ipv4only_96: Ipv6Addr = "3fff:6422:a00:500::c000:aa".parse().unwrap();
        let ipv4only_32: Ipv6Addr = "3fff:6422:c000:aa::".parse().unwrap();

        let current_ipv4only = Arc::new(Mutex::new(ipv4only_96));
        let task_ipv4only = Arc::clone(&current_ipv4only);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp.recv_from(&mut wire).await {
                let request = Message::from_vec(&wire[..length]).unwrap();
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if query.query_type == RecordType::AAAA {
                    let answer = match name.as_str() {
                        "ipv4only.arpa" => Some(*task_ipv4only.lock().unwrap()),
                        "overlap.wild.example" | "overlap2.wild.example" => Some(overlap_addr),
                        _ => None,
                    };
                    if let Some(ip) = answer {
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

        let resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![addr],
            Duration::from_millis(100),
            Duration::from_millis(500),
        );
        let service = dns64_policy_service(resolver);
        let wildcard_plan = DestinationValidationPlan {
            address_authorization: AddressAuthorization::DefaultPublicOnly,
        };
        let now = std::time::Instant::now();

        // Initially /96 is active -> overlap_addr embeds 104.16.132.229 (allowed).
        let live = service
            .answer_query("overlap.wild.example", AddressFamily::Ipv6, now)
            .await
            .expect("overlap_addr is public under /96");

        // Upstream rotates in-place to /32 without any resolv.conf edit.
        *current_ipv4only.lock().unwrap() = ipv4only_32;

        // Both a new lookup AND rechecking the live mapping must reject overlap_addr as 10.0.5.0.
        assert!(matches!(
            service
                .answer_query("overlap2.wild.example", AddressFamily::Ipv6, now)
                .await,
            Err(PolicyDnsError::NoValidAddress)
        ));
        let recheck = service
            .lookup_for_pin(live.address, 443)
            .await
            .expect("live mapping still exists")
            .pinned_plan(&wildcard_plan);
        assert_eq!(recheck, Err(MappingLookupError::InvalidMapping));

        task.abort();
    }

    const PROCESS_NAT64_EXPLICIT_PROXY_CHILD: &str = "__OPENSHELL_NAT64_EXPLICIT_PROXY_CHILD";

    #[test]
    fn benign_a_response_from_secondary_resolver_preserves_explicit_proxy_nat64_and_genuine_transitions_fail_closed()
     {
        let exe = std::env::current_exe().expect("current_exe");
        let output = std::process::Command::new(exe)
            .env(PROCESS_NAT64_EXPLICIT_PROXY_CHILD, "1")
            .arg("--exact")
            .arg("policy_dns::resolver::tests::process_nat64_explicit_proxy_child")
            .arg("--test-threads=1")
            .output()
            .expect("spawn child test process");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "isolated process-NAT64 child failed (exit {}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
    }

    #[tokio::test]
    async fn process_nat64_explicit_proxy_child() {
        use hickory_proto::rr::rdata::{A, AAAA};
        use std::sync::Arc;
        use std::sync::atomic::AtomicU32;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn send_connect_status(proxy_addr: SocketAddr, target_ip: Ipv6Addr) -> String {
            let mut stream = connect_tcp_nodelay_best_effort(proxy_addr)
                .await
                .expect("connect to local explicit proxy");
            let req =
                format!("CONNECT [{target_ip}]:443 HTTP/1.1\r\nHost: [{target_ip}]:443\r\n\r\n");
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = [0_u8; 512];
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
                .await
                .expect("proxy response within timeout")
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        }

        if std::env::var(PROCESS_NAT64_EXPLICIT_PROXY_CHILD).is_err() {
            return;
        }

        let configured_prefix: Nat64Prefix = "3fff:6430:0::/96".parse().unwrap();
        let configured_overlap: Nat64Prefix = "3fff:6439:a00:5::/96".parse().unwrap();
        let discovered_overlap_broad: Nat64Prefix = "3fff:6439::/32".parse().unwrap();
        let prefix_a: Nat64Prefix = "3fff:6430:1::/96".parse().unwrap();
        let prefix_c: Nat64Prefix = "3fff:6430:2::/96".parse().unwrap();
        let v6_private = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(10, 0, 0, 5));
        let v6_metadata = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(169, 254, 169, 254));
        let v6_loopback = embed_ipv4_under_96(prefix_a, Ipv4Addr::LOCALHOST);
        let v6_configured_private =
            embed_ipv4_under_96(configured_prefix, Ipv4Addr::new(10, 0, 0, 5));
        let v6_configured_public =
            embed_ipv4_under_96(configured_prefix, Ipv4Addr::new(104, 16, 132, 229));
        // Under discovered_overlap_broad (/32) this embeds 10.0.0.5 (private);
        // under configured_overlap (/96) it embeds 104.16.132.229 (public).
        let v6_ambiguous_overlap: Ipv6Addr = "3fff:6439:a00:5::6810:84e5".parse().unwrap();
        let v6_native_public: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();

        nat64::register_network_prefix(configured_prefix);
        nat64::register_network_prefix(configured_overlap);

        // Server A serves prefix_a for ipv4only.arpa and AAAA, but returns SERVFAIL
        // for benign A queries so the resolver fails over to Server B for that A lookup.
        let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = udp_a.local_addr().unwrap();
        let task_a = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_a.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if name == "ipv4only.arpa" && query.query_type == RecordType::AAAA {
                    let synth = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(192, 0, 0, 170));
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::AAAA(AAAA(synth)),
                    ));
                } else if query.query_type == RecordType::AAAA {
                    let synth = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(104, 16, 132, 229));
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::AAAA(AAAA(synth)),
                    ));
                } else {
                    // Stay silent on A queries so the resolver fails over to Server B.
                    continue;
                }
                let _ = udp_a.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        // Server B answers benign A queries without serving NAT64.
        let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = udp_b.local_addr().unwrap();
        let task_b = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_b.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if query.query_type == RecordType::A {
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::A(A(Ipv4Addr::new(198, 51, 100, 7))),
                    ));
                } else {
                    response.metadata.response_code = ResponseCode::ServFail;
                }
                let _ = udp_b.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        // Server C starts failing ipv4only.arpa, then recovers with verified prefix_c.
        let (addr_c, state_c, task_c) = spawn_scripted_dns64_server(&prefix_c.to_string()).await;
        state_c.lock().unwrap().ipv4only_mode = Ipv4OnlyMode::ServFail;

        // Server D serves overlapping broad /32 prefix, then fails connection-time probes.
        let (addr_d, state_d, task_d) =
            spawn_scripted_dns64_server(&discovered_overlap_broad.to_string()).await;
        // Server E always fails discovery to test genuine transition with overlap guard.
        let (addr_e, state_e, task_e) = spawn_scripted_dns64_server("3fff:643a:1::/96").await;
        state_e.lock().unwrap().ipv4only_mode = Ipv4OnlyMode::ServFail;

        let dir = tempfile::tempdir().unwrap();
        let resolv_path = dir.path().join("resolv.conf");
        std::fs::write(
            &resolv_path,
            format!("nameserver {addr_a}\nnameserver {addr_b}\n"),
        )
        .unwrap();

        let resolver = SocketTrustedResolver::from_resolv_conf_with_socket_addrs_and_timeouts(
            &resolv_path,
            Duration::from_millis(80),
            Duration::from_millis(500),
        )
        .unwrap()
        .with_nat64_prefixes(vec![configured_prefix, configured_overlap])
        .with_process_nat64_sync(true);

        // Start a real explicit ProxyHandle on loopback (no external dials).
        let proxy_policy_yaml = format!(
            r#"
network_policies:
  explicit_nat64_test:
    name: explicit_nat64_test
    endpoints:
      - {{ host: "{v6_loopback}", port: 443, allowed_ips: ["{prefix_a}"] }}
      - {{ host: "{v6_metadata}", port: 443, allowed_ips: ["{prefix_a}"] }}
      - {{ host: "{v6_ambiguous_overlap}", port: 443, allowed_ips: ["{configured_overlap}"] }}
      - {{ host: "{v6_native_public}", port: 443, allowed_ips: ["2001:4860:4860::/48"] }}
    binaries: [{{ path: "*" }}]
filesystem_policy: {{ include_workdir: true, read_only: [], read_write: [] }}
landlock: {{ compatibility: best_effort }}
process: {{ run_as_user: sandbox, run_as_group: sandbox }}
"#
        );
        let opa = Arc::new(
            crate::opa::OpaEngine::from_strings(
                include_str!("../../data/sandbox-policy.rego"),
                &proxy_policy_yaml,
            )
            .unwrap(),
        );
        let (_ready_tx, ready_rx) = tokio::sync::watch::channel(true);
        let proxy_handle = crate::proxy::ProxyHandle::start_with_bind_addr(
            &openshell_core::policy::ProxyPolicy { http_addr: None },
            Some(([127, 0, 0, 1], 0).into()),
            crate::policy_engine::PolicyEngine::from(opa),
            Arc::new(crate::identity::BinaryIdentityCache::new()),
            Arc::new(AtomicU32::new(std::process::id())),
            None,
            None,
            None,
            None,
            None,
            None,
            ready_rx,
            &crate::upstream_proxy::UpstreamProxyArgs::default(),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("explicit proxy handle starts");
        let proxy_addr = proxy_handle.http_addr().expect("loopback proxy addr");

        // 1. Sync process-wide NAT64 discovery from Server A.
        let initial = resolver
            .resolve_with_context(
                &NormalizedName::parse("public.example").unwrap(),
                AddressFamily::Ipv6,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            initial.nat64.discovery,
            Nat64DiscoveryState::Verified(vec![prefix_a])
        );
        assert_eq!(
            nat64::discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_a])
        );

        // 2. Inject a benign A response from secondary configured Server B.
        let benign_a = resolver
            .resolve(
                &NormalizedName::parse("benign-a.example").unwrap(),
                AddressFamily::Ipv4,
            )
            .await
            .expect("secondary resolver answers benign A query");
        assert_eq!(
            benign_a.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]
        );

        // Process-wide NAT64 classification must remain verified on prefix_a.
        assert_eq!(
            nat64::discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_a]),
            "benign A response from another configured resolver must not invalidate NAT64 state"
        );

        // Real explicit proxy validators must still classify & deny translated private,
        // loopback, and metadata addresses under prefix_a.
        let private_sock = SocketAddr::new(IpAddr::V6(v6_private), 443);
        let loopback_sock = SocketAddr::new(IpAddr::V6(v6_loopback), 443);
        let metadata_sock = SocketAddr::new(IpAddr::V6(v6_metadata), 443);
        assert!(
            crate::proxy::reject_internal_resolved_addrs("wild.example", &[private_sock]).is_err()
        );
        assert!(
            crate::proxy::reject_internal_resolved_addrs("meta.example", &[metadata_sock]).is_err()
        );
        assert!(
            crate::proxy::validate_allowed_ips_for_resolved_addrs(
                "allowed-meta.example",
                443,
                &[metadata_sock],
                &[prefix_a.net().into()],
            )
            .is_err(),
            "allowed_ips over NAT64 prefix must still reject embedded always-blocked metadata IP"
        );
        assert!(
            crate::proxy::validate_allowed_ips_for_resolved_addrs(
                "allowed-private.example",
                443,
                &[private_sock],
                &["10.0.0.0/8".parse().unwrap()],
            )
            .is_ok(),
            "IPv4 allowed_ips must still match translated private IPv6 via active discovered prefix"
        );
        assert!(
            crate::proxy::validate_declared_endpoint_resolved_addrs(
                "declared.example",
                443,
                &[metadata_sock],
            )
            .is_err(),
            "declared endpoint must still reject NAT64-embedded metadata IP"
        );
        assert!(
            crate::proxy::validate_declared_endpoint_resolved_addrs(
                "declared-loopback.example",
                443,
                &[loopback_sock],
            )
            .is_err(),
            "declared endpoint must still reject NAT64-embedded loopback IP"
        );
        assert!(crate::proxy::is_cloud_metadata_ip(IpAddr::V6(v6_metadata)));

        // Real explicit ProxyHandle CONNECT path must deny translated loopback & metadata
        // destinations even when allowed_ips covers the raw NAT64 prefix, before dialing.
        let resp_loopback = send_connect_status(proxy_addr, v6_loopback).await;
        assert!(
            resp_loopback.starts_with("HTTP/1.1 403"),
            "explicit proxy must still deny translated loopback IPv6 after benign A failover, got: {resp_loopback}"
        );
        let resp_metadata = send_connect_status(proxy_addr, v6_metadata).await;
        assert!(
            resp_metadata.starts_with("HTTP/1.1 403"),
            "explicit proxy must still deny translated metadata IPv6 after benign A failover, got: {resp_metadata}"
        );

        // 3. Genuine resolv.conf transition to Server C whose ipv4only.arpa fails:
        // process registry must enter DiscoveryState::Unverified and fail closed.
        std::fs::write(&resolv_path, format!("nameserver {addr_c}\n")).unwrap();
        let unverified_ctx = resolver.active_nat64_context().await;
        assert_eq!(unverified_ctx.discovery, Nat64DiscoveryState::Unavailable);
        assert_eq!(
            nat64::discovery_state(),
            nat64::DiscoveryState::Unverified,
            "genuine transition without verified discovery must mark process state Unverified"
        );
        assert!(
            crate::proxy::reject_internal_resolved_addrs(
                "native.example",
                &[SocketAddr::new(IpAddr::V6(v6_native_public), 443)],
            )
            .is_err(),
            "explicit proxy must fail closed on native IPv6 while NAT64 discovery is unverified"
        );
        assert!(
            crate::proxy::validate_allowed_ips_for_resolved_addrs(
                "native.example",
                443,
                &[SocketAddr::new(IpAddr::V6(v6_native_public), 443)],
                &["2001:4860:4860::/48".parse().unwrap()],
            )
            .is_err(),
            "explicit proxy allowed_ips must fail closed on unverified IPv6"
        );
        assert!(crate::proxy::is_cloud_metadata_ip(IpAddr::V6(
            v6_native_public
        )));
        assert!(
            crate::proxy::reject_internal_resolved_addrs(
                "configured.example",
                &[SocketAddr::new(IpAddr::V6(v6_configured_private), 443)],
            )
            .is_err(),
            "explicitly configured prefix must still classify translated private IPv6"
        );
        let resp_unverified_native = send_connect_status(proxy_addr, v6_native_public).await;
        assert!(
            resp_unverified_native.starts_with("HTTP/1.1 403"),
            "explicit proxy CONNECT must fail closed for unconfigured IPv6 while Unverified, got: {resp_unverified_native}"
        );

        // 4. Server C recovers with verified prefix_c: process registry publishes verified replacement.
        state_c.lock().unwrap().ipv4only_mode = Ipv4OnlyMode::Prefix(prefix_c);
        let recovered_ctx = resolver.active_nat64_context().await;
        assert_eq!(
            recovered_ctx.discovery,
            Nat64DiscoveryState::Verified(vec![prefix_c])
        );
        assert_eq!(
            nat64::discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_c])
        );
        assert!(
            crate::proxy::reject_internal_resolved_addrs(
                "native.example",
                &[SocketAddr::new(IpAddr::V6(v6_native_public), 443)],
            )
            .is_ok(),
            "native public IPv6 must succeed again once verified NAT64 replacement is published"
        );
        let v6_c_private = embed_ipv4_under_96(prefix_c, Ipv4Addr::new(10, 0, 0, 5));
        assert!(
            crate::proxy::reject_internal_resolved_addrs(
                "c-private.example",
                &[SocketAddr::new(IpAddr::V6(v6_c_private), 443)],
            )
            .is_err(),
            "new verified prefix_c must deny embedded private IPv4"
        );

        // 5. Switch to Server D with overlapping discovered /32 + configured /96,
        // make a current connection-time probe fail, and verify process-wide
        // discovery enters Unverified with preserved transition guards so explicit
        // proxy validators fail closed on both unconfigured IPv6 and ambiguous
        // overlapping destinations while unambiguous operator fallback succeeds.
        std::fs::write(&resolv_path, format!("nameserver {addr_d}\n")).unwrap();
        let d_ctx = resolver.active_nat64_context().await;
        assert_eq!(
            d_ctx.discovery,
            Nat64DiscoveryState::Verified(vec![discovered_overlap_broad])
        );
        state_d.lock().unwrap().ipv4only_mode = Ipv4OnlyMode::ServFail;
        let failed_d_ctx = resolver.active_nat64_context().await;
        assert_eq!(failed_d_ctx.discovery, Nat64DiscoveryState::Unavailable);
        assert_eq!(
            nat64::discovery_state(),
            nat64::DiscoveryState::Unverified,
            "current connection-time probe failure must mark process-wide NAT64 discovery Unverified"
        );
        let ambiguous_sock = SocketAddr::new(IpAddr::V6(v6_ambiguous_overlap), 443);
        let unambiguous_pub_sock = SocketAddr::new(IpAddr::V6(v6_configured_public), 443);
        let unconfigured_native_sock = SocketAddr::new(IpAddr::V6(v6_native_public), 443);
        assert!(
            crate::proxy::reject_internal_resolved_addrs(
                "native-after-fail.example",
                &[unconfigured_native_sock],
            )
            .is_err(),
            "explicit proxy validator must fail closed on unconfigured IPv6 after current probe fails"
        );
        let resp_unconfigured_after_fail = send_connect_status(proxy_addr, v6_native_public).await;
        assert!(
            resp_unconfigured_after_fail.starts_with("HTTP/1.1 403"),
            "explicit proxy CONNECT must fail closed on unconfigured IPv6 after current probe fails, got: {resp_unconfigured_after_fail}"
        );
        assert!(
            crate::proxy::reject_internal_resolved_addrs("overlap.example", &[ambiguous_sock])
                .is_err(),
            "explicit proxy validator must keep denying ambiguous overlapping destination after failed probe"
        );
        assert!(
            crate::proxy::validate_allowed_ips_for_resolved_addrs(
                "overlap.example",
                443,
                &[ambiguous_sock],
                &[configured_overlap.net().into()],
            )
            .is_err(),
            "allowed_ips over configured /96 must not bypass disagreeing active /32 prefix"
        );
        assert!(
            crate::proxy::validate_declared_endpoint_resolved_addrs(
                "overlap.example",
                443,
                &[ambiguous_sock],
            )
            .is_err()
        );
        let resp_ambiguous = send_connect_status(proxy_addr, v6_ambiguous_overlap).await;
        assert!(
            resp_ambiguous.starts_with("HTTP/1.1 403"),
            "explicit proxy CONNECT must keep denying ambiguous destination after failed probe, got: {resp_ambiguous}"
        );
        assert!(
            crate::proxy::reject_internal_resolved_addrs(
                "fallback.example",
                &[unambiguous_pub_sock],
            )
            .is_ok(),
            "unambiguous operator fallback must still work after failed probe"
        );

        // 6. Genuine transition from Server D to Server E whose discovery fails:
        // ambiguous overlapping destination remains refused until a verified
        // replacement arrives, while unambiguous operator fallback keeps working.
        std::fs::write(&resolv_path, format!("nameserver {addr_e}\n")).unwrap();
        let e_ctx = resolver.active_nat64_context().await;
        assert_eq!(e_ctx.discovery, Nat64DiscoveryState::Unavailable);
        assert_eq!(nat64::discovery_state(), nat64::DiscoveryState::Unverified);
        assert!(
            crate::proxy::reject_internal_resolved_addrs("overlap.example", &[ambiguous_sock])
                .is_err(),
            "genuine transition must keep denying ambiguous overlapping destination"
        );
        let resp_ambiguous_transition = send_connect_status(proxy_addr, v6_ambiguous_overlap).await;
        assert!(
            resp_ambiguous_transition.starts_with("HTTP/1.1 403"),
            "explicit proxy CONNECT must refuse ambiguous destination during transition, got: {resp_ambiguous_transition}"
        );
        assert!(
            crate::proxy::reject_internal_resolved_addrs(
                "fallback.example",
                &[unambiguous_pub_sock],
            )
            .is_ok(),
            "unambiguous operator fallback must still work during genuine transition"
        );

        drop(proxy_handle);
        task_a.abort();
        task_b.abort();
        task_c.abort();
        task_d.abort();
        task_e.abort();
    }

    #[tokio::test]
    async fn late_paused_nat64_discovery_cannot_restore_retired_prefix_across_upstream_switch() {
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;
        use tokio::sync::Notify;

        let prefix_a: Nat64Prefix = "3fff:6431:1::/96".parse().unwrap();
        let prefix_b: Nat64Prefix = "3fff:6431:2::/96".parse().unwrap();

        let probe_a_entered = Arc::new(Notify::new());
        let probe_a_release = Arc::new(Notify::new());
        let probe_a_entered_task = Arc::clone(&probe_a_entered);
        let probe_a_release_task = Arc::clone(&probe_a_release);

        // Server A pauses on ipv4only.arpa so resolv.conf can switch to Server B mid-probe.
        let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = udp_a.local_addr().unwrap();
        let task_a = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_a.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                if name == "ipv4only.arpa" && query.query_type == RecordType::AAAA {
                    probe_a_entered_task.notify_one();
                    probe_a_release_task.notified().await;
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    let synth = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(192, 0, 0, 170));
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::AAAA(AAAA(synth)),
                    ));
                    let _ = udp_a.send_to(&response.to_vec().unwrap(), peer).await;
                } else {
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    let synth = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(104, 16, 132, 229));
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::AAAA(AAAA(synth)),
                    ));
                    let _ = udp_a.send_to(&response.to_vec().unwrap(), peer).await;
                }
            }
        });

        let (addr_b, _state_b, task_b) = spawn_scripted_dns64_server(&prefix_b.to_string()).await;

        let dir = tempfile::tempdir().unwrap();
        let resolv_path = dir.path().join("resolv.conf");
        std::fs::write(&resolv_path, format!("nameserver {addr_a}\n")).unwrap();

        let registry = Arc::new(nat64::Nat64Registry::new());
        let resolver = Arc::new(
            SocketTrustedResolver::from_resolv_conf_with_socket_addrs_and_timeouts(
                &resolv_path,
                Duration::from_millis(800),
                Duration::from_millis(1500),
            )
            .unwrap()
            .with_local_nat64_registry(Arc::clone(&registry)),
        );

        let resolver_a = Arc::clone(&resolver);
        let probe_a_task = tokio::spawn(async move { resolver_a.active_nat64_context().await });

        // Wait until Server A has received the ipv4only.arpa probe.
        probe_a_entered.notified().await;

        // Switch resolv.conf to Server B and complete Server B's discovery first.
        std::fs::write(&resolv_path, format!("nameserver {addr_b}\n")).unwrap();
        let ctx_b = resolver.active_nat64_context().await;
        assert_eq!(
            ctx_b.discovery,
            Nat64DiscoveryState::Verified(vec![prefix_b])
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_b])
        );

        // Now release Server A's late ipv4only.arpa response.
        probe_a_release.notify_one();
        let after_a = probe_a_task.await.unwrap();
        assert_eq!(
            after_a.discovery,
            Nat64DiscoveryState::Verified(vec![prefix_b]),
            "stale discovery from retired upstream must retry against Server B"
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_b]),
            "late discovery from retired upstream must never restore prefix_a into synced registry"
        );

        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn overlapping_same_address_nat64_prefix_rotation_rejects_older_probe_commit() {
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let prefix_1: Nat64Prefix = "3fff:6432:1::/96".parse().unwrap();
        let prefix_2: Nat64Prefix = "3fff:6432:2::/96".parse().unwrap();

        let first_probe_entered = Arc::new(Notify::new());
        let first_probe_release = Arc::new(Notify::new());
        let first_probe_entered_task = Arc::clone(&first_probe_entered);
        let first_probe_release_task = Arc::clone(&first_probe_release);
        let probe_count = Arc::new(AtomicUsize::new(0));

        // Single fixed stub resolver address:
        // - 1st ipv4only.arpa query pauses and later returns prefix_1 (stale)
        // - 2nd+ ipv4only.arpa queries immediately return prefix_2 (current)
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = udp.local_addr().unwrap();
        let udp_task = Arc::clone(&udp);
        let task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_task.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                if name == "ipv4only.arpa" && query.query_type == RecordType::AAAA {
                    let seq = probe_count.fetch_add(1, Ordering::AcqRel);
                    let udp_reply = Arc::clone(&udp_task);
                    if seq == 0 {
                        let entered = Arc::clone(&first_probe_entered_task);
                        let release = Arc::clone(&first_probe_release_task);
                        tokio::spawn(async move {
                            entered.notify_one();
                            release.notified().await;
                            let mut response =
                                Message::response(request.metadata.id, OpCode::Query);
                            response.queries = request.queries.clone();
                            let synth =
                                embed_ipv4_under_96(prefix_1, Ipv4Addr::new(192, 0, 0, 170));
                            response.add_answer(Record::from_rdata(
                                query.name,
                                60,
                                RData::AAAA(AAAA(synth)),
                            ));
                            let _ = udp_reply.send_to(&response.to_vec().unwrap(), peer).await;
                        });
                    } else {
                        let mut response = Message::response(request.metadata.id, OpCode::Query);
                        response.queries = request.queries.clone();
                        let synth = embed_ipv4_under_96(prefix_2, Ipv4Addr::new(192, 0, 0, 170));
                        response.add_answer(Record::from_rdata(
                            query.name,
                            60,
                            RData::AAAA(AAAA(synth)),
                        ));
                        let _ = udp_reply.send_to(&response.to_vec().unwrap(), peer).await;
                    }
                }
            }
        });

        let registry = Arc::new(nat64::Nat64Registry::new());
        let resolver = Arc::new(
            SocketTrustedResolver::with_servers_and_timeouts(
                vec![addr],
                Duration::from_millis(800),
                Duration::from_millis(1500),
            )
            .with_local_nat64_registry(Arc::clone(&registry)),
        );

        // Start Probe 1 (will get probe_seq = 1 and pause before returning prefix_1).
        let r1 = Arc::clone(&resolver);
        let probe_1 = tokio::spawn(async move { r1.active_nat64_context().await });
        first_probe_entered.notified().await;

        // Start Probe 2 on the SAME resolver address (gets probe_seq = 2 and commits prefix_2 first).
        let ctx_2 = resolver.active_nat64_context().await;
        assert_eq!(
            ctx_2.discovery,
            Nat64DiscoveryState::Verified(vec![prefix_2])
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_2])
        );

        // Unblock Probe 1 carrying retired prefix_1: monotonic probe_seq must prevent overwriting prefix_2.
        first_probe_release.notify_one();
        let ctx_1 = probe_1.await.unwrap();
        assert_eq!(
            ctx_1.discovery,
            Nat64DiscoveryState::Verified(vec![prefix_2]),
            "older overlapping probe on same resolver must not commit rotated-out prefix_1"
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_2]),
            "synced registry must stay on prefix_2 after older probe_1 finishes"
        );

        task.abort();
    }

    #[tokio::test]
    async fn wire_order_inverted_overlapping_nat64_probe_cannot_overwrite_newer_prefix() {
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let prefix_1: Nat64Prefix = "3fff:6433:1::/96".parse().unwrap();
        let prefix_2: Nat64Prefix = "3fff:6433:2::/96".parse().unwrap();

        let probe1_entered = Arc::new(Notify::new());
        let probe2_entered = Arc::new(Notify::new());
        let probe2_release = Arc::new(Notify::new());
        let probe1_entered_task = Arc::clone(&probe1_entered);
        let probe2_entered_task = Arc::clone(&probe2_entered);
        let probe2_release_task = Arc::clone(&probe2_release);
        let ipv4only_seq = Arc::new(AtomicUsize::new(0));

        // Simulate wire-order inversion on a single stub resolver:
        // - Task 1 allocates probe_seq = 1 and sends ipv4only.arpa, which stalls
        //   until Task 2 (probe_seq = 2) has already sampled retired prefix_1.
        // - Resolver rotates to prefix_2; Task 1 receives prefix_2 and commits first.
        // - Task 2's delayed retired prefix_1 reply arrives with probe_seq = 2 and
        //   must NOT overwrite prefix_2.
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = udp.local_addr().unwrap();
        let udp_task = Arc::clone(&udp);
        let task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_task.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                if name == "ipv4only.arpa" && query.query_type == RecordType::AAAA {
                    let seq = ipv4only_seq.fetch_add(1, Ordering::AcqRel);
                    if seq == 0 {
                        // Task 1 (probe_seq = 1) waits until Task 2 (probe_seq = 2) has
                        // sampled retired prefix_1, then receives rotated prefix_2 and commits first.
                        let entered1 = Arc::clone(&probe1_entered_task);
                        let entered2 = Arc::clone(&probe2_entered_task);
                        let udp_reply = Arc::clone(&udp_task);
                        tokio::spawn(async move {
                            entered1.notify_one();
                            entered2.notified().await;
                            let mut response =
                                Message::response(request.metadata.id, OpCode::Query);
                            response.queries = request.queries.clone();
                            let synth =
                                embed_ipv4_under_96(prefix_2, Ipv4Addr::new(192, 0, 0, 170));
                            response.add_answer(Record::from_rdata(
                                query.name,
                                60,
                                RData::AAAA(AAAA(synth)),
                            ));
                            let _ = udp_reply.send_to(&response.to_vec().unwrap(), peer).await;
                        });
                        continue;
                    }
                    if seq == 1 {
                        // Task 2 (probe_seq = 2) observes retired prefix_1 first, unblocks Task 1's
                        // rotated prefix_2 reply, and stalls before delivering prefix_1.
                        let entered2 = Arc::clone(&probe2_entered_task);
                        let release = Arc::clone(&probe2_release_task);
                        let udp_reply = Arc::clone(&udp_task);
                        tokio::spawn(async move {
                            entered2.notify_one();
                            release.notified().await;
                            let mut response =
                                Message::response(request.metadata.id, OpCode::Query);
                            response.queries = request.queries.clone();
                            let synth =
                                embed_ipv4_under_96(prefix_1, Ipv4Addr::new(192, 0, 0, 170));
                            response.add_answer(Record::from_rdata(
                                query.name,
                                60,
                                RData::AAAA(AAAA(synth)),
                            ));
                            let _ = udp_reply.send_to(&response.to_vec().unwrap(), peer).await;
                        });
                        continue;
                    }
                    // All subsequent retries observe current prefix_2.
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    let synth = embed_ipv4_under_96(prefix_2, Ipv4Addr::new(192, 0, 0, 170));
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::AAAA(AAAA(synth)),
                    ));
                    let _ = udp_task.send_to(&response.to_vec().unwrap(), peer).await;
                } else {
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    let synth = embed_ipv4_under_96(prefix_2, Ipv4Addr::new(104, 16, 132, 229));
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::AAAA(AAAA(synth)),
                    ));
                    let _ = udp_task.send_to(&response.to_vec().unwrap(), peer).await;
                }
            }
        });

        let registry = Arc::new(nat64::Nat64Registry::new());
        let resolver = Arc::new(
            SocketTrustedResolver::with_servers_and_timeouts(
                vec![addr],
                Duration::from_millis(800),
                Duration::from_millis(2000),
            )
            .with_local_nat64_registry(Arc::clone(&registry)),
        );

        let r1 = Arc::clone(&resolver);
        let probe1_name = NormalizedName::parse("probe1.wild.example").unwrap();
        let task_1 = tokio::spawn(async move {
            r1.resolve_with_context(&probe1_name, AddressFamily::Ipv6, None)
                .await
        });

        // Wait until Task 1 holds probe_seq = 1 and its ipv4only.arpa probe is in flight.
        probe1_entered.notified().await;

        // Task 2 allocates probe_seq = 2, samples retired prefix_1, and unblocks Task 1's prefix_2 reply.
        let r2 = Arc::clone(&resolver);
        let task_2 = tokio::spawn(async move { r2.active_nat64_context().await });

        // Task 1 receives rotated prefix_2 and commits it first.
        let res_1 = task_1
            .await
            .unwrap()
            .expect("task 1 must resolve on prefix_2");
        assert_eq!(
            res_1.nat64.discovery,
            Nat64DiscoveryState::Verified(vec![prefix_2])
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_2])
        );

        // Release Task 2's delayed prefix_1 reply (probe_seq = 2): it must NOT
        // overwrite prefix_2 with retired prefix_1.
        probe2_release.notify_one();
        let ctx_2 = task_2.await.unwrap();
        assert_eq!(
            ctx_2.discovery,
            Nat64DiscoveryState::Verified(vec![prefix_2]),
            "overlapping wire-order-inverted probe must retry instead of returning retired prefix_1"
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_2]),
            "synced registry must stay on prefix_2 after wire-order-inverted probe completes"
        );

        task.abort();
    }

    #[tokio::test]
    async fn mid_lookup_nat64_rotation_between_aaaa_and_probe_cannot_admit_stale_prefix_address() {
        use crate::policy_dns::PolicyDnsError;
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let prefix_1: Nat64Prefix = "3fff:6434:1::/96".parse().unwrap();
        let prefix_2: Nat64Prefix = "3fff:6434:2::/96".parse().unwrap();

        let rotated = Arc::new(AtomicBool::new(false));
        let rotated_task = Arc::clone(&rotated);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if query.query_type == RecordType::AAAA {
                    let active_prefix = if rotated_task.load(Ordering::Acquire) {
                        prefix_2
                    } else {
                        prefix_1
                    };
                    let answer = match name.as_str() {
                        "ipv4only.arpa" => Some(embed_ipv4_under_96(
                            active_prefix,
                            Ipv4Addr::new(192, 0, 0, 170),
                        )),
                        "public.wild.example" => Some(embed_ipv4_under_96(
                            active_prefix,
                            Ipv4Addr::new(104, 16, 132, 229),
                        )),
                        "evil.wild.example" => {
                            // Answer with metadata embedded under the pre-rotation prefix, then
                            // rotate the stub resolver's prefix before the follow-up ipv4only.arpa probe.
                            let ip = embed_ipv4_under_96(
                                active_prefix,
                                Ipv4Addr::new(169, 254, 169, 254),
                            );
                            rotated_task.store(true, Ordering::Release);
                            Some(ip)
                        }
                        _ => None,
                    };
                    if let Some(ip) = answer {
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

        let resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![addr],
            Duration::from_millis(100),
            Duration::from_millis(1000),
        );
        let service = dns64_policy_service(resolver);
        let now = std::time::Instant::now();

        // Establish steady-state verified prefix_1 on the stub resolver.
        service
            .answer_query("public.wild.example", AddressFamily::Ipv6, now)
            .await
            .expect("public destination under prefix_1 must succeed");

        // Now evil.wild.example returns prefix_1::169.254.169.254, and the resolver
        // immediately rotates to prefix_2 before ipv4only.arpa runs. Filtering must
        // never misclassify the pre-rotation metadata address as native IPv6.
        assert!(
            matches!(
                service
                    .answer_query("evil.wild.example", AddressFamily::Ipv6, now)
                    .await,
                Err(PolicyDnsError::NoValidAddress)
            ),
            "mid-lookup NAT64 prefix rotation must not admit a pre-rotation cloud metadata address"
        );

        task.abort();
    }

    #[tokio::test]
    async fn failed_connection_probe_preserves_verified_explicit_proxy_filtering_and_transition_fallback()
     {
        let discovered_broad: Nat64Prefix = "3fff:6435::/32".parse().unwrap();
        let configured_nested: Nat64Prefix = "3fff:6435:a00:5::/96".parse().unwrap();
        let configured_unambiguous: Nat64Prefix = "3fff:6436:1::/96".parse().unwrap();
        // Under discovered /32 this embeds 10.0.0.5 (private); under configured /96
        // it embeds 104.16.132.229 (public).
        let ambiguous_ip: Ipv6Addr = "3fff:6435:a00:5::6810:84e5".parse().unwrap();
        let unambiguous_public_ip: Ipv6Addr = "3fff:6436:1::6810:84e5".parse().unwrap();
        let unambiguous_private_ip: Ipv6Addr = "3fff:6436:1::a00:5".parse().unwrap();
        let native_public_ip: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();

        let (addr_a, state_a, task_a) =
            spawn_scripted_dns64_server(&discovered_broad.to_string()).await;
        let (addr_b, state_b, task_b) = spawn_scripted_dns64_server("3fff:6437:1::/96").await;
        state_b.lock().unwrap().ipv4only_mode = Ipv4OnlyMode::ServFail;

        let dir = tempfile::tempdir().unwrap();
        let resolv_path = dir.path().join("resolv.conf");
        std::fs::write(&resolv_path, format!("nameserver {addr_a}\n")).unwrap();

        let registry = std::sync::Arc::new(nat64::Nat64Registry::new());
        registry.register_network_prefix(configured_nested);
        registry.register_network_prefix(configured_unambiguous);

        let resolver = SocketTrustedResolver::from_resolv_conf_with_socket_addrs_and_timeouts(
            &resolv_path,
            Duration::from_millis(100),
            Duration::from_millis(800),
        )
        .unwrap()
        .with_nat64_prefixes(vec![configured_nested, configured_unambiguous])
        .with_local_nat64_registry(std::sync::Arc::clone(&registry));

        // 1. Establish verified discovery for discovered_broad on generation 1.
        let initial = resolver.active_nat64_context().await;
        assert_eq!(
            initial.discovery,
            Nat64DiscoveryState::Verified(vec![discovered_broad])
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![discovered_broad])
        );

        // 2. Make a current connection-time discovery probe fail on Server A.
        // Because the NAT64 translator behind the same server can rotate without
        // changing resolv.conf, process-wide discovery must transition to
        // Unverified while keeping the last verified prefix as a transition
        // guard and keeping unambiguous operator fallback usable.
        state_a.lock().unwrap().ipv4only_mode = Ipv4OnlyMode::ServFail;
        let failed_local = resolver.active_nat64_context().await;
        assert_eq!(failed_local.discovery, Nat64DiscoveryState::Unavailable);
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Unverified,
            "current failed probe must mark synced registry Unverified"
        );
        assert_eq!(
            registry.transition_guard_prefixes(),
            vec![discovered_broad],
            "failed probe must preserve last verified prefix as transition guard"
        );
        assert_eq!(
            failed_local.classify(ambiguous_ip),
            Nat64Classification::Ambiguous,
            "local fallback context must keep denying destinations whose prefix interpretations disagree"
        );
        assert_eq!(
            failed_local.classify(unambiguous_public_ip),
            Nat64Classification::Translated(Ipv4Addr::new(104, 16, 132, 229)),
            "unambiguous operator fallback must remain usable"
        );
        assert_eq!(
            registry.classify(ambiguous_ip),
            nat64::Classification::Ambiguous,
            "registry must keep denying ambiguous destination after failed current probe"
        );
        assert_eq!(
            registry.classify(native_public_ip),
            nat64::Classification::Unverified,
            "registry must fail closed on unconfigured IPv6 after failed current probe"
        );
        assert_eq!(
            registry.classify(unambiguous_public_ip),
            nat64::Classification::Translated(Ipv4Addr::new(104, 16, 132, 229))
        );
        assert_eq!(
            registry.classify(unambiguous_private_ip),
            nat64::Classification::Translated(Ipv4Addr::new(10, 0, 0, 5))
        );

        // 3. Genuine resolv.conf transition to Server B whose discovery fails:
        // registry enters Unverified, refuses ambiguous overlapping destinations
        // and native IPv6, and preserves unambiguous operator fallback.
        std::fs::write(&resolv_path, format!("nameserver {addr_b}\n")).unwrap();
        let transition_ctx = resolver.active_nat64_context().await;
        assert_eq!(transition_ctx.discovery, Nat64DiscoveryState::Unavailable);
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Unverified,
            "genuine transition with failed discovery must mark registry Unverified"
        );
        assert_eq!(
            transition_ctx.classify(ambiguous_ip),
            Nat64Classification::Ambiguous,
            "genuine transition must refuse ambiguous addresses until replacement is verified"
        );
        assert!(
            !matches!(
                registry.classify(ambiguous_ip),
                nat64::Classification::Translated(_) | nat64::Classification::Native
            ),
            "registry must refuse ambiguous addresses during transition"
        );
        assert_eq!(
            registry.classify(native_public_ip),
            nat64::Classification::Unverified
        );
        assert_eq!(
            registry.classify(unambiguous_public_ip),
            nat64::Classification::Translated(Ipv4Addr::new(104, 16, 132, 229))
        );
        assert_eq!(
            registry.classify(unambiguous_private_ip),
            nat64::Classification::Translated(Ipv4Addr::new(10, 0, 0, 5))
        );

        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn failed_nat64_confirmation_preserves_destination_denial_over_udp_and_tcp() {
        use crate::policy_dns::wire;
        use hickory_proto::op::Query;
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let discovered_broad: Nat64Prefix = "3fff:6438::/32".parse().unwrap();
        let configured_nested: Nat64Prefix = "3fff:6438:a00:5::/96".parse().unwrap();
        // Under discovered /32 this embeds 10.0.0.5 (denied on wildcard); under
        // configured /96 it embeds 104.16.132.229 (public).
        let ambiguous_ip: Ipv6Addr = "3fff:6438:a00:5::6810:84e5".parse().unwrap();

        let probe_count = Arc::new(AtomicUsize::new(0));
        let probe_count_task = Arc::clone(&probe_count);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut wire_buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp.recv_from(&mut wire_buf).await {
                let Ok(request) = Message::from_vec(&wire_buf[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if query.query_type == RecordType::AAAA && name == "ipv4only.arpa" {
                    // First probe per fresh resolver returns verified /32; confirmation
                    // probe fails with REFUSED.
                    let n = probe_count_task.fetch_add(1, Ordering::AcqRel);
                    if n.is_multiple_of(2) {
                        let synth = embed_ipv4_under_prefix(
                            discovered_broad,
                            Ipv4Addr::new(192, 0, 0, 170),
                        );
                        response.add_answer(Record::from_rdata(
                            query.name,
                            30,
                            RData::AAAA(AAAA(synth)),
                        ));
                    } else {
                        response.metadata.response_code = ResponseCode::Refused;
                    }
                } else if query.query_type == RecordType::AAAA {
                    response.add_answer(Record::from_rdata(
                        query.name,
                        30,
                        RData::AAAA(AAAA(ambiguous_ip)),
                    ));
                }
                let _ = udp.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });

        let mut req = Message::query();
        req.metadata.id = 0x4242;
        req.queries.push(Query::query(
            Name::from_ascii("ambiguous.wild.example.").unwrap(),
            RecordType::AAAA,
        ));
        let udp_query = req.to_vec().unwrap();
        let mut tcp_query = Vec::with_capacity(udp_query.len() + 2);
        tcp_query.extend_from_slice(&u16::try_from(udp_query.len()).unwrap().to_be_bytes());
        tcp_query.extend_from_slice(&udp_query);

        // Exercise both UDP and TCP over a fresh resolver (so the first verified
        // probe triggers the re-resolve + confirmation probe path) and verify no
        // eligible mapping is published when confirmation fails.
        for use_tcp in [false, true] {
            let registry = Arc::new(nat64::Nat64Registry::new());
            registry.register_network_prefix(configured_nested);
            let resolver = SocketTrustedResolver::with_servers_and_timeouts(
                vec![addr],
                Duration::from_millis(100),
                Duration::from_millis(1000),
            )
            .with_nat64_prefixes(vec![configured_nested])
            .with_local_nat64_registry(Arc::clone(&registry));
            let service = dns64_policy_service(resolver);

            let reply = if use_tcp {
                let framed = wire::handle_tcp_query(&service, &tcp_query).await.unwrap();
                Message::from_vec(&framed[2..]).unwrap()
            } else {
                let datagram = wire::handle_udp_query(&service, &udp_query).await.unwrap();
                Message::from_vec(&datagram).unwrap()
            };
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "use_tcp={use_tcp}: failed NAT64 confirmation must not drop denial from verified context"
            );
            assert!(
                reply.answers.is_empty(),
                "use_tcp={use_tcp}: no eligible mapping may be returned when confirmation fails"
            );
            assert_eq!(
                registry.discovery_state(),
                nat64::DiscoveryState::Unverified,
                "use_tcp={use_tcp}: failed current confirmation probe must mark registry Unverified"
            );
            assert_eq!(
                registry.transition_guard_prefixes(),
                vec![discovered_broad],
                "use_tcp={use_tcp}: failed confirmation probe must preserve transition guard prefixes"
            );
            assert_eq!(
                registry.classify(ambiguous_ip),
                nat64::Classification::Ambiguous,
                "use_tcp={use_tcp}: ambiguous overlapping destination must stay denied after failed confirmation"
            );
            assert_eq!(
                registry.classify("2001:4860:4860::8888".parse().unwrap()),
                nat64::Classification::Unverified,
                "use_tcp={use_tcp}: unconfigured IPv6 must fail closed after failed confirmation"
            );
        }

        task.abort();
    }

    #[tokio::test]
    async fn stale_failed_nat64_probe_after_in_place_rotation_does_not_publish_pre_rotation_denial()
    {
        use crate::policy_dns::wire;
        use hickory_proto::op::Query;
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let prefix_old: Nat64Prefix = "3fff:643b::/32".parse().unwrap();
        let configured_nested: Nat64Prefix = "3fff:643b:a00:5::/96".parse().unwrap();
        let prefix_new: Nat64Prefix = "3fff:643c:1::/96".parse().unwrap();
        // Under prefix_old (/32) this embeds 10.0.0.5 (internal, denied on wildcard);
        // under configured_nested (/96) it embeds 104.16.132.229 (public).
        let ambiguous_ip: Ipv6Addr = "3fff:643b:a00:5::6810:84e5".parse().unwrap();

        let probe_count = Arc::new(AtomicUsize::new(0));
        let stale_probe_started = Arc::new(Notify::new());
        let release_stale_probe = Arc::new(Notify::new());
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = udp.local_addr().unwrap();

        let server_udp = Arc::clone(&udp);
        let server_probes = Arc::clone(&probe_count);
        let server_started = Arc::clone(&stale_probe_started);
        let server_release = Arc::clone(&release_stale_probe);
        let task = tokio::spawn(async move {
            let mut wire_buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = server_udp.recv_from(&mut wire_buf).await {
                let Ok(request) = Message::from_vec(&wire_buf[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let udp_reply = Arc::clone(&server_udp);
                let probes = Arc::clone(&server_probes);
                let started = Arc::clone(&server_started);
                let release = Arc::clone(&server_release);
                tokio::spawn(async move {
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    if query.query_type == RecordType::AAAA && name == "ipv4only.arpa" {
                        match probes.fetch_add(1, Ordering::AcqRel) {
                            0 => {
                                // Initial verification establishes prefix_old.
                                let synth = embed_ipv4_under_prefix(
                                    prefix_old,
                                    Ipv4Addr::new(192, 0, 0, 170),
                                );
                                response.add_answer(Record::from_rdata(
                                    query.name,
                                    30,
                                    RData::AAAA(AAAA(synth)),
                                ));
                            }
                            1 => {
                                // Lookup 1's probe pauses until the in-place rotation
                                // commits prefix_new, then fails with REFUSED.
                                started.notify_one();
                                release.notified().await;
                                response.metadata.response_code = ResponseCode::Refused;
                            }
                            _ => {
                                // Concurrent probe observes the rotated disjoint prefix_new.
                                let synth = embed_ipv4_under_prefix(
                                    prefix_new,
                                    Ipv4Addr::new(192, 0, 0, 170),
                                );
                                response.add_answer(Record::from_rdata(
                                    query.name,
                                    30,
                                    RData::AAAA(AAAA(synth)),
                                ));
                            }
                        }
                    } else if query.query_type == RecordType::AAAA {
                        response.add_answer(Record::from_rdata(
                            query.name,
                            30,
                            RData::AAAA(AAAA(ambiguous_ip)),
                        ));
                    }
                    let _ = udp_reply.send_to(&response.to_vec().unwrap(), peer).await;
                });
            }
        });

        let mut req = Message::query();
        req.metadata.id = 0x5151;
        req.queries.push(Query::query(
            Name::from_ascii("ambiguous.wild.example.").unwrap(),
            RecordType::AAAA,
        ));
        let udp_query = req.to_vec().unwrap();
        let mut tcp_query = Vec::with_capacity(udp_query.len() + 2);
        tcp_query.extend_from_slice(&u16::try_from(udp_query.len()).unwrap().to_be_bytes());
        tcp_query.extend_from_slice(&udp_query);

        // Exercise both UDP and TCP transports.
        for use_tcp in [false, true] {
            probe_count.store(0, Ordering::Release);
            let registry = Arc::new(nat64::Nat64Registry::new());
            registry.register_network_prefix(configured_nested);
            let resolver = SocketTrustedResolver::with_servers_and_timeouts(
                vec![addr],
                Duration::from_millis(500),
                Duration::from_secs(3),
            )
            .with_nat64_prefixes(vec![configured_nested])
            .with_local_nat64_registry(Arc::clone(&registry));

            // 1. Establish verified prefix_old on the active upstream.
            let initial = resolver.active_nat64_context().await;
            assert_eq!(
                initial.discovery,
                Nat64DiscoveryState::Verified(vec![prefix_old])
            );

            let service = Arc::new(dns64_policy_service(resolver));

            // 2. Start Lookup 1 under prefix_old; wait until its ipv4only.arpa probe
            // is paused in flight on the wire.
            let service_lookup = Arc::clone(&service);
            let query_bytes = if use_tcp {
                tcp_query.clone()
            } else {
                udp_query.clone()
            };
            let lookup_task = tokio::spawn(async move {
                if use_tcp {
                    let framed = wire::handle_tcp_query(&service_lookup, &query_bytes)
                        .await
                        .unwrap();
                    Message::from_vec(&framed[2..]).unwrap()
                } else {
                    let datagram = wire::handle_udp_query(&service_lookup, &query_bytes)
                        .await
                        .unwrap();
                    Message::from_vec(&datagram).unwrap()
                }
            });
            stale_probe_started.notified().await;

            // 3. Rotate the same upstream in place to disjoint prefix_new.
            let rotated = service.resolver.active_nat64_context().await;
            assert_eq!(
                rotated.discovery,
                Nat64DiscoveryState::Verified(vec![prefix_new])
            );
            assert_eq!(
                registry.discovery_state(),
                nat64::DiscoveryState::Verified(vec![prefix_new])
            );

            // 4. Release Lookup 1's failed probe. It must not forge the new active_epoch
            // or evaluate its pre-rotation answer against post-rotation guard prefixes.
            release_stale_probe.notify_one();
            let reply = lookup_task.await.unwrap();
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "use_tcp={use_tcp}: stale failed NAT64 probe after in-place rotation must reject pre-rotation answer"
            );
            assert!(
                reply.answers.is_empty(),
                "use_tcp={use_tcp}: stale failed NAT64 probe must not publish an eligible mapping"
            );
            assert_eq!(
                registry.discovery_state(),
                nat64::DiscoveryState::Verified(vec![prefix_new]),
                "use_tcp={use_tcp}: stale probe failure must not disturb the newly verified prefix"
            );
        }

        task.abort();
    }

    #[tokio::test]
    async fn in_flight_aaaa_rotation_with_failed_probe_rejects_pre_rotation_denial() {
        use crate::policy_dns::wire;
        use hickory_proto::op::Query;
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let prefix_old: Nat64Prefix = "3fff:643b::/32".parse().unwrap();
        let configured_nested: Nat64Prefix = "3fff:643b:a00:5::/96".parse().unwrap();
        let prefix_new: Nat64Prefix = "3fff:643c:1::/96".parse().unwrap();
        // Under prefix_old (/32) this embeds 10.0.0.5 (internal, denied on wildcard);
        // under configured_nested (/96) it embeds 104.16.132.229 (public).
        let ambiguous_ip: Ipv6Addr = "3fff:643b:a00:5::6810:84e5".parse().unwrap();

        let probe_count = Arc::new(AtomicUsize::new(0));
        let aaaa_started = Arc::new(Notify::new());
        let release_aaaa = Arc::new(Notify::new());
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = udp.local_addr().unwrap();

        let server_udp = Arc::clone(&udp);
        let server_probes = Arc::clone(&probe_count);
        let server_started = Arc::clone(&aaaa_started);
        let server_release = Arc::clone(&release_aaaa);
        let task = tokio::spawn(async move {
            let mut wire_buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = server_udp.recv_from(&mut wire_buf).await {
                let Ok(request) = Message::from_vec(&wire_buf[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let udp_reply = Arc::clone(&server_udp);
                let probes = Arc::clone(&server_probes);
                let started = Arc::clone(&server_started);
                let release = Arc::clone(&server_release);
                tokio::spawn(async move {
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    if query.query_type == RecordType::AAAA && name == "ipv4only.arpa" {
                        match probes.fetch_add(1, Ordering::AcqRel) {
                            0 => {
                                // Initial verification establishes prefix_old.
                                let synth = embed_ipv4_under_prefix(
                                    prefix_old,
                                    Ipv4Addr::new(192, 0, 0, 170),
                                );
                                response.add_answer(Record::from_rdata(
                                    query.name,
                                    30,
                                    RData::AAAA(AAAA(synth)),
                                ));
                            }
                            1 => {
                                // Concurrent probe commits rotated disjoint prefix_new
                                // while Lookup 1's AAAA exchange is paused on the wire.
                                let synth = embed_ipv4_under_prefix(
                                    prefix_new,
                                    Ipv4Addr::new(192, 0, 0, 170),
                                );
                                response.add_answer(Record::from_rdata(
                                    query.name,
                                    30,
                                    RData::AAAA(AAAA(synth)),
                                ));
                            }
                            _ => {
                                // Lookup 1's follow-up ipv4only.arpa probe fails.
                                response.metadata.response_code = ResponseCode::Refused;
                            }
                        }
                    } else if query.query_type == RecordType::AAAA {
                        // Pause the pre-rotation AAAA reply until prefix_new has committed.
                        started.notify_one();
                        release.notified().await;
                        response.add_answer(Record::from_rdata(
                            query.name,
                            30,
                            RData::AAAA(AAAA(ambiguous_ip)),
                        ));
                    }
                    let _ = udp_reply.send_to(&response.to_vec().unwrap(), peer).await;
                });
            }
        });

        let mut req = Message::query();
        req.metadata.id = 0x5252;
        req.queries.push(Query::query(
            Name::from_ascii("ambiguous.wild.example.").unwrap(),
            RecordType::AAAA,
        ));
        let udp_query = req.to_vec().unwrap();
        let mut tcp_query = Vec::with_capacity(udp_query.len() + 2);
        tcp_query.extend_from_slice(&u16::try_from(udp_query.len()).unwrap().to_be_bytes());
        tcp_query.extend_from_slice(&udp_query);

        // Exercise both UDP and TCP transports.
        for use_tcp in [false, true] {
            probe_count.store(0, Ordering::Release);
            let registry = Arc::new(nat64::Nat64Registry::new());
            registry.register_network_prefix(configured_nested);
            let resolver = SocketTrustedResolver::with_servers_and_timeouts(
                vec![addr],
                Duration::from_millis(500),
                Duration::from_secs(3),
            )
            .with_nat64_prefixes(vec![configured_nested])
            .with_local_nat64_registry(Arc::clone(&registry));

            // 1. Establish verified prefix_old on the active upstream.
            let initial = resolver.active_nat64_context().await;
            assert_eq!(
                initial.discovery,
                Nat64DiscoveryState::Verified(vec![prefix_old])
            );

            let service = Arc::new(dns64_policy_service(resolver));

            // 2. Start Lookup 1 under prefix_old; wait until its AAAA query is
            // paused in flight on the wire (before confirm_answering_server runs).
            let service_lookup = Arc::clone(&service);
            let query_bytes = if use_tcp {
                tcp_query.clone()
            } else {
                udp_query.clone()
            };
            let lookup_task = tokio::spawn(async move {
                if use_tcp {
                    let framed = wire::handle_tcp_query(&service_lookup, &query_bytes)
                        .await
                        .unwrap();
                    Message::from_vec(&framed[2..]).unwrap()
                } else {
                    let datagram = wire::handle_udp_query(&service_lookup, &query_bytes)
                        .await
                        .unwrap();
                    Message::from_vec(&datagram).unwrap()
                }
            });
            aaaa_started.notified().await;

            // 3. Rotate the same upstream in place to disjoint prefix_new while
            // Lookup 1's AAAA exchange is still on the wire.
            let rotated = service.resolver.active_nat64_context().await;
            assert_eq!(
                rotated.discovery,
                Nat64DiscoveryState::Verified(vec![prefix_new])
            );
            assert_eq!(
                registry.discovery_state(),
                nat64::DiscoveryState::Verified(vec![prefix_new])
            );

            // 4. Release Lookup 1's pre-rotation AAAA reply; its follow-up
            // ipv4only.arpa probe then receives REFUSED. Lookup 1 must not stamp
            // the post-rotation active_epoch or publish the pre-rotation denial.
            release_aaaa.notify_one();
            let reply = lookup_task.await.unwrap();
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "use_tcp={use_tcp}: pre-rotation AAAA with failed follow-up probe must fail closed"
            );
            assert!(
                reply.answers.is_empty(),
                "use_tcp={use_tcp}: pre-rotation AAAA must not publish an eligible mapping"
            );
            assert_eq!(
                registry.discovery_state(),
                nat64::DiscoveryState::Verified(vec![prefix_new]),
                "use_tcp={use_tcp}: failed follow-up probe must not disturb the newly verified prefix"
            );
        }

        task.abort();
    }

    #[tokio::test]
    async fn same_server_translator_change_failed_probe_marks_registry_unverified_and_obsolete_probe_preserves_replacement()
     {
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU8, Ordering};
        use tokio::sync::Notify;

        // Mode values for the single same-address stub resolver:
        // 0 = NoData (Verified([]), native IPv6),
        // 1 = Silent/Timeout (exercises commit_active_probe_unavailable),
        // 2 = ServFail (exercises commit_nat64_discovery Unavailable),
        // 3 = Pause once then ServFail (obsolete failing probe),
        // 4 = Verified(replacement_prefix).
        let mode = Arc::new(AtomicU8::new(0));
        let obsolete_entered = Arc::new(Notify::new());
        let obsolete_release = Arc::new(Notify::new());
        let replacement_prefix: Nat64Prefix = "3fff:6442:1::/96".parse().unwrap();
        let configured_fallback: Nat64Prefix = "3fff:6441:1::/96".parse().unwrap();
        let new_translator_metadata: Ipv6Addr = "3fff:6440:1::a9fe:a9fe".parse().unwrap();
        let native_public_ip: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        let fallback_public_ip: Ipv6Addr = "3fff:6441:1::6810:84e5".parse().unwrap();

        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = udp.local_addr().unwrap();
        let server_udp = Arc::clone(&udp);
        let server_mode = Arc::clone(&mode);
        let server_entered = Arc::clone(&obsolete_entered);
        let server_release = Arc::clone(&obsolete_release);
        let task = tokio::spawn(async move {
            let mut wire_buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = server_udp.recv_from(&mut wire_buf).await {
                let Ok(request) = Message::from_vec(&wire_buf[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let current_mode = server_mode.load(Ordering::Acquire);
                let udp_reply = Arc::clone(&server_udp);
                let entered = Arc::clone(&server_entered);
                let release = Arc::clone(&server_release);
                tokio::spawn(async move {
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    match current_mode {
                        0 => {}      // NoData -> Verified([])
                        1 => return, // Drop packet -> timeout -> commit_active_probe_unavailable
                        2 => {
                            response.metadata.response_code = ResponseCode::ServFail;
                        }
                        3 => {
                            entered.notify_one();
                            release.notified().await;
                            response.metadata.response_code = ResponseCode::ServFail;
                        }
                        _ => {
                            let synth = embed_ipv4_under_96(
                                replacement_prefix,
                                Ipv4Addr::new(192, 0, 0, 170),
                            );
                            response.add_answer(Record::from_rdata(
                                query.name,
                                30,
                                RData::AAAA(AAAA(synth)),
                            ));
                        }
                    }
                    let _ = udp_reply.send_to(&response.to_vec().unwrap(), peer).await;
                });
            }
        });

        let registry = Arc::new(nat64::Nat64Registry::new());
        registry.register_network_prefix(configured_fallback);
        let resolver = Arc::new(
            SocketTrustedResolver::with_servers_and_timeouts(
                vec![addr],
                Duration::from_millis(80),
                Duration::from_millis(300),
            )
            .with_nat64_prefixes(vec![configured_fallback])
            .with_local_nat64_registry(Arc::clone(&registry)),
        );

        // 1. Same-address stub resolver initially verifies no NAT64 prefix (Verified([])).
        let initial = resolver.active_nat64_context_with_token().await.unwrap();
        assert_eq!(
            initial.nat64.discovery,
            Nat64DiscoveryState::Verified(Vec::new())
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(Vec::new())
        );
        assert_eq!(
            registry.classify(new_translator_metadata),
            nat64::Classification::Native
        );

        // 2. Translator behind the same DNS server rotates and the current probe
        // times out (commit_active_probe_unavailable). Process-wide discovery must
        // enter Unverified so explicit proxy checks fail closed on unconfigured IPv6
        // instead of treating a new translator's prefix as Native, while unambiguous
        // configured fallback keeps working.
        mode.store(1, Ordering::Release);
        let after_timeout = resolver.active_nat64_context_with_token().await.unwrap();
        assert_eq!(
            after_timeout.nat64.discovery,
            Nat64DiscoveryState::Unavailable
        );
        assert!(
            after_timeout.upstream_token.is_some(),
            "failed current active probe must still return a committed upstream token"
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Unverified,
            "current probe timeout on same server must mark registry Unverified"
        );
        assert_eq!(
            registry.classify(new_translator_metadata),
            nat64::Classification::Unverified,
            "unconfigured IPv6 must fail closed as Unverified instead of Native"
        );
        assert_eq!(
            registry.classify(native_public_ip),
            nat64::Classification::Unverified
        );
        assert_eq!(
            registry.classify(fallback_public_ip),
            nat64::Classification::Translated(Ipv4Addr::new(104, 16, 132, 229)),
            "unambiguous operator-configured fallback must keep working"
        );

        // 3. Re-verify no-NAT64, then fail via ServFail (commit_nat64_discovery Unavailable).
        mode.store(0, Ordering::Release);
        let re_verified = resolver.active_nat64_context().await;
        assert_eq!(
            re_verified.discovery,
            Nat64DiscoveryState::Verified(Vec::new())
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(Vec::new())
        );

        mode.store(2, Ordering::Release);
        let after_servfail = resolver.active_nat64_context().await;
        assert_eq!(after_servfail.discovery, Nat64DiscoveryState::Unavailable);
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Unverified,
            "current ServFail probe on same server must mark registry Unverified"
        );
        assert_eq!(
            registry.classify(new_translator_metadata),
            nat64::Classification::Unverified
        );
        assert_eq!(
            registry.classify(fallback_public_ip),
            nat64::Classification::Translated(Ipv4Addr::new(104, 16, 132, 229))
        );

        // 4. Start a paused failing probe, commit a newer verified replacement
        // prefix while it is in flight, then release the obsolete failing probe.
        // The obsolete failure must be ignored and leave Verified([replacement_prefix]) intact.
        mode.store(3, Ordering::Release);
        let resolver_obsolete = Arc::clone(&resolver);
        let obsolete_task =
            tokio::spawn(async move { resolver_obsolete.active_nat64_context_with_token().await });
        obsolete_entered.notified().await;

        mode.store(4, Ordering::Release);
        let replacement = resolver.active_nat64_context_with_token().await.unwrap();
        assert_eq!(
            replacement.nat64.discovery,
            Nat64DiscoveryState::Verified(vec![replacement_prefix])
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![replacement_prefix])
        );

        obsolete_release.notify_one();
        let obsolete_result = obsolete_task.await.unwrap().unwrap();
        assert_eq!(
            obsolete_result.nat64.discovery,
            Nat64DiscoveryState::Verified(vec![replacement_prefix]),
            "obsolete failing probe retries onto verified replacement instead of publishing Unavailable"
        );
        assert_eq!(
            registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![replacement_prefix]),
            "obsolete probe failure must leave verified replacement intact in registry"
        );

        // 5. Repeat with an obsolete timeout probe whose wire attempts both time
        // out into commit_active_probe_unavailable after a newer replacement verifies.
        let replacement_prefix_2: Nat64Prefix = "3fff:6442:2::/96".parse().unwrap();
        let both_attempts_dropped = Arc::new(Notify::new());
        let both_attempts_dropped_server = Arc::clone(&both_attempts_dropped);
        let dropped_packets = Arc::new(AtomicU8::new(0));
        let dropped_packets_server = Arc::clone(&dropped_packets);
        let timeout_mode = Arc::new(AtomicU8::new(0));
        let timeout_mode_server = Arc::clone(&timeout_mode);
        let timeout_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let timeout_addr = timeout_udp.local_addr().unwrap();
        let timeout_udp_server = Arc::clone(&timeout_udp);
        let timeout_task = tokio::spawn(async move {
            let mut wire_buf = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = timeout_udp_server.recv_from(&mut wire_buf).await {
                let Ok(request) = Message::from_vec(&wire_buf[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                match timeout_mode_server.load(Ordering::Acquire) {
                    0 => {
                        let mut response = Message::response(request.metadata.id, OpCode::Query);
                        response.queries = request.queries.clone();
                        let _ = timeout_udp_server
                            .send_to(&response.to_vec().unwrap(), peer)
                            .await;
                    }
                    1 => {
                        // Drop both attempts of the obsolete probe so it genuinely
                        // times out into commit_active_probe_unavailable.
                        if dropped_packets_server.fetch_add(1, Ordering::AcqRel) + 1 >= 2 {
                            both_attempts_dropped_server.notify_one();
                        }
                    }
                    _ => {
                        let mut response = Message::response(request.metadata.id, OpCode::Query);
                        response.queries = request.queries.clone();
                        let synth = embed_ipv4_under_96(
                            replacement_prefix_2,
                            Ipv4Addr::new(192, 0, 0, 170),
                        );
                        response.add_answer(Record::from_rdata(
                            query.name,
                            30,
                            RData::AAAA(AAAA(synth)),
                        ));
                        let _ = timeout_udp_server
                            .send_to(&response.to_vec().unwrap(), peer)
                            .await;
                    }
                }
            }
        });

        let timeout_registry = Arc::new(nat64::Nat64Registry::new());
        let timeout_resolver = Arc::new(
            SocketTrustedResolver::with_servers_and_timeouts(
                vec![timeout_addr],
                Duration::from_millis(150),
                Duration::from_millis(250),
            )
            .with_local_nat64_registry(Arc::clone(&timeout_registry)),
        );
        let _ = timeout_resolver.active_nat64_context().await;
        assert_eq!(
            timeout_registry.discovery_state(),
            nat64::DiscoveryState::Verified(Vec::new())
        );

        timeout_mode.store(1, Ordering::Release);
        let obsolete_timeout_resolver = Arc::clone(&timeout_resolver);
        let obsolete_timeout_task = tokio::spawn(async move {
            obsolete_timeout_resolver
                .active_nat64_context_with_token()
                .await
        });
        both_attempts_dropped.notified().await;

        timeout_mode.store(2, Ordering::Release);
        let newer = timeout_resolver
            .active_nat64_context_with_token()
            .await
            .unwrap();
        assert_eq!(
            newer.nat64.discovery,
            Nat64DiscoveryState::Verified(vec![replacement_prefix_2])
        );
        let obsolete_timeout_result = obsolete_timeout_task.await.unwrap().unwrap();
        assert_eq!(
            obsolete_timeout_result.nat64.discovery,
            Nat64DiscoveryState::Verified(vec![replacement_prefix_2]),
            "obsolete timeout probe must recover onto the verified replacement instead of publishing Unavailable"
        );
        assert_eq!(
            timeout_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![replacement_prefix_2]),
            "obsolete timeout probe must leave verified replacement intact in registry"
        );

        timeout_task.abort();
        task.abort();
    }

    #[tokio::test]
    async fn starved_deadline_non_active_server_and_stale_epoch_preserve_verified_replacement() {
        use hickory_proto::rr::rdata::AAAA;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        use tokio::sync::Notify;

        // 1. Starved lookup_deadline during ipv4only.arpa probe fails closed
        // without clearing a verified replacement in Nat64Registry.
        let replacement_prefix: Nat64Prefix = "3fff:6443:1::/96".parse().unwrap();
        let delay_ipv4only = Arc::new(AtomicBool::new(false));
        let delay_ipv4only_server = Arc::clone(&delay_ipv4only);
        let udp_starve = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let starve_addr = udp_starve.local_addr().unwrap();
        let udp_starve_server = Arc::clone(&udp_starve);
        let starve_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_starve_server.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                if name == "ipv4only.arpa" && delay_ipv4only_server.load(Ordering::Acquire) {
                    continue;
                }
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                let ip = if name == "ipv4only.arpa" {
                    embed_ipv4_under_96(replacement_prefix, Ipv4Addr::new(192, 0, 0, 170))
                } else {
                    embed_ipv4_under_96(replacement_prefix, Ipv4Addr::new(104, 16, 132, 229))
                };
                response.add_answer(Record::from_rdata(query.name, 30, RData::AAAA(AAAA(ip))));
                let _ = udp_starve_server
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await;
            }
        });

        let starve_registry = Arc::new(nat64::Nat64Registry::new());
        let starve_resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![starve_addr],
            Duration::from_millis(200),
            Duration::from_millis(400),
        )
        .with_local_nat64_registry(Arc::clone(&starve_registry));
        let verified = starve_resolver
            .active_nat64_context_with_token()
            .await
            .unwrap();
        assert_eq!(
            verified.nat64.discovery,
            Nat64DiscoveryState::Verified(vec![replacement_prefix])
        );
        assert_eq!(
            starve_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![replacement_prefix])
        );

        // Give the lookup only 40ms (< exchange_timeout / 2 = 100ms) while
        // ipv4only.arpa drops packets: the lookup must fail closed with
        // Timeout, while the verified replacement stays intact.
        delay_ipv4only.store(true, Ordering::Release);
        let target = NormalizedName::parse("starved.wild.example").unwrap();
        let starved_deadline = tokio::time::Instant::now() + Duration::from_millis(40);
        let starved_err = starve_resolver
            .resolve_with_context(&target, AddressFamily::Ipv6, Some(starved_deadline))
            .await
            .expect_err("starved ipv4only.arpa probe must fail lookup closed");
        assert!(matches!(starved_err, ResolveError::Timeout));
        assert_eq!(
            starve_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![replacement_prefix]),
            "caller-deadline starvation must not invalidate verified NAT64 replacement"
        );
        starve_task.abort();

        // 2. Non-active server failing ipv4only.arpa in [S1, S2] must not
        // overwrite verified replacement S2.
        let s2_prefix: Nat64Prefix = "3fff:6443:2::/96".parse().unwrap();
        let s1_mode = Arc::new(AtomicU8::new(0)); // 0 = silent, 1 = AAAA ok + ipv4only ServFail
        let s1_mode_server = Arc::clone(&s1_mode);
        let udp_s1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_s1 = udp_s1.local_addr().unwrap();
        let udp_s1_server = Arc::clone(&udp_s1);
        let s1_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_s1_server.recv_from(&mut wire).await {
                if s1_mode_server.load(Ordering::Acquire) == 0 {
                    continue;
                }
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if name == "ipv4only.arpa" {
                    response.metadata.response_code = ResponseCode::ServFail;
                } else {
                    let ip = embed_ipv4_under_96(s2_prefix, Ipv4Addr::new(104, 16, 132, 229));
                    response.add_answer(Record::from_rdata(query.name, 30, RData::AAAA(AAAA(ip))));
                }
                let _ = udp_s1_server
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await;
            }
        });
        let (addr_s2, _state_s2, s2_task) =
            spawn_scripted_dns64_server(&s2_prefix.to_string()).await;

        let failover_registry = Arc::new(nat64::Nat64Registry::new());
        let failover_resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![addr_s1, addr_s2],
            Duration::from_millis(80),
            Duration::from_millis(400),
        )
        .with_local_nat64_registry(Arc::clone(&failover_registry));

        // Fail over to S2 and establish verified replacement on S2.
        let s2_verified = failover_resolver
            .active_nat64_context_with_token()
            .await
            .unwrap();
        assert_eq!(
            s2_verified.nat64.discovery,
            Nat64DiscoveryState::Verified(vec![s2_prefix])
        );
        assert_eq!(
            failover_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![s2_prefix])
        );

        // Now non-active S1 answers AAAA but fails ipv4only.arpa with ServFail.
        // That lookup must fail closed while S2's verified replacement stays intact.
        s1_mode.store(1, Ordering::Release);
        let non_active_name = NormalizedName::parse("nonactive.wild.example").unwrap();
        let non_active_err = failover_resolver
            .resolve_with_context(&non_active_name, AddressFamily::Ipv6, None)
            .await
            .expect_err("failed ipv4only.arpa on non-active server must fail closed");
        assert!(matches!(non_active_err, ResolveError::UpstreamChanged));
        assert_eq!(
            failover_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![s2_prefix]),
            "non-active server probe failure must preserve verified replacement on active server S2"
        );
        s1_task.abort();
        s2_task.abort();

        // 3. Pre-rotation AAAA lookup whose reply arrives after replacement P2
        // commits must not overwrite P2 with stale P1.
        let retired_prefix: Nat64Prefix = "3fff:6443:3::/96".parse().unwrap();
        let fresh_prefix: Nat64Prefix = "3fff:6443:4::/96".parse().unwrap();
        let aaaa_paused = Arc::new(Notify::new());
        let aaaa_release = Arc::new(Notify::new());
        let aaaa_paused_server = Arc::clone(&aaaa_paused);
        let aaaa_release_server = Arc::clone(&aaaa_release);
        let phase = Arc::new(AtomicU8::new(0)); // 0 = retired, 1 = fresh replacement, 2 = stale ipv4only for delayed lookup
        let phase_server = Arc::clone(&phase);
        let udp_epoch = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let epoch_addr = udp_epoch.local_addr().unwrap();
        let udp_epoch_server = Arc::clone(&udp_epoch);
        let epoch_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_epoch_server.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                if name == "delayed-epoch.wild.example" {
                    let paused = Arc::clone(&aaaa_paused_server);
                    let release = Arc::clone(&aaaa_release_server);
                    let udp_reply = Arc::clone(&udp_epoch_server);
                    tokio::spawn(async move {
                        paused.notify_one();
                        release.notified().await;
                        let mut response = Message::response(request.metadata.id, OpCode::Query);
                        response.queries = request.queries.clone();
                        let ip =
                            embed_ipv4_under_96(retired_prefix, Ipv4Addr::new(104, 16, 132, 229));
                        response.add_answer(Record::from_rdata(
                            query.name,
                            30,
                            RData::AAAA(AAAA(ip)),
                        ));
                        let _ = udp_reply.send_to(&response.to_vec().unwrap(), peer).await;
                    });
                    continue;
                }
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                let prefix = match phase_server.load(Ordering::Acquire) {
                    1 => fresh_prefix,
                    _ => retired_prefix,
                };
                let ip = embed_ipv4_under_96(prefix, Ipv4Addr::new(192, 0, 0, 170));
                response.add_answer(Record::from_rdata(query.name, 30, RData::AAAA(AAAA(ip))));
                let _ = udp_epoch_server
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await;
            }
        });

        let epoch_registry = Arc::new(nat64::Nat64Registry::new());
        let epoch_resolver = Arc::new(
            SocketTrustedResolver::with_servers_and_timeouts(
                vec![epoch_addr],
                Duration::from_millis(500),
                Duration::from_millis(1500),
            )
            .with_local_nat64_registry(Arc::clone(&epoch_registry)),
        );
        let init_epoch = epoch_resolver.active_nat64_context().await;
        assert_eq!(
            init_epoch.discovery,
            Nat64DiscoveryState::Verified(vec![retired_prefix])
        );

        let delayed_resolver = Arc::clone(&epoch_resolver);
        let delayed_name = NormalizedName::parse("delayed-epoch.wild.example").unwrap();
        let delayed_task = tokio::spawn(async move {
            delayed_resolver
                .resolve_with_context(&delayed_name, AddressFamily::Ipv6, None)
                .await
        });
        aaaa_paused.notified().await;

        // Commit replacement fresh_prefix while delayed_task holds the pre-rotation active_epoch.
        phase.store(1, Ordering::Release);
        let replaced = epoch_resolver.active_nat64_context().await;
        assert_eq!(
            replaced.discovery,
            Nat64DiscoveryState::Verified(vec![fresh_prefix])
        );
        assert_eq!(
            epoch_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![fresh_prefix])
        );

        // Release delayed_task and have its follow-up ipv4only.arpa observe stale retired_prefix.
        phase.store(2, Ordering::Release);
        aaaa_release.notify_one();
        let delayed_err = delayed_task
            .await
            .unwrap()
            .expect_err("pre-rotation lookup must be rejected instead of overwriting replacement");
        assert!(matches!(delayed_err, ResolveError::UpstreamChanged));
        assert_eq!(
            epoch_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![fresh_prefix]),
            "stale-epoch lookup must not overwrite verified replacement prefix"
        );
        epoch_task.abort();
    }

    #[tokio::test]
    async fn followup_exchange_caller_cutoff_preserves_verified_nat64_while_genuine_timeout_invalidates()
     {
        use hickory_proto::rr::rdata::{AAAA, CNAME};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let prefix_a: Nat64Prefix = "3fff:6445:1::/96".parse().unwrap();

        // 1. Follow-up CNAME hop in probe_nat64_on_server running out of caller
        // time must not clear a verified NAT64 replacement, even when entry
        // remaining time exceeded exchange_timeout / 2.
        // Mode: 0 = direct ipv4only.arpa AAAA, 1 = delayed CNAME + silent hop1,
        // 2 = immediate CNAME + silent dead hop1 (genuine upstream timeout).
        let cname_mode = Arc::new(AtomicU8::new(0));
        let cname_mode_server = Arc::clone(&cname_mode);
        let udp_cname = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cname_addr = udp_cname.local_addr().unwrap();
        let udp_cname_server = Arc::clone(&udp_cname);
        let cname_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_cname_server.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mode = cname_mode_server.load(Ordering::Acquire);
                let udp_reply = Arc::clone(&udp_cname_server);
                tokio::spawn(async move {
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    match (mode, name.as_str()) {
                        (1, "ipv4only.arpa") => {
                            tokio::time::sleep(Duration::from_millis(90)).await;
                            response.add_answer(Record::from_rdata(
                                query.name,
                                30,
                                RData::CNAME(CNAME(
                                    Name::from_ascii("hop1.ipv4only.arpa.").unwrap(),
                                )),
                            ));
                        }
                        (1, "hop1.ipv4only.arpa") => {
                            // Slow healthy upstream (120ms < 200ms exchange_timeout)
                            // that gets cut off by the caller's remaining deadline.
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            let ip = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(192, 0, 0, 170));
                            response.add_answer(Record::from_rdata(
                                query.name,
                                30,
                                RData::AAAA(AAAA(ip)),
                            ));
                        }
                        (2, "ipv4only.arpa") => {
                            response.add_answer(Record::from_rdata(
                                query.name,
                                30,
                                RData::CNAME(CNAME(
                                    Name::from_ascii("dead-hop1.ipv4only.arpa.").unwrap(),
                                )),
                            ));
                        }
                        (2, "dead-hop1.ipv4only.arpa") => return,
                        (_, "ipv4only.arpa") => {
                            let ip = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(192, 0, 0, 170));
                            response.add_answer(Record::from_rdata(
                                query.name,
                                30,
                                RData::AAAA(AAAA(ip)),
                            ));
                        }
                        _ => {
                            let ip =
                                embed_ipv4_under_96(prefix_a, Ipv4Addr::new(104, 16, 132, 229));
                            response.add_answer(Record::from_rdata(
                                query.name,
                                30,
                                RData::AAAA(AAAA(ip)),
                            ));
                        }
                    }
                    let _ = udp_reply.send_to(&response.to_vec().unwrap(), peer).await;
                });
            }
        });

        let cname_registry = Arc::new(nat64::Nat64Registry::new());
        let cname_resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![cname_addr],
            Duration::from_millis(200),
            Duration::from_millis(800),
        )
        .with_local_nat64_registry(Arc::clone(&cname_registry));
        let verified = cname_resolver
            .active_nat64_context_with_token()
            .await
            .unwrap();
        assert_eq!(
            verified.nat64.discovery,
            Nat64DiscoveryState::Verified(vec![prefix_a])
        );

        cname_mode.store(1, Ordering::Release);
        let cname_target = NormalizedName::parse("cname-cutoff.wild.example").unwrap();
        let cname_deadline = tokio::time::Instant::now() + Duration::from_millis(260);
        let err = cname_resolver
            .resolve_with_context(&cname_target, AddressFamily::Ipv6, Some(cname_deadline))
            .await
            .expect_err("follow-up CNAME exchange clipped by caller deadline must fail closed");
        assert!(matches!(err, ResolveError::Timeout));
        assert_eq!(
            cname_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_a]),
            "caller cutoff during follow-up CNAME exchange must not clear verified NAT64 state"
        );

        // 2. Genuine upstream timeout on a follow-up CNAME hop with full budget
        // must still invalidate verification and preserve transition guards.
        let genuine_registry = Arc::new(nat64::Nat64Registry::new());
        let genuine_resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![cname_addr],
            Duration::from_millis(80),
            Duration::from_millis(600),
        )
        .with_local_nat64_registry(Arc::clone(&genuine_registry));
        cname_mode.store(0, Ordering::Release);
        let _ = genuine_resolver
            .active_nat64_context_with_token()
            .await
            .unwrap();
        assert_eq!(
            genuine_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_a])
        );

        cname_mode.store(2, Ordering::Release);
        let genuine_target = NormalizedName::parse("cname-genuine.wild.example").unwrap();
        let genuine_err = genuine_resolver
            .resolve_with_context(&genuine_target, AddressFamily::Ipv6, None)
            .await
            .expect_err("genuine timeout on follow-up CNAME hop must fail lookup closed");
        assert!(matches!(genuine_err, ResolveError::Timeout));
        assert_eq!(
            genuine_registry.discovery_state(),
            nat64::DiscoveryState::Unverified,
            "genuine upstream timeout on follow-up CNAME hop must mark registry Unverified"
        );
        assert_eq!(
            genuine_registry.transition_guard_prefixes(),
            vec![prefix_a],
            "genuine upstream timeout must preserve pre-transition guard prefixes"
        );
        cname_task.abort();

        // 3. Follow-up UDP -> TCP fallback clipped by caller deadline must not
        // clear verified NAT64 state.
        let (udp_trunc_raw, tcp_listener, tcp_addr) = bind_dns_test_server().await;
        let udp_trunc = Arc::new(udp_trunc_raw);
        let trunc_mode = Arc::new(AtomicU8::new(0));
        let trunc_mode_udp = Arc::clone(&trunc_mode);
        let udp_trunc_server = Arc::clone(&udp_trunc);
        let trunc_udp_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_trunc_server.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.queries = request.queries.clone();
                if name == "ipv4only.arpa" && trunc_mode_udp.load(Ordering::Acquire) == 1 {
                    response.metadata.truncation = true;
                } else {
                    let ip = if name == "ipv4only.arpa" {
                        embed_ipv4_under_96(prefix_a, Ipv4Addr::new(192, 0, 0, 170))
                    } else {
                        embed_ipv4_under_96(prefix_a, Ipv4Addr::new(104, 16, 132, 229))
                    };
                    response.add_answer(Record::from_rdata(query.name, 30, RData::AAAA(AAAA(ip))));
                }
                let _ = udp_trunc_server
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await;
            }
        });
        let trunc_tcp_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    let Ok(len) = stream.read_u16().await else {
                        return;
                    };
                    let mut req = vec![0_u8; usize::from(len)];
                    if stream.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let Ok(request) = Message::from_vec(&req) else {
                        return;
                    };
                    // Healthy TCP fallback (150ms < 200ms exchange_timeout),
                    // clipped by the caller's 220ms deadline (110ms per attempt).
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let query = request.queries[0].clone();
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    let ip = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(192, 0, 0, 170));
                    response.add_answer(Record::from_rdata(query.name, 30, RData::AAAA(AAAA(ip))));
                    let wire = response.to_vec().unwrap();
                    let _ = stream.write_u16(u16::try_from(wire.len()).unwrap()).await;
                    let _ = stream.write_all(&wire).await;
                });
            }
        });

        let trunc_registry = Arc::new(nat64::Nat64Registry::new());
        let trunc_resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![tcp_addr],
            Duration::from_millis(200),
            Duration::from_millis(800),
        )
        .with_local_nat64_registry(Arc::clone(&trunc_registry));
        let _ = trunc_resolver
            .active_nat64_context_with_token()
            .await
            .unwrap();
        assert_eq!(
            trunc_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_a])
        );

        trunc_mode.store(1, Ordering::Release);
        let trunc_target = NormalizedName::parse("tcp-cutoff.wild.example").unwrap();
        let trunc_deadline = tokio::time::Instant::now() + Duration::from_millis(220);
        let trunc_err = trunc_resolver
            .resolve_with_context(&trunc_target, AddressFamily::Ipv6, Some(trunc_deadline))
            .await
            .expect_err(
                "truncated UDP -> TCP fallback clipped by caller deadline must fail closed",
            );
        assert!(matches!(trunc_err, ResolveError::Timeout));
        assert_eq!(
            trunc_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_a]),
            "caller cutoff during TCP fallback must not clear verified NAT64 state"
        );
        trunc_udp_task.abort();
        trunc_tcp_task.abort();

        // 4. Follow-up CNAME hop in probe_active_nat64 running out of probe time
        // after a slow hop-0 retry must not clear verified NAT64 state.
        let active_mode = Arc::new(AtomicU8::new(0));
        let active_mode_server = Arc::clone(&active_mode);
        let active_hop0_attempts = Arc::new(AtomicUsize::new(0));
        let active_hop0_server = Arc::clone(&active_hop0_attempts);
        let udp_active = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let active_addr = udp_active.local_addr().unwrap();
        let udp_active_server = Arc::clone(&udp_active);
        let active_task = tokio::spawn(async move {
            let mut wire = [0_u8; MAX_DNS_MESSAGE_BYTES];
            while let Ok((length, peer)) = udp_active_server.recv_from(&mut wire).await {
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                let query = request.queries[0].clone();
                let name = canonical_name(&query.name);
                let mode = active_mode_server.load(Ordering::Acquire);
                let hop0_attempts = Arc::clone(&active_hop0_server);
                let udp_reply = Arc::clone(&udp_active_server);
                tokio::spawn(async move {
                    let mut response = Message::response(request.metadata.id, OpCode::Query);
                    response.queries = request.queries.clone();
                    match (mode, name.as_str()) {
                        (0, "ipv4only.arpa") => {
                            let ip = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(192, 0, 0, 170));
                            response.add_answer(Record::from_rdata(
                                query.name,
                                30,
                                RData::AAAA(AAAA(ip)),
                            ));
                        }
                        (1, "ipv4only.arpa") => {
                            if hop0_attempts.fetch_add(1, Ordering::AcqRel) == 0 {
                                // Drop attempt 0 so hop 0 consumes 200ms.
                                return;
                            }
                            // Reply CNAME after 120ms on attempt 1 (~320ms elapsed,
                            // leaving ~160ms < 2 * 200ms for hop 1).
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            response.add_answer(Record::from_rdata(
                                query.name,
                                30,
                                RData::CNAME(CNAME(
                                    Name::from_ascii("active-hop1.ipv4only.arpa.").unwrap(),
                                )),
                            ));
                        }
                        (1, "active-hop1.ipv4only.arpa") => {
                            // Slow healthy hop 1 (120ms < 200ms exchange_timeout)
                            // cut off by remaining ~160ms probe deadline (~80ms/attempt).
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            let ip = embed_ipv4_under_96(prefix_a, Ipv4Addr::new(192, 0, 0, 170));
                            response.add_answer(Record::from_rdata(
                                query.name,
                                30,
                                RData::AAAA(AAAA(ip)),
                            ));
                        }
                        _ => return,
                    }
                    let _ = udp_reply.send_to(&response.to_vec().unwrap(), peer).await;
                });
            }
        });

        let active_registry = Arc::new(nat64::Nat64Registry::new());
        let active_resolver = SocketTrustedResolver::with_servers_and_timeouts(
            vec![active_addr],
            Duration::from_millis(200),
            Duration::from_millis(480),
        )
        .with_local_nat64_registry(Arc::clone(&active_registry));
        let _ = active_resolver
            .active_nat64_context_with_token()
            .await
            .unwrap();
        assert_eq!(
            active_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_a])
        );

        active_mode.store(1, Ordering::Release);
        let active_err = active_resolver
            .active_nat64_context_with_token()
            .await
            .expect_err(
                "follow-up CNAME exchange clipped by remaining probe budget must fail closed",
            );
        assert!(matches!(active_err, ResolveError::Timeout));
        assert_eq!(
            active_registry.discovery_state(),
            nat64::DiscoveryState::Verified(vec![prefix_a]),
            "timeout from exhausted probe budget on follow-up CNAME hop must not clear verified NAT64 state"
        );
        active_task.abort();
    }
}
