// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::redundant_pub_crate,
    reason = "the crate-private API is consumed by the runtime activation slice"
)]

//! Policy-gated DNS and synthetic resolved-endpoint correlation.
//!
//! The shared supervisor owns DNS eligibility and mapping state. Supported
//! runtimes provide namespace-local DNS and transparent TCP capture sockets.

#![allow(
    dead_code,
    unused_imports,
    reason = "the policy DNS boundary retains metrics and helpers for later runtime integrations"
)]

mod egress;
mod name;
mod resolver;
mod runtime;
mod store;
mod wire;

pub(crate) use egress::{DefaultRoutes, Ipv6EgressDecision, Nat64Setup};
pub(crate) use name::NormalizedName;
pub(crate) use resolver::ResolveError as TrustedResolveError;
pub(crate) use resolver::{
    ActiveNat64Context, AddressFamily, Nat64Classification, Nat64Context, Nat64DiscoveryState,
    ResolvedAnswer, SocketTrustedResolver, TrustedAnswer, TrustedResolver, UpstreamToken,
};
pub(crate) use runtime::{PolicyDnsRuntime, PolicyDnsRuntimeConfig, trusted_resolver};
pub(crate) use store::{
    MappingLookup, MappingLookupError, PolicyEndpointId, PublishError, PublishRequest,
    ResolvedEndpointRecord, ResolvedEndpointStore, StoreConfig, SyntheticPools,
};

use crate::policy_engine::PolicyEngine;
use crate::proxy::destination::{
    DestinationDenialKind, build_validation_plan, filter_resolved_addresses_with_nat64,
};
use crate::proxy::is_host_gateway_alias;
use crate::telemetry::egress_emit;
use openshell_core::host_pattern::HostSelector;
use openshell_ocsf::{
    ActionId, ActivityId, ConfigStateChangeBuilder, DispositionId, Endpoint,
    NetworkActivityBuilder, SeverityId, StateId, StatusId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) const MIN_MAPPING_TTL: Duration = Duration::from_secs(1);
pub(crate) const MAX_MAPPING_TTL: Duration = Duration::from_secs(30);
/// Reserved within the first synthetic IPv4 pool for the sandbox-local API.
/// It is never published as an external endpoint mapping.
pub(crate) const POLICY_LOCAL_ADDRESS: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 18, 0, 1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SyntheticAnswer {
    pub(crate) address: IpAddr,
    pub(crate) ttl: Duration,
    pub(crate) mapping_id: uuid::Uuid,
    pub(crate) mapping_generation: u64,
    pub(crate) policy_generation: u64,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PolicyDnsError {
    #[error("DNS query name is invalid")]
    InvalidName,
    #[error("DNS name is not eligible for policy DNS")]
    Ineligible,
    #[error("trusted host gateway is unavailable for the reserved alias")]
    TrustedGatewayUnavailable,
    #[error("trusted resolver failed: {0}")]
    Resolver(#[from] resolver::ResolveError),
    #[error("no trusted resolver address passed endpoint destination policy")]
    NoValidAddress,
    #[error("policy generation changed before DNS mapping publication")]
    StalePolicy,
    #[error("resolved endpoint mapping could not be published: {0}")]
    Publish(#[from] PublishError),
    #[error("policy DNS eligibility snapshot failed: {0}")]
    Policy(String),
}

/// Policy-gated DNS evaluator and synthetic mapping publisher.
///
/// No socket is bound by this type. A later runtime adapter owns listener and
/// namespace lifecycle and calls the bounded wire helpers in this module.
pub(crate) struct PolicyDnsService<R = SocketTrustedResolver> {
    policy: PolicyEngine,
    resolver: R,
    store: Arc<ResolvedEndpointStore>,
    trusted_host_gateway: Option<IpAddr>,
    refreshes: Mutex<BTreeMap<IpAddr, RefreshLock>>,
}

type RefreshLock = Arc<tokio::sync::Mutex<Option<Instant>>>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ConnectLookupError {
    #[error("transparent destination mapping is unavailable: {0}")]
    Mapping(#[from] MappingLookupError),
    #[error("transparent TCP mapping refresh failed: {0}")]
    Refresh(#[from] PolicyDnsError),
    #[error("transparent TCP mapping refresh recently failed")]
    Backoff,
}

impl ConnectLookupError {
    /// The mapping failure a denial reports. A failed or backed-off refresh
    /// leaves the mapping expired.
    pub(crate) fn mapping_error(&self) -> MappingLookupError {
        match self {
            Self::Mapping(error) => *error,
            Self::Refresh(_) | Self::Backoff => MappingLookupError::Expired,
        }
    }
}

impl<R: TrustedResolver> PolicyDnsService<R> {
    pub(crate) fn new(
        policy: impl Into<PolicyEngine>,
        resolver: R,
        store: Arc<ResolvedEndpointStore>,
        trusted_host_gateway: Option<IpAddr>,
    ) -> Self {
        Self {
            policy: policy.into(),
            resolver,
            store,
            trusted_host_gateway,
            refreshes: Mutex::new(BTreeMap::new()),
        }
    }

    /// Return connection intent, refreshing only expired policy-backed mappings.
    /// The caller must still authorize the process and pin the current mapping.
    pub(crate) async fn lookup_for_connect(
        &self,
        address: IpAddr,
        port: u16,
    ) -> Result<MappingLookup, ConnectLookupError> {
        let lookup = || self.store.lookup_intent(address, port, Instant::now());
        match lookup() {
            Err(MappingLookupError::Expired) => {}
            result => return result.map_err(Into::into),
        }
        let record = self.store.expired_for_connect(address)?;
        // Only known, eligible allocations acquire entries, bounded by the
        // store's allocation budget. Concurrent connects share one refresh.
        let refresh = self
            .refreshes
            .lock()
            .map_err(|_| MappingLookupError::LockPoisoned)?
            .entry(address)
            .or_default()
            .clone();
        let mut failed_at = refresh.lock().await;
        match lookup() {
            Err(MappingLookupError::Expired) => {}
            result => return result.map_err(Into::into),
        }
        if failed_at.is_some_and(|failed| failed.elapsed() < MIN_MAPPING_TTL) {
            return Err(ConnectLookupError::Backoff);
        }
        let answer = self
            .answer_query(
                record.normalized_name.as_str(),
                record.family,
                Instant::now(),
            )
            .await;
        *failed_at = answer.as_ref().err().map(|_| Instant::now());
        let answer = answer?;
        // The refresh is judged by the current policy. A name it no longer
        // approves is staged as an observation at another address.
        if answer.address != record.synthetic_address {
            return Err(MappingLookupError::PolicyChanged.into());
        }
        lookup().map_err(Into::into)
    }

    pub(crate) fn lookup_timeout(&self) -> Duration {
        self.resolver.lookup_timeout()
    }

    pub(crate) fn is_upstream_current(&self, token: UpstreamToken) -> bool {
        self.resolver.is_upstream_current(token)
    }

    /// The live mapping to pin an authorized connection to. Authorization runs
    /// between [`Self::lookup_for_connect`] and this lookup, and a short-lived
    /// mapping can expire meanwhile, so an expired mapping is refreshed here
    /// too. Observations pin no address and are refused.
    pub(crate) async fn lookup_for_pin(
        &self,
        address: IpAddr,
        port: u16,
    ) -> Result<MappingLookup, MappingLookupError> {
        const MAX_REVALIDATION_ATTEMPTS: usize = 3;

        for _ in 0..MAX_REVALIDATION_ATTEMPTS {
            let lookup = self
                .lookup_for_connect(address, port)
                .await
                .map_err(|error| error.mapping_error())?;
            if lookup.record.is_observation() {
                return Err(MappingLookupError::EndpointMismatch);
            }
            if is_host_gateway_alias(lookup.record.normalized_name.as_str())
                || (lookup.record.family != AddressFamily::Ipv6
                    && !lookup.record.pinned_addresses.iter().any(IpAddr::is_ipv6))
            {
                return Ok(lookup);
            }

            let Ok(active) = self.resolver.active_nat64_context_with_token().await else {
                continue;
            };
            // Connection-time NAT64 discovery performs network I/O and can
            // outlast the mapping's lease or race with a concurrent refresh or
            // upstream rotation. Re-read the live mapping and confirm the
            // upstream token stays current before returning the pin context.
            match self.store.lookup_intent(address, port, Instant::now()) {
                Ok(mut current) => {
                    if current.record.is_observation() {
                        return Err(MappingLookupError::EndpointMismatch);
                    }
                    if current.record.mapping_id == lookup.record.mapping_id
                        && current.record.mapping_generation == lookup.record.mapping_generation
                        && current.record.pinned_addresses == lookup.record.pinned_addresses
                        && active
                            .upstream_token
                            .is_none_or(|token| self.resolver.is_upstream_current(token))
                    {
                        current.nat64 = active.nat64;
                        current.upstream_token = active.upstream_token;
                        return Ok(current);
                    }
                }
                Err(MappingLookupError::Expired) => {}
                Err(error) => return Err(error),
            }
        }

        Err(MappingLookupError::Expired)
    }

    pub(crate) async fn answer_query(
        &self,
        raw_name: &str,
        family: AddressFamily,
        now: Instant,
    ) -> Result<SyntheticAnswer, PolicyDnsError> {
        self.answer_query_with_deadline(raw_name, family, now, None)
            .await
    }

    pub(crate) async fn answer_query_with_deadline(
        &self,
        raw_name: &str,
        family: AddressFamily,
        now: Instant,
        lookup_deadline: Option<tokio::time::Instant>,
    ) -> Result<SyntheticAnswer, PolicyDnsError> {
        let started = Instant::now();
        let normalized_name =
            NormalizedName::parse(raw_name).map_err(|_| PolicyDnsError::InvalidName)?;
        if normalized_name.as_str() == crate::policy_local::POLICY_LOCAL_HOST {
            return if family == AddressFamily::Ipv4 {
                Ok(SyntheticAnswer {
                    address: POLICY_LOCAL_ADDRESS.into(),
                    ttl: MAX_MAPPING_TTL,
                    mapping_id: uuid::Uuid::nil(),
                    mapping_generation: 0,
                    policy_generation: self.policy.current_generation(),
                })
            } else {
                Err(PolicyDnsError::Resolver(resolver::ResolveError::NoData))
            };
        }
        if is_host_gateway_alias(normalized_name.as_str()) && self.trusted_host_gateway.is_none() {
            emit_dns_denial(
                &normalized_name,
                "policy_dns_trusted_gateway_unavailable",
                "Policy DNS refused a reserved host-gateway alias because no trusted gateway is configured",
            );
            return Err(PolicyDnsError::TrustedGatewayUnavailable);
        }
        let snapshot = self
            .policy
            .policy_dns_eligibility_snapshot()
            .map_err(|error| PolicyDnsError::Policy(error.to_string()))?;
        let eligible = eligible_endpoints(
            &snapshot.endpoints,
            &normalized_name,
            self.trusted_host_gateway,
        )?;
        if eligible.is_empty() {
            emit_dns_denial(
                &normalized_name,
                "policy_dns_ineligible",
                "Policy DNS refused a name that is not eligible in the active policy",
            );
            // DNS alone cannot identify the requesting executable or intended
            // port. Outside quarantine, stage a contract-free observation so
            // the later TCP attempt can be denied with both and proposed.
            if snapshot.fail_closed || !observation_eligible(&normalized_name) {
                return Err(PolicyDnsError::Ineligible);
            }
            return self.stage_observation(&normalized_name, family, snapshot.generation, now);
        }

        // The trusted resolver is invoked only after the immutable snapshot
        // proved policy eligibility. It never consults sandbox resolver state.
        let endpoint_context = eligible_endpoint_context(&eligible);
        let resolved = if is_host_gateway_alias(normalized_name.as_str()) {
            let address = self
                .trusted_host_gateway
                .filter(|address| family.accepts(*address))
                .ok_or(PolicyDnsError::NoValidAddress)?;
            ResolvedAnswer {
                answer: TrustedAnswer {
                    addresses: vec![address],
                    ttl: MAX_MAPPING_TTL,
                },
                nat64: Nat64Context::from_process_defaults(),
                upstream_token: None,
            }
        } else {
            match self
                .resolver
                .resolve_with_context(&normalized_name, family, lookup_deadline)
                .await
            {
                Ok(answer) => answer,
                Err(error) => {
                    emit_dns_failure(
                        &normalized_name,
                        family,
                        &endpoint_context,
                        snapshot.generation,
                        resolver_failure_detail(&error),
                        "Policy DNS trusted resolver query failed",
                    );
                    return Err(PolicyDnsError::Resolver(error));
                }
            }
        };
        let trusted_answer = resolved.answer;
        let ttl = clamp_mapping_ttl(trusted_answer.ttl);
        // Start the lease after resolution: a TTL-zero answer must still be
        // usable when the trusted resolver takes longer than the TTL floor.
        let now = now + started.elapsed();
        // Pin every answer some eligible endpoint permits on one of its ports.
        // Each connection is filtered again through its own endpoint's rules.
        let mut permitted = BTreeSet::new();
        let mut ports = BTreeSet::new();
        for endpoint in &eligible {
            for &port in &endpoint.ports {
                let Ok(addresses) = filter_resolved_addresses_with_nat64(
                    &endpoint.destination_plan,
                    normalized_name.as_str(),
                    port,
                    &trusted_answer.addresses,
                    &resolved.nat64,
                ) else {
                    continue;
                };
                if !addresses.is_empty() {
                    permitted.extend(addresses);
                    ports.insert(port);
                }
            }
        }
        let pinned_addresses = trusted_answer
            .addresses
            .iter()
            .copied()
            .filter(|address| permitted.contains(address))
            .collect::<Vec<_>>();
        if pinned_addresses.is_empty() {
            emit_dns_denial(
                &normalized_name,
                "policy_dns_no_valid_address",
                "Policy DNS rejected every trusted resolver address",
            );
            return Err(PolicyDnsError::NoValidAddress);
        }
        if family == AddressFamily::Ipv6
            && let Some(token) = resolved.upstream_token
            && !self.resolver.is_upstream_current(token)
        {
            emit_dns_failure(
                &normalized_name,
                family,
                &endpoint_context,
                snapshot.generation,
                "upstream_changed",
                "Policy DNS discarded IPv6 answer because the active upstream changed before publication",
            );
            return Err(PolicyDnsError::Resolver(
                resolver::ResolveError::UpstreamChanged,
            ));
        }

        let request = PublishRequest {
            normalized_name: normalized_name.clone(),
            family,
            policy_generation: snapshot.generation,
            ttl,
            pinned_addresses,
        };
        let record = self.publish_guarded(
            &normalized_name,
            family,
            &endpoint_context,
            snapshot.generation,
            |current_generation| self.store.publish(request, current_generation, now),
        )?;
        emit_mapping_publication(&record, &ports);
        Ok(SyntheticAnswer {
            address: record.synthetic_address,
            ttl,
            mapping_id: record.mapping_id,
            mapping_generation: record.mapping_generation,
            policy_generation: record.policy_generation,
        })
    }

    /// Stage a contract-free observation for a name absent from policy. No
    /// upstream DNS request or egress grant is made.
    fn stage_observation(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
        policy_generation: u64,
        now: Instant,
    ) -> Result<SyntheticAnswer, PolicyDnsError> {
        let record = self
            .publish_guarded(name, family, &[], policy_generation, |current_generation| {
                self.store.publish_observation(
                    name.clone(),
                    family,
                    policy_generation,
                    current_generation,
                    now,
                )
            })
            .map_err(|error| match error {
                // Without capacity, keep the refusal unknown names received
                // before observations existed.
                PolicyDnsError::Publish(
                    PublishError::ObservationBudgetExhausted | PublishError::PoolExhausted,
                ) => PolicyDnsError::Ineligible,
                error => error,
            })?;
        emit_observation_publication(&record);
        Ok(SyntheticAnswer {
            address: record.synthetic_address,
            ttl: MAX_MAPPING_TTL,
            mapping_id: record.mapping_id,
            mapping_generation: record.mapping_generation,
            policy_generation: record.policy_generation,
        })
    }

    /// Publish only while `policy_generation` is current. The store rejects
    /// invalid or stale mappings, exhausted capacity, and a poisoned lock;
    /// every rejection stays observable.
    fn publish_guarded(
        &self,
        name: &NormalizedName,
        family: AddressFamily,
        endpoint_context: &[PolicyEndpointId],
        policy_generation: u64,
        publish: impl FnOnce(u64) -> Result<ResolvedEndpointRecord, PublishError>,
    ) -> Result<ResolvedEndpointRecord, PolicyDnsError> {
        match self
            .policy
            .with_current_generation(policy_generation, publish)
        {
            Ok(Some(Ok(record))) => Ok(record),
            Ok(Some(Err(error))) => {
                emit_dns_failure(
                    name,
                    family,
                    endpoint_context,
                    policy_generation,
                    publication_failure_detail(error),
                    "Policy DNS resolved-endpoint mapping publication failed",
                );
                Err(PolicyDnsError::Publish(error))
            }
            Ok(None) => {
                emit_dns_failure(
                    name,
                    family,
                    endpoint_context,
                    policy_generation,
                    "policy_dns_publication_stale_generation",
                    "Policy DNS discarded a stale resolved-endpoint mapping",
                );
                Err(PolicyDnsError::StalePolicy)
            }
            Err(error) => {
                emit_dns_failure(
                    name,
                    family,
                    endpoint_context,
                    policy_generation,
                    "policy_dns_publication_generation_check_failed",
                    "Policy DNS could not validate the active policy generation before publication",
                );
                Err(PolicyDnsError::Policy(error.to_string()))
            }
        }
    }

    /// The bare store, for tests. Connections look mappings up through
    /// [`Self::lookup_for_connect`] and [`Self::lookup_for_pin`], which refresh
    /// expired mappings.
    #[cfg(test)]
    pub(crate) fn store(&self) -> &Arc<ResolvedEndpointStore> {
        &self.store
    }
}

/// Reserved names keep the plain refusal and never become proposals.
fn observation_eligible(name: &NormalizedName) -> bool {
    name.as_str() != "localhost"
        && !openshell_core::net::is_known_metadata_hostname(name.as_str())
        && !is_host_gateway_alias(name.as_str())
}

struct EligibleEndpoint {
    endpoint_id: PolicyEndpointId,
    ports: Vec<u16>,
    destination_plan: crate::proxy::destination::DestinationValidationPlan,
}

fn eligible_endpoints(
    endpoints: &[crate::policy_types::MatchedEndpoint],
    name: &NormalizedName,
    trusted_host_gateway: Option<IpAddr>,
) -> Result<Vec<EligibleEndpoint>, PolicyDnsError> {
    let mut eligible = Vec::new();
    for endpoint in endpoints {
        if endpoint.endpoint.host.is_empty() {
            continue;
        }
        let pattern = endpoint
            .endpoint
            .host
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let selector = HostSelector::new(std::slice::from_ref(&pattern), &[])
            .map_err(PolicyDnsError::Policy)?;
        if !selector.matches(name.as_str()) {
            continue;
        }
        let ports = record_ports(&endpoint.endpoint);
        if ports.is_empty() {
            continue;
        }
        let raw_allowed_ips = endpoint.endpoint.allowed_ips.clone();
        let exact_declared_host = !pattern.contains('*')
            && pattern == name.as_str()
            && !endpoint.endpoint.advisor_proposed;
        let destination_plan = match build_validation_plan(
            name.as_str(),
            name.as_str(),
            trusted_host_gateway,
            None,
            &raw_allowed_ips,
            exact_declared_host,
            None,
        ) {
            Ok(plan) => plan,
            Err(error) if error.kind == DestinationDenialKind::InternalAddress => continue,
            Err(error) => return Err(PolicyDnsError::Policy(error.reason)),
        };
        eligible.push(EligibleEndpoint {
            endpoint_id: PolicyEndpointId {
                policy_name: endpoint.policy_name.clone(),
                endpoint_index: endpoint.endpoint_index,
            },
            ports,
            destination_plan,
        });
    }
    Ok(eligible)
}

fn eligible_endpoint_context(endpoints: &[EligibleEndpoint]) -> Vec<PolicyEndpointId> {
    let mut endpoint_ids = endpoints
        .iter()
        .map(|endpoint| endpoint.endpoint_id.clone())
        .collect::<Vec<_>>();
    endpoint_ids.sort();
    endpoint_ids.dedup();
    endpoint_ids
}

/// Returns a record's usable ports, sorted and deduplicated, without port 0.
fn record_ports(record: &crate::policy_types::DnsRecord) -> Vec<u16> {
    let mut ports: Vec<u16> = record
        .ports
        .iter()
        .copied()
        .filter(|port| *port != 0)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn clamp_mapping_ttl(ttl: Duration) -> Duration {
    ttl.max(MIN_MAPPING_TTL).min(MAX_MAPPING_TTL)
}

/// A policy DNS decision concerns the queried name, not a connection to it,
/// so the endpoint carries no port.
fn dns_query_endpoint(name: &NormalizedName) -> Endpoint {
    Endpoint {
        domain: Some(name.as_str().to_string()),
        ip: None,
        port: None,
        name: None,
        svc_name: None,
    }
}

fn emit_dns_denial(name: &NormalizedName, detail: &str, message: &str) {
    egress_emit!(build_dns_denial_event(name, detail, message));
}

fn build_dns_denial_event(
    name: &NormalizedName,
    detail: &str,
    message: &str,
) -> openshell_ocsf::OcsfEvent {
    NetworkActivityBuilder::new(openshell_ocsf::ctx::ctx())
        .activity(ActivityId::Refuse)
        .action(ActionId::Denied)
        .disposition(DispositionId::Blocked)
        .severity(SeverityId::Medium)
        .status(StatusId::Failure)
        .dst_endpoint(dns_query_endpoint(name))
        .status_detail(detail)
        .message(message)
        .build()
}

fn resolver_failure_detail(error: &resolver::ResolveError) -> &'static str {
    match error {
        resolver::ResolveError::Timeout => "policy_dns_upstream_timeout",
        resolver::ResolveError::Io(_) => "policy_dns_upstream_io_failed",
        resolver::ResolveError::Oversized => "policy_dns_upstream_oversized_response",
        resolver::ResolveError::Malformed => "policy_dns_upstream_malformed_response",
        resolver::ResolveError::NxDomain => "policy_dns_upstream_nxdomain",
        resolver::ResolveError::Response(_) => "policy_dns_upstream_error_response",
        resolver::ResolveError::NoData => "policy_dns_upstream_no_data",
        resolver::ResolveError::CnameLimit => "policy_dns_upstream_cname_limit",
        resolver::ResolveError::UpstreamChanged => "policy_dns_upstream_changed",
    }
}

fn publication_failure_detail(error: PublishError) -> &'static str {
    match error {
        PublishError::StalePolicy => "policy_dns_publication_stale_generation",
        PublishError::InvalidMapping => "policy_dns_publication_invalid_mapping",
        PublishError::PoolExhausted => "policy_dns_publication_pool_exhausted",
        PublishError::ObservationBudgetExhausted => "policy_dns_observation_budget_exhausted",
        PublishError::LockPoisoned => "policy_dns_publication_store_unavailable",
    }
}

fn build_dns_failure_event(
    name: &NormalizedName,
    family: AddressFamily,
    eligible_endpoints: &[PolicyEndpointId],
    policy_generation: u64,
    detail: &str,
    message: &str,
) -> openshell_ocsf::OcsfEvent {
    let endpoint_context = eligible_endpoints
        .iter()
        .map(|endpoint| {
            serde_json::json!({
                "policy_name": endpoint.policy_name.as_str(),
                "endpoint_index": endpoint.endpoint_index,
            })
        })
        .collect::<Vec<_>>();
    NetworkActivityBuilder::new(openshell_ocsf::ctx::ctx())
        .activity(ActivityId::Refuse)
        .action(ActionId::Denied)
        .disposition(DispositionId::Blocked)
        .severity(SeverityId::Low)
        .status(StatusId::Failure)
        .dst_endpoint(dns_query_endpoint(name))
        .status_detail(detail)
        .unmapped("normalized_name", name.as_str())
        .unmapped("address_family", family.as_str())
        .unmapped(
            "eligible_endpoints",
            serde_json::Value::Array(endpoint_context),
        )
        .unmapped("policy_generation", policy_generation)
        .message(message)
        .build()
}

fn emit_dns_failure(
    name: &NormalizedName,
    family: AddressFamily,
    eligible_endpoints: &[PolicyEndpointId],
    policy_generation: u64,
    detail: &str,
    message: &str,
) {
    egress_emit!(build_dns_failure_event(
        name,
        family,
        eligible_endpoints,
        policy_generation,
        detail,
        message,
    ));
}

fn emit_mapping_publication(record: &ResolvedEndpointRecord, ports: &BTreeSet<u16>) {
    egress_emit!(build_mapping_publication_event(record, ports));
}

fn emit_observation_publication(record: &ResolvedEndpointRecord) {
    egress_emit!(build_observation_publication_event(record));
}

fn build_observation_publication_event(
    record: &ResolvedEndpointRecord,
) -> openshell_ocsf::OcsfEvent {
    ConfigStateChangeBuilder::new(openshell_ocsf::ctx::ctx())
        .severity(SeverityId::Informational)
        .status(StatusId::Success)
        .state(StateId::Enabled, "observation")
        .unmapped("normalized_domain", record.normalized_name.as_str())
        .unmapped("address_family", format!("{:?}", record.family))
        .unmapped("synthetic_ip", record.synthetic_address.to_string())
        .unmapped("policy_generation", record.policy_generation)
        .unmapped("mapping_generation", record.mapping_generation)
        .unmapped("mapping_id", record.mapping_id.to_string())
        .message(format!(
            "Policy DNS staged unapproved name {} synthetic={} for TCP policy review",
            record.normalized_name, record.synthetic_address
        ))
        .build()
}

/// `ports` are the ports the eligible endpoints allowed at publication, for
/// operators; each connection is authorized by the policy current when it is
/// made.
fn build_mapping_publication_event(
    record: &ResolvedEndpointRecord,
    ports: &BTreeSet<u16>,
) -> openshell_ocsf::OcsfEvent {
    let approved_real_ip_candidates = record
        .pinned_addresses
        .iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let allowed_ports = ports.iter().copied().collect::<Vec<_>>();
    let mapping_id = record.mapping_id.to_string();
    let message = format!(
        "Policy DNS mapped {} resolved={} synthetic={} ports={} mapping_id={mapping_id}",
        record.normalized_name,
        approved_real_ip_candidates.join(","),
        record.synthetic_address,
        allowed_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(","),
    );

    ConfigStateChangeBuilder::new(openshell_ocsf::ctx::ctx())
        .severity(SeverityId::Informational)
        .status(StatusId::Success)
        .state(StateId::Enabled, "published")
        .unmapped("normalized_domain", record.normalized_name.as_str())
        .unmapped("address_family", format!("{:?}", record.family))
        .unmapped(
            "approved_real_ip_candidates",
            serde_json::json!(approved_real_ip_candidates),
        )
        .unmapped("synthetic_ip", record.synthetic_address.to_string())
        .unmapped("allowed_ports", serde_json::json!(allowed_ports))
        .unmapped("policy_generation", record.policy_generation)
        .unmapped("mapping_generation", record.mapping_generation)
        .unmapped("mapping_id", mapping_id)
        .message(message)
        .build()
}

/// A policy DNS service whose trusted resolver answers every name with
/// `addresses`, for tests outside this module.
#[cfg(test)]
pub(crate) fn test_service(
    policy: PolicyEngine,
    store: Arc<ResolvedEndpointStore>,
    addresses: Vec<IpAddr>,
) -> PolicyDnsService<impl TrustedResolver> {
    test_service_with_gateway(policy, store, addresses, None)
}

/// [`test_service`] with a trusted host gateway for the reserved alias.
#[cfg(test)]
pub(crate) fn test_service_with_gateway(
    policy: PolicyEngine,
    store: Arc<ResolvedEndpointStore>,
    addresses: Vec<IpAddr>,
    trusted_host_gateway: Option<IpAddr>,
) -> PolicyDnsService<impl TrustedResolver> {
    struct FixedResolver(Vec<IpAddr>);

    impl TrustedResolver for FixedResolver {
        async fn resolve(
            &self,
            _name: &NormalizedName,
            _family: AddressFamily,
        ) -> Result<TrustedAnswer, resolver::ResolveError> {
            Ok(TrustedAnswer {
                addresses: self.0.clone(),
                ttl: MAX_MAPPING_TTL,
            })
        }
    }

    PolicyDnsService::new(
        policy,
        FixedResolver(addresses),
        store,
        trusted_host_gateway,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opa::OpaEngine;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct FakeResolver {
        calls: AtomicUsize,
        answer: TrustedAnswer,
    }

    struct NxDomainResolver;

    impl TrustedResolver for NxDomainResolver {
        async fn resolve(
            &self,
            _name: &NormalizedName,
            _family: AddressFamily,
        ) -> Result<TrustedAnswer, resolver::ResolveError> {
            Err(resolver::ResolveError::NxDomain)
        }
    }

    impl TrustedResolver for FakeResolver {
        async fn resolve(
            &self,
            _name: &NormalizedName,
            _family: AddressFamily,
        ) -> Result<TrustedAnswer, resolver::ResolveError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.answer.clone())
        }
    }

    fn service(policy_yaml: &str, addresses: Vec<IpAddr>) -> PolicyDnsService<FakeResolver> {
        service_with_gateway(policy_yaml, addresses, None)
    }

    fn service_with_opa(
        policy_yaml: &str,
        addresses: Vec<IpAddr>,
        trusted_host_gateway: Option<IpAddr>,
    ) -> (Arc<OpaEngine>, PolicyDnsService<FakeResolver>) {
        let policy = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), policy_yaml)
                .unwrap(),
        );
        let pools = SyntheticPools::new(
            Ipv4Addr::new(198, 18, 0, 1)..=Ipv4Addr::new(198, 18, 0, 8),
            "fd00:1::1".parse::<Ipv6Addr>().unwrap()..="fd00:1::8".parse::<Ipv6Addr>().unwrap(),
        )
        .unwrap();
        let service = PolicyDnsService::new(
            policy.clone(),
            FakeResolver {
                calls: AtomicUsize::new(0),
                answer: TrustedAnswer {
                    addresses,
                    ttl: Duration::from_mins(5),
                },
            },
            Arc::new(ResolvedEndpointStore::new(
                StoreConfig::new(pools, 16).unwrap(),
            )),
            trusted_host_gateway,
        );
        (policy, service)
    }

    fn service_with_gateway(
        policy_yaml: &str,
        addresses: Vec<IpAddr>,
        trusted_host_gateway: Option<IpAddr>,
    ) -> PolicyDnsService<FakeResolver> {
        service_with_opa(policy_yaml, addresses, trusted_host_gateway).1
    }

    #[tokio::test]
    async fn policy_local_resolves_without_an_authored_rule_or_external_lookup() {
        let service = service("network_policies: {}\n", vec![]);
        let answer = service
            .answer_query("PoLiCy.LoCaL.", AddressFamily::Ipv4, Instant::now())
            .await
            .expect("sandbox-local address");
        assert_eq!(answer.address, IpAddr::V4(POLICY_LOCAL_ADDRESS));
        assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 0);
        assert!(matches!(
            service
                .answer_query("policy.local", AddressFamily::Ipv6, Instant::now())
                .await,
            Err(PolicyDnsError::Resolver(resolver::ResolveError::NoData))
        ));
    }

    const BASE_POLICY: &str = r"
network_policies:
  database:
    name: database
    endpoints:
      - { host: db.example, port: 5432, protocol: tcp }
    binaries: [{ path: /usr/bin/psql }]
filesystem_policy: { include_workdir: true, read_only: [], read_write: [] }
landlock: { compatibility: best_effort }
process: { run_as_user: sandbox, run_as_group: sandbox }
";

    struct ScriptedResolver {
        answers: Mutex<std::collections::VecDeque<Result<TrustedAnswer, resolver::ResolveError>>>,
        calls: AtomicUsize,
    }

    impl TrustedResolver for ScriptedResolver {
        async fn resolve(
            &self,
            _: &NormalizedName,
            _: AddressFamily,
        ) -> Result<TrustedAnswer, resolver::ResolveError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected DNS query")
        }
    }

    fn dns_answer(addresses: &[&str]) -> TrustedAnswer {
        TrustedAnswer {
            addresses: addresses.iter().map(|ip| ip.parse().unwrap()).collect(),
            ttl: Duration::ZERO,
        }
    }

    fn scripted_service(
        policy: &str,
        answers: Vec<Result<TrustedAnswer, resolver::ResolveError>>,
    ) -> PolicyDnsService<ScriptedResolver> {
        let base = service(policy, vec![]);
        PolicyDnsService::new(
            base.policy,
            ScriptedResolver {
                answers: Mutex::new(answers.into()),
                calls: AtomicUsize::new(0),
            },
            base.store,
            None,
        )
    }

    async fn expired_answer<R: TrustedResolver>(service: &PolicyDnsService<R>) -> SyntheticAnswer {
        service
            .answer_query(
                "db.example",
                AddressFamily::Ipv4,
                Instant::now().checked_sub(Duration::from_mins(1)).unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn expired_mapping_refresh_validates_backs_off_and_recovers() {
        for (case, failure, sweep) in [
            ("NXDOMAIN", Err(resolver::ResolveError::NxDomain), false),
            ("forbidden address", Ok(dns_answer(&["127.0.0.1"])), true),
        ] {
            let service = scripted_service(
                BASE_POLICY,
                vec![
                    Ok(dns_answer(&["8.8.8.8"])),
                    failure,
                    Ok(dns_answer(&["8.8.4.4"])),
                ],
            );
            let answer = expired_answer(&service).await;
            if sweep {
                assert_eq!(service.store.expire(Instant::now()).unwrap(), 1);
            }
            assert!(
                matches!(
                    service.lookup_for_connect(answer.address, 5432).await,
                    Err(ConnectLookupError::Refresh(_))
                ),
                "{case}"
            );
            assert!(matches!(
                service.store.lookup(answer.address, 5432, Instant::now()),
                Err(MappingLookupError::Expired)
            ));
            assert!(matches!(
                service.lookup_for_connect(answer.address, 5432).await,
                Err(ConnectLookupError::Backoff)
            ));
            assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 2);

            tokio::time::sleep(Duration::from_millis(1100)).await;
            let recovered = service
                .lookup_for_connect(answer.address, 5432)
                .await
                .unwrap();
            assert_eq!(recovered.record.synthetic_address, answer.address);
            assert_ne!(recovered.record.mapping_id, answer.mapping_id);
            assert_eq!(
                recovered.record.pinned_addresses,
                ["8.8.4.4".parse::<IpAddr>().unwrap()]
            );
            let reused = service
                .lookup_for_connect(answer.address, 5432)
                .await
                .unwrap();
            assert_eq!(reused.record.mapping_id, recovered.record.mapping_id);
            assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 3);
        }
    }

    #[tokio::test]
    async fn expired_partial_mapping_recovers_every_policy_eligible_port() {
        let policy = BASE_POLICY.replace(
            "- { host: db.example, port: 5432, protocol: tcp }",
            "- { host: db.example, port: 5432, protocol: tcp, allowed_ips: [8.8.8.8/32] }\n      - { host: db.example, port: 443, protocol: tcp, allowed_ips: [8.8.4.4/32] }",
        );
        let service = scripted_service(
            &policy,
            vec![
                Ok(dns_answer(&["8.8.8.8", "8.8.4.4"])),
                Ok(dns_answer(&["8.8.8.8"])),
                Ok(dns_answer(&["8.8.8.8", "8.8.4.4"])),
            ],
        );
        let answer = expired_answer(&service).await;
        let refreshed = service
            .lookup_for_connect(answer.address, 5432)
            .await
            .unwrap();
        assert_eq!(
            refreshed.record.pinned_addresses,
            ["8.8.8.8".parse::<IpAddr>().unwrap()]
        );
        // A live mapping serves every port; each connection is pinned to the
        // addresses its own endpoint permits.
        let live = service
            .lookup_for_connect(answer.address, 443)
            .await
            .unwrap();
        assert_eq!(live.record.mapping_id, refreshed.record.mapping_id);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(service.store.expire(Instant::now()).unwrap(), 1);
        let recovered = service
            .lookup_for_connect(answer.address, 443)
            .await
            .unwrap();
        assert_eq!(
            recovered.record.pinned_addresses,
            [
                "8.8.8.8".parse::<IpAddr>().unwrap(),
                "8.8.4.4".parse().unwrap()
            ]
        );
        assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn connect_lookup_rejects_ineligible_refresh_without_dns() {
        for case in ["expired observation", "policy revoked"] {
            let (opa, service) =
                service_with_opa(BASE_POLICY, vec!["8.8.8.8".parse().unwrap()], None);
            let answer = expired_answer(&service).await;
            let (address, expected) = if case == "expired observation" {
                let observed = service
                    .answer_query(
                        "unknown.example",
                        AddressFamily::Ipv4,
                        Instant::now().checked_sub(Duration::from_mins(1)).unwrap(),
                    )
                    .await
                    .unwrap();
                (observed.address, MappingLookupError::Expired)
            } else {
                opa.reload(
                    include_str!("../../data/sandbox-policy.rego"),
                    "network_policies: {}\n",
                )
                .unwrap();
                (answer.address, MappingLookupError::PolicyChanged)
            };
            let result = service.lookup_for_connect(address, 5432).await;
            assert!(
                matches!(result, Err(ConnectLookupError::Mapping(error)) if error == expected),
                "{case}: {result:?}"
            );
            assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 1, "{case}");
        }
    }

    #[tokio::test]
    async fn concurrent_expired_connections_share_one_refresh() {
        let base = service(BASE_POLICY, vec!["8.8.8.8".parse().unwrap()]);
        let answer = expired_answer(&base).await;
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let service = Arc::new(PolicyDnsService::new(
            base.policy,
            BlockingResolver {
                started: started.clone(),
                release: release.clone(),
            },
            base.store,
            None,
        ));
        let mut connects = Vec::new();
        for _ in 0..16 {
            let service = service.clone();
            connects.push(tokio::spawn(async move {
                service.lookup_for_connect(answer.address, 5432).await
            }));
        }
        started.notified().await;
        // Resolution takes longer than the fresh answer's one-second floor.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut mapping_id = None;
            for connect in connects {
                let mapping = connect.await.unwrap().unwrap();
                assert_eq!(
                    *mapping_id.get_or_insert(mapping.record.mapping_id),
                    mapping.record.mapping_id
                );
            }
        })
        .await
        .expect("one DNS response must satisfy all waiting connects");
    }

    /// Authorization runs between the connect lookup and the pin lookup. A
    /// TTL-0 mapping that expires in between is refreshed, not refused.
    #[tokio::test]
    async fn pin_lookup_refreshes_a_mapping_that_expired_during_authorization() {
        let service = scripted_service(
            BASE_POLICY,
            vec![Ok(dns_answer(&["8.8.8.8"])), Ok(dns_answer(&["8.8.4.4"]))],
        );
        let answer = service
            .answer_query("db.example", AddressFamily::Ipv4, Instant::now())
            .await
            .unwrap();
        let connect = service
            .lookup_for_connect(answer.address, 5432)
            .await
            .unwrap();
        assert_eq!(connect.record.mapping_id, answer.mapping_id);

        tokio::time::sleep(MIN_MAPPING_TTL + Duration::from_millis(100)).await;
        let pinned = service.lookup_for_pin(answer.address, 5432).await.unwrap();
        assert_eq!(pinned.record.synthetic_address, answer.address);
        assert_ne!(pinned.record.mapping_id, answer.mapping_id);
        assert_eq!(
            pinned.record.pinned_addresses,
            ["8.8.4.4".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn pin_lookup_refuses_an_observation() {
        let service = service(BASE_POLICY, vec![]);
        let observed = service
            .answer_query("unknown.example", AddressFamily::Ipv4, Instant::now())
            .await
            .unwrap();
        assert_eq!(
            service.lookup_for_pin(observed.address, 443).await.err(),
            Some(MappingLookupError::EndpointMismatch)
        );
    }

    #[tokio::test]
    async fn policy_revocation_during_expired_mapping_refresh_fails_closed() {
        let (opa, base) = service_with_opa(BASE_POLICY, vec!["8.8.8.8".parse().unwrap()], None);
        let answer = expired_answer(&base).await;
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let service = Arc::new(PolicyDnsService::new(
            base.policy,
            BlockingResolver {
                started: started.clone(),
                release: release.clone(),
            },
            base.store,
            None,
        ));
        let refreshing = service.clone();
        let connect =
            tokio::spawn(async move { refreshing.lookup_for_connect(answer.address, 5432).await });
        started.notified().await;
        opa.reload(
            include_str!("../../data/sandbox-policy.rego"),
            "network_policies: {}\n",
        )
        .unwrap();
        release.notify_one();
        assert!(connect.await.unwrap().is_err());
        assert!(
            service
                .lookup_for_connect(answer.address, 5432)
                .await
                .is_err()
        );
    }

    fn eligible_contract(
        endpoints: &[EligibleEndpoint],
    ) -> Vec<(
        PolicyEndpointId,
        Vec<u16>,
        crate::proxy::destination::DestinationValidationPlan,
    )> {
        endpoints
            .iter()
            .map(|endpoint| {
                (
                    endpoint.endpoint_id.clone(),
                    endpoint.ports.clone(),
                    endpoint.destination_plan.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn eligibility_tracks_dns_contract_and_endpoint_identity_changes() {
        use crate::policy_types::{DnsRecord, EndpointProtocol, MatchedEndpoint};

        let endpoint = MatchedEndpoint {
            policy_name: "database".into(),
            endpoint_index: 0,
            endpoint: DnsRecord {
                host: "*.example".into(),
                ports: vec![5432],
                protocol: EndpointProtocol::Tcp,
                allowed_ips: vec!["10.0.0.0/8".into()],
                advisor_proposed: false,
            },
        };
        let identity = |endpoint| {
            eligible_contract(
                &eligible_endpoints(
                    &[endpoint],
                    &NormalizedName::parse("db.example").unwrap(),
                    None,
                )
                .unwrap(),
            )
        };
        let original = identity(endpoint.clone());
        for field in [
            "policy_name",
            "endpoint_index",
            "host",
            "ports",
            "allowed_ips",
        ] {
            let mut changed = endpoint.clone();
            match field {
                "policy_name" => changed.policy_name = "renamed".into(),
                "endpoint_index" => changed.endpoint_index = 1,
                "host" => changed.endpoint.host = "other.example".into(),
                "ports" => changed.endpoint.ports.push(5433),
                "allowed_ips" => changed.endpoint.allowed_ips = vec!["10.1.0.0/16".into()],
                _ => unreachable!(),
            }
            assert_ne!(
                identity(changed),
                original,
                "{field} must change the eligible contract"
            );
        }
    }

    #[test]
    fn eligibility_ignores_request_rules_settings_and_policy_hash_changes() {
        let yaml = r#"
version: 1
network_policies:
  api:
    endpoints:
      - host: api.example
        port: 443
        protocol: rest
        rules:
          - allow: { method: GET, path: "/v1/**" }
    binaries: [{ path: /usr/bin/curl }]
"#;
        let identity = |yaml: &str| {
            let policy = openshell_policy::parse_sandbox_policy(yaml).unwrap();
            let hash = openshell_core::policy_identity::deterministic_policy_hash(&policy);
            let snapshot = OpaEngine::from_proto(&policy)
                .unwrap()
                .policy_dns_eligibility_snapshot()
                .unwrap();
            assert_eq!(snapshot.endpoints.len(), 1);
            let eligible = eligible_endpoints(
                &snapshot.endpoints,
                &NormalizedName::parse("api.example").unwrap(),
                None,
            )
            .unwrap();
            (eligible_contract(&eligible), hash)
        };
        let (original, original_hash) = identity(yaml);
        for changed in [
            yaml.replace("GET", "POST"),
            yaml.replace("/v1/**", "/v2/**"),
            yaml.replace(
                "protocol: rest",
                "protocol: rest\n        enforcement: audit",
            ),
            yaml.replace("protocol: rest", "protocol: rest\n        tls: skip"),
            yaml.replace("/usr/bin/curl", "/usr/bin/wget"),
        ] {
            let (changed_identity, changed_hash) = identity(&changed);
            assert_ne!(changed_hash, original_hash);
            assert_eq!(changed_identity, original);
        }
    }

    #[tokio::test]
    async fn stages_unknown_name_without_upstream_resolution() {
        let service = service(BASE_POLICY, vec!["8.8.8.8".parse().unwrap()]);
        let answer = service
            .answer_query("other.example", AddressFamily::Ipv4, Instant::now())
            .await
            .expect("unapproved name receives a local synthetic address");
        assert!(
            service
                .store
                .lookup_intent(answer.address, 80, Instant::now())
                .is_ok()
        );
        assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unknown_name_correlates_without_authorizing_a_port() {
        let service = service(BASE_POLICY, vec!["8.8.8.8".parse().unwrap()]);
        let now = Instant::now();
        let answer = service
            .answer_query("PyPI.org", AddressFamily::Ipv4, now)
            .await
            .expect("synthetic observation address");
        assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 0);
        assert!(matches!(
            service.store.lookup(answer.address, 80, now),
            Err(MappingLookupError::EndpointMismatch)
        ));
        let intent = service
            .store
            .lookup_intent(answer.address, 80, now)
            .expect("name available for a later denied connection");
        assert_eq!(intent.record.normalized_name.as_str(), "pypi.org");
        assert!(intent.record.is_observation());
    }

    #[tokio::test]
    async fn reserved_names_and_quarantine_are_refused_without_spending_the_budget() {
        let service = service_with_gateway(
            BASE_POLICY,
            Vec::new(),
            Some(IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1))),
        );
        let now = Instant::now();
        for name in [
            "localhost",
            "metadata.google.internal",
            "host.openshell.internal",
        ] {
            assert!(
                matches!(
                    service.answer_query(name, AddressFamily::Ipv4, now).await,
                    Err(PolicyDnsError::Ineligible)
                ),
                "{name} must stay refused"
            );
        }

        service
            .policy
            .enter_fail_closed("invalid candidate")
            .unwrap();
        assert!(matches!(
            service
                .answer_query("pypi.org", AddressFamily::Ipv4, now)
                .await,
            Err(PolicyDnsError::Ineligible)
        ));
        service.policy.exit_fail_closed().unwrap();

        // This pool admits two observations; none were spent above.
        for name in ["pypi.org", "files.pythonhosted.org"] {
            service
                .answer_query(name, AddressFamily::Ipv4, now)
                .await
                .expect("observation budget remains available");
        }
        assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn exhausted_observation_budget_refuses_only_new_unknown_names() {
        let service = service(BASE_POLICY, vec!["203.0.113.8".parse().unwrap()]);
        let now = Instant::now();
        let first = service
            .answer_query("first.example", AddressFamily::Ipv4, now)
            .await
            .unwrap();
        service
            .answer_query("second.example", AddressFamily::Ipv4, now)
            .await
            .unwrap();

        assert!(matches!(
            service
                .answer_query("third.example", AddressFamily::Ipv4, now)
                .await,
            Err(PolicyDnsError::Ineligible)
        ));
        let refreshed = service
            .answer_query("first.example", AddressFamily::Ipv4, now)
            .await
            .expect("a staged name keeps its observation");
        assert_eq!(refreshed.address, first.address);
        service
            .answer_query("db.example", AddressFamily::Ipv4, now)
            .await
            .expect("policy-backed names keep their reserved capacity");
    }

    struct OcsfCapture(Arc<Mutex<Vec<serde_json::Value>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for OcsfCapture {
        fn on_event(&self, _: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            if let Some(event) = openshell_ocsf::tracing_layers::clone_current_event() {
                self.0
                    .lock()
                    .unwrap()
                    .push(serde_json::to_value(&event).unwrap());
            }
        }
    }

    #[tokio::test]
    async fn unknown_names_keep_the_ineligible_denial_event() {
        use tracing_subscriber::layer::SubscriberExt as _;

        const CHILD: &str = "OPENSHELL_TEST_POLICY_DNS_EVENTS_CHILD";
        // Tracing callsite interest is process-wide, so concurrent tests with
        // other subscribers can disable this thread's capture. Exercise the
        // service in an isolated test process with the same executable.
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "policy_dns::tests::unknown_names_keep_the_ineligible_denial_event",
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

        let service = service(BASE_POLICY, Vec::new());
        let events = Arc::new(Mutex::new(Vec::new()));
        let _subscriber = tracing::subscriber::set_default(
            tracing_subscriber::registry().with(OcsfCapture(Arc::clone(&events))),
        );
        let drain = || {
            events
                .lock()
                .unwrap()
                .drain(..)
                .map(|event| {
                    event["status_detail"]
                        .as_str()
                        .or_else(|| event["state"].as_str())
                        .unwrap_or_default()
                        .to_string()
                })
                .collect::<Vec<_>>()
        };
        let now = Instant::now();

        for name in ["first.example", "second.example"] {
            service
                .answer_query(name, AddressFamily::Ipv4, now)
                .await
                .unwrap();
            assert_eq!(drain(), ["policy_dns_ineligible", "observation"], "{name}");
        }
        assert!(
            service
                .answer_query("third.example", AddressFamily::Ipv4, now)
                .await
                .is_err()
        );
        assert_eq!(
            drain(),
            [
                "policy_dns_ineligible",
                "policy_dns_observation_budget_exhausted"
            ]
        );
        service
            .policy
            .enter_fail_closed("invalid candidate")
            .unwrap();
        assert!(
            service
                .answer_query("fourth.example", AddressFamily::Ipv4, now)
                .await
                .is_err()
        );
        assert_eq!(drain(), ["policy_dns_ineligible"]);
    }

    #[test]
    fn dns_denial_names_the_query_without_a_port() {
        let event = build_dns_denial_event(
            &NormalizedName::parse("blocked.invalid").unwrap(),
            "policy_dns_ineligible",
            "Policy DNS refused a name that is not eligible in the active policy",
        );

        assert_eq!(
            event.format_shorthand(),
            "NET:REFUSE [MED] DENIED blocked.invalid [reason:policy_dns_ineligible]"
        );
        assert_eq!(
            serde_json::to_value(event).unwrap()["dst_endpoint"],
            serde_json::json!({"domain": "blocked.invalid"})
        );
    }

    #[test]
    fn observation_event_correlates_the_name_with_its_synthetic_address() {
        let store = ResolvedEndpointStore::new(
            StoreConfig::new(
                SyntheticPools::new(
                    Ipv4Addr::new(198, 18, 0, 1)..=Ipv4Addr::new(198, 18, 0, 8),
                    "fd00:1::1".parse::<Ipv6Addr>().unwrap()
                        ..="fd00:1::8".parse::<Ipv6Addr>().unwrap(),
                )
                .unwrap(),
                16,
            )
            .unwrap(),
        );
        let record = store
            .publish_observation(
                NormalizedName::parse("pypi.org").unwrap(),
                AddressFamily::Ipv4,
                3,
                3,
                Instant::now(),
            )
            .unwrap();

        let json = serde_json::to_value(build_observation_publication_event(&record)).unwrap();

        assert_eq!(json["state"], "observation");
        assert_eq!(json["unmapped"]["normalized_domain"], "pypi.org");
        assert_eq!(json["unmapped"]["synthetic_ip"], "198.18.0.1");
        assert_eq!(json["unmapped"]["policy_generation"], 3);
    }

    #[tokio::test]
    async fn eligible_nxdomain_fails_without_publishing_a_mapping() {
        let policy = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), BASE_POLICY)
                .unwrap(),
        );
        let pools = SyntheticPools::new(
            Ipv4Addr::new(198, 18, 0, 1)..=Ipv4Addr::new(198, 18, 0, 1),
            "fd00:1::1".parse::<Ipv6Addr>().unwrap()..="fd00:1::1".parse::<Ipv6Addr>().unwrap(),
        )
        .unwrap();
        let store = Arc::new(ResolvedEndpointStore::new(
            StoreConfig::new(pools, 1).unwrap(),
        ));
        let service = PolicyDnsService::new(policy, NxDomainResolver, store.clone(), None);

        let result = service
            .answer_query("DB.EXAMPLE.", AddressFamily::Ipv4, Instant::now())
            .await;

        assert!(matches!(
            result,
            Err(PolicyDnsError::Resolver(resolver::ResolveError::NxDomain))
        ));
        assert!(matches!(
            store.lookup("198.18.0.1".parse().unwrap(), 5432, Instant::now()),
            Err(MappingLookupError::Missing)
        ));
    }

    #[tokio::test]
    async fn eligible_name_filters_answers_and_publishes_bounded_mapping() {
        let service = service(
            BASE_POLICY,
            vec!["127.0.0.1".parse().unwrap(), "10.2.3.4".parse().unwrap()],
        );
        let now = Instant::now();
        let answer = service
            .answer_query("DB.EXAMPLE.", AddressFamily::Ipv4, now)
            .await
            .unwrap();
        assert_eq!(answer.ttl, MAX_MAPPING_TTL);
        let mapping = service.store.lookup(answer.address, 5432, now).unwrap();
        assert_eq!(mapping.record.normalized_name.as_str(), "db.example");
        assert_eq!(
            mapping.record.pinned_addresses,
            ["10.2.3.4".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn mapping_publication_ocsf_exposes_correlatable_resolution_chain() {
        let service = service(
            BASE_POLICY,
            vec!["10.2.3.5".parse().unwrap(), "10.2.3.4".parse().unwrap()],
        );
        let now = Instant::now();
        let answer = service
            .answer_query("DB.EXAMPLE.", AddressFamily::Ipv4, now)
            .await
            .unwrap();
        let mapping = service.store.lookup(answer.address, 5432, now).unwrap();

        let event = build_mapping_publication_event(&mapping.record, &BTreeSet::from([5432]));
        let json = event.to_json().unwrap();
        let unmapped = &json["unmapped"];
        assert_eq!(unmapped["normalized_domain"], "db.example");
        assert_eq!(unmapped["synthetic_ip"], answer.address.to_string());
        assert_eq!(unmapped["allowed_ports"], serde_json::json!([5432]));
        assert_eq!(
            unmapped["approved_real_ip_candidates"],
            serde_json::json!(["10.2.3.4", "10.2.3.5"])
        );
        assert_eq!(unmapped["mapping_id"], answer.mapping_id.to_string());
        assert_eq!(unmapped["mapping_generation"], answer.mapping_generation);
        assert_eq!(unmapped["policy_generation"], answer.policy_generation);

        let shorthand = event.format_shorthand();
        assert!(shorthand.contains("Policy DNS mapped db.example"));
        assert!(shorthand.contains("resolved=10.2.3.4,10.2.3.5"));
        assert!(shorthand.contains(&format!("synthetic={}", answer.address)));
        assert!(shorthand.contains(&format!("mapping_id={}", answer.mapping_id)));
    }

    #[tokio::test]
    async fn wildcard_is_eligible_but_uses_public_only_destination_rules() {
        let yaml = BASE_POLICY.replace("db.example", "'*.example.com'");
        let service = service(&yaml, vec!["10.2.3.4".parse().unwrap()]);
        let result = service
            .answer_query("db.example.com", AddressFamily::Ipv4, Instant::now())
            .await;
        assert!(matches!(result, Err(PolicyDnsError::NoValidAddress)));
    }

    #[tokio::test]
    async fn numeric_private_name_keeps_only_the_exact_endpoint_contract() {
        let wildcard = "      - { host: '**.*.*', port: 443, protocol: tcp }";
        let exact = "      - { host: 10.2.3.4, port: 8443, protocol: tcp }";
        for endpoints in [
            format!("{wildcard}\n{exact}"),
            format!("{exact}\n{wildcard}"),
        ] {
            let yaml = BASE_POLICY.replace(
                "      - { host: db.example, port: 5432, protocol: tcp }",
                &endpoints,
            );
            let ip = "10.2.3.4".parse::<IpAddr>().unwrap();
            let service = service(&yaml, vec![ip]);
            let now = Instant::now();
            let answer = service
                .answer_query("10.2.3.4.", AddressFamily::Ipv4, now)
                .await
                .expect("the exact endpoint must retain its private address grant");
            let mapping = service.store.lookup(answer.address, 8443, now).unwrap();
            assert_eq!(mapping.record.pinned_addresses, [ip]);
            // Only the exact endpoint grants the private literal: a connection
            // decided by the wildcard (port 443) reaches no pinned address.
            let exact =
                build_validation_plan("10.2.3.4", "10.2.3.4", None, None, &[], true, None).unwrap();
            assert!(mapping.pinned_plan(&exact).is_ok());
            let denial =
                build_validation_plan("10.2.3.4", "10.2.3.4", None, None, &[], false, None)
                    .expect_err("a wildcard cannot authorize an internal IP literal");
            assert_eq!(denial.kind, DestinationDenialKind::InternalAddress);
        }
    }

    #[tokio::test]
    async fn wildcard_numeric_private_name_has_no_egress_contract() {
        let yaml = BASE_POLICY.replace("db.example", "'**.*.*'");
        for address in ["10.2.3.4", "8.8.8.8"] {
            let service = service(&yaml, vec![address.parse().unwrap()]);
            let now = Instant::now();
            let answer = service
                .answer_query("10.2.3.4.", AddressFamily::Ipv4, now)
                .await
                .expect("an ineligible numeric name can only stage an observation");
            assert!(matches!(
                service.store.lookup(answer.address, 5432, now),
                Err(MappingLookupError::EndpointMismatch)
            ));
            let intent = service
                .store
                .lookup_intent(answer.address, 5432, now)
                .unwrap();
            assert!(intent.record.is_observation());
            assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn numeric_public_name_keeps_literal_address_and_control_plane_port_checks() {
        for (port, address) in [(5432, "1.1.1.1"), (6443, "8.8.8.8")] {
            let yaml = BASE_POLICY
                .replace("db.example", "'**.*.*'")
                .replace("port: 5432", &format!("port: {port}"));
            let service = service(&yaml, vec![address.parse().unwrap()]);
            assert!(matches!(
                service
                    .answer_query("8.8.8.8.", AddressFamily::Ipv4, Instant::now())
                    .await,
                Err(PolicyDnsError::NoValidAddress)
            ));
        }
    }

    #[test]
    fn malformed_allowed_ips_remains_a_policy_error() {
        use crate::policy_types::{DnsRecord, EndpointProtocol, MatchedEndpoint};

        let endpoints = [MatchedEndpoint {
            policy_name: "database".to_string(),
            endpoint_index: 0,
            endpoint: DnsRecord {
                host: "db.example".to_string(),
                ports: vec![5432],
                protocol: EndpointProtocol::None,
                allowed_ips: vec!["not-an-ip".to_string()],
                advisor_proposed: false,
            },
        }];
        assert!(matches!(
            eligible_endpoints(
                &endpoints,
                &NormalizedName::parse("db.example").unwrap(),
                None
            ),
            Err(PolicyDnsError::Policy(_))
        ));
    }

    #[tokio::test]
    async fn advisor_endpoints_filter_private_answers_without_losing_public_or_explicit_ips() {
        for protocol in [
            "",
            "tcp",
            "rest, access: read-only",
            "rest, access: read-only, tls: skip",
        ] {
            for (family, private, public) in [
                (AddressFamily::Ipv4, "10.2.3.4", "8.8.8.8"),
                (AddressFamily::Ipv6, "fd12::4", "2001:4860:4860::8888"),
            ] {
                let private = private.parse::<IpAddr>().unwrap();
                let public = public.parse::<IpAddr>().unwrap();
                let yaml = BASE_POLICY.replace(
                    "protocol: tcp",
                    &format!("protocol: {protocol}, advisor_proposed: true"),
                );
                let yaml = yaml.replace("protocol: , ", "");
                let private_only = service(&yaml, vec![private]);
                assert!(
                    matches!(
                        private_only
                            .answer_query("db.example", family, Instant::now())
                            .await,
                        Err(PolicyDnsError::NoValidAddress)
                    ),
                    "{protocol}: {private}"
                );
                for addresses in [vec![public], vec![private, public]] {
                    let service = service(&yaml, addresses);
                    let now = Instant::now();
                    let answer = service
                        .answer_query("db.example", family, now)
                        .await
                        .unwrap();
                    let mapping = service.store.lookup(answer.address, 5432, now).unwrap();
                    assert_eq!(mapping.record.pinned_addresses, [public]);
                }
                // Explicit narrow address permission retains its usual precedence.
                let yaml = yaml.replace(
                    "advisor_proposed: true",
                    &format!("advisor_proposed: true, allowed_ips: ['{private}']"),
                );
                let service = service(&yaml, vec![private, public]);
                let now = Instant::now();
                let answer = service
                    .answer_query("db.example", family, now)
                    .await
                    .unwrap();
                let mapping = service.store.lookup(answer.address, 5432, now).unwrap();
                assert_eq!(mapping.record.pinned_addresses, [private]);
            }
        }
    }

    #[tokio::test]
    async fn allowed_ips_filters_each_answer_without_rejecting_usable_addresses() {
        let yaml =
            BASE_POLICY.replace("protocol: tcp", "protocol: tcp, allowed_ips: [10.2.0.0/16]");
        let service = service(
            &yaml,
            vec!["10.3.4.5".parse().unwrap(), "10.2.3.4".parse().unwrap()],
        );
        let now = Instant::now();
        let answer = service
            .answer_query("db.example", AddressFamily::Ipv4, now)
            .await
            .unwrap();
        let mapping = service.store.lookup(answer.address, 5432, now).unwrap();
        assert_eq!(
            mapping.record.pinned_addresses,
            ["10.2.3.4".parse::<IpAddr>().unwrap()]
        );
    }

    const HOST_GATEWAY_POLICY: &str = r"
network_policies:
  gateway:
    name: gateway
    endpoints:
      - { host: host.openshell.internal, port: 8080, protocol: tcp }
    binaries: [{ path: /usr/bin/client }]
filesystem_policy: { include_workdir: true, read_only: [], read_write: [] }
landlock: { compatibility: best_effort }
process: { run_as_user: sandbox, run_as_group: sandbox }
";

    fn gateway_service(
        addresses: Vec<IpAddr>,
        trusted_host_gateway: Option<IpAddr>,
    ) -> PolicyDnsService<FakeResolver> {
        service_with_gateway(HOST_GATEWAY_POLICY, addresses, trusted_host_gateway)
    }

    #[tokio::test]
    async fn reserved_gateway_alias_without_trusted_address_never_queries_resolver() {
        for alias in [
            "host.openshell.internal",
            "host.containers.internal",
            "host.docker.internal",
        ] {
            let yaml = HOST_GATEWAY_POLICY.replace("host.openshell.internal", alias);
            let service = service_with_gateway(&yaml, vec!["169.254.1.2".parse().unwrap()], None);

            let result = service
                .answer_query(alias, AddressFamily::Ipv4, Instant::now())
                .await;

            assert!(matches!(
                result,
                Err(PolicyDnsError::TrustedGatewayUnavailable)
            ));
            assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn reserved_gateway_alias_pins_only_the_exact_trusted_address() {
        let trusted: IpAddr = "169.254.1.2".parse().unwrap();
        let service = gateway_service(
            vec![
                "169.254.169.254".parse().unwrap(),
                "169.254.1.3".parse().unwrap(),
                "10.2.3.4".parse().unwrap(),
                trusted,
            ],
            Some(trusted),
        );
        let now = Instant::now();

        let answer = service
            .answer_query("host.openshell.internal", AddressFamily::Ipv4, now)
            .await
            .unwrap();
        let mapping = service.store.lookup(answer.address, 8080, now).unwrap();

        assert_eq!(mapping.record.pinned_addresses, [trusted]);
        assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn reserved_gateway_alias_accepts_an_exact_private_backend_gateway() {
        let trusted: IpAddr = "172.23.0.1".parse().unwrap();
        let service = gateway_service(Vec::new(), Some(trusted));
        let now = Instant::now();

        let answer = service
            .answer_query("host.openshell.internal", AddressFamily::Ipv4, now)
            .await
            .unwrap();
        let mapping = service.store.lookup(answer.address, 8080, now).unwrap();

        assert_eq!(mapping.record.pinned_addresses, [trusted]);
        assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn reserved_gateway_alias_rejects_wrong_address_family_without_resolver_fallback() {
        let trusted: IpAddr = "169.254.1.2".parse().unwrap();
        let service = gateway_service(vec!["fe80::2".parse().unwrap()], Some(trusted));
        let result = service
            .answer_query(
                "host.openshell.internal",
                AddressFamily::Ipv6,
                Instant::now(),
            )
            .await;

        assert!(matches!(result, Err(PolicyDnsError::NoValidAddress)));
        assert_eq!(service.resolver.calls.load(Ordering::SeqCst), 0);
    }

    struct BlockingResolver {
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl TrustedResolver for BlockingResolver {
        async fn resolve(
            &self,
            _name: &NormalizedName,
            _family: AddressFamily,
        ) -> Result<TrustedAnswer, resolver::ResolveError> {
            self.started.notify_one();
            self.release.notified().await;
            Ok(TrustedAnswer {
                addresses: vec!["8.8.8.8".parse().unwrap()],
                ttl: Duration::ZERO,
            })
        }
    }

    #[tokio::test]
    async fn delayed_stale_resolution_cannot_replace_newer_generation_mapping() {
        let policy = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), BASE_POLICY)
                .unwrap(),
        );
        let pools = SyntheticPools::new(
            Ipv4Addr::new(198, 18, 0, 1)..=Ipv4Addr::new(198, 18, 0, 2),
            "fd00:1::1".parse::<Ipv6Addr>().unwrap()..="fd00:1::2".parse::<Ipv6Addr>().unwrap(),
        )
        .unwrap();
        let store = Arc::new(ResolvedEndpointStore::new(
            StoreConfig::new(pools, 4).unwrap(),
        ));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let service = Arc::new(PolicyDnsService::new(
            policy.clone(),
            BlockingResolver {
                started: started.clone(),
                release: release.clone(),
            },
            store.clone(),
            None,
        ));
        let query = tokio::spawn(async move {
            service
                .answer_query("db.example", AddressFamily::Ipv4, Instant::now())
                .await
        });
        started.notified().await;
        policy
            .reload(include_str!("../../data/sandbox-policy.rego"), BASE_POLICY)
            .unwrap();
        let current_service = PolicyDnsService::new(
            policy.clone(),
            FakeResolver {
                calls: AtomicUsize::new(0),
                answer: TrustedAnswer {
                    addresses: vec!["8.8.4.4".parse().unwrap()],
                    ttl: Duration::from_secs(10),
                },
            },
            store.clone(),
            None,
        );
        let now = Instant::now();
        let current = current_service
            .answer_query("db.example", AddressFamily::Ipv4, now)
            .await
            .unwrap();
        release.notify_one();
        assert!(matches!(
            query.await.unwrap(),
            Err(PolicyDnsError::StalePolicy)
        ));
        let mapping = store.lookup(current.address, 5432, now).unwrap();
        assert_eq!(
            mapping.record.policy_generation,
            policy.current_generation()
        );
        assert_eq!(
            mapping.record.pinned_addresses,
            ["8.8.4.4".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn policy_dns_failure_events_have_stable_actionable_context() {
        let name = NormalizedName::parse("DB.EXAMPLE.").unwrap();
        let endpoints = vec![PolicyEndpointId {
            policy_name: "database".to_string(),
            endpoint_index: 2,
        }];
        let event = build_dns_failure_event(
            &name,
            AddressFamily::Ipv4,
            &endpoints,
            7,
            "policy_dns_upstream_nxdomain",
            "Policy DNS trusted resolver query failed",
        );
        let json = serde_json::to_value(event).unwrap();

        assert_eq!(json["activity_name"], "Refuse");
        assert_eq!(json["action"], "Denied");
        assert_eq!(json["severity"], "Low");
        assert_eq!(json["status"], "Failure");
        assert_eq!(json["status_detail"], "policy_dns_upstream_nxdomain");
        assert_eq!(
            json["dst_endpoint"],
            serde_json::json!({"domain": "db.example"})
        );
        assert_eq!(json["unmapped"]["normalized_name"], "db.example");
        assert_eq!(json["unmapped"]["address_family"], "ipv4");
        assert_eq!(json["unmapped"]["policy_generation"], 7);
        assert_eq!(
            json["unmapped"]["eligible_endpoints"],
            serde_json::json!([{"policy_name": "database", "endpoint_index": 2}])
        );
    }

    #[test]
    fn resolver_and_publication_failures_have_stable_reason_codes() {
        assert_eq!(
            resolver_failure_detail(&resolver::ResolveError::NxDomain),
            "policy_dns_upstream_nxdomain"
        );
        assert_eq!(
            resolver_failure_detail(&resolver::ResolveError::Timeout),
            "policy_dns_upstream_timeout"
        );
        assert_eq!(
            publication_failure_detail(PublishError::StalePolicy),
            "policy_dns_publication_stale_generation"
        );
        assert_eq!(
            publication_failure_detail(PublishError::InvalidMapping),
            "policy_dns_publication_invalid_mapping"
        );
        assert_eq!(
            publication_failure_detail(PublishError::PoolExhausted),
            "policy_dns_publication_pool_exhausted"
        );
        assert_eq!(
            publication_failure_detail(PublishError::LockPoisoned),
            "policy_dns_publication_store_unavailable"
        );
    }

    #[test]
    fn ttl_is_floored_and_capped() {
        assert_eq!(clamp_mapping_ttl(Duration::ZERO), MIN_MAPPING_TTL);
        assert_eq!(
            clamp_mapping_ttl(Duration::from_secs(10)),
            Duration::from_secs(10)
        );
        assert_eq!(clamp_mapping_ttl(Duration::from_mins(5)), MAX_MAPPING_TTL);
    }

    fn claude_proto(extra_hosts: &[&str]) -> openshell_core::proto::SandboxPolicy {
        use openshell_core::proto::{NetworkBinary, NetworkEndpoint, NetworkPolicyRule};
        let endpoint = |host: &str| NetworkEndpoint {
            host: host.to_string(),
            port: 443,
            ..Default::default()
        };
        let mut endpoints = vec![endpoint("api.anthropic.com")];
        endpoints.extend(extra_hosts.iter().map(|host| endpoint(host)));
        openshell_core::proto::SandboxPolicy {
            version: 1,
            network_policies: std::iter::once((
                "claude_code".to_string(),
                NetworkPolicyRule {
                    name: "claude_code".to_string(),
                    endpoints,
                    binaries: vec![NetworkBinary {
                        path: "/usr/local/bin/claude".to_string(),
                    }],
                },
            ))
            .collect(),
            ..Default::default()
        }
    }

    fn proto_service(
        proto: &openshell_core::proto::SandboxPolicy,
    ) -> (PolicyDnsService<FakeResolver>, Arc<OpaEngine>) {
        let pools = SyntheticPools::new(
            Ipv4Addr::new(198, 18, 0, 1)..=Ipv4Addr::new(198, 18, 0, 8),
            "fd00:1::1".parse::<Ipv6Addr>().unwrap()..="fd00:1::8".parse::<Ipv6Addr>().unwrap(),
        )
        .unwrap();
        let opa = Arc::new(OpaEngine::from_proto(proto).unwrap());
        let service = PolicyDnsService::new(
            PolicyEngine::from(opa.clone()),
            FakeResolver {
                calls: AtomicUsize::new(0),
                answer: TrustedAnswer {
                    addresses: vec!["8.8.8.8".parse().unwrap()],
                    ttl: Duration::from_mins(5),
                },
            },
            Arc::new(ResolvedEndpointStore::new(
                StoreConfig::new(pools, 16).unwrap(),
            )),
            None,
        );
        (service, opa)
    }

    /// Proto conversion stamps the hash of the complete policy into every
    /// endpoint, so any policy change changes every endpoint object. The stamp
    /// is not part of an endpoint's contract: a name whose endpoints did not
    /// change keeps its synthetic address across the reload, rather than
    /// taking a new one from the never-reused pool each time.
    #[tokio::test]
    async fn proto_reload_keeps_the_synthetic_address_of_an_unchanged_endpoint() {
        let (service, opa) = proto_service(&claude_proto(&[]));
        let before_stamp =
            openshell_core::policy_identity::deterministic_policy_hash(&claude_proto(&[]));
        let before = service
            .answer_query("api.anthropic.com", AddressFamily::Ipv4, Instant::now())
            .await
            .unwrap();

        // Approve another host in the same policy.
        opa.reload_from_proto(&claude_proto(&["github.com"]))
            .unwrap();
        assert_ne!(
            openshell_core::policy_identity::deterministic_policy_hash(&claude_proto(&[
                "github.com"
            ])),
            before_stamp,
            "the stamp changed"
        );

        let after = service
            .answer_query("api.anthropic.com", AddressFamily::Ipv4, Instant::now())
            .await
            .unwrap();
        assert!(after.policy_generation > before.policy_generation);
        assert_eq!(after.address, before.address);
    }

    /// A name keeps its synthetic address when the endpoint that allows it
    /// moves within its policy or gains a port: an address stands for a name,
    /// and the current policy decides what each connection to it may do.
    #[tokio::test]
    async fn a_name_keeps_its_address_when_its_endpoint_moves_or_changes() {
        let (service, opa) = proto_service(&claude_proto(&[]));
        let lookup =
            || service.answer_query("api.anthropic.com", AddressFamily::Ipv4, Instant::now());
        let before = lookup().await.unwrap();

        // github.com inserted before api.anthropic.com.
        let mut reordered = claude_proto(&["github.com"]);
        reordered
            .network_policies
            .get_mut("claude_code")
            .unwrap()
            .endpoints
            .reverse();
        opa.reload_from_proto(&reordered).unwrap();
        assert_eq!(lookup().await.unwrap().address, before.address, "moved");

        let mut widened = reordered.clone();
        for endpoint in &mut widened
            .network_policies
            .get_mut("claude_code")
            .unwrap()
            .endpoints
        {
            endpoint.ports = vec![443, 8443];
        }
        opa.reload_from_proto(&widened).unwrap();
        assert_eq!(lookup().await.unwrap().address, before.address, "new port");
    }

    /// The record pins every answer some eligible endpoint permits, in
    /// resolver order, and nothing else: here the exact host permits the
    /// private address, the wildcard the public one, and neither loopback.
    #[tokio::test]
    async fn mapping_pins_the_union_of_what_eligible_endpoints_permit() {
        let policy = BASE_POLICY.replace("db.example", "db.example.com").replace(
            "filesystem_policy:",
            "  web:\n    name: web\n    endpoints:\n      - { host: '*.example.com', port: 443 }\n    binaries: [{ path: /usr/bin/curl }]\nfilesystem_policy:",
        );
        let service = service(
            &policy,
            vec![
                "8.8.8.8".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
                "10.2.3.4".parse().unwrap(),
            ],
        );
        let now = Instant::now();
        let answer = service
            .answer_query("db.example.com", AddressFamily::Ipv4, now)
            .await
            .unwrap();
        let mapping = service.store.lookup(answer.address, 443, now).unwrap();
        assert_eq!(
            mapping.record.pinned_addresses,
            [
                "8.8.8.8".parse::<IpAddr>().unwrap(),
                "10.2.3.4".parse().unwrap()
            ]
        );
    }

    struct GatedNat64Resolver {
        answers: Mutex<std::collections::VecDeque<Result<TrustedAnswer, resolver::ResolveError>>>,
        resolve_calls: AtomicUsize,
        nat64_calls: AtomicUsize,
        nat64_context: Nat64Context,
        pause_first_nat64: std::sync::atomic::AtomicBool,
        nat64_entered: Arc<Notify>,
        nat64_release: Arc<Notify>,
    }

    impl TrustedResolver for GatedNat64Resolver {
        async fn resolve(
            &self,
            _: &NormalizedName,
            _: AddressFamily,
        ) -> Result<TrustedAnswer, resolver::ResolveError> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            self.answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected DNS query")
        }

        async fn active_nat64_context(&self) -> Nat64Context {
            self.nat64_calls.fetch_add(1, Ordering::SeqCst);
            if self.pause_first_nat64.swap(false, Ordering::AcqRel) {
                self.nat64_entered.notify_one();
                self.nat64_release.notified().await;
            }
            self.nat64_context.clone()
        }
    }

    fn gated_nat64_service(
        policy_yaml: &str,
        answers: Vec<Result<TrustedAnswer, resolver::ResolveError>>,
        nat64_context: Nat64Context,
    ) -> (
        Arc<OpaEngine>,
        Arc<PolicyDnsService<GatedNat64Resolver>>,
        Arc<Notify>,
        Arc<Notify>,
    ) {
        let (opa, base) = service_with_opa(policy_yaml, vec![], None);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let svc = Arc::new(PolicyDnsService::new(
            opa.clone(),
            GatedNat64Resolver {
                answers: Mutex::new(answers.into()),
                resolve_calls: AtomicUsize::new(0),
                nat64_calls: AtomicUsize::new(0),
                nat64_context,
                pause_first_nat64: std::sync::atomic::AtomicBool::new(true),
                nat64_entered: Arc::clone(&entered),
                nat64_release: Arc::clone(&release),
            },
            base.store,
            None,
        ));
        (opa, svc, entered, release)
    }

    #[tokio::test]
    async fn lookup_for_pin_refreshes_when_mapping_expires_during_nat64_discovery() {
        let prefix: openshell_core::net::nat64::Nat64Prefix = "3fff:6440:1::/96".parse().unwrap();
        let nat64 = Nat64Context {
            configured: Vec::new(),
            discovery: Nat64DiscoveryState::Verified(vec![prefix]),
            guard_prefixes: Vec::new(),
        };
        let old_ip: IpAddr = "2001:db8:40::1".parse().unwrap();
        let new_ip: IpAddr = "2001:db8:40::2".parse().unwrap();

        let (_opa, svc, entered, release) = gated_nat64_service(
            BASE_POLICY,
            vec![
                Ok(TrustedAnswer {
                    addresses: vec![old_ip],
                    ttl: Duration::ZERO,
                }),
                Ok(TrustedAnswer {
                    addresses: vec![new_ip],
                    ttl: Duration::from_mins(5),
                }),
            ],
            nat64.clone(),
        );

        // Seed a live IPv6 mapping with ~80ms remaining before expiry.
        let seeded_at = Instant::now()
            .checked_sub(Duration::from_millis(920))
            .unwrap();
        let initial = svc
            .answer_query("db.example", AddressFamily::Ipv6, seeded_at)
            .await
            .unwrap();

        let svc_task = Arc::clone(&svc);
        let pin_task =
            tokio::spawn(async move { svc_task.lookup_for_pin(initial.address, 5432).await });

        entered.notified().await;
        // Let the pre-discovery mapping expire while NAT64 discovery is paused.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(matches!(
            svc.store.lookup(initial.address, 5432, Instant::now()),
            Err(MappingLookupError::Expired)
        ));
        release.notify_one();

        let pinned = pin_task
            .await
            .unwrap()
            .expect("expired pre-discovery mapping must refresh and revalidate");
        assert_ne!(
            pinned.record.mapping_id, initial.mapping_id,
            "must not return the expired pre-discovery mapping"
        );
        assert_eq!(pinned.record.pinned_addresses, vec![new_ip]);
        assert_eq!(pinned.nat64, nat64);
        assert_eq!(svc.resolver.resolve_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn lookup_for_pin_refuses_when_expired_during_nat64_discovery_and_refresh_fails_or_revoked()
     {
        let nat64 = Nat64Context {
            configured: Vec::new(),
            discovery: Nat64DiscoveryState::Verified(Vec::new()),
            guard_prefixes: Vec::new(),
        };
        let old_ip: IpAddr = "2001:db8:41::1".parse().unwrap();

        // Case 1: Mapping expires during discovery and refresh fails (NXDOMAIN).
        let (_opa, svc, entered, release) = gated_nat64_service(
            BASE_POLICY,
            vec![
                Ok(TrustedAnswer {
                    addresses: vec![old_ip],
                    ttl: Duration::ZERO,
                }),
                Err(resolver::ResolveError::NxDomain),
            ],
            nat64.clone(),
        );
        let seeded_at = Instant::now()
            .checked_sub(Duration::from_millis(920))
            .unwrap();
        let initial = svc
            .answer_query("db.example", AddressFamily::Ipv6, seeded_at)
            .await
            .unwrap();
        let svc_task = Arc::clone(&svc);
        let pin_task =
            tokio::spawn(async move { svc_task.lookup_for_pin(initial.address, 5432).await });

        entered.notified().await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        release.notify_one();

        assert_eq!(
            pin_task.await.unwrap().err(),
            Some(MappingLookupError::Expired),
            "must refuse instead of pinning expired pre-discovery addresses on refresh failure"
        );

        // Case 2: Mapping expires during discovery and policy revokes the endpoint.
        let (revoked_opa, revoked_svc, revoked_entered, revoked_release) = gated_nat64_service(
            BASE_POLICY,
            vec![
                Ok(TrustedAnswer {
                    addresses: vec![old_ip],
                    ttl: Duration::ZERO,
                }),
                Ok(TrustedAnswer {
                    addresses: vec!["2001:db8:41::2".parse().unwrap()],
                    ttl: Duration::from_mins(5),
                }),
            ],
            nat64,
        );
        let revoked_seeded_at = Instant::now()
            .checked_sub(Duration::from_millis(920))
            .unwrap();
        let revoked_initial = revoked_svc
            .answer_query("db.example", AddressFamily::Ipv6, revoked_seeded_at)
            .await
            .unwrap();
        let revoked_task_svc = Arc::clone(&revoked_svc);
        let revoked_pin_task = tokio::spawn(async move {
            revoked_task_svc
                .lookup_for_pin(revoked_initial.address, 5432)
                .await
        });

        revoked_entered.notified().await;
        revoked_opa
            .reload(
                include_str!("../../data/sandbox-policy.rego"),
                "network_policies: {}\nfilesystem_policy: { include_workdir: true, read_only: [], read_write: [] }\nlandlock: { compatibility: best_effort }\nprocess: { run_as_user: sandbox, run_as_group: sandbox }\n",
            )
            .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        revoked_release.notify_one();

        assert_eq!(
            revoked_pin_task.await.unwrap().err(),
            Some(MappingLookupError::PolicyChanged),
            "must refuse with PolicyChanged when policy revokes host while discovery was paused"
        );
    }

    #[tokio::test]
    async fn lookup_for_pin_revalidates_replacement_mapping_installed_during_nat64_discovery() {
        let prefix: openshell_core::net::nat64::Nat64Prefix = "3fff:6442:1::/96".parse().unwrap();
        let nat64 = Nat64Context {
            configured: Vec::new(),
            discovery: Nat64DiscoveryState::Verified(vec![prefix]),
            guard_prefixes: Vec::new(),
        };
        let old_ip: IpAddr = "2001:db8:42::1".parse().unwrap();
        let replacement_ip: IpAddr = "2001:db8:42::2".parse().unwrap();

        let (_opa, svc, entered, release) = gated_nat64_service(
            BASE_POLICY,
            vec![
                Ok(TrustedAnswer {
                    addresses: vec![old_ip],
                    ttl: Duration::ZERO,
                }),
                Ok(TrustedAnswer {
                    addresses: vec![replacement_ip],
                    ttl: Duration::from_mins(5),
                }),
            ],
            nat64.clone(),
        );
        let seeded_at = Instant::now()
            .checked_sub(Duration::from_millis(920))
            .unwrap();
        let initial = svc
            .answer_query("db.example", AddressFamily::Ipv6, seeded_at)
            .await
            .unwrap();

        let svc_task = Arc::clone(&svc);
        let pin_task =
            tokio::spawn(async move { svc_task.lookup_for_pin(initial.address, 5432).await });

        entered.notified().await;
        // Let the old mapping expire and install a concurrent replacement before discovery returns.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let replaced = svc
            .lookup_for_connect(initial.address, 5432)
            .await
            .expect("concurrent refresh installs replacement mapping");
        assert_ne!(replaced.record.mapping_id, initial.mapping_id);
        assert_eq!(replaced.record.pinned_addresses, vec![replacement_ip]);

        release.notify_one();

        let pinned = pin_task
            .await
            .unwrap()
            .expect("must return validated replacement mapping");
        assert_eq!(pinned.record.mapping_id, replaced.record.mapping_id);
        assert_eq!(pinned.record.pinned_addresses, vec![replacement_ip]);
        assert_eq!(pinned.nat64, nat64);
    }

    #[tokio::test]
    async fn lookup_for_pin_revalidates_when_upstream_token_changes_after_nat64_probe() {
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct RotatingTokenResolver {
            answers: Mutex<VecDeque<Result<TrustedAnswer, TrustedResolveError>>>,
            contexts: Mutex<VecDeque<ActiveNat64Context>>,
            stale_checks_remaining: Arc<AtomicUsize>,
            current_epoch: Arc<AtomicUsize>,
        }

        impl TrustedResolver for RotatingTokenResolver {
            fn resolve(
                &self,
                _name: &NormalizedName,
                _family: AddressFamily,
            ) -> impl Future<Output = Result<TrustedAnswer, TrustedResolveError>> + Send
            {
                std::future::ready(
                    self.answers
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or(Err(TrustedResolveError::NoData)),
                )
            }

            fn active_nat64_context_with_token(
                &self,
            ) -> impl Future<Output = Result<ActiveNat64Context, TrustedResolveError>> + Send
            {
                std::future::ready(Ok(self
                    .contexts
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("scripted NAT64 context")))
            }

            fn is_upstream_current(&self, token: UpstreamToken) -> bool {
                let remaining = self.stale_checks_remaining.load(Ordering::Acquire);
                if remaining > 0 {
                    self.stale_checks_remaining.fetch_sub(1, Ordering::AcqRel);
                    return false;
                }
                let expected = UpstreamToken::for_test(
                    1,
                    self.current_epoch.load(Ordering::Acquire) as u64,
                    None,
                );
                token == expected
            }
        }

        let old_prefix: openshell_core::net::nat64::Nat64Prefix =
            "3fff:6443:1::/96".parse().unwrap();
        let new_prefix: openshell_core::net::nat64::Nat64Prefix =
            "3fff:6443:2::/96".parse().unwrap();
        let old_ctx = Nat64Context {
            configured: Vec::new(),
            discovery: Nat64DiscoveryState::Verified(vec![old_prefix]),
            guard_prefixes: Vec::new(),
        };
        let new_ctx = Nat64Context {
            configured: Vec::new(),
            discovery: Nat64DiscoveryState::Verified(vec![new_prefix]),
            guard_prefixes: Vec::new(),
        };
        let ip: IpAddr = "2001:db8:43::1".parse().unwrap();

        let (opa, base) = service_with_opa(BASE_POLICY, vec![], None);
        let stale_checks_remaining = Arc::new(AtomicUsize::new(1));
        let current_epoch = Arc::new(AtomicUsize::new(2));
        let resolver = RotatingTokenResolver {
            answers: Mutex::new(VecDeque::from([Ok(TrustedAnswer {
                addresses: vec![ip],
                ttl: Duration::from_mins(5),
            })])),
            contexts: Mutex::new(VecDeque::from([
                ActiveNat64Context {
                    nat64: old_ctx,
                    upstream_token: Some(UpstreamToken::for_test(1, 1, None)),
                },
                ActiveNat64Context {
                    nat64: new_ctx.clone(),
                    upstream_token: Some(UpstreamToken::for_test(1, 2, None)),
                },
                // Exhausted-rotation second lookup (3 stale tokens)
                ActiveNat64Context {
                    nat64: new_ctx.clone(),
                    upstream_token: Some(UpstreamToken::for_test(1, 3, None)),
                },
                ActiveNat64Context {
                    nat64: new_ctx.clone(),
                    upstream_token: Some(UpstreamToken::for_test(1, 4, None)),
                },
                ActiveNat64Context {
                    nat64: new_ctx.clone(),
                    upstream_token: Some(UpstreamToken::for_test(1, 5, None)),
                },
            ])),
            stale_checks_remaining: Arc::clone(&stale_checks_remaining),
            current_epoch: Arc::clone(&current_epoch),
        };
        let svc = PolicyDnsService::new(opa, resolver, base.store, None);
        let initial = svc
            .answer_query("db.example", AddressFamily::Ipv6, Instant::now())
            .await
            .unwrap();

        // First probe's token is stale; lookup_for_pin must retry and return the
        // current context along with its upstream token.
        let pinned = svc
            .lookup_for_pin(initial.address, 5432)
            .await
            .expect("lookup_for_pin must retry stale upstream token and succeed");
        assert_eq!(pinned.nat64, new_ctx);
        assert_eq!(
            pinned.upstream_token,
            Some(UpstreamToken::for_test(1, 2, None))
        );

        // When every revalidation attempt sees a rotated upstream token, fail closed.
        stale_checks_remaining.store(3, Ordering::Release);
        assert_eq!(
            svc.lookup_for_pin(initial.address, 5432).await.err(),
            Some(MappingLookupError::Expired),
            "lookup_for_pin must fail closed when upstream keeps rotating"
        );
    }
}
