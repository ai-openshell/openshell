// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A materialized installation index. Configuration changes invalidate only
//! affected entries; receipt and ownership renewals update the object view.

use std::collections::{HashMap, HashSet};

use futures::{StreamExt as _, TryStreamExt as _};

use openshell_core::proto::{Provider, ProviderProfile};

use super::*;
use crate::persistence::object_view::{ObjectVersion, ObjectView};
use crate::provider_profile_sources::ProfileScope;

const TYPES: &[&str] = &[
    "supervisor_service_installation",
    "sandbox",
    "service_endpoint",
    "sandbox_policy",
    "gateway_settings",
    "sandbox_settings",
    "provider",
    "provider_profile",
    "provider_credential_refresh_state",
    "supervisor_session_owner",
    "supervisor_pool_member",
    "supervisor_instance_owner",
    "supervisor_instance_assignment",
    "supervisor_instance_report",
];

// Configuration bodies remain in the configuration builder/source caches.
// The index needs only their version headers to target invalidation.
const PAYLOAD_TYPES: &[&str] = &[
    "supervisor_service_installation",
    "sandbox",
    "provider",
    "provider_credential_refresh_state",
    "supervisor_session_owner",
    "supervisor_pool_member",
    "supervisor_instance_owner",
    "supervisor_instance_assignment",
    "supervisor_instance_report",
];

#[derive(PartialEq)]
struct GatewayInputs {
    listener: openshell_core::app_listener::AppListenerConfig,
    hostname_discriminator: Option<String>,
    policy_failure_mode: String,
    extension_authentication: bool,
}

type Frame = Option<(tokio::time::Instant, Result<ServiceRouteSnapshot, Status>)>;

pub(super) struct Slot {
    pub index: tokio::sync::Mutex<Index>,
    frame: tokio::sync::watch::Sender<Frame>,
    usage: std::sync::Mutex<Usage>,
}

struct Usage {
    used_at: tokio::time::Instant,
    running: bool,
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryIndexSlot")
            .field("running", &self.usage.lock().is_ok_and(|u| u.running))
            .finish_non_exhaustive()
    }
}

impl Slot {
    pub fn new() -> Self {
        Self {
            index: tokio::sync::Mutex::new(Index::default()),
            frame: tokio::sync::watch::channel(None).0,
            usage: std::sync::Mutex::new(Usage {
                used_at: tokio::time::Instant::now(),
                running: false,
            }),
        }
    }

    pub fn publish(&self, result: Result<ServiceRouteSnapshot, Status>) {
        self.frame
            .send_replace(Some((tokio::time::Instant::now(), result)));
    }

    pub async fn read(
        self: &Arc<Self>,
        state: &Arc<ServerState>,
        workspace: &str,
    ) -> Result<ServiceRouteSnapshot, Status> {
        let start = {
            let mut usage = self.usage.lock().expect("discovery index usage lock");
            usage.used_at = tokio::time::Instant::now();
            !std::mem::replace(&mut usage.running, true)
        };
        if start {
            let weak_slot = Arc::downgrade(self);
            let weak_state = Arc::downgrade(state);
            let workspace = workspace.to_string();
            tokio::spawn(async move {
                loop {
                    let (Some(slot), Some(state)) = (weak_slot.upgrade(), weak_state.upgrade())
                    else {
                        return;
                    };
                    {
                        let mut usage = slot.usage.lock().expect("discovery index usage lock");
                        if usage.used_at.elapsed() > Duration::from_secs(5) {
                            usage.running = false;
                            return;
                        }
                    }
                    // Startup hydration survives an individual RPC's deadline.
                    // Eviction/drop stops the worker after its current pass.
                    let result = async {
                        let _permit = state
                            .discovery
                            .collections
                            .acquire()
                            .await
                            .map_err(|_| Status::unavailable("discovery index closed"))?;
                        slot.index.lock().await.refresh(&state, &workspace).await
                    }
                    .await;
                    drop(state);
                    slot.publish(result);
                    drop(slot);
                    tokio::time::sleep(REFRESH_INTERVAL).await;
                }
            });
        }
        let mut rx = self.frame.subscribe();
        tokio::time::timeout(SNAPSHOT_TIMEOUT, async {
            loop {
                if let Some((at, result)) = rx.borrow_and_update().clone()
                    && at.elapsed() < REFRESH_INTERVAL
                {
                    let snapshot = result?;
                    return if snapshot.routes.iter().all(route_is_live) {
                        Ok(snapshot)
                    } else {
                        finish_snapshot(snapshot.routes)
                    };
                }
                rx.changed()
                    .await
                    .map_err(|_| Status::unavailable("discovery index stopped"))?;
            }
        })
        .await
        .map_err(|_| Status::unavailable("service discovery index not ready"))?
    }
}

#[derive(Default)]
pub(super) struct Index {
    view: ObjectView,
    pub(super) validated: HashMap<String, ValidatedInstallation>,
    rejected: HashMap<String, Installation>,
    catalog: Option<(String, Vec<(ProfileScope, ProviderProfile)>)>,
    credential_clock: Vec<(String, String, bool)>,
    gateway: Option<GatewayInputs>,
    #[cfg(test)]
    pub configuration_validations: usize,
    #[cfg(test)]
    pub refreshes: usize,
}

enum Validation {
    Current(String, Box<ValidatedInstallation>),
    Rejected(String, Box<Installation>),
    Retry,
}

impl Index {
    fn same_sandbox_configuration(before: &Sandbox, after: &Sandbox) -> bool {
        let identity = |sandbox: &Sandbox| {
            sandbox.metadata.as_ref().map(|m| {
                (
                    m.id.clone(),
                    m.name.clone(),
                    m.workspace.clone(),
                    m.labels.clone(),
                    m.annotations.clone(),
                    m.deletion_time,
                )
            })
        };
        let admission = |sandbox: &Sandbox| {
            sandbox
                .status
                .as_ref()
                .and_then(|s| s.configuration_admission.as_ref())
                .map(|a| a.instance_id.clone())
        };
        before.spec == after.spec
            && identity(before) == identity(after)
            && admission(before) == admission(after)
    }

    fn invalidate(&mut self, changes: &[ObjectVersion]) {
        let mut sandboxes = HashSet::new();
        let mut names = HashSet::new();
        let mut providers = HashSet::new();
        for change in changes {
            match change.object_type.as_str() {
                "sandbox" => {
                    let current =
                        self.view.records.get(&change.id).and_then(|r| {
                            crate::persistence::decode_record::<Sandbox>(r.clone()).ok()
                        });
                    self.validated.retain(|_, entry| {
                        entry.installation.sandbox_id != change.id
                            || current.as_ref().is_some_and(|s| {
                                Self::same_sandbox_configuration(&entry.sandbox, s)
                            })
                    });
                    self.rejected
                        .retain(|_, receipt| receipt.sandbox_id != change.id);
                }
                "sandbox_policy" => {
                    if change.scope.as_deref() == Some("__global__") {
                        self.validated.clear();
                        self.rejected.clear();
                        return;
                    }
                    if let Some(scope) = &change.scope {
                        sandboxes.insert(scope.as_str());
                    }
                }
                "sandbox_settings" => {
                    names.insert(change.name.as_str());
                }
                "service_endpoint" => {
                    let sandbox = change
                        .labels
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<HashMap<String, String>>(s).ok())
                        .and_then(|labels| labels.get("sandbox").cloned());
                    if let Some(sandbox) = sandbox {
                        // Owned strings are handled below to keep metadata lifetimes simple.
                        self.validated
                            .retain(|_, entry| entry.sandbox.object_name() != sandbox);
                    } else {
                        // Legacy unlabeled declarations use the same sandbox--service key.
                        self.validated.retain(|_, entry| {
                            change.name != entry.sandbox.object_name()
                                && !change
                                    .name
                                    .starts_with(&format!("{}--", entry.sandbox.object_name()))
                        });
                    }
                }
                "provider" => {
                    providers.insert(change.name.as_str());
                }
                "gateway_settings" | "provider_profile" | "provider_credential_refresh_state" => {
                    self.validated.clear();
                    self.rejected.clear();
                    return;
                }
                _ => {} // Receipt/authority renewal does not change configuration.
            }
        }
        if changes.iter().any(|c| {
            matches!(
                c.object_type.as_str(),
                "sandbox_policy" | "sandbox_settings" | "service_endpoint" | "provider"
            )
        }) {
            self.rejected.clear();
        }
        self.validated.retain(|_, entry| {
            !sandboxes.contains(entry.installation.sandbox_id.as_str())
                && !names.contains(entry.sandbox.object_name())
                && !entry.sandbox.spec.as_ref().is_some_and(|spec| {
                    spec.providers
                        .iter()
                        .any(|name| providers.contains(name.as_str()))
                })
        });
    }

    fn installations(&self, workspace: &str) -> Result<Vec<(String, Installation)>, Status> {
        let records: Vec<_> = self
            .view
            .records
            .values()
            .filter(|r| r.object_type == OBJECT_TYPE && r.workspace == workspace)
            .collect();
        if records.len() > MAX_RECORDS
            || records.iter().map(|r| r.payload.len()).sum::<usize>() > MAX_BYTES
        {
            return Err(Status::resource_exhausted(
                "service discovery collection limit exceeded",
            ));
        }
        let mut rows = Vec::new();
        for record in records {
            let receipt = serde_json::from_slice(&record.payload)
                .map_err(|_| Status::internal("invalid service installation record"))?;
            rows.push((record.id.clone(), receipt));
        }
        Ok(rows)
    }

    fn expired_credentials(&self) -> Vec<(String, String, bool)> {
        let now = current_time_ms();
        let mut clock = Vec::new();
        for row in self.view.records.values() {
            if row.object_type == "provider" {
                if let Ok(provider) = Provider::decode(row.payload.as_slice()) {
                    for (key, expiry) in provider.credential_expiration_times {
                        if let Ok(expiry) = openshell_core::time::timestamp_to_millis(&expiry) {
                            clock.push((row.id.clone(), key, expiry <= now));
                        }
                    }
                }
            } else if row.object_type == "provider_credential_refresh_state"
                && let Ok(refresh) =
                    crate::storage_proto::StoredProviderCredentialRefreshState::decode(
                        row.payload.as_slice(),
                    )
                && crate::provider_refresh::refresh_has_expiration(&refresh)
            {
                clock.push((row.id.clone(), String::new(), refresh.expires_at_ms <= now));
            }
        }
        clock.sort();
        clock
    }

    async fn synchronize(&mut self, state: &ServerState, workspace: &str) -> Result<(), Status> {
        let changes = self
            .view
            .synchronize(&state.store, workspace, TYPES, PAYLOAD_TYPES)
            .await
            .map_err(|_| Status::unavailable("discovery index storage unavailable or changing"))?;
        self.invalidate(&changes);
        // Authority checks need sandbox metadata, not a second cached policy
        // body. Provider clocks likewise need deadlines, never credentials.
        for changed in &changes {
            let Some(record) = self.view.records.get_mut(&changed.id) else {
                continue;
            };
            match record.object_type.as_str() {
                "sandbox" => {
                    let sandbox = crate::persistence::decode_record::<Sandbox>(record.clone())
                        .map_err(|_| Status::internal("invalid sandbox record"))?;
                    record.payload = Sandbox {
                        metadata: sandbox.metadata,
                        ..Default::default()
                    }
                    .encode_to_vec();
                }
                "provider" => {
                    if let Ok(provider) =
                        crate::persistence::decode_record::<Provider>(record.clone())
                    {
                        record.payload = Provider {
                            credential_expiration_times: provider.credential_expiration_times,
                            ..Default::default()
                        }
                        .encode_to_vec();
                    }
                }
                "provider_credential_refresh_state" => {
                    if let Ok(refresh) = crate::persistence::decode_record::<
                        crate::storage_proto::StoredProviderCredentialRefreshState,
                    >(record.clone())
                    {
                        record.payload =
                            crate::storage_proto::StoredProviderCredentialRefreshState {
                                metadata: refresh.metadata,
                                expires_at_ms: refresh.expires_at_ms,
                                ..Default::default()
                            }
                            .encode_to_vec();
                    }
                }
                _ => {}
            }
        }
        let clock = self.expired_credentials();
        if self.credential_clock != clock {
            self.validated.clear();
            self.rejected.clear();
            self.credential_clock = clock;
        }
        Ok(())
    }

    pub async fn refresh(
        &mut self,
        state: &ServerState,
        workspace: &str,
    ) -> Result<ServiceRouteSnapshot, Status> {
        #[cfg(test)]
        {
            self.refreshes += 1;
        }
        let count = state
            .store
            .count_in_workspace(OBJECT_TYPE, workspace)
            .await
            .map_err(|_| Status::unavailable("service installation storage unavailable"))?;
        if count > u64::try_from(MAX_RECORDS).expect("bounded record limit") {
            return Err(Status::resource_exhausted(
                "service discovery collection limit exceeded",
            ));
        }
        self.synchronize(state, workspace).await?;
        let gateway = GatewayInputs {
            listener: state.config.supervisor_app_listener.clone(),
            hostname_discriminator: state
                .config
                .service_routing_discriminator()
                .map(str::to_string),
            policy_failure_mode: state
                .config
                .policy_validation_failure_mode
                .as_str()
                .to_string(),
            extension_authentication: state.extension_jwt_issuer.is_some(),
        };
        if self.gateway.as_ref() != Some(&gateway) {
            self.validated.clear();
            self.rejected.clear();
            self.gateway = Some(gateway);
        }
        // Interceptor-backed catalogs can change without a store write. Their
        // source freshness and platform fallbacks remain part of invalidation.
        let catalog = state
            .provider_profile_sources
            .snapshot_catalog(&state.store, workspace)
            .await?;
        let key = (
            catalog.revision().to_string(),
            catalog.list_all_scoped_profiles(),
        );
        if self.catalog.as_ref() != Some(&key) {
            self.validated.clear();
            self.rejected.clear();
            self.catalog = Some(key);
        }
        let installed = self.installations(workspace)?;
        let ids: HashSet<_> = installed.iter().map(|(id, _)| id.as_str()).collect();
        self.validated.retain(|id, _| ids.contains(id.as_str()));
        self.rejected.retain(|id, _| ids.contains(id.as_str()));
        let mut pending = Vec::new();
        for (id, receipt) in installed {
            if receipt.routes.is_empty()
                || self
                    .validated
                    .get(&id)
                    .is_some_and(|v| v.installation.same_identity(&receipt))
                || self
                    .rejected
                    .get(&id)
                    .is_some_and(|v| v.same_identity(&receipt))
            {
                continue;
            }
            if super::super::service_advertisement::current_sandbox_from(
                state, &receipt, &self.view,
            )
            .await?
            .is_some()
            {
                pending.push((id, receipt));
            }
        }
        if !pending.is_empty() {
            let inputs = DiscoveryConfigInputs::load(state, workspace).await?;
            let mut candidates = futures::stream::iter(pending)
                .map(|(id, installation)| {
                    let inputs = &inputs;
                    async move {
                        let Some(sandbox) = super::super::service_advertisement::current_sandbox(
                            state,
                            &installation,
                        )
                        .await?
                        else {
                            return Ok(Validation::Retry);
                        };
                        let config = inputs.build(state, &sandbox).await?;
                        let routes = installation
                            .routes
                            .iter()
                            .map(|bytes| {
                                openshell_core::proto::SandboxServiceRoute::decode(bytes.as_slice())
                            })
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|_| Status::internal("invalid stored service route"))?;
                        let report = openshell_core::proto::SupervisorServiceAdvertisement {
                            routes: routes.clone(),
                            ..Default::default()
                        };
                        if !config.configuration_admitted
                            || config.configuration_instance_id
                                != installation.configuration_instance_id
                            || config.config_revision != installation.config_revision
                            || super::super::service_advertisement::validate_routes(
                                &report,
                                &config.service_routes,
                            )
                            .is_err()
                        {
                            return Ok(Validation::Rejected(id, Box::new(installation)));
                        }
                        // The receipt's endpoint was resolved by the trusted
                        // driver at admission. Shared-pool term/member checks run
                        // against the synchronized view at every publication.
                        Ok::<_, Status>(Validation::Current(
                            id,
                            Box::new(ValidatedInstallation {
                                installation,
                                sandbox,
                                routes,
                            }),
                        ))
                    }
                })
                .buffer_unordered(RECORD_CONCURRENCY);
            while let Some(candidate) = candidates.try_next().await? {
                #[cfg(test)]
                if !matches!(&candidate, Validation::Retry) {
                    self.configuration_validations += 1;
                }
                match candidate {
                    Validation::Current(id, entry) => {
                        self.validated.insert(id, *entry);
                    }
                    Validation::Rejected(id, receipt) => {
                        self.validated.remove(&id);
                        self.rejected.insert(id, *receipt);
                    }
                    Validation::Retry => {}
                }
            }
            inputs.ensure_current(state).await?;
            // Do not publish a configuration invalidated while validation was
            // in flight. Refresh authority and renewed receipts at the same time.
            let configurations = self.validated.len() + self.rejected.len();
            self.synchronize(state, workspace).await?;
            if self.validated.len() + self.rejected.len() < configurations {
                return Err(Status::unavailable(
                    "discovery configuration changed during index update",
                ));
            }
        }
        let mut routes = Vec::new();
        for (position, (id, receipt)) in self.installations(workspace)?.into_iter().enumerate() {
            if position % 64 == 0 {
                tokio::task::yield_now().await;
            }
            let Some(previous) = self.validated.get_mut(&id) else {
                continue;
            };
            if !previous.installation.same_identity(&receipt) {
                continue;
            }
            if receipt.sequence < previous.installation.sequence
                || (receipt.sequence == previous.installation.sequence
                    && receipt.expires_at_ms != previous.installation.expires_at_ms)
            {
                continue;
            }
            let Some(sandbox) = super::super::service_advertisement::current_sandbox_from(
                state, &receipt, &self.view,
            )
            .await?
            else {
                continue;
            };
            previous.installation.sequence = receipt.sequence;
            previous.installation.expires_at_ms = receipt.expires_at_ms;
            routes.extend(materialize_routes(
                state,
                workspace,
                &receipt,
                &sandbox,
                previous.routes.clone(),
            )?);
            if routes.len() > MAX_ROUTES {
                return Err(Status::resource_exhausted(
                    "too many discovered service routes",
                ));
            }
        }
        finish_snapshot(routes)
    }
}
