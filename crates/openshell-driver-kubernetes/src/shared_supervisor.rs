// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Generations supervised by the gateway's shared supervisor.
//!
//! Each runtime generation records where its supervisor runs when it starts.
//! Every later lifecycle decision reads that record, so changing the gateway
//! topology setting never reinterprets an existing generation.
//!
//! The gateway owns which sandbox instances the shared supervisor hosts and
//! coordinates them through `openshell_supervisor_control::SharedSupervision`,
//! which it constructs and hands to this driver. The driver's part is
//! Kubernetes: the placement record on the Sandbox resource, the launch
//! Secret the coordinator persists launch material into and reads it back
//! from, the egress allowance from the workload to the supervisor's Service,
//! and delivery of the gateway-minted supervisor token into the Secret the
//! supervisor Pod mounts.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Namespace, Secret};
use kube::api::{Api, ListParams, ObjectMeta, Patch, PatchParams};
use kube::core::DynamicObject;
use openshell_supervisor_control::{SharedSupervision, SupervisorCredential, deliver_credentials};
use tracing::{info, warn};

use crate::config::{
    KubernetesComputeConfig, SharedSupervisorConfig, SupervisorTopology, is_dns_1123_label,
    managed_namespace,
};
use crate::driver::KubernetesDriverError;
use crate::workspace_supervisor::is_owned_by_workspace_supervisor;

/// Supervisor placement of the current generation; absent means a dedicated
/// supervisor Pod.
pub const ANNOTATION_SUPERVISOR_TOPOLOGY: &str = "openshell.ai/sandbox-runtime-supervisor-topology";
/// Route of a generation's sandbox instance on the shared supervisor. The
/// annotation key keeps its established `-session` name.
pub const ANNOTATION_SUPERVISOR_SESSION: &str = "openshell.ai/sandbox-runtime-supervisor-session";
pub const GATEWAY_TOPOLOGY: &str = "gateway";
pub const NODE_TOPOLOGY: &str = "node";
pub const WORKSPACE_TOPOLOGY: &str = "workspace";
/// Node a generation's workload was scheduled to. In the node topology it
/// names the pool member that alone may supervise the generation. Recovery
/// reads it from the Sandbox resource, since the workload Pod may be gone.
pub const ANNOTATION_SANDBOX_RUNTIME_NODE: &str = "openshell.ai/sandbox-runtime-node";
/// Key of the supervisor token in `shared_supervisor.token_secret_name`.
pub const TOKEN_SECRET_KEY: &str = "token";
/// Annotation recording the token's expiry (Unix seconds) for operators.
pub const ANNOTATION_TOKEN_EXPIRES_AT: &str = "openshell.ai/supervisor-token-expires-at";
const TOKEN_WRITE_RETRY: Duration = Duration::from_secs(5);
const WORKSPACE_MINTER_POLL: Duration = Duration::from_millis(250);
const WORKSPACE_TOKEN_REFRESH_POLL: Duration = Duration::from_secs(30);
/// Minimum remaining lifetime before a recovered workspace token Secret is
/// proactively refreshed after a gateway restart.
const WORKSPACE_TOKEN_RECOVERY_LEAD_SECS: i64 = 1800;

/// Where a generation's supervisor runs, as recorded when it started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SupervisorPlacement {
    /// A supervisor Pod paired with this generation's workload Pod.
    Dedicated,
    /// A sandbox instance on the gateway's shared supervisor.
    Shared { route: String },
}

/// Read the recorded placement. An unknown or incomplete record fails closed.
pub fn supervisor_placement(
    object: &DynamicObject,
) -> Result<SupervisorPlacement, KubernetesDriverError> {
    let annotations = object.metadata.annotations.as_ref();
    let annotation = |key: &str| annotations.and_then(|annotations| annotations.get(key));
    match annotation(ANNOTATION_SUPERVISOR_TOPOLOGY).map(String::as_str) {
        None => Ok(SupervisorPlacement::Dedicated),
        Some(GATEWAY_TOPOLOGY | NODE_TOPOLOGY | WORKSPACE_TOPOLOGY) => {
            let route = annotation(ANNOTATION_SUPERVISOR_SESSION)
                .filter(|route| {
                    openshell_sandbox_backend::runtime_routed::validate_route_handle(route).is_ok()
                })
                .ok_or_else(|| {
                    KubernetesDriverError::Precondition(
                        "shared supervisor generation has no valid sandbox instance route"
                            .to_string(),
                    )
                })?;
            Ok(SupervisorPlacement::Shared {
                route: route.clone(),
            })
        }
        Some(other) => Err(KubernetesDriverError::Precondition(format!(
            "unknown sandbox-runtime supervisor topology {other:?}"
        ))),
    }
}

/// The topology a shared generation records: the configured one, with the
/// workspace scope recorded as its own topology so switching scope is a
/// topology change for recovery.
pub fn shared_topology(config: &KubernetesComputeConfig) -> &'static str {
    match config.supervisor_topology {
        Some(SupervisorTopology::Node) => NODE_TOPOLOGY,
        _ if config.workspace_scoped_supervisor() => WORKSPACE_TOPOLOGY,
        Some(SupervisorTopology::Gateway) | None => GATEWAY_TOPOLOGY,
    }
}

/// Node-topology member recorded on a generation: its node, when it records
/// the node topology.
pub fn recorded_node_member(object: &DynamicObject) -> Option<String> {
    let annotations = object.metadata.annotations.as_ref()?;
    if annotations
        .get(ANNOTATION_SUPERVISOR_TOPOLOGY)
        .map(String::as_str)
        != Some(NODE_TOPOLOGY)
    {
        return None;
    }
    annotations
        .get(ANNOTATION_SANDBOX_RUNTIME_NODE)
        .filter(|node| !node.is_empty())
        .cloned()
}

#[derive(Clone, Debug)]
struct WorkspaceTokenState {
    namespace: String,
    refresh_at: i64,
    expires_at: i64,
}

/// The shared supervisor as this driver reaches it: the Helm-deployed
/// Service and token Secret it is configured with, and the gateway's
/// coordination of its sandbox instances.
#[derive(Clone, Debug)]
pub struct SharedSupervisor {
    config: SharedSupervisorConfig,
    supervision: SharedSupervision,
    workspace_tokens: Arc<Mutex<HashMap<String, WorkspaceTokenState>>>,
    reconciled_workspaces: Arc<Mutex<HashMap<String, String>>>,
}

impl SharedSupervisor {
    pub fn new(config: SharedSupervisorConfig, supervision: SharedSupervision) -> Self {
        Self {
            config,
            supervision,
            workspace_tokens: Arc::new(Mutex::new(HashMap::new())),
            reconciled_workspaces: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Record a freshly written per-workspace supervisor token so both
    /// `ensure_workspace_supervisor` and the background refresher know when
    /// to rotate it.
    pub fn record_workspace_token(&self, workspace: &str, namespace: &str, expires_at: i64) {
        let now = openshell_core::time::now_ms() / 1000;
        let ttl = (expires_at - now).max(2);
        let refresh_at = now + (ttl / 2).max(1);
        let mut guard = self
            .workspace_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            workspace.to_string(),
            WorkspaceTokenState {
                namespace: namespace.to_string(),
                refresh_at,
                expires_at,
            },
        );
    }

    /// Record that the per-workspace supervisor manifests in `namespace` have
    /// been reconciled during this gateway process lifetime so sandbox launches
    /// do not repeat manifest upserts on every start.
    pub fn mark_workspace_reconciled(&self, workspace: &str, namespace: &str) {
        self.reconciled_workspaces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(workspace.to_string(), namespace.to_string());
    }

    /// Whether the per-workspace supervisor manifests in `namespace` have
    /// already been reconciled during this gateway process lifetime.
    #[must_use]
    pub fn is_workspace_reconciled(&self, workspace: &str, namespace: &str) -> bool {
        self.reconciled_workspaces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(workspace)
            .is_some_and(|recorded| recorded == namespace)
    }

    /// Stop tracking a deleted or recreated workspace's supervisor state.
    pub fn untrack_workspace(&self, workspace: &str) {
        self.workspace_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(workspace);
        self.reconciled_workspaces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(workspace);
    }

    /// Whether the last token written for `workspace` is still well before its
    /// half-life renewal window.
    #[must_use]
    pub fn workspace_token_fresh(&self, workspace: &str) -> bool {
        let now = openshell_core::time::now_ms() / 1000;
        let guard = self
            .workspace_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(workspace)
            .is_some_and(|state| now < state.refresh_at && now < state.expires_at)
    }

    /// Keep the supervisor token Secret current with every token the gateway
    /// publishes, until shutdown. The Secret itself is deployment packaging
    /// (the chart creates it empty); the driver only replaces its token.
    pub fn spawn_token_secret_writer(
        &self,
        client: kube::Client,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        let secrets = Api::<Secret>::namespaced(client, &self.config.service_namespace);
        let name = self.config.token_secret_name.clone();
        tokio::spawn(deliver_credentials(
            self.supervision.credentials(),
            shutdown_rx,
            TOKEN_WRITE_RETRY,
            move |credential| {
                let secrets = secrets.clone();
                let name = name.clone();
                async move { write_token_secret(&secrets, &name, &credential, None).await }
            },
        ));
    }

    /// Periodically refresh per-workspace supervisor token Secrets in every
    /// managed workspace namespace for `gateway_id`.
    ///
    /// Runs until `shutdown_rx` signals shutdown. Discovers managed workspace
    /// namespaces from the cluster as well as in-memory tracked workspaces so
    /// gateway restarts seamlessly resume rotating existing workspace tokens.
    pub fn spawn_workspace_token_refresher(
        &self,
        client: kube::Client,
        gateway_id: String,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        let shared = self.clone();
        tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    return;
                }
                if shared
                    .supervision
                    .controller()
                    .has_workspace_credential_minter()
                {
                    break;
                }
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    () = tokio::time::sleep(WORKSPACE_MINTER_POLL) => {}
                }
            }

            loop {
                if *shutdown_rx.borrow() {
                    return;
                }
                shared
                    .refresh_workspace_tokens_once(&client, &gateway_id)
                    .await;
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    () = tokio::time::sleep(WORKSPACE_TOKEN_REFRESH_POLL) => {}
                }
            }
        });
    }

    /// Execute one refresh pass across all managed workspace namespaces owned
    /// by `gateway_id`.
    pub async fn refresh_workspace_tokens_once(&self, client: &kube::Client, gateway_id: &str) {
        let namespaces: Api<Namespace> = Api::all(client.clone());
        let selector =
            format!("openshell.ai/managed-by=openshell,openshell.ai/gateway-id={gateway_id}");
        let list = match namespaces
            .list(&ListParams::default().labels(&selector))
            .await
        {
            Ok(list) => list.items,
            Err(error) => {
                warn!(
                    gateway_id = %gateway_id,
                    error = %error,
                    "failed to list managed workspace namespaces for supervisor token refresh"
                );
                return;
            }
        };

        let now = openshell_core::time::now_ms() / 1000;
        let mut live_workspaces = Vec::with_capacity(list.len());
        for ns in list {
            if ns
                .status
                .as_ref()
                .and_then(|status| status.phase.as_deref())
                == Some("Terminating")
            {
                continue;
            }
            let Some(ns_name) = ns.metadata.name.as_deref() else {
                continue;
            };
            let Some(workspace) = ns
                .metadata
                .labels
                .as_ref()
                .and_then(|labels| labels.get("openshell.ai/sandbox-workspace"))
                .filter(|workspace| !workspace.is_empty())
            else {
                continue;
            };
            if !is_dns_1123_label(workspace) || ns_name != managed_namespace(gateway_id, workspace)
            {
                warn!(
                    gateway_id = %gateway_id,
                    workspace = %workspace,
                    namespace = %ns_name,
                    "skipping workspace supervisor token refresh for namespace not matching expected managed name"
                );
                continue;
            }
            live_workspaces.push((workspace.clone(), ns_name.to_string()));
        }

        // Prune tracked entries for workspaces whose namespace no longer exists.
        {
            let mut guard = self
                .workspace_tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|workspace, state| {
                live_workspaces
                    .iter()
                    .any(|(live_ws, live_ns)| live_ws == workspace && live_ns == &state.namespace)
            });
        }
        {
            let mut guard = self
                .reconciled_workspaces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|workspace, namespace| {
                live_workspaces
                    .iter()
                    .any(|(live_ws, live_ns)| live_ws == workspace && live_ns == namespace)
            });
        }

        for (workspace, namespace) in live_workspaces {
            let secrets = Api::<Secret>::namespaced(client.clone(), &namespace);
            let existing = match secrets.get_opt(&self.config.token_secret_name).await {
                Ok(Some(secret)) => secret,
                Ok(None) => {
                    // Let the next launch recreate the missing token Secret.
                    self.untrack_workspace(&workspace);
                    continue;
                }
                Err(error) => {
                    warn!(
                        workspace = %workspace,
                        namespace = %namespace,
                        error = %error,
                        "failed to inspect workspace supervisor token Secret"
                    );
                    continue;
                }
            };
            if !is_owned_by_workspace_supervisor(
                existing.metadata.labels.as_ref(),
                gateway_id,
                &workspace,
            ) {
                self.untrack_workspace(&workspace);
                warn!(
                    workspace = %workspace,
                    namespace = %namespace,
                    secret = %self.config.token_secret_name,
                    "skipping workspace supervisor token refresh for Secret lacking workspace supervisor ownership labels"
                );
                continue;
            }

            // A cached expiry can outlive the mounted Secret or its token key.
            let has_token = workspace_token_present(&existing);
            if has_token && self.workspace_token_fresh(&workspace) {
                continue;
            }
            let tracked = {
                let guard = self
                    .workspace_tokens
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.contains_key(&workspace)
            };
            if has_token && !tracked {
                let recorded_expiry = existing
                    .metadata
                    .annotations
                    .as_ref()
                    .and_then(|annotations| annotations.get(ANNOTATION_TOKEN_EXPIRES_AT))
                    .and_then(|value| value.parse::<i64>().ok());
                if let Some(expires_at) = recorded_expiry
                    && expires_at - now > WORKSPACE_TOKEN_RECOVERY_LEAD_SECS
                {
                    self.record_workspace_token(&workspace, &namespace, expires_at);
                    continue;
                }
            }

            let Some(version) = existing.metadata.resource_version.filter(|v| !v.is_empty()) else {
                warn!(
                    workspace = %workspace,
                    namespace = %namespace,
                    secret = %self.config.token_secret_name,
                    "skipping workspace supervisor token refresh for Secret without resourceVersion"
                );
                continue;
            };
            let credential = match self
                .supervision
                .controller()
                .mint_workspace_credential(&workspace)
            {
                Ok(credential) => credential,
                Err(error) => {
                    warn!(
                        workspace = %workspace,
                        error = %error,
                        "failed to mint workspace supervisor token"
                    );
                    continue;
                }
            };
            match write_token_secret(
                &secrets,
                &self.config.token_secret_name,
                &credential,
                Some(version),
            )
            .await
            {
                Ok(()) => {
                    self.record_workspace_token(&workspace, &namespace, credential.expires_at);
                }
                Err(error) => {
                    warn!(
                        workspace = %workspace,
                        namespace = %namespace,
                        error = %error,
                        "failed to refresh workspace supervisor token Secret"
                    );
                }
            }
        }
    }

    pub fn config(&self) -> &SharedSupervisorConfig {
        &self.config
    }

    /// The gateway's coordination of the host's sandbox instances.
    pub fn supervision(&self) -> &SharedSupervision {
        &self.supervision
    }
}

pub fn workspace_token_present(secret: &Secret) -> bool {
    secret
        .data
        .as_ref()
        .and_then(|data| data.get(TOKEN_SECRET_KEY))
        .is_some_and(|token| !token.0.is_empty())
}

/// Replace the token in an existing supervisor token Secret. The error names
/// what an operator must restore when the write cannot succeed on its own.
async fn write_token_secret(
    secrets: &Api<Secret>,
    name: &str,
    credential: &SupervisorCredential,
    resource_version: Option<String>,
) -> Result<(), String> {
    let secret = Secret {
        metadata: ObjectMeta {
            resource_version,
            annotations: Some(BTreeMap::from([(
                ANNOTATION_TOKEN_EXPIRES_AT.to_string(),
                credential.expires_at.to_string(),
            )])),
            ..ObjectMeta::default()
        },
        string_data: Some(BTreeMap::from([(
            TOKEN_SECRET_KEY.to_string(),
            credential.token.expose_secret().to_string(),
        )])),
        ..Secret::default()
    };
    secrets
        .patch(name, &PatchParams::default(), &Patch::Merge(&secret))
        .await
        .map_err(|error| match &error {
            kube::Error::Api(response) if response.code == 404 => format!(
                "the supervisor token Secret {name} does not exist; the chart creates it, \
                 restore it (helm upgrade) so the shared supervisor can authenticate"
            ),
            kube::Error::Api(response) if response.code == 403 => format!(
                "the gateway may not patch the supervisor token Secret {name}; check the \
                 chart's gateway Role"
            ),
            _ => format!("failed to write the supervisor token Secret {name}: {error}"),
        })?;
    info!(
        secret = %name,
        expires_at = credential.expires_at,
        "wrote the supervisor token Secret"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kube::core::{ApiResource, GroupVersionKind};

    fn object(annotations: &[(&str, &str)]) -> DynamicObject {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            "agents.x-k8s.io",
            "v1beta1",
            "Sandbox",
        ));
        let mut object = DynamicObject::new("sandbox-a", &resource);
        object.metadata.annotations = Some(
            annotations
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect(),
        );
        object
    }

    #[test]
    fn recorded_placement_is_read_and_unknown_records_fail_closed() {
        assert_eq!(
            supervisor_placement(&object(&[])).unwrap(),
            SupervisorPlacement::Dedicated
        );
        let route = openshell_sandbox_backend::runtime_routed::new_route_handle();
        assert_eq!(
            supervisor_placement(&object(&[
                (ANNOTATION_SUPERVISOR_TOPOLOGY, GATEWAY_TOPOLOGY),
                (ANNOTATION_SUPERVISOR_SESSION, &route),
            ]))
            .unwrap(),
            SupervisorPlacement::Shared {
                route: route.clone()
            }
        );
        assert_eq!(
            supervisor_placement(&object(&[
                (ANNOTATION_SUPERVISOR_TOPOLOGY, NODE_TOPOLOGY),
                (ANNOTATION_SUPERVISOR_SESSION, &route),
            ]))
            .unwrap(),
            SupervisorPlacement::Shared {
                route: route.clone()
            }
        );
        assert_eq!(
            supervisor_placement(&object(&[
                (ANNOTATION_SUPERVISOR_TOPOLOGY, WORKSPACE_TOPOLOGY),
                (ANNOTATION_SUPERVISOR_SESSION, &route),
            ]))
            .unwrap(),
            SupervisorPlacement::Shared { route }
        );
        for annotations in [
            &[(ANNOTATION_SUPERVISOR_TOPOLOGY, GATEWAY_TOPOLOGY)][..],
            &[(ANNOTATION_SUPERVISOR_TOPOLOGY, WORKSPACE_TOPOLOGY)][..],
            &[
                (ANNOTATION_SUPERVISOR_TOPOLOGY, GATEWAY_TOPOLOGY),
                (ANNOTATION_SUPERVISOR_SESSION, "Not/A/Route"),
            ],
            &[(ANNOTATION_SUPERVISOR_TOPOLOGY, "unknown")],
        ] {
            assert!(supervisor_placement(&object(annotations)).is_err());
        }
    }

    #[test]
    fn only_node_topology_generations_record_a_member() {
        let node = (ANNOTATION_SANDBOX_RUNTIME_NODE, "node-a");
        assert_eq!(
            recorded_node_member(&object(&[
                (ANNOTATION_SUPERVISOR_TOPOLOGY, NODE_TOPOLOGY),
                node
            ])),
            Some("node-a".to_string())
        );
        assert_eq!(
            recorded_node_member(&object(&[
                (ANNOTATION_SUPERVISOR_TOPOLOGY, GATEWAY_TOPOLOGY),
                node
            ])),
            None
        );
        assert_eq!(
            recorded_node_member(&object(&[(ANNOTATION_SUPERVISOR_TOPOLOGY, NODE_TOPOLOGY)])),
            None
        );
    }
}
