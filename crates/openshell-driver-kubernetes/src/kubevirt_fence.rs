// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `KubeVirt` egress fence: the per-sandbox `NetworkPolicy`, the
//! namespace-wide virt-launcher isolation floor, their drift-verified
//! re-render, and the running-state reconciler that restores them.

use crate::config::KubernetesControlConnection;
use crate::sandbox_runtime::{SandboxRuntimeNames, boundary_service_matches_mode, workload_fence};
use crate::shared_supervisor::{SupervisorPlacement, supervisor_placement};
use k8s_openapi::api::core::v1::{Pod, Service};
use k8s_openapi::api::networking::v1::{NetworkPolicy, NetworkPolicySpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, OwnerReference};
use kube::Client;
use kube::api::{Api, ListParams, Patch, PatchParams, PostParams};
use kube::core::{DynamicObject, ObjectMeta};
use openshell_core::driver_utils::{
    LABEL_GATEWAY_ID, LABEL_MANAGED_BY, LABEL_MANAGED_BY_VALUE, LABEL_SANDBOX_ID,
    openshell_sandbox_label_selector,
};
use std::collections::BTreeMap;
use std::time::Duration;
use tracing::warn;

use super::{
    KUBE_API_TIMEOUT, KubernetesComputeDriver, KubernetesDriverError,
    create_or_validate_sandbox_runtime_fence, sandbox_id_from_object,
};

/// Upper bound on waiting for a companion resource (bootstrap Secret,
/// workspace PVC) to terminate during create-path orphan cleanup. Bound PVCs
/// carry the `pvc-protection` finalizer and provisioner cleanup, so this is
/// deliberately generous.
pub(super) const COMPANION_DELETE_TIMEOUT: Duration = Duration::from_secs(90);

/// Name of the namespace-wide virt-launcher isolation policy: deny-all
/// ingress and egress for every virt-launcher pod in the sandbox namespace,
/// independent of any per-sandbox object (H1).
const KUBEVIRT_LAUNCHER_ISOLATION_POLICY: &str = "openshell-kubevirt-launcher-isolation";

/// Render the namespace-wide virt-launcher isolation policy (H1). No rules
/// with both policy types named: deny all ingress and egress. The
/// per-sandbox fence and control policy add the supervisor allowances on
/// top of this floor.
fn kubevirt_launcher_isolation_policy(namespace: &str) -> NetworkPolicy {
    let mut labels = BTreeMap::new();
    labels.insert(
        LABEL_MANAGED_BY.to_string(),
        LABEL_MANAGED_BY_VALUE.to_string(),
    );
    labels.insert(
        "openshell.ai/component".to_string(),
        "kubevirt-launcher-isolation".to_string(),
    );
    NetworkPolicy {
        metadata: ObjectMeta {
            name: Some(KUBEVIRT_LAUNCHER_ISOLATION_POLICY.to_string()),
            namespace: Some(namespace.to_string()),
            labels: Some(labels),
            ..Default::default()
        },
        spec: Some(NetworkPolicySpec {
            pod_selector: Some(LabelSelector {
                match_labels: Some(BTreeMap::from([(
                    "kubevirt.io".to_string(),
                    "virt-launcher".to_string(),
                )])),
                ..Default::default()
            }),
            policy_types: Some(vec!["Ingress".to_string(), "Egress".to_string()]),
            ..Default::default()
        }),
    }
}

/// VM annotation stamped by the fence reconciler when it re-created a
/// drifted or deleted fence (M1), carrying the restore time in Unix
/// milliseconds.
///
/// The snapshot surfaces it as a `FenceRestored` condition; the reconciler
/// clears it once it has been visible for ten minutes.
pub const FENCE_RESTORED_ANNOTATION: &str = "openshell.ai/kubevirt-fence-restored-at";
/// How often the running-state fence reconciler checks every sandbox.
pub(super) const FENCE_RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
/// How long a fence-restored marker stays visible on the snapshot.
const FENCE_RESTORED_TTL_MS: i64 = 10 * 60 * 1000;

/// Failure of a dedicated generation's supervisor Pod, when it is gone,
/// exited, crashed, or cannot pull its image (M2: `restartPolicy: Never`
/// means nothing restarts it, and without a supervisor the boundary can
/// never connect). `None` for shared generations, healthy or pending
/// supervisors, and unreadable pods (never guess a failure).
pub(super) async fn kubevirt_supervisor_failure(
    client: &Client,
    namespace: &str,
    vm: &DynamicObject,
) -> Option<String> {
    if !matches!(supervisor_placement(vm), Ok(SupervisorPlacement::Dedicated)) {
        return None;
    }
    // Only a started VM can have a lost supervisor: during the create's
    // Halted window (and while it is still gated) the Pod legitimately does
    // not exist yet, and a stopped sandbox's stop deletes the Pod by
    // design.
    let halted = vm
        .data
        .get("spec")
        .and_then(|spec| spec.get("runStrategy"))
        .and_then(serde_json::Value::as_str)
        == Some("Halted");
    if halted {
        return None;
    }
    let sandbox_id = sandbox_id_from_object(vm).ok()?;
    let names = SandboxRuntimeNames::new(&sandbox_id);
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    match pods.get_opt(&names.supervisor_pod).await {
        Ok(Some(pod)) => {
            let phase = pod
                .status
                .as_ref()
                .and_then(|status| status.phase.as_deref());
            match phase {
                Some("Succeeded") => Some(
                    "supervisor Pod exited (restartPolicy Never); start a new generation"
                        .to_string(),
                ),
                Some("Failed") => Some("supervisor Pod failed (restartPolicy Never)".to_string()),
                _ => {
                    // A Pending pod wedged on an image pull never becomes
                    // Failed; surface the pull problem instead of
                    // provisioning forever (L4).
                    pod.status
                        .as_ref()
                        .and_then(|status| status.container_statuses.as_ref())
                        .and_then(|statuses| {
                            statuses.iter().find_map(|status| {
                                let reason =
                                    status.state.as_ref()?.waiting.as_ref()?.reason.as_deref()?;
                                matches!(reason, "ImagePullBackOff" | "ErrImagePull")
                                    .then(|| format!("supervisor Pod image pull failed ({reason})"))
                            })
                        })
                }
            }
        }
        Ok(None) => Some("supervisor Pod is gone".to_string()),
        Err(_) => None,
    }
}

/// Config the running-state reconciler needs to re-render expected fences
/// and re-create the isolation floor without holding the driver.
#[derive(Clone)]
pub(super) struct KubeVirtReconcileConfig {
    pub(super) gateway_id: String,
    pub(super) boundary_port: u16,
    pub(super) shared_supervisor: Option<crate::SharedSupervisorConfig>,
}

/// The supervisor target a VM's fence should admit, re-resolved from the
/// live cluster (never from the persisted annotation, so a tampered VM
/// annotation cannot inject a fence spec): the dedicated generation's own
/// Service, or the configured shared supervisor's Service.
async fn kubevirt_fence_target(
    client: &Client,
    config: &KubeVirtReconcileConfig,
    namespace: &str,
    vm: &DynamicObject,
) -> Result<Option<crate::kubevirt_boundary::KubeVirtSupervisorTarget>, String> {
    let sandbox_id = sandbox_id_from_object(vm)?;
    match supervisor_placement(vm) {
        Ok(SupervisorPlacement::Dedicated) => {
            let names = SandboxRuntimeNames::new(&sandbox_id);
            let services = Api::<Service>::namespaced(client.clone(), namespace);
            let service_name = names.supervisor_service.clone();
            let service = tokio::time::timeout(KUBE_API_TIMEOUT, services.get(&service_name))
                .await
                .map_err(|_| format!("timed out reading boundary Service {service_name}"))?
                .map_err(|error| format!("read boundary Service {service_name}: {error}"))?;
            if !boundary_service_matches_mode(
                &service,
                &sandbox_id,
                KubernetesControlConnection::RuntimeInitiated,
            ) {
                return Err(format!(
                    "boundary Service {service_name} does not select the runtime-initiated \
                     supervisor listener"
                ));
            }
            let spec = service.spec.unwrap_or_default();
            let cluster_ip = spec
                .cluster_ip
                .filter(|ip| ip != "None")
                .ok_or_else(|| format!("boundary Service {service_name} has no ClusterIP"))?;
            let address: std::net::SocketAddr = format!("{}:{}", cluster_ip, config.boundary_port)
                .parse()
                .map_err(|error| format!("invalid boundary Service ClusterIP: {error}"))?;
            let pod_selector = spec
                .selector
                .ok_or_else(|| format!("boundary Service {service_name} has no pod selector"))?;
            Ok(Some(
                crate::kubevirt_boundary::KubeVirtSupervisorTarget::Dedicated {
                    authority: format!("{service_name}.{namespace}.svc:{}", config.boundary_port),
                    address,
                    supervisor_pod_uid: String::new(),
                    pod_selector,
                    port: config.boundary_port,
                },
            ))
        }
        Ok(SupervisorPlacement::Shared { route }) => {
            let shared = config.shared_supervisor.as_ref().ok_or(
                "the gateway supervisor topology is not configured for a shared generation",
            )?;
            let services = Api::<Service>::namespaced(client.clone(), &shared.service_namespace);
            let service =
                tokio::time::timeout(KUBE_API_TIMEOUT, services.get(&shared.service_name.clone()))
                    .await
                    .map_err(|_| "timed out reading the shared supervisor Service".to_string())?
                    .map_err(|error| format!("read shared supervisor Service: {error}"))?;
            let spec = service.spec.unwrap_or_default();
            let selector = spec
                .selector
                .filter(|selector| !selector.is_empty())
                .ok_or_else(|| "the shared supervisor Service selects no Pods".to_string())?;
            let address: std::net::SocketAddr = format!(
                "{}:{}",
                spec.cluster_ip
                    .filter(|ip| ip != "None")
                    .ok_or_else(|| "the shared supervisor Service has no ClusterIP".to_string())?,
                shared.runtime_port
            )
            .parse()
            .map_err(|error| format!("invalid shared supervisor Service ClusterIP: {error}"))?;
            Ok(Some(
                crate::kubevirt_boundary::KubeVirtSupervisorTarget::Shared {
                    authority: format!("{}:{}", shared.service_host(), shared.runtime_port),
                    address,
                    route,
                    namespace: shared.service_namespace.clone(),
                    pod_selector: selector,
                    port: shared.runtime_port,
                },
            ))
        }
        Err(error) => Err(error.to_string()),
    }
}

/// The running-state fence reconciler (M1): for every driver-owned
/// `VirtualMachine` in the namespace, compare the live egress fence against
/// the expectation re-rendered from the CURRENT supervisor target (never
/// from the persisted annotation, which is not trusted input) and
/// re-create the fence when it was deleted, replaced, or drifted —
/// isolation of a running sandbox never depends on the fence surviving
/// unattended. Also retires fence-restored markers that have been visible
/// long enough. Returns the sandbox ids whose fence was restored.
pub(super) async fn reconcile_kubevirt_fences(
    client: &Client,
    namespace: &str,
    config: &KubeVirtReconcileConfig,
) -> Vec<String> {
    let vm_api = crate::kubevirt::virtual_machine_api(client, namespace);
    let selector = openshell_sandbox_label_selector();
    let list = match vm_api.list(&ListParams::default().labels(&selector)).await {
        Ok(list) => list,
        Err(error) => {
            warn!(%error, "KubeVirt fence reconciler could not list VirtualMachines");
            return Vec::new();
        }
    };
    let now = openshell_core::time::now_ms();
    let mut restored = Vec::new();
    for vm in list.items {
        if vm.metadata.deletion_timestamp.is_some() {
            continue;
        }
        let Some(kube_name) = vm.metadata.name.clone() else {
            continue;
        };
        let Ok(sandbox_id) = sandbox_id_from_object(&vm) else {
            continue;
        };
        // Retire a fence-restored marker that has been visible long enough.
        if let Some(marker) = vm
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(FENCE_RESTORED_ANNOTATION))
            && marker
                .parse::<i64>()
                .is_ok_and(|stamped| now - stamped > FENCE_RESTORED_TTL_MS)
        {
            let patch = serde_json::json!({"metadata": {"annotations": {
                FENCE_RESTORED_ANNOTATION: null
            }}});
            let _ = vm_api
                .patch(&kube_name, &PatchParams::default(), &Patch::Merge(&patch))
                .await;
        }
        // The persisted expectation supplies only the UID the evidence was
        // rendered against; the expected spec is re-rendered from the
        // current target.
        let persisted_uid = vm
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| {
                annotations.get(crate::kubevirt_boundary::FENCE_EXPECTATION_ANNOTATION)
            })
            .and_then(|value| crate::kubevirt_boundary::ExpectedFence::from_annotation(value).ok())
            .map(|expectation| expectation.uid);
        let target = match kubevirt_fence_target(client, config, namespace, &vm).await {
            Ok(Some(target)) => target,
            Ok(None) => continue,
            Err(error) => {
                warn!(
                    sandbox_id = %sandbox_id,
                    %error,
                    "KubeVirt fence reconciler could not resolve the supervisor target"
                );
                continue;
            }
        };
        let expected_spec = crate::kubevirt_boundary::render_fence(
            namespace,
            &sandbox_id,
            Some(&config.gateway_id),
            &target,
        )["spec"]
            .clone();
        let observed = match crate::kubevirt_boundary::observe_fence(client, namespace, &sandbox_id)
            .await
        {
            Ok(observed) => observed,
            Err(error) => {
                warn!(sandbox_id = %sandbox_id, %error, "KubeVirt fence reconciler could not read the fence");
                continue;
            }
        };
        let drifted = match (&observed, &persisted_uid) {
            (Some(observed), Some(uid)) => observed.uid != *uid || observed.spec != expected_spec,
            // No persisted expectation (pre-annotation VM): compare the
            // spec only, then adopt the observed UID.
            (Some(observed), None) => observed.spec != expected_spec,
            // The fence is gone.
            (None, _) => true,
        };
        if !drifted {
            continue;
        }
        warn!(
            sandbox_id = %sandbox_id,
            vm = %kube_name,
            "KubeVirt egress fence drifted or was deleted while running; re-fencing"
        );
        if let Err(error) = re_fence(client, namespace, &sandbox_id, &vm, &expected_spec).await {
            warn!(sandbox_id = %sandbox_id, %error, "KubeVirt fence reconciler could not re-fence");
            continue;
        }
        restored.push(sandbox_id);
    }
    restored
}

/// Re-create one sandbox's egress fence from the freshly rendered expected
/// spec: delete the drifted policy (waiting for it to be gone), create a
/// fresh one (owner-referenced to the VM, as at create), and persist the
/// new expectation plus the restore marker on the VM.
async fn re_fence(
    client: &Client,
    namespace: &str,
    sandbox_id: &str,
    vm: &DynamicObject,
    expected_spec: &serde_json::Value,
) -> Result<(), String> {
    let kube_name = vm
        .metadata
        .name
        .clone()
        .ok_or("VirtualMachine has no name")?;
    let vm_uid = vm.metadata.uid.clone().unwrap_or_default();
    let fence_name = crate::kubevirt_boundary::fence_name(sandbox_id);
    let fence_api: Api<DynamicObject> = Api::namespaced_with(
        client.clone(),
        namespace,
        &crate::kubevirt_boundary::fence_api_resource(),
    );
    crate::kubevirt::delete_and_wait(
        &fence_api,
        &fence_name,
        "egress fence",
        COMPANION_DELETE_TIMEOUT,
    )
    .await
    .map_err(|error| error.to_string())?;
    let mut labels = BTreeMap::new();
    labels.insert(
        LABEL_MANAGED_BY.to_string(),
        LABEL_MANAGED_BY_VALUE.to_string(),
    );
    labels.insert(LABEL_SANDBOX_ID.to_string(), sandbox_id.to_string());
    if let Some(gateway_id) = vm
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(LABEL_GATEWAY_ID))
    {
        labels.insert(LABEL_GATEWAY_ID.to_string(), gateway_id.clone());
    }
    let mut fence_obj =
        DynamicObject::new(&fence_name, &crate::kubevirt_boundary::fence_api_resource());
    fence_obj.data = serde_json::json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": fence_name,
            "namespace": namespace,
            "labels": labels,
        },
        "spec": expected_spec,
    });
    fence_obj.metadata.owner_references =
        Some(vec![crate::sandbox_runtime::sandbox_owner_reference(
            "VirtualMachine",
            &kube_name,
            &vm_uid,
            "kubevirt.io/v1",
            false,
        )]);
    let created_fence = fence_api
        .create(&PostParams::default(), &fence_obj)
        .await
        .map_err(|error| format!("re-create fence: {error}"))?;
    let new_expectation = crate::kubevirt_boundary::ExpectedFence {
        uid: created_fence.metadata.uid.unwrap_or_default(),
        resource_version: created_fence.metadata.resource_version.unwrap_or_default(),
        spec: expected_spec.clone(),
    };
    let annotation = new_expectation
        .to_annotation()
        .map_err(|error| format!("encode expectation: {error}"))?;
    let restored_at = openshell_core::time::now_ms();
    let patch = serde_json::json!({"metadata": {"annotations": {
        crate::kubevirt_boundary::FENCE_EXPECTATION_ANNOTATION: annotation,
        FENCE_RESTORED_ANNOTATION: restored_at.to_string(),
    }}});
    let vm_api = crate::kubevirt::virtual_machine_api(client, namespace);
    vm_api
        .patch(&kube_name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map_err(|error| format!("persist re-fenced expectation: {error}"))?;
    Ok(())
}

/// Create or validate the namespace-wide virt-launcher isolation floor
/// (H1) against `client` — used by create, start, and the running-state
/// reconciler, so a deleted floor is restored within one interval.
pub(super) async fn ensure_kubevirt_launcher_isolation_with(
    client: &Client,
    namespace: &str,
) -> Result<(), KubernetesDriverError> {
    let policies: Api<NetworkPolicy> = Api::namespaced(client.clone(), namespace);
    let expected = kubevirt_launcher_isolation_policy(namespace);
    create_or_validate_sandbox_runtime_fence(&policies, &expected).await
}

impl KubernetesComputeDriver {
    /// Ensure the dedicated generation's network objects: the per-sandbox
    /// Service the guest's boundary dials, the namespace-wide supervisor
    /// egress policy, and the pair-scoped control policy. Idempotent
    /// (create-or-validate), so start re-creates a Service that was
    /// deleted under a running sandbox instead of failing every later
    /// start with a `NotFound` boundary Service.
    pub(super) async fn ensure_kubevirt_supervisor_networking(
        &self,
        sandbox_id: &str,
        namespace: &str,
        names: &SandboxRuntimeNames,
        owner: OwnerReference,
    ) -> Result<(), KubernetesDriverError> {
        // The per-sandbox Service the guest's boundary dials (the pod
        // path's runtime-initiated supervisor Service, selecting this
        // sandbox's supervisor Pod).
        self.ensure_sandbox_runtime_service(
            namespace,
            names,
            sandbox_id,
            KubernetesControlConnection::RuntimeInitiated,
            owner.clone(),
        )
        .await?;
        // The namespace-wide supervisor egress policy (the supervisor half
        // of the pod path's workload fence): the control policy below
        // isolates the supervisor Pod's egress, and this policy re-allows
        // its policy-approved DNS and upstream connections. The workload
        // half is deliberately not created — the per-sandbox
        // virt-launcher fence plays that role for `KubeVirt` sandboxes.
        self.ensure_kubevirt_supervisor_egress_policy(namespace, names)
            .await?;
        // The pair-scoped control ingress (L2): only this pair's supervisor
        // Pod accepts boundary-port connections, only from this pair's
        // workload-role pods — the virt-launcher never does. The egress
        // half is the fence's job here. Its UID is not claimed (the fence
        // evidence stays the virt-launcher NetworkPolicy).
        let mut expected = serde_json::from_value::<NetworkPolicy>(
            crate::kubevirt_boundary::render_control_ingress(
                namespace,
                sandbox_id,
                &crate::sandbox_runtime::pair_label_value(sandbox_id),
                self.config.sandbox_runtime.boundary_port,
            ),
        )
        .map_err(|error| {
            KubernetesDriverError::Message(format!("render control ingress policy: {error}"))
        })?;
        expected.metadata.owner_references = Some(vec![owner]);
        let policies: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), namespace);
        create_or_validate_sandbox_runtime_fence(&policies, &expected).await?;
        Ok(())
    }

    /// Create or validate the namespace-wide supervisor egress policy (the
    /// supervisor half of the pod path's `workload_fence`), labeled exactly
    /// as the pod path labels it.
    async fn ensure_kubevirt_supervisor_egress_policy(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
    ) -> Result<(), KubernetesDriverError> {
        let fence = workload_fence(namespace, names, self.config.sandbox_runtime.boundary_port);
        let policies: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), namespace);
        let mut policy = fence.supervisor_policy;
        let labels = policy.metadata.labels.get_or_insert_default();
        labels.insert(
            LABEL_MANAGED_BY.to_string(),
            LABEL_MANAGED_BY_VALUE.to_string(),
        );
        labels.insert(
            "openshell.ai/component".to_string(),
            "sandbox-supervisor-egress".to_string(),
        );
        create_or_validate_sandbox_runtime_fence(&policies, &policy).await
    }

    /// Create or validate the namespace-wide virt-launcher isolation
    /// policy (H1): deny-all ingress and egress for every virt-launcher
    /// pod in the sandbox namespace, so isolation never depends on a
    /// per-sandbox object's lifecycle. The per-sandbox fence and control
    /// policy only add allowances on top of it. The policy selects every
    /// virt-launcher pod in the namespace — the driver's sandbox namespaces
    /// are OpenShell-managed — including VMs other than this driver's.
    pub(super) async fn ensure_kubevirt_launcher_isolation(
        &self,
        namespace: &str,
    ) -> Result<(), KubernetesDriverError> {
        ensure_kubevirt_launcher_isolation_with(&self.client, namespace).await
    }
}
