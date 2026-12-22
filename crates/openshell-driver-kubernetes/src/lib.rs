// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

pub mod app_listener;
pub mod config;
pub mod driver;
pub mod grpc;
pub mod isolation;
mod lifecycle;
pub mod otel_tracing;
pub mod prepared_runtime;
mod resource_admission;
mod sandbox_runtime;
mod shared_supervisor;
mod sidecar_admission;
mod workspace_supervisor;

pub use config::{
    DEFAULT_GATEWAY_ID, DEFAULT_SANDBOX_SERVICE_ACCOUNT_NAME, DEFAULT_WORKSPACE_MAX_STORAGE_SIZE,
    DEFAULT_WORKSPACE_STORAGE_SIZE, KubernetesComputeConfig, KubernetesControlConnection,
    KubernetesImagePullPolicy, KubernetesSandboxRuntimeConfig, ManagedSshIngressConfig,
    SharedSupervisorConfig, SupervisorTopology, WorkspaceMode, WorkspaceSupervisorFsGroup,
    WorkspaceSupervisorPoolConfig, WorkspaceSupervisorToleration, WorkspaceVolume,
    managed_namespace_prefix,
};
pub use driver::{KubernetesComputeDriver, KubernetesDriverError};
pub use grpc::ComputeDriverService;
pub use openshell_core::DynamicStringAllowlist as OperatorNamespaceAllowlist;

#[cfg(test)]
mod test_support {
    use serde_json::Value;

    /// Apply a Kubernetes JSON merge patch to the object held by a mock API server.
    pub(super) fn merge(target: &mut Value, patch: &Value) {
        if let (Some(target), Some(patch)) = (target.as_object_mut(), patch.as_object()) {
            for (key, value) in patch {
                if value.is_null() {
                    target.remove(key);
                } else {
                    merge(target.entry(key).or_insert(Value::Null), value);
                }
            }
        } else {
            *target = patch.clone();
        }
    }
}
