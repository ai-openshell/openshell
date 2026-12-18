// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Resolve the workload of a persisted sandbox generation on its trusted driver channel.

use super::{ComputeRuntime, sandbox_compute_runtime_identity, sandbox_runtime_generation};
use crate::otel_tracing::TraceContextInterceptor;
use openshell_core::extension_protocol::{COMPUTE_WORKLOAD_REFERENCE, has_capability};
use openshell_core::proto::compute::v1::{
    ResolveWorkloadReferenceRequest,
    compute_driver_workload_references_client::ComputeDriverWorkloadReferencesClient,
};
use openshell_core::proto::{Sandbox, SandboxPhase};
use openshell_core::workload_reference::LocalProcessHandle;
use openshell_core::{ObjectId, ObjectName};
use tonic::{Status, service::interceptor::InterceptedService, transport::Channel};

pub(super) type WorkloadReferenceClient =
    ComputeDriverWorkloadReferencesClient<InterceptedService<Channel, TraceContextInterceptor>>;

fn stale_reference() -> Status {
    Status::failed_precondition("workload reference does not match the active sandbox generation")
}

fn active_generation(sandbox: &Sandbox, generation: &str) -> bool {
    matches!(
        SandboxPhase::try_from(sandbox.phase()),
        Ok(SandboxPhase::Provisioning | SandboxPhase::Starting | SandboxPhase::Ready)
    ) && sandbox_runtime_generation(sandbox).is_ok_and(|value| value.as_str() == generation)
}

impl ComputeRuntime {
    pub(super) fn configure_workload_references(&mut self, channel: Channel) {
        if cfg!(target_os = "linux")
            && has_capability(
                &self.driver_info.negotiated_extension.supported_capabilities,
                COMPUTE_WORKLOAD_REFERENCE,
            )
        {
            self.workload_references =
                Some(ComputeDriverWorkloadReferencesClient::with_interceptor(
                    channel,
                    TraceContextInterceptor,
                ));
        }
    }

    /// Whether the connected driver can resolve a generation on this gateway's host.
    #[must_use]
    pub fn supports_provider_workload_process(&self) -> bool {
        self.workload_references.is_some()
    }

    /// Resolve a running workload for an already authorized sandbox session.
    ///
    /// The caller must keep the returned handle live through issuance and reauthorize
    /// the session before releasing a token. Fetch a fresh reference after recovery:
    /// a stored PID cannot identify a new process unambiguously.
    pub async fn resolve_provider_workload_process(
        &self,
        sandbox: &Sandbox,
    ) -> Result<LocalProcessHandle, Status> {
        let mut driver = self.workload_references.clone().ok_or_else(|| {
            Status::failed_precondition("compute driver has no local workload reference service")
        })?;
        let generation = sandbox_runtime_generation(sandbox).map_err(|_| stale_reference())?;
        let response = driver
            .resolve_workload_reference(ResolveWorkloadReferenceRequest {
                sandbox_id: sandbox.object_id().to_owned(),
                name: sandbox.object_name().to_owned(),
                generation_id: generation.as_str().to_owned(),
            })
            .await?
            .into_inner();

        // Reject a delayed reply for the previous launch or another engine object.
        // Drivers with asynchronous provisioning bind the generation on the driver
        // before they can resolve it, even if create returned no runtime identity.
        let process = response.process.ok_or_else(stale_reference)?;
        let current = self
            .store
            .get_message::<Sandbox>(sandbox.object_id())
            .await
            .map_err(|_| Status::unavailable("sandbox identity store unavailable"))?
            .ok_or_else(stale_reference)?;
        let expected_runtime = sandbox_compute_runtime_identity(&current);
        if response.sandbox_id != sandbox.object_id()
            || response.generation_id != generation.as_str()
            || !active_generation(&current, generation.as_str())
            || (!expected_runtime.is_empty() && process.runtime_identity != expected_runtime)
        {
            return Err(stale_reference());
        }
        tokio::task::spawn_blocking(move || {
            let handle = LocalProcessHandle::capture(process.runtime_identity.clone(), process.pid)
                .map_err(|_| stale_reference())?;
            if handle.reference() != &process {
                return Err(stale_reference());
            }
            Ok(handle)
        })
        .await
        .map_err(|_| Status::unavailable("local workload lookup interrupted"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::sandbox_session::RUNTIME_GENERATION_ANNOTATION;

    #[test]
    fn late_reference_requires_a_live_matching_generation() {
        let mut sandbox = Sandbox::default();
        sandbox.metadata.get_or_insert_default().annotations.insert(
            RUNTIME_GENERATION_ANNOTATION.to_owned(),
            "generation-two".to_owned(),
        );
        sandbox.set_phase(SandboxPhase::Ready as i32);
        assert!(active_generation(&sandbox, "generation-two"));
        assert!(!active_generation(&sandbox, "generation-one"));
        sandbox.set_phase(SandboxPhase::Stopping as i32);
        assert!(!active_generation(&sandbox, "generation-two"));
    }
}
