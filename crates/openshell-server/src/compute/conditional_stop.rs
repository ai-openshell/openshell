// SPDX-License-Identifier: Apache-2.0
//! Persist the admitted stop target with the Stopping transition. A recovery
//! worker must never re-select a generation from the sandbox name.
use super::{
    ComputeRuntime, ObjectId, ObjectName, SUPERVISOR_INSTANCE_ANNOTATION, Sandbox, SandboxPhase,
    Status, StopSandboxRequest, main_process_started_at_ms, provisioning_deadline,
    provisioning_operation, sandbox_compute_runtime_identity, sandbox_resource_version,
    sandbox_runtime_generation, warn,
};
use openshell_core::proto::{StopSandboxTarget, compute::v1::StopRuntimeTarget};

pub(super) const ANNOTATION: &str = "internal.openshell.ai/conditional-stop";

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub(super) struct Intent {
    process: String,
    generation: String,
    runtime_identity: String,
}

fn changed() -> Status {
    Status::failed_precondition("sandbox stop target changed or is unavailable")
}

impl Intent {
    pub(super) fn capture(sandbox: &Sandbox, target: &StopSandboxTarget) -> Result<Self, Status> {
        if target.sandbox_id != sandbox.object_id()
            || target.name != sandbox.object_name()
            || target.main_process_instance_id.is_empty()
        {
            return Err(changed());
        }
        let intent = Self {
            process: target.main_process_instance_id.clone(),
            generation: sandbox_runtime_generation(sandbox)
                .map_err(|_| changed())?
                .as_str()
                .to_owned(),
            runtime_identity: sandbox_compute_runtime_identity(sandbox),
        };
        if intent.runtime_identity.is_empty() {
            return Err(changed());
        }
        intent.admit(sandbox)?;
        Ok(intent)
    }

    // Starting deliberately retains the old instance ID as a tombstone.
    // Never authorize a stop against that ID, even on a CAS retry.
    pub(super) fn admit(&self, sandbox: &Sandbox) -> Result<(), Status> {
        self.check(sandbox)?;
        // A legacy watch or an exit report can change the displayed phase
        // without changing ownership. Only an already recorded, exact target
        // may resume from that state. A fresh request still requires Ready.
        if let Some(claim) = Self::load(sandbox)? {
            return if &claim == self {
                Ok(())
            } else {
                Err(changed())
            };
        }
        match SandboxPhase::try_from(sandbox.phase()) {
            // A Ready snapshot can race the publication of the new main
            // process. Both the timestamp and the bound supervisor must
            // confirm that this ID is live before we pin the generation.
            Ok(SandboxPhase::Ready)
                if sandbox
                    .status
                    .as_ref()
                    .is_some_and(|s| main_process_started_at_ms(s) > 0)
                    && sandbox
                        .metadata
                        .as_ref()
                        .and_then(|m| m.annotations.get(SUPERVISOR_INSTANCE_ANNOTATION))
                        == Some(&self.process) =>
            {
                Ok(())
            }
            Ok(SandboxPhase::Stopped) => Ok(()),
            _ => Err(changed()),
        }
    }

    pub(super) fn check(&self, sandbox: &Sandbox) -> Result<(), Status> {
        let process = sandbox
            .status
            .as_ref()
            .map(|s| s.main_process_instance_id.as_str());
        if process != Some(self.process.as_str())
            || sandbox_runtime_generation(sandbox)
                .map_err(|_| changed())?
                .as_str()
                != self.generation
            || sandbox_compute_runtime_identity(sandbox) != self.runtime_identity
        {
            return Err(changed());
        }
        Ok(())
    }

    pub(super) fn load(sandbox: &Sandbox) -> Result<Option<Self>, Status> {
        Ok(Claim::load(sandbox)?.map(|claim| claim.target))
    }

    pub(super) fn record(&self, sandbox: &mut Sandbox, repair_window_ms: i64) {
        // Older Gateways already refuse to recover or replace an unresolved
        // driver operation. Claim that interlock with the same CAS as Stopping.
        let status = sandbox.status.get_or_insert_default();
        let temporary = status.provisioning.is_none();
        // A legacy replica may project Starting after a process exit.
        // Even a temporary record must be readable by the deadline worker.
        status.provisioning.get_or_insert_with(|| {
            provisioning_deadline::new_record(openshell_core::time::now_ms(), repair_window_ms)
        });
        provisioning_operation::claim_record(sandbox);
        let claim = Claim {
            operation_id: provisioning_operation::operation_id(sandbox)
                .expect("just claimed the stop operation")
                .to_owned(),
            temporary,
            target: self.clone(),
        };
        sandbox.metadata.get_or_insert_default().annotations.insert(
            ANNOTATION.into(),
            serde_json::to_string(&claim).expect("serializable stop claim"),
        );
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Claim {
    operation_id: String,
    temporary: bool,
    target: Intent,
}

impl Claim {
    fn load(sandbox: &Sandbox) -> Result<Option<Self>, Status> {
        let Some(value) = sandbox
            .metadata
            .as_ref()
            .and_then(|m| m.annotations.get(ANNOTATION))
        else {
            return Ok(None);
        };
        let claim: Self = serde_json::from_str(value).map_err(|_| changed())?;
        if !provisioning_deadline::driver_operation_pending(sandbox)
            || claim.operation_id.is_empty()
            || provisioning_operation::operation_id(sandbox) != Some(&claim.operation_id)
        {
            return Err(changed());
        }
        Ok(Some(claim))
    }
}

/// A pending create/start or a malformed stop is never a recoverable stop.
pub(super) fn resumable(sandbox: &Sandbox) -> bool {
    pending(sandbox)
        && Claim::load(sandbox)
            .is_ok_and(|claim| claim.is_some_and(|c| c.target.check(sandbox).is_ok()))
}

pub(super) fn clear(sandbox: &mut Sandbox) {
    if let Ok(Some(claim)) = Claim::load(sandbox)
        && let Some(status) = &mut sandbox.status
    {
        if claim.temporary {
            status.provisioning = None;
        } else if let Some(record) = &mut status.provisioning {
            record.driver_operation_pending = false;
        }
    }
    if let Some(metadata) = sandbox.metadata.as_mut() {
        metadata.annotations.remove(ANNOTATION);
    }
}

pub(super) fn pending(sandbox: &Sandbox) -> bool {
    // The driver claim outlives phase projections by an older Gateway.
    // For example, PodFailed followed by a canonical exit can project
    // Starting or Completed without dispatching another generation.
    provisioning_deadline::driver_operation_pending(sandbox)
        && sandbox
            .metadata
            .as_ref()
            .is_some_and(|m| m.annotations.contains_key(ANNOTATION))
}

pub(super) fn driver_request(sandbox: &Sandbox) -> Result<StopSandboxRequest, Status> {
    let Some(intent) = Intent::load(sandbox)? else {
        return Ok(StopSandboxRequest {
            sandbox_id: sandbox.object_id().into(),
            name: sandbox.object_name().into(),
            target: None,
        });
    };
    intent.check(sandbox)?;
    bound_request(sandbox)
}

/// Capture only the known launch. Never derive a compensation target from
/// the latest row, which another Gateway can replace as soon as START settles.
pub(super) fn bound_request(sandbox: &Sandbox) -> Result<StopSandboxRequest, Status> {
    let generation = sandbox_runtime_generation(sandbox).map_err(|_| changed())?;
    let runtime_identity = sandbox_compute_runtime_identity(sandbox);
    if sandbox.object_id().is_empty() || runtime_identity.is_empty() {
        return Err(changed());
    }
    // An older driver rejects an empty top-level sandbox_id even if it
    // ignores the new field. Never fall back to unconditional stop.
    Ok(StopSandboxRequest {
        target: Some(StopRuntimeTarget {
            sandbox_id: sandbox.object_id().into(),
            generation: generation.as_str().to_owned(),
            runtime_identity,
        }),
        ..Default::default()
    })
}

impl ComputeRuntime {
    pub(super) fn supports_conditional_stop(&self) -> bool {
        openshell_core::extension_protocol::has_capability(
            &self.driver_info.negotiated_extension.supported_capabilities,
            openshell_core::extension_protocol::COMPUTE_CONDITIONAL_STOP,
        )
    }

    pub(super) fn require_conditional_stop(&self) -> Result<(), Status> {
        if self.supports_conditional_stop() {
            Ok(())
        } else {
            Err(Status::failed_precondition(
                "compute driver does not support conditional stop",
            ))
        }
    }

    /// Only a positive, pre-mutation rejection may retire a stop intent.
    /// Use the original resource version: never write Error on a successor.
    pub(super) async fn record_stop_rejection(&self, transition: &Sandbox) {
        let sandbox_id = transition.object_id();
        match self
            .write_lifecycle_phase(
                transition,
                SandboxPhase::Error,
                "StopTargetChanged",
                "The driver observed a different live runtime. Verify its binding before retrying.",
            )
            .await
        {
            Ok(updated) => {
                self.sandbox_index.update_from_sandbox(&updated);
                self.sandbox_watch_bus.notify(sandbox_id);
            }
            Err(error) => {
                warn!(sandbox_id, %error, "Skipped conditional stop rejection after a concurrent change");
            }
        }
    }

    // The replica-local lifecycle gate cannot prevent another Gateway from
    // starting a new process after Stopped has been committed. Capture the
    // session IDs first and validate their owner before removing only those IDs.
    pub(super) async fn still_stopped(&self, stopped: &Sandbox) -> Result<bool, String> {
        let Some(current) = self
            .store
            .get_message::<Sandbox>(stopped.object_id())
            .await
            .map_err(|error| format!("check stopped sandbox before session cleanup: {error}"))?
        else {
            return Ok(false);
        };
        if current.phase() != stopped.phase() {
            return Ok(false);
        }
        if sandbox_resource_version(&current) == sandbox_resource_version(stopped) {
            return Ok(true);
        }
        let Ok(generation) = sandbox_runtime_generation(stopped) else {
            return Ok(false);
        };
        Ok(
            sandbox_runtime_generation(&current).as_ref() == Ok(&generation)
                && current.status.as_ref().map(|s| &s.main_process_instance_id)
                    == stopped.status.as_ref().map(|s| &s.main_process_instance_id),
        )
    }
}
