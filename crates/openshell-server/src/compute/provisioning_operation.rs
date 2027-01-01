// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Retain ownership of submitted driver work until its outcome is known.
//!
//! Local cancellation and backend absence cannot prove that an external create
//! stopped. A durable claim prevents another replica from declaring cleanup
//! complete, retrying, or deleting the only record of an unresolved request.

use std::future::Future;
use std::time::Duration;

use openshell_core::{ObjectId, proto::Sandbox};
use tonic::Status;
use tracing::Instrument as _;

use super::{
    ComputeRuntime, provisioning_deadline, sandbox_provisioning_attempt_id,
    sandbox_resource_version, sandbox_runtime_generation,
};
use crate::persistence::PersistenceError;

/// An attempt may contain several recovery operations on the same generation.
/// Keep the last operation ID after settlement so a delayed callback cannot
/// adopt a newer operation merely because it has already finished.
pub(super) fn same_operation(left: &Sandbox, right: &Sandbox) -> bool {
    sandbox_provisioning_attempt_id(left) == sandbox_provisioning_attempt_id(right)
        && operation_id(left) == operation_id(right)
}

pub(super) fn operation_id(sandbox: &Sandbox) -> Option<&str> {
    sandbox
        .status
        .as_ref()?
        .provisioning
        .as_ref()
        .map(|record| record.driver_operation_id.as_str())
}

// Activation is the one legitimate generation change inside a submitted CREATE.
// Its predecessor is written atomically with the DB claim, and the operation ID
// still has to match. A restart or takeover must not inherit this exception.
fn same_launch(current: &Sandbox, starting: &Sandbox) -> bool {
    if sandbox_runtime_generation(current) == sandbox_runtime_generation(starting) {
        return true;
    }
    let identity = |sandbox: &Sandbox| {
        crate::auth::sandbox_session::PersistedSandboxIdentity::read(
            &sandbox.metadata.as_ref()?.annotations,
        )
        .ok()
    };
    let (Some(current), Some(starting)) = (identity(current), identity(starting)) else {
        return false;
    };
    starting.prepared_runtime.is_none()
        && current.auth_epoch == starting.auth_epoch
        && current.prepared_runtime.as_ref().is_some_and(|binding| {
            binding.claimed_from.as_ref()
                == Some(&(starting.runtime_generation, starting.auth_epoch))
        })
}

/// Called only inside a CAS that has checked the prior operation is settled.
/// Legacy rows without an attempt retain their existing lifecycle contract.
pub(super) fn claim_record(sandbox: &mut Sandbox) {
    if let Some(record) = sandbox
        .status
        .as_mut()
        .and_then(|status| status.provisioning.as_mut())
    {
        record.driver_operation_pending = true;
        record.driver_operation_id = uuid::Uuid::new_v4().to_string();
    }
}

pub(super) fn ensure_current_result(current: &Sandbox, owned: &Sandbox) -> Result<(), Status> {
    if !same_operation(current, owned) || !same_launch(current, owned) {
        return Err(Status::aborted(
            "sandbox driver operation changed before result handling",
        ));
    }
    if provisioning_deadline::timed_out(current) {
        return Err(Status::deadline_exceeded("provisioning deadline expired"));
    }
    ensure_operation_settled(current)
}

pub(super) fn ensure_operation_settled(sandbox: &Sandbox) -> Result<(), Status> {
    if provisioning_deadline::driver_operation_pending(sandbox) {
        return Err(Status::failed_precondition(
            "previous driver operation is still pending; retry and deletion are blocked",
        ));
    }
    Ok(())
}

pub(super) fn unknown_restart(status: &Status) -> bool {
    use openshell_core::rpc_error;
    rpc_error::has_precondition_reason(status, rpc_error::SANDBOX_RESTART_OUTCOME_UNKNOWN)
}

pub(super) fn confirmed_rollback(status: &Status) -> bool {
    use openshell_core::rpc_error;
    rpc_error::has_precondition_reason(status, rpc_error::SANDBOX_RESTART_ROLLED_BACK)
}

/// An observed result and the release of its claim must be one write.
#[derive(Clone, Copy)]
enum Settlement<'a> {
    Acknowledged,
    Bound(&'a str),
    RestartRolledBack(Option<&'a super::SandboxStatus>),
}

/// Keep monitor interruption separate from an actual driver response. Only
/// the latter may enter the caller's existing failure recovery path.
#[derive(Debug, thiserror::Error)]
pub(super) enum ProvisioningOperationError {
    #[error("{status}")]
    Driver {
        status: Status,
        settled: Box<Sandbox>,
    },
    #[error("{0}")]
    Monitor(Status),
    #[error("{0}")]
    Unsettled(Status),
}

impl From<ProvisioningOperationError> for Status {
    fn from(error: ProvisioningOperationError) -> Self {
        match error {
            ProvisioningOperationError::Driver { status, .. }
            | ProvisioningOperationError::Monitor(status)
            | ProvisioningOperationError::Unsettled(status) => status,
        }
    }
}

/// A successful launch can replace the compute identity even when the
/// supervisor already registered. The worker must publish that identity
/// atomically with settlement before a different replica can admit STOP.
pub(super) trait ProvisioningResult: Send + 'static {
    fn runtime_binding(&self) -> Option<&str> {
        None
    }
}

impl ProvisioningResult
    for tonic::Response<openshell_core::proto::compute::v1::StartSandboxResponse>
{
    fn runtime_binding(&self) -> Option<&str> {
        Some(&self.get_ref().runtime_identity)
    }
}

impl ProvisioningResult
    for tonic::Response<openshell_core::proto::compute::v1::CreateSandboxResponse>
{
    fn runtime_binding(&self) -> Option<&str> {
        Some(&self.get_ref().runtime_identity)
    }
}

impl ProvisioningResult
    for tonic::Response<openshell_core::proto::compute::v1::StopSandboxResponse>
{
}
#[cfg(test)]
impl ProvisioningResult for () {}

impl ComputeRuntime {
    /// Claim before polling the operation, then retain its task even when the
    /// caller or deadline monitor leaves. Pending describes the owned future,
    /// not backend cancellation: transport-error ambiguity remains governed by
    /// the compute driver's existing error contract.
    pub(super) async fn await_provisioning_operation<T: ProvisioningResult>(
        &self,
        starting: &Sandbox,
        operation: impl Future<Output = Result<T, Status>> + Send + 'static,
    ) -> Result<(T, Box<Sandbox>), ProvisioningOperationError> {
        let claimed = self
            .claim_provisioning_operation(starting)
            .await
            .map_err(ProvisioningOperationError::Monitor)?;
        self.await_claimed_provisioning_operation(&claimed, None, operation)
            .await
    }

    /// The caller has atomically claimed both its lifecycle transition and the
    /// operation. The detached worker owns I/O, not the caller's local gate.
    pub(super) async fn await_claimed_provisioning_operation<T: ProvisioningResult>(
        &self,
        starting: &Sandbox,
        previous: Option<&Sandbox>,
        operation: impl Future<Output = Result<T, Status>> + Send + 'static,
    ) -> Result<(T, Box<Sandbox>), ProvisioningOperationError> {
        let tracked = sandbox_provisioning_attempt_id(starting).is_some();
        let runtime = self.clone();
        let owned_attempt = starting.clone();
        // A rejected explicit start did not execute a replacement command.
        // Preserve its predecessor's result, never its old operation ownership.
        let terminal_result = previous
            .filter(|row| {
                row.phase() == super::SandboxPhase::Completed as i32
                    || super::is_failed_main_process_result(row)
                    || (row.phase() == super::SandboxPhase::Stopped as i32
                        && row.status.as_ref().is_some_and(|s| s.exit_code.is_some()))
            })
            .and_then(|row| row.status.as_ref())
            .map(|status| Box::new(status.clone()));
        // Dropping a JoinHandle detaches its task. Do not abort it on a monitor
        // error or deadline: the remote side may still commit the request.
        let worker = async move {
            let result = match operation.await {
                // A bounded driver lookup can end without proving failure or
                // success. Release local locks but retain the durable interlock.
                Err(status) if unknown_restart(&status) => {
                    return Err(ProvisioningOperationError::Unsettled(status));
                }
                result => result,
            };
            let settled = if tracked {
                // Only the negotiated driver can attest to a completed
                // rollback. A transport error still uses normal reconciliation.
                let settlement = match &result {
                    Err(status)
                        if runtime.supports_conditional_stop() && confirmed_rollback(status) =>
                    {
                        Settlement::RestartRolledBack(terminal_result.as_deref())
                    }
                    Ok(response)
                        if runtime.supports_sandbox_authentication()
                            && runtime.supports_conditional_stop() =>
                    {
                        response
                            .runtime_binding()
                            .filter(|id| !id.is_empty())
                            .map_or(Settlement::Acknowledged, Settlement::Bound)
                    }
                    _ => Settlement::Acknowledged,
                };
                let settled = runtime
                    .settle_provisioning_operation(&owned_attempt, settlement)
                    .await
                    .map_err(ProvisioningOperationError::Monitor)?;
                // Settlement records a known response even if another writer
                // rotated identity. That response cannot bind or compensate
                // against the replacement generation in its returned snapshot.
                if !same_launch(&settled, &owned_attempt) {
                    return Err(ProvisioningOperationError::Monitor(Status::aborted(
                        "sandbox runtime generation changed during driver operation",
                    )));
                }
                settled
            } else {
                owned_attempt
            };
            match result {
                Ok(response) => Ok((response, Box::new(settled))),
                Err(status) => Err(ProvisioningOperationError::Driver {
                    status,
                    settled: Box::new(settled),
                }),
            }
        };
        // Retain the request span so detaching ownership preserves the driver
        // call's parent trace, including when the caller stops waiting.
        let mut worker = tokio::spawn(worker.in_current_span());
        loop {
            tokio::select! {
                result = &mut worker => return result.map_err(|error| {
                    ProvisioningOperationError::Unsettled(Status::internal(format!(
                        "driver operation owner terminated; outcome remains unknown: {error}"
                    )))
                })?,
                () = tokio::time::sleep(Duration::from_secs(1)) => {
                    let current = self.store.get_message::<Sandbox>(starting.object_id())
                        .await.map_err(|error| ProvisioningOperationError::Monitor(
                            Status::internal(format!("monitor provisioning: {error}"))
                        ))?
                        .ok_or_else(|| ProvisioningOperationError::Monitor(
                            Status::not_found("sandbox removed during startup")
                        ))?;
                    if !same_operation(&current, starting)
                        || !same_launch(&current, starting) {
                        return Err(ProvisioningOperationError::Monitor(Status::aborted(
                            "sandbox provisioning attempt changed while waiting for compute"
                        )));
                    }
                    if provisioning_deadline::timed_out(&current) {
                        return Err(ProvisioningOperationError::Monitor(Status::deadline_exceeded(
                            "provisioning deadline expired; driver settlement may still be pending"
                        )));
                    }
                }
            }
        }
    }

    // Legacy Starting rows can predate the durable operation record. A
    // driver capable of reporting an uncertain restart needs the same
    // interlock as a new start, without a new preparation budget.
    pub(super) fn needs_start_record(&self, sandbox: &Sandbox) -> bool {
        sandbox.phase() == super::SandboxPhase::Starting as i32
            && sandbox_provisioning_attempt_id(sandbox).is_none()
            && self.supports_conditional_stop()
    }

    pub(super) fn claim_launch(&self, sandbox: &mut Sandbox) {
        if self.needs_start_record(sandbox) {
            sandbox.status.get_or_insert_default().provisioning =
                Some(provisioning_deadline::new_record(
                    openshell_core::time::now_ms(),
                    self.provisioning_repair_window_ms,
                ));
        }
        claim_record(sandbox);
    }

    pub(super) async fn claim_provisioning_operation(
        &self,
        starting: &Sandbox,
    ) -> Result<Sandbox, Status> {
        match sandbox_provisioning_attempt_id(starting) {
            None if !self.needs_start_record(starting) => return Ok(starting.clone()),
            Some("") => return Err(Status::failed_precondition("provisioning attempt is empty")),
            _ => {}
        }
        for _ in 0..super::START_PHASE_CAS_RETRY_LIMIT {
            let current = self
                .store
                .get_message::<Sandbox>(starting.object_id())
                .await
                .map_err(|error| Status::internal(error.to_string()))?
                .ok_or_else(|| Status::not_found("sandbox removed before driver dispatch"))?;
            if provisioning_deadline::timed_out(&current) {
                return Err(Status::deadline_exceeded(
                    "provisioning deadline already expired",
                ));
            }
            if provisioning_deadline::driver_operation_pending(&current) {
                return Err(Status::failed_precondition(
                    "previous driver operation may still complete; retry and deletion are blocked",
                ));
            }
            if !same_operation(&current, starting)
                || sandbox_runtime_generation(&current) != sandbox_runtime_generation(starting)
            {
                return Err(Status::aborted(
                    "provisioning operation changed before driver dispatch",
                ));
            }
            if current.phase() != starting.phase() {
                return Err(Status::aborted(
                    "sandbox phase changed before driver dispatch",
                ));
            }
            match self
                .store
                .update_message_cas::<Sandbox, _>(
                    starting.object_id(),
                    sandbox_resource_version(&current),
                    |row| self.claim_launch(row),
                )
                .await
            {
                Ok(updated) => {
                    self.sandbox_index.update_from_sandbox(&updated);
                    self.sandbox_watch_bus.notify(starting.object_id());
                    return Ok(updated);
                }
                Err(PersistenceError::Conflict { .. }) => {}
                Err(error) => return Err(Status::internal(error.to_string())),
            }
        }
        Err(Status::aborted(
            "sandbox kept changing before driver dispatch",
        ))
    }

    async fn settle_provisioning_operation(
        &self,
        starting: &Sandbox,
        settlement: Settlement<'_>,
    ) -> Result<Sandbox, Status> {
        // Keep the observed response in this task across transient persistence
        // failures. A process crash still leaves the durable claim intact;
        // neither lease expiry nor backend absence can safely clear it.
        loop {
            let result = self
                .try_settle_provisioning_operation(starting, settlement)
                .await;
            match result {
                Ok(settled) => return Ok(settled),
                Err(error) if error.code() == tonic::Code::Aborted => return Err(error),
                Err(error) => {
                    tracing::warn!(sandbox_id = starting.object_id(), %error,
                        "Retaining driver response until operation ownership can be persisted");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    async fn try_settle_provisioning_operation(
        &self,
        starting: &Sandbox,
        settlement: Settlement<'_>,
    ) -> Result<Sandbox, Status> {
        let current = self
            .store
            .get_message::<Sandbox>(starting.object_id())
            .await
            .map_err(|error| Status::internal(error.to_string()))?
            .ok_or_else(|| Status::aborted("sandbox removed before driver settlement"))?;
        if !same_operation(&current, starting) {
            return Err(Status::aborted(
                "provisioning attempt changed before driver settlement",
            ));
        }
        if !provisioning_deadline::driver_operation_pending(&current) {
            self.sandbox_index.update_from_sandbox(&current);
            self.sandbox_watch_bus.notify(starting.object_id());
            return Ok(current);
        }
        let live_attempt =
            same_launch(&current, starting) && !provisioning_deadline::timed_out(&current);
        let rolled_back = live_attempt
            && matches!(settlement, Settlement::RestartRolledBack(_))
            && current.phase() == super::SandboxPhase::Starting as i32
            && starting.phase() == super::SandboxPhase::Starting as i32;
        let binding = match settlement {
            Settlement::Bound(identity) => Some(identity),
            Settlement::Acknowledged | Settlement::RestartRolledBack(_) => None,
        };
        let binding = binding.filter(|_| {
            live_attempt
                && super::committed_warm_binding(&current).is_none()
                // The supervisor may publish a terminal result before the
                // driver returns. A subsequent START needs that binding too.
                && (matches!(
                    super::SandboxPhase::try_from(current.phase()),
                    Ok(super::SandboxPhase::Starting
                        | super::SandboxPhase::Provisioning
                        | super::SandboxPhase::Ready
                        | super::SandboxPhase::Completed)
                ) || super::is_failed_main_process_result(&current))
        });
        let updated = self
            .store
            .update_message_cas::<Sandbox, _>(
                starting.object_id(),
                sandbox_resource_version(&current),
                |sandbox| {
                    if rolled_back && let Settlement::RestartRolledBack(Some(previous)) = settlement
                    {
                        // Keep the current generation, fences and operation ID.
                        // This write also releases the matching claim below.
                        let status = sandbox.status.get_or_insert_default();
                        status.phase = previous.phase;
                        status.exit_code = previous.exit_code;
                        status
                            .main_process_instance_id
                            .clone_from(&previous.main_process_instance_id);
                        if let Some(ready) =
                            previous.conditions.iter().find(|c| c.r#type == "Ready")
                        {
                            super::upsert_ready_condition(&mut sandbox.status, ready.clone());
                        }
                    } else if rolled_back {
                        let resume = super::in_flight_resume_intent(sandbox).is_some();
                        let (phase, reason) = if resume {
                            (super::SandboxPhase::Suspended, "Suspended")
                        } else {
                            (super::SandboxPhase::Stopped, "Stopped")
                        };
                        super::apply_lifecycle_phase(
                            sandbox,
                            phase,
                            reason,
                            "The driver rolled back the failed launch",
                            self.image_preparation_timeout_seconds,
                            self.provisioning_repair_window_ms,
                        );
                    } else if let Some(identity) = binding {
                        super::write_runtime_binding(
                            sandbox,
                            self.configured_driver_name(),
                            identity,
                        );
                    }
                    if let Some(record) = sandbox
                        .status
                        .as_mut()
                        .and_then(|status| status.provisioning.as_mut())
                    {
                        record.driver_operation_pending = false;
                        // Any stop before this response may have seen absence before
                        // the late create committed. Require another cleanup pass.
                        record.cleanup_completed_time = None;
                        // The retry timestamp may be another replica's active
                        // STOP lease. Preserve it through driver settlement.
                    }
                },
            )
            .await
            .map_err(|error| Status::internal(error.to_string()))?;
        self.sandbox_index.update_from_sandbox(&updated);
        self.sandbox_watch_bus.notify(starting.object_id());
        Ok(updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::sandbox_session::{PersistedSandboxIdentity, PreparedRuntimeIdentity};
    use openshell_core::jwt::CredentialEpoch;

    #[test]
    fn only_the_recorded_activation_may_change_a_submitted_launch_generation() {
        let identity = PersistedSandboxIdentity::new().unwrap();
        let mut starting = Sandbox::default();
        identity.write(&mut starting.metadata.get_or_insert_default().annotations);
        let mut claimed = identity.clone();
        let session = openshell_core::SandboxSessionId::new();
        let mut binding =
            PreparedRuntimeIdentity::new(session, [("pod".into(), "uid".into())].into()).unwrap();
        binding.claimed_from = Some((identity.runtime_generation.clone(), identity.auth_epoch));
        claimed.runtime_generation =
            openshell_core::sandbox_generation::SandboxGenerationId::parse(session.to_string())
                .unwrap();
        claimed.prepared_runtime = Some(binding);
        let mut current = starting.clone();
        claimed.write(&mut current.metadata.as_mut().unwrap().annotations);
        assert!(same_launch(&current, &starting));
        assert!(ensure_current_result(&current, &starting).is_ok());
        // A subsequent ownership epoch cannot use a late CREATE result.
        claimed.auth_epoch = CredentialEpoch::new(2).unwrap();
        claimed.write(&mut current.metadata.as_mut().unwrap().annotations);
        assert!(!same_launch(&current, &starting));
        claimed.auth_epoch = identity.auth_epoch;
        claimed.prepared_runtime.as_mut().unwrap().claimed_from = None;
        claimed.write(&mut current.metadata.as_mut().unwrap().annotations);
        assert!(!same_launch(&current, &starting));
        // Normal new generations clear the warm binding.
        claimed.prepared_runtime = None;
        claimed.write(&mut current.metadata.as_mut().unwrap().annotations);
        assert!(!same_launch(&current, &starting));
    }
}
