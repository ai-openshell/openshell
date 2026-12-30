// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Retain ownership of submitted driver work until its outcome is known.
//!
//! Local cancellation and backend absence cannot prove that an external create
//! stopped. A durable claim prevents another replica from declaring cleanup
//! complete, retrying, or deleting the only record of an unresolved request.

use std::future::Future;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use openshell_core::{ObjectId, proto::Sandbox};
use tonic::Status;
use tracing::Instrument as _;

use super::{
    ComputeRuntime, provisioning_deadline, sandbox_provisioning_attempt_id,
    sandbox_resource_version, sandbox_runtime_generation,
};
use crate::persistence::PersistenceError;

/// CREATE submission is recorded at the concrete driver call, after local
/// archive preparation. The remote adapter refines this while awaiting its
/// read-only admission handshake, before it can send CREATE.
#[derive(Debug, Default)]
pub(super) struct DispatchEvidence {
    submitted: AtomicBool,
    fallback_create: AtomicBool,
    remote_preflight: AtomicBool,
    remote_submitted: AtomicBool,
}

tokio::task_local! {
    static DISPATCH: Arc<DispatchEvidence>;
    pub(super) static RECOVERY_DEADLINE: tokio::time::Instant;
}

impl DispatchEvidence {
    pub(super) fn current() -> Option<Arc<Self>> {
        DISPATCH.try_with(Arc::clone).ok()
    }

    pub(super) fn may_have_been_submitted(&self) -> bool {
        self.submitted.load(Ordering::Acquire)
            && (!self.remote_preflight.load(Ordering::Acquire)
                || self.remote_submitted.load(Ordering::Acquire))
    }

    pub(super) fn fallback_create() {
        let _ =
            DISPATCH.try_with(|evidence| evidence.fallback_create.store(true, Ordering::Release));
    }

    pub(super) fn submitted() {
        let _ = DISPATCH.try_with(|evidence| evidence.submitted.store(true, Ordering::Release));
    }

    pub(super) fn remote_preflight() {
        let _ =
            DISPATCH.try_with(|evidence| evidence.remote_preflight.store(true, Ordering::Release));
    }

    pub(super) fn remote_submitted() {
        let _ =
            DISPATCH.try_with(|evidence| evidence.remote_submitted.store(true, Ordering::Release));
    }
}

/// Internal dispatch intent is part of the opaque operation ID. This lets a
/// successor resume an idempotent START without redispatching an unresolved
/// CREATE (which can own an uploaded archive) or a compensating STOP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DriverOperationKind {
    Create,
    Start,
    Stop,
    Restart,
}

const START_CREATE_OPERATION: &str = "internal.openshell.ai/start-create-operation";

const RESTART_START_OPERATION: &str = "internal.openshell.ai/restart-start-operation";

pub(super) fn start_pending(sandbox: &Sandbox) -> bool {
    (kind(sandbox) == Some(DriverOperationKind::Start)
        && provisioning_deadline::driver_operation_pending(sandbox)
        && !start_create_pending(sandbox))
        || restart_start_pending(sandbox)
}

pub(super) fn start_create_pending(sandbox: &Sandbox) -> bool {
    kind(sandbox) == Some(DriverOperationKind::Start)
        && provisioning_deadline::driver_operation_pending(sandbox)
        && sandbox.metadata.as_ref().is_some_and(|metadata| {
            metadata
                .annotations
                .get(START_CREATE_OPERATION)
                .map(String::as_str)
                == operation_id(sandbox)
        })
}

pub(super) fn restart_start_pending(sandbox: &Sandbox) -> bool {
    kind(sandbox) == Some(DriverOperationKind::Restart)
        && provisioning_deadline::driver_operation_pending(sandbox)
        && sandbox.metadata.as_ref().is_some_and(|metadata| {
            metadata
                .annotations
                .get(RESTART_START_OPERATION)
                .map(String::as_str)
                == operation_id(sandbox)
        })
}

pub(super) fn mark_restart_start(sandbox: &mut Sandbox) {
    if let Some(id) = operation_id(sandbox).map(str::to_owned) {
        sandbox
            .metadata
            .get_or_insert_default()
            .annotations
            .insert(RESTART_START_OPERATION.into(), id);
    }
}

impl DriverOperationKind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

pub(super) fn kind(sandbox: &Sandbox) -> Option<DriverOperationKind> {
    match operation_id(sandbox)?.split_once(':')?.0 {
        "create" => Some(DriverOperationKind::Create),
        "start" => Some(DriverOperationKind::Start),
        "stop" => Some(DriverOperationKind::Stop),
        "restart" => Some(DriverOperationKind::Restart),
        _ => None,
    }
}

/// An attempt may contain several recovery operations on the same generation.
/// Keep the last operation ID after settlement so a delayed callback cannot
/// adopt a newer operation merely because it has already finished.
pub(super) fn same_operation(left: &Sandbox, right: &Sandbox) -> bool {
    sandbox_provisioning_attempt_id(left) == sandbox_provisioning_attempt_id(right)
        && operation_id(left) == operation_id(right)
}

fn operation_id(sandbox: &Sandbox) -> Option<&str> {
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
pub(super) fn claim_record(sandbox: &mut Sandbox, kind: DriverOperationKind) {
    if let Some(metadata) = sandbox.metadata.as_mut() {
        metadata.annotations.remove(RESTART_START_OPERATION);
        metadata.annotations.remove(START_CREATE_OPERATION);
    }
    if let Some(record) = sandbox
        .status
        .as_mut()
        .and_then(|status| status.provisioning.as_mut())
    {
        record.driver_operation_pending = true;
        record.driver_operation_id = format!("{}:{}", kind.prefix(), uuid::Uuid::new_v4());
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

impl ComputeRuntime {
    /// Claim before polling the operation, then retain its task even when the
    /// caller or deadline monitor leaves. Pending describes the owned future,
    /// not backend cancellation: transport-error ambiguity remains governed by
    /// the compute driver's existing error contract.
    pub(super) async fn await_provisioning_operation<T: Send + 'static>(
        &self,
        starting: &Sandbox,
        operation: impl Future<Output = Result<T, Status>> + Send + 'static,
    ) -> Result<(T, Box<Sandbox>), ProvisioningOperationError> {
        self.await_provisioning_operation_kind(starting, DriverOperationKind::Start, operation)
            .await
    }

    pub(super) async fn await_provisioning_operation_kind<T: Send + 'static>(
        &self,
        starting: &Sandbox,
        kind: DriverOperationKind,
        operation: impl Future<Output = Result<T, Status>> + Send + 'static,
    ) -> Result<(T, Box<Sandbox>), ProvisioningOperationError> {
        let claimed = self
            .claim_provisioning_operation(starting, kind)
            .await
            .map_err(ProvisioningOperationError::Monitor)?;
        self.await_claimed_provisioning_operation(&claimed, operation)
            .await
    }

    /// The caller has atomically claimed both its lifecycle transition and the
    /// operation. The detached worker owns I/O, not the caller's local gate.
    pub(super) async fn await_claimed_provisioning_operation<T: Send + 'static>(
        &self,
        starting: &Sandbox,
        operation: impl Future<Output = Result<T, Status>> + Send + 'static,
    ) -> Result<(T, Box<Sandbox>), ProvisioningOperationError> {
        self.await_claimed_provisioning_operation_with_runtime_identity(starting, operation, |_| {
            Ok(None)
        })
        .await
    }

    /// Persist a recovered runtime binding in the same CAS that settles START.
    pub(super) async fn await_claimed_provisioning_operation_with_runtime_identity<
        T: Send + 'static,
    >(
        &self,
        starting: &Sandbox,
        operation: impl Future<Output = Result<T, Status>> + Send + 'static,
        runtime_identity: impl FnOnce(&T) -> Result<Option<String>, Status> + Send + 'static,
    ) -> Result<(T, Box<Sandbox>), ProvisioningOperationError> {
        let tracked = sandbox_provisioning_attempt_id(starting).is_some();
        let runtime = self.clone();
        let owned_attempt = starting.clone();
        let ownership = self.driver.claim_for(starting.object_id());
        // Spawned tasks do not inherit task locals. Retain the recovery
        // deadline even if its monitor returns before the driver does.
        let recovery_deadline = RECOVERY_DEADLINE.try_with(|deadline| *deadline).ok();
        // Dropping a JoinHandle detaches its task. Do not abort it on a monitor
        // error or deadline: the remote side may still commit the request.
        let worker = async move {
            // Keep one lease for the entire submitted operation, including
            // multi-call restart/compensation and durable response settlement.
            let evidence = Arc::new(DispatchEvidence::default());
            let owner = ownership.as_ref();
            let call = DISPATCH.scope(evidence.clone(), async move {
                if let Some(claim) = owner {
                    claim.run(operation).await
                } else {
                    operation.await
                }
            });
            let result = if let Some(deadline) = recovery_deadline {
                if let Ok(result) = tokio::time::timeout_at(deadline, call).await {
                    result
                } else {
                    if let Some(claim) = ownership.as_ref() {
                        claim.stop();
                    }
                    return Err(ProvisioningOperationError::Unsettled(
                        Status::deadline_exceeded(
                            "recovered driver operation exceeded its execution deadline; outcome remains unknown",
                        ),
                    ));
                }
            } else {
                call.await
            };
            if let Err(status) = &result
                && super::lifecycle_claim::is_ownership_lost(status)
            {
                if (kind(&owned_attempt) == Some(DriverOperationKind::Create)
                    || evidence.fallback_create.load(Ordering::Acquire))
                    && !evidence.may_have_been_submitted()
                {
                    runtime
                        .settle_provisioning_operation(&owned_attempt, None)
                        .await
                        .map_err(ProvisioningOperationError::Monitor)?;
                }
                return Err(ProvisioningOperationError::Unsettled(status.clone()));
            }
            if let Err(status) = &result
                && openshell_core::ComputeDriverError::outcome_is_unknown(status)
            {
                return Err(ProvisioningOperationError::Unsettled(status.clone()));
            }
            let binding = match &result {
                Ok(response) => {
                    runtime_identity(response).map_err(ProvisioningOperationError::Unsettled)?
                }
                Err(_) => None,
            };
            let settled = if tracked {
                let settled = runtime
                    .settle_provisioning_operation(&owned_attempt, binding.as_deref())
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

    /// Arm a non-replayable CREATE stage without changing the START operation
    /// or its generation. Peers must not infer CREATE completion from absence.
    pub(super) async fn mark_start_create_operation(&self, owned: &Sandbox) -> Result<(), Status> {
        DispatchEvidence::fallback_create();
        for _ in 0..super::START_PHASE_CAS_RETRY_LIMIT {
            let current = self
                .store
                .get_message::<Sandbox>(owned.object_id())
                .await
                .map_err(|error| Status::internal(error.to_string()))?
                .ok_or_else(|| Status::aborted("sandbox removed before fallback CREATE"))?;
            if !same_operation(&current, owned)
                || !same_launch(&current, owned)
                || kind(&current) != Some(DriverOperationKind::Start)
                || !provisioning_deadline::driver_operation_pending(&current)
            {
                return Err(Status::aborted(
                    "START operation changed before fallback CREATE",
                ));
            }
            if provisioning_deadline::timed_out(&current) {
                return Err(Status::deadline_exceeded(
                    "provisioning expired before fallback CREATE",
                ));
            }
            let id = operation_id(&current)
                .expect("START operation checked")
                .to_string();
            match self
                .store
                .update_message_cas::<Sandbox, _>(
                    owned.object_id(),
                    sandbox_resource_version(&current),
                    |sandbox| {
                        sandbox
                            .metadata
                            .get_or_insert_default()
                            .annotations
                            .insert(START_CREATE_OPERATION.into(), id.clone());
                    },
                )
                .await
            {
                Ok(updated) => {
                    self.sandbox_index.update_from_sandbox(&updated);
                    self.sandbox_watch_bus.notify(owned.object_id());
                    return Ok(());
                }
                Err(PersistenceError::Conflict { .. }) => {}
                Err(error) => return Err(Status::internal(error.to_string())),
            }
        }
        Err(Status::aborted(
            "sandbox kept changing before fallback CREATE",
        ))
    }

    pub(super) async fn claim_provisioning_operation(
        &self,
        starting: &Sandbox,
        kind: DriverOperationKind,
    ) -> Result<Sandbox, Status> {
        let Some(attempt_id) = sandbox_provisioning_attempt_id(starting) else {
            // Legacy rows without an attempt do not gain a synthetic deadline.
            return Ok(starting.clone());
        };
        if attempt_id.is_empty() {
            return Err(Status::failed_precondition("provisioning attempt is empty"));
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
                    |sandbox| claim_record(sandbox, kind),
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
        runtime_identity: Option<&str>,
    ) -> Result<Sandbox, Status> {
        // Keep the observed response in this task across transient persistence
        // failures. A process crash still leaves the durable claim intact;
        // neither lease expiry nor backend absence can safely clear it.
        loop {
            let result = self
                .try_settle_provisioning_operation(starting, runtime_identity)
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
        runtime_identity: Option<&str>,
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
        if runtime_identity.is_some() && !same_launch(&current, starting) {
            return Err(Status::aborted(
                "runtime generation changed before binding settlement",
            ));
        }
        if !provisioning_deadline::driver_operation_pending(&current) {
            self.sandbox_index.update_from_sandbox(&current);
            self.sandbox_watch_bus.notify(starting.object_id());
            return Ok(current);
        }
        let updated = self
            .store
            .update_message_cas::<Sandbox, _>(
                starting.object_id(),
                sandbox_resource_version(&current),
                |sandbox| {
                    if let Some(identity) = runtime_identity {
                        let metadata = sandbox.metadata.get_or_insert_default();
                        metadata.annotations.insert(
                            super::COMPUTE_DRIVER_ANNOTATION.into(),
                            self.configured_driver_name().into(),
                        );
                        metadata.annotations.insert(
                            super::COMPUTE_RUNTIME_IDENTITY_ANNOTATION.into(),
                            identity.into(),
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
