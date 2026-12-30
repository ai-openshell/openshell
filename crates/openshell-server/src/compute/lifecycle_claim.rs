// SPDX-License-Identifier: Apache-2.0

//! Renewable database ownership of a sandbox's lifecycle. No connection is
//! retained between CAS writes, including while a compute driver is busy.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openshell_core::proto::{Sandbox, SandboxPhase};
use tokio::sync::{oneshot, watch};
use tonic::Status;

use super::lease::{LEASE_RENEWAL_INTERVAL, LEASE_TTL, LeaseError, ReconcilerLease};
use super::{ComputeRuntime, SandboxLifecycleGuard, StartIntent, in_flight_resume_intent};

const CLAIM_IO_TIMEOUT: Duration = Duration::from_secs(5);
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) enum LifecycleAdmission {
    Claimed(SandboxLifecycleGuard),
    Existing(Box<Sandbox>),
}

#[derive(Debug, Default)]
struct ActiveCalls {
    count: AtomicUsize,
    changed: tokio::sync::Notify,
}

struct ActiveCall<'a>(&'a ActiveCalls);

impl Drop for ActiveCall<'_> {
    fn drop(&mut self) {
        self.0.count.fetch_sub(1, Ordering::AcqRel);
        self.0.changed.notify_one();
    }
}

impl ActiveCalls {
    fn enter(&self) -> ActiveCall<'_> {
        self.count.fetch_add(1, Ordering::AcqRel);
        ActiveCall(self)
    }

    async fn drained(&self) {
        loop {
            let changed = self.changed.notified();
            if self.count.load(Ordering::Acquire) == 0 {
                return;
            }
            changed.await;
        }
    }
}

#[derive(Debug)]
pub(super) struct LifecycleClaim {
    // Dropping the last owner releases the lease. Submitted driver work also
    // retains an Arc, so caller cancellation cannot release its ownership.
    _release: oneshot::Sender<()>,
    lost: watch::Sender<bool>,
    released: watch::Receiver<bool>,
    expires: Arc<Mutex<Instant>>,
    active: Arc<ActiveCalls>,
}

impl LifecycleClaim {
    async fn acquire(lease: ReconcilerLease) -> Result<Option<Arc<Self>>, Status> {
        Self::acquire_with_interval(lease, LEASE_RENEWAL_INTERVAL).await
    }

    async fn acquire_with_interval(
        lease: ReconcilerLease,
        renewal_interval: Duration,
    ) -> Result<Option<Arc<Self>>, Status> {
        let acquired_at = Instant::now();
        let mut guard = match tokio::time::timeout(CLAIM_IO_TIMEOUT, lease.acquire_or_steal()).await
        {
            Ok(Ok(guard)) => guard,
            Ok(Err(LeaseError::AlreadyHeld | LeaseError::Conflict | LeaseError::NotFound)) => {
                return Ok(None);
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "Cannot acquire sandbox lifecycle claim");
                return Err(Status::unavailable(
                    "cannot coordinate sandbox lifecycle; retry shortly",
                ));
            }
            Err(_) => {
                return Err(Status::unavailable(
                    "sandbox lifecycle coordination timed out; retry shortly",
                ));
            }
        };
        let (release, mut released) = oneshot::channel();
        let (lost, mut lost_rx) = watch::channel(false);
        let lost_tx = lost.clone();
        let (released_tx, release_done) = watch::channel(false);
        let expires = Arc::new(Mutex::new(acquired_at + LEASE_TTL));
        let worker_expiry = expires.clone();
        let active = Arc::new(ActiveCalls::default());
        let worker_active = active.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut released => break,
                    () = async { let _ = lost_rx.wait_for(|lost| *lost).await; } => break,
                    () = tokio::time::sleep(renewal_interval) => {
                        let expires_at = *worker_expiry.lock().expect("lifecycle expiry poisoned");
                        let renewed_at = Instant::now();
                        let remaining = expires_at.saturating_duration_since(renewed_at);
                        if remaining.is_zero() || !matches!(tokio::time::timeout(CLAIM_IO_TIMEOUT.min(remaining), lease.renew(&mut guard)).await, Ok(Ok(()))) {
                            // Stop local work before expiry permits takeover. A submitted
                            // remote call may still land; the pending-operation interlock
                            // must not interpret cancellation as a known driver outcome.
                            lost_tx.send_replace(true);
                            break;
                        }
                        *worker_expiry.lock().expect("lifecycle expiry poisoned") = renewed_at + LEASE_TTL;
                    }
                }
            }
            // Cancelled futures must drop before a peer can claim the lease.
            // If execution cannot drain, retain the row until TTL expiry.
            if tokio::time::timeout(CLAIM_IO_TIMEOUT, worker_active.drained())
                .await
                .is_err()
            {
                tracing::warn!(
                    "Sandbox lifecycle work did not stop before handoff; retaining lease until expiry"
                );
                released_tx.send_replace(true);
                return;
            }
            // CAS release cannot delete a successor's claim after takeover.
            let _ = tokio::time::timeout(CLAIM_IO_TIMEOUT, lease.release(guard)).await;
            released_tx.send_replace(true);
        });
        Ok(Some(Arc::new(Self {
            _release: release,
            lost,
            released: release_done,
            expires,
            active,
        })))
    }

    pub(super) fn stop(&self) {
        self.lost.send_replace(true);
    }

    async fn wait_released(&self) {
        let mut released = self.released.clone();
        let _ = released.wait_for(|released| *released).await;
    }

    pub(super) fn ensure_owned(&self) -> Result<(), Status> {
        let lost = *self.lost.borrow();
        let expired = Instant::now() >= *self.expires.lock().expect("lifecycle expiry poisoned");
        if lost || expired {
            self.stop();
            Err(ownership_lost())
        } else {
            Ok(())
        }
    }

    pub(super) async fn run<T>(
        &self,
        operation: impl Future<Output = Result<T, Status>>,
    ) -> Result<T, Status> {
        self.ensure_owned()?;
        let _active = self.active.enter();
        let mut lost = self.lost.subscribe();
        tokio::select! {
            biased;
            _ = lost.wait_for(|lost| *lost) => Err(ownership_lost()),
            result = operation => { self.ensure_owned()?; result },
        }
    }
}

fn ownership_lost() -> Status {
    let mut status = Status::unavailable(
        "sandbox lifecycle coordination was interrupted; check sandbox status before retrying",
    );
    status.metadata_mut().insert(
        "openshell-lifecycle-ownership-lost",
        "true".parse().expect("static metadata"),
    );
    status
}

pub(super) fn is_ownership_lost(status: &Status) -> bool {
    status
        .metadata()
        .contains_key("openshell-lifecycle-ownership-lost")
}

impl SandboxLifecycleGuard {
    pub(super) fn ensure_owned(&self) -> Result<(), Status> {
        self.claim
            .as_ref()
            .map_or(Ok(()), |claim| claim.ensure_owned())
    }
}

impl ComputeRuntime {
    pub(super) async fn claim_lifecycle_guard(
        &self,
        mut guard: SandboxLifecycleGuard,
    ) -> Result<Option<SandboxLifecycleGuard>, Status> {
        let lease = ReconcilerLease::for_sandbox(
            self.store.clone(),
            self.replica_id.clone(),
            &guard.sandbox_id,
        );
        let Some(claim) = LifecycleClaim::acquire(lease).await? else {
            return Ok(None);
        };
        self.driver.register_claim(&guard.sandbox_id, &claim)?;
        guard.claim = Some(claim);
        Ok(Some(guard))
    }

    pub async fn prepare_lifecycle_shutdown(&self) {
        if !self.driver_info.gateway_manages_lifecycle {
            self.drain_lifecycle_claims().await;
        }
    }

    /// Close admission before releasing claims; racing acquisitions recheck
    /// admission while registering. Peers can recover without waiting for TTL.
    pub async fn drain_lifecycle_claims(&self) {
        let claims = self.driver.drain_claims();
        for claim in &claims {
            claim.stop();
        }
        futures::future::join_all(claims.iter().map(|claim| claim.wait_released())).await;
    }

    pub(super) async fn try_lifecycle_guard(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<SandboxLifecycleGuard>, Status> {
        self.driver.ensure_lifecycle_admission()?;
        let Some(guard) = self.lifecycle_gates.try_lock_for(sandbox_id) else {
            return Ok(None);
        };
        self.claim_lifecycle_guard(guard).await
    }

    pub(super) async fn lifecycle_guard(
        &self,
        sandbox_id: &str,
    ) -> Result<SandboxLifecycleGuard, Status> {
        let _local_gate = self.lifecycle_gates.gate_for(sandbox_id);
        let deadline = tokio::time::Instant::now() + ADMISSION_TIMEOUT;
        loop {
            let acquired = self.try_lifecycle_guard(sandbox_id).await?;
            if let Some(guard) = acquired {
                return Ok(guard);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Status::failed_precondition(
                    "sandbox has a lifecycle operation in progress; wait for it to complete",
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Same-intent requests observe active work instead of dispatching it again.
    /// The state must be re-read after discovering contention; a name lookup
    /// performed before acquisition may describe an earlier operation.
    pub(super) async fn admit_lifecycle(
        &self,
        sandbox_id: &str,
        verb: &str,
        intent: Option<StartIntent>,
    ) -> Result<LifecycleAdmission, Status> {
        let _local_gate = self.lifecycle_gates.gate_for(sandbox_id);
        let deadline = tokio::time::Instant::now() + ADMISSION_TIMEOUT;
        loop {
            let acquired = self.try_lifecycle_guard(sandbox_id).await?;
            if let Some(guard) = acquired {
                return Ok(LifecycleAdmission::Claimed(guard));
            }
            let current = self
                .store
                .get_message::<Sandbox>(sandbox_id)
                .await
                .map_err(|_| Status::unavailable("cannot read sandbox lifecycle status"))?
                .ok_or_else(|| Status::not_found("sandbox not found"))?;
            let phase = SandboxPhase::try_from(current.phase()).unwrap_or(SandboxPhase::Unknown);
            // A failed rollback STOP can leave Starting after the resume
            // reference was consumed. It is repairable by a clean start,
            // not evidence that the preceding START is still progressing.
            let start_compensation = phase == SandboxPhase::Starting
                && super::provisioning_operation::kind(&current)
                    == Some(super::provisioning_operation::DriverOperationKind::Stop);
            let matching = match (verb, phase) {
                ("start" | "resume", SandboxPhase::Starting) if !start_compensation => {
                    let active = in_flight_resume_intent(&current).map_or(
                        StartIntent::Start,
                        |restart_if_restore_fails| StartIntent::Resume {
                            restart_if_restore_fails,
                        },
                    );
                    intent == Some(active)
                }
                ("start", SandboxPhase::Ready)
                | ("stop", SandboxPhase::Stopped | SandboxPhase::Stopping)
                | ("suspend", SandboxPhase::Suspended | SandboxPhase::Suspending)
                | ("delete", SandboxPhase::Deleting) => true,
                _ => false,
            };
            if matching {
                return Ok(LifecycleAdmission::Existing(Box::new(current)));
            }
            // Delete may follow CREATE before the sandbox becomes ready. Wait
            // for its owner to finish dispatch and settle the result, then
            // acquire the lease and re-read under the mutation guard. Never
            // revoke a live CREATE: it could recreate compute after deletion.
            let deleting_provisioning = verb == "delete" && phase == SandboxPhase::Provisioning;
            let retrying_compensated_start = verb == "start" && start_compensation;
            if !deleting_provisioning
                && !retrying_compensated_start
                && matches!(
                    phase,
                    SandboxPhase::Provisioning
                        | SandboxPhase::Starting
                        | SandboxPhase::Stopping
                        | SandboxPhase::Suspending
                        | SandboxPhase::Deleting
                )
            {
                return Err(Status::failed_precondition(format!(
                    "sandbox is {}; wait for it to complete before {} it",
                    phase
                        .as_str_name()
                        .trim_start_matches("SANDBOX_PHASE_")
                        .to_ascii_lowercase(),
                    match verb {
                        "start" => "starting",
                        "stop" => "stopping",
                        "suspend" => "suspending",
                        "resume" => "resuming",
                        "delete" => "deleting",
                        _ => verb,
                    },
                )));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Status::failed_precondition(
                    "sandbox has a lifecycle operation in progress; wait for it to complete",
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::Store;

    async fn store() -> Arc<Store> {
        Arc::new(Store::connect("sqlite::memory:").await.unwrap())
    }

    fn lease(store: &Arc<Store>, owner: &str, sandbox: &str) -> ReconcilerLease {
        ReconcilerLease::for_sandbox(store.clone(), owner.into(), sandbox)
    }

    #[tokio::test]
    async fn renewal_keeps_claim_alive_and_drop_releases_it() {
        let store = store().await;
        let observer = lease(&store, "observer", "sandbox");
        let claim = LifecycleClaim::acquire_with_interval(
            lease(&store, "owner", "sandbox"),
            Duration::from_millis(10),
        )
        .await
        .unwrap()
        .unwrap();
        let initial = observer.read().await.unwrap().unwrap().resource_version;
        tokio::time::timeout(Duration::from_secs(2), async {
            while observer.read().await.unwrap().unwrap().resource_version == initial {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            LifecycleClaim::acquire(lease(&store, "peer", "sandbox"))
                .await
                .unwrap()
                .is_none()
        );
        // Another sandbox has an independent claim, even on the same database.
        let _independent = LifecycleClaim::acquire(lease(&store, "peer", "other"))
            .await
            .unwrap()
            .unwrap();
        drop(claim);
        tokio::time::timeout(Duration::from_secs(2), async {
            while observer.read().await.unwrap().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            LifecycleClaim::acquire(lease(&store, "peer", "sandbox"))
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn expired_owner_cannot_renew_or_release_its_successor() {
        let store = store().await;
        // A dead process leaves its persisted lease without a renewal worker.
        let old = lease(&store, "dead", "sandbox").with_ttl(Duration::ZERO);
        let mut old_guard = old.acquire_or_steal().await.unwrap();
        let successor = lease(&store, "survivor", "sandbox").with_ttl(Duration::ZERO);
        let new_guard = successor.acquire_or_steal().await.unwrap();
        assert!(matches!(
            old.renew(&mut old_guard).await,
            Err(LeaseError::Conflict)
        ));
        assert!(matches!(
            old.release(old_guard).await,
            Err(LeaseError::Conflict)
        ));
        assert_eq!(successor.read().await.unwrap().unwrap().holder, "survivor");
        successor.release(new_guard).await.unwrap();
    }

    async fn recreated_claim_rejects_stale_owner(store: Arc<Store>) {
        let owner = lease(&store, "same-replica", "recreated");
        let mut stale = owner.acquire_or_steal().await.unwrap();
        store
            .delete("sandbox_lifecycle_claim", "sandbox-lifecycle:recreated")
            .await
            .unwrap();
        let replacement = owner.acquire_or_steal().await.unwrap();
        assert_eq!(
            stale.resource_version(),
            replacement.resource_version(),
            "recreation deliberately reuses version one"
        );
        assert!(matches!(
            owner.renew(&mut stale).await,
            Err(LeaseError::Conflict)
        ));
        assert!(matches!(
            owner.release(stale).await,
            Err(LeaseError::Conflict)
        ));
        assert!(owner.read().await.unwrap().is_some());
        owner.release(replacement).await.unwrap();
    }

    #[tokio::test]
    async fn recreated_claim_at_version_one_rejects_stale_renewal_and_release() {
        recreated_claim_rejects_stale_owner(store().await).await;
    }

    #[tokio::test]
    async fn paused_owner_checks_expiry_before_dispatch_and_after_a_driver_reply() {
        for expire_before_dispatch in [false, true] {
            let store = store().await;
            let claim = LifecycleClaim::acquire(lease(&store, "owner", "paused"))
                .await
                .unwrap()
                .unwrap();
            let polled = std::sync::atomic::AtomicBool::new(false);
            if expire_before_dispatch {
                *claim.expires.lock().unwrap() = Instant::now();
            }
            let result = claim
                .run(async {
                    polled.store(true, Ordering::SeqCst);
                    *claim.expires.lock().unwrap() = Instant::now();
                    Ok(())
                })
                .await
                .unwrap_err();
            assert!(is_ownership_lost(&result));
            assert_eq!(polled.load(Ordering::SeqCst), !expire_before_dispatch);
            claim.wait_released().await;
        }
    }

    #[tokio::test]
    async fn handoff_releases_the_database_claim_only_after_driver_work_drops() {
        struct Dropped(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let store = store().await;
        let claim = LifecycleClaim::acquire(lease(&store, "owner", "handoff-order"))
            .await
            .unwrap()
            .unwrap();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = dropped.clone();
        let owner = claim.clone();
        let (started, ready) = oneshot::channel();
        let work = tokio::spawn(async move {
            owner
                .run(async move {
                    let _dropped = Dropped(observed);
                    started.send(()).unwrap();
                    std::future::pending::<Result<(), Status>>().await
                })
                .await
        });
        ready.await.unwrap();
        claim.stop();
        claim.wait_released().await;
        assert!(dropped.load(Ordering::Acquire));
        assert!(
            lease(&store, "observer", "handoff-order")
                .read()
                .await
                .unwrap()
                .is_none()
        );
        assert!(is_ownership_lost(&work.await.unwrap().unwrap_err()));
    }

    #[tokio::test]
    async fn ownership_loss_cancels_work_and_never_releases_a_new_owner() {
        let store = store().await;
        let claim = LifecycleClaim::acquire_with_interval(
            lease(&store, "owner", "sandbox"),
            Duration::from_millis(10),
        )
        .await
        .unwrap()
        .unwrap();
        let successor = lease(&store, "successor", "sandbox").with_ttl(Duration::ZERO);
        let new_guard = successor.acquire_or_steal().await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            claim.run(std::future::pending::<Result<(), Status>>()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(is_ownership_lost(&result));
        claim.wait_released().await;
        assert!(claim.ensure_owned().is_err());
        assert_eq!(successor.read().await.unwrap().unwrap().holder, "successor");
        successor.release(new_guard).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database; run mise run test:rust:postgres"]
    async fn postgres_lifecycle_claims_coordinate_independent_gateway_stores() {
        let schema = crate::persistence::test_postgres::TestSchema::create("lifecycle_claim").await;
        let first = Arc::new(schema.connect_store().await);
        let second = Arc::new(schema.connect_store().await);
        recreated_claim_rejects_stale_owner(first.clone()).await;
        let owner = LifecycleClaim::acquire(lease(&first, "first", "sandbox"))
            .await
            .unwrap()
            .unwrap();
        assert!(
            LifecycleClaim::acquire(lease(&second, "second", "sandbox"))
                .await
                .unwrap()
                .is_none()
        );
        let independent = LifecycleClaim::acquire(lease(&second, "second", "other"))
            .await
            .unwrap()
            .unwrap();
        owner.stop();
        owner.wait_released().await;
        let successor = LifecycleClaim::acquire(lease(&second, "second", "sandbox"))
            .await
            .unwrap()
            .unwrap();
        successor.stop();
        independent.stop();
        successor.wait_released().await;
        independent.wait_released().await;
        drop((owner, successor, independent, first, second));
        schema.drop_schema().await;
    }
}
