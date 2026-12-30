// SPDX-License-Identifier: Apache-2.0

use super::*;

fn peer(runtime: &ComputeRuntime, driver: SharedComputeDriver) -> ComputeRuntime {
    let mut peer = runtime.clone();
    peer.replica_id = "peer".into();
    peer.lifecycle_gates = Arc::default();
    peer.mutation_locks = Arc::new(LocalMutationLocks::new());
    peer.driver = TracedDriver::new(driver, "peer-driver".into());
    peer
}

#[tokio::test]
async fn fallback_create_keeps_its_operation_pending_through_expiry_and_handoff() {
    for handoff in [false, true] {
        let driver = ControlledDriver::new();
        driver.set_start_outcome(ControlledLifecycleOutcome::NotFound);
        driver.block_create();
        let runtime = test_runtime(driver.clone()).await;
        let peer_driver = ControlledDriver::new();
        peer_driver.set_start_outcome(ControlledLifecycleOutcome::NotFound);
        peer_driver.set_stop_outcome(ControlledLifecycleOutcome::NotFound);
        let other = peer(&runtime, peer_driver.clone());
        let now = openshell_core::time::now_ms();
        let mut sandbox = sandbox_record(
            "sb-fallback-create",
            "fallback-create",
            SandboxPhase::Starting,
        );
        sandbox.status.as_mut().unwrap().provisioning =
            Some(provisioning_deadline::new_record(now, 5_000));
        runtime.store.put_message(&sandbox).await.unwrap();
        let mut previous = runtime
            .claim_provisioning_timeout(&sandbox, now + 5_001)
            .await
            .unwrap()
            .unwrap();
        previous
            .status
            .as_mut()
            .unwrap()
            .provisioning
            .as_mut()
            .unwrap()
            .cleanup_completed_time =
            Some(openshell_core::time::timestamp_from_millis(now).unwrap());
        runtime.store.put_message(&previous).await.unwrap();
        let starting = runtime.clone();
        let start =
            tokio::spawn(async move { starting.start_sandbox("default", "fallback-create").await });
        tokio::time::timeout(Duration::from_secs(3), driver.create_started.notified())
            .await
            .unwrap();
        let owned = wait_driver_pending(&runtime, sandbox.object_id(), true).await;
        assert!(provisioning_operation::start_create_pending(&owned));
        assert!(!provisioning_operation::start_pending(&owned));
        let deadline = provisioning_deadline::ProvisioningDeadline::from_record(
            owned
                .status
                .as_ref()
                .unwrap()
                .provisioning
                .as_ref()
                .unwrap(),
        )
        .unwrap()
        .deadline_at_ms()
        .unwrap();
        let expired = runtime
            .claim_provisioning_timeout(&owned, deadline + 1)
            .await
            .unwrap()
            .unwrap();
        if handoff {
            runtime.prepare_lifecycle_shutdown().await;
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(3), start)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        if !handoff {
            // A known late response can still settle after its monitor exits.
            driver.release_create();
            wait_driver_pending(&runtime, sandbox.object_id(), false).await;
        }
        wait_lifecycle_released(&runtime, sandbox.object_id()).await;
        other.recover_lifecycle_transitions(false).await.unwrap();
        let guard = other.lifecycle_guard(sandbox.object_id()).await.unwrap();
        other
            .reclaim_provisioning_timeout(&expired, &guard)
            .await
            .unwrap();
        let retained = other
            .store
            .get_message::<Sandbox>(sandbox.object_id())
            .await
            .unwrap()
            .unwrap();
        let record = retained
            .status
            .as_ref()
            .unwrap()
            .provisioning
            .as_ref()
            .unwrap();
        assert!(provisioning_operation::same_operation(&owned, &retained));
        assert_eq!(
            sandbox_runtime_generation(&owned),
            sandbox_runtime_generation(&retained)
        );
        assert_eq!(record.driver_operation_pending, handoff);
        assert_eq!(record.cleanup_completed_time.is_none(), handoff);
        assert_eq!(
            peer_driver.start_calls(),
            0,
            "START must not settle a fallback CREATE from absence"
        );
        assert_eq!(peer_driver.create_calls.load(Ordering::SeqCst), 0);
        if handoff {
            drop(guard);
            assert_eq!(
                other
                    .delete_sandbox("default", "fallback-create")
                    .await
                    .unwrap_err()
                    .code(),
                Code::FailedPrecondition
            );
            assert_eq!(
                other
                    .start_sandbox("default", "fallback-create")
                    .await
                    .unwrap_err()
                    .code(),
                Code::FailedPrecondition
            );
        }
    }
}

#[tokio::test]
async fn clean_start_waits_for_compensation_lease_instead_of_reporting_already_starting() {
    let driver = ControlledDriver::new();
    let runtime = test_runtime(driver.clone()).await;
    let other = peer(&runtime, driver.clone());
    let mut sandbox = sandbox_record(
        "sb-compensation-release",
        "compensation-release",
        SandboxPhase::Starting,
    );
    sandbox.status.as_mut().unwrap().provisioning = Some(provisioning_deadline::new_record(
        openshell_core::time::now_ms(),
        300_000,
    ));
    provisioning_operation::claim_record(&mut sandbox, DriverOperationKind::Stop);
    sandbox
        .status
        .as_mut()
        .unwrap()
        .provisioning
        .as_mut()
        .unwrap()
        .driver_operation_pending = false;
    runtime.store.put_message(&sandbox).await.unwrap();
    let compensation = runtime.lifecycle_guard(sandbox.object_id()).await.unwrap();
    let mut retry =
        tokio::spawn(async move { other.start_sandbox("default", "compensation-release").await });
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut retry)
            .await
            .is_err(),
        "a settled rollback STOP is not an active START"
    );
    assert_eq!(driver.start_calls(), 0);
    drop(compensation);
    tokio::time::timeout(Duration::from_secs(3), retry)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(driver.start_resume_requests(), vec![(false, false)]);
}

#[tokio::test]
async fn expired_start_handoff_resolves_the_same_operation_then_completes_cleanup() {
    for kind in [DriverOperationKind::Start, DriverOperationKind::Restart] {
        for rejected in [false, true] {
            let driver = ControlledDriver::new();
            driver.block_start();
            let mut runtime = test_runtime(driver.clone()).await;
            enable_runtime_identity_binding(&mut runtime);
            let peer_driver = ControlledDriver::new();
            peer_driver.set_runtime_identity("replacement-runtime");
            let other = peer(&runtime, peer_driver.clone());
            let now = openshell_core::time::now_ms();
            let mut sandbox = sandbox_record(
                "sb-expired-handoff",
                "expired-handoff",
                SandboxPhase::Starting,
            );
            set_compute_runtime_binding(&mut sandbox, "predecessor-runtime");
            sandbox.status.as_mut().unwrap().provisioning =
                Some(provisioning_deadline::new_record(now, 5_000));
            provisioning_operation::claim_record(&mut sandbox, kind);
            if kind == DriverOperationKind::Restart {
                provisioning_operation::mark_restart_start(&mut sandbox);
            }
            runtime.store.put_message(&sandbox).await.unwrap();
            let guard = runtime.lifecycle_guard(sandbox.object_id()).await.unwrap();
            let owned = sandbox.clone();
            let departing = runtime.clone();
            let monitor = tokio::spawn(async move {
                let operation = departing.driver.call_owned(
                    openshell_otel::rpc::START_SANDBOX,
                    Some(owned.object_id()),
                    |driver| async move {
                        driver
                            .start_sandbox(Request::new(StartSandboxRequest::default()))
                            .await
                    },
                );
                departing
                    .await_claimed_provisioning_operation(&owned, operation)
                    .await
            });
            tokio::time::timeout(Duration::from_secs(3), driver.start_started.notified())
                .await
                .unwrap();
            let expired = runtime
                .claim_provisioning_timeout(&sandbox, now + 5_001)
                .await
                .unwrap()
                .unwrap();
            runtime.prepare_lifecycle_shutdown().await;
            assert!(monitor.await.unwrap().is_err());
            drop(guard);
            wait_lifecycle_released(&runtime, sandbox.object_id()).await;
            let cleanup = other.lifecycle_guard(sandbox.object_id()).await.unwrap();
            other
                .reclaim_provisioning_timeout(&expired, &cleanup)
                .await
                .unwrap();
            assert_eq!(
                peer_driver.stop_calls(),
                0,
                "resolve START before stopping its replacement"
            );
            drop(cleanup);
            wait_lifecycle_released(&other, sandbox.object_id()).await;
            // A failed recovery read after expiry must still preserve intent.
            *peer_driver.start_error.lock().unwrap() = Some(
                openshell_core::ComputeDriverError::OutcomeUnknown(
                    "temporary admission metadata lookup failure".into(),
                )
                .into(),
            );
            other.recover_lifecycle_transitions(false).await.unwrap();
            wait_lifecycle_released(&other, sandbox.object_id()).await;
            let pending = wait_driver_pending(&other, sandbox.object_id(), true).await;
            assert_eq!(pending.phase(), SandboxPhase::Error as i32);
            assert!(provisioning_operation::same_operation(&sandbox, &pending));
            assert_eq!(
                peer_driver.stop_calls(),
                0,
                "unknown START must not be declared reclaimed"
            );
            *peer_driver.start_error.lock().unwrap() =
                rejected.then(|| Status::failed_precondition("resource attachment denied"));
            other.recover_lifecycle_transitions(false).await.unwrap();
            wait_lifecycle_released(&other, sandbox.object_id()).await;
            let settled = wait_driver_pending(&other, sandbox.object_id(), false).await;
            let record = settled
                .status
                .as_ref()
                .unwrap()
                .provisioning
                .as_ref()
                .unwrap();
            assert_eq!(settled.phase(), SandboxPhase::Error as i32);
            assert!(provisioning_deadline::timed_out(&settled));
            assert_eq!(
                record.timeout_time,
                expired
                    .status
                    .as_ref()
                    .unwrap()
                    .provisioning
                    .as_ref()
                    .unwrap()
                    .timeout_time
            );
            assert!(record.cleanup_completed_time.is_some());
            assert!(provisioning_operation::same_operation(&sandbox, &settled));
            assert_eq!(peer_driver.start_calls(), 2);
            assert!(
                peer_driver
                    .start_generations()
                    .iter()
                    .all(|generation| generation
                        == sandbox_runtime_generation(&sandbox).unwrap().as_str())
            );
            assert_eq!(
                peer_driver.stop_calls(),
                1,
                "STOP is cleanup after START resolves, never a replacement restart"
            );
            assert_eq!(
                sandbox_compute_runtime_identity(&settled),
                if rejected {
                    "predecessor-runtime"
                } else {
                    "replacement-runtime"
                }
            );
            other
                .delete_sandbox("default", "expired-handoff")
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn expired_start_recovery_releases_its_execution_lease_and_retries() {
    let driver = ControlledDriver::new();
    driver.block_start();
    let runtime = test_runtime(driver.clone()).await;
    let now = openshell_core::time::now_ms();
    let mut sandbox = sandbox_record("sb-expired-stall", "expired-stall", SandboxPhase::Starting);
    sandbox.status.as_mut().unwrap().provisioning =
        Some(provisioning_deadline::new_record(now, 5_000));
    provisioning_operation::claim_record(&mut sandbox, DriverOperationKind::Start);
    runtime.store.put_message(&sandbox).await.unwrap();
    runtime
        .claim_provisioning_timeout(&sandbox, now + 5_001)
        .await
        .unwrap()
        .unwrap();
    runtime
        .recover_lifecycle_transitions_with_budgets(
            false,
            Duration::from_millis(30),
            Duration::from_millis(150),
        )
        .await
        .unwrap();
    wait_lifecycle_released(&runtime, sandbox.object_id()).await;
    let pending = wait_driver_pending(&runtime, sandbox.object_id(), true).await;
    assert!(provisioning_deadline::timed_out(&pending));
    assert_eq!(driver.start_calls(), 1);
    assert_eq!(driver.stop_calls(), 0);
    driver.release_start();
    runtime.recover_lifecycle_transitions(false).await.unwrap();
    let settled = wait_driver_pending(&runtime, sandbox.object_id(), false).await;
    assert!(
        settled
            .status
            .as_ref()
            .unwrap()
            .provisioning
            .as_ref()
            .unwrap()
            .cleanup_completed_time
            .is_some()
    );
    assert!(provisioning_operation::same_operation(&sandbox, &settled));
    assert_eq!(driver.start_calls(), 2);
    assert_eq!(driver.stop_calls(), 1);
}

#[tokio::test]
async fn expiry_does_not_redispatch_a_pending_create_as_start() {
    let driver = ControlledDriver::new();
    let runtime = test_runtime(driver.clone()).await;
    let now = openshell_core::time::now_ms();
    let mut sandbox = sandbox_record(
        "sb-expired-create",
        "expired-create",
        SandboxPhase::Provisioning,
    );
    sandbox.status.as_mut().unwrap().provisioning =
        Some(provisioning_deadline::new_record(now, 5_000));
    provisioning_operation::claim_record(&mut sandbox, DriverOperationKind::Create);
    runtime.store.put_message(&sandbox).await.unwrap();
    runtime
        .claim_provisioning_timeout(&sandbox, now + 5_001)
        .await
        .unwrap()
        .unwrap();
    runtime.recover_lifecycle_transitions(false).await.unwrap();
    let retained = wait_driver_pending(&runtime, sandbox.object_id(), true).await;
    assert!(provisioning_deadline::timed_out(&retained));
    assert_eq!(driver.start_calls(), 0);
    assert_eq!(driver.stop_calls(), 0);
}

#[tokio::test]
async fn recovered_start_binds_runtime_before_settlement_even_if_monitor_is_aborted() {
    let driver = ControlledDriver::new();
    driver.block_start();
    driver.set_runtime_identity("adopted-runtime");
    let mut runtime = test_runtime(driver.clone()).await;
    enable_runtime_identity_binding(&mut runtime);
    let mut sandbox = sandbox_record("sb-atomic-binding", "atomic-binding", SandboxPhase::Ready);
    set_compute_runtime_binding(&mut sandbox, "predecessor-runtime");
    sandbox.status.as_mut().unwrap().provisioning = Some(provisioning_deadline::new_record(
        openshell_core::time::now_ms(),
        300_000,
    ));
    provisioning_operation::claim_record(&mut sandbox, DriverOperationKind::Start);
    runtime.store.put_message(&sandbox).await.unwrap();
    let guard = runtime.lifecycle_guard(sandbox.object_id()).await.unwrap();
    let recovering = runtime.clone();
    let monitor = tokio::spawn(async move {
        let operation = recovering.driver.call_owned(
            openshell_otel::rpc::START_SANDBOX,
            Some(sandbox.object_id()),
            |driver| async move {
                driver
                    .start_sandbox(Request::new(StartSandboxRequest::default()))
                    .await
            },
        );
        recovering
            .await_claimed_provisioning_operation_with_runtime_identity(
                &sandbox,
                operation,
                |response| Ok(Some(response.get_ref().runtime_identity.clone())),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), driver.start_started.notified())
        .await
        .unwrap();
    monitor.abort();
    let _ = monitor.await;
    driver.release_start();
    let settled = wait_driver_pending(&runtime, "sb-atomic-binding", false).await;
    assert_eq!(
        sandbox_compute_runtime_identity(&settled),
        "adopted-runtime"
    );
    drop(guard);
}

#[tokio::test]
async fn submitted_create_preserves_its_archive_when_lease_checks_reject_the_result() {
    for reply_before_revocation in [false, true] {
        let driver = ControlledDriver::new();
        driver.block_create();
        let mut runtime = test_runtime(driver.clone()).await;
        let mut sandbox = sandbox_record(
            "sb-archive-loss",
            "archive-loss",
            SandboxPhase::Provisioning,
        );
        sandbox.status.as_mut().unwrap().provisioning =
            Some(provisioning_deadline::new_preparation_record(
                openshell_core::time::now_ms(),
                1800,
                300_000,
            ));
        let root = tempfile::tempdir().unwrap();
        let upload = stage_create_test_upload(&mut runtime, &mut sandbox, root.path());
        let marker = upload.parent().unwrap().join(".driver-request-pending");
        let creating = runtime.clone();
        let create =
            tokio::spawn(async move { creating.create_sandbox(sandbox, None, false).await });
        tokio::time::timeout(Duration::from_secs(3), driver.create_started.notified())
            .await
            .unwrap();
        let claim = runtime.driver.claim_for("sb-archive-loss").unwrap();
        if reply_before_revocation {
            // Revoke in the driver's response poll: the inner ownership check
            // rejects success after the concrete closure has finalized it.
            *driver.create_revoke_claim.lock().unwrap() = Some(claim);
            driver.release_create();
        } else {
            claim.stop();
        }
        assert!(create.await.unwrap().is_err());
        wait_lifecycle_released(&runtime, "sb-archive-loss").await;
        let pending = wait_driver_pending(&runtime, "sb-archive-loss", true).await;
        assert!(provisioning_deadline::driver_operation_pending(&pending));
        assert!(
            upload.exists(),
            "an ownership error must not delete a submitted archive"
        );
        if !reply_before_revocation {
            assert!(
                marker.exists(),
                "an unresolved driver call must stay protected"
            );
        }
        // Cancellation can interrupt even successful marker removal. Keeping
        // the marker in that case is conservative; the archive must survive.
        assert_eq!(driver.create_calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn create_cancelled_during_archive_preparation_is_proven_unsent() {
    let driver = ControlledDriver::new();
    driver.set_delete_outcome(ControlledDeleteOutcome::Ok(false));
    let mut runtime = test_runtime(driver.clone()).await;
    let other = peer(&runtime, driver.clone());
    let mut sandbox = sandbox_record("sb-marker", "marker", SandboxPhase::Provisioning);
    sandbox.status.as_mut().unwrap().provisioning =
        Some(provisioning_deadline::new_preparation_record(
            openshell_core::time::now_ms(),
            1800,
            300_000,
        ));
    let root = tempfile::tempdir().unwrap();
    let upload = stage_create_test_upload(&mut runtime, &mut sandbox, root.path());
    let preparing = runtime.rootfs_tar_staging.pause_dispatch();
    let creating = runtime.clone();
    let create = tokio::spawn(async move { creating.create_sandbox(sandbox, None, false).await });
    tokio::time::timeout(Duration::from_secs(3), preparing.notified())
        .await
        .unwrap();
    runtime.prepare_lifecycle_shutdown().await;
    assert!(create.await.unwrap().is_err());
    assert_eq!(driver.create_calls.load(Ordering::SeqCst), 0);
    wait_driver_pending(&runtime, "sb-marker", false).await;
    other.delete_sandbox("default", "marker").await.unwrap();
    assert!(
        other
            .store
            .get_message::<Sandbox>("sb-marker")
            .await
            .unwrap()
            .is_none()
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while upload.exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn local_restore_continues_past_a_long_lived_lease_and_rechecks_deferred_intent() {
    for stop_deferred in [false, true] {
        let driver = ControlledDriver::new();
        let runtime = test_runtime_with_gateway_managed_lifecycle(driver.clone(), "local").await;
        let other = peer(&runtime, driver.clone());
        for (id, name) in [("a-contended", "contended"), ("b-free", "free")] {
            runtime
                .store
                .put_message(&sandbox_record(id, name, SandboxPhase::Ready))
                .await
                .unwrap();
        }
        let held = other.lifecycle_guard("a-contended").await.unwrap();
        let restoring = runtime.clone();
        let restore = tokio::spawn(async move { restoring.start_persisted_sandboxes().await });
        // The held lease has a 30-second TTL and keeps renewing; the free
        // sandbox must start before the 10-second request admission budget.
        tokio::time::timeout(Duration::from_secs(2), driver.start_started.notified())
            .await
            .unwrap();
        assert_eq!(
            driver.start_requests(),
            vec![("b-free".into(), "free".into())]
        );
        if stop_deferred {
            runtime
                .store
                .update_message_cas::<Sandbox, _>("a-contended", 0, |sandbox| {
                    sandbox.set_phase(SandboxPhase::Stopped as i32);
                })
                .await
                .unwrap();
        }
        drop(held);
        tokio::time::timeout(Duration::from_secs(3), restore)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(driver.start_calls(), if stop_deferred { 1 } else { 2 });
    }
}

#[tokio::test]
async fn abandoned_start_monitor_retains_the_owned_execution_deadline() {
    let driver = ControlledDriver::new();
    driver.block_start();
    let runtime = test_runtime(driver.clone()).await;
    let peer_driver = ControlledDriver::new();
    let other = peer(&runtime, peer_driver.clone());
    let mut sandbox = sandbox_record(
        "sb-owned-deadline",
        "owned-deadline",
        SandboxPhase::Starting,
    );
    sandbox.status.as_mut().unwrap().provisioning = Some(provisioning_deadline::new_record(
        openshell_core::time::now_ms(),
        5_000,
    ));
    runtime.store.put_message(&sandbox).await.unwrap();
    let guard = runtime.lifecycle_guard(sandbox.object_id()).await.unwrap();
    let owned = sandbox.clone();
    let recovering = runtime.clone();
    let monitor = tokio::spawn(async move {
        let call = recovering.driver.call_owned(
            openshell_otel::rpc::START_SANDBOX,
            Some(owned.object_id()),
            |driver| async move {
                driver
                    .start_sandbox(Request::new(StartSandboxRequest::default()))
                    .await
            },
        );
        provisioning_operation::RECOVERY_DEADLINE
            .scope(
                tokio::time::Instant::now() + Duration::from_millis(300),
                recovering.await_provisioning_operation(&owned, call),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), driver.start_started.notified())
        .await
        .unwrap();
    monitor.abort();
    let _ = monitor.await;
    let pending = wait_driver_pending(&runtime, sandbox.object_id(), true).await;
    drop(guard);
    wait_lifecycle_released(&runtime, sandbox.object_id()).await;
    assert!(provisioning_deadline::driver_operation_pending(
        &runtime
            .store
            .get_message::<Sandbox>(sandbox.object_id())
            .await
            .unwrap()
            .unwrap()
    ));
    other.recover_lifecycle_transitions(false).await.unwrap();
    let settled = wait_driver_pending(&other, sandbox.object_id(), false).await;
    assert!(provisioning_operation::same_operation(&pending, &settled));
    assert_eq!(driver.start_calls(), 1);
    assert_eq!(peer_driver.start_calls(), 1);
}

#[tokio::test]
async fn background_start_retains_its_recorded_deadline_after_the_sweep_moves_on() {
    let driver = ControlledDriver::new();
    driver.block_start();
    let runtime = test_runtime(driver.clone()).await;
    let other = peer(&runtime, driver.clone());
    let mut sandbox = sandbox_record("sb-slow-start", "slow-start", SandboxPhase::Starting);
    sandbox.status.as_mut().unwrap().provisioning = Some(provisioning_deadline::new_record(
        openshell_core::time::now_ms(),
        5_000,
    ));
    runtime.store.put_message(&sandbox).await.unwrap();
    runtime
        .recover_lifecycle_transitions_with_budgets(
            false,
            Duration::from_millis(50),
            Duration::from_millis(150),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(driver.start_calls(), 1);
    assert!(
        other
            .try_lifecycle_guard(sandbox.object_id())
            .await
            .unwrap()
            .is_none()
    );
    driver.release_start();
    wait_driver_pending(&runtime, sandbox.object_id(), false).await;
    wait_lifecycle_released(&runtime, sandbox.object_id()).await;
}

#[tokio::test]
async fn slow_recovered_delete_keeps_ownership_and_completes_after_the_sweep_moves_on() {
    let driver = ControlledDriver::new();
    *driver.delete_delay.lock().unwrap() = Some(Duration::from_secs(12));
    let runtime = test_runtime(driver.clone()).await;
    let other = peer(&runtime, driver.clone());
    for (id, name, phase) in [
        ("a-slow", "slow", SandboxPhase::Deleting),
        ("b-next", "next", SandboxPhase::Stopping),
    ] {
        runtime
            .store
            .put_message(&sandbox_record(id, name, phase))
            .await
            .unwrap();
    }
    tokio::time::timeout(
        Duration::from_secs(11),
        runtime.recover_lifecycle_transitions(false),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        driver.stop_calls(),
        1,
        "later transitions must not wait for DELETE completion"
    );
    assert_eq!(driver.delete_calls(), 1);
    assert!(
        other.try_lifecycle_guard("a-slow").await.unwrap().is_none(),
        "background DELETE must keep its lease"
    );
    other.recover_lifecycle_transitions(false).await.unwrap();
    assert_eq!(
        driver.delete_calls(),
        1,
        "a later sweep must not submit a duplicate DELETE"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while runtime
            .store
            .get_message::<Sandbox>("a-slow")
            .await
            .unwrap()
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(driver.delete_calls(), 1);
}

#[tokio::test]
async fn create_cancelled_before_first_poll_releases_its_pending_operation() {
    let driver = ControlledDriver::new();
    driver.set_delete_outcome(ControlledDeleteOutcome::Ok(false));
    let mut runtime = test_runtime(driver.clone()).await;
    let other = peer(&runtime, driver.clone());
    let mut sandbox = sandbox_record("sb-unsent", "unsent", SandboxPhase::Provisioning);
    sandbox.status.as_mut().unwrap().provisioning =
        Some(provisioning_deadline::new_preparation_record(
            openshell_core::time::now_ms(),
            1800,
            300_000,
        ));
    let root = tempfile::tempdir().unwrap();
    let upload = stage_create_test_upload(&mut runtime, &mut sandbox, root.path());
    let token = take_public_staging_token(&mut sandbox, &runtime.driver_info.name).unwrap();
    let staged = runtime.rootfs_tar_staging.consume(&token).unwrap();
    provisioning_operation::claim_record(&mut sandbox, DriverOperationKind::Create);
    runtime.store.put_message(&sandbox).await.unwrap();
    let guard = runtime.lifecycle_guard(sandbox.object_id()).await.unwrap();
    runtime.prepare_lifecycle_shutdown().await;
    let call = runtime.driver.call_owned(
        openshell_otel::rpc::CREATE_SANDBOX,
        Some(sandbox.object_id()),
        move |driver| async move {
            let _staged = staged;
            driver
                .create_sandbox(Request::new(CreateSandboxRequest::default()))
                .await
        },
    );
    let error = runtime
        .await_claimed_provisioning_operation(&sandbox, call)
        .await
        .unwrap_err();
    assert!(lifecycle_claim::is_ownership_lost(&Status::from(error)));
    assert_eq!(driver.create_calls.load(Ordering::SeqCst), 0);
    wait_driver_pending(&runtime, sandbox.object_id(), false).await;
    drop(guard);
    other.delete_sandbox("default", "unsent").await.unwrap();
    assert!(
        other
            .store
            .get_message::<Sandbox>(sandbox.object_id())
            .await
            .unwrap()
            .is_none()
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while upload.exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn create_cancelled_during_remote_admission_releases_pending_and_upload() {
    use crate::test_support::{FakeComputeDriver, FakeComputeDriverCall};
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("admission.sock");
    let driver = FakeComputeDriver::new();
    let _server = driver.serve_uds(&socket).unwrap();
    let endpoint = connect_remote_compute_driver("test", &socket)
        .await
        .unwrap();
    let remote = Arc::new(RemoteComputeDriver::new(endpoint.channel));
    remote
        .get_capabilities(Request::new(GetCapabilitiesRequest::default()))
        .await
        .unwrap();
    let (entered, release) = driver.pause_capabilities();
    driver.clear_calls();
    let mut runtime = test_runtime(remote.clone()).await;
    let peer_driver = ControlledDriver::new();
    peer_driver.set_delete_outcome(ControlledDeleteOutcome::Ok(false));
    let other = peer(&runtime, peer_driver);
    let mut sandbox = sandbox_record("sb-preflight", "preflight", SandboxPhase::Provisioning);
    sandbox.status.as_mut().unwrap().provisioning =
        Some(provisioning_deadline::new_preparation_record(
            openshell_core::time::now_ms(),
            1800,
            300_000,
        ));
    let upload = stage_create_test_upload(&mut runtime, &mut sandbox, root.path());
    let token = take_public_staging_token(&mut sandbox, &runtime.driver_info.name).unwrap();
    let mut staged = runtime.rootfs_tar_staging.consume(&token).unwrap();
    provisioning_operation::claim_record(&mut sandbox, DriverOperationKind::Create);
    runtime.store.put_message(&sandbox).await.unwrap();
    let guard = runtime.lifecycle_guard(sandbox.object_id()).await.unwrap();
    let owned = sandbox.clone();
    let creating = runtime.clone();
    let create = tokio::spawn(async move {
        let call = creating.driver.call_owned(
            openshell_otel::rpc::CREATE_SANDBOX,
            Some(owned.object_id()),
            move |driver| async move {
                staged.prepare_dispatch().await?;
                staged.disarm();
                let response = driver
                    .create_sandbox(Request::new(CreateSandboxRequest::default()))
                    .await;
                staged.finish_driver_operation(response.is_ok()).await;
                response
            },
        );
        creating
            .await_claimed_provisioning_operation(&owned, call)
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), entered.notified())
        .await
        .unwrap();
    runtime.prepare_lifecycle_shutdown().await;
    assert!(create.await.unwrap().is_err());
    release.add_permits(1);
    wait_driver_pending(&runtime, sandbox.object_id(), false).await;
    assert!(
        !driver
            .calls()
            .iter()
            .any(|call| matches!(call, FakeComputeDriverCall::CreateSandbox { .. }))
    );
    drop(guard);
    other.delete_sandbox("default", "preflight").await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while upload.exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn startup_waits_for_a_contended_lease_and_rechecks_running_intent() {
    for stop_while_waiting in [false, true] {
        let driver = ControlledDriver::new();
        let runtime = test_runtime_with_gateway_managed_lifecycle(driver.clone(), "local").await;
        let other = peer(&runtime, driver.clone());
        runtime
            .store
            .put_message(&sandbox_record(
                "sb-restore",
                "restore",
                SandboxPhase::Ready,
            ))
            .await
            .unwrap();
        // Transition recovery must not claim a settled Ready row at all.
        runtime
            .recover_persisted_lifecycle_transitions()
            .await
            .unwrap();
        let held = other
            .try_lifecycle_guard("sb-restore")
            .await
            .unwrap()
            .expect("settled Ready row must not acquire a recovery lease");
        let restoring = runtime.clone();
        let mut restore = tokio::spawn(async move { restoring.start_persisted_sandboxes().await });
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut restore)
                .await
                .is_err()
        );
        assert_eq!(driver.start_calls(), 0);
        if stop_while_waiting {
            runtime
                .store
                .update_message_cas::<Sandbox, _>("sb-restore", 0, |sandbox| {
                    sandbox.set_phase(SandboxPhase::Stopped as i32);
                })
                .await
                .unwrap();
        }
        drop(held);
        tokio::time::timeout(Duration::from_secs(3), restore)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(driver.start_calls(), usize::from(!stop_while_waiting));
    }
}

#[tokio::test]
async fn stalled_recovery_preserves_transition_and_does_not_block_later_work() {
    let driver = ControlledDriver::new();
    driver.block_delete();
    let runtime = test_runtime(driver.clone()).await;
    for (id, name, phase) in [
        ("a-delete", "delete", SandboxPhase::Deleting),
        ("b-stop", "stop", SandboxPhase::Stopping),
    ] {
        runtime
            .store
            .put_message(&sandbox_record(id, name, phase))
            .await
            .unwrap();
    }
    tokio::time::timeout(
        Duration::from_secs(3),
        runtime.recover_lifecycle_transitions_with_budgets(
            false,
            Duration::from_millis(50),
            Duration::from_millis(150),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(driver.delete_calls(), 1);
    assert_eq!(driver.stop_calls(), 1);
    let deleting = runtime
        .store
        .get_message::<Sandbox>("a-delete")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(deleting.phase(), SandboxPhase::Deleting as i32);
    let stopped = runtime
        .store
        .get_message::<Sandbox>("b-stop")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stopped.phase(), SandboxPhase::Stopped as i32);
    runtime.recover_pending_sandbox_updates().await.unwrap();
    driver.delete_blocked.store(false, Ordering::SeqCst);
    wait_lifecycle_released(&runtime, "a-delete").await;
    runtime.recover_lifecycle_transitions(false).await.unwrap();
    assert!(
        runtime
            .store
            .get_message::<Sandbox>("a-delete")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn delete_during_provisioning_waits_for_create_on_either_replica() {
    for use_peer in [false, true] {
        let driver = ControlledDriver::new();
        driver.block_create();
        let runtime = test_runtime(driver.clone()).await;
        let deleting = if use_peer {
            peer(&runtime, driver.clone())
        } else {
            runtime.clone()
        };
        let mut sandbox = sandbox_record(
            "sb-create-delete",
            "create-delete",
            SandboxPhase::Provisioning,
        );
        sandbox.status.as_mut().unwrap().provisioning =
            Some(provisioning_deadline::new_preparation_record(
                openshell_core::time::now_ms(),
                1800,
                300_000,
            ));
        let creating = runtime.clone();
        let create =
            tokio::spawn(async move { creating.create_sandbox(sandbox, None, false).await });
        tokio::time::timeout(Duration::from_secs(3), driver.create_started.notified())
            .await
            .unwrap();
        let mut delete =
            tokio::spawn(async move { deleting.delete_sandbox("default", "create-delete").await });
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut delete)
                .await
                .is_err(),
            "delete must wait for the active CREATE instead of rejecting provisioning"
        );
        assert_eq!(
            driver.delete_calls(),
            0,
            "CREATE and DELETE must never overlap"
        );
        driver.release_create();
        let created = create.await.unwrap().unwrap();
        assert_eq!(created.phase(), SandboxPhase::Provisioning as i32);
        tokio::time::timeout(Duration::from_secs(3), delete)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            driver.delete_calls(),
            1,
            "delete must not require readiness"
        );
        // The driver's acknowledgement precedes its asynchronous Deleted
        // watch. Retain the tombstone until that cleanup is confirmed.
        let deleting = runtime
            .store
            .get_message::<Sandbox>("sb-create-delete")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(deleting.phase(), SandboxPhase::Deleting as i32);
        assert!(!provisioning_deadline::driver_operation_pending(&deleting));
    }
}

#[tokio::test]
async fn delete_during_provisioning_retains_an_unresolved_create_without_a_lease() {
    let driver = ControlledDriver::new();
    let runtime = test_runtime(driver.clone()).await;
    let other = peer(&runtime, driver.clone());
    let mut sandbox = sandbox_record("sb-unresolved", "unresolved", SandboxPhase::Provisioning);
    sandbox.status.as_mut().unwrap().provisioning =
        Some(provisioning_deadline::new_preparation_record(
            openshell_core::time::now_ms(),
            1800,
            300_000,
        ));
    provisioning_operation::claim_record(&mut sandbox, DriverOperationKind::Create);
    runtime.store.put_message(&sandbox).await.unwrap();
    let error = other
        .delete_sandbox("default", "unresolved")
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert!(error.message().contains("pending"));
    assert_eq!(driver.delete_calls(), 0);
    let retained = runtime
        .store
        .get_message::<Sandbox>("sb-unresolved")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.phase(), SandboxPhase::Provisioning as i32);
    assert!(provisioning_deadline::driver_operation_pending(&retained));
    assert!(provisioning_operation::same_operation(&sandbox, &retained));
}

#[tokio::test]
async fn duplicate_start_joins_on_either_replica_and_recovery_skips_the_owner() {
    let driver = ControlledDriver::new();
    driver.block_start();
    let runtime = test_runtime(driver.clone()).await;
    let other = peer(&runtime, driver.clone());
    runtime
        .store
        .put_message(&sandbox_record("sb-claim", "claim", SandboxPhase::Stopped))
        .await
        .unwrap();
    let start = {
        let runtime = runtime.clone();
        tokio::spawn(async move { runtime.start_sandbox("default", "claim").await })
    };
    tokio::time::timeout(Duration::from_secs(3), driver.start_started.notified())
        .await
        .unwrap();
    for replica in [&runtime, &other] {
        let observed = tokio::time::timeout(
            Duration::from_secs(1),
            replica.start_sandbox("default", "claim"),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(observed.phase(), SandboxPhase::Starting as i32);
        let conflict = replica.stop_sandbox("default", "claim").await.unwrap_err();
        assert_eq!(conflict.code(), Code::FailedPrecondition);
        assert!(conflict.message().contains("starting"));
        assert!(!conflict.message().contains("replica"));
    }
    other
        .recover_persisted_lifecycle_transitions()
        .await
        .unwrap();
    assert_eq!(driver.start_calls(), 1);
    assert_eq!(driver.stop_calls(), 0);
    driver.release_start();
    start.await.unwrap().unwrap();
}

#[tokio::test]
async fn duplicate_stop_joins_and_opposite_start_reports_stopping() {
    let driver = ControlledDriver::new();
    driver.block_stop();
    let runtime = test_runtime(driver.clone()).await;
    let other = peer(&runtime, driver.clone());
    runtime
        .store
        .put_message(&sandbox_record(
            "sb-stop-claim",
            "stop-claim",
            SandboxPhase::Ready,
        ))
        .await
        .unwrap();
    let stop = {
        let runtime = runtime.clone();
        tokio::spawn(async move { runtime.stop_sandbox("default", "stop-claim").await })
    };
    tokio::time::timeout(Duration::from_secs(3), driver.stop_started.notified())
        .await
        .unwrap();
    let observed = other.stop_sandbox("default", "stop-claim").await.unwrap();
    assert_eq!(observed.phase(), SandboxPhase::Stopping as i32);
    let error = other
        .start_sandbox("default", "stop-claim")
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert!(error.message().contains("stopping"));
    assert_eq!(driver.stop_calls(), 1);
    driver.release_stop();
    stop.await.unwrap().unwrap();
}

#[tokio::test]
async fn graceful_shutdown_releases_an_active_stop_for_peer_recovery() {
    let departing_driver = ControlledDriver::new();
    departing_driver.block_stop();
    let runtime = test_runtime(departing_driver.clone()).await;
    let surviving_driver = ControlledDriver::new();
    let other = peer(&runtime, surviving_driver.clone());
    runtime
        .store
        .put_message(&sandbox_record(
            "sb-handoff",
            "handoff",
            SandboxPhase::Ready,
        ))
        .await
        .unwrap();
    let stop = {
        let runtime = runtime.clone();
        tokio::spawn(async move { runtime.stop_sandbox("default", "handoff").await })
    };
    tokio::time::timeout(
        Duration::from_secs(3),
        departing_driver.stop_started.notified(),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), runtime.prepare_lifecycle_shutdown())
        .await
        .unwrap();
    let interrupted = tokio::time::timeout(Duration::from_secs(3), stop)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(interrupted.code(), Code::Unavailable);
    assert!(
        runtime
            .try_lifecycle_guard("another-sandbox")
            .await
            .is_err()
    );
    other
        .recover_persisted_lifecycle_transitions()
        .await
        .unwrap();
    assert_eq!(surviving_driver.stop_calls(), 1);
    let settled = other
        .store
        .get_message::<Sandbox>("sb-handoff")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.phase(), SandboxPhase::Stopped as i32);
}

async fn assert_pending_start_handoff(ready: bool, resume: bool) {
    let driver = ControlledDriver::new();
    driver.block_start();
    let mut runtime = test_runtime(driver.clone()).await;
    runtime
        .driver_info
        .negotiated_extension
        .supported_capabilities
        .push(openshell_core::extension_protocol::COMPUTE_SUSPEND_RESUME.into());
    let peer_driver = ControlledDriver::new();
    let other = peer(&runtime, peer_driver.clone());
    let mut sandbox = sandbox_record(
        "sb-start-handoff",
        "start-handoff",
        if resume {
            SandboxPhase::Suspended
        } else {
            SandboxPhase::Stopped
        },
    );
    sandbox.status.as_mut().unwrap().provisioning = Some(provisioning_deadline::new_record(
        openshell_core::time::now_ms(),
        300_000,
    ));
    runtime.store.put_message(&sandbox).await.unwrap();
    let start = {
        let runtime = runtime.clone();
        tokio::spawn(async move {
            if resume {
                runtime
                    .resume_sandbox("default", "start-handoff", true)
                    .await
            } else {
                runtime.start_sandbox("default", "start-handoff").await
            }
        })
    };
    tokio::time::timeout(Duration::from_secs(3), driver.start_started.notified())
        .await
        .unwrap();
    let owned = wait_driver_pending(&runtime, "sb-start-handoff", true).await;
    if ready {
        runtime
            .store
            .update_message_cas::<Sandbox, _>("sb-start-handoff", 0, |sandbox| {
                sandbox.set_phase(SandboxPhase::Ready as i32);
            })
            .await
            .unwrap();
    }
    runtime.prepare_lifecycle_shutdown().await;
    assert!(start.await.unwrap().is_err());
    assert!(
        provisioning_deadline::driver_operation_pending(
            &runtime
                .store
                .get_message::<Sandbox>("sb-start-handoff")
                .await
                .unwrap()
                .unwrap(),
        ),
        "lease release must not manufacture a known driver response"
    );
    other
        .recover_persisted_lifecycle_transitions()
        .await
        .unwrap();
    let recovered = wait_driver_pending(&other, "sb-start-handoff", false).await;
    assert_eq!(peer_driver.start_calls(), 1);
    assert!(provisioning_operation::same_operation(&owned, &recovered));
    assert_eq!(
        sandbox_runtime_generation(&owned),
        sandbox_runtime_generation(&recovered)
    );
    assert_eq!(driver.start_generations(), peer_driver.start_generations());
    assert_eq!(
        driver.start_resume_requests(),
        peer_driver.start_resume_requests()
    );
}

#[tokio::test]
async fn graceful_shutdown_hands_off_pending_start_and_resume_before_or_after_readiness() {
    for ready in [false, true] {
        for resume in [false, true] {
            Box::pin(assert_pending_start_handoff(ready, resume)).await;
        }
    }
}

#[tokio::test]
async fn active_claim_prevents_peer_pruning_and_out_of_band_cleanup() {
    let driver = ControlledDriver::new();
    let runtime = test_runtime(driver.clone()).await;
    let other = peer(&runtime, driver.clone());
    let sandbox = sandbox_record("sb-retain", "retain", SandboxPhase::Starting);
    runtime.store.put_message(&sandbox).await.unwrap();
    let _claim = runtime.lifecycle_guard(sandbox.object_id()).await.unwrap();
    other.apply_deleted(sandbox.object_id()).await.unwrap();
    let record = runtime
        .store
        .get(Sandbox::object_type(), sandbox.object_id())
        .await
        .unwrap()
        .unwrap();
    other
        .prune_missing_sandbox(record, i64::MAX, 0)
        .await
        .unwrap();
    assert!(
        runtime
            .store
            .get_message::<Sandbox>(sandbox.object_id())
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(driver.delete_calls(), 0);
}

#[tokio::test]
async fn graceful_shutdown_hands_off_suspend_and_delete() {
    for delete in [false, true] {
        let driver = ControlledDriver::new();
        driver.block_delete();
        driver.suspend_blocked.store(true, Ordering::SeqCst);
        let mut runtime = test_runtime(driver.clone()).await;
        runtime
            .driver_info
            .negotiated_extension
            .supported_capabilities
            .push(openshell_core::extension_protocol::COMPUTE_SUSPEND_RESUME.into());
        let surviving_driver = ControlledDriver::new();
        let other = peer(&runtime, surviving_driver.clone());
        runtime
            .store
            .put_message(&sandbox_record(
                "sb-quiesce-handoff",
                "quiesce-handoff",
                SandboxPhase::Ready,
            ))
            .await
            .unwrap();
        let departing = runtime.clone();
        let operation = tokio::spawn(async move {
            if delete {
                departing
                    .delete_sandbox("default", "quiesce-handoff")
                    .await
                    .map(|_| ())
            } else {
                departing
                    .suspend_sandbox("default", "quiesce-handoff")
                    .await
                    .map(|_| ())
            }
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            if delete {
                driver.delete_started.notified().await;
            } else {
                driver.suspend_started.notified().await;
            }
        })
        .await
        .unwrap();
        runtime.prepare_lifecycle_shutdown().await;
        assert!(operation.await.unwrap().is_err());
        other.recover_lifecycle_transitions(false).await.unwrap();
        let recovered = other
            .store
            .get_message::<Sandbox>("sb-quiesce-handoff")
            .await
            .unwrap();
        if delete {
            assert_eq!(surviving_driver.delete_calls(), 1);
            assert!(recovered.is_none());
        } else {
            assert_eq!(surviving_driver.suspend_calls(), 1);
            assert_eq!(recovered.unwrap().phase(), SandboxPhase::Suspended as i32);
        }
    }
}

#[tokio::test]
async fn graceful_shutdown_hands_off_an_automatic_restart_with_its_operation_identity() {
    for ready in [false, true] {
        let driver = ControlledDriver::new();
        driver.block_start();
        let mut runtime = test_runtime(driver.clone()).await;
        enable_runtime_identity_binding(&mut runtime);
        driver.set_runtime_identity("replacement-runtime");
        let other_driver = ControlledDriver::new();
        other_driver.set_runtime_identity("replacement-runtime");
        let other = peer(&runtime, other_driver.clone());
        let mut sandbox = sandbox_record(
            "sb-restart-handoff",
            "restart-handoff",
            SandboxPhase::Starting,
        );
        set_compute_runtime_binding(&mut sandbox, "old-runtime");
        sandbox.spec = Some(SandboxSpec {
            restart_policy: SandboxRestartPolicy::Always as i32,
            ..Default::default()
        });
        let status = sandbox.status.as_mut().unwrap();
        status.restart_count = 1;
        status.exit_code = Some(1);
        status.next_restart_time = restart_timestamp(openshell_core::time::now_ms() - 1);
        status.provisioning = Some(provisioning_deadline::new_record(
            openshell_core::time::now_ms(),
            300_000,
        ));
        runtime.store.put_message(&sandbox).await.unwrap();
        let departing = runtime.clone();
        let restart = tokio::spawn(async move {
            departing
                .restart_sandbox_runtime("sb-restart-handoff")
                .await
        });
        tokio::time::timeout(Duration::from_secs(3), driver.start_started.notified())
            .await
            .unwrap();
        let owned = wait_driver_pending(&runtime, "sb-restart-handoff", true).await;
        if ready {
            runtime
                .supervisor_session_connected("sb-restart-handoff", "replacement-instance")
                .await
                .unwrap();
            let ready = runtime
                .store
                .get_message::<Sandbox>("sb-restart-handoff")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ready.phase(), SandboxPhase::Ready as i32);
        }
        runtime.prepare_lifecycle_shutdown().await;
        assert!(restart.await.unwrap().is_err());
        other.restart_due_sandboxes().await.unwrap();
        *other_driver.start_error.lock().unwrap() = Some(
            openshell_core::ComputeDriverError::OutcomeUnknown(
                "temporary Kubernetes fence read failure".into(),
            )
            .into(),
        );
        other.recover_lifecycle_transitions(false).await.unwrap();
        wait_lifecycle_released(&other, "sb-restart-handoff").await;
        let inconclusive = wait_driver_pending(&other, "sb-restart-handoff", true).await;
        assert!(provisioning_operation::same_operation(
            &owned,
            &inconclusive
        ));
        assert_eq!(
            sandbox_compute_runtime_identity(&inconclusive),
            "old-runtime"
        );
        *other_driver.start_error.lock().unwrap() = None;
        other.recover_lifecycle_transitions(false).await.unwrap();
        let recovered = wait_driver_pending(&other, "sb-restart-handoff", false).await;
        assert_eq!(
            other_driver.stop_calls(),
            0,
            "replacement START must not replay the old STOP"
        );
        assert_eq!(other_driver.start_calls(), 2);
        assert_eq!(
            sandbox_compute_runtime_identity(&recovered),
            "replacement-runtime"
        );
        assert!(provisioning_operation::same_operation(&owned, &recovered));
        assert_eq!(
            sandbox_runtime_generation(&owned),
            sandbox_runtime_generation(&recovered)
        );
    }
}
