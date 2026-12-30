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
    let driver = ControlledDriver::new();
    driver.block_start();
    let runtime = test_runtime(driver.clone()).await;
    let other_driver = ControlledDriver::new();
    let other = peer(&runtime, other_driver.clone());
    let mut sandbox = sandbox_record(
        "sb-restart-handoff",
        "restart-handoff",
        SandboxPhase::Starting,
    );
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
    runtime.prepare_lifecycle_shutdown().await;
    assert!(restart.await.unwrap().is_err());
    other.restart_due_sandboxes().await.unwrap();
    let recovered = wait_driver_pending(&other, "sb-restart-handoff", false).await;
    assert_eq!(other_driver.stop_calls(), 1);
    assert_eq!(other_driver.start_calls(), 1);
    assert!(provisioning_operation::same_operation(&owned, &recovered));
    assert_eq!(
        sandbox_runtime_generation(&owned),
        sandbox_runtime_generation(&recovered)
    );
}
