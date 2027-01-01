// SPDX-License-Identifier: Apache-2.0

use super::*;
use openshell_core::proto::{
    ConfigurationAdmissionState, SandboxConfigurationAdmission, StopSandboxTarget,
};

async fn conditional_runtime(driver: SharedComputeDriver) -> ComputeRuntime {
    let mut runtime = test_runtime(driver).await;
    runtime
        .driver_info
        .negotiated_extension
        .supported_capabilities
        .push(openshell_core::extension_protocol::COMPUTE_CONDITIONAL_STOP.to_string());
    runtime
}

#[tokio::test]
async fn conditional_stop_requires_a_capable_driver_before_admission() {
    let driver = ControlledDriver::new();
    let runtime = test_runtime(driver.clone()).await;
    let (sandbox, target) = running();
    runtime.store.put_message(&sandbox).await.unwrap();
    let error = runtime
        .stop_if_current("default", &target)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    let current = runtime
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.phase(), SandboxPhase::Ready as i32);
    assert_eq!(driver.stop_calls(), 0);
}

fn running() -> (Sandbox, StopSandboxTarget) {
    let mut sandbox = sandbox_record("sb-stop", "slot", SandboxPhase::Ready);
    let status = sandbox.status.as_mut().unwrap();
    status.main_process_instance_id = "first".into();
    set_main_process_started_at_ms(status, 1_000);
    let meta = sandbox.metadata.as_mut().unwrap();
    meta.annotations
        .insert(SUPERVISOR_INSTANCE_ANNOTATION.into(), "first".into());
    meta.annotations.insert(
        COMPUTE_RUNTIME_IDENTITY_ANNOTATION.into(),
        "kubernetes://ns/resource/first".into(),
    );
    let target = StopSandboxTarget {
        name: "slot".into(),
        sandbox_id: "sb-stop".into(),
        main_process_instance_id: "first".into(),
    };
    (sandbox, target)
}

#[tokio::test]
async fn conditional_stop_rejects_a_different_owner_or_missing_intent() {
    for case in ["sandbox", "process", "starting", "supervisor", "stopping"] {
        let driver = ControlledDriver::new();
        let runtime = conditional_runtime(driver.clone()).await;
        let (mut sandbox, mut target) = running();
        match case {
            "sandbox" => target.sandbox_id = "recreated".into(),
            "process" => target.main_process_instance_id = "old".into(),
            "starting" => sandbox.set_phase(SandboxPhase::Starting as i32),
            "supervisor" => {
                sandbox
                    .metadata
                    .as_mut()
                    .unwrap()
                    .annotations
                    .insert(SUPERVISOR_INSTANCE_ANNOTATION.into(), "second".into());
            }
            _ => sandbox.set_phase(SandboxPhase::Stopping as i32),
        }
        runtime.store.put_message(&sandbox).await.unwrap();
        let error = runtime
            .stop_if_current("default", &target)
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::FailedPrecondition, "{case}");
        assert_eq!(driver.stop_calls(), 0, "{case}");
    }
}

#[tokio::test]
async fn conditional_stop_never_binds_a_ready_tombstone_to_the_new_generation() {
    let driver = ControlledDriver::new();
    let runtime = conditional_runtime(driver.clone()).await;
    let (mut sandbox, target) = running();
    sandbox.set_phase(SandboxPhase::Starting as i32);
    let status = sandbox.status.as_mut().unwrap();
    set_main_process_started_at_ms(status, 0);
    status.configuration_admission = Some(SandboxConfigurationAdmission {
        instance_id: "second".into(),
        state: ConfigurationAdmissionState::Accepted.into(),
        ..Default::default()
    });
    let annotations = &mut sandbox.metadata.as_mut().unwrap().annotations;
    annotations.insert(
        crate::auth::sandbox_session::RUNTIME_GENERATION_ANNOTATION.into(),
        "g2".into(),
    );
    annotations.insert(
        COMPUTE_RUNTIME_IDENTITY_ANNOTATION.into(),
        "kubernetes://ns/resource/second".into(),
    );
    annotations.insert(SUPERVISOR_INSTANCE_ANNOTATION.into(), "second".into());
    // A second replica observes the connection before the new main ID is persisted.
    let incoming = ready_driver_sandbox("sb-stop", "slot");
    apply_driver_snapshot(&mut sandbox, &incoming, true, false);
    assert_eq!(sandbox.phase(), SandboxPhase::Ready as i32);
    assert_eq!(
        sandbox.status.as_ref().unwrap().main_process_instance_id,
        "first"
    );
    runtime.store.put_message(&sandbox).await.unwrap();
    let error = runtime
        .stop_if_current("default", &target)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert_eq!(driver.stop_calls(), 0);
    // Even if the old owner is still visible, the old ID has no start time.
    sandbox
        .metadata
        .as_mut()
        .unwrap()
        .annotations
        .insert(SUPERVISOR_INSTANCE_ANNOTATION.into(), "first".into());
    assert!(conditional_stop::Intent::capture(&sandbox, &target).is_err());
}

#[tokio::test]
async fn conditional_stop_resumes_on_a_second_replica_with_the_same_driver_target() {
    for (recovery, legacy) in [true, false].into_iter().flat_map(|r| {
        [
            None,
            Some(SandboxPhase::Stopped),
            Some(SandboxPhase::Error),
            Some(SandboxPhase::Starting),
            Some(SandboxPhase::Completed),
        ]
        .map(|p| (r, p))
    }) {
        let failed = ControlledDriver::new();
        failed.set_stop_outcome(ControlledLifecycleOutcome::Error("unavailable"));
        failed.set_get_outcome(ControlledGetOutcome::Error("lookup unavailable"));
        let first = conditional_runtime(failed.clone()).await;
        let (sandbox, target) = running();
        first.store.put_message(&sandbox).await.unwrap();
        assert!(first.stop_if_current("default", &target).await.is_err());
        let row = first
            .store
            .get_message::<Sandbox>("sb-stop")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.phase(), SandboxPhase::Stopping as i32);
        // A pre-upgrade replica must retain this operation, not recover it
        // by issuing a legacy ID-only STOP against the current occupant.
        assert!(
            first
                .pending_driver_operation_blocks_cleanup(&row)
                .await
                .unwrap()
        );
        assert!(provisioning_operation::ensure_operation_settled(&row).is_err());
        if let Some(phase) = legacy {
            let mut old_watch = row.clone();
            let snapshot = if phase == SandboxPhase::Stopped {
                suspended_driver_sandbox("sb-stop", "slot")
            } else {
                let mut failed = ready_driver_sandbox(row.object_id(), row.object_name());
                failed.status = Some(make_driver_status(make_driver_condition("PodFailed", "")));
                failed
            };
            apply_driver_snapshot(&mut old_watch, &snapshot, false, false);
            old_watch.spec.get_or_insert_default().restart_policy =
                SandboxRestartPolicy::OnFailure as i32;
            first.store.put_message(&old_watch).await.unwrap();
            if matches!(phase, SandboxPhase::Starting | SandboxPhase::Completed) {
                // A pre-upgrade observer can see the Pod failure and then
                // the same process's canonical exit before the owner resumes.
                first
                    .report_main_process_exit(
                        "sb-stop",
                        "first",
                        i32::from(phase == SandboxPhase::Starting),
                    )
                    .await
                    .unwrap();
            }
            let projected = first
                .store
                .get_message::<Sandbox>("sb-stop")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(projected.phase(), phase as i32);
            assert!(provisioning_deadline::driver_operation_pending(&projected));
            first
                .reconcile_provisioning_deadlines(openshell_core::time::now_ms())
                .await
                .unwrap();
        }

        let driver = ControlledDriver::new();
        let mut second = conditional_runtime(driver.clone()).await;
        second.store = first.store.clone();
        second.replica_id = "second".into();
        if recovery {
            Box::pin(second.recover_persisted_lifecycle_transitions())
                .await
                .unwrap();
        } else {
            second.stop_if_current("default", &target).await.unwrap();
        }
        let row = second
            .store
            .get_message::<Sandbox>("sb-stop")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.phase(), SandboxPhase::Stopped as i32);
        assert!(provisioning_operation::ensure_operation_settled(&row).is_ok());
        assert!(!conditional_stop::pending(&row));
        assert_eq!(
            row.status.as_ref().unwrap().provisioning,
            sandbox.status.as_ref().unwrap().provisioning
        );
        second.stop_if_current("default", &target).await.unwrap();
        assert_eq!(driver.stop_calls(), 1);
        let actual = driver.stop_requests.lock().unwrap()[0].clone();
        assert_eq!(actual, failed.stop_requests.lock().unwrap()[0]);
        assert!(actual.sandbox_id.is_empty());
        let binding = actual.target.unwrap();
        assert_eq!(binding.sandbox_id, "sb-stop");
        assert_eq!(binding.generation, "test-sb-stop");
        assert_eq!(binding.runtime_identity, "kubernetes://ns/resource/first");
    }
}

#[tokio::test]
async fn conditional_stop_cleanup_does_not_disconnect_or_forget_a_replacement() {
    for replaced in [false, true] {
        let runtime = conditional_runtime(ControlledDriver::new()).await;
        let (mut first, _) = running();
        first.set_phase(SandboxPhase::Stopped as i32);
        runtime.store.put_message(&first).await.unwrap();
        let stopped = runtime
            .store
            .get_message::<Sandbox>("sb-stop")
            .await
            .unwrap()
            .unwrap();
        if replaced {
            // A different replica can restart after Stopped is visible,
            // before this replica has finished its local session cleanup.
            let (mut current, _) = running();
            current.status.as_mut().unwrap().main_process_instance_id = "second".into();
            current.metadata.as_mut().unwrap().annotations.insert(
                crate::auth::sandbox_session::RUNTIME_GENERATION_ANNOTATION.into(),
                "g2".into(),
            );
            runtime.store.put_message(&current).await.unwrap();
        }
        register_test_supervisor_session(&runtime, "sb-stop");
        let ssh = ssh_session_record("ssh", "sb-stop");
        runtime.store.put_message(&ssh).await.unwrap();
        runtime
            .cleanup_stopped_sandbox_sessions(&stopped)
            .await
            .unwrap();
        assert_eq!(
            runtime
                .supervisor_sessions
                .current_session_id("sb-stop")
                .is_some(),
            replaced
        );
        assert_eq!(
            runtime
                .store
                .get_message::<SshSession>("ssh")
                .await
                .unwrap()
                .is_some(),
            replaced
        );
    }
}

#[tokio::test]
async fn conditional_stop_late_completion_cannot_finish_a_later_stop() {
    let driver = ControlledDriver::new();
    driver.block_stop();
    let runtime = conditional_runtime(driver.clone()).await;
    let (sandbox, target) = running();
    runtime.store.put_message(&sandbox).await.unwrap();
    let request_runtime = runtime.clone();
    let request =
        tokio::spawn(async move { request_runtime.stop_if_current("default", &target).await });
    tokio::time::timeout(Duration::from_secs(3), driver.stop_started.notified())
        .await
        .expect("conditional stop did not reach driver");
    let mut stored = runtime
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.phase(), SandboxPhase::Stopping as i32);
    stored.metadata.as_mut().unwrap().annotations.insert(
        crate::auth::sandbox_session::RUNTIME_GENERATION_ANNOTATION.into(),
        "second-generation".into(),
    );
    assert!(conditional_stop::driver_request(&stored).is_err());
    runtime.store.put_message(&stored).await.unwrap();
    driver.release_stop();
    assert_eq!(
        request.await.unwrap().unwrap_err().code(),
        Code::FailedPrecondition
    );
    let current = runtime
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.phase(), SandboxPhase::Stopping as i32);
    assert_eq!(
        sandbox_runtime_generation(&current).unwrap().as_str(),
        "second-generation"
    );
}

#[tokio::test]
async fn conditional_stop_drops_a_driver_read_spanning_a_new_start() {
    let driver = ControlledDriver::new();
    let runtime = conditional_runtime(driver.clone()).await;
    let (mut starting, _) = running();
    starting.set_phase(SandboxPhase::Starting as i32);
    runtime.store.put_message(&starting).await.unwrap();
    let stale = suspended_driver_sandbox("sb-stop", "slot");
    driver.set_get_outcome(ControlledGetOutcome::Sandbox(Box::new(stale.clone())));
    driver.block_get();
    let watcher = runtime.clone();
    let pending =
        tokio::spawn(async move { watcher.apply_sandbox_update_once(&stale, false).await });
    tokio::time::timeout(Duration::from_secs(3), driver.get_started.notified())
        .await
        .expect("watch did not revalidate the stop");
    // The other replica publishes the new runtime during the driver read.
    let mut ready = starting;
    ready.set_phase(SandboxPhase::Ready as i32);
    ready.status.as_mut().unwrap().main_process_instance_id = "second".into();
    ready.metadata.as_mut().unwrap().annotations.insert(
        crate::auth::sandbox_session::RUNTIME_GENERATION_ANNOTATION.into(),
        "g2".into(),
    );
    runtime.store.put_message(&ready).await.unwrap();
    register_test_supervisor_session(&runtime, "sb-stop");
    runtime
        .store
        .put_message(&ssh_session_record("new-ssh", "sb-stop"))
        .await
        .unwrap();
    driver.release_get();
    let result = pending.await.unwrap();
    assert!(matches!(
        result,
        Ok(()) | Err(SandboxUpdateError::Conflict { .. })
    ));
    let actual = runtime
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(actual.phase(), SandboxPhase::Ready as i32);
    assert!(runtime.supervisor_sessions.has_session("sb-stop"));
    assert!(
        runtime
            .store
            .get_message::<SshSession>("new-ssh")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn conditional_stop_a_watch_event_cannot_acknowledge_a_pending_operation() {
    let driver = ControlledDriver::new();
    driver.set_stop_outcome(ControlledLifecycleOutcome::Error("no driver response"));
    driver.set_get_outcome(ControlledGetOutcome::Missing);
    let runtime = conditional_runtime(driver.clone()).await;
    let (sandbox, target) = running();
    runtime.store.put_message(&sandbox).await.unwrap();
    assert!(runtime.stop_if_current("default", &target).await.is_err());
    let old = suspended_driver_sandbox("sb-stop", "slot");
    runtime.apply_sandbox_update(old).await.unwrap();
    let row = runtime
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.phase(), SandboxPhase::Stopping as i32);
    assert!(conditional_stop::Intent::load(&row).unwrap().is_some());
    assert_eq!(driver.stop_calls(), 1);
}

#[tokio::test]
async fn conditional_stop_retry_must_finish_cleanup_without_driving_a_new_stop() {
    let driver = ControlledDriver::new();
    let runtime = conditional_runtime(driver.clone()).await;
    let (mut sandbox, target) = running();
    sandbox.set_phase(SandboxPhase::Stopped as i32);
    runtime.store.put_message(&sandbox).await.unwrap();
    register_test_supervisor_session(&runtime, "sb-stop");
    runtime
        .store
        .put_message(&ssh_session_record("old-ssh", "sb-stop"))
        .await
        .unwrap();
    runtime.stop_if_current("default", &target).await.unwrap();
    assert!(!runtime.supervisor_sessions.has_session("sb-stop"));
    assert!(
        runtime
            .store
            .get_message::<SshSession>("old-ssh")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(driver.stop_calls(), 0);
}

#[tokio::test]
async fn conditional_stop_old_connection_cannot_republish_its_identity_after_a_restart() {
    let runtime = conditional_runtime(ControlledDriver::new()).await;
    let (mut sandbox, old) = running();
    sandbox.status.as_mut().unwrap().main_process_instance_id = "second".into();
    let annotations = &mut sandbox.metadata.as_mut().unwrap().annotations;
    annotations.insert(SUPERVISOR_INSTANCE_ANNOTATION.into(), "second".into());
    annotations.insert(
        crate::auth::sandbox_session::AUTH_EPOCH_ANNOTATION.into(),
        "2".into(),
    );
    annotations.insert(
        crate::auth::sandbox_session::RUNTIME_GENERATION_ANNOTATION.into(),
        "g2".into(),
    );
    runtime.store.put_message(&sandbox).await.unwrap();
    // No live owner remains. A registration previously authenticated with
    // the first launch must still not replace the durable process fence.
    let index = SupervisorOwnerIndex::new(runtime.store.clone(), OWNER_TTL);
    let result = index
        .publish_term(
            "sb-stop",
            "delayed",
            "first",
            1,
            Some(openshell_core::jwt::CredentialEpoch::new(1).unwrap()),
            "replica-a",
            "local://a",
        )
        .await;
    if result.is_ok() {
        runtime
            .supervisor_session_connected("sb-stop", "first")
            .await
            .unwrap();
    }
    let actual = runtime
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert!(conditional_stop::Intent::capture(&actual, &old).is_err());
    assert!(result.is_err());
}

#[tokio::test]
async fn conditional_stop_a_rolled_back_launch_preserves_the_last_terminal_result() {
    for (code, stop_first) in [(37, false), (0, false), (37, true), (0, true)] {
        let driver = ControlledDriver::new();
        let mut runtime = conditional_runtime(driver.clone()).await;
        enable_runtime_identity_binding(&mut runtime);
        let (mut previous, _) = running();
        set_compute_runtime_binding(&mut previous, "kubernetes://ns/resource/first");
        apply_main_process_exit(&mut previous, "first", code);
        runtime.store.put_message(&previous).await.unwrap();
        if stop_first {
            previous = runtime.stop_sandbox("default", "slot").await.unwrap();
            assert_eq!(previous.phase(), SandboxPhase::Stopped as i32);
            assert_eq!(previous.status.as_ref().unwrap().exit_code, Some(code));
        }
        driver.set_start_outcome(ControlledLifecycleOutcome::Precondition(
            openshell_core::rpc_error::SANDBOX_RESTART_ROLLED_BACK,
        ));
        let authority = test_session_authority();
        let err = runtime
            .start_sandbox_authenticated("default", "slot", Some(&authority))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        let current = runtime
            .store
            .get_message::<Sandbox>("sb-stop")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(driver.start_calls(), 1);
        assert_eq!(current.phase(), previous.phase(), "lost exit {code}");
        let result = current.status.as_ref().unwrap();
        assert_eq!(result.exit_code, Some(code));
        assert_eq!(result.main_process_instance_id, "first");
        assert_eq!(ready_condition(&current), ready_condition(&previous));
        assert!(!provisioning_deadline::driver_operation_pending(&current));
        assert!(provisioning_operation::operation_id(&current).is_some_and(|id| !id.is_empty()));
        assert_ne!(
            sandbox_runtime_generation(&current).unwrap(),
            sandbox_runtime_generation(&previous).unwrap()
        );
    }
}

#[tokio::test]
async fn conditional_stop_a_confirmed_rollback_settles_even_without_a_suspended_condition() {
    // v1alpha1 can confirm removal but cannot report Suspended=True.
    let driver = ControlledDriver::new();
    let runtime = conditional_runtime(driver.clone()).await;
    let (mut start, _) = running();
    start.set_phase(SandboxPhase::Starting as i32);
    runtime.store.put_message(&start).await.unwrap();
    let result = runtime
        .await_provisioning_operation(&start, async {
            Err::<tonic::Response<StartSandboxResponse>, _>(
                openshell_core::rpc_error::failed_precondition(
                    "SANDBOX_RESTART_ROLLED_BACK",
                    "supervisor rejected",
                ),
            )
        })
        .await;
    let Err(ProvisioningOperationError::Driver { settled, .. }) = result else {
        panic!("expected a confirmed rejection");
    };
    assert_eq!(settled.phase(), SandboxPhase::Stopped as i32);
    assert!(!provisioning_deadline::driver_operation_pending(&settled));
    let stored = runtime
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, *settled);
    assert_eq!(driver.start_calls(), 0);
}

#[tokio::test]
async fn conditional_stop_recovery_does_not_replay_a_rejected_restart() {
    let driver = ControlledDriver::new();
    let mut first = conditional_runtime(driver.clone()).await;
    enable_runtime_identity_binding(&mut first);
    let (mut previous, _) = running();
    previous.set_phase(SandboxPhase::Stopped as i32);
    set_compute_runtime_binding(&mut previous, "kubernetes://ns/resource/first");
    first.store.put_message(&previous).await.unwrap();
    driver.set_start_outcome(ControlledLifecycleOutcome::Error("supervisor quota"));
    driver.set_get_outcome(ControlledGetOutcome::Sandbox(Box::new(
        suspended_driver_sandbox("sb-stop", "slot"),
    )));
    driver.block_get();
    let owner = first.clone();
    let attempt = tokio::spawn(async move {
        let authority = test_session_authority();
        owner
            .start_sandbox_authenticated("default", "slot", Some(&authority))
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), driver.get_started.notified())
        .await
        .expect("missing post-failure lookup");
    // The other replica comes up after the quota is lifted, while the
    // original owner is still reading the driver's stopped snapshot.
    driver.set_start_outcome(ControlledLifecycleOutcome::Ok);
    let mut peer = conditional_runtime(driver.clone()).await;
    enable_runtime_identity_binding(&mut peer);
    peer.store = first.store.clone();
    peer.replica_id = "peer".into();
    peer.restart_authority
        .set(Some(Arc::new(test_session_authority())))
        .ok()
        .unwrap();
    Box::pin(peer.recover_persisted_lifecycle_transitions())
        .await
        .unwrap();
    driver.release_get();
    let rejection = attempt.await.unwrap().unwrap_err();
    assert!(rejection.message().contains("supervisor quota"));
    assert_eq!(driver.start_calls(), 1, "replayed a rejected start");
    let stopped = first
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stopped.phase(), SandboxPhase::Stopped as i32);
    let retry = peer.stop_sandbox("default", "slot").await.unwrap();
    assert_eq!(retry.phase(), SandboxPhase::Stopped as i32);
    assert_eq!(driver.stop_calls(), 0);
}

#[tokio::test]
async fn conditional_stop_after_authenticated_start_recovery_uses_the_new_binding() {
    let driver = ControlledDriver::new();
    let mut runtime = conditional_runtime(driver.clone()).await;
    enable_runtime_identity_binding(&mut runtime);
    runtime
        .restart_authority
        .set(Some(Arc::new(test_session_authority())))
        .ok()
        .unwrap();
    let (mut sandbox, _) = running();
    sandbox.set_phase(SandboxPhase::Starting as i32);
    set_compute_runtime_binding(&mut sandbox, "kubernetes://ns/resource/first");
    driver.set_runtime_identity("kubernetes://ns/resource/recovered");
    runtime.store.put_message(&sandbox).await.unwrap();
    Box::pin(runtime.recover_persisted_lifecycle_transitions())
        .await
        .unwrap();
    assert_eq!(driver.start_calls(), 1);
    assert!(!driver.start_authentications()[0].is_empty());
    let row = runtime
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        sandbox_compute_runtime_identity(&row),
        "kubernetes://ns/resource/recovered"
    );
}

#[tokio::test]
async fn conditional_stop_recovery_keeps_an_older_drivers_start_contract() {
    let driver = ControlledDriver::new();
    let mut runtime = test_runtime(driver.clone()).await;
    enable_runtime_identity_binding(&mut runtime);
    assert!(!runtime.supports_conditional_stop());
    runtime
        .restart_authority
        .set(Some(Arc::new(test_session_authority())))
        .ok()
        .unwrap();
    let (mut sandbox, _) = running();
    sandbox.set_phase(SandboxPhase::Starting as i32);
    runtime.store.put_message(&sandbox).await.unwrap();
    Box::pin(runtime.recover_persisted_lifecycle_transitions())
        .await
        .unwrap();
    assert_eq!(driver.start_calls(), 1);
    assert!(driver.start_authentications()[0].is_empty());
}

#[tokio::test]
async fn conditional_stop_legacy_automatic_restart_claim_serializes_replicas() {
    for when in [0, openshell_core::time::now_ms() - 1] {
        let driver = ControlledDriver::new();
        driver.block_stop();
        let first = conditional_runtime(driver.clone()).await;
        let mut second = conditional_runtime(driver.clone()).await;
        second.store = first.store.clone();
        second.replica_id = "second".into();
        let (mut sandbox, _) = running();
        sandbox.set_phase(SandboxPhase::Starting as i32);
        let status = sandbox.status.as_mut().unwrap();
        status.provisioning = None;
        status.exit_code = Some(1);
        status.restart_count = 1;
        set_next_restart_at_ms(status, when);
        first.store.put_message(&sandbox).await.unwrap();
        let owned = tokio::spawn(async move { first.restart_sandbox_runtime("sb-stop").await });
        tokio::time::timeout(Duration::from_secs(3), driver.stop_started.notified())
            .await
            .unwrap();
        let row = second
            .store
            .get_message::<Sandbox>("sb-stop")
            .await
            .unwrap()
            .unwrap();
        assert!(provisioning_deadline::driver_operation_pending(&row));
        tokio::time::timeout(
            Duration::from_secs(3),
            second.restart_sandbox_runtime("sb-stop"),
        )
        .await
        .unwrap()
        .unwrap();
        driver.release_stop();
        owned.await.unwrap().unwrap();
        assert_eq!(driver.stop_calls(), 1);
        let row = second
            .store
            .get_message::<Sandbox>("sb-stop")
            .await
            .unwrap()
            .unwrap();
        assert!(!provisioning_deadline::driver_operation_pending(&row));
    }
}

#[tokio::test]
async fn conditional_stop_delayed_ready_write_must_match_the_persisted_epoch() {
    let runtime = conditional_runtime(ControlledDriver::new()).await;
    let (mut second, _) = running();
    second.status.as_mut().unwrap().main_process_instance_id = "second".into();
    let annotations = &mut second.metadata.as_mut().unwrap().annotations;
    annotations.insert(SUPERVISOR_INSTANCE_ANNOTATION.into(), "second".into());
    annotations.insert(
        crate::auth::sandbox_session::AUTH_EPOCH_ANNOTATION.into(),
        "2".into(),
    );
    runtime.store.put_message(&second).await.unwrap();
    for (epoch, instance, accepted) in [(1, "first", false), (2, "second", true)] {
        let result = runtime
            .supervisor_session_connected_at_epoch(
                "sb-stop",
                instance,
                Some(openshell_core::jwt::CredentialEpoch::new(epoch).unwrap()),
            )
            .await;
        assert_eq!(result.is_ok(), accepted);
        let row = runtime
            .store
            .get_message::<Sandbox>("sb-stop")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status.unwrap().main_process_instance_id, "second");
    }
}

#[tokio::test]
async fn conditional_stop_another_replica_can_stop_at_the_first_settled_start_snapshot() {
    use openshell_core::proto::compute::v1::StartSandboxResponse;

    let mut first = conditional_runtime(ControlledDriver::new()).await;
    enable_runtime_identity_binding(&mut first);
    let (mut sandbox, old) = running();
    let status = sandbox.status.as_mut().unwrap();
    status.provisioning = Some(provisioning_deadline::new_record(
        openshell_core::time::now_ms(),
        first.provisioning_repair_window_ms,
    ));
    status.main_process_instance_id = "second".into();
    let annotations = &mut sandbox.metadata.as_mut().unwrap().annotations;
    annotations.insert(SUPERVISOR_INSTANCE_ANNOTATION.into(), "second".into());
    annotations.insert(
        crate::auth::sandbox_session::RUNTIME_GENERATION_ANNOTATION.into(),
        "g2".into(),
    );
    // The supervisor can become Ready before the START RPC returns.
    // Starting keeps the old binding so the driver can find its predecessor.
    first.store.put_message(&sandbox).await.unwrap();
    let next = "kubernetes://ns/resource/second";
    let (_, settled) = first
        .await_provisioning_operation(&sandbox, async move {
            Ok(tonic::Response::new(StartSandboxResponse {
                runtime_identity: next.into(),
            }))
        })
        .await
        .unwrap();

    // Lose the caller immediately after its worker settles. No separate
    // persistence, restart, or notification is allowed to repair the row.
    let driver = ControlledDriver::new();
    let mut second = conditional_runtime(driver.clone()).await;
    second.store = first.store.clone();
    second.replica_id = "second".into();
    drop(first);
    assert!(!provisioning_deadline::driver_operation_pending(&settled));
    assert_eq!(sandbox_compute_runtime_identity(&settled), next);
    assert!(second.stop_if_current("default", &old).await.is_err());
    let target = StopSandboxTarget {
        main_process_instance_id: "second".into(),
        ..old
    };
    second.stop_if_current("default", &target).await.unwrap();
    let actual = driver.stop_requests.lock().unwrap()[0]
        .target
        .clone()
        .unwrap();
    assert_eq!(actual.generation, "g2");
    assert_eq!(actual.runtime_identity, next);
    assert_eq!(driver.stop_calls(), 1);
}

#[tokio::test]
async fn conditional_stop_pins_late_automatic_restart_compensation() {
    for phase in [SandboxPhase::Stopping, SandboxPhase::Stopped] {
        let driver = ControlledDriver::new();
        let runtime = conditional_runtime(driver.clone()).await;
        let (started, _) = running();
        let mut stopped = started.clone();
        stopped.set_phase(phase as i32);
        runtime.store.put_message(&stopped).await.unwrap();
        driver.block_stop();
        let late = runtime.clone();
        let task =
            tokio::spawn(async move { late.enforce_lifecycle_after_restart_start(&started).await });
        tokio::time::timeout(Duration::from_secs(3), driver.stop_started.notified())
            .await
            .unwrap();
        let (mut current, _) = running();
        current.metadata.as_mut().unwrap().annotations.insert(
            crate::auth::sandbox_session::RUNTIME_GENERATION_ANNOTATION.to_owned(),
            "next".into(),
        );
        current.status.as_mut().unwrap().main_process_instance_id = "second".into();
        set_compute_runtime_binding(&mut current, "kubernetes://ns/resource/second");
        runtime.store.put_message(&current).await.unwrap();
        driver.release_stop();
        task.await.unwrap().unwrap();
        let request = &driver.stop_requests.lock().unwrap()[0];
        assert!(request.sandbox_id.is_empty());
        let target = request.target.as_ref().unwrap();
        assert_eq!(target.generation, "test-sb-stop");
        assert_eq!(target.runtime_identity, "kubernetes://ns/resource/first");
    }
}

#[tokio::test]
async fn conditional_stop_cannot_be_acknowledged_by_an_earlier_plain_stop() {
    let driver = ControlledDriver::new();
    let runtime = conditional_runtime(driver.clone()).await;
    let (mut previous, _) = running();
    previous.set_phase(SandboxPhase::Stopping as i32);
    let (mut current, mut target) = running();
    current.metadata.as_mut().unwrap().annotations.insert(
        crate::auth::sandbox_session::RUNTIME_GENERATION_ANNOTATION.to_owned(),
        "next".into(),
    );
    let meta = current.metadata.as_mut().unwrap();
    meta.annotations
        .insert(SUPERVISOR_INSTANCE_ANNOTATION.to_owned(), "second".into());
    current.status.as_mut().unwrap().main_process_instance_id = "second".into();
    target.main_process_instance_id = "second".into();
    runtime.store.put_message(&current).await.unwrap();
    driver.set_stop_outcome(ControlledLifecycleOutcome::Error("outcome unknown"));
    assert!(runtime.stop_if_current("default", &target).await.is_err());
    let result = runtime
        .commit_sandbox_quiesced(QuiesceOperation::Stop, &previous)
        .await;
    assert!(result.is_err());
    let stored = runtime
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert!(conditional_stop::pending(&stored));
}

#[tokio::test]
async fn conditional_stop_recovery_respects_a_scheduled_automatic_restart() {
    let driver = ControlledDriver::new();
    let runtime = conditional_runtime(driver.clone()).await;
    let (mut sandbox, _) = running();
    sandbox.set_phase(SandboxPhase::Starting as i32);
    let status = sandbox.status.as_mut().unwrap();
    status.exit_code = Some(1);
    status.restart_count = 1;
    set_next_restart_at_ms(status, openshell_core::time::now_ms() + 60_000);
    runtime.store.put_message(&sandbox).await.unwrap();
    Box::pin(runtime.recover_persisted_lifecycle_transitions())
        .await
        .unwrap();
    assert_eq!(driver.start_calls(), 0);
    assert_eq!(driver.stop_calls(), 0);
}

#[tokio::test]
async fn conditional_stop_publishes_the_binding_when_a_process_exits_during_start() {
    use openshell_core::proto::compute::v1::StartSandboxResponse;

    for code in [0, 42] {
        let mut runtime = conditional_runtime(ControlledDriver::new()).await;
        enable_runtime_identity_binding(&mut runtime);
        let (mut start, _) = running();
        start.status.as_mut().unwrap().provisioning = Some(provisioning_deadline::new_record(
            openshell_core::time::now_ms(),
            runtime.provisioning_repair_window_ms,
        ));
        start.set_phase(SandboxPhase::Starting as i32);
        runtime.store.put_message(&start).await.unwrap();
        let peer = runtime.clone();
        let next = "kubernetes://ns/resource/second";
        let (_, settled) = runtime
            .await_provisioning_operation(&start, async move {
                let mut active = peer
                    .store
                    .get_message::<Sandbox>("sb-stop")
                    .await
                    .unwrap()
                    .unwrap();
                assert!(provisioning_deadline::driver_operation_pending(&active));
                record_main_process_exit(&mut active, "second", code, None);
                peer.store.put_message(&active).await.unwrap();
                Ok(tonic::Response::new(StartSandboxResponse {
                    runtime_identity: next.into(),
                }))
            })
            .await
            .unwrap();
        assert_eq!(sandbox_compute_runtime_identity(&settled), next);
        assert!(!provisioning_deadline::driver_operation_pending(&settled));
        assert_eq!(settled.status.as_ref().unwrap().exit_code, Some(code));
    }
}

#[tokio::test]
async fn conditional_stop_only_settles_a_definitive_target_rejection() {
    for reason in ["SANDBOX_STOP_TARGET_CHANGED", "UNKNOWN_PRECONDITION"] {
        let driver = ControlledDriver::new();
        driver.set_stop_outcome(ControlledLifecycleOutcome::Precondition(reason));
        let runtime = conditional_runtime(driver.clone()).await;
        let (sandbox, target) = running();
        runtime.store.put_message(&sandbox).await.unwrap();
        let err = runtime
            .stop_if_current("default", &target)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        let row = runtime
            .store
            .get_message::<Sandbox>("sb-stop")
            .await
            .unwrap()
            .unwrap();
        if reason == "SANDBOX_STOP_TARGET_CHANGED" {
            assert_eq!(row.phase(), SandboxPhase::Error as i32);
            assert!(!provisioning_deadline::driver_operation_pending(&row));
            assert!(!conditional_stop::pending(&row));
            assert!(
                row.status
                    .as_ref()
                    .unwrap()
                    .conditions
                    .iter()
                    .any(|c| c.reason == "StopTargetChanged")
            );
            assert!(runtime.stop_if_current("default", &target).await.is_err());
        } else {
            assert_eq!(row.phase(), SandboxPhase::Stopping as i32);
            assert!(conditional_stop::pending(&row));
        }
        assert_eq!(driver.stop_calls(), 1);
    }
}

#[tokio::test]
async fn conditional_stop_unknown_restart_does_not_settle_a_start_claim() {
    use openshell_core::proto::compute::v1::StartSandboxResponse;
    for legacy in [true, false] {
        let runtime = conditional_runtime(ControlledDriver::new()).await;
        let (mut start, _) = running();
        start.status.as_mut().unwrap().provisioning = Some(provisioning_deadline::new_record(
            openshell_core::time::now_ms(),
            runtime.provisioning_repair_window_ms,
        ));
        if legacy {
            start.status.as_mut().unwrap().provisioning = None;
        }
        start.set_phase(SandboxPhase::Starting as i32);
        runtime.store.put_message(&start).await.unwrap();
        let outcome = runtime
            .await_provisioning_operation(&start, async {
                Err::<tonic::Response<StartSandboxResponse>, _>(
                    openshell_core::rpc_error::failed_precondition(
                        "SANDBOX_RESTART_OUTCOME_UNKNOWN",
                        "could not observe the restart",
                    ),
                )
            })
            .await;
        assert!(matches!(
            outcome,
            Err(ProvisioningOperationError::Unsettled(_))
        ));
        let stored = runtime
            .store
            .get_message::<Sandbox>("sb-stop")
            .await
            .unwrap()
            .unwrap();
        assert!(provisioning_deadline::driver_operation_pending(&stored));
        assert!(!conditional_stop::resumable(&stored));
        assert!(provisioning_operation::ensure_operation_settled(&stored).is_err());
        assert!(
            runtime
                .await_provisioning_operation(&stored, async { Ok(()) })
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn conditional_stop_does_not_clear_a_different_owned_operation() {
    let driver = ControlledDriver::new();
    driver.set_stop_outcome(ControlledLifecycleOutcome::Error("unknown"));
    let runtime = conditional_runtime(driver.clone()).await;
    let (mut sandbox, target) = running();
    sandbox.status.as_mut().unwrap().provisioning = Some(provisioning_deadline::new_record(
        openshell_core::time::now_ms(),
        runtime.provisioning_repair_window_ms,
    ));
    runtime.store.put_message(&sandbox).await.unwrap();
    assert!(runtime.stop_if_current("default", &target).await.is_err());
    let mut row = runtime
        .store
        .get_message::<Sandbox>("sb-stop")
        .await
        .unwrap()
        .unwrap();
    assert!(conditional_stop::resumable(&row));
    provisioning_operation::claim_record(&mut row);
    runtime.store.put_message(&row).await.unwrap();
    assert!(!conditional_stop::resumable(&row));
    assert!(runtime.stop_if_current("default", &target).await.is_err());
    Box::pin(runtime.recover_persisted_lifecycle_transitions())
        .await
        .unwrap();
    assert_eq!(driver.stop_calls(), 1);
}
