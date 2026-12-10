// SPDX-License-Identifier: Apache-2.0

//! Kubernetes workload-pod termination transitions remain non-terminal until
//! the backend either recreates the workload or confirms stop.

use super::*;

async fn stored(runtime: &ComputeRuntime, id: &str) -> Sandbox {
    runtime
        .store
        .get_message::<Sandbox>(id)
        .await
        .unwrap()
        .unwrap()
}

fn snapshot_with_conditions(sandbox: &Sandbox, conditions: Vec<DriverCondition>) -> DriverSandbox {
    let mut snapshot = ready_driver_sandbox(sandbox.object_id(), sandbox.object_name());
    snapshot.status.as_mut().unwrap().conditions = conditions;
    snapshot
}

#[tokio::test]
async fn running_workload_deletion_recovers_without_entering_error() {
    for session_connected in [false, true] {
        let runtime = test_runtime(Arc::new(TestDriver::default())).await;
        let sandbox = sandbox_record("sb-recreated", "sandbox-recreated", SandboxPhase::Ready);
        runtime.store.put_message(&sandbox).await.unwrap();
        if session_connected {
            register_test_supervisor_session(&runtime, sandbox.object_id());
        }

        let terminating = snapshot_with_conditions(
            &sandbox,
            vec![make_driver_condition(
                "PodTerminating",
                "Workload pod is terminating",
            )],
        );
        let recreating = snapshot_with_conditions(
            &sandbox,
            vec![make_driver_condition(
                "DependenciesNotReady",
                "Waiting for replacement workload pod",
            )],
        );
        let recreated = ready_driver_sandbox(sandbox.object_id(), sandbox.object_name());

        for (step, snapshot, expected, connect_session) in [
            ("workload deletion", terminating, None, false),
            ("workload recreation", recreating, None, false),
            (
                "replacement ready",
                recreated,
                Some(SandboxPhase::Ready),
                true,
            ),
        ] {
            if connect_session {
                register_test_supervisor_session(&runtime, sandbox.object_id());
            }
            runtime.apply_sandbox_update(snapshot).await.unwrap();
            let current = stored(&runtime, sandbox.object_id()).await;
            if let Some(expected) = expected {
                assert_eq!(
                    current.phase(),
                    expected as i32,
                    "{step} (session_connected={session_connected})"
                );
            } else {
                assert!(
                    !matches!(
                        SandboxPhase::try_from(current.phase()).unwrap(),
                        SandboxPhase::Error | SandboxPhase::Stopped
                    ),
                    "{step} must stay transitional (session_connected={session_connected})"
                );
            }
        }
    }
}

#[tokio::test]
async fn running_workload_termination_settles_to_stopped_when_followed_by_suspended() {
    for session_connected in [false, true] {
        let runtime = test_runtime(Arc::new(TestDriver::default())).await;
        let sandbox = sandbox_record("sb-evicted", "sandbox-evicted", SandboxPhase::Ready);
        runtime.store.put_message(&sandbox).await.unwrap();
        let session = ssh_session_record("evicted-session", sandbox.object_id());
        runtime.store.put_message(&session).await.unwrap();
        if session_connected {
            register_test_supervisor_session(&runtime, sandbox.object_id());
        }

        let terminating = snapshot_with_conditions(
            &sandbox,
            vec![make_driver_condition(
                "PodTerminating",
                "Workload pod is terminating",
            )],
        );
        runtime.apply_sandbox_update(terminating).await.unwrap();
        let during_teardown = stored(&runtime, sandbox.object_id()).await;
        assert!(
            !matches!(
                SandboxPhase::try_from(during_teardown.phase()).unwrap(),
                SandboxPhase::Error | SandboxPhase::Stopped
            ),
            "PodTerminating must not pin the sandbox in Error (session_connected={session_connected})"
        );

        let stopped = snapshot_with_conditions(
            &sandbox,
            vec![
                make_driver_condition("SandboxSuspended", "Sandbox is suspended"),
                suspended_condition("True", "PodTerminated"),
            ],
        );
        runtime.apply_sandbox_update(stopped).await.unwrap();

        let settled = stored(&runtime, sandbox.object_id()).await;
        assert_eq!(
            settled.phase(),
            SandboxPhase::Stopped as i32,
            "subsequent Suspended=True/PodTerminated must settle to Stopped (session_connected={session_connected})"
        );
        assert!(!runtime.supervisor_sessions.has_session(sandbox.object_id()));
        assert!(
            runtime
                .store
                .get_message::<SshSession>(session.object_id())
                .await
                .unwrap()
                .is_none(),
            "settling to Stopped revokes ephemeral SSH sessions"
        );
    }
}

#[tokio::test]
async fn failed_stop_reconciles_stopped_even_with_pod_terminating_ready_condition() {
    let driver = ControlledDriver::new();
    driver.set_stop_outcome(ControlledLifecycleOutcome::Error("stop timed out"));
    let sandbox = sandbox_record(
        "sb-stop-already-settled",
        "sandbox-stop-already-settled",
        SandboxPhase::Ready,
    );
    let settled = snapshot_with_conditions(
        &sandbox,
        vec![
            make_driver_condition("PodTerminating", "Workload pod is terminating"),
            suspended_condition("True", "PodTerminated"),
        ],
    );
    driver.set_get_outcome(ControlledGetOutcome::Sandbox(Box::new(settled)));
    let runtime = test_runtime(driver).await;
    runtime.store.put_message(&sandbox).await.unwrap();
    let session = ssh_session_record("settled-session", sandbox.object_id());
    runtime.store.put_message(&session).await.unwrap();
    register_test_supervisor_session(&runtime, sandbox.object_id());

    let err = runtime
        .stop_sandbox("default", sandbox.object_name())
        .await
        .unwrap_err();
    assert!(err.message().contains("stop timed out"));

    let current = stored(&runtime, sandbox.object_id()).await;
    assert_eq!(current.phase(), SandboxPhase::Stopped as i32);
    assert!(!runtime.supervisor_sessions.has_session(sandbox.object_id()));
    assert!(
        runtime
            .store
            .get_message::<SshSession>(session.object_id())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn terminal_failure_snapshot_stays_error_after_stopped_observation() {
    for reason in [
        "Failed",
        "CrashLoopBackOff",
        "ImagePullBackOff",
        "SomeOtherReason",
    ] {
        let runtime = test_runtime(Arc::new(TestDriver::default())).await;
        let sandbox = sandbox_record("sb-failed", "failed", SandboxPhase::Ready);
        runtime.store.put_message(&sandbox).await.unwrap();

        let failed = snapshot_with_conditions(
            &sandbox,
            vec![make_driver_condition(reason, "Infrastructure failure")],
        );
        runtime.apply_sandbox_update(failed).await.unwrap();
        let after_failure = stored(&runtime, sandbox.object_id()).await;
        assert_eq!(after_failure.phase(), SandboxPhase::Error as i32);

        let stopped = snapshot_with_conditions(
            &sandbox,
            vec![
                make_driver_condition("SandboxSuspended", "Sandbox is suspended"),
                suspended_condition("True", "PodTerminated"),
            ],
        );
        runtime.apply_sandbox_update(stopped).await.unwrap();

        let after_stop = stored(&runtime, sandbox.object_id()).await;
        assert_eq!(
            after_stop.phase(),
            SandboxPhase::Error as i32,
            "genuine or unknown failure {reason} must remain sticky Error"
        );
        assert_eq!(ready_condition(&after_stop).unwrap().reason, reason);
    }
}
