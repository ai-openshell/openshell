// SPDX-License-Identifier: Apache-2.0

//! Kubernetes workload-pod termination transitions remain non-terminal until
//! the backend either recreates the workload or confirms stop.

use super::*;

fn pod_terminating() -> DriverCondition {
    make_driver_condition("PodTerminating", "Workload pod is terminating")
}

fn suspended_stopped() -> Vec<DriverCondition> {
    vec![
        make_driver_condition("SandboxSuspended", "Sandbox is suspended"),
        suspended_condition("True", "PodTerminated"),
    ]
}

#[test]
fn driver_snapshot_confirms_stopping_matches_false_termination_reasons() {
    let sandbox = sandbox_record("sb-stopping", "sandbox-stopping", SandboxPhase::Stopping);
    for condition_type in ["Ready", "Suspended"] {
        for reason in ["PodTerminating", "PodNotTerminated"] {
            for (status, expected) in [("False", true), ("True", false)] {
                let cond = DriverCondition {
                    r#type: condition_type.into(),
                    status: status.into(),
                    reason: reason.into(),
                    ..Default::default()
                };
                let snapshot = snapshot_with_conditions(&sandbox, vec![cond]);
                assert_eq!(driver_snapshot_confirms_stopping(&snapshot), expected);
            }
        }
    }
    let waiting = snapshot_with_conditions(
        &sandbox,
        vec![make_driver_condition("DependenciesNotReady", "waiting")],
    );
    assert!(!driver_snapshot_confirms_stopping(&waiting));
}

#[test]
fn running_workload_termination_recovers_or_settles_to_stopped() {
    for session_connected in [false, true] {
        let mut sandbox = sandbox_record("sb-pod-term", "sandbox-pod-term", SandboxPhase::Ready);
        let terminating = snapshot_with_conditions(&sandbox, vec![pod_terminating()]);
        apply_driver_snapshot(&mut sandbox, &terminating, session_connected, false);
        assert!(
            !matches!(
                SandboxPhase::try_from(sandbox.phase()).unwrap(),
                SandboxPhase::Error | SandboxPhase::Stopped
            ),
            "PodTerminating must stay transitional (session_connected={session_connected})"
        );

        let mut evicted = sandbox.clone();
        let recreating = snapshot_with_conditions(
            &sandbox,
            vec![make_driver_condition("DependenciesNotReady", "recreating")],
        );
        apply_driver_snapshot(&mut sandbox, &recreating, session_connected, false);
        assert!(
            !matches!(
                SandboxPhase::try_from(sandbox.phase()).unwrap(),
                SandboxPhase::Error | SandboxPhase::Stopped
            ),
            "DependenciesNotReady must stay transitional (session_connected={session_connected})"
        );
        let recreated = ready_driver_sandbox(sandbox.object_id(), sandbox.object_name());
        apply_driver_snapshot(&mut sandbox, &recreated, true, false);
        assert_eq!(sandbox.phase(), SandboxPhase::Ready as i32);

        let stopped = snapshot_with_conditions(&evicted, suspended_stopped());
        apply_driver_snapshot(&mut evicted, &stopped, session_connected, false);
        assert_eq!(evicted.phase(), SandboxPhase::Stopped as i32);
    }
}

#[test]
fn terminal_failure_snapshot_stays_error_after_stopped_observation() {
    for reason in [
        "Failed",
        "CrashLoopBackOff",
        "ImagePullBackOff",
        "SomeOtherReason",
    ] {
        let mut sandbox = sandbox_record("sb-failed", "failed", SandboxPhase::Ready);
        let failed =
            snapshot_with_conditions(&sandbox, vec![make_driver_condition(reason, "fail")]);
        apply_driver_snapshot(&mut sandbox, &failed, false, false);
        assert_eq!(sandbox.phase(), SandboxPhase::Error as i32);

        let stopped = snapshot_with_conditions(&sandbox, suspended_stopped());
        apply_driver_snapshot(&mut sandbox, &stopped, false, false);
        assert_eq!(sandbox.phase(), SandboxPhase::Error as i32);
        assert_eq!(ready_condition(&sandbox).unwrap().reason, reason);
    }
}

#[tokio::test]
async fn failed_stop_recovery_handles_pod_terminating_snapshots() {
    for (case, conditions, expected) in [
        (
            "ready false stays stopping",
            vec![pod_terminating()],
            SandboxPhase::Stopping,
        ),
        (
            "already settled reconciles stopped",
            vec![
                pod_terminating(),
                suspended_condition("True", "PodTerminated"),
            ],
            SandboxPhase::Stopped,
        ),
    ] {
        let driver = ControlledDriver::new();
        driver.set_stop_outcome(ControlledLifecycleOutcome::Error("stop timed out"));
        let sandbox = sandbox_record("sb-stop-term", "sandbox-stop-term", SandboxPhase::Ready);
        let snap = snapshot_with_conditions(&sandbox, conditions);
        driver.set_get_outcome(ControlledGetOutcome::Sandbox(Box::new(snap)));
        let runtime = test_runtime(driver).await;
        runtime.store.put_message(&sandbox).await.unwrap();
        register_test_supervisor_session(&runtime, sandbox.object_id());

        let err = runtime
            .stop_sandbox("default", sandbox.object_name())
            .await
            .unwrap_err();
        assert!(err.message().contains("stop timed out"), "{case}");

        let current = runtime
            .store
            .get_message::<Sandbox>(sandbox.object_id())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.phase(), expected as i32, "{case}");
        assert_eq!(
            runtime.supervisor_sessions.has_session(sandbox.object_id()),
            expected == SandboxPhase::Stopping,
            "{case}"
        );
    }
}
