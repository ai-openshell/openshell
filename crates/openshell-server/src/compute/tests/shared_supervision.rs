// SPDX-License-Identifier: Apache-2.0

//! External shared supervision handles a failed publish like any other check
//! that fails after the driver started compute.

use super::*;
use crate::supervisor_pool::tests::Fixture;

/// A runtime whose driver declares shared supervision, over a pool with one
/// live supervisor.
async fn shared_runtime(driver: Arc<ControlledDriver>) -> ComputeRuntime {
    let mut runtime = test_runtime(driver).await;
    runtime
        .driver_info
        .negotiated_extension
        .supported_capabilities
        .push(openshell_core::extension_protocol::COMPUTE_SHARED_SUPERVISION.to_string());
    let runtime =
        runtime.with_external_shared_supervision(Some(ExternalSharedSupervisionOptions {
            pool_limits: openshell_supervisor_control::PoolLimits::default(),
            recovery_timeout_secs: None,
            supervision: None,
        }));
    let fixture = Fixture::with_store((*runtime.store).clone());
    fixture.member("m1", "p1", false).await;
    let pool = fixture.replica_over("gw-a", runtime.supervisor_host().unwrap().clone());
    pool.serve_placement();
    runtime.attach_supervisor_pool(&pool);
    runtime
}

#[tokio::test]
async fn a_driver_without_the_capability_gets_no_shared_supervision() {
    let runtime = test_runtime(ControlledDriver::new())
        .await
        .with_external_shared_supervision(Some(ExternalSharedSupervisionOptions {
            pool_limits: openshell_supervisor_control::PoolLimits::default(),
            recovery_timeout_secs: None,
            supervision: None,
        }));
    assert!(runtime.supervisor_host().is_none());
}

#[tokio::test]
async fn start_without_driver_facts_stops_compute_and_restores_the_record() {
    let driver = ControlledDriver::new();
    let runtime = shared_runtime(driver.clone()).await;
    let sandbox = sandbox_record("sb-shared-start", "shared-start", SandboxPhase::Stopped);
    runtime.store.put_message(&sandbox).await.unwrap();

    let error = runtime
        .start_sandbox_authenticated(
            "default",
            sandbox.object_name(),
            Some(&test_session_authority()),
        )
        .await
        .expect_err("a shared launch without driver facts must fail");

    assert!(error.message().contains("omitted shared_supervision"));
    assert_eq!(driver.start_calls(), 1);
    assert_eq!(driver.stop_calls(), 1);
    let restored = runtime
        .store
        .get_message::<Sandbox>(sandbox.object_id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restored.phase(), SandboxPhase::Stopped as i32);
    assert!(runtime.supervisor_host().unwrap().assignments().is_empty());
}
