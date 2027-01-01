// SPDX-License-Identifier: Apache-2.0

//! A sandbox does not start while its workload Pod can reach what its
//! `NetworkPolicy` must block, and starts again once that is fixed.
//!
//! An extra policy that opens the egress of this test's own sandbox stands in
//! for a CNI that enforces nothing: both leave the workload Pod's egress open.

use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube_support::kube::Api;
use kube_support::kube::api::PostParams;
use kube_support::{Cluster, KubeResultExt as _, delete_ignoring_missing, k8s_openapi};
use serde_json::{Value, json};
use testkit::Context;

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// Records each run of the main command on the persistent workspace, and in
/// `/tmp`, which a restart clears, that this run is recorded.
const MAIN: &str = "echo run >> /sandbox/.openshell-main-runs; \
                    touch /tmp/recorded; exec sleep infinity";
const RECORDED_RUNS: &str = "test -e /tmp/recorded && cat /sandbox/.openshell-main-runs";
const RECORD_TIMEOUT: Duration = Duration::from_secs(30);

/// A stopped sandbox whose Pod egress was opened fails to start with reason
/// `NetworkPolicyNotEnforced`, without running its main command. It starts once
/// the extra policy is gone. A sandbox with a shared supervisor, which does not
/// check, says so instead.
#[testkit::test]
async fn sandbox_with_open_egress_does_not_start(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let sandbox = cx
        .sandbox("open")
        .command(["sh", "-c", MAIN])
        .create_ready()
        .await?;
    let id = sandbox.id().to_ascii_lowercase();
    let pods: Api<Pod> = cluster.api();
    let checks = pods
        .get_opt(&format!("os-supervisor-{id}"))
        .await
        .kube_context("look up the sandbox's own supervisor Pod")?
        .is_some();
    let status = sandbox.get_json().await?;
    testkit::ensure!(
        checks == reason(&status, "NetworkPolicyVerified").is_none(),
        "only a sandbox without a supervisor of its own is unverified: {status}"
    );
    if !checks {
        return Ok(());
    }
    sandbox
        .poll_exec(
            "the first run to be recorded",
            RECORD_TIMEOUT,
            ["sh", "-c", RECORDED_RUNS],
            |runs| runs.stdout == "run\n",
        )
        .await?;
    sandbox.stop().await?;

    let name = cx.name("open-egress");
    let policies: Api<NetworkPolicy> = cluster.api();
    let policy: NetworkPolicy = serde_json::from_value(json!({
        "metadata": {"name": name},
        "spec": {
            "podSelector": {"matchLabels": {"openshell.ai/boundary-pair": id}},
            "policyTypes": ["Egress"],
            "egress": [{}],
        },
    }))
    .expect("valid NetworkPolicy");
    let (cleanup_api, cleanup_name) = (policies.clone(), name.clone());
    cx.on_cleanup(format!("delete NetworkPolicy {name}"), async move || {
        delete_ignoring_missing(&cleanup_api, &cleanup_name).await
    });
    policies
        .create(&PostParams::default(), &policy)
        .await
        .kube_context(format!("create NetworkPolicy {name}"))?;

    testkit::ensure!(
        sandbox.start().await.is_err(),
        "the sandbox became Ready although its Pod can reach a blocked port"
    );
    let status = sandbox.get_json().await?;
    testkit::ensure!(
        reason(&status, "Ready") == Some("NetworkPolicyNotEnforced"),
        "the status should name the unenforced policy: {status}"
    );

    delete_ignoring_missing(&policies, &name).await?;
    sandbox.stop().await?;
    sandbox.start().await?;
    sandbox
        .poll_exec(
            "only the first and the last start to have run the main command",
            RECORD_TIMEOUT,
            ["sh", "-c", RECORDED_RUNS],
            |runs| runs.stdout == "run\nrun\n",
        )
        .await?;
    Ok(())
}

/// The reason of one condition in `sandbox get` output, if it is present.
fn reason<'a>(status: &'a Value, condition: &str) -> Option<&'a str> {
    let conditions = status["conditions"].as_array()?;
    let condition = conditions.iter().find(|c| c["type"] == condition)?;
    condition["reason"].as_str()
}
