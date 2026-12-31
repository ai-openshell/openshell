// SPDX-License-Identifier: Apache-2.0

//! A sandbox does not start while its workload Pod can reach what its
//! `NetworkPolicy` must block, whichever supervisor runs it.

use std::time::Duration;

use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube::Api;
use kube::api::PostParams;
use serde_json::json;
use testkit::Context;

use crate::{Cluster, KubeResultExt as _, delete_ignoring_missing};

/// Records each run of the main command on the persistent workspace, and in
/// `/tmp`, which a restart clears, that this run is recorded.
const MAIN: &str = "echo run >> /sandbox/.openshell-main-runs; \
                    touch /tmp/recorded; exec sleep infinity";
const RECORDED_RUNS: &str = "test -e /tmp/recorded && cat /sandbox/.openshell-main-runs";
const RECORD_TIMEOUT: Duration = Duration::from_secs(30);

/// Check that a stopped sandbox whose Pod egress was opened fails to start with
/// reason `NetworkPolicyNotEnforced`, without running its main command, and
/// starts once that is fixed.
///
/// An extra policy that opens the egress of this one sandbox stands in for a
/// CNI that enforces nothing: both leave the workload Pod's egress open.
///
/// # Errors
///
/// Returns an error if the sandbox starts, the reason is missing, or the main
/// command ran during the refusal.
pub async fn open_egress_is_refused(cx: &mut Context) -> testkit::Result {
    let cluster = Cluster::from_env().await?;
    let sandbox = cx
        .sandbox("open")
        .command(["sh", "-c", MAIN])
        .create_ready()
        .await?;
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
            "podSelector": {"matchLabels": {
                "openshell.ai/boundary-pair": sandbox.id().to_ascii_lowercase(),
            }},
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
    let conditions = status["conditions"].as_array().into_iter().flatten();
    let mut ready = conditions.filter(|condition| condition["type"] == "Ready");
    testkit::ensure!(
        ready.any(|condition| condition["reason"] == "NetworkPolicyNotEnforced"),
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
