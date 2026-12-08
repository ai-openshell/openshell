// SPDX-License-Identifier: Apache-2.0

//! A detached `--no-keep` sandbox leaves no Kubernetes objects behind once
//! its main command exits, whether the command succeeds or fails.
//!
//! Conformance (`detached_no_keep_sandbox_is_removed_after_main_exits`)
//! checks that the gateway forgets the sandbox. This checks that the driver
//! also removed its `Sandbox` object and Pods, in every namespace. Ported from
//! the Kubernetes half of `e2e/rust/tests/ephemeral_cleanup.rs`.

use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use kube_support::kube::Api;
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _, SANDBOX_ID_LABEL, k8s_openapi};
use testkit::{Context, Poll, ResultExt as _, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// How long the gateway may take to remove an ephemeral sandbox after its
/// main command exits, and the driver its objects after that.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(60);

/// Two detached `--no-keep` sandboxes, one whose main command exits 0 and one
/// that exits 17, leave no Pod or `Sandbox` object once the gateway removes
/// them.
#[testkit::test]
async fn detached_no_keep_sandbox_leaves_no_kubernetes_objects(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let mut sandboxes = Vec::new();
    for (suffix, code) in [("ez", 0), ("ef", 17)] {
        let builder = cx.cli_sandbox(suffix);
        let release_path = format!("/sandbox/.ephemeral-release-{}", builder.name());
        let script =
            format!("while [ ! -e '{release_path}' ]; do sleep 0.1; done; sleep 1; exit {code}");
        let sandbox = builder
            .args(["--no-keep"])
            .command(["sh", "-c", &script])
            .create()
            .await?;
        sandboxes.push((sandbox, release_path, code));
    }

    let mut ids = Vec::new();
    for (sandbox, release_path, _) in &sandboxes {
        sandbox.wait_ready().await?;
        ids.push(sandbox.id().to_string());
        sandbox
            .exec(["touch", release_path.as_str()])
            .await?
            .success()?;
    }
    for ((sandbox, _, code), id) in sandboxes.iter().zip(&ids) {
        sandbox
            .wait_absent(CLEANUP_TIMEOUT)
            .await
            .context(format!("ephemeral sandbox exited {code}"))?;
        expect_no_objects(&cluster, id)
            .await
            .context(format!("ephemeral sandbox exited {code}"))?;
    }
    Ok(())
}

/// Wait until no Pod or `Sandbox` object in any namespace carries the
/// sandbox ID `id`.
async fn expect_no_objects(cluster: &Cluster, id: &str) -> testkit::Result {
    let selector = ListParams::default().labels(&format!("{SANDBOX_ID_LABEL}={id}"));
    let pods = Api::<Pod>::all(cluster.client().clone());
    let objects = cluster.sandbox_api_all();
    poll_until(
        &format!("the driver to remove the objects of sandbox {id}"),
        CLEANUP_TIMEOUT,
        Duration::from_secs(1),
        async || {
            let mut left: Vec<String> = pods
                .list(&selector)
                .await
                .kube_context(format!("list Pods of sandbox {id}"))?
                .items
                .into_iter()
                .filter_map(|pod| pod.metadata.name.map(|name| format!("Pod {name}")))
                .collect();
            left.extend(
                objects
                    .list(&selector)
                    .await
                    .kube_context(format!("list Sandbox objects of sandbox {id}"))?
                    .items
                    .into_iter()
                    .filter_map(|object| {
                        object.metadata.name.map(|name| format!("Sandbox {name}"))
                    }),
            );
            Ok(if left.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending(format!("{left:?} remain"))
            })
        },
    )
    .await
}
