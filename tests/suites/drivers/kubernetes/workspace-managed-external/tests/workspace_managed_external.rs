// SPDX-License-Identifier: Apache-2.0

//! Managed workspace names and bootstrap with administrator-owned enrollment.

use std::time::Duration;

use kube_support::k8s_openapi::api::rbac::v1::{RoleBinding, RoleRef, Subject};
use kube_support::kube::api::{DeleteParams, ObjectMeta, PostParams};
use kube_support::{Cluster, KubeResultExt as _};
use testkit::{Context, Poll, Result, ensure};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// Ownership labels alone grant nothing. An administrator's RoleBinding
/// allows bootstrap and restart in one workspace and survives its deletion.
#[testkit::test]
async fn managed_writes_require_a_namespace_binding(cx: &mut Context) -> Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let gateway = cluster.release();
    let workspace = cx.workspace("bound").await?;
    let namespace = format!("openshell-{gateway}-{}", workspace.name());
    let original = cluster
        .create_namespace(
            cx,
            &namespace,
            &[
                ("openshell.ai/managed-by", "openshell"),
                ("openshell.ai/gateway-id", gateway),
                ("openshell.ai/sandbox-workspace", workspace.name()),
            ],
        )
        .await?;
    cluster.expect_workspace_unbound(&namespace).await?;

    let bindings = cluster.api_in::<RoleBinding>(&namespace);
    let binding_name = "openshell-gateway";
    let binding = RoleBinding {
        metadata: ObjectMeta {
            name: Some(binding_name.into()),
            ..Default::default()
        },
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".into(),
            kind: "ClusterRole".into(),
            name: format!("{gateway}-node-reader-{}-workspace", cluster.namespace()),
        },
        subjects: Some(vec![Subject {
            kind: "ServiceAccount".into(),
            name: gateway.into(),
            namespace: Some(cluster.namespace().into()),
            ..Default::default()
        }]),
    };
    bindings
        .create(&PostParams::default(), &binding)
        .await
        .kube_context(format!("enroll {namespace}"))?;

    let sandbox = workspace.sandbox("sb").create_ready().await?;
    ensure!(
        !cluster
            .gateway_can(
                "create",
                "rolebindings.rbac.authorization.k8s.io",
                None,
                &namespace
            )
            .await?,
        "gateway can grant workspace access after enrollment"
    );
    sandbox.stop().await?;
    sandbox.start().await?;
    sandbox.wait_ready().await?;
    sandbox
        .exec(["echo", "restarted"])
        .await?
        .success()?
        .expect_stdout("restarted\n")?;
    sandbox.delete().await?;
    workspace.delete().await?;
    let retained = cluster.get_namespace(&namespace).await?;
    ensure!(
        retained.is_some_and(|ns| ns.metadata.uid == original.metadata.uid
            && ns.metadata.deletion_timestamp.is_none()),
        "workspace deletion must preserve {namespace}"
    );
    bindings
        .delete(binding_name, &DeleteParams::default())
        .await
        .kube_context(format!("revoke access to {namespace}"))?;
    // Allow the API server's RBAC cache to observe the deleted binding.
    testkit::poll_until(
        "workspace access revocation",
        Duration::from_secs(30),
        Duration::from_secs(1),
        async || {
            Ok(
                if cluster
                    .gateway_can("create", "secrets", None, &namespace)
                    .await?
                {
                    Poll::Pending("gateway can still create Secrets".into())
                } else {
                    Poll::Ready(())
                },
            )
        },
    )
    .await?;
    cluster.expect_workspace_unbound(&namespace).await
}
