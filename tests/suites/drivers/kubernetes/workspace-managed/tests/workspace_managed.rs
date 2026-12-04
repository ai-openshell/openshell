// SPDX-License-Identifier: Apache-2.0

//! Managed workspace mode: the driver creates a namespace,
//! `openshell-{gateway ID}-{workspace}`, when a workspace gets its first
//! sandbox. It provisions the namespace's ServiceAccount, SSH NetworkPolicy,
//! and per-generation copies of the Secrets sandboxes need, keeps the
//! workspace's `Sandbox` objects there, and deletes the namespace with the
//! workspace. The gateway's ID is its Helm release name.

use std::time::Duration;

use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Secret, ServiceAccount};
use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi};
use testkit::sdk::{DeleteOptions, ListOptions, SandboxSpec};
use testkit::{Context, Error, Poll, ResultExt as _, Workspace};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const IMAGE_PULL_SECRET_ENV: &str = "OPENSHELL_TEST_KUBE_IMAGE_PULL_SECRET";
const MANAGED_BY: &str = "openshell.ai/managed-by";
const MANAGED_BY_VALUE: &str = "openshell";
const GATEWAY_ID: &str = "openshell.ai/gateway-id";
const COMPONENT: &str = "openshell.ai/component";
const CLIENT_TLS_SECRET: &str = "openshell-client-tls";
const SSH_NETWORK_POLICY: &str = "openshell-sandbox-ssh";
const SANDBOX_SERVICE_ACCOUNT: &str = "openshell-sandbox";
/// How long the gateway may take to remove a sandbox, or Kubernetes a
/// namespace. Well under the runner's kill.
const REMOVE_TIMEOUT: Duration = Duration::from_secs(45);
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// The namespace the driver manages for `workspace`.
fn managed_namespace(cluster: &Cluster, workspace: &str) -> String {
    format!("openshell-{}-{workspace}", cluster.release())
}

/// The configured image-pull Secret, which the installer labels attachable
/// in the release's namespace.
fn image_pull_secret() -> testkit::Result<String> {
    testkit::required_env(
        IMAGE_PULL_SECRET_ENV,
        "the image-pull Secret the gateway is configured with",
    )
}

/// Create workspace `cx.name(suffix)` and return it with its managed
/// namespace. Cleanup deletes the namespace after the workspace, in case the
/// gateway leaves it behind.
async fn managed_workspace(
    cx: &Context,
    cluster: &Cluster,
    suffix: &str,
) -> testkit::Result<(Workspace, String)> {
    let namespace = managed_namespace(cluster, &cx.name(suffix));
    cluster.delete_namespace_on_cleanup(cx, &namespace);
    let workspace = cx.workspace(suffix).await?;
    Ok((workspace, namespace))
}

/// Create sandbox `name` in `workspace` with the CLI, attached to a main
/// that prints `marker`, and fail unless the CLI streamed it.
async fn run_sandbox(workspace: &Workspace, name: &str, marker: &str) -> testkit::Result {
    workspace.track_sandbox(name);
    let output = workspace
        .cli()
        .run([
            "sandbox", "create", "--name", name, "--no-tty", "--", "echo", marker,
        ])
        .await?
        .success()?;
    testkit::ensure!(
        output.output().contains(marker),
        "`{}` did not stream {marker:?}: {}",
        output.command,
        output.output()
    );
    Ok(())
}

/// Delete sandbox `name` through the gateway and wait until it is gone.
async fn delete_sandbox(workspace: &Workspace, name: &str) -> testkit::Result {
    let client = workspace.client();
    let what = format!("sandbox {name} in workspace {}", workspace.name());
    client
        .delete_sandbox(name, DeleteOptions::default())
        .await
        .context(format!("delete {what}"))?;
    client
        .wait_deleted(name, REMOVE_TIMEOUT, None)
        .await
        .context(format!("wait for {what} to be deleted"))?;
    Ok(())
}

/// The sandboxes the gateway lists in `workspace`.
async fn listed_sandboxes(workspace: &Workspace) -> testkit::Result<Vec<String>> {
    Ok(workspace
        .client()
        .list_all_sandboxes(ListOptions::default())
        .await
        .context(format!("list sandboxes in workspace {}", workspace.name()))?
        .into_iter()
        .map(|sandbox| sandbox.name)
        .collect())
}

/// Fail unless `namespace` exists and is not being deleted.
async fn expect_namespace(cluster: &Cluster, namespace: &str) -> testkit::Result<Namespace> {
    let found = cluster
        .get_namespace(namespace)
        .await?
        .ok_or_else(|| Error::msg(format!("managed namespace {namespace} does not exist")))?;
    testkit::ensure!(
        found.metadata.deletion_timestamp.is_none(),
        "managed namespace {namespace} is being deleted"
    );
    Ok(found)
}

/// Wait until `namespace` is gone.
async fn wait_namespace_gone(cluster: &Cluster, namespace: &str) -> testkit::Result {
    testkit::poll_until(
        &format!("managed namespace {namespace} to be deleted"),
        REMOVE_TIMEOUT,
        POLL_INTERVAL,
        async || {
            Ok(match cluster.get_namespace(namespace).await? {
                None => Poll::Ready(()),
                Some(found) => Poll::Pending(format!(
                    "phase {:?}",
                    found.status.and_then(|status| status.phase)
                )),
            })
        },
    )
    .await
}

/// Delete `workspace` with the CLI.
async fn delete_workspace(cx: &Context, workspace: &Workspace) -> testkit::Result {
    cx.cli(["workspace", "delete", workspace.name()])
        .await?
        .success()?;
    Ok(())
}

/// A workspace's first sandbox creates its namespace, labelled for this
/// gateway, with the sandbox ServiceAccount, a generation copy of the
/// image-pull Secret (never the configured Secret itself), and an SSH
/// NetworkPolicy that admits only gateway pods. The `Sandbox` object lives
/// there, and the gateway gets, lists and deletes the sandbox.
#[testkit::test]
async fn managed_creates_namespace_with_labels(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let regcred = image_pull_secret()?;
    let (workspace, namespace) = managed_workspace(cx, &cluster, "mgd").await?;
    let sandbox = cx.name("mgdsb");
    run_sandbox(&workspace, &sandbox, "managed-ok").await?;

    let found = expect_namespace(&cluster, &namespace).await?;
    let labels = found.metadata.labels.unwrap_or_default();
    testkit::ensure!(
        labels.get(MANAGED_BY).map(String::as_str) == Some(MANAGED_BY_VALUE),
        "namespace {namespace} has {MANAGED_BY}={:?}; expected {MANAGED_BY_VALUE}",
        labels.get(MANAGED_BY)
    );
    testkit::ensure!(
        labels.get(GATEWAY_ID).map(String::as_str) == Some(cluster.release()),
        "namespace {namespace} has {GATEWAY_ID}={:?}; expected {}",
        labels.get(GATEWAY_ID),
        cluster.release()
    );

    cluster
        .api_in::<ServiceAccount>(&namespace)
        .get_opt(SANDBOX_SERVICE_ACCOUNT)
        .await
        .kube_context(format!(
            "get ServiceAccount {SANDBOX_SERVICE_ACCOUNT} in {namespace}"
        ))?
        .ok_or_else(|| {
            Error::msg(format!(
                "ServiceAccount {SANDBOX_SERVICE_ACCOUNT} does not exist in {namespace}"
            ))
        })?;

    // Each runtime generation gets its own immutable copy of the configured
    // image-pull Secret; the configured name is never created here.
    let secrets = cluster.api_in::<Secret>(&namespace);
    let staged = secrets
        .list(&ListParams::default().labels(&format!("{COMPONENT}=image-pull")))
        .await
        .kube_context(format!("list image-pull Secrets in {namespace}"))?;
    let staged: Vec<_> = staged
        .items
        .iter()
        .map(|secret| {
            (
                secret.metadata.name.clone().unwrap_or_default(),
                secret.type_.clone().unwrap_or_default(),
                secret.immutable,
            )
        })
        .collect();
    testkit::ensure!(
        staged.iter().any(|(name, kind, immutable)| {
            name.starts_with("os-pull-")
                && kind == "kubernetes.io/dockerconfigjson"
                && *immutable == Some(true)
        }),
        "no immutable generation image-pull Secret os-pull-* in {namespace}: {staged:?}"
    );
    let copied = secrets
        .get_opt(&regcred)
        .await
        .kube_context(format!("get Secret {regcred} in {namespace}"))?;
    testkit::ensure!(
        copied.is_none(),
        "the configured image-pull Secret {regcred} must not exist in {namespace}"
    );

    // NetworkPolicies are allowlists, so admitting only gateway pods on the
    // SSH port denies sandbox-to-sandbox SSH.
    let policy = cluster
        .api_in::<NetworkPolicy>(&namespace)
        .get_opt(SSH_NETWORK_POLICY)
        .await
        .kube_context(format!(
            "get NetworkPolicy {SSH_NETWORK_POLICY} in {namespace}"
        ))?
        .ok_or_else(|| {
            Error::msg(format!(
                "NetworkPolicy {SSH_NETWORK_POLICY} does not exist in {namespace}"
            ))
        })?;
    let spec = serde_json::to_value(&policy.spec).context("serialize the NetworkPolicy spec")?;
    testkit::ensure!(
        spec["podSelector"]["matchLabels"][MANAGED_BY] == MANAGED_BY_VALUE,
        "SSH NetworkPolicy must select sandbox pods: {spec}"
    );
    let ingress = &spec["ingress"][0];
    testkit::ensure!(
        ingress["ports"][0]["port"] == 2222,
        "SSH NetworkPolicy must admit port 2222: {spec}"
    );
    let peer = &ingress["from"][0];
    testkit::ensure!(
        peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
            == cluster.namespace(),
        "SSH ingress peer must select the gateway's namespace {}: {spec}",
        cluster.namespace()
    );
    testkit::ensure!(
        peer["podSelector"]["matchLabels"]["app.kubernetes.io/name"].is_string(),
        "SSH ingress peer must select gateway pods: {spec}"
    );

    let objects = cluster.sandbox_object_names_in(&namespace).await?;
    testkit::ensure!(
        objects.contains(&sandbox),
        "no Sandbox object {sandbox} in {namespace}: {objects:?}"
    );

    let listed = listed_sandboxes(&workspace).await?;
    testkit::ensure!(
        listed.contains(&sandbox),
        "the gateway does not list {sandbox}: {listed:?}"
    );
    let got = workspace
        .client()
        .get_sandbox(&sandbox)
        .await
        .context(format!("get sandbox {sandbox}"))?;
    testkit::ensure!(
        got.name == sandbox,
        "sandbox get returned {}; expected {sandbox}",
        got.name
    );
    delete_sandbox(&workspace, &sandbox).await
}

/// Two workspaces get separate namespaces, each holding only its own
/// sandbox's `Sandbox` object, and the gateway lists each sandbox only in its
/// workspace.
#[testkit::test]
async fn managed_isolates_workspaces_into_separate_namespaces(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let (ws_a, ns_a) = managed_workspace(cx, &cluster, "isoa").await?;
    let (ws_b, ns_b) = managed_workspace(cx, &cluster, "isob").await?;
    let (sb_a, sb_b) = (cx.name("sba"), cx.name("sbb"));
    tokio::try_join!(
        run_sandbox(&ws_a, &sb_a, "a"),
        run_sandbox(&ws_b, &sb_b, "b"),
    )?;

    testkit::ensure!(ns_a != ns_b, "both workspaces map to namespace {ns_a}");
    for (workspace, namespace, own, other) in
        [(&ws_a, &ns_a, &sb_a, &sb_b), (&ws_b, &ns_b, &sb_b, &sb_a)]
    {
        expect_namespace(&cluster, namespace).await?;
        let objects = cluster.sandbox_object_names_in(namespace).await?;
        testkit::ensure!(
            objects.contains(own) && !objects.contains(other),
            "{namespace} should hold the Sandbox object for {own} and not {other}: {objects:?}"
        );
        let listed = listed_sandboxes(workspace).await?;
        testkit::ensure!(
            listed.contains(own) && !listed.contains(other),
            "workspace {} should list {own} and not {other}: {listed:?}",
            workspace.name()
        );
    }
    Ok(())
}

/// With client TLS configured, a managed namespace gets no copy of the
/// client TLS Secret; the supervisor bootstrap Secret carries only the
/// gateway CA from it.
#[testkit::test]
async fn managed_supervisor_reads_client_tls_from_its_bootstrap_secret(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let config_name = format!("{}-config", cluster.release());
    let config = cluster
        .api::<ConfigMap>()
        .get(&config_name)
        .await
        .kube_context(format!("get ConfigMap {config_name}"))?;
    let gateway_toml = config
        .data
        .as_ref()
        .and_then(|data| data.get("gateway.toml"))
        .ok_or_else(|| Error::msg(format!("ConfigMap {config_name} has no gateway.toml")))?;
    testkit::ensure!(
        gateway_toml.contains("client_tls_secret_name") && gateway_toml.contains(CLIENT_TLS_SECRET),
        "the gateway must be configured with client_tls_secret_name {CLIENT_TLS_SECRET}; enable gateway mTLS"
    );
    let source = cluster
        .api::<Secret>()
        .get(CLIENT_TLS_SECRET)
        .await
        .kube_context(format!("get Secret {CLIENT_TLS_SECRET}"))?;
    let ca = source
        .data
        .as_ref()
        .and_then(|data| data.get("ca.crt"))
        .ok_or_else(|| Error::msg(format!("Secret {CLIENT_TLS_SECRET} has no ca.crt")))?;

    let (workspace, namespace) = managed_workspace(cx, &cluster, "mtls").await?;
    run_sandbox(&workspace, &cx.name("tlssb"), "tls-ok").await?;

    let secrets = cluster.api_in::<Secret>(&namespace);
    let copied = secrets
        .get_opt(CLIENT_TLS_SECRET)
        .await
        .kube_context(format!("get Secret {CLIENT_TLS_SECRET} in {namespace}"))?;
    testkit::ensure!(
        copied.is_none(),
        "client TLS Secret {CLIENT_TLS_SECRET} must not be copied into {namespace}"
    );
    let bootstrap = secrets
        .list(&ListParams::default().labels(&format!("{COMPONENT}=supervisor-bootstrap")))
        .await
        .kube_context(format!("list supervisor bootstrap Secrets in {namespace}"))?;
    let keys: Vec<Vec<&String>> = bootstrap
        .items
        .iter()
        .map(|secret| secret.data.iter().flatten().map(|(key, _)| key).collect())
        .collect();
    testkit::ensure!(
        bootstrap.items.iter().any(|secret| {
            let data = secret.data.clone().unwrap_or_default();
            data.get("client-ca.crt") == Some(ca)
                && !data.contains_key("client-tls.crt")
                && !data.contains_key("client-tls.key")
        }),
        "a supervisor bootstrap Secret in {namespace} should carry the gateway CA as client-ca.crt and no client key pair; keys: {keys:?}"
    );
    Ok(())
}

/// The gateway's ServiceAccount can't read, list or modify Secrets in a
/// workspace namespace, including the names of Secrets it copies from its own
/// namespace, but still reads Secrets in its own namespace.
#[testkit::test]
async fn managed_gateway_cannot_read_or_modify_workspace_secrets(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let regcred = image_pull_secret()?;
    let namespace = managed_namespace(&cluster, &cx.name("rbac"));

    for verb in ["get", "patch"] {
        testkit::ensure!(
            !cluster.gateway_can(verb, "secrets", &namespace).await?,
            "the gateway must not {verb} arbitrary Secrets in workspace namespace {namespace}"
        );
        testkit::ensure!(
            !cluster
                .gateway_can(verb, "secrets/unrelated-secret", &namespace)
                .await?,
            "the gateway must not {verb} an unrelated Secret in workspace namespace {namespace}"
        );
    }
    testkit::ensure!(
        !cluster.gateway_can("list", "secrets", &namespace).await?,
        "the gateway must not list Secrets in workspace namespace {namespace}"
    );
    for copied in [CLIENT_TLS_SECRET, regcred.as_str()] {
        testkit::ensure!(
            !cluster
                .gateway_can("get", &format!("secrets/{copied}"), &namespace)
                .await?,
            "the gateway must not read Secret {copied} in workspace namespace {namespace}"
        );
    }
    testkit::ensure!(
        cluster
            .gateway_can("get", "secrets", cluster.namespace())
            .await?,
        "the gateway must still read provider credential Secrets in {}",
        cluster.namespace()
    );
    Ok(())
}

/// Creating a sandbox fails when the workspace's namespace already exists,
/// labelled as managed by another gateway.
#[testkit::test]
async fn managed_rejects_namespace_owned_by_different_gateway(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let namespace = managed_namespace(&cluster, &cx.name("own"));
    cluster
        .create_namespace(
            cx,
            &namespace,
            &[
                (MANAGED_BY, MANAGED_BY_VALUE),
                (GATEWAY_ID, "wrong-gateway"),
            ],
        )
        .await?;
    let workspace = cx.workspace("own").await?;
    let sandbox = cx.name("ownsb");
    workspace.track_sandbox(&sandbox);

    let created = workspace
        .client()
        .create_sandbox(SandboxSpec {
            name: Some(sandbox.clone()),
            command: vec!["echo".to_string(), "nope".to_string()],
            ..SandboxSpec::default()
        })
        .await;
    match created {
        Ok(created) => Err(Error::msg(format!(
            "sandbox {} was created in namespace {namespace}, owned by another gateway",
            created.name
        ))),
        Err(error) => {
            let error = Error::from(error);
            testkit::ensure!(
                error.to_string().contains("not owned by this gateway"),
                "sandbox create failed for another reason than namespace ownership: {error}"
            );
            Ok(())
        }
    }
}

/// A managed namespace stays while any of its workspace's sandboxes remain,
/// keeping the remaining `Sandbox` object, and deleting the emptied
/// workspace deletes the namespace.
#[testkit::test]
async fn managed_full_lifecycle_with_multiple_sandboxes(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let (workspace, namespace) = managed_workspace(cx, &cluster, "lc").await?;
    let (first, second) = (cx.name("lca"), cx.name("lcb"));
    tokio::try_join!(
        run_sandbox(&workspace, &first, "a"),
        run_sandbox(&workspace, &second, "b"),
    )?;
    expect_namespace(&cluster, &namespace).await?;

    delete_sandbox(&workspace, &first).await?;
    expect_namespace(&cluster, &namespace)
        .await
        .context(format!("{second} remains in the workspace"))?;
    let objects = cluster.sandbox_object_names_in(&namespace).await?;
    testkit::ensure!(
        objects.contains(&second),
        "the Sandbox object for {second} should remain in {namespace}: {objects:?}"
    );
    let listed = listed_sandboxes(&workspace).await?;
    testkit::ensure!(
        listed.contains(&second),
        "the gateway should still list {second}: {listed:?}"
    );

    delete_sandbox(&workspace, &second).await?;
    delete_workspace(cx, &workspace).await?;
    wait_namespace_gone(&cluster, &namespace).await
}
