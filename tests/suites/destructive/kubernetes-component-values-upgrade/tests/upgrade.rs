// SPDX-License-Identifier: Apache-2.0

//! Old-to-new Helm values upgrade on the exclusive
//! `k3s-component-values-upgrade` installer.
//! The guest starts on the immutable baseline chart with stored legacy keys.
//! The suite upgrades that same release to the candidate chart with
//! `--reuse-values`, then `--reset-values -f` canonical values. One sandbox
//! stays the same identity through both steps. Cleanup rolls the release
//! back to the revision Helm reported before those upgrades.

use std::collections::BTreeMap;
use std::time::Duration;

use kube_support::k8s_openapi::api::core::v1::{ConfigMap, PersistentVolumeClaim, ServiceAccount};
use kube_support::kube::api::ListParams;
use kube_support::{
    CHART_ENV, Cluster, KUBECONFIG_ENV, KubeResultExt as _, NAMESPACE_ENV, RELEASE_ENV,
    wait_until_serving,
};
use serde_json::Value;
use testkit::{
    CLEANUP_TIMEOUT, Context, Error, Result, ResultExt as _, required_env, with_deadline,
};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const CANDIDATE_CHART_ENV: &str = "OPENSHELL_TEST_KUBE_CANDIDATE_CHART";
const CANONICAL_VALUES_ENV: &str = "OPENSHELL_TEST_KUBE_CANONICAL_VALUES";
const HELM_TIMEOUT: Duration = Duration::from_mins(6);
/// Helm `--wait` bound for cleanup rollback. Helm 4 waits for chart hooks
/// even without `--wait`, and its 5m default `--timeout` exceeds
/// [`CLEANUP_TIMEOUT`].
const ROLLBACK_WAIT: Duration = Duration::from_secs(90);
const ROLLBACK_DEADLINE: Duration = Duration::from_secs(105);
const _: () = assert!(ROLLBACK_WAIT.as_secs() < ROLLBACK_DEADLINE.as_secs());
const _: () = assert!(ROLLBACK_DEADLINE.as_secs() < CLEANUP_TIMEOUT.as_secs());
const MARKER: &str = "component-values-upgrade";
const ANNOTATION: &str = "openshell.ai/component-values-upgrade";
const PKI_TIMEOUT: i64 = 90;

#[derive(Clone)]
struct Release {
    kubeconfig: String,
    namespace: String,
    name: String,
    candidate: String,
    canonical_values: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ClusterIdentity {
    service_accounts: BTreeMap<String, String>,
    persistent_volume_claims: BTreeMap<String, String>,
}

/// One sandbox keeps its identity while the exclusive fixture upgrades from
/// stored legacy values to the candidate chart, then to canonical values.
#[testkit::test]
async fn sandbox_survives_legacy_reuse_values_then_canonical_reset(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let release = Release::from_env()?;
    let _installed = testkit::required_env(CHART_ENV, "the installed baseline Helm chart")?;

    let before = cluster_identity(&cluster).await?;
    assert_identity_nonempty(&before)?;
    let stored = release.user_values().await?;
    assert_legacy_stored(&stored)?;
    assert_effective(&cluster, &stored).await?;

    let baseline = release.revision().await?;
    let restore = release.clone();
    cx.on_cleanup(
        format!("roll the Helm release back to revision {baseline}"),
        async move || restore.rollback(baseline).await,
    );

    let sandbox = cx
        .sandbox("cv")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    let id = sandbox.id().to_string();
    let name = sandbox.name().to_string();
    sandbox
        .exec(["printf", MARKER])
        .await?
        .expect_stdout(MARKER)
        .context("exec on the baseline release")?;

    release
        .upgrade(&["--reuse-values", "--wait", "--timeout", "5m"])
        .await?;
    wait_until_serving(cx).await?;
    let reused = release.user_values().await?;
    assert_legacy_stored(&reused)?;
    assert_effective(&cluster, &reused).await?;
    assert_same_identity(&before, &cluster_identity(&cluster).await?)?;
    testkit::ensure!(
        sandbox.get().await?.id == id,
        "sandbox id changed after reuse-values"
    );
    sandbox.wait_ready().await?;
    sandbox
        .exec(["printf", MARKER])
        .await?
        .expect_stdout(MARKER)
        .context("exec after --reuse-values")?;

    release
        .upgrade(&[
            "--reset-values",
            "-f",
            &release.canonical_values,
            "--wait",
            "--timeout",
            "5m",
        ])
        .await?;
    wait_until_serving(cx).await?;
    let reset = release.user_values().await?;
    assert_canonical_stored(&reset)?;
    assert_effective(&cluster, &reset).await?;
    assert_same_identity(&before, &cluster_identity(&cluster).await?)?;
    testkit::ensure!(
        sandbox.get().await?.id == id,
        "sandbox id after reset-values"
    );
    testkit::ensure!(sandbox.name() == name, "sandbox name after reset-values");
    sandbox.wait_ready().await?;
    sandbox
        .exec(["printf", MARKER])
        .await?
        .expect_stdout(MARKER)
        .context("exec after --reset-values")?;
    Ok(())
}

impl Release {
    fn from_env() -> Result<Self> {
        Ok(Self {
            kubeconfig: required_env(KUBECONFIG_ENV, "the test cluster kubeconfig")?,
            namespace: required_env(NAMESPACE_ENV, "the namespace of the gateway's Helm release")?,
            name: required_env(RELEASE_ENV, "the gateway's Helm release name")?,
            candidate: required_env(
                CANDIDATE_CHART_ENV,
                "the candidate Helm chart for the offline upgrade",
            )?,
            canonical_values: required_env(
                CANONICAL_VALUES_ENV,
                "canonical Helm values for --reset-values",
            )?,
        })
    }

    async fn user_values(&self) -> Result<Value> {
        let output = helm(
            &[
                "get",
                "values",
                &self.name,
                "--kubeconfig",
                &self.kubeconfig,
                "--namespace",
                &self.namespace,
                "-o",
                "json",
            ],
            "read stored Helm user values",
        )
        .await?;
        testkit::ensure!(
            output.status.success(),
            "read stored Helm user values failed"
        );
        serde_json::from_slice(&output.stdout).map_err(|_| Error::msg("parse helm get values JSON"))
    }

    async fn revision(&self) -> Result<u64> {
        let output = helm(
            &[
                "get",
                "metadata",
                &self.name,
                "--kubeconfig",
                &self.kubeconfig,
                "--namespace",
                &self.namespace,
                "-o",
                "json",
            ],
            "read the deployed Helm revision",
        )
        .await?;
        testkit::ensure!(
            output.status.success(),
            "read the deployed Helm revision failed"
        );
        let metadata: Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| Error::msg("parse helm get metadata JSON"))?;
        metadata
            .get("revision")
            .and_then(Value::as_u64)
            .filter(|revision| *revision > 0)
            .ok_or_else(|| Error::msg("helm get metadata JSON has no deployed revision"))
    }

    async fn rollback(&self, revision: u64) -> Result {
        if self.revision().await? == revision {
            return Ok(());
        }
        let timeout = format!("{}s", ROLLBACK_WAIT.as_secs());
        let revision = revision.to_string();
        let output = helm_within(
            &[
                "rollback",
                self.name.as_str(),
                revision.as_str(),
                "--kubeconfig",
                self.kubeconfig.as_str(),
                "--namespace",
                self.namespace.as_str(),
                "--wait",
                "--timeout",
                timeout.as_str(),
            ],
            "roll the Helm release back",
            ROLLBACK_DEADLINE,
        )
        .await?;
        testkit::ensure!(output.status.success(), "helm rollback failed");
        Ok(())
    }

    async fn upgrade(&self, extra: &[&str]) -> Result {
        let mut command = vec![
            "upgrade",
            self.name.as_str(),
            self.candidate.as_str(),
            "--kubeconfig",
            self.kubeconfig.as_str(),
            "--namespace",
            self.namespace.as_str(),
        ];
        command.extend_from_slice(extra);
        let output = helm(command.as_slice(), "helm upgrade").await?;
        testkit::ensure!(output.status.success(), "helm upgrade failed");
        Ok(())
    }
}

async fn helm(args: &[&str], what: &str) -> Result<std::process::Output> {
    helm_within(args, what, HELM_TIMEOUT).await
}

async fn helm_within(args: &[&str], what: &str, timeout: Duration) -> Result<std::process::Output> {
    with_deadline(what, timeout, async {
        tokio::process::Command::new("helm")
            .args(args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .context("run helm")
    })
    .await
}

async fn cluster_identity(cluster: &Cluster) -> Result<ClusterIdentity> {
    let selector = format!("app.kubernetes.io/instance={}", cluster.release());
    let params = ListParams::default().labels(&selector);
    let service_accounts = cluster
        .api::<ServiceAccount>()
        .list(&params)
        .await
        .kube_context("list ServiceAccounts")?
        .into_iter()
        .filter(|account| !is_chart_hook(account))
        .filter_map(object_uid)
        .collect();
    let persistent_volume_claims = cluster
        .api::<PersistentVolumeClaim>()
        .list(&ListParams::default())
        .await
        .kube_context("list PersistentVolumeClaims")?
        .into_iter()
        .filter_map(object_uid)
        .collect();
    Ok(ClusterIdentity {
        service_accounts,
        persistent_volume_claims,
    })
}

fn object_uid<K>(object: K) -> Option<(String, String)>
where
    K: kube_support::kube::Resource<DynamicType = ()>,
{
    let meta = object.meta();
    Some((meta.name.clone()?, meta.uid.clone()?))
}

fn is_chart_hook<K>(object: &K) -> bool
where
    K: kube_support::kube::Resource<DynamicType = ()>,
{
    object
        .meta()
        .annotations
        .as_ref()
        .is_some_and(|annotations| annotations.contains_key("helm.sh/hook"))
}

fn assert_identity_nonempty(identity: &ClusterIdentity) -> Result {
    testkit::ensure!(
        !identity.service_accounts.is_empty(),
        "ServiceAccount set must be nonempty"
    );
    testkit::ensure!(
        !identity.persistent_volume_claims.is_empty(),
        "PersistentVolumeClaim set must be nonempty"
    );
    Ok(())
}

fn assert_same_identity(before: &ClusterIdentity, after: &ClusterIdentity) -> Result {
    testkit::ensure!(
        before.service_accounts == after.service_accounts,
        "ServiceAccount names and UIDs must be unchanged"
    );
    for (name, uid) in &before.persistent_volume_claims {
        testkit::ensure!(
            after.persistent_volume_claims.get(name) == Some(uid),
            "PersistentVolumeClaim names and UIDs must be unchanged"
        );
    }
    Ok(())
}

fn assert_legacy_stored(stored: &Value) -> Result {
    testkit::ensure!(
        stored.get("sandboxRuntime").is_some() && stored.get("server").is_some(),
        "release must store legacy sandboxRuntime and server values"
    );
    testkit::ensure!(
        stored
            .pointer("/server/hostGatewayIP")
            .and_then(Value::as_str)
            .is_some(),
        "release must store server.hostGatewayIP"
    );
    testkit::ensure!(
        stored
            .pointer("/podAnnotations/openshell.ai~1component-values-upgrade")
            .and_then(Value::as_str)
            == Some("baseline"),
        "release must store the upgrade-probe annotation"
    );
    testkit::ensure!(
        int_at(stored, "/pkiInitJob/timeoutSeconds") == Some(PKI_TIMEOUT),
        "release must store the unrelated pkiInitJob.timeoutSeconds override"
    );
    Ok(())
}

fn assert_canonical_stored(stored: &Value) -> Result {
    testkit::ensure!(
        stored.get("sandboxRuntime").is_none() && stored.get("server").is_none(),
        "--reset-values must drop stored legacy keys"
    );
    testkit::ensure!(
        stored.get("podAnnotations").is_none(),
        "--reset-values must drop the stored legacy annotation path"
    );
    testkit::ensure!(
        stored
            .pointer("/gateway/podAnnotations/openshell.ai~1component-values-upgrade")
            .and_then(Value::as_str)
            == Some("baseline"),
        "canonical values must keep the upgrade-probe annotation"
    );
    testkit::ensure!(
        stored
            .pointer("/gatewayConfig/openshell.drivers.kubernetes/host_gateway_ip")
            .and_then(Value::as_str)
            .is_some(),
        "canonical values must store host_gateway_ip"
    );
    testkit::ensure!(
        stored.pointer("/sandbox/runtime").is_some(),
        "canonical values must store sandbox.runtime"
    );
    testkit::ensure!(
        int_at(stored, "/pkiInitJob/timeoutSeconds") == Some(PKI_TIMEOUT),
        "canonical values must keep the unrelated pkiInitJob.timeoutSeconds override"
    );
    Ok(())
}

async fn assert_effective(cluster: &Cluster, stored: &Value) -> Result {
    let annotations = cluster.gateway_workload().await?.template_annotations;
    testkit::ensure!(
        annotations.get(ANNOTATION).map(String::as_str) == Some("baseline"),
        "gateway pod template must keep the upgrade-probe annotation"
    );
    let ip = stored
        .pointer("/server/hostGatewayIP")
        .and_then(Value::as_str)
        .or_else(|| {
            stored
                .pointer("/gatewayConfig/openshell.drivers.kubernetes/host_gateway_ip")
                .and_then(Value::as_str)
        })
        .ok_or_else(|| Error::msg("stored values must include a host gateway IP"))?;
    let toml = gateway_toml(cluster).await?;
    testkit::ensure!(
        toml.contains(&format!("host_gateway_ip = \"{ip}\"")),
        "gateway.toml must contain the stored host gateway IP"
    );
    Ok(())
}

async fn gateway_toml(cluster: &Cluster) -> Result<String> {
    let name = format!("{}-config", cluster.release());
    let config = cluster
        .api::<ConfigMap>()
        .get(&name)
        .await
        .kube_context("get gateway ConfigMap")?;
    config
        .data
        .as_ref()
        .and_then(|data| data.get("gateway.toml"))
        .cloned()
        .ok_or_else(|| Error::msg("gateway ConfigMap has no gateway.toml"))
}

fn int_at(value: &Value, pointer: &str) -> Option<i64> {
    value.pointer(pointer).and_then(|number| {
        number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|n| i64::try_from(n).ok()))
    })
}
