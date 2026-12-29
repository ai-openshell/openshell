// SPDX-License-Identifier: Apache-2.0

//! These rules are shared by every sandbox in a namespace. Run exclusively.

use std::time::{Duration, Instant};

use kube_support::k8s_openapi::api::{
    core::v1::{Event, Service},
    networking::v1::NetworkPolicy,
    rbac::v1::RoleBinding,
};
use kube_support::kube::{
    Api,
    api::{DeleteParams, ListParams, Patch, PatchParams, PostParams},
};
use kube_support::{Cluster, KubeResultExt as _};
use serde_json::json;
use testkit::sdk::SandboxPhase;
use testkit::{Context, Error, Poll, Result, ResultExt as _, Sandbox, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const WORKLOAD: &str = "openshell-sandbox-workloads";
const SUPERVISOR: &str = "openshell-sandbox-supervisors";
const SSH: &str = "openshell-sandbox-ssh";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mutation {
    Labels,
    Edit,
    Replace,
    Delete,
    StripThenEdit,
}

// Namespace policies outlive the test Sandbox. Only undo a mutation if
// the guard failed to restore it. The Sandbox owns its own control policy.
async fn register_cleanup(cx: &mut Context, api: Api<NetworkPolicy>, name: &'static str) -> Result {
    let mut original = api.get(name).await.kube_context("save namespace policy")?;
    cx.on_cleanup(format!("restore {name}"), async move || {
        match api
            .get_opt(name)
            .await
            .kube_context("read namespace policy")?
        {
            Some(mut current) => {
                if current.spec != original.spec
                    || current.metadata.labels != original.metadata.labels
                {
                    current.spec = original.spec;
                    current.metadata.labels = original.metadata.labels;
                    api.replace(name, &PostParams::default(), &current)
                        .await
                        .kube_context("restore namespace policy")?;
                }
            }
            None => {
                original.metadata.resource_version = None;
                original.metadata.uid = None;
                original.metadata.managed_fields = None;
                original.metadata.creation_timestamp = None;
                original.metadata.generation = None;
                api.create(&PostParams::default(), &original)
                    .await
                    .kube_context("recreate namespace policy")?;
            }
        }
        Ok(())
    });
    Ok(())
}

async fn check_audit(cluster: &Cluster, ns: &str, pod: &str, policy: &str) -> Result {
    // The first repair of this unique control name is a label change.
    // Count its gateway audit across all replicas. A Kubernetes Event may
    // carry the same reason but must never trigger another audit.
    let event: Event = serde_json::from_value(json!({
        "metadata": {"generateName":"guard-test-", "namespace":ns},
        "involvedObject": {"kind":"Pod","name":pod,"namespace":ns,"apiVersion":"v1"},
        "type":"Normal","reason":"NetworkPolicyRepaired","message":format!("Restored NetworkPolicy {policy}"),
        "source":{"component":"guard-test"}
    })).context("build Kubernetes event")?;
    cluster
        .api_in::<Event>(ns)
        .create(&PostParams::default(), &event)
        .await
        .kube_context("create same-reason Kubernetes Event")?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let message = format!("NetworkPolicy {ns}/{policy} changed, restored policy");
    let logs = cluster.gateway_logs().await?;
    let count = logs.iter().filter(|line| line.contains(&message)).count();
    testkit::ensure!(
        count == 1,
        "expected one audited repair of {policy}, found {count}"
    );
    eprintln!("one repair across all gateway replicas for {policy}");
    Ok(())
}

async fn exercise(
    api: &Api<NetworkPolicy>,
    sandbox: &Sandbox,
    name: &str,
    mutation: Mutation,
) -> Result {
    let original = api.get(name).await.kube_context(format!("read {name}"))?;
    let started = Instant::now();
    let params = PatchParams::default();
    if matches!(mutation, Mutation::Labels | Mutation::StripThenEdit) {
        api.patch(
            name,
            &params,
            &Patch::Merge(json!({"metadata":{"labels":null}})),
        )
        .await
        .kube_context("strip policy labels")?;
    }
    let edit = if name == SSH {
        json!({"ingress":[]})
    } else if name == WORKLOAD {
        json!({"egress":[{}]})
    } else {
        json!({"egress":[]})
    };
    match mutation {
        Mutation::Labels => {}
        Mutation::Edit | Mutation::StripThenEdit => {
            api.patch(name, &params, &Patch::Merge(json!({"spec":edit})))
                .await
                .kube_context("edit policy rules")?;
        }
        Mutation::Delete | Mutation::Replace => {
            api.delete(name, &DeleteParams::default())
                .await
                .kube_context("delete policy")?;
            if mutation == Mutation::Replace {
                let mut other = original.clone();
                other.metadata.resource_version = None;
                other.metadata.uid = None;
                other.metadata.managed_fields = None;
                other.metadata.creation_timestamp = None;
                other.metadata.generation = None;
                let spec = other
                    .spec
                    .as_mut()
                    .ok_or_else(|| Error::msg("missing policy spec"))?;
                if name == SSH {
                    spec.ingress = None
                } else if name == WORKLOAD {
                    spec.egress = Some(vec![Default::default()])
                } else {
                    spec.egress = None
                }
                match api.create(&PostParams::default(), &other).await {
                    Ok(_) => (),
                    Err(kube_support::kube::Error::Api(error)) if error.code == 409 => {
                        // The guard won the create. Force a second change to the replacement.
                        api.patch(name, &params, &Patch::Merge(json!({"spec":edit})))
                            .await
                            .kube_context("edit replacement policy")?;
                    }
                    Err(error) => return Err(error).kube_context("replace policy"),
                }
            }
        }
    }
    poll_until(
        &format!("restore {name}"),
        Duration::from_secs(15),
        Duration::from_millis(100),
        async || {
            let policy = api
                .get_opt(name)
                .await
                .kube_context("read repaired policy")?;
            Ok(
                if policy.is_some_and(|p| {
                    p.spec == original.spec
                        && p.metadata.labels == original.metadata.labels
                        && p.metadata.owner_references == original.metadata.owner_references
                }) {
                    Poll::Ready(())
                } else {
                    Poll::Pending(format!("{mutation:?} still visible"))
                },
            )
        },
    )
    .await?;
    let elapsed = started.elapsed();
    eprintln!("{name} {mutation:?} repaired in {elapsed:?} (target 5s)");
    testkit::ensure!(
        elapsed < Duration::from_secs(15),
        "{name} repair took {elapsed:?}"
    );
    if mutation == Mutation::Labels {
        tokio::time::sleep(Duration::from_millis(500)).await;
        sandbox.expect_listed(SandboxPhase::Ready).await?;
    } else {
        sandbox
            .wait_phase(SandboxPhase::Stopped, Duration::from_secs(90))
            .await?;
        let status = sandbox.get_json().await?;
        testkit::ensure!(
            status["conditions"]
                .as_array()
                .is_some_and(|conditions| conditions.iter().any(|c| c["type"] == "Ready"
                    && c["reason"] == "NetworkPolicyDrift"
                    && c["message"].as_str().is_some_and(|m| m.contains(name)))),
            "missing drift reason for {name}: {}",
            status["conditions"]
        );
        sandbox.start().await?;
    }
    Ok(())
}

/// Use a kubelet exec in the live Pod so the supervisor's network checks
/// cannot mask a broken CNI. The Kubernetes Service is outside the sandbox.
async fn check_egress(cluster: &Cluster, ns: &str, pod: &str) -> Result {
    let service = cluster.get_in::<Service>("default", "kubernetes").await?;
    let ip = service
        .spec
        .and_then(|s| s.cluster_ip)
        .ok_or_else(|| Error::msg("missing Kubernetes Service IP"))?;
    let output = std::process::Command::new("kubectl")
        .env(
            "KUBECONFIG",
            testkit::required_env(kube_support::KUBECONFIG_ENV, "test cluster")?,
        )
        .args([
            "exec",
            "-n",
            ns,
            pod,
            "-c",
            "agent",
            "--",
            "bash",
            "-c",
            r#"timeout 3 bash -c 'exec 9<>/dev/tcp/$1/443' probe "$1"; echo "connect=$?""#,
            "probe",
            &ip,
        ])
        .output()
        .context("exec in sandbox Pod")?;
    let result = String::from_utf8_lossy(&output.stdout);
    testkit::ensure!(
        output.status.success() && matches!(result.trim(), "connect=1" | "connect=124"),
        "unexpected egress result {result}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// Each driver-owned policy recovers automatically. Only enforcement changes stop the sandbox.
#[testkit::test]
async fn restores_driver_owned_network_policies(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let sandbox = cx
        .sandbox("guard")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    let selector = format!("openshell.ai/sandbox-id={}", sandbox.id());
    let list = cluster
        .sandbox_api_all()
        .list(&ListParams::default().labels(&selector))
        .await
        .kube_context("find sandbox namespace")?;
    let [object] = list.items.as_slice() else {
        return Err(Error::msg("expected one Sandbox"));
    };
    let ns = object
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| Error::msg("missing namespace"))?;
    let pod = object
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| Error::msg("missing workload name"))?;
    let api = cluster.api_in::<NetworkPolicy>(ns);
    let controls = api
        .list(&ListParams::default().labels(&selector))
        .await
        .kube_context("list control policies")?;
    let [control] = controls.items.as_slice() else {
        return Err(Error::msg("expected one control policy"));
    };
    let name = control
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| Error::msg("missing control name"))?;
    let mut names = vec![WORKLOAD, SUPERVISOR];
    if ns != cluster.namespace() {
        let binding = cluster
            .get_in::<RoleBinding>(ns, "openshell-networkpolicy-guard")
            .await?;
        testkit::ensure!(
            binding.role_ref.kind == "ClusterRole"
                && binding
                    .subjects
                    .as_deref()
                    .is_some_and(|subjects| subjects.len() == 1
                        && subjects[0].kind == "ServiceAccount"
                        && subjects[0].namespace.as_deref() == Some(cluster.namespace())),
            "guard binding does not identify the gateway"
        );
        names.push(SSH);
    }
    for policy in &names {
        register_cleanup(cx, api.clone(), policy).await?;
    }
    for policy in names.into_iter().chain([name]) {
        for change in [
            Mutation::Labels,
            Mutation::Edit,
            Mutation::Delete,
            Mutation::Replace,
        ] {
            exercise(&api, &sandbox, policy, change).await?;
            if policy == name && change == Mutation::Labels {
                check_audit(&cluster, ns, pod, name).await?;
            }
        }
    }
    let sibling = cx.sandbox("sibling").create_ready().await?;
    exercise(&api, &sandbox, WORKLOAD, Mutation::StripThenEdit).await?;
    sibling
        .wait_phase(SandboxPhase::Stopped, Duration::from_secs(90))
        .await?;
    sibling.delete().await?;
    check_egress(&cluster, ns, pod).await?;
    eprintln!("raw workload egress blocked after restart");
    api.delete(name, &DeleteParams::default())
        .await
        .kube_context("delete control before sandbox")?;
    sandbox.delete().await?;
    poll_until(
        "garbage collection",
        Duration::from_secs(30),
        Duration::from_millis(300),
        async || {
            Ok(
                if api
                    .get_opt(name)
                    .await
                    .kube_context("check for leaked policy")?
                    .is_none()
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending(name.into())
                },
            )
        },
    )
    .await?;
    cx.sandbox("after-guard").create_ready().await?;
    testkit::ensure!(
        api.get_opt(name)
            .await
            .kube_context("check control after new create")?
            .is_none(),
        "control policy was resurrected"
    );
    Ok(())
}
