// SPDX-License-Identifier: Apache-2.0

//! An application listener that is explicitly disabled, with its port, base
//! URL and TLS Secret still configured, leaves nothing of the listener on the
//! supervisors: no app port, TLS mount or listener setting, no app Service,
//! and nothing listening on its port. Exposed services stay reachable through
//! the gateway.
//!
//! The tmachine `k3s-app-listener-disabled` (dedicated supervisors) and
//! `k3s-app-listener-disabled-shared` (a shared supervisor pool) installers
//! configure the listener as the `app-listener` suite does, then disable it
//! and enable gateway service routing. They publish:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `OPENSHELL_TEST_APP_LISTENER_TOPOLOGY` | `dedicated` or `shared` |
//!
//! Ported from the disabled-listener pass of `e2e/kubernetes/app-listener`.

use std::net::IpAddr;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Container, Pod, Service};
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _, SANDBOX_ID_LABEL, k8s_openapi};
use serde_json::Value;
use testkit::{Context, Error, Poll, Result, ResultExt as _, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The `app-listener` suite's application: HTTP on loopback port 8080,
/// answering JSON with a per-start `boot` ID.
const APP: &str = include_str!("../../app-listener/fixtures/app.py");
const APP_TARGET: &str = "8080";
/// The port the installer keeps configured for the disabled listener.
const APP_PORT: u16 = 9443;
const TOPOLOGY_ENV: &str = "OPENSHELL_TEST_APP_LISTENER_TOPOLOGY";
const SUPERVISOR_CONTAINER: &str = "supervisor";
/// Bound on the gateway serving the application, and on the supervisor Pods
/// running. With sandbox startup, both fit the suite's 300-second
/// `test_timeout` in tests/suites/ci-matrix.yaml with time to report.
const TIMEOUT: Duration = Duration::from_secs(90);
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// With the listener disabled, the gateway serves a sandbox's exposed service
/// from the running application, and the supervisors render no listener and
/// refuse connections on its port.
#[testkit::test]
async fn disabled_listener_leaves_gateway_routing_only(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let topology = testkit::required_env(TOPOLOGY_ENV, "the supervisor topology")?;
    let cluster = Cluster::from_env().await?;

    let builder = cx
        .cli_sandbox("off")
        .image(testkit::python_image())
        .args(["--expose", APP_TARGET, "--output", "json", "--detach"])
        .command(["python3", "-c", APP]);
    let name = builder.name().to_string();
    let created: Value = builder
        .run()
        .await?
        .success()
        .context(format!("create sandbox {name}"))?
        .json()?;
    let sandbox = cx.adopt(&name).await?;
    let service_url = created["service_urls"][""]
        .as_str()
        .ok_or_else(|| Error::msg(format!("no unnamed service URL in {created}")))?
        .to_string();
    sandbox.wait_ready().await?;

    let answer = poll_until(
        &format!("the gateway to serve {service_url}"),
        TIMEOUT,
        POLL_INTERVAL,
        async || {
            let response = match cx.service_get(&service_url, &[]).await {
                Ok(response) => response,
                Err(error) => return Ok(Poll::Pending(error.to_string())),
            };
            if response.status != 200 {
                return Ok(Poll::Pending(format!(
                    "status {} with body {:?}",
                    response.status, response.body
                )));
            }
            let answer: Value = serde_json::from_str(&response.body)
                .context(format!("parse the application's answer {}", response.body))?;
            Ok(Poll::Ready(answer))
        },
    )
    .await?;
    testkit::ensure!(
        answer["boot"].as_str().is_some_and(|boot| !boot.is_empty()),
        "the gateway answered for {service_url}, but not from the application: {answer}"
    );

    let selector = match topology.as_str() {
        "dedicated" => {
            let object = cluster.sandbox_object(&name).await?;
            let id = kube_support::sandbox_id(&object)?;
            format!("{SANDBOX_ID_LABEL}={id},openshell.ai/component=supervisor")
        }
        "shared" => format!(
            "app.kubernetes.io/component=supervisor,app.kubernetes.io/instance={}",
            cluster.release()
        ),
        other => {
            return Err(Error::msg(format!(
                "{TOPOLOGY_ENV} must be dedicated or shared, got {other:?}"
            )));
        }
    };
    let supervisors = running_pods(&cluster, &selector).await?;
    for pod in &supervisors {
        expect_no_listener(pod).await?;
    }

    let services = cluster
        .api::<Service>()
        .list(&ListParams::default())
        .await
        .kube_context("list Services")?;
    let app_services: Vec<_> = services
        .items
        .iter()
        .filter(|service| {
            service
                .metadata
                .name
                .as_deref()
                .is_some_and(|name| name.starts_with("os-app-"))
                || service
                    .metadata
                    .labels
                    .as_ref()
                    .and_then(|labels| labels.get("openshell.ai/component"))
                    .is_some_and(|component| component == "app-service")
        })
        .filter_map(|service| service.metadata.name.clone())
        .collect();
    testkit::ensure!(
        app_services.is_empty(),
        "the disabled listener left app Services {app_services:?}"
    );
    Ok(())
}

/// The Pods matching `selector` once at least one runs and every match has
/// an IP.
async fn running_pods(cluster: &Cluster, selector: &str) -> Result<Vec<Pod>> {
    poll_until(
        &format!("supervisor Pods {selector} to run"),
        TIMEOUT,
        POLL_INTERVAL,
        async || {
            let pods: Vec<Pod> = cluster
                .api::<Pod>()
                .list(&ListParams::default().labels(selector))
                .await
                .kube_context(format!("list Pods {selector}"))?
                .items
                .into_iter()
                .filter(|pod| pod.metadata.deletion_timestamp.is_none())
                .collect();
            let ready = !pods.is_empty() && pods.iter().all(|pod| pod_ip(pod).is_ok());
            Ok(if ready {
                Poll::Ready(pods)
            } else {
                Poll::Pending(format!("{} Pods, not all with an IP", pods.len()))
            })
        },
    )
    .await
}

fn pod_name(pod: &Pod) -> &str {
    pod.metadata.name.as_deref().unwrap_or_default()
}

fn pod_ip(pod: &Pod) -> Result<IpAddr> {
    let ip = pod
        .status
        .as_ref()
        .and_then(|status| status.pod_ip.as_deref())
        .ok_or_else(|| Error::msg(format!("Pod {} has no IP", pod_name(pod))))?;
    ip.parse()
        .map_err(|_| Error::msg(format!("Pod {} has IP {ip:?}", pod_name(pod))))
}

/// Fail if supervisor Pod `pod` renders any part of the listener or accepts a
/// connection on its port.
async fn expect_no_listener(pod: &Pod) -> Result {
    let name = pod_name(pod);
    let spec = pod
        .spec
        .as_ref()
        .ok_or_else(|| Error::msg(format!("Pod {name} has no spec")))?;
    let supervisor: &Container = spec
        .containers
        .iter()
        .find(|container| container.name == SUPERVISOR_CONTAINER)
        .ok_or_else(|| Error::msg(format!("Pod {name} has no supervisor container")))?;
    let ports: Vec<_> = supervisor.ports.iter().flatten().collect();
    testkit::ensure!(
        !ports.iter().any(|port| port.name.as_deref() == Some("app")
            || port.container_port == i32::from(APP_PORT)),
        "the supervisor of {name} has an app port: {ports:?}"
    );
    let mounts: Vec<_> = supervisor.volume_mounts.iter().flatten().collect();
    testkit::ensure!(
        !mounts.iter().any(|mount| mount.name == "app-tls"),
        "the supervisor of {name} mounts app TLS: {mounts:?}"
    );
    testkit::ensure!(
        !spec
            .volumes
            .iter()
            .flatten()
            .any(|volume| volume.name == "app-tls"),
        "Pod {name} has an app TLS volume"
    );
    let enabled = supervisor.env.iter().flatten().find(|var| {
        var.name == "OPENSHELL_APP_LISTENER_ENABLED" && var.value.as_deref() == Some("true")
    });
    testkit::ensure!(
        enabled.is_none(),
        "the supervisor of {name} enables the app listener"
    );

    let ip = pod_ip(pod)?;
    #[allow(
        clippy::disallowed_methods,
        reason = "a refused connection is the expected result, so Nagle doesn't matter"
    )]
    let connected = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect((ip, APP_PORT)),
    )
    .await;
    match connected {
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => Ok(()),
        Ok(Ok(_)) => Err(Error::msg(format!(
            "the supervisor of {name} accepted a connection on {ip}:{APP_PORT}"
        ))),
        Ok(Err(error)) => Err(Error::msg(format!(
            "connecting to {name} at {ip}:{APP_PORT} should be refused, got {error}"
        ))),
        Err(_) => Err(Error::msg(format!(
            "connecting to {name} at {ip}:{APP_PORT} should be refused at once, but timed out"
        ))),
    }
}
