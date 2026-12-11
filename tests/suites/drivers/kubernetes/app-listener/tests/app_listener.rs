// SPDX-License-Identifier: Apache-2.0

//! The supervisor's application listener: a sandbox's exposed services are
//! served over TLS straight from the supervisor Pod that owns the sandbox,
//! without the gateway in the path and without a per-sandbox Service.
//!
//! Each test starts an HTTP/WebSocket application ([`APP`]) in a sandbox,
//! exposes it unnamed and as `web`, and finds the one supervisor Pod whose IP
//! serves it. Requests go from the test host, which is the cluster's node, to
//! that Pod IP with the service's host name in SNI and Host. The NetworkPolicy
//! check needs clients inside the cluster, since k3s admits traffic from a
//! Pod's own node whatever the policies say, so it runs them as Pods.
//!
//! The installer enables the listener on port [`APP_PORT`] with base URL
//! `https://`[`DOMAIN`], serving a wildcard certificate for that domain, and
//! publishes the certificate:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `OPENSHELL_TEST_APP_LISTENER_CA` | A PEM file with the CA that signed the listener's certificate |
//! | `OPENSHELL_TEST_APP_LISTENER_TOPOLOGY` | `dedicated`, or `shared` for a shared supervisor pool with metrics on port [`METRICS_PORT`] |
//!
//! The tmachine `k3s-app-listener` and `k3s-app-listener-push` installers
//! run dedicated supervisors with poll and push configuration delivery, and
//! `k3s-app-listener-shared` a shared supervisor pool with push delivery.
//! The shared supervisor's metrics count every sandbox's services, so the
//! suite runs one test at a time.
//!
//! Ported from `e2e/kubernetes/app-listener`. Its supervisor takeover and
//! gateway outage checks restart the release's Pods, so they belong to the
//! destructive suite.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use app_listener::{APPLICATION_TOKEN, Listener, PRINCIPAL_HEADER, Response, WebSocket};
use k8s_openapi::api::core::v1::{Pod, Service};
use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube_support::kube::api::{DeleteParams, ListParams, LogParams, PostParams};
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi, kube};
use serde_json::{Value, json};
use testkit::{Context, Error, Poll, Result, ResultExt as _, poll_until};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The sandbox's application, which listens on loopback port [`APP_TARGET`].
const APP: &str = include_str!("../fixtures/app.py");
const APP_TARGET: &str = "8080";
/// The listener's port, which the installer configures.
const APP_PORT: u16 = 9443;
/// The listener's base domain, which the installer configures.
const DOMAIN: &str = "services.example.com";
const CA_ENV: &str = "OPENSHELL_TEST_APP_LISTENER_CA";
const TOPOLOGY_ENV: &str = "OPENSHELL_TEST_APP_LISTENER_TOPOLOGY";
/// The shared supervisor's metrics port, which the installer configures.
const METRICS_PORT: u16 = 9090;
/// The container that runs the supervisor, in dedicated and shared Pods.
const SUPERVISOR_CONTAINER: &str = "supervisor";
/// How long a new or changed route may take to be served. The withdrawal
/// test waits for routes up to four times besides its quiet and close
/// periods, which together fit the suite's 420-second `test_timeout` in
/// tests/suites/ci-matrix.yaml.
const ROUTE_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Longer than the 30 seconds a quiet stream could be mistaken for idle.
const QUIET: Duration = Duration::from_secs(35);
/// How long a withdrawn route's stream may stay open.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(40);
/// How long a client Pod may take to start and finish.
const CLIENT_POD_TIMEOUT: Duration = Duration::from_mins(2);
/// The label that tells the NetworkPolicy check's client Pods apart.
const CLIENT_LABEL: &str = "openshell-test/app-listener-client";
/// Metric names the shared supervisor reports its services under.
const REGISTERED_METRIC: &str = "openshell_supervisor_app_listener_services_registered";
const ADVERTISED_METRIC: &str = "openshell_supervisor_app_listener_services_advertised";

/// An exposed application, served by one supervisor Pod.
struct App {
    name: String,
    /// The host label of the unnamed service, such as `default--<sandbox>`.
    label: String,
    owner: Pod,
    listener: Listener,
    /// The application's first answer through the listener.
    first: Value,
}

impl App {
    /// Start the application in sandbox `suffix`, expose it unnamed and as
    /// `web`, and find the supervisor Pod that serves it.
    async fn start(cx: &Context, cluster: &Cluster, suffix: &str) -> Result<Self> {
        let ca = ca()?;
        let builder = cx
            .cli_sandbox(suffix)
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
        let label = service_label(&created)?;
        sandbox.wait_ready().await?;
        cx.cli(["service", "expose", &name, APP_TARGET, "web"])
            .await?
            .success()?;
        let host = named(&label, "web");
        let (owner, first) = owner(cluster, &ca, &host).await?;
        let listener = Listener::new(pod_ip(&owner)?, APP_PORT, &ca)?;
        Ok(Self {
            name,
            label,
            owner,
            listener,
            first,
        })
    }

    fn host(&self, service: &str) -> String {
        named(&self.label, service)
    }

    fn unnamed_host(&self) -> String {
        format!("{}.{DOMAIN}", self.label)
    }

    /// Wait until the service at `host` answers 200, and return the answer.
    async fn wait_served(&self, host: &str) -> Result<Value> {
        poll_until(
            &format!("{host} to be served by {}", pod_name(&self.owner)),
            ROUTE_TIMEOUT,
            POLL_INTERVAL,
            async || match self.listener.get(host).await {
                Ok(response) if response.status == 200 => Ok(Poll::Ready(response.json()?)),
                Ok(response) => Ok(Poll::Pending(format!("{response:?}"))),
                Err(error) => Ok(Poll::Pending(error.to_string())),
            },
        )
        .await
    }

    /// Wait until the listener refuses the service at `host`.
    async fn wait_refused(&self, host: &str) -> Result {
        poll_until(
            &format!("{host} to be refused"),
            ROUTE_TIMEOUT,
            POLL_INTERVAL,
            async || match self.listener.get(host).await {
                Ok(response) if response.status == 200 => {
                    Ok(Poll::Pending(format!("still served: {}", response.body)))
                }
                Ok(_) | Err(_) => Ok(Poll::Ready(())),
            },
        )
        .await
    }

    /// Fail unless `answer` came from the process that first answered.
    fn expect_same_process(&self, answer: &Value) -> Result {
        testkit::ensure!(
            answer["boot"] == self.first["boot"] && answer["pid"] == self.first["pid"],
            "a different application process answered: {answer} after {}",
            self.first
        );
        Ok(())
    }
}

/// Whether the installer runs a shared supervisor pool rather than dedicated
/// supervisors.
fn shared_topology() -> Result<bool> {
    let topology = testkit::required_env(TOPOLOGY_ENV, "the supervisor topology")?;
    match topology.as_str() {
        "shared" => Ok(true),
        "dedicated" => Ok(false),
        other => Err(Error::msg(format!(
            "{TOPOLOGY_ENV} must be shared or dedicated, got {other:?}"
        ))),
    }
}

/// The application CA the installer published.
fn ca() -> Result<Vec<u8>> {
    let path = testkit::required_env(CA_ENV, "the application listener's CA certificate")?;
    std::fs::read(&path).context(format!("read {CA_ENV} {path}"))
}

/// The host label of the sandbox's unnamed service, the first label of the
/// gateway service URL the CLI printed, such as `default--<sandbox>` in
/// `http://default--<sandbox>.openshell.localhost:8080/`.
fn service_label(created: &Value) -> Result<String> {
    let url = created["service_urls"][""]
        .as_str()
        .ok_or_else(|| Error::msg(format!("no unnamed service URL in {created}")))?;
    url.split_once("://")
        .and_then(|(_, rest)| rest.split('.').next())
        .filter(|label| !label.is_empty())
        .map(str::to_string)
        .ok_or_else(|| Error::msg(format!("no host label in service URL {url}")))
}

fn named(label: &str, service: &str) -> String {
    format!("{label}--{service}.{DOMAIN}")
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

/// The running Pods with a supervisor container, dedicated or shared.
async fn supervisor_pods(cluster: &Cluster) -> Result<Vec<Pod>> {
    Ok(cluster
        .api::<Pod>()
        .list(&ListParams::default())
        .await
        .kube_context("list Pods")?
        .items
        .into_iter()
        .filter(|pod| {
            pod.metadata.deletion_timestamp.is_none()
                && pod.status.as_ref().is_some_and(|s| s.pod_ip.is_some())
                && pod.spec.as_ref().is_some_and(|spec| {
                    spec.containers
                        .iter()
                        .any(|container| container.name == SUPERVISOR_CONTAINER)
                })
        })
        .collect())
}

/// The one supervisor Pod whose listener serves `host`, and its answer. Two
/// serving Pods fail at once: only the owner may serve a sandbox.
async fn owner(cluster: &Cluster, ca: &[u8], host: &str) -> Result<(Pod, Value)> {
    poll_until(
        &format!("one supervisor to serve {host}"),
        ROUTE_TIMEOUT,
        POLL_INTERVAL,
        async || {
            let mut serving = Vec::new();
            let mut seen = Vec::new();
            for pod in supervisor_pods(cluster).await? {
                let listener = Listener::new(pod_ip(&pod)?, APP_PORT, ca)?;
                match listener.get(host).await {
                    Ok(response) if response.status == 200 => {
                        let answer = response.json()?;
                        serving.push((pod, answer));
                    }
                    Ok(response) => seen.push(format!("{}: {}", pod_name(&pod), response.status)),
                    Err(error) => seen.push(format!("{}: {error}", pod_name(&pod))),
                }
            }
            match serving.len() {
                0 => Ok(Poll::Pending(format!("no supervisor serves it: {seen:?}"))),
                1 => Ok(Poll::Ready(serving.remove(0))),
                _ => Err(Error::msg(format!(
                    "more than one supervisor serves {host}: {:?}",
                    serving
                        .iter()
                        .map(|(pod, _)| pod_name(pod))
                        .collect::<Vec<_>>()
                ))),
            }
        },
    )
    .await
}

/// The application's request headers in `answer`, by lowercase name.
fn headers(answer: &Value) -> BTreeMap<String, String> {
    answer["headers"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, value)| {
            (
                name.to_ascii_lowercase(),
                value.as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// Both of a sandbox's services are served by the one supervisor Pod that
/// owns it, on that Pod's IP, and the driver creates no Service for them. A
/// shared supervisor exposes its metrics port and reports both services as
/// registered and advertised.
#[testkit::test]
async fn exposed_services_are_served_from_the_owning_supervisor(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let shared = shared_topology()?;
    let cluster = Cluster::from_env().await?;
    let app = App::start(cx, &cluster, "own").await?;

    let unnamed = app.wait_served(&app.unnamed_host()).await?;
    app.expect_same_process(&unnamed)?;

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
        "the listener is reached by Pod IP, but the driver created app Services {app_services:?}"
    );

    if shared {
        let port = metrics_port(&app.owner);
        testkit::ensure!(
            port == Some(METRICS_PORT),
            "the shared supervisor {} should expose metrics on port {METRICS_PORT}, found {port:?}",
            pod_name(&app.owner)
        );
        expect_metrics(app.listener.ip(), METRICS_PORT, 2).await?;
    }
    Ok(())
}

/// The supervisor container's `metrics` port.
fn metrics_port(pod: &Pod) -> Option<u16> {
    pod.spec
        .as_ref()?
        .containers
        .iter()
        .find(|container| container.name == SUPERVISOR_CONTAINER)?
        .ports
        .iter()
        .flatten()
        .find(|port| port.name.as_deref() == Some("metrics"))
        .and_then(|port| u16::try_from(port.container_port).ok())
}

/// Wait until the supervisor's metrics at `ip:port` count `services` as
/// both registered and advertised.
async fn expect_metrics(ip: IpAddr, port: u16, services: u32) -> Result {
    let expected = [
        format!("{REGISTERED_METRIC} {services}"),
        format!("{ADVERTISED_METRIC} {services}"),
    ];
    poll_until(
        &format!("supervisor metrics at {ip}:{port} to count {services} services"),
        Duration::from_mins(1),
        POLL_INTERVAL,
        async || {
            let metrics = match scrape(ip, port).await {
                Ok(metrics) => metrics,
                Err(error) => return Ok(Poll::Pending(error.to_string())),
            };
            let lines: Vec<&str> = metrics.lines().collect();
            if expected.iter().all(|line| lines.contains(&line.as_str())) {
                return Ok(Poll::Ready(()));
            }
            Ok(Poll::Pending(
                lines
                    .into_iter()
                    .filter(|line| line.starts_with("openshell_supervisor_app_listener_"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ))
        },
    )
    .await
}

/// `GET /metrics` over plain HTTP.
async fn scrape(ip: IpAddr, port: u16) -> Result<String> {
    testkit::with_deadline("scrape metrics", app_listener::REQUEST_TIMEOUT, async {
        #[allow(
            clippy::disallowed_methods,
            reason = "standalone test support has no openshell-core dependency and enables TCP_NODELAY below"
        )]
        let mut stream = tokio::net::TcpStream::connect((ip, port)).await?;
        stream.set_nodelay(true)?;
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: metrics\r\nConnection: close\r\n\r\n")
            .await?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        testkit::ensure!(text.starts_with("HTTP/1.1 200"), "metrics answered {text}");
        Ok(text)
    })
    .await
}

/// The listener forwards the public Host, Origin and cookies unchanged,
/// strips the client's credentials and any OpenShell principal header,
/// rejects a Host that differs from the SNI, and refuses a service the
/// sandbox didn't declare. A service exposed with bearer passthrough receives
/// the client's `Authorization` header.
#[testkit::test]
async fn listener_keeps_public_authority_and_strips_credentials(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let app = App::start(cx, &cluster, "hdr").await?;
    let host = app.host("web");

    let seen = headers(&app.listener.get(&host).await?.json()?);
    let origin = format!("https://{host}");
    for (name, expected) in [
        ("host", host.as_str()),
        ("origin", origin.as_str()),
        ("cookie", "app_session=fixture"),
    ] {
        testkit::ensure!(
            seen.get(name).map(String::as_str) == Some(expected),
            "the application should receive {name}: {expected}, got {seen:?}"
        );
    }
    for stripped in ["authorization", &PRINCIPAL_HEADER.to_ascii_lowercase()] {
        testkit::ensure!(
            !seen.contains_key(stripped),
            "the listener forwarded {stripped}: {seen:?}"
        );
    }

    let mismatched = app
        .listener
        .get_as(&host, &format!("different.{DOMAIN}"))
        .await?;
    testkit::ensure!(
        matches!(mismatched.status, 400 | 421),
        "a Host that differs from the SNI should be rejected, got {mismatched:?}"
    );

    let undeclared = app.host("missing");
    if let Ok(Response { status: 200, body }) = app.listener.get(&undeclared).await {
        return Err(Error::msg(format!(
            "the undeclared service {undeclared} was served: {body}"
        )));
    }

    cx.cli([
        "service",
        "expose",
        &app.name,
        APP_TARGET,
        "token",
        "--authorization-mode",
        "bearer-passthrough",
    ])
    .await?
    .success()?;
    let token = app.host("token");
    let passed = app.wait_served(&token).await?;
    let seen = headers(&passed);
    testkit::ensure!(
        seen.get("authorization").map(String::as_str) == Some(APPLICATION_TOKEN),
        "a bearer-passthrough service should receive the client's Authorization, got {seen:?}"
    );
    Ok(())
}

/// A NetworkPolicy that admits one client Pod to the listener port keeps out
/// another Pod: the listener is reached through ordinary cluster networking,
/// so cluster policy applies to it.
#[testkit::test]
async fn network_policy_admits_only_permitted_clients(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let app = App::start(cx, &cluster, "np").await?;
    let ip = app.listener.ip();
    let run = cx.name("np");

    let policy: NetworkPolicy = serde_json::from_value(json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": { "name": run },
        "spec": {
            "podSelector": { "matchLabels": owner_selector(&app.owner)? },
            "policyTypes": ["Ingress"],
            "ingress": [{
                "from": [{ "podSelector": { "matchLabels": { CLIENT_LABEL: format!("{run}-allowed") } } }],
                "ports": [{ "protocol": "TCP", "port": APP_PORT }],
            }],
        },
    }))?;
    let policies = cluster.api::<NetworkPolicy>();
    delete_on_cleanup(cx, policies.clone(), &run);
    policies
        .create(&PostParams::default(), &policy)
        .await
        .kube_context(format!("create NetworkPolicy {run}"))?;

    // The admitted client retries until the policy takes effect, so the
    // refused client runs against an enforced policy.
    let reach = format!(
        "import socket, sys, time\n\
         deadline = time.monotonic() + 60\n\
         while True:\n\
         \ttry:\n\
         \t\tsocket.create_connection(('{ip}', {APP_PORT}), timeout=4).close()\n\
         \t\tprint('reached')\n\
         \t\tsys.exit(0)\n\
         \texcept OSError as error:\n\
         \t\tif time.monotonic() > deadline:\n\
         \t\t\tprint(f'not reached: {{error}}')\n\
         \t\t\tsys.exit(1)\n\
         \t\ttime.sleep(1)\n"
    );
    run_client(cx, &cluster, &format!("{run}-allowed"), &reach)
        .await
        .context("an admitted client Pod should reach the listener")?;

    let refused = format!(
        "import socket, sys\n\
         for _ in range(3):\n\
         \ttry:\n\
         \t\tsocket.create_connection(('{ip}', {APP_PORT}), timeout=4).close()\n\
         \texcept OSError as error:\n\
         \t\tprint(f'refused: {{error}}')\n\
         \t\tcontinue\n\
         \tprint('reached the listener')\n\
         \tsys.exit(1)\n"
    );
    run_client(cx, &cluster, &format!("{run}-denied"), &refused)
        .await
        .context("a client Pod the policy doesn't admit should not reach the listener")
}

/// Labels that select the supervisor Pod that owns the test's sandbox and no
/// other: a dedicated supervisor's sandbox ID, or the shared supervisor's
/// component and release.
fn owner_selector(pod: &Pod) -> Result<BTreeMap<String, String>> {
    let labels = pod.metadata.labels.clone().unwrap_or_default();
    let keys: &[&str] = if labels.contains_key(kube_support::SANDBOX_ID_LABEL) {
        &[kube_support::SANDBOX_ID_LABEL, "openshell.ai/component"]
    } else {
        &["app.kubernetes.io/component", "app.kubernetes.io/instance"]
    };
    keys.iter()
        .map(|key| {
            labels
                .get(*key)
                .map(|value| ((*key).to_string(), value.clone()))
                .ok_or_else(|| {
                    Error::msg(format!(
                        "supervisor Pod {} has no {key} label: {labels:?}",
                        pod_name(pod)
                    ))
                })
        })
        .collect()
}

/// Run `script` with Python in a Pod labelled [`CLIENT_LABEL`]`=name`, and
/// fail unless it exits 0. The Pod is deleted when the test ends.
async fn run_client(cx: &Context, cluster: &Cluster, name: &str, script: &str) -> Result {
    let pod: Pod = serde_json::from_value(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": name, "labels": { CLIENT_LABEL: name } },
        "spec": {
            "restartPolicy": "Never",
            "containers": [{
                "name": "client",
                "image": testkit::python_image(),
                "imagePullPolicy": "Never",
                "command": ["python3", "-c", script],
            }],
        },
    }))?;
    let pods = cluster.api::<Pod>();
    delete_on_cleanup(cx, pods.clone(), name);
    pods.create(&PostParams::default(), &pod)
        .await
        .kube_context(format!("create client Pod {name}"))?;
    let phase = poll_until(
        &format!("client Pod {name} to finish"),
        CLIENT_POD_TIMEOUT,
        POLL_INTERVAL,
        async || {
            let pod = pods
                .get(name)
                .await
                .kube_context(format!("get Pod {name}"))?;
            let phase = pod
                .status
                .and_then(|status| status.phase)
                .unwrap_or_default();
            Ok(match phase.as_str() {
                "Succeeded" | "Failed" => Poll::Ready(phase),
                _ => Poll::Pending(phase),
            })
        },
    )
    .await?;
    let logs = pods
        .logs(name, &LogParams::default())
        .await
        .kube_context(format!("read the logs of Pod {name}"))?;
    testkit::ensure!(phase == "Succeeded", "client Pod {name} {phase}:\n{logs}");
    Ok(())
}

/// Delete `name` through `api` when the test ends, if it exists.
fn delete_on_cleanup<K>(cx: &Context, api: kube::Api<K>, name: &str)
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug + Send + Sync + 'static,
{
    let owned = name.to_string();
    cx.on_cleanup(format!("delete {name}"), async move || {
        match api.delete(&owned, &DeleteParams::default()).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(status)) if status.code == 404 => Ok(()),
            Err(error) => Err(error).kube_context(format!("delete {owned}")),
        }
    });
}

/// Withdrawing a service closes its open streams, even quiet ones, while a
/// stream to the sandbox's other service carries on. Exposing the service
/// again serves it from the same application process.
#[testkit::test]
async fn withdrawing_a_service_closes_only_its_streams(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let app = App::start(cx, &cluster, "wd").await?;
    let host = app.host("web");
    app.wait_served(&app.unnamed_host()).await?;

    let mut affected = app.listener.websocket(&host).await?;
    let mut unaffected = app.listener.websocket(&app.unnamed_host()).await?;
    echo_both(&mut affected, &mut unaffected).await?;
    tokio::time::sleep(QUIET).await;
    echo_both(&mut affected, &mut unaffected)
        .await
        .context(format!("quiet streams should stay open for {QUIET:?}"))?;

    cx.cli(["service", "delete", &app.name, "web"])
        .await?
        .success()?;
    affected
        .expect_closed(CLOSE_TIMEOUT)
        .await
        .context("withdrawing web should close its stream")?;
    unaffected
        .echo()
        .await
        .context("the unnamed service's stream should survive withdrawing web")?;
    app.wait_refused(&host).await?;

    cx.cli(["service", "expose", &app.name, APP_TARGET, "web"])
        .await?
        .success()?;
    let again = app.wait_served(&host).await?;
    app.expect_same_process(&again)
}

async fn echo_both(first: &mut WebSocket, second: &mut WebSocket) -> Result {
    first.echo().await?;
    second.echo().await
}
