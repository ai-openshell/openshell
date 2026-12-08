// SPDX-License-Identifier: Apache-2.0

//! Sandboxes supervised by one shared supervisor process
//! (`supervisor_topology = "gateway"` with one pool member).
//!
//! Each sandbox instance injects only its own provider credential and
//! enforces only its own policy. The shared runtime listener demands the
//! pinned TLS identity of a live instance route and refuses a stale or
//! unknown one, and stopping or restarting one sandbox leaves the others,
//! and the supervisor, running.
//!
//! Ported from `e2e/rust/tests/kubernetes_shared_supervisor.rs`, which ran
//! both checks in one test.

use std::hash::{BuildHasher as _, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use host_server_support::{HttpRecorder, Request as Received, TEST_HOST};
use kube_support::k8s_openapi::api::core::v1::Pod;
use kube_support::kube::Api;
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _};
use sandbox_clients_support::{Request, http};
use shared_supervisor_support::{
    expect_host_reachable, generation, members, policy, start_host, supervisor_pods,
};
use testkit::policy::{self as sandbox_policy, Access, Endpoint as _};
use testkit::sdk::raw::proto;
use testkit::{
    Context, Credential, Error, PYTHON_BINARIES, Poll, Profile, Result, Sandbox, poll_until,
    with_deadline,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

fn main() -> std::process::ExitCode {
    testkit::main()
}

const TOKEN_ENV: &str = "E2E_SHARED_SUPERVISOR_TOKEN";
/// The shared supervisor's routed runtime listener.
const RUNTIME_PORT: u16 = 5500;
/// Bound on the shared supervisor answering a routed connection: its own
/// handshake deadline is 5 s.
const PROBE_DEADLINE: Duration = Duration::from_secs(10);
/// How long a restarted sandbox may take to be supervised again.
const RESUPERVISE_TIMEOUT: Duration = Duration::from_mins(2);
/// A fatal TLS `handshake_failure` alert: a peer without the pinned identity.
const TLS_HANDSHAKE_FAILURE: &[u8] = b"\x15\x03\x03\x00\x02\x02\x28";
const TLS_HANDSHAKE_RECORD: u8 = 0x16;
/// Pods of dedicated supervisors, which the gateway topology never creates.
const DEDICATED_SUPERVISOR: &str = "openshell.ai/boundary-role=supervisor";

/// Two sandboxes on the one shared supervisor, each with a provider whose
/// credential binds only to its own endpoint, inject only their own
/// credential and enforce only their own policy, including the endpoint
/// their provider contributes. Stopping one leaves the other supervised.
#[testkit::test]
async fn concurrent_instances_keep_their_own_credentials_and_policy(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let alpha_endpoint = HttpRecorder::start("alpha").await?;
    let beta_endpoint = HttpRecorder::start("beta").await?;
    let plain_endpoint = HttpRecorder::start("plain").await?;
    let alpha_secret = format!("alpha-{}", cx.run_id());
    let beta_secret = format!("beta-{}", cx.run_id());
    let alpha_provider = install_provider(cx, "pa", alpha_endpoint.port, &alpha_secret).await?;
    let beta_provider = install_provider(cx, "pb", beta_endpoint.port, &beta_secret).await?;
    let supervisor = Supervisor::current(&cluster).await?;

    // Only alpha's own policy allows the plain endpoint.
    let mut alpha_policy = sandbox_policy::base();
    host_server_support::allow_host(&mut alpha_policy, "plain", plain_endpoint.port)
        .rest(Access::Full);
    let (alpha, beta) = tokio::join!(
        keep_running(cx, "a", alpha_policy, &alpha_provider),
        keep_running(cx, "b", sandbox_policy::base(), &beta_provider),
    );
    let (alpha, beta) = (alpha?, beta?);

    let alpha_route = generation(&cluster, alpha.name()).await?.route;
    let beta_route = generation(&cluster, beta.name()).await?.route;
    testkit::ensure!(
        alpha_route != beta_route,
        "both sandboxes share the instance route {alpha_route}"
    );
    expect_no_dedicated_supervisors(&cluster).await?;
    supervisor.expect_unchanged(&cluster).await?;

    let alpha_token = alpha.env_var(TOKEN_ENV).await?;
    let beta_token = beta.env_var(TOKEN_ENV).await?;
    expect_reached(&alpha, alpha_endpoint.port, Some(&alpha_token)).await?;
    expect_reached(&beta, beta_endpoint.port, Some(&beta_token)).await?;
    expect_denied(&alpha, beta_endpoint.port, Some(&alpha_token)).await?;
    expect_denied(&beta, alpha_endpoint.port, Some(&beta_token)).await?;
    expect_reached(&alpha, plain_endpoint.port, None).await?;
    expect_denied(&beta, plain_endpoint.port, None).await?;
    expect_authorizations(&alpha_endpoint, &[Some(format!("Bearer {alpha_secret}"))])?;
    expect_authorizations(&beta_endpoint, &[Some(format!("Bearer {beta_secret}"))])?;
    expect_authorizations(&plain_endpoint, &[None])?;

    alpha.stop().await?;
    expect_reached(&beta, beta_endpoint.port, Some(&beta_token)).await?;
    expect_authorizations(
        &beta_endpoint,
        &[
            Some(format!("Bearer {beta_secret}")),
            Some(format!("Bearer {beta_secret}")),
        ],
    )?;
    supervisor.expect_unchanged(&cluster).await
}

/// A peer naming a live instance route must present that instance's pinned
/// TLS identity, and failing to does not displace the instance. Once a
/// sandbox stops, its route is refused before any handshake, as is a route
/// that never existed. Starting the sandbox again registers a fresh route on
/// the same supervisor process and leaves the replaced one refused.
#[testkit::test]
async fn instance_routes_are_refused_once_their_sandbox_stops(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let host = start_host().await?;
    let supervisor = Supervisor::current(&cluster).await?;
    let (stopped, live) = tokio::join!(
        keep_running(cx, "s", policy(host.port), ""),
        keep_running(cx, "l", policy(host.port), ""),
    );
    let (stopped, live) = (stopped?, live?);
    let stale_route = generation(&cluster, stopped.name()).await?.route;
    let live_route = generation(&cluster, live.name()).await?.route;

    stopped.stop().await?;
    expect_host_reachable(&live, host.port).await?;
    for _ in 0..3 {
        expect_challenged(&cluster, &live_route).await?;
    }
    expect_refused(&cluster, &stale_route, "a stopped sandbox's route").await?;
    let unknown = format!(
        "rt-{:016x}{:016x}",
        RandomState::new().hash_one(cx.run_id()),
        RandomState::new().hash_one(cx.run_id())
    );
    expect_refused(&cluster, &unknown, "an unknown route").await?;
    expect_challenged(&cluster, &live_route).await?;
    expect_host_reachable(&live, host.port).await?;

    stopped.start().await?;
    let restarted_route = generation(&cluster, stopped.name()).await?.route;
    testkit::ensure!(
        restarted_route != stale_route,
        "the restarted sandbox kept its instance route {stale_route}"
    );
    poll_until(
        &format!("{} to be supervised again", stopped.name()),
        RESUPERVISE_TIMEOUT,
        Duration::from_secs(2),
        async || {
            Ok(match expect_host_reachable(&stopped, host.port).await {
                Ok(()) => Poll::Ready(()),
                Err(error) => Poll::Pending(error.to_string()),
            })
        },
    )
    .await?;
    expect_host_reachable(&live, host.port).await?;
    expect_refused(&cluster, &stale_route, "the replaced route").await?;
    expect_challenged(&cluster, &restarted_route).await?;

    supervisor.expect_unchanged(&cluster).await?;
    expect_no_dedicated_supervisors(&cluster).await
}

/// Import a profile whose bearer credential binds only to `port` on the test
/// host, and create a provider of it holding `secret`. An attached provider
/// also contributes that endpoint to the sandbox's policy.
async fn install_provider(cx: &Context, suffix: &str, port: u16, secret: &str) -> Result<String> {
    let name = cx.name(suffix);
    let profile = Profile::new(&name)
        .display_name("E2E Shared Supervisor")
        .credential(
            Credential::new("token")
                .env_var(TOKEN_ENV)
                .required()
                .auth_style("bearer")
                .header_name("authorization"),
        )
        .endpoint(TEST_HOST, port, |endpoint| {
            endpoint.rest(Access::Full);
        })
        .binaries(PYTHON_BINARIES.iter().copied())
        .to_yaml()?;
    cx.install_provider(&name, &profile, &[(TOKEN_ENV, secret)])
        .await?;
    Ok(name)
}

/// A sandbox whose main process keeps running, under `policy`, with
/// `provider` attached unless it is empty.
async fn keep_running(
    cx: &Context,
    suffix: &str,
    policy: proto::SandboxPolicy,
    provider: &str,
) -> Result<Sandbox> {
    let mut builder = cx
        .python_sandbox(suffix, policy)
        .command(["sleep", "infinity"]);
    if !provider.is_empty() {
        builder = builder.providers([provider]);
    }
    builder.create_ready().await
}

/// A GET from `sandbox` to the endpoint on `port`, carrying `token` as a
/// bearer credential when given.
async fn call(
    sandbox: &Sandbox,
    port: u16,
    token: Option<&str>,
) -> Result<sandbox_clients_support::Http> {
    let mut request = Request::get("/credential");
    if let Some(token) = token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    http(sandbox, TEST_HOST, port, &request).await
}

async fn expect_reached(sandbox: &Sandbox, port: u16, token: Option<&str>) -> Result {
    let reply = call(sandbox, port, token).await?;
    testkit::ensure!(
        reply.status() == Some(200),
        "{} could not reach the endpoint on port {port}: {reply:?}",
        sandbox.name()
    );
    Ok(())
}

/// The sandbox's policy refused the call. The endpoints' own request
/// records show it never arrived.
async fn expect_denied(sandbox: &Sandbox, port: u16, token: Option<&str>) -> Result {
    let reply = call(sandbox, port, token).await?;
    testkit::ensure!(
        reply.status() != Some(200),
        "{} reached the endpoint on port {port}, which its policy does not allow: {reply:?}",
        sandbox.name()
    );
    Ok(())
}

/// `endpoint` received exactly these `Authorization` headers, in order.
fn expect_authorizations(endpoint: &HttpRecorder, expected: &[Option<String>]) -> Result {
    let received: Vec<Option<String>> = endpoint
        .requests()
        .iter()
        .map(|request: &Received| request.header("authorization"))
        .collect();
    testkit::ensure!(
        received == expected,
        "the endpoint on port {} received Authorization headers {received:?}; expected {expected:?}",
        endpoint.port
    );
    Ok(())
}

async fn expect_no_dedicated_supervisors(cluster: &Cluster) -> Result {
    let pods = Api::<Pod>::all(cluster.client().clone())
        .list(&ListParams::default().labels(DEDICATED_SUPERVISOR))
        .await
        .kube_context("list dedicated supervisor Pods")?;
    let names: Vec<_> = pods
        .items
        .iter()
        .filter_map(|pod| pod.metadata.name.clone())
        .collect();
    testkit::ensure!(
        names.is_empty(),
        "dedicated supervisor Pods exist under the gateway topology: {names:?}"
    );
    Ok(())
}

/// The one shared supervisor Pod, by UID, and its containers' restarts.
#[derive(Debug, PartialEq, Eq)]
struct Supervisor {
    name: String,
    uid: String,
    restarts: i32,
}

impl Supervisor {
    async fn current(cluster: &Cluster) -> Result<Self> {
        let running = members(cluster).await?.running;
        let [(name, uid)] = <[(String, String); 1]>::try_from(
            running.into_iter().collect::<Vec<_>>(),
        )
        .map_err(|running| {
            Error::msg(format!(
                "expected exactly one running shared supervisor Pod: {running:?}"
            ))
        })?;
        let pod = cluster.get_in::<Pod>(cluster.namespace(), &name).await?;
        let restarts = pod
            .status
            .and_then(|status| status.container_statuses)
            .into_iter()
            .flatten()
            .map(|status| status.restart_count)
            .sum();
        Ok(Self {
            name,
            uid,
            restarts,
        })
    }

    async fn expect_unchanged(&self, cluster: &Cluster) -> Result {
        let now = Self::current(cluster).await?;
        testkit::ensure!(
            &now == self,
            "the shared supervisor must keep running throughout: it was {self:?} and is {now:?}"
        );
        Ok(())
    }
}

/// What the shared supervisor did with a connection that named a route.
#[derive(Debug, PartialEq, Eq)]
enum RouteAnswer {
    /// Closed or reset the connection before sending anything.
    Refused,
    /// Started the TLS handshake for the route's pinned identity; the first
    /// bytes it sent.
    Challenged(Vec<u8>),
}

/// A live route starts the instance's pinned TLS handshake, then closes the
/// connection when the peer fails it.
async fn expect_challenged(cluster: &Cluster, route: &str) -> Result {
    match probe(cluster, route, TLS_HANDSHAKE_FAILURE).await? {
        RouteAnswer::Challenged(answer) => {
            testkit::ensure!(
                answer.first() == Some(&TLS_HANDSHAKE_RECORD),
                "live route {route} answered {answer:?}, not the start of a TLS handshake"
            );
            Ok(())
        }
        RouteAnswer::Refused => Err(Error::msg(format!(
            "live route {route} was refused; it should demand the instance's pinned TLS identity"
        ))),
    }
}

async fn expect_refused(cluster: &Cluster, route: &str, what: &str) -> Result {
    let answer = probe(cluster, route, &[]).await?;
    testkit::ensure!(
        answer == RouteAnswer::Refused,
        "{what} {route} reached a sandbox instance: {answer:?}"
    );
    Ok(())
}

/// The shared supervisor Pod's runtime listener. Tests run on the cluster's
/// node, and traffic from a Pod's own node passes its NetworkPolicy, which
/// otherwise admits only workload Pods.
async fn runtime_listener(cluster: &Cluster) -> Result<SocketAddr> {
    let [name] = <[String; 1]>::try_from(supervisor_pods(cluster).await?)
        .map_err(|pods| Error::msg(format!("expected one shared supervisor Pod: {pods:?}")))?;
    let pod = cluster.get_in::<Pod>(cluster.namespace(), &name).await?;
    let ip = pod
        .status
        .and_then(|status| status.pod_ip)
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .ok_or_else(|| Error::msg(format!("shared supervisor Pod {name} has no IP")))?;
    Ok(SocketAddr::new(ip, RUNTIME_PORT))
}

/// Name `route` in a routing preface on a new connection to the shared
/// supervisor's runtime listener and report how it answered. A challenged
/// connection is then sent `reply` in place of the pinned TLS identity and
/// must be closed. Silence fails the test: a listener that hangs has not
/// rejected anything.
async fn probe(cluster: &Cluster, route: &str, reply: &[u8]) -> Result<RouteAnswer> {
    let listener = runtime_listener(cluster).await?;
    let mut stream = with_deadline(
        &format!("a connection to the runtime listener at {listener}"),
        PROBE_DEADLINE,
        async {
            #[allow(
                clippy::disallowed_methods,
                reason = "standalone test suite has no openshell-core dependency and enables TCP_NODELAY below"
            )]
            TcpStream::connect(listener).await.map_err(|error| {
                Error::msg(format!(
                    "connect to the runtime listener at {listener}: {error}"
                ))
            })
        },
    )
    .await?;
    let _ = stream.set_nodelay(true);

    let mut preface = b"OSRP\x01".to_vec();
    preface.push(
        u8::try_from(route.len())
            .map_err(|_| Error::msg(format!("route {route} is too long for a preface")))?,
    );
    preface.extend_from_slice(route.as_bytes());
    stream
        .write_all(&preface)
        .await
        .map_err(|error| Error::msg(format!("send the preface for {route}: {error}")))?;
    let mut answer = vec![0_u8; 5];
    let read = with_deadline(
        &format!("an answer to route {route}"),
        PROBE_DEADLINE,
        async {
            stream
                .read(&mut answer)
                .await
                .or_else(|error| if is_closed(&error) { Ok(0) } else { Err(error) })
                .map_err(|error| Error::msg(format!("read the answer to route {route}: {error}")))
        },
    )
    .await?;
    let result = if read == 0 {
        RouteAnswer::Refused
    } else {
        answer.truncate(read);
        if let Err(error) = stream.write_all(reply).await {
            testkit::ensure!(is_closed(&error), "answer route {route}: {error}");
        }
        let mut rest = Vec::new();
        with_deadline(
            &format!("route {route} to close without its pinned TLS identity"),
            PROBE_DEADLINE,
            async {
                match stream.read_to_end(&mut rest).await {
                    Ok(_) => Ok(()),
                    Err(error) if is_closed(&error) => Ok(()),
                    Err(error) => Err(Error::msg(format!(
                        "wait for route {route} to close: {error}"
                    ))),
                }
            },
        )
        .await?;
        RouteAnswer::Challenged(answer)
    };
    Ok(result)
}

/// A connection closed or reset by the peer.
fn is_closed(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
    )
}
