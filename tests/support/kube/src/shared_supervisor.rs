// SPDX-License-Identifier: Apache-2.0

//! The shared supervisor pool (`supervisor_topology = "gateway"`): the
//! release's supervisor and gateway Pods, which pool member supervises a
//! sandbox, and a sandbox workload whose main process counts in memory.
//!
//! [`kill_abruptly`] SIGKILLs a supervisor container through the executable
//! the environment publishes in `OPENSHELL_TEST_KILL_CONTAINER`, which takes
//! a container ID. A graceful stop would let the supervisor announce that it
//! is leaving, so a missing variable fails the test.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use host_server_support::{TEST_HOST, allow_host};
use k8s_openapi::api::core::v1::Pod;
use kube::api::{DeleteParams, ListParams, LogParams};
use testkit::policy::{Access, Endpoint as _};
use testkit::sdk::raw::proto;
use testkit::{Error, Poll, Result, Sandbox, poll_until, with_deadline};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use crate::{Cluster, KubeResultExt as _};

pub const KILL_CONTAINER_ENV: &str = "OPENSHELL_TEST_KILL_CONTAINER";
pub const SUPERVISOR_COMPONENT: &str = "app.kubernetes.io/component=supervisor";
const INSTANCE_ROUTE_ANNOTATION: &str = "openshell.ai/sandbox-runtime-supervisor-session";
const GENERATION_ANNOTATION: &str = "openshell.ai/sandbox-runtime-generation";
const WORKLOAD_SELECTOR: &str = "openshell.ai/boundary-role=workload";
/// The workload's main process: it records its PID once and a counter that
/// lives only in its memory every second. A restarted process would start
/// counting from one again.
pub const COUNTER_MAIN: &str = "echo $$ > /tmp/ha-main.pid; i=0; while true; do i=$((i+1)); echo $i > /tmp/ha-counter; sleep 1; done";
/// Gateway Pods of the release: the chart's selector labels name the gateway
/// `openshell`, while the supervisor and certgen Pods carry their own names.
pub const GATEWAY_SELECTOR: &str = "app.kubernetes.io/name=openshell";
pub const GATEWAY_CONTAINER: &str = "openshell-gateway";
pub const SUPERVISOR_CONTAINER: &str = "supervisor";
/// What the gateway logs when it moves an instance to another member.
pub const TAKEOVER: &str = "taking over a shared sandbox instance from a failed supervisor";
/// Supervisor lines that change which member supervises a route; each names
/// the route in its text after the phrase. They must match the messages in
/// `crates/openshell-supervisor/src/shared_host.rs`.
const ADMITTED: &str = "admitted assigned sandbox instance";
const RELEASES: [&str; 3] = [
    "removing withdrawn sandbox instance",
    "relinquishing a sandbox instance owned by another pool member",
    "relinquishing a sandbox instance for its later ownership term",
];
/// What a supervisor logs when the gateway accepts its stream, and when any
/// stream ends; the later of the two says whether it is attached now.
const ATTACHED: &str = "gateway accepted the supervisor host";
const DETACHED: &str = "gateway assignment stream lost";
/// Bound on a supervisor attaching to the gateway. A Pod is TCP-ready before
/// it can authenticate: on a fresh install the gateway writes the supervisor
/// token into the chart's initially empty Secret, and the kubelet projects
/// the update into the Pod only after its sync period (about 90 s observed).
pub const ATTACH_TIMEOUT: Duration = Duration::from_mins(3);
/// After a member attaches, the gateway writes its membership record within
/// two bounded refresh rounds (2 x 500 ms); placement reads that record.
const MEMBERSHIP_RECORD_BOUND: Duration = Duration::from_secs(2);
/// Bound on one exec probe of a sandbox, so a hung CLI cannot stall a test.
pub const EXEC_PROBE_TIMEOUT: Duration = Duration::from_secs(20);
/// Bound on one policy-mediated network probe from a sandbox.
pub const NETWORK_PROBE_TIMEOUT: Duration = Duration::from_secs(40);
/// Bound on reading one Pod's logs.
const LOGS_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound on the environment's kill executable.
const KILL_TIMEOUT: Duration = Duration::from_mins(1);

/// SIGKILL the supervisor container of `pod`, so it cannot announce that it
/// is leaving, then force-delete the Pod so its member does not come back in
/// place. Returns how the container was killed.
pub async fn kill_abruptly(cluster: &Cluster, pod: &str) -> Result<String> {
    let hook = testkit::required_env(
        KILL_CONTAINER_ENV,
        "an executable that SIGKILLs a container by ID through the node's runtime",
    )?;
    let described = cluster.get_in::<Pod>(cluster.namespace(), pod).await?;
    let container = described
        .status
        .as_ref()
        .and_then(|status| status.container_statuses.as_ref())
        .into_iter()
        .flatten()
        .find(|status| status.name == SUPERVISOR_CONTAINER)
        .and_then(|status| status.container_id.as_deref())
        .and_then(|id| id.split_once("://").map(|(_, id)| id.to_string()))
        .ok_or_else(|| {
            Error::msg(format!(
                "{pod} has no running {SUPERVISOR_CONTAINER} container"
            ))
        })?;
    let what = format!("{hook} {container} for supervisor {pod}");
    let output = with_deadline(&what, KILL_TIMEOUT, async {
        tokio::process::Command::new(&hook)
            .arg(&container)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|error| Error::msg(format!("run {what}: {error}")))
    })
    .await?;
    testkit::ensure!(
        output.status.success(),
        "could not hard-kill supervisor {pod}; a graceful stop proves nothing: {what} exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    cluster
        .api::<Pod>()
        .delete(pod, &DeleteParams::default().grace_period(0))
        .await
        .kube_context(format!("force-delete supervisor Pod {pod}"))?;
    Ok(format!("SIGKILL of container {container} by {hook}"))
}

/// Identity of a sandbox's running generation as Kubernetes records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generation {
    pub route: String,
    pub runtime: String,
    pub workload_pod_uid: String,
}

pub async fn generation(cluster: &Cluster, name: &str) -> Result<Generation> {
    let resource = cluster.sandbox_object(name).await?;
    let annotations = resource.metadata.annotations.clone().unwrap_or_default();
    let namespace = resource
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| Error::msg(format!("Sandbox object for {name} has no namespace")))?;
    let resource_name = resource.metadata.name.as_deref();
    let resource_uid = resource.metadata.uid.as_deref();
    let pods = cluster
        .api_in::<Pod>(namespace)
        .list(&ListParams::default().labels(WORKLOAD_SELECTOR))
        .await
        .kube_context(format!("list workload Pods in {namespace}"))?;
    let workload = pods
        .items
        .iter()
        .find(|pod| {
            pod.metadata.name.as_deref() == resource_name
                || pod
                    .metadata
                    .owner_references
                    .iter()
                    .flatten()
                    .any(|owner| Some(owner.uid.as_str()) == resource_uid)
        })
        .ok_or_else(|| Error::msg(format!("no workload Pod for {name} in {namespace}")))?;
    let annotation = |key: &str, missing: &str| {
        annotations
            .get(key)
            .cloned()
            .ok_or_else(|| Error::msg(format!("{name} {missing}: {annotations:?}")))
    };
    Ok(Generation {
        route: annotation(INSTANCE_ROUTE_ANNOTATION, "is not on the shared supervisor")?,
        runtime: annotation(GENERATION_ANNOTATION, "has no runtime generation")?,
        workload_pod_uid: workload
            .metadata
            .uid
            .clone()
            .ok_or_else(|| Error::msg(format!("workload Pod for {name} has no UID")))?,
    })
}

/// The release's shared supervisor Pods.
pub async fn supervisor_pod_items(cluster: &Cluster) -> Result<Vec<Pod>> {
    Ok(cluster
        .api::<Pod>()
        .list(&ListParams::default().labels(SUPERVISOR_COMPONENT))
        .await
        .kube_context("list shared supervisor Pods")?
        .items)
}

/// Names of the running shared supervisor Pods.
pub async fn supervisor_pods(cluster: &Cluster) -> Result<Vec<String>> {
    Ok(supervisor_pod_items(cluster)
        .await?
        .into_iter()
        .filter(|pod| {
            pod.metadata.deletion_timestamp.is_none()
                && pod
                    .status
                    .as_ref()
                    .and_then(|status| status.phase.as_deref())
                    == Some("Running")
        })
        .filter_map(|pod| pod.metadata.name)
        .collect())
}

/// `text` without ANSI escape sequences, such as the gateway's console
/// styling.
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether `text` holds `phrase` followed by exactly `value` as a whole
/// token: a route or member name that merely starts with `value` does not
/// count.
fn names(text: &str, phrase: &str, value: &str) -> bool {
    let needle = format!("{phrase}{value}");
    text.match_indices(&needle).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let after = text[start + needle.len()..].chars().next();
        let token = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.';
        (phrase.ends_with(' ') || before.is_none_or(|c| !token(c)))
            && after.is_none_or(|c| !token(c))
    })
}

/// What one supervisor log line says about who supervises `route`:
/// `Some(true)` for an admission, `Some(false)` for a removal or release,
/// and `None` for anything else, including lines that only mention the route
/// (such as an SSH relay's socket path).
pub fn ownership_event(line: &str, route: &str) -> Option<bool> {
    let line = strip_ansi(line);
    if names(&line, &format!("{ADMITTED} "), route) {
        Some(true)
    } else if RELEASES
        .iter()
        .any(|phrase| names(&line, &format!("{phrase} "), route))
    {
        Some(false)
    } else {
        None
    }
}

/// Whether a supervisor's log says it supervises `route` now: its latest
/// ownership event for the route is an admission.
pub fn supervises(logs: &str, route: &str) -> bool {
    logs.lines()
        .rev()
        .find_map(|line| ownership_event(line, route))
        .unwrap_or(false)
}

/// Whether a gateway log line records moving `route` from member `from`
/// for `cause`, with the gateway's styling removed.
pub fn is_takeover(line: &str, route: &str, from: &str, cause: &str) -> bool {
    let line = strip_ansi(line);
    line.contains(TAKEOVER)
        && names(&line, "route=", route)
        && names(&line, "from=", from)
        && names(&line, "cause=", cause)
}

/// The logs of `container` in `pod`, or `None` when they can't be read in
/// time, such as from a Pod that is going away.
async fn container_logs(cluster: &Cluster, pod: &str, container: &str) -> Option<String> {
    let params = LogParams {
        container: Some(container.to_string()),
        ..LogParams::default()
    };
    tokio::time::timeout(LOGS_TIMEOUT, cluster.api::<Pod>().logs(pod, &params))
        .await
        .ok()?
        .ok()
}

/// The supervisor Pod that currently supervises `route`, judged from what
/// each running member logged about it last.
pub async fn owner_of(cluster: &Cluster, route: &str) -> Result<Option<String>> {
    for pod in supervisor_pods(cluster).await? {
        let Some(logs) = container_logs(cluster, &pod, SUPERVISOR_CONTAINER).await else {
            continue;
        };
        if supervises(&logs, route) {
            return Ok(Some(pod));
        }
    }
    Ok(None)
}

/// The latest attach or detach line `pod`'s supervisor logged, if any.
async fn attachment(cluster: &Cluster, pod: &str) -> Option<String> {
    container_logs(cluster, pod, SUPERVISOR_CONTAINER)
        .await?
        .lines()
        .rev()
        .find(|line| line.contains(ATTACHED) || line.contains(DETACHED))
        .map(str::to_string)
}

/// Wait until every one of `members` is attached to the gateway now (its
/// latest stream event is an acceptance, not a loss), and its membership
/// record has had time to be written. Pod readiness only means the process
/// listens; it says nothing about authenticating to the gateway.
pub async fn wait_until_attached(cluster: &Cluster, members: &[String]) -> Result {
    poll_until(
        "supervisor pool members to attach to the gateway",
        ATTACH_TIMEOUT,
        Duration::from_secs(2),
        async || {
            let mut last = BTreeMap::new();
            for member in members {
                last.insert(member.clone(), attachment(cluster, member).await);
            }
            Ok(
                if last
                    .values()
                    .all(|event| event.as_deref().is_some_and(|line| line.contains(ATTACHED)))
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending(format!("latest stream event per member: {last:#?}"))
                },
            )
        },
    )
    .await?;
    tokio::time::sleep(MEMBERSHIP_RECORD_BOUND).await;
    Ok(())
}

pub async fn wait_for_owner(cluster: &Cluster, route: &str) -> Result<String> {
    poll_until(
        &format!("a shared supervisor to admit route {route}"),
        Duration::from_mins(1),
        Duration::from_secs(1),
        async || {
            Ok(match owner_of(cluster, route).await? {
                Some(owner) => Poll::Ready(owner),
                None => Poll::Pending("no running member supervises it".into()),
            })
        },
    )
    .await
}

/// PID, start time, and counter of a sandbox's main process.
#[derive(Debug, Clone)]
pub struct MainProcess {
    pub pid: u32,
    pub start_ticks: u64,
    pub counter: u64,
}

/// One bounded exec probe of the main process.
pub async fn main_process(sandbox: &Sandbox) -> Result<MainProcess> {
    let output = with_deadline(
        &format!("main process probe of {}", sandbox.name()),
        EXEC_PROBE_TIMEOUT,
        async {
            sandbox
                .exec([
                    "sh",
                    "-c",
                    "pid=$(cat /tmp/ha-main.pid) && echo pid=$pid && \
                     echo start=$(cut -d')' -f2 /proc/$pid/stat | awk '{print $20}') && \
                     echo counter=$(cat /tmp/ha-counter)",
                ])
                .await?
                .success()
        },
    )
    .await?
    .stdout;
    let field = |key: &str| {
        output
            .lines()
            .find_map(|line| line.trim().strip_prefix(key))
            .and_then(|value| value.trim().parse::<u64>().ok())
            .ok_or_else(|| Error::msg(format!("no {key} in main process report:\n{output}")))
    };
    Ok(MainProcess {
        pid: u32::try_from(field("pid=")?).map_err(|error| Error::msg(error.to_string()))?,
        start_ticks: field("start=")?,
        counter: field("counter=")?,
    })
}

/// Wait until the same main process as `previous` has counted past it. A
/// successful read alone does not prove a tick happened since the last one.
pub async fn counts_past(sandbox: &Sandbox, previous: &MainProcess) -> Result<MainProcess> {
    poll_until(
        &format!("{} to count past {previous:?}", sandbox.name()),
        Duration::from_mins(1),
        Duration::from_millis(500),
        async || {
            let current = match main_process(sandbox).await {
                Ok(current) => current,
                Err(error) => return Ok(Poll::Pending(error.to_string())),
            };
            testkit::ensure!(
                current.pid == previous.pid,
                "the main process of {} was restarted: {previous:?} became {current:?}",
                sandbox.name()
            );
            testkit::ensure!(
                current.start_ticks == previous.start_ticks,
                "a new process reused the main process's PID in {}: {previous:?} became {current:?}",
                sandbox.name()
            );
            Ok(if current.counter > previous.counter {
                Poll::Ready(current)
            } else {
                Poll::Pending(format!("{current:?}"))
            })
        },
    )
    .await
}

/// Host endpoint that answers every request with `HA_OK`.
pub struct HostEndpoint {
    pub port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl HostEndpoint {
    pub async fn start() -> Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", 0)).await?;
        let port = listener.local_addr()?.port();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = answer(stream).await;
                });
            }
        });
        Ok(Self { port, task })
    }
}

impl Drop for HostEndpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The host endpoint's only response.
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nHA_OK";

/// Read one request head and answer it; returns the head as received.
async fn answer(stream: TcpStream) -> std::io::Result<String> {
    let _ = stream.set_nodelay(true);
    let mut reader = tokio::io::BufReader::new(stream);
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    reader.get_mut().write_all(RESPONSE).await?;
    Ok(head)
}

/// A policy that lets the sandbox's Python reach the host endpoint on
/// `port`.
pub fn policy(port: u16) -> proto::SandboxPolicy {
    let mut policy = testkit::policy::base();
    allow_host(&mut policy, "ha", port).rest(Access::Full);
    policy
}

/// Python that sends one HTTP request to `host:port` and prints `HA_OK`,
/// `UNEXPECTED`, or `DENIED`. The policy enforces the request's authority, so
/// the Host header names the port as well as the host. The Rust raw string
/// leaves `\r\n` for Python's bytes literal to turn into CRLF.
fn host_call_script(host: &str, port: u16) -> String {
    format!(
        r#"
import socket
try:
    with socket.create_connection(({host:?}, {port}), timeout=15) as sock:
        sock.sendall(b"GET / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n")
        sock.settimeout(15)
        response = b""
        while chunk := sock.recv(4096):
            response += chunk
    print("HA_OK" if b"HA_OK" in response else "UNEXPECTED")
except OSError:
    print("DENIED")
"#
    )
}

/// One bounded call from the sandbox to the host endpoint through its policy:
/// `HA_OK`, `UNEXPECTED`, `DENIED`, or `NO_RESULT`.
pub async fn try_call_host(sandbox: &Sandbox, port: u16) -> Result<String> {
    let script = host_call_script(TEST_HOST, port);
    let output = with_deadline(
        &format!("network probe from {}", sandbox.name()),
        NETWORK_PROBE_TIMEOUT,
        async { sandbox.exec(["python3", "-c", &script]).await?.success() },
    )
    .await?;
    Ok(output
        .stdout
        .lines()
        .map(str::trim)
        .find(|line| matches!(*line, "HA_OK" | "UNEXPECTED" | "DENIED"))
        .unwrap_or("NO_RESULT")
        .to_string())
}

/// Gateway log lines that mention `route`, from every gateway Pod, without
/// the styling the gateway's console format puts between field names, `=`,
/// and values.
pub async fn gateway_log_lines(cluster: &Cluster, route: &str) -> Result<Vec<String>> {
    Ok(gateway_logs(cluster)
        .await?
        .into_iter()
        .filter(|line| line.contains(route))
        .collect())
}

/// Every gateway log line, from every gateway Pod, without the console
/// format's styling.
pub async fn gateway_logs(cluster: &Cluster) -> Result<Vec<String>> {
    let pods = cluster
        .api::<Pod>()
        .list(&ListParams::default().labels(GATEWAY_SELECTOR))
        .await
        .kube_context("list gateway Pods")?
        .items
        .into_iter()
        .filter_map(|pod| pod.metadata.name)
        .collect::<Vec<_>>();
    testkit::ensure!(!pods.is_empty(), "no gateway Pods match {GATEWAY_SELECTOR}");
    let params = LogParams {
        container: Some(GATEWAY_CONTAINER.to_string()),
        ..LogParams::default()
    };
    let mut lines = Vec::new();
    for pod in pods {
        let logs = with_deadline(
            &format!("read the logs of gateway Pod {pod}"),
            Duration::from_mins(2),
            async {
                cluster
                    .api::<Pod>()
                    .logs(&pod, &params)
                    .await
                    .kube_context(format!("read the logs of gateway Pod {pod}"))
            },
        )
        .await?;
        lines.extend(logs.lines().map(strip_ansi));
    }
    Ok(lines)
}

/// Create a sandbox named `cx.name(suffix)` whose main process counts in
/// memory, under `policy`, and wait until it counts.
pub async fn create(
    cx: &testkit::Context,
    suffix: &str,
    policy: proto::SandboxPolicy,
) -> Result<Sandbox> {
    let sandbox = cx
        .python_sandbox(suffix, policy)
        .command(["sh", "-c", COUNTER_MAIN])
        .create_ready()
        .await?;
    poll_until(
        &format!("{} to start counting", sandbox.name()),
        Duration::from_mins(2),
        Duration::from_secs(2),
        async || {
            Ok(match main_process(&sandbox).await {
                Ok(_) => Poll::Ready(()),
                Err(error) => Poll::Pending(error.to_string()),
            })
        },
    )
    .await?;
    Ok(sandbox)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: &str = "rt-17999333d7754f3e957b9cf2fca0ee29";

    fn supervisor_line(message: &str) -> String {
        format!("2026-10-23T06:07:20.104Z INFO openshell_supervisor::shared_host: {message}")
    }

    #[test]
    fn an_admission_in_shorthand_output_names_its_owner() {
        let logs = [
            supervisor_line("gateway accepted the supervisor host"),
            supervisor_line(&format!("{ADMITTED} {ROUTE}")),
        ]
        .join("\n");
        assert!(supervises(&logs, ROUTE));
    }

    #[test]
    fn lines_that_only_mention_the_route_change_nothing() {
        // SSH relay activity after the admission names the route only in a
        // socket path.
        let logs = [
            supervisor_line(&format!("{ADMITTED} {ROUTE}")),
            supervisor_line(&format!(
                "SSH relay opened socket=/run/openshell/sessions/{ROUTE}/ssh.sock"
            )),
            supervisor_line(&format!(
                "SSH relay closed /run/openshell/sessions/{ROUTE}/ssh.sock"
            )),
        ]
        .join("\n");
        assert!(supervises(&logs, ROUTE));
        assert_eq!(ownership_event(logs.lines().last().unwrap(), ROUTE), None);
    }

    #[test]
    fn a_removal_or_release_ends_supervision() {
        for release in RELEASES.iter().take(2) {
            let logs = [
                supervisor_line(&format!("{ADMITTED} {ROUTE}")),
                supervisor_line(&format!("{release} {ROUTE}")),
                supervisor_line(&format!(
                    "SSH relay closed /run/openshell/sessions/{ROUTE}/ssh.sock"
                )),
            ]
            .join("\n");
            assert!(!supervises(&logs, ROUTE), "{release}");
        }
    }

    #[test]
    fn adopting_a_later_term_keeps_supervising() {
        let logs = [
            supervisor_line(&format!("{ADMITTED} {ROUTE}")),
            supervisor_line(&format!("{} {ROUTE}", RELEASES[2])),
            supervisor_line(&format!("{ADMITTED} {ROUTE}")),
        ]
        .join("\n");
        assert!(supervises(&logs, ROUTE));
    }

    #[test]
    fn another_route_sharing_a_prefix_is_not_this_route() {
        let logs = supervisor_line(&format!("{ADMITTED} {ROUTE}0"));
        assert!(!supervises(&logs, ROUTE));
        assert!(!supervises("", ROUTE));
    }

    /// A takeover line as the gateway's styled console prints it: italic
    /// field names, a dimmed `=`, plain values.
    fn styled_takeover(route: &str, from: &str, to: &str, cause: &str) -> String {
        let field = |key: &str, value: &str| format!("\x1b[3m{key}\x1b[0m\x1b[2m=\x1b[0m{value}");
        format!(
            "\x1b[2m2026-10-23T06:09:01.512Z\x1b[0m \x1b[32m INFO\x1b[0m \x1b[2mopenshell_server::supervisor_pool\x1b[0m\x1b[2m:\x1b[0m {TAKEOVER} {} {} {} {} {} {}",
            field("sandbox_id", "sandbox-1"),
            field("route", route),
            field("from", from),
            field("to", to),
            field("term", "2"),
            field("cause", cause),
        )
    }

    /// The sandbox's request reaches a listener as a well-formed HTTP request
    /// whose authority names the port, and the endpoint's answer reads as
    /// `HA_OK`: the exact bytes both ways, without a cluster.
    #[tokio::test]
    async fn the_host_call_sends_a_request_with_its_authority_and_reads_the_answer() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            answer(stream).await.unwrap()
        });
        let output = match tokio::process::Command::new("python3")
            .args(["-c", &host_call_script("127.0.0.1", port)])
            .stdin(Stdio::null())
            .output()
            .await
        {
            Ok(output) => output,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("python3 is not installed; skipping");
                return;
            }
            Err(error) => panic!("run python3: {error}"),
        };
        let head = tokio::time::timeout(Duration::from_secs(20), served)
            .await
            .expect("the request arrives")
            .unwrap();
        assert_eq!(
            head,
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "HA_OK",
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // The response's Content-Length is its body's.
        let (headers, body) = std::str::from_utf8(RESPONSE)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap();
        assert!(headers.contains(&format!("Content-Length: {}", body.len())));
    }

    #[test]
    fn a_styled_takeover_line_matches_its_route_member_and_cause() {
        let line = styled_takeover(
            ROUTE,
            "openshell-supervisor-abc-1",
            "openshell-supervisor-abc-2",
            "leaving",
        );
        assert!(!line.contains("cause=leaving"), "the fixture is styled");
        assert!(is_takeover(
            &line,
            ROUTE,
            "openshell-supervisor-abc-1",
            "leaving"
        ));
        assert!(!is_takeover(
            &line,
            ROUTE,
            "openshell-supervisor-abc-1",
            "expired"
        ));
        assert!(!is_takeover(
            &line,
            ROUTE,
            "openshell-supervisor-abc-2",
            "leaving"
        ));
        assert!(!is_takeover(
            &line,
            ROUTE,
            "openshell-supervisor-abc",
            "leaving"
        ));
        assert!(!is_takeover(
            &line,
            "rt-other",
            "openshell-supervisor-abc-1",
            "leaving"
        ));
    }
}
