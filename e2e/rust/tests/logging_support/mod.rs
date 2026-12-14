// SPDX-License-Identifier: Apache-2.0

//! Fixtures for the Kubernetes logging and recovery regressions.

use std::process::Stdio;
use std::time::Duration;

use openshell_e2e::harness::sandbox::SandboxGuard;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const TEST_HOST: &str = "host.openshell.internal";
pub const SUPERVISOR_COMPONENT: &str = "app.kubernetes.io/component=supervisor";
pub const GATEWAY_SELECTOR: &str = "app.kubernetes.io/name=openshell";
pub const SUPERVISOR_CONTAINER: &str = "supervisor";
pub const COUNTER_MAIN: &str = "echo $$ > /tmp/ha-main.pid; i=0; while true; do i=$((i+1)); echo $i > /tmp/ha-counter; sleep 1; done";
const EXEC_PROBE_TIMEOUT: Duration = Duration::from_secs(20);

pub fn release_namespace() -> String {
    std::env::var("OPENSHELL_E2E_KUBE_NAMESPACE").unwrap_or_else(|_| "openshell".to_string())
}

/// The kubeconfig and context the harness uses, when it names them.
fn kube_target() -> (Option<String>, Option<String>) {
    let set = |name: &str| {
        std::env::var(name)
            .ok()
            .filter(|value| !value.trim().is_empty())
    };
    (
        set("OPENSHELL_E2E_KUBECONFIG"),
        set("OPENSHELL_E2E_KUBE_CONTEXT_ACTIVE"),
    )
}

pub fn kubectl_command() -> tokio::process::Command {
    let mut command = tokio::process::Command::new("kubectl");
    let (kubeconfig, context) = kube_target();
    if let Some(kubeconfig) = kubeconfig {
        command.arg("--kubeconfig").arg(kubeconfig);
    }
    if let Some(context) = context {
        command.arg("--context").arg(context);
    }
    command.stdin(Stdio::null()).kill_on_drop(true);
    command
}

pub async fn kubectl(args: &[&str]) -> String {
    let output = tokio::time::timeout(
        Duration::from_mins(2),
        kubectl_command()
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .unwrap_or_else(|_| panic!("kubectl {args:?} did not finish within two minutes"))
    .unwrap_or_else(|error| panic!("spawn kubectl {args:?}: {error}"));
    assert!(
        output.status.success(),
        "kubectl {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub async fn kubectl_json(args: &[&str]) -> serde_json::Value {
    serde_json::from_str(&kubectl(args).await).expect("parse kubectl JSON")
}

#[derive(Debug)]
pub struct MainProcess {
    pub pid: u32,
    pub start_ticks: u64,
    pub counter: u64,
}

/// One bounded exec probe of the main process.
pub async fn main_process(sandbox: &SandboxGuard) -> Result<MainProcess, String> {
    let output = tokio::time::timeout(
        EXEC_PROBE_TIMEOUT,
        sandbox.exec(&[
            "sh",
            "-c",
            "pid=$(cat /tmp/ha-main.pid) && echo pid=$pid && \
             echo start=$(cut -d')' -f2 /proc/$pid/stat | awk '{print $20}') && \
             echo counter=$(cat /tmp/ha-counter)",
        ]),
    )
    .await
    .map_err(|_| format!("exec did not finish within {EXEC_PROBE_TIMEOUT:?}"))??;
    let field = |key: &str| {
        output
            .lines()
            .find_map(|line| line.trim().strip_prefix(key))
            .and_then(|value| value.trim().parse::<u64>().ok())
            .ok_or_else(|| format!("no {key} in main process report:\n{output}"))
    };
    Ok(MainProcess {
        pid: u32::try_from(field("pid=")?).map_err(|error| error.to_string())?,
        start_ticks: field("start=")?,
        counter: field("counter=")?,
    })
}

/// Host endpoint that answers every request with `HA_OK`.
pub struct HostEndpoint {
    pub port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl HostEndpoint {
    pub async fn start() -> Self {
        let listener = TcpListener::bind(("0.0.0.0", 0))
            .await
            .expect("bind host endpoint");
        let port = listener.local_addr().expect("endpoint address").port();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                openshell_core::net::set_tcp_nodelay_best_effort(&stream);
                tokio::spawn(async move {
                    let _ = answer(stream).await;
                });
            }
        });
        Self { port, task }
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

pub fn policy(port: u16) -> tempfile::NamedTempFile {
    let mut file = tempfile::Builder::new()
        .suffix(".yaml")
        .tempfile()
        .expect("create policy file");
    std::io::Write::write_all(
        &mut file,
        format!(
            r"version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /proc, /dev/urandom, /app, /etc, /var/log]
  read_write: [/sandbox, /tmp, /dev/null]
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
network_policies:
  ha:
    name: ha
    endpoints:
      - host: {TEST_HOST}
        port: {port}
        protocol: rest
        access: full
    binaries:
      - path: /usr/bin/python*
      - path: /usr/local/bin/python*
      - path: /sandbox/.uv/python/*/bin/python*
"
        )
        .as_bytes(),
    )
    .expect("write policy file");
    file
}
