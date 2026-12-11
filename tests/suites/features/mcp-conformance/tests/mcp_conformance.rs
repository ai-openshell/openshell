// SPDX-License-Identifier: Apache-2.0

//! The upstream `modelcontextprotocol/conformance` client scenarios, with the
//! reference client in a sandbox, so its MCP traffic crosses the sandbox's
//! MCP proxy.
//!
//! Each test runs one scenario. The upstream runner runs on the test host,
//! starts its MCP test server on a random port, and runs `runner-shim.mjs` as
//! its client command. The shim posts the server URL to a bridge this test
//! serves on loopback. The bridge sets the sandbox's policy to allow that
//! server, runs the reference client in the sandbox against it at
//! `host.openshell.internal`, and returns the client's output, which the
//! runner then checks. The runner gets a clean environment, without gateway
//! configuration or credentials.
//!
//! The environment publishes the conformance image, built from `image/`, as
//! [`IMAGE_ENV`], and the runner unpacked from it as [`RUNNER_ENV`].

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use host_server_support::TEST_HOST;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use testkit::sdk::ExecOptions;
use testkit::{Context, Error, Result, ResultExt as _, policy};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// The conformance image built from `image/Dockerfile`, for the sandbox.
const IMAGE_ENV: &str = "OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE";
/// A directory on the test host with the image's Node (`bin/node`), the
/// built runner (`conformance`) and the suite's files (`openshell`).
const RUNNER_ENV: &str = "OPENSHELL_TEST_MCP_CONFORMANCE_RUNNER";
/// The MCP revision the scenarios run under.
const SPEC_VERSION: &str = "2025-11-25";
/// How long the runner waits for one client run.
const CLIENT_TIMEOUT: Duration = Duration::from_mins(2);
/// The scenario variables the runner sets for its client command. The
/// bridge passes only these to the sandbox.
const SCENARIO_ENV: &[&str] = &[
    "MCP_CONFORMANCE_SCENARIO",
    "MCP_CONFORMANCE_CONTEXT",
    "MCP_CONFORMANCE_PROTOCOL_VERSION",
];
const CONFORMANCE_DIR: &str = "/opt/mcp-conformance";
const MAX_BRIDGE_REQUEST: usize = 256 * 1024;

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The client initializes a session through the proxy.
#[testkit::test]
async fn initialize(cx: &mut Context) -> testkit::Result {
    run_scenario(cx, "initialize").await
}

/// The client lists and calls a tool through the proxy.
#[testkit::test]
async fn tools_call(cx: &mut Context) -> testkit::Result {
    run_scenario(cx, "tools_call").await
}

/// A form elicitation request reaches the client through the proxy, and its
/// reply applies the schema defaults (SEP-1034).
#[testkit::test]
async fn elicitation_sep1034_client_defaults(cx: &mut Context) -> testkit::Result {
    run_scenario(cx, "elicitation-sep1034-client-defaults").await
}

/// Run the upstream runner for `scenario` and serve its client runs until it
/// exits. Fails unless the runner passes the scenario.
async fn run_scenario(cx: &Context, scenario: &str) -> Result {
    let image = testkit::required_env(
        IMAGE_ENV,
        "the MCP conformance image built from tests/suites/features/mcp-conformance/image",
    )?;
    let runner = PathBuf::from(testkit::required_env(
        RUNNER_ENV,
        "the directory with the upstream MCP conformance runner and its Node",
    )?);

    // The server's port is known only once the runner starts it, so the
    // sandbox starts without network access and the bridge sets its policy.
    let sandbox = cx
        .sandbox("client")
        .image(&image)
        .policy(policy::from_yaml(&client_policy(None))?)
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;

    let (jobs_tx, mut jobs) = mpsc::channel(1);
    let bridge = Bridge::start(jobs_tx).await?;

    // The runner gets a clean environment and its own home, so it sees no
    // gateway configuration or credentials.
    let home = tempfile::tempdir().context("create the runner's home")?;
    let node = runner.join("bin/node");
    let shim = format!(
        "{} {}",
        node.display(),
        runner.join("openshell/runner-shim.mjs").display()
    );
    let child = Command::new(&node)
        .arg(runner.join("conformance/dist/index.js"))
        .args(["client", "--command", &shim, "--scenario", scenario])
        .args(["--spec-version", SPEC_VERSION, "--expected-failures"])
        .arg(runner.join("openshell/expected-failures.yml"))
        .args(["--timeout", &CLIENT_TIMEOUT.as_millis().to_string()])
        .current_dir(home.path())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home.path())
        .env(
            "MCP_CONFORMANCE_BRIDGE_URL",
            format!("http://127.0.0.1:{}/run", bridge.port),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context(format!("start the conformance runner {}", node.display()))?;
    // A task reads the runner's output while the loop below serves its
    // client runs.
    let mut conformance = tokio::spawn(child.wait_with_output());

    loop {
        tokio::select! {
            finished = &mut conformance => {
                let output = finished
                    .map_err(|error| Error::msg(format!("the runner task failed: {error}")))?
                    .context("wait for the conformance runner")?;
                let stdout = String::from_utf8_lossy(&output.stdout);
                testkit::ensure!(
                    output.status.success(),
                    "MCP conformance scenario {scenario} failed ({}):\n{stdout}{}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                );
                println!("{stdout}");
                return Ok(());
            }
            Some(job) = jobs.recv() => {
                let result = run_client(cx, &sandbox, scenario, &job.server_url, job.env)
                    .await
                    .unwrap_or_else(|error| json!({
                        "exit_code": 1,
                        "stdout": "",
                        "stderr": format!("the bridge could not run the client: {error}\n"),
                    }));
                // The shim may have given up; the runner reports that.
                let _ = job.reply.send(result);
            }
        }
    }
}

/// Allow the runner's server at `server_url` and run the reference client
/// for `scenario` against it in `sandbox`. Returns the client's exit code and
/// output for the shim.
async fn run_client(
    cx: &Context,
    sandbox: &testkit::Sandbox,
    scenario: &str,
    server_url: &str,
    env: HashMap<String, String>,
) -> Result<Value> {
    let (port, path) = runner_server(server_url)?;
    policy::set(
        sandbox,
        &policy::from_yaml(&client_policy(Some((port, &path))))?,
    )
    .await?;

    let client = match scenario {
        "tools_call" => "test2.ts",
        _ => "everything-client.ts",
    };
    let command = [
        format!("{CONFORMANCE_DIR}/node_modules/.bin/tsx"),
        format!("examples/clients/typescript/{client}"),
        format!("http://{TEST_HOST}:{port}{path}"),
    ];
    let options = ExecOptions {
        workdir: Some(CONFORMANCE_DIR.to_string()),
        environment: env,
        timeout: Some(CLIENT_TIMEOUT),
        ..ExecOptions::default()
    };
    let result = cx
        .client()
        .exec(sandbox.name(), &command, options)
        .await
        .context(format!(
            "run the reference client in sandbox {}",
            sandbox.name()
        ))?;
    Ok(json!({
        "exit_code": result.exit_code,
        "stdout": String::from_utf8_lossy(&result.stdout),
        "stderr": String::from_utf8_lossy(&result.stderr),
    }))
}

/// The port and path of the runner's test server. The runner shares the
/// host's network and reports its server on loopback, which the sandbox
/// reaches as `host.openshell.internal`.
fn runner_server(url: &str) -> Result<(u16, String)> {
    let invalid = || {
        Error::msg(format!(
            "the runner reported an unexpected server URL {url:?}"
        ))
    };
    let rest = url.strip_prefix("http://").ok_or_else(invalid)?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
    testkit::ensure!(
        matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
        "the runner's server URL {url:?} isn't on loopback"
    );
    let port = port.parse().map_err(|_| invalid())?;
    let path = if path.is_empty() { "/" } else { path };
    testkit::ensure!(
        path.chars().all(|c| c.is_ascii_graphic()),
        "the runner's server URL {url:?} has an unexpected path"
    );
    Ok((port, path.to_string()))
}

/// The client sandbox's policy: the conformance image's files, and with
/// `server`, MCP access to the runner's server on that port and path.
fn client_policy(server: Option<(u16, &str)>) -> String {
    let network = server.map_or_else(
        || "network_policies: {}\n".to_string(),
        |(port, path)| {
            format!(
                "network_policies:
  mcp_conformance:
    name: mcp_conformance
    endpoints:
      - host: {TEST_HOST}
        port: {port}
        path: {path}
        protocol: mcp
        enforcement: enforce
        mcp:
          versions: [{SPEC_VERSION:?}]
          max_body_bytes: 131072
          allow_all_known_mcp_methods: true
        rules:
          - allow: {{}}
    binaries:
      - path: /usr/bin/env
      - path: /usr/local/bin/node
      - path: {CONFORMANCE_DIR}/node_modules/.bin/*
",
                path = Value::from(path),
            )
        },
    );
    format!(
        "version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/bin, /usr, /lib, /lib64, /proc, /sys, /dev/urandom, /etc, /opt, /var/log]
  read_write: [/sandbox, /tmp, /dev/null, /home/sandbox]
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
{network}"
    )
}

/// A client run the shim asked for, and where to send its result.
struct Job {
    server_url: String,
    env: HashMap<String, String>,
    reply: oneshot::Sender<Value>,
}

/// The bridge the shim posts to: an HTTP server on loopback that hands each
/// `POST /run` to the test as a [`Job`] and answers with its result. It stops
/// when dropped.
struct Bridge {
    port: u16,
    task: JoinHandle<()>,
}

impl Bridge {
    async fn start(jobs: mpsc::Sender<Job>) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind the bridge")?;
        let port = listener
            .local_addr()
            .context("read the bridge address")?
            .port();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let jobs = jobs.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| handle(request, jobs.clone()));
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Ok(Self { port, task })
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle(
    request: Request<Incoming>,
    jobs: mpsc::Sender<Job>,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    if request.method() != Method::POST || request.uri().path() != "/run" {
        return Ok(reply(StatusCode::NOT_FOUND, &json!({"error": "not found"})));
    }
    let body = match Limited::new(request.into_body(), MAX_BRIDGE_REQUEST)
        .collect()
        .await
    {
        Ok(body) => body.to_bytes(),
        Err(error) => return Ok(bad_request(&format!("read the request: {error}"))),
    };
    let (server_url, env) = match parse_job(&body) {
        Ok(job) => job,
        Err(message) => return Ok(bad_request(&message)),
    };
    let (reply_tx, reply_rx) = oneshot::channel();
    let job = Job {
        server_url,
        env,
        reply: reply_tx,
    };
    if jobs.send(job).await.is_err() {
        return Ok(reply(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "the test stopped"}),
        ));
    }
    Ok(match reply_rx.await {
        Ok(result) => reply(StatusCode::OK, &result),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "the test stopped"}),
        ),
    })
}

/// The server URL and scenario variables of a `POST /run` body.
fn parse_job(body: &[u8]) -> std::result::Result<(String, HashMap<String, String>), String> {
    let payload: Value =
        serde_json::from_slice(body).map_err(|error| format!("the body isn't JSON: {error}"))?;
    let server_url = payload["server_url"]
        .as_str()
        .ok_or("server_url must be a string")?
        .to_string();
    let mut env = HashMap::new();
    if let Some(vars) = payload.get("env") {
        let vars = vars.as_object().ok_or("env must be an object")?;
        for (name, value) in vars {
            if !SCENARIO_ENV.contains(&name.as_str()) {
                return Err(format!("env has the unsupported variable {name}"));
            }
            let value = value.as_str().ok_or("env values must be strings")?;
            env.insert(name.clone(), value.to_string());
        }
    }
    Ok((server_url, env))
}

fn bad_request(message: &str) -> Response<Full<Bytes>> {
    reply(StatusCode::BAD_REQUEST, &json!({"error": message}))
}

fn reply(status: StatusCode, body: &Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    response
}
