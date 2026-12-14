// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "e2e-kubernetes-logging")]

//! Functional logging qualification on an owned local Kubernetes fixture.

mod logging_support;

use std::path::PathBuf;
use std::time::Duration;

use logging_support::{
    COUNTER_MAIN, GATEWAY_SELECTOR, HostEndpoint, SUPERVISOR_COMPONENT, SUPERVISOR_CONTAINER,
    kubectl, kubectl_json, main_process, policy, release_namespace,
};
use openshell_core::proto::{
    GetSandboxLogsRequest, SandboxLogLine, SandboxLogProvenance, WatchSandboxRequest,
    open_shell_client::OpenShellClient, sandbox_stream_event::Payload, workspace_selector,
};
use openshell_e2e::harness::binary::openshell_cmd;
use openshell_e2e::harness::sandbox::SandboxGuard;
use tokio::time::{sleep, timeout};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

const RECOVERY: Duration = Duration::from_mins(3);

async fn connect() -> OpenShellClient<Channel> {
    let directory =
        PathBuf::from(std::env::var_os("XDG_CONFIG_HOME").expect("fixture config home"))
            .join("openshell/gateways")
            .join(std::env::var("OPENSHELL_GATEWAY").expect("fixture gateway"));
    let metadata: serde_json::Value = serde_json::from_slice(
        &std::fs::read(directory.join("metadata.json")).expect("gateway metadata"),
    )
    .expect("parse metadata");
    openshell_crypto::tls::ensure_default_provider();
    let channel = Endpoint::from_shared(metadata["gateway_endpoint"].as_str().unwrap().to_string())
        .unwrap()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .tls_config(
            ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(
                    std::fs::read(directory.join("mtls/ca.crt")).unwrap(),
                ))
                .identity(Identity::from_pem(
                    std::fs::read(directory.join("mtls/tls.crt")).unwrap(),
                    std::fs::read(directory.join("mtls/tls.key")).unwrap(),
                )),
        )
        .unwrap()
        .connect()
        .await
        .unwrap();
    OpenShellClient::new(channel)
}

async fn emit(sandbox: &SandboxGuard, port: u16, marker: &str) {
    let script = format!(
        r#"
import socket
with socket.create_connection(("host.openshell.internal", {port}), timeout=10) as s:
    s.sendall(b"GET /{marker} HTTP/1.1\r\nHost: host.openshell.internal:{port}\r\nConnection: close\r\n\r\n")
    reply = b""
    while chunk := s.recv(4096):
        reply += chunk
assert b"HA_OK" in reply, reply
print("LOG_PROBE_OK")
"#
    );
    let output = timeout(
        Duration::from_secs(30),
        sandbox.exec(&["python3", "-c", &script]),
    )
    .await
    .expect("network log probe timed out")
    .expect("network log probe failed");
    assert!(output.contains("LOG_PROBE_OK"), "{output}");
}

async fn history(
    client: &mut OpenShellClient<Channel>,
    sandbox: &SandboxGuard,
    marker: &str,
) -> SandboxLogLine {
    timeout(RECOVERY, async {
        loop {
            if let Ok(reply) = client
                .get_sandbox_logs(GetSandboxLogsRequest {
                    sandbox: sandbox.name.clone(),
                    workspace_scope: Some(workspace_selector("default")),
                    lines: 2000,
                    sources: vec!["sandbox".into()],
                    ..Default::default()
                })
                .await
                && let Some(record) = reply
                    .into_inner()
                    .logs
                    .into_iter()
                    .find(|line| line.message.contains(marker))
            {
                return record;
            }
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("log marker {marker} never became readable"))
}

async fn watch(
    client: &mut OpenShellClient<Channel>,
    sandbox: &SandboxGuard,
    resume: &str,
) -> tonic::Streaming<openshell_core::proto::SandboxStreamEvent> {
    client
        .watch_sandbox(WatchSandboxRequest {
            sandbox: sandbox.name.clone(),
            workspace_scope: Some(workspace_selector("default")),
            follow_logs: true,
            follow_events: true,
            event_tail: 50,
            log_tail_lines: 500,
            resume_after_cursor: resume.into(),
            ..Default::default()
        })
        .await
        .expect("open log watch")
        .into_inner()
}

async fn find_cursor(
    stream: &mut tonic::Streaming<openshell_core::proto::SandboxStreamEvent>,
    marker: &str,
) -> String {
    timeout(Duration::from_secs(30), async {
        while let Some(event) = stream.message().await.expect("read log stream") {
            if let Some(Payload::Log(line)) = event.payload
                && line.message.contains(marker)
            {
                assert!(!event.cursor.is_empty());
                return event.cursor;
            }
        }
        panic!("watch ended before {marker}");
    })
    .await
    .expect("log follow timed out")
}

async fn pod(selector: &str) -> serde_json::Value {
    let list = kubectl_json(&[
        "-n",
        &release_namespace(),
        "get",
        "pods",
        "-l",
        selector,
        "-o",
        "json",
    ])
    .await;
    let active: Vec<_> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|pod| pod["metadata"]["deletionTimestamp"].is_null())
        .collect();
    assert_eq!(active.len(), 1, "expected one Pod for {selector}");
    active[0].clone()
}

async fn restart_container(description: &serde_json::Value) {
    let node = description["spec"]["nodeName"].as_str().unwrap();
    assert!(
        node.starts_with("k3d-") || node.starts_with("kind-"),
        "owned local fixture required"
    );
    let container = description["status"]["containerStatuses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|status| status["name"] == SUPERVISOR_CONTAINER)
        .unwrap()["containerID"]
        .as_str()
        .unwrap()
        .strip_prefix("containerd://")
        .unwrap();
    let output = tokio::process::Command::new("docker")
        .args([
            "exec", node, "ctr", "-n", "k8s.io", "tasks", "kill", "--signal", "SIGKILL", container,
        ])
        .output()
        .await
        .expect("kill only the fixture supervisor container");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn wait_for_pod_change(
    selector: &str,
    previous: &serde_json::Value,
    replacement: bool,
) -> serde_json::Value {
    timeout(RECOVERY, async {
        loop {
            let list = kubectl_json(&[
                "-n",
                &release_namespace(),
                "get",
                "pods",
                "-l",
                selector,
                "-o",
                "json",
            ])
            .await;
            if replacement
                && list["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|pod| pod["metadata"]["uid"] == previous["metadata"]["uid"])
            {
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            for current in list["items"].as_array().unwrap() {
                let ready = current["status"]["conditions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|condition| condition["type"] == "Ready" && condition["status"] == "True");
                let changed = if replacement {
                    current["metadata"]["uid"] != previous["metadata"]["uid"]
                } else {
                    current["metadata"]["uid"] == previous["metadata"]["uid"]
                        && current["status"]["containerStatuses"][0]["restartCount"]
                            .as_u64()
                            .unwrap_or_default()
                            > previous["status"]["containerStatuses"][0]["restartCount"]
                                .as_u64()
                                .unwrap_or_default()
                };
                if ready && changed && current["metadata"]["deletionTimestamp"].is_null() {
                    return current.clone();
                }
            }
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("Pod did not recover")
}

async fn verify_mirror_recovery(
    client: &mut OpenShellClient<Channel>,
    sandbox: &SandboxGuard,
    port: u16,
    restarted: &serde_json::Value,
) {
    emit(sandbox, port, "logging-before-mirror-recovery").await;
    history(client, sandbox, "logging-before-mirror-recovery").await;
    let mut recent = watch(client, sandbox, "").await;
    let handoff_cursor = find_cursor(&mut recent, "logging-before-mirror-recovery").await;
    drop(recent);
    // Allow one full mirror interval plus transport time before replacing the Pod.
    sleep(Duration::from_secs(7)).await;
    kubectl(&[
        "-n",
        &release_namespace(),
        "delete",
        "pod",
        restarted["metadata"]["name"].as_str().unwrap(),
        "--wait=false",
    ])
    .await;
    wait_for_pod_change(SUPERVISOR_COMPONENT, restarted, true).await;
    let recovered = history(client, sandbox, "logging-before-mirror-recovery").await;
    assert_eq!(
        recovered.provenance,
        SandboxLogProvenance::RecoveredUnverified as i32
    );
    assert_ne!(
        pod(SUPERVISOR_COMPONENT).await["metadata"]["uid"],
        restarted["metadata"]["uid"]
    );
    let output = timeout(
        Duration::from_secs(30),
        openshell_cmd()
            .args(["logs", &sandbox.name, "--source", "sandbox", "-n", "2000"])
            .output(),
    )
    .await
    .expect("CLI log read timed out")
    .expect("run CLI log read");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.contains("logging-before-mirror-recovery")
                && line.contains("[RECOVERED/UNVERIFIED]"))
    );
    let mut old_epoch = watch(client, sandbox, &handoff_cursor).await;
    let error = timeout(Duration::from_secs(30), async {
        loop {
            match old_epoch.message().await {
                Ok(Some(_)) => {}
                Ok(None) => panic!("old cursor unexpectedly resumed after mirror recovery"),
                Err(error) => break error,
            }
        }
    })
    .await
    .expect("old cursor was not rejected after mirror recovery");
    assert_eq!(error.code(), tonic::Code::OutOfRange);
    drop(old_epoch);
    let mut resumed = watch(client, sandbox, "").await;
    timeout(Duration::from_secs(30), async {
        while let Some(event) = resumed.message().await.expect("read recovery event") {
            if let Some(Payload::Event(platform)) = event.payload
                && platform.reason == "LogHistoryRecovered"
            {
                assert_eq!(platform.provenance, SandboxLogProvenance::Live as i32);
                return;
            }
        }
        panic!("recovery event missing from watch");
    })
    .await
    .expect("recovery event timed out");
    emit(sandbox, port, "logging-after-mirror-recovery").await;
    find_cursor(&mut resumed, "logging-after-mirror-recovery").await;
    drop(resumed);
    assert_eq!(
        history(client, sandbox, "logging-after-mirror-recovery")
            .await
            .provenance,
        SandboxLogProvenance::Live as i32
    );
}

#[tokio::test]
async fn kubernetes_history_follow_resume_and_supervisor_recovery() {
    let context =
        std::env::var("OPENSHELL_E2E_KUBE_CONTEXT_ACTIVE").expect("owned Kubernetes fixture");
    assert!(
        context.starts_with("k3d-oshe2e-"),
        "this restart test requires its isolated k3d fixture"
    );
    let server = HostEndpoint::start().await;
    let policy = policy(server.port);
    let image = std::env::var("OPENSHELL_TEST_PYTHON_IMAGE")
        .unwrap_or_else(|_| "openshell/e2e-python:dev".into());
    let mut sandbox = SandboxGuard::create_detached_main_with_args(
        &[
            "--policy",
            policy.path().to_str().unwrap(),
            "--from",
            &image,
        ],
        &["sh", "-c", COUNTER_MAIN],
    )
    .await
    .expect("create logging sandbox");
    timeout(RECOVERY, async {
        while main_process(&sandbox).await.is_err() {
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("workload did not become ready");
    let original_main = main_process(&sandbox).await.unwrap();
    let original_supervisor = pod(SUPERVISOR_COMPONENT).await;
    let original_gateway = pod(GATEWAY_SELECTOR).await;
    let mut client = connect().await;

    emit(&sandbox, server.port, "logging-before-restarts").await;
    let original = history(&mut client, &sandbox, "logging-before-restarts").await;
    assert_eq!(original.provenance, SandboxLogProvenance::Live as i32);
    let mut stream = watch(&mut client, &sandbox, "").await;
    let cursor = find_cursor(&mut stream, "logging-before-restarts").await;
    drop(stream);
    let mut resumed = watch(&mut client, &sandbox, &cursor).await;
    emit(&sandbox, server.port, "logging-follow-after-resume").await;
    let after_resume = find_cursor(&mut resumed, "logging-follow-after-resume").await;
    assert!(after_resume > cursor);
    drop(resumed);
    eprintln!("PASS: unary history, live follow, and cursor resume over mTLS");

    kubectl(&[
        "-n",
        &release_namespace(),
        "delete",
        "pod",
        original_gateway["metadata"]["name"].as_str().unwrap(),
        "--wait=false",
    ])
    .await;
    wait_for_pod_change(GATEWAY_SELECTOR, &original_gateway, true).await;
    assert_eq!(
        history(&mut client, &sandbox, "logging-before-restarts").await,
        original
    );
    // A fresh watch with the pre-restart cursor must still be accepted.
    let resumed = watch(&mut client, &sandbox, &cursor).await;
    drop(resumed);
    assert_eq!(
        pod(SUPERVISOR_COMPONENT).await["metadata"]["uid"],
        original_supervisor["metadata"]["uid"]
    );
    eprintln!("PASS: gateway Pod replacement preserves supervisor history and cursors");

    restart_container(&original_supervisor).await;
    wait_for_pod_change(SUPERVISOR_COMPONENT, &original_supervisor, false).await;
    assert_eq!(
        history(&mut client, &sandbox, "logging-before-restarts").await,
        original
    );
    let restarted = pod(SUPERVISOR_COMPONENT).await;
    assert_eq!(
        restarted["metadata"]["uid"],
        original_supervisor["metadata"]["uid"]
    );
    let restarts = |value: &serde_json::Value| {
        value["status"]["containerStatuses"][0]["restartCount"]
            .as_u64()
            .unwrap()
    };
    assert!(restarts(&restarted) > restarts(&original_supervisor));
    let resumed = watch(&mut client, &sandbox, &cursor).await;
    drop(resumed);
    eprintln!("PASS: same-Pod supervisor container restart retains authoritative disk history");

    verify_mirror_recovery(&mut client, &sandbox, server.port, &restarted).await;
    let current = main_process(&sandbox).await.unwrap();
    assert_eq!(current.pid, original_main.pid);
    assert_eq!(current.start_ticks, original_main.start_ticks);
    assert!(current.counter > original_main.counter);
    eprintln!(
        "PASS: replacement supervisor recovers marked mirror records and continues live logging without restarting the workload"
    );
    sandbox.cleanup().await;
}

/// Run unchanged against dedicated and shared supervisor Helm deployments.
#[tokio::test]
#[allow(deprecated)]
#[allow(
    clippy::too_many_lines,
    reason = "Exercises one legacy-to-supervisor logging migration"
)]
async fn kubernetes_gateway_first_logs_with_supervisor_fallback() {
    use base64::Engine as _;
    use openshell_core::{
        ObjectId as _,
        proto::{GetSandboxRequest, PushSandboxLogsRequest},
    };
    let server = HostEndpoint::start().await;
    let policy = policy(server.port);
    let image = std::env::var("OPENSHELL_TEST_PYTHON_IMAGE")
        .unwrap_or_else(|_| openshell_e2e::harness::sandbox::E2E_WORKLOAD_IMAGE.into());
    let mut sandbox = SandboxGuard::create_detached_main_with_args(
        &[
            "--policy",
            policy.path().to_str().unwrap(),
            "--from",
            &image,
        ],
        &["sh", "-c", COUNTER_MAIN],
    )
    .await
    .expect("create logging sandbox");
    let mut client = connect().await;
    emit(&sandbox, server.port, "compat-supervisor-only").await;
    history(&mut client, &sandbox, "compat-supervisor-only").await;
    let mut supervisor_stream = watch(&mut client, &sandbox, "").await;
    let supervisor_cursor = find_cursor(&mut supervisor_stream, "compat-supervisor-only").await;
    emit(&sandbox, server.port, "compat-supervisor-follow").await;
    find_cursor(&mut supervisor_stream, "compat-supervisor-follow").await;
    drop(supervisor_stream);
    let mut resumed = watch(&mut client, &sandbox, &supervisor_cursor).await;
    find_cursor(&mut resumed, "compat-supervisor-follow").await;
    drop(resumed);
    eprintln!("PASS: supervisor fallback history, follow and resume");

    let id = client
        .get_sandbox(GetSandboxRequest {
            name: sandbox.name.clone(),
            workspace_scope: Some(workspace_selector("default")),
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap()
        .object_id()
        .to_string();
    // Read launch credentials only inside this owned test fixture. Never print
    // Secret payloads or bearer tokens into test output.
    let secrets = kubectl_json(&[
        "get",
        "secret",
        "--all-namespaces",
        "-l",
        &format!("openshell.ai/sandbox-id={id},openshell.ai/component=supervisor-bootstrap"),
        "-o",
        "json",
    ])
    .await;
    let material = secrets["items"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|secret| {
            let data = secret["data"].as_object()?;
            let (encoded, shared) = data
                .get("auth.json")
                .map(|data| (data, false))
                .or_else(|| data.get("instance.json").map(|data| (data, true)))?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded.as_str()?)
                .ok()?;
            let bundle: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
            if shared {
                bundle
                    .get("auth")?
                    .get("gateway_token")?
                    .as_str()
                    .map(str::to_string)
            } else {
                bundle.get("gateway_token")?.as_str().map(str::to_string)
            }
        })
        .expect("sandbox launch gateway token in owned fixture");
    let bearer: tonic::metadata::MetadataValue<_> = format!("Bearer {material}")
        .parse()
        .expect("bearer metadata");
    let push = |batch: PushSandboxLogsRequest| {
        let mut request = tonic::Request::new(tokio_stream::iter([batch]));
        request
            .metadata_mut()
            .insert("authorization", bearer.clone());
        request
    };
    let batch = |message: &str| PushSandboxLogsRequest {
        sandbox_id: id.clone(),
        logs: vec![SandboxLogLine {
            sandbox_id: "ignored-untrusted-id".into(),
            level: "INFO".into(),
            message: message.into(),
            event_time: openshell_core::time::timestamp_from_millis(openshell_core::time::now_ms())
                .ok(),
            ..Default::default()
        }],
    };
    client
        .push_sandbox_logs(push(batch("compat-gateway-first")))
        .await
        .unwrap();
    let request = || GetSandboxLogsRequest {
        sandbox: sandbox.name.clone(),
        workspace_scope: Some(workspace_selector("default")),
        sources: vec!["sandbox".into()],
        ..Default::default()
    };
    let logs = client
        .get_sandbox_logs(request())
        .await
        .unwrap()
        .into_inner()
        .logs;
    assert!(logs.iter().any(|log| log.message == "compat-gateway-first"));
    assert!(
        !logs
            .iter()
            .any(|log| log.message.contains("compat-supervisor-only")),
        "gateway history takes priority over supervisor history"
    );
    let filtered = client
        .get_sandbox_logs(GetSandboxLogsRequest {
            min_level: "ERROR".into(),
            ..request()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        filtered.logs.is_empty(),
        "filtering must not switch to the supervisor"
    );
    let mut stream = watch(&mut client, &sandbox, "").await;
    let gateway_cursor = find_cursor(&mut stream, "compat-gateway-first").await;
    client
        .push_sandbox_logs(push(batch("compat-gateway-follow")))
        .await
        .unwrap();
    find_cursor(&mut stream, "compat-gateway-follow").await;
    drop(stream);
    let mut resumed = watch(&mut client, &sandbox, &gateway_cursor).await;
    find_cursor(&mut resumed, "compat-gateway-follow").await;
    drop(resumed);
    eprintln!("PASS: deprecated ingestion, gateway priority, filters, follow and resume");
    // A compatible supervisor's accepted hello retires the legacy source.
    // Use the sandbox's authenticated session protocol, then let its real
    // supervisor reconnect; no workload or supervisor Pod is replaced.
    let gateway = pod(GATEWAY_SELECTOR).await;
    let gateway_logs = kubectl(&[
        "-n",
        &release_namespace(),
        "logs",
        gateway["metadata"]["name"].as_str().unwrap(),
        "-c",
        "openshell-gateway",
        "--tail=500",
    ])
    .await;
    let owner = gateway_logs
        .lines()
        .rev()
        .find(|line| line.contains(&format!("supervisor session: accepted sandbox_id={id} ")))
        .expect("current supervisor identity in gateway session log");
    let field = |name: &str| {
        owner
            .split_whitespace()
            .find_map(|field| field.strip_prefix(name))
            .expect("supervisor session field")
            .trim_matches('"')
    };
    let instance_id = field("instance_id=").to_string();
    let connection_epoch = field("connection_epoch=").parse::<u64>().unwrap() + 1;
    let (hello_tx, hello_rx) = tokio::sync::mpsc::channel(4);
    hello_tx
        .send(openshell_core::proto::SupervisorMessage {
            payload: Some(openshell_core::proto::supervisor_message::Payload::Hello(
                openshell_core::proto::SupervisorHello {
                    sandbox_id: id.clone(),
                    instance_id,
                    connection_epoch,
                    supports_log_retrieval: true,
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let mut upgrade_request =
        tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(hello_rx));
    upgrade_request
        .metadata_mut()
        .insert("authorization", bearer.clone());
    let mut upgrade = client
        .connect_supervisor(upgrade_request)
        .await
        .expect("connect upgraded supervisor")
        .into_inner();
    let accepted = timeout(Duration::from_secs(30), upgrade.message())
        .await
        .unwrap()
        .unwrap()
        .expect("accepted supervisor hello");
    assert!(matches!(
        accepted.payload,
        Some(openshell_core::proto::gateway_message::Payload::SessionAccepted(_))
    ));
    drop(upgrade);
    drop(hello_tx);
    history(&mut client, &sandbox, "compat-supervisor-only").await;
    let expired = client
        .watch_sandbox(WatchSandboxRequest {
            sandbox: sandbox.name.clone(),
            workspace_scope: Some(workspace_selector("default")),
            follow_logs: true,
            resume_after_cursor: gateway_cursor,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(expired.code(), tonic::Code::OutOfRange);
    let fresh = client
        .get_sandbox_logs(request())
        .await
        .unwrap()
        .into_inner()
        .logs;
    assert!(
        !fresh
            .iter()
            .any(|line| line.message.starts_with("compat-gateway-"))
    );
    assert_eq!(
        client
            .push_sandbox_logs(push(batch("late-legacy-after-upgrade")))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    emit(&sandbox, server.port, "compat-after-upgrade").await;
    history(&mut client, &sandbox, "compat-after-upgrade").await;
    eprintln!(
        "PASS: supervisor upgrade retires gateway history, fences late legacy pushes and restores fresh log reads"
    );
    sandbox.cleanup().await;
}
