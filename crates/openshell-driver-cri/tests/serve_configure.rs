// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Runs the real `openshell-driver-cri` binary through `serve` and
//! `preflight` against an in-process fake CRI runtime.

use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use hyper_util::rt::TokioIo;
use openshell_core::proto::compute::v1::compute_driver_client::ComputeDriverClient;
use openshell_core::proto::compute::v1::compute_driver_configuration_updates_client::ComputeDriverConfigurationUpdatesClient;
use openshell_core::proto::compute::v1::{
    GetCapabilitiesRequest, UpdateSandboxConfigurationRequest,
};
// The fake runtime refers to the generated stubs as `crate::cri`.
use openshell_driver_cri::cri;
use openshell_driver_sdk::launch::proto::driver_launch_client::DriverLaunchClient;
use openshell_driver_sdk::launch::{ConfigureRequest, GetLaunchInfoRequest, PROTOCOL_VERSION};
use tonic::Code;
use tonic::transport::{Channel, Endpoint};

#[path = "support/fake_cri.rs"]
mod fake_cri;

const BIN: &str = env!("CARGO_BIN_EXE_openshell-driver-cri");

fn command(args: &[&str], table: &str, dir: &Path) -> Command {
    let stdin = dir.join("table.toml");
    std::fs::write(&stdin, table).unwrap();
    let mut command = Command::new(BIN);
    command
        .args(args)
        .stdin(std::fs::File::open(stdin).unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

fn run(args: &[&str], table: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    command(args, table, dir.path()).output().unwrap()
}

async fn run_async(args: &[&str], table: &str) -> Output {
    let args: Vec<String> = args.iter().map(ToString::to_string).collect();
    let table = table.to_string();
    tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&args, &table)
    })
    .await
    .unwrap()
}

fn report_of(output: &Output) -> openshell_driver_sdk::StartReport {
    let stdout = String::from_utf8_lossy(&output.stdout);
    openshell_driver_sdk::StartReport::from_output(&stdout)
        .unwrap_or_else(|| panic!("no report line in: {stdout}"))
}

struct Serving {
    child: Child,
    channel: Channel,
    _dir: tempfile::TempDir,
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn connect(path: &Path) -> Option<Channel> {
    let path = path.to_path_buf();
    Endpoint::try_from("http://localhost")
        .unwrap()
        .connect_with_connector(tower::service_fn(move |_| {
            let path = path.clone();
            async move {
                Ok::<_, std::io::Error>(TokioIo::new(tokio::net::UnixStream::connect(path).await?))
            }
        }))
        .await
        .ok()
}

async fn serve() -> Serving {
    let dir = tempfile::tempdir().unwrap();
    let cri_socket = fake_cri::FakeCri::new().serve(dir.path());
    let socket = dir.path().join("driver.sock");
    let table = format!(
        "socket_path = \"{}\"\nstate_dir = \"{}\"\n",
        cri_socket.display(),
        dir.path().join("state").display()
    );
    let mut child = command(
        &[
            "serve",
            "--bind-socket",
            socket.to_str().unwrap(),
            "--expected-peer-pid",
            &std::process::id().to_string(),
        ],
        &table,
        dir.path(),
    )
    .spawn()
    .unwrap();
    let deadline = Instant::now() + Duration::from_mins(1);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("driver exited early: {status}");
        }
        if let Some(channel) = connect(&socket).await {
            return Serving {
                child,
                channel,
                _dir: dir,
            };
        }
        assert!(
            Instant::now() < deadline,
            "driver never accepted a connection"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn configure(version: u32) -> ConfigureRequest {
    ConfigureRequest {
        protocol_version: version,
        gateway: Some(openshell_driver_sdk::launch::GatewayContext {
            gateway_port: 8080,
            bind_address: "127.0.0.1:8080".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn launch_info_answers_and_compute_calls_wait_for_configure() {
    let serving = serve().await;
    let info = DriverLaunchClient::new(serving.channel.clone())
        .get_launch_info(GetLaunchInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.driver_name, "cri");
    assert_eq!(info.protocol_versions, [PROTOCOL_VERSION]);

    let status = ComputeDriverClient::new(serving.channel.clone())
        .get_capabilities(GetCapabilitiesRequest::default())
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::Unavailable);
    let status = ComputeDriverConfigurationUpdatesClient::new(serving.channel.clone())
        .update_sandbox_configuration(UpdateSandboxConfigurationRequest::default())
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::Unavailable);
}

#[tokio::test]
async fn a_failed_configure_leaves_the_driver_running_for_a_retry() {
    let mut serving = serve().await;
    let mut client = DriverLaunchClient::new(serving.channel.clone());
    let unsupported = client
        .configure(configure(PROTOCOL_VERSION + 1))
        .await
        .unwrap_err();
    assert_eq!(unsupported.code(), Code::FailedPrecondition);

    // The fake runtime has no trusted images to pull, and an unprivileged
    // test cannot own sandbox state, so construction fails here.
    let failed = client
        .configure(configure(PROTOCOL_VERSION))
        .await
        .unwrap_err();
    assert_ne!(failed.code(), Code::Ok);
    assert!(serving.child.try_wait().unwrap().is_none());
    let still_unavailable = ComputeDriverClient::new(serving.channel.clone())
        .get_capabilities(GetCapabilitiesRequest::default())
        .await
        .unwrap_err();
    assert_eq!(still_unavailable.code(), Code::Unavailable);
}

const SERVE_ARGS: [&str; 5] = [
    "serve",
    "--bind-socket",
    "/nonexistent/driver.sock",
    "--expected-peer-pid",
    "1",
];

#[test]
fn an_invalid_table_exits_with_the_config_code_and_one_json_line() {
    let output = run(&SERVE_ARGS, "no_such_key = 1");
    assert_eq!(output.status.code(), Some(78));
    let report = report_of(&output);
    assert_eq!(report.kind, openshell_driver_sdk::StartKind::InvalidConfig);
    assert!(report.reason.contains("no_such_key"), "{}", report.reason);
}

#[test]
fn an_unreachable_socket_exits_as_unavailable() {
    let output = run(&SERVE_ARGS, "socket_path = \"/nonexistent/cri.sock\"");
    assert_eq!(output.status.code(), Some(69));
    assert_eq!(
        report_of(&output).kind,
        openshell_driver_sdk::StartKind::Unavailable
    );
}

#[tokio::test]
async fn a_runtime_without_network_ready_exits_as_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let fake = fake_cri::FakeCri::new();
    fake.state.lock().unwrap().network_ready = false;
    let socket = fake.serve(dir.path());
    let output = run_async(
        &SERVE_ARGS,
        &format!("socket_path = \"{}\"", socket.display()),
    )
    .await;
    assert_eq!(output.status.code(), Some(69));
    let report = report_of(&output);
    assert!(
        report.reason.contains("NetworkReady=false"),
        "{}",
        report.reason
    );
    assert!(report.reason.contains("CNI"), "{}", report.reason);
}

#[test]
fn preflight_accepts_a_valid_table_without_contacting_the_runtime() {
    let table = "socket_path = \"/nonexistent/cri.sock\"\nsandbox_label = \"example\"\nruntime_handler = \"runsc\"\n";
    let output = run(&["preflight"], table);
    assert_eq!(output.status.code(), Some(0), "{:?}", output.stdout);
    assert_eq!(run(&["preflight"], "").status.code(), Some(0));
}

#[test]
fn preflight_rejects_unknown_and_gateway_owned_keys() {
    for table in ["no_such_key = 1", "allow_driver_config = true"] {
        let output = run(&["preflight"], table);
        assert_eq!(output.status.code(), Some(78), "{table}");
        assert_eq!(
            report_of(&output).kind,
            openshell_driver_sdk::StartKind::InvalidConfig
        );
    }
}

#[test]
fn other_invocations_print_usage() {
    let output = Command::new(BIN).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
}
