// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::os::unix::fs::PermissionsExt as _;

use openshell_core::jwt::{
    CredentialEpoch, SandboxLaunchAuthentication, SecretJwt, SessionVerificationKey,
    SupervisorAuthBundle,
};
use openshell_core::proto::compute::v1::{
    DriverSandboxSpec, GpuResourceRequirements, ResourceRequirements,
};

use super::*;

#[path = "../../tests/support/fake_cri.rs"]
mod fake_cri;

use fake_cri::FakeCri;

const IMAGE: &str = "example.test/workload:1";
const IMAGE_ID: &str = "sha256:workload";
const RUNTIME_IMAGE_ID: &str = "sha256:runtime";
const SUPERVISOR_IMAGE_ID: &str = "sha256:supervisor";

pub fn launch_authentication(generation: &str) -> Vec<u8> {
    serde_json::to_vec(&SandboxLaunchAuthentication {
        supervisor: SupervisorAuthBundle {
            session_id: openshell_core::SandboxSessionId::new(),
            runtime_generation: openshell_core::sandbox_generation::SandboxGenerationId::parse(
                generation,
            )
            .unwrap(),
            session_rotation: openshell_core::jwt::SessionRotation::new(1).unwrap(),
            auth_epoch: CredentialEpoch::new(1).unwrap(),
            gateway_token: SecretJwt::parse("gateway.token.value").unwrap(),
            gateway_expires_at: i64::MAX,
            sandbox_token: SecretJwt::parse("sandbox.token.value").unwrap(),
            sandbox_expires_at: i64::MAX,
            ssh_host_private_key: None,
            traces_otlp_headers: None,
            ocsf_otlp_headers: None,
            agent_otlp_headers: None,
            otlp_tls: Vec::new(),
            traces_otlp_tls: None,
            ocsf_otlp_tls: None,
            agent_otlp_tls: None,
        },
        gateway_id: "gateway-test".to_string(),
        verification_keys: vec![SessionVerificationKey {
            key_id: "test-key".to_string(),
            public_key_pem: b"public-key".to_vec(),
        }],
    })
    .unwrap()
}

/// The caller's identity, or a non-root one when tests run as root.
fn test_owner() -> Owner {
    let uid = nix::unistd::geteuid().as_raw();
    let gid = nix::unistd::getegid().as_raw();
    if uid == 0 || gid == 0 {
        Owner {
            uid: 1000,
            gid: 1000,
        }
    } else {
        Owner { uid, gid }
    }
}

#[allow(clippy::unnecessary_wraps)]
fn isolated_routes(_netns: &Path) -> Result<isolation::RouteTables, String> {
    Ok(isolation::RouteTables {
        ipv4: "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t000012C6\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n".to_string(),
        ipv6: String::new(),
    })
}

#[allow(clippy::unnecessary_wraps)]
fn routed(_netns: &Path) -> Result<isolation::RouteTables, String> {
    Ok(isolation::RouteTables {
        ipv4: "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t010012C6\t0003\t0\t0\t0\t00000000\t0\t0\t0\n".to_string(),
        ipv6: String::new(),
    })
}

fn runtime_config(state_dir: &Path, read_routes: RouteReader) -> RuntimeConfig {
    RuntimeConfig {
        allow_driver_config: false,
        resource_admission: openshell_core::resource_admission::ResourceAdmissionConfig::default(),
        default_image: IMAGE.to_string(),
        image_pull_policy: ImagePullPolicy::IfNotPresent,
        namespace: "test".to_string(),
        state_dir: state_dir.to_path_buf(),
        runtime_handler: "runc".to_string(),
        stop_timeout_secs: 1,
        log_level: "info".to_string(),
        sandbox_runtime_image_id: RUNTIME_IMAGE_ID.to_string(),
        supervisor_image_id: SUPERVISOR_IMAGE_ID.to_string(),
        supervisor_grpc_endpoint: "http://127.0.0.1:18080".to_string(),
        host_gateway_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        supervisor_otlp: openshell_core::sandbox_env::SupervisorOtlp::default(),
        supervisor_gateway_name: Some("gw".to_string()),
        ssh_socket_path: "/run/openshell/ssh.sock".to_string(),
        guest_tls_ca: None,
        sandbox_pids_limit: std::num::NonZeroI64::new(512),
        upstream_proxy: UpstreamProxyConfig::default(),
        proxy_ca_bundle: None,
        ipv6_egress: SupervisorIpv6EgressConfig::default(),
        network_trust: None,
        supervisor_owner: test_owner(),
        supervisor_dials: false,
        read_routes,
    }
}

fn fake() -> FakeCri {
    let owner = test_owner();
    FakeCri::new()
        .with_image(IMAGE, IMAGE_ID, &format!("{}:{}", owner.uid, owner.gid))
        .with_image(RUNTIME_IMAGE_ID, RUNTIME_IMAGE_ID, "")
        .with_image(SUPERVISOR_IMAGE_ID, SUPERVISOR_IMAGE_ID, "")
}

struct Harness {
    driver: CriComputeDriver,
    fake: FakeCri,
    dir: tempfile::TempDir,
}

async fn harness_with(fake: FakeCri, read_routes: RouteReader) -> Harness {
    harness_with_config(fake, read_routes, |_| {}).await
}

async fn harness_with_config(
    fake: FakeCri,
    read_routes: RouteReader,
    adjust: impl FnOnce(&mut RuntimeConfig),
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let socket = fake.serve(dir.path());
    let (client, runtime) = crate::client::connect_and_check(Some(&socket))
        .await
        .unwrap();
    assert_eq!(runtime.name, "fake");
    let state_dir = dir.path().join("state");
    let mut config = runtime_config(&state_dir, read_routes);
    adjust(&mut config);
    let driver = CriComputeDriver::start(client, runtime, config)
        .await
        .unwrap();
    Harness { driver, fake, dir }
}

async fn harness() -> Harness {
    harness_with(fake(), isolated_routes).await
}

fn sandbox(id: &str, generation: &str) -> DriverSandbox {
    DriverSandbox {
        id: id.to_string(),
        name: format!("name-{id}"),
        workspace: "ws".to_string(),
        namespace: String::new(),
        spec: Some(DriverSandboxSpec {
            template: Some(DriverSandboxTemplate {
                image: IMAGE.to_string(),
                ..Default::default()
            }),
            launch_authentication: launch_authentication(generation),
            ..Default::default()
        }),
        status: None,
    }
}

fn ready_reason(sandbox: &DriverSandbox) -> (String, String) {
    let condition = sandbox
        .status
        .as_ref()
        .unwrap()
        .conditions
        .iter()
        .find(|condition| condition.r#type == "Ready")
        .unwrap();
    (condition.status.clone(), condition.reason.clone())
}

async fn wait_for_reason(driver: &CriComputeDriver, id: &str, expected: &str) -> DriverSandbox {
    for _ in 0..200 {
        if let Some(sandbox) = driver.get_sandbox_snapshot(id, "").await.unwrap()
            && ready_reason(&sandbox).1 == expected
        {
            return sandbox;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let last = driver.get_sandbox_snapshot(id, "").await.unwrap();
    panic!("sandbox {id} never reported {expected}: {last:?}");
}

fn role_of(labels: &HashMap<String, String>) -> &str {
    labels
        .get(spec::LABEL_ISOLATION_ROLE)
        .map_or("", String::as_str)
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[tokio::test]
async fn lifecycle_creates_two_pods_restarts_and_deletes_everything() {
    let harness = harness().await;
    let driver = &harness.driver;
    let request = sandbox("sb-life", "generation-1");
    driver.create_sandbox_inner(&request).await.unwrap();
    assert_eq!(
        driver
            .create_sandbox_inner(&request)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::AlreadyExists
    );
    let ready = wait_for_reason(driver, "sb-life", "BackendReady").await;
    assert_eq!(ready_reason(&ready).0, "True");

    let pods = harness.fake.pods();
    assert_eq!(pods.len(), 2);
    for pod in &pods {
        assert_eq!(pod.handler, "runc");
        let security = pod
            .config
            .linux
            .as_ref()
            .unwrap()
            .security_context
            .as_ref()
            .unwrap();
        let network = security.namespace_options.as_ref().unwrap().network;
        match role_of(&pod.config.labels) {
            ROLE_SANDBOX => assert_eq!(network, cri::NamespaceMode::Pod as i32),
            ROLE_SUPERVISOR => assert_eq!(network, cri::NamespaceMode::Node as i32),
            other => panic!("unexpected role {other}"),
        }
        assert_eq!(
            security.selinux_options.as_ref().unwrap().level,
            spec::selinux_level("test", "sb-life")
        );
    }
    let containers = harness.fake.containers();
    assert_eq!(containers.len(), 2);
    let workload = containers
        .iter()
        .find(|container| role_of(&container.config.labels) == ROLE_SANDBOX)
        .unwrap();
    assert_eq!(workload.config.image.as_ref().unwrap().image, IMAGE_ID);
    let resources = workload
        .config
        .linux
        .as_ref()
        .unwrap()
        .resources
        .as_ref()
        .unwrap();
    assert_eq!(resources.unified["pids.max"], "512");
    let supervisor = containers
        .iter()
        .find(|container| role_of(&container.config.labels) == ROLE_SUPERVISOR)
        .unwrap();
    assert_eq!(
        supervisor.config.image.as_ref().unwrap().image,
        SUPERVISOR_IMAGE_ID
    );
    let environment: HashMap<_, _> = supervisor
        .config
        .envs
        .iter()
        .map(|kv| {
            (
                kv.key.as_str(),
                String::from_utf8_lossy(&kv.value).into_owned(),
            )
        })
        .collect();
    assert_eq!(
        environment[openshell_core::sandbox_env::ENDPOINT],
        "http://127.0.0.1:18080"
    );
    assert_eq!(
        environment[openshell_core::sandbox_env::SANDBOX_ID],
        "sb-life"
    );
    assert!(
        supervisor
            .config
            .args
            .contains(&format!("{SUPERVISOR_STATE_MOUNT_PATH}/auth.json"))
    );

    // State: secrets are private and only the supervisor directory holds the
    // supervisor credentials.
    let paths = driver.paths("sb-life").unwrap();
    assert_eq!(mode(paths.root()), 0o700);
    assert_eq!(mode(&paths.supervisor().join("auth.json")), 0o400);
    assert_eq!(mode(&paths.channel_sandbox().join(BOOTSTRAP_FILE)), 0o400);
    assert_eq!(mode(&paths.channel_sandbox().join(PRIVATE_KEY_FILE)), 0o400);
    assert!(!paths.channel().join("auth.json").exists());
    let descriptor = read_descriptor(&paths).unwrap();
    assert_eq!(
        descriptor.resource_claims[isolation::CLAIM_CONTAINER_ID],
        workload.id
    );
    assert_eq!(
        descriptor.host_gateway_ip,
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );

    // Stop keeps the workload pod and its stopped container.
    driver.stop_sandbox("sb-life", "").await.unwrap();
    let stopped = driver
        .get_sandbox_snapshot("sb-life", "")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ready_reason(&stopped).0, "False");
    assert_eq!(ready_reason(&stopped).1, CONDITION_RUNTIME_RESTART);
    assert_eq!(harness.fake.pods().len(), 1);
    assert!(paths.workspace().is_dir());

    // Start replaces the exited container and binds a new generation to it.
    assert!(
        driver
            .start_sandbox(
                "sb-life",
                "",
                "generation-2",
                &launch_authentication("generation-2")
            )
            .await
            .unwrap()
    );
    let restarted = wait_for_reason(driver, "sb-life", "BackendReady").await;
    let new_workload = restarted.status.unwrap().instance_id;
    assert_ne!(new_workload, workload.id);
    let containers = harness.fake.containers();
    let replacement = containers
        .iter()
        .find(|container| container.id == new_workload)
        .unwrap();
    assert_eq!(replacement.config.metadata.as_ref().unwrap().attempt, 1);
    let descriptor = read_descriptor(&paths).unwrap();
    assert_eq!(descriptor.generation, "generation-2");
    assert_eq!(
        descriptor.resource_claims[isolation::CLAIM_CONTAINER_ID],
        new_workload
    );
    assert_eq!(harness.fake.pods().len(), 2);

    // A running sandbox keeps its generation.
    assert_eq!(
        driver
            .start_sandbox("sb-life", "", "generation-3", &[])
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );

    assert!(driver.delete_sandbox("sb-life", "").await.unwrap());
    assert!(harness.fake.pods().is_empty());
    assert!(harness.fake.containers().is_empty());
    assert!(!paths.exists());
    assert!(
        driver
            .get_sandbox_snapshot("sb-life", "")
            .await
            .unwrap()
            .is_none()
    );
    assert!(!driver.delete_sandbox("sb-life", "").await.unwrap());
}

#[tokio::test]
async fn an_unconfined_host_network_supervisor_dials_the_runtime() {
    use openshell_sandbox_backend::boundary_protocol::{BoundaryListener, SandboxTransport};
    let harness = harness_with_config(fake(), isolated_routes, |config| {
        config.supervisor_dials = true;
    })
    .await;
    harness
        .driver
        .create_sandbox_inner(&sandbox("sb-dial", "generation-1"))
        .await
        .unwrap();
    wait_for_reason(&harness.driver, "sb-dial", "BackendReady").await;
    let paths = harness.driver.paths("sb-dial").unwrap();
    assert!(matches!(
        read_descriptor(&paths).unwrap().transport,
        SandboxTransport::Unix { socket_path } if socket_path == Path::new(spec::SANDBOX_SOCKET_PATH)
    ));
    assert!(matches!(
        read_boundary(&paths).unwrap().listener,
        BoundaryListener::Unix { .. }
    ));
    assert!(harness.driver.delete_sandbox("sb-dial", "").await.unwrap());
}

#[tokio::test]
async fn a_failed_create_removes_pods_and_state() {
    let fake = fake();
    fake.state.lock().unwrap().fail_create_container = true;
    let harness = harness_with(fake, isolated_routes).await;
    harness
        .driver
        .create_sandbox_inner(&sandbox("sb-fail", "generation-1"))
        .await
        .unwrap();
    let failed = wait_for_reason(&harness.driver, "sb-fail", "ContainerCreateFailed").await;
    assert_eq!(ready_reason(&failed).0, "False");
    assert!(harness.fake.pods().is_empty());
    assert!(harness.fake.containers().is_empty());
    assert!(!harness.driver.paths("sb-fail").unwrap().exists());
    assert!(harness.driver.delete_sandbox("sb-fail", "").await.unwrap());
}

fn assert_nothing_left(harness: &Harness, id: &str) {
    assert!(harness.fake.pods().is_empty(), "{id}: pods left");
    assert!(
        harness.fake.containers().is_empty(),
        "{id}: containers left"
    );
    assert!(
        !harness.driver.paths(id).unwrap().exists(),
        "{id}: state left"
    );
}

async fn wait_for_running(fake: &FakeCri, role: &str) -> fake_cri::FakeContainer {
    for _ in 0..200 {
        if let Some(container) = fake.containers().into_iter().find(|container| {
            role_of(&container.config.labels) == role
                && container.state == cri::ContainerState::ContainerRunning
        }) {
            return container;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no running {role} container");
}

#[tokio::test]
async fn both_pods_are_created_together_and_the_supervisor_starts_after_the_workload() {
    let fake = fake();
    fake.state.lock().unwrap().call_delay = Duration::from_millis(100);
    let harness = harness_with(fake, isolated_routes).await;
    harness
        .driver
        .create_sandbox_inner(&sandbox("sb-overlap", "generation-1"))
        .await
        .unwrap();
    wait_for_reason(&harness.driver, "sb-overlap", "BackendReady").await;
    let calls = harness.fake.calls();
    let at = |call: &str| {
        calls
            .iter()
            .position(|recorded| recorded == call)
            .unwrap_or_else(|| panic!("{call} missing: {calls:?}"))
    };
    // Each pod is requested before the other one exists.
    assert!(at("RunPodSandbox sandbox") < at("RunPodSandbox supervisor done"));
    assert!(at("RunPodSandbox supervisor") < at("RunPodSandbox sandbox done"));
    // The fence check precedes the workload container.
    assert!(at("PodSandboxStatus sandbox") < at("CreateContainer sandbox"));
    // The supervisor container is created during the workload start and
    // started after it.
    assert!(at("CreateContainer supervisor") < at("StartContainer sandbox done"));
    assert!(at("StartContainer sandbox done") < at("StartContainer supervisor"));
    assert_eq!(harness.fake.pods().len(), 2);
    assert!(
        harness
            .driver
            .delete_sandbox("sb-overlap", "")
            .await
            .unwrap()
    );
    assert_nothing_left(&harness, "sb-overlap");
}

#[tokio::test]
async fn a_failed_pod_create_removes_the_other_pod() {
    for (failed, other, reason) in [
        (
            ROLE_SUPERVISOR,
            ROLE_SANDBOX,
            "ControlSupervisorStartFailed",
        ),
        (ROLE_SANDBOX, ROLE_SUPERVISOR, "PodSandboxCreateFailed"),
    ] {
        let fake = fake();
        {
            let mut state = fake.state.lock().unwrap();
            state.call_delay = Duration::from_millis(50);
            state.fail_calls.insert(format!("RunPodSandbox {failed}"));
        }
        let harness = harness_with(fake, isolated_routes).await;
        let id = format!("sb-pod-{failed}");
        harness
            .driver
            .create_sandbox_inner(&sandbox(&id, "generation-1"))
            .await
            .unwrap();
        wait_for_reason(&harness.driver, &id, reason).await;
        assert!(
            harness
                .fake
                .calls()
                .contains(&format!("RunPodSandbox {other} done"))
        );
        assert_nothing_left(&harness, &id);
        assert!(harness.driver.delete_sandbox(&id, "").await.unwrap());
    }
}

#[tokio::test]
async fn a_failure_after_both_pods_exist_removes_everything() {
    for (call, reason) in [
        ("CreateContainer sandbox", "ContainerCreateFailed"),
        ("CreateContainer supervisor", "ControlSupervisorStartFailed"),
        ("StartContainer sandbox", "ContainerStartFailed"),
        ("StartContainer supervisor", "ControlSupervisorStartFailed"),
    ] {
        let fake = fake();
        fake.state
            .lock()
            .unwrap()
            .fail_calls
            .insert(call.to_string());
        let harness = harness_with(fake, isolated_routes).await;
        harness
            .driver
            .create_sandbox_inner(&sandbox("sb-late", "generation-1"))
            .await
            .unwrap();
        wait_for_reason(&harness.driver, "sb-late", reason).await;
        assert!(
            harness
                .fake
                .calls()
                .contains(&"RunPodSandbox supervisor done".to_string()),
            "{call}"
        );
        assert_nothing_left(&harness, "sb-late");
    }
}

#[tokio::test]
async fn a_stop_during_provisioning_stops_the_sandbox_and_start_recovers_it() {
    let fake = fake();
    fake.state.lock().unwrap().hold_ready = true;
    let harness = harness_with(fake, isolated_routes).await;
    let driver = &harness.driver;
    driver
        .create_sandbox_inner(&sandbox("sb-stop", "generation-1"))
        .await
        .unwrap();
    wait_for_running(&harness.fake, ROLE_SUPERVISOR).await;
    driver.stop_sandbox("sb-stop", "").await.unwrap();
    assert!(driver.pending.lock().await.is_empty());
    let pods = harness.fake.pods();
    assert_eq!(pods.len(), 1);
    assert_eq!(role_of(&pods[0].config.labels), ROLE_SANDBOX);
    let containers = harness.fake.containers();
    assert_eq!(containers.len(), 1);
    assert_eq!(containers[0].state, cri::ContainerState::ContainerExited);

    harness.fake.state.lock().unwrap().hold_ready = false;
    assert!(
        driver
            .start_sandbox(
                "sb-stop",
                "",
                "generation-2",
                &launch_authentication("generation-2")
            )
            .await
            .unwrap()
    );
    wait_for_reason(driver, "sb-stop", "BackendReady").await;
    assert_eq!(harness.fake.pods().len(), 2);
    assert!(driver.delete_sandbox("sb-stop", "").await.unwrap());
    assert_nothing_left(&harness, "sb-stop");
}

#[tokio::test]
async fn a_delete_during_provisioning_removes_everything() {
    let fake = fake();
    fake.state.lock().unwrap().hold_ready = true;
    let harness = harness_with(fake, isolated_routes).await;
    harness
        .driver
        .create_sandbox_inner(&sandbox("sb-cancel", "generation-1"))
        .await
        .unwrap();
    wait_for_running(&harness.fake, ROLE_SUPERVISOR).await;
    assert!(
        harness
            .driver
            .delete_sandbox("sb-cancel", "")
            .await
            .unwrap()
    );
    assert!(harness.driver.pending.lock().await.is_empty());
    assert_nothing_left(&harness, "sb-cancel");
}

#[tokio::test]
async fn readiness_fails_when_the_supervisor_or_workload_exits() {
    for (role, message) in [
        (
            ROLE_SUPERVISOR,
            "CRI supervisor exited before becoming ready",
        ),
        (
            ROLE_SANDBOX,
            "CRI sandbox exited before supervisor became ready",
        ),
    ] {
        let fake = fake();
        fake.state.lock().unwrap().hold_ready = true;
        let harness = harness_with(fake, isolated_routes).await;
        let id = format!("sb-exit-{role}");
        harness
            .driver
            .create_sandbox_inner(&sandbox(&id, "generation-1"))
            .await
            .unwrap();
        wait_for_running(&harness.fake, ROLE_SUPERVISOR).await;
        let exited = wait_for_running(&harness.fake, role).await;
        let start = std::time::Instant::now();
        {
            let mut state = harness.fake.state.lock().unwrap();
            let container = state.containers.get_mut(&exited.id).unwrap();
            container.state = cri::ContainerState::ContainerExited;
            container.exit_code = 1;
        }
        let failed = wait_for_reason(&harness.driver, &id, "ControlSupervisorStartFailed").await;
        assert!(start.elapsed() < Duration::from_secs(2), "{role}");
        let condition = &failed.status.unwrap().conditions[0];
        assert!(condition.message.contains(message), "{}", condition.message);
        assert_nothing_left(&harness, &id);
    }
}

#[tokio::test]
async fn a_workload_pod_with_a_route_off_the_host_is_rejected() {
    let harness = harness_with(fake(), routed).await;
    harness
        .driver
        .create_sandbox_inner(&sandbox("sb-routed", "generation-1"))
        .await
        .unwrap();
    let failed = wait_for_reason(&harness.driver, "sb-routed", "OuterFenceRejected").await;
    let message = &failed.status.unwrap().conditions[0].message;
    assert!(message.contains("routes off the host"), "{message}");
    assert!(harness.fake.pods().is_empty());
    assert!(harness.fake.containers().is_empty());
}

#[tokio::test]
async fn images_follow_the_pull_policy() {
    let fake = fake().with_pullable("example.test/remote:1", "sha256:remote", "4000:4000");
    let harness = harness_with(fake, isolated_routes).await;
    let metadata = harness
        .driver
        .ensure_image("sb", "example.test/remote:1")
        .await
        .unwrap();
    assert_eq!(metadata.id, "sha256:remote");
    assert_eq!(metadata.user, "4000:4000");
    assert_eq!(
        harness.fake.state.lock().unwrap().pulls,
        ["example.test/remote:1"]
    );
    // Present images are not pulled again under IfNotPresent.
    harness.driver.ensure_image("sb", IMAGE).await.unwrap();
    assert_eq!(harness.fake.state.lock().unwrap().pulls.len(), 1);
    let error = harness
        .driver
        .ensure_image("sb", "example.test/missing:1")
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
}

#[tokio::test]
async fn unsupported_requests_are_rejected_before_anything_is_created() {
    let harness = harness().await;
    let config = &harness.driver.config;
    let mut gpu = sandbox("sb-gpu", "generation-1");
    gpu.spec.as_mut().unwrap().resource_requirements = Some(ResourceRequirements {
        gpu: Some(GpuResourceRequirements { count: Some(1) }),
    });
    let mut mounts = sandbox("sb-mounts", "generation-1");
    mounts
        .spec
        .as_mut()
        .unwrap()
        .template
        .as_mut()
        .unwrap()
        .driver_config = Some(prost_types::Struct {
        fields: std::iter::once((
            "mounts".to_string(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::ListValue(
                    prost_types::ListValue { values: Vec::new() },
                )),
            },
        ))
        .collect(),
    });
    let mut userns = sandbox("sb-userns", "generation-1");
    userns
        .spec
        .as_mut()
        .unwrap()
        .template
        .as_mut()
        .unwrap()
        .user_namespaces = Some(true);
    let mut no_image = sandbox("sb-noimage", "generation-1");
    no_image
        .spec
        .as_mut()
        .unwrap()
        .template
        .as_mut()
        .unwrap()
        .image = String::new();
    let mut no_auth = sandbox("sb-noauth", "generation-1");
    no_auth.spec.as_mut().unwrap().launch_authentication = Vec::new();

    for request in [&gpu, &mounts, &userns, &no_image] {
        assert!(
            CriComputeDriver::validated_sandbox(request, config).is_err(),
            "{}",
            request.id
        );
    }
    for request in [gpu, mounts, userns, no_image, no_auth] {
        assert!(harness.driver.create_sandbox_inner(&request).await.is_err());
    }
    assert!(harness.fake.pods().is_empty());
    assert!(
        state::sandbox_ids(&config.state_dir, &config.namespace)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn startup_removes_orphaned_state_and_supervisors() {
    let fake = fake();
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let orphan = SandboxPaths::new(&state_dir, "test", "orphan").unwrap();
    orphan.create(test_owner(), test_owner()).unwrap();
    let socket = fake.serve(dir.path());
    let (client, runtime) = crate::client::connect_and_check(Some(&socket))
        .await
        .unwrap();
    let identity = PodIdentity {
        sandbox_id: "orphan",
        sandbox_name: "orphan",
        workspace: "ws",
        namespace: "test",
        selinux_level: "s0:c1,c2",
    };
    client
        .run_pod_sandbox(spec::supervisor_pod_config(&identity, &orphan, "n"), "")
        .await
        .unwrap();
    let other = PodIdentity {
        namespace: "other",
        ..identity
    };
    client
        .run_pod_sandbox(spec::supervisor_pod_config(&other, &orphan, "n"), "")
        .await
        .unwrap();
    let _driver =
        CriComputeDriver::start(client, runtime, runtime_config(&state_dir, isolated_routes))
            .await
            .unwrap();
    assert!(!orphan.exists());
    // Pods of another sandbox label are left alone.
    let pods = fake.pods();
    assert_eq!(pods.len(), 1);
    assert_eq!(
        pods[0].config.labels[openshell_core::driver_utils::LABEL_SANDBOX_NAMESPACE],
        "other"
    );
}

#[tokio::test]
async fn a_supervisor_exit_fails_the_sandbox_closed() {
    let harness = harness().await;
    let driver = &harness.driver;
    driver
        .create_sandbox_inner(&sandbox("sb-crash", "generation-1"))
        .await
        .unwrap();
    wait_for_reason(driver, "sb-crash", "BackendReady").await;
    let supervisor = harness
        .fake
        .containers()
        .into_iter()
        .find(|container| role_of(&container.config.labels) == ROLE_SUPERVISOR)
        .unwrap();
    {
        let mut state = harness.fake.state.lock().unwrap();
        let container = state.containers.get_mut(&supervisor.id).unwrap();
        container.state = cri::ContainerState::ContainerExited;
        container.exit_code = 1;
    }
    let mut stopped = false;
    for _ in 0..200 {
        let workload = harness
            .fake
            .containers()
            .into_iter()
            .find(|container| role_of(&container.config.labels) == ROLE_SANDBOX);
        if workload.is_some_and(|container| container.state == cri::ContainerState::ContainerExited)
        {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(stopped, "the workload must stop when its supervisor exits");
    assert!(
        driver
            .failures
            .lock()
            .await
            .get("sb-crash")
            .is_some_and(|failure| failure.reason == "ControlSupervisorExited")
    );
    let _ = harness.dir.path();
}

#[test]
fn exit_classification_distinguishes_signal_kills_from_application_exits() {
    let status = |exit_code, reason: &str| cri::ContainerStatus {
        exit_code,
        reason: reason.to_string(),
        ..Default::default()
    };
    assert_eq!(
        exit_classification(Some(&status(137, "Error"))).0,
        CONDITION_RUNTIME_RESTART
    );
    assert_eq!(
        exit_classification(Some(&status(143, "Error"))).0,
        CONDITION_RUNTIME_RESTART
    );
    assert_eq!(
        exit_classification(Some(&status(137, "OOMKilled"))).0,
        CONDITION_EXITED
    );
    assert_eq!(
        exit_classification(Some(&status(1, "Error"))).0,
        CONDITION_EXITED
    );
    assert_eq!(exit_classification(None).0, CONDITION_EXITED);
}

#[test]
fn grouping_prefers_the_ready_pod_and_its_newest_container() {
    let labels = PodIdentity {
        sandbox_id: "sb",
        sandbox_name: "sb",
        workspace: "ws",
        namespace: "test",
        selinux_level: "",
    }
    .labels(ROLE_SANDBOX);
    let pod = |id: &str, ready: bool, created_at| cri::PodSandbox {
        id: id.to_string(),
        state: if ready {
            cri::PodSandboxState::SandboxReady as i32
        } else {
            cri::PodSandboxState::SandboxNotready as i32
        },
        created_at,
        labels: labels.clone(),
        ..Default::default()
    };
    let container = |id: &str, pod: &str, created_at| cri::Container {
        id: id.to_string(),
        pod_sandbox_id: pod.to_string(),
        created_at,
        labels: labels.clone(),
        ..Default::default()
    };
    let workloads = group_workloads(
        vec![pod("old", true, 1), pod("new", false, 2)],
        vec![
            container("c1", "old", 1),
            container("c2", "old", 3),
            container("c3", "new", 4),
        ],
    );
    assert_eq!(workloads.len(), 1);
    assert_eq!(workloads[0].pod.id, "old");
    assert_eq!(workloads[0].container.as_ref().unwrap().id, "c2");
}

#[test]
fn log_tails_strip_the_cri_prefix_and_fit_status_headers() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("supervisor.log"),
        "2026-12-01T00:00:00Z stderr F first line\n2026-12-01T00:00:01Z stderr F startup timed out\n",
    )
    .unwrap();
    assert_eq!(
        log_tail(dir.path(), "supervisor"),
        "first line\nstartup timed out"
    );
    assert!(log_tail(dir.path(), "missing").is_empty());
    let long = format!("{}\nstartup timed out", "x".repeat(4096));
    let formatted = format_log_tail(&long);
    assert!(formatted.contains("[truncated]"));
    assert!(formatted.ends_with("startup timed out"));
}

#[test]
fn the_supervisor_endpoint_pins_loopback_for_host_services() {
    assert_eq!(
        supervisor_host_address("http://127.0.0.1:8080"),
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );
    assert_eq!(
        supervisor_host_address("https://localhost:8080"),
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );
    assert_eq!(
        supervisor_host_address("https://gateway.example:8080"),
        None
    );
}

#[test]
fn workspace_volumes_cannot_mask_the_workspace_or_channel() {
    let image = |working_dir: &str, volumes: &[&str]| ImageMetadata {
        id: "sha256:x".to_string(),
        user: String::new(),
        working_dir: working_dir.to_string(),
        volumes: volumes.iter().map(ToString::to_string).collect(),
    };
    assert_eq!(workspace_root(&image("", &[])).unwrap(), "/sandbox");
    assert_eq!(workspace_root(&image("/app", &["/data"])).unwrap(), "/app");
    assert!(workspace_root(&image("", &["/sandbox"])).is_err());
    assert!(workspace_root(&image("/app", &["/"])).is_err());
    assert!(workspace_root(&image("", &["/.openshell"])).is_err());
}
