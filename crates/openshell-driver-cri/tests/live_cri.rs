// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Live test against a real CRI runtime. Run as root:
//!
//! ```text
//! OPENSHELL_CRI_TEST_SOCKET=unix:///run/containerd/containerd.sock \
//!   cargo test -p openshell-driver-cri --test live_cri -- --ignored
//! ```
//!
//! `OPENSHELL_CRI_TEST_IMAGE` selects the workload image (default
//! `docker.io/library/ubuntu:24.04`; it needs `bash`), and
//! `OPENSHELL_SUPERVISOR_IMAGE` and `OPENSHELL_SANDBOX_RUNTIME_IMAGE` the
//! trusted images. The runtime's CNI configuration must hold only the
//! isolated network.

use std::collections::HashMap;

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use futures::FutureExt as _;
use openshell_core::proto::compute::v1::compute_driver_server::ComputeDriver as _;
use openshell_core::proto::compute::v1::{
    CreateSandboxRequest, DeleteSandboxRequest, DriverSandbox, DriverSandboxSpec,
    DriverSandboxTemplate, GetSandboxRequest,
};
use openshell_driver_cri::client::CriClient;
use openshell_driver_cri::{CriComputeConfig, CriComputeDriver, cri, isolation, spec, state};
use tonic::Request;

const SOCKET_ENV: &str = "OPENSHELL_CRI_TEST_SOCKET";
const IMAGE_ENV: &str = "OPENSHELL_CRI_TEST_IMAGE";

/// A throwaway OpenSSH host key generated with `ssh-keygen`.
fn ssh_host_key(dir: &std::path::Path) -> String {
    let path = dir.join("ssh_host_ed25519_key");
    let status = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&path)
        .status()
        .expect("run ssh-keygen");
    assert!(status.success());
    std::fs::read_to_string(path).unwrap()
}

/// Launch credentials signed by a fresh gateway key, so the supervisor
/// attaches to the sandbox as it would under a real gateway.
fn launch_authentication(sandbox_id: &str, ssh_host_key: String) -> Vec<u8> {
    use openshell_core::jwt::{
        CredentialEpoch, SandboxId, SandboxLaunchAuthentication, SandboxRuntimeIdentity,
        SecretSshHostKey, SessionJwtIssuer, SessionRotation, SessionVerificationKey,
        SupervisorAuthBundle, SystemJwtClock,
    };
    let key = openshell_crypto::pki::generate_keypair_for(&rcgen::PKCS_ED25519).unwrap();
    let issuer = SessionJwtIssuer::from_ed25519_pem(
        key.serialize_pem().unwrap().as_bytes(),
        "live",
        "gateway-live",
        None,
        std::sync::Arc::new(SystemJwtClock),
    )
    .unwrap();
    let identity = SandboxRuntimeIdentity {
        sandbox_id: SandboxId::parse(sandbox_id).unwrap(),
        runtime_generation: openshell_core::sandbox_generation::SandboxGenerationId::parse(
            "generation-1",
        )
        .unwrap(),
        auth_epoch: CredentialEpoch::new(1).unwrap(),
    };
    let pair = issuer.mint_pair(&identity).unwrap();
    serde_json::to_vec(&SandboxLaunchAuthentication {
        supervisor: SupervisorAuthBundle {
            session_id: openshell_core::SandboxSessionId::new(),
            runtime_generation: identity.runtime_generation,
            session_rotation: SessionRotation::new(1).unwrap(),
            auth_epoch: pair.auth_epoch,
            gateway_token: pair.gateway.token,
            gateway_expires_at: pair.gateway.expires_at,
            sandbox_token: pair.sandbox.token,
            sandbox_expires_at: pair.sandbox.expires_at,
            ssh_host_private_key: Some(SecretSshHostKey::new(ssh_host_key)),
            traces_otlp_headers: None,
            ocsf_otlp_headers: None,
            agent_otlp_headers: None,
            otlp_tls: Vec::new(),
            traces_otlp_tls: None,
            ocsf_otlp_tls: None,
            agent_otlp_tls: None,
        },
        gateway_id: "gateway-live".to_string(),
        verification_keys: vec![SessionVerificationKey {
            key_id: "live".to_string(),
            public_key_pem: key.public_key_pem().into_bytes(),
        }],
    })
    .unwrap()
}

struct Observed {
    workload_pod: cri::PodSandbox,
    workload: cri::Container,
    supervisor_pod: cri::PodSandbox,
    supervisor: cri::Container,
}

async fn condition(
    driver: &CriComputeDriver,
    sandbox_id: &str,
) -> Option<openshell_core::proto::compute::v1::DriverCondition> {
    driver
        .get_sandbox(Request::new(GetSandboxRequest {
            sandbox_id: sandbox_id.to_string(),
            ..Default::default()
        }))
        .await
        .ok()
        .and_then(|response| response.into_inner().sandbox)
        .and_then(|sandbox| sandbox.status)
        .and_then(|status| status.conditions.into_iter().next())
}

async fn observe(
    driver: &CriComputeDriver,
    client: &CriClient,
    label: &str,
    sandbox_id: &str,
) -> Observed {
    let deadline = Instant::now() + Duration::from_mins(3);
    loop {
        let selector = |role| spec::selector(label, Some(role), Some(sandbox_id));
        let pods = client.list_pod_sandboxes(HashMap::new()).await.unwrap();
        let containers = client.list_containers(HashMap::new()).await.unwrap();
        let find_pod = |role| {
            pods.iter()
                .find(|pod| {
                    selector(role)
                        .iter()
                        .all(|(key, value)| pod.labels.get(key) == Some(value))
                })
                .cloned()
        };
        let find_container = |pod: &cri::PodSandbox| {
            containers
                .iter()
                .find(|container| {
                    container.pod_sandbox_id == pod.id
                        && container.state == cri::ContainerState::ContainerRunning as i32
                })
                .cloned()
        };
        if let (Some(workload_pod), Some(supervisor_pod)) = (
            find_pod(spec::ROLE_SANDBOX),
            find_pod(spec::ROLE_SUPERVISOR),
        ) && let (Some(workload), Some(supervisor)) = (
            find_container(&workload_pod),
            find_container(&supervisor_pod),
        ) {
            return Observed {
                workload_pod,
                workload,
                supervisor_pod,
                supervisor,
            };
        }
        let condition = condition(driver, sandbox_id).await;
        if let Some(condition) = condition.as_ref() {
            assert!(
                condition.reason == "Starting" || condition.reason == "BackendReady",
                "provisioning failed: {}: {}",
                condition.reason,
                condition.message
            );
        }
        assert!(
            Instant::now() < deadline,
            "both pods never ran: {condition:?} {pods:?} {containers:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn network_mode(client: &CriClient, pod_id: &str) -> (i32, HashMap<String, String>) {
    let status = client
        .pod_sandbox_status(pod_id)
        .await
        .unwrap()
        .expect("pod exists");
    let mode = status
        .status
        .as_ref()
        .and_then(|status| status.linux.as_ref())
        .and_then(|linux| linux.namespaces.as_ref())
        .and_then(|namespaces| namespaces.options.as_ref())
        .map_or(cri::NamespaceMode::Pod as i32, |options| options.network);
    (mode, status.info)
}

async fn mounts(client: &CriClient, container_id: &str) -> HashMap<String, cri::Mount> {
    client
        .container_status(container_id)
        .await
        .unwrap()
        .unwrap()
        .mounts
        .into_iter()
        .map(|mount| (mount.container_path.clone(), mount))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a CRI runtime and root: set OPENSHELL_CRI_TEST_SOCKET"]
async fn live_pods_are_isolated_and_removed_on_delete() {
    let socket = PathBuf::from(
        std::env::var(SOCKET_ENV).unwrap_or_else(|_| panic!("set {SOCKET_ENV} to a CRI socket")),
    );
    assert!(
        nix::unistd::geteuid().is_root(),
        "the live CRI test must run as root"
    );
    let image =
        std::env::var(IMAGE_ENV).unwrap_or_else(|_| "docker.io/library/ubuntu:24.04".to_string());

    // A gateway that accepts and never answers keeps the supervisor waiting.
    let gateway = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway_address = gateway.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = gateway.accept().await {
            tokio::spawn(async move {
                let _stream = stream;
                std::future::pending::<()>().await;
            });
        }
    });

    let state_dir = tempfile::tempdir().unwrap();
    let label = format!("live-{}", std::process::id());
    let config = CriComputeConfig {
        socket_path: Some(socket.clone()),
        state_dir: state_dir.path().to_path_buf(),
        sandbox_label: label.clone(),
        ..CriComputeConfig::default()
    };
    let driver = CriComputeDriver::new(gateway_address, "info", &config, None)
        .await
        .unwrap();
    let client = CriClient::connect(&socket).await.unwrap();
    let sandbox_id = format!("live-{}", openshell_core::SandboxSessionId::new());
    driver
        .create_sandbox(Request::new(CreateSandboxRequest {
            sandbox: Some(DriverSandbox {
                id: sandbox_id.clone(),
                name: "live".to_string(),
                workspace: "live".to_string(),
                spec: Some(DriverSandboxSpec {
                    template: Some(DriverSandboxTemplate {
                        image,
                        ..Default::default()
                    }),
                    launch_authentication: launch_authentication(
                        &sandbox_id,
                        ssh_host_key(state_dir.path()),
                    ),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

    let paths = state::SandboxPaths::new(state_dir.path(), &label, &sandbox_id).unwrap();
    // Delete even when a check fails, so a failed run leaves nothing behind.
    let checks = std::panic::AssertUnwindSafe(async {
        let observed = observe(&driver, &client, &label, &sandbox_id).await;

        // The workload pod has its own namespace with no route off the host.
        assert!(
            client
                .pod_sandbox_status(&observed.workload_pod.id)
                .await
                .unwrap()
                .is_some(),
            "{:?}",
            condition(&driver, &sandbox_id).await
        );
        let (mode, info) = network_mode(&client, &observed.workload_pod.id).await;
        assert_eq!(mode, cri::NamespaceMode::Pod as i32);
        let netns = isolation::netns_path(&info).expect("workload network namespace");
        let routes = isolation::read_netns_routes(&netns).unwrap();
        assert!(isolation::off_host_routes(&routes).is_empty(), "{routes:?}");
        // A socket in the workload namespace, outside the sandbox's mediation,
        // still cannot leave the host.
        let reachable = std::thread::spawn(move || {
            let namespace = std::fs::File::open(&netns).unwrap();
            nix::sched::setns(&namespace, nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
            ["1.1.1.1:53", "8.8.8.8:53", "198.18.0.1:80"]
                .into_iter()
                .filter(|target| {
                    std::net::TcpStream::connect_timeout(
                        &target.parse().unwrap(),
                        Duration::from_secs(3),
                    )
                    .is_ok()
                })
                .collect::<Vec<_>>()
        })
        .join()
        .unwrap();
        assert!(reachable.is_empty(), "{reachable:?}");

        // The supervisor pod uses the host network.
        assert!(
            client
                .pod_sandbox_status(&observed.supervisor_pod.id)
                .await
                .unwrap()
                .is_some(),
            "{:?}",
            condition(&driver, &sandbox_id).await
        );
        let (mode, _) = network_mode(&client, &observed.supervisor_pod.id).await;
        assert_eq!(mode, cri::NamespaceMode::Node as i32);

        // Mounts follow the Docker driver's layout and read-only rules.
        let workload = mounts(&client, &observed.workload.id).await;
        assert!(!workload[spec::CHANNEL_MOUNT_PATH].readonly);
        assert!(workload[spec::CONTROL_MOUNT_PATH].readonly);
        assert!(!workload.contains_key(spec::SUPERVISOR_STATE_MOUNT_PATH));
        let supervisor = mounts(&client, &observed.supervisor.id).await;
        assert!(supervisor[spec::CHANNEL_MOUNT_PATH].readonly);
        assert!(!supervisor[spec::CONTROL_MOUNT_PATH].readonly);
        assert!(supervisor[spec::SUPERVISOR_STATE_MOUNT_PATH].readonly);
        let auth = std::fs::metadata(paths.supervisor().join("auth.json")).unwrap();
        assert_eq!(auth.permissions().mode() & 0o777, 0o400);
        assert_eq!(auth.uid(), spec::SUPERVISOR_OWNER.uid);
        assert_eq!(
            std::fs::metadata(paths.root())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    })
    .catch_unwind()
    .await;

    let deleted = driver
        .delete_sandbox(Request::new(DeleteSandboxRequest {
            sandbox_id: sandbox_id.clone(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    if let Err(panic) = checks {
        std::panic::resume_unwind(panic);
    }
    assert!(deleted.deleted);
    let left = client
        .list_pod_sandboxes(spec::selector(&label, None, Some(&sandbox_id)))
        .await
        .unwrap();
    assert!(left.is_empty(), "{left:?}");
    let containers = client
        .list_containers(spec::selector(&label, None, Some(&sandbox_id)))
        .await
        .unwrap();
    assert!(containers.is_empty(), "{containers:?}");
    assert!(!paths.exists());
}
