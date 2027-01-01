// SPDX-License-Identifier: Apache-2.0

//! State-machine tests of `openshell-sandboxd`.
//!
//! These use a recording in-memory `GuestNetwork` and never boot a real VM:
//! they cover reservations, capacity, idempotency, generation fencing,
//! evidence binding, per-sandbox host IDs, backend binding admission, and
//! durable crash recovery.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex as StdMutex;

use openshell_sandboxd_backend_firecracker::FirecrackerBackend;
use openshell_sandboxd_backend_firecracker::config::{
    FirecrackerConfig, JailerConfig, ProcessMode,
};
use openshell_sandboxd_backend_firecracker::evidence::FirecrackerFenceEvidence;
use openshell_sandboxd_backend_interface::{BackendBinding, capability};
use openshell_sandboxd_common::boot::{BOOT_BUNDLE_VERSION, BootBundle, GuestMode};

use super::*;
use crate::config::{
    CapacityConfig, GuestConfig, ImageConfig, NetworkConfig, NetworkMode, TlsConfig,
};
use crate::network::{DropClass, DropCount, FenceError, LiveFence};

/// Records attachments; the "ruleset" is a fixed digest unless tampered.
#[derive(Default)]
pub struct RecordingNetwork {
    bindings: StdMutex<BTreeSet<(String, Ipv4Addr)>>,
    /// Owner each TAP was created for.
    owners: StdMutex<BTreeMap<String, Option<(u32, u32)>>>,
    endpoints: StdMutex<BTreeSet<SocketAddr>>,
    tampered: StdMutex<bool>,
    /// Read back no TAP devices, as if they vanished.
    hide_taps: StdMutex<bool>,
    /// Per-TAP drop counters the next read reports.
    pub(crate) drops: StdMutex<BTreeMap<(DropClass, String), DropCount>>,
}

impl GuestNetwork for RecordingNetwork {
    fn install(
        &self,
        endpoints: &[SocketAddr],
        active: &[GuestLink],
    ) -> Result<LiveFence, FenceError> {
        *self.endpoints.lock().unwrap() = endpoints.iter().copied().collect();
        *self.bindings.lock().unwrap() = active
            .iter()
            .map(|link| (link.tap_device.clone(), link.guest_ipv4))
            .collect();
        *self.tampered.lock().unwrap() = false;
        self.read()
    }
    fn attach(&self, link: &GuestLink, owner: Option<(u32, u32)>) -> Result<(), FenceError> {
        self.owners
            .lock()
            .unwrap()
            .insert(link.tap_device.clone(), owner);
        self.bindings
            .lock()
            .unwrap()
            .insert((link.tap_device.clone(), link.guest_ipv4));
        Ok(())
    }
    fn detach(&self, link: &GuestLink) -> Result<(), FenceError> {
        self.bindings
            .lock()
            .unwrap()
            .remove(&(link.tap_device.clone(), link.guest_ipv4));
        Ok(())
    }
    fn read(&self) -> Result<LiveFence, FenceError> {
        let bindings = self.bindings.lock().unwrap().clone();
        let taps = if *self.hide_taps.lock().unwrap() {
            BTreeSet::new()
        } else {
            bindings.iter().map(|(tap, _)| tap.clone()).collect()
        };
        Ok(LiveFence {
            ruleset_digest: if *self.tampered.lock().unwrap() {
                "d"
            } else {
                "a"
            }
            .repeat(64),
            taps,
            bindings,
            egress_allow: self.endpoints.lock().unwrap().clone(),
            drops: self.drops.lock().unwrap().clone(),
        })
    }
    fn table(&self) -> &'static str {
        "openshell_sandboxd"
    }
}

const SUPERVISOR: &str = "10.96.0.10:7443";

/// Write a one-layer OCI image layout with a `sandbox` account.
pub fn write_layout(directory: &std::path::Path) -> String {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, contents) in [
        (
            "etc/passwd",
            "root:x:0:0::/root:/bin/sh\nsandbox:x:1234:1234::/sandbox:/bin/sh\n",
        ),
        ("etc/group", "root:x:0:\nsandbox:x:1234:\n"),
        ("bin/sh", "#!/bin/false\n"),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o755);
        header.set_size(contents.len() as u64);
        builder
            .append_data(&mut header, path, contents.as_bytes())
            .unwrap();
    }
    let layer = builder.into_inner().unwrap();
    let blobs = directory.join("blobs/sha256");
    std::fs::create_dir_all(&blobs).unwrap();
    let write_blob = |bytes: &[u8]| {
        let digest = hex::encode(openshell_crypto::sha256(bytes).unwrap());
        std::fs::write(blobs.join(&digest), bytes).unwrap();
        format!("sha256:{digest}")
    };
    let layer_digest = write_blob(&layer);
    let config_digest = write_blob(b"{}");
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_digest, "size": 2},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer_digest, "size": layer.len()}],
    })
    .to_string();
    let manifest_digest = write_blob(manifest.as_bytes());
    std::fs::write(
        directory.join("index.json"),
        serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": manifest_digest, "size": manifest.len(),
                "annotations": {"org.opencontainers.image.ref.name": "test"}}],
        })
        .to_string(),
    )
    .unwrap();
    format!(
        "{}{}:test",
        crate::image::OCI_LAYOUT_PREFIX,
        directory.display()
    )
}

pub fn test_config(state_dir: &std::path::Path) -> NodeConfig {
    NodeConfig {
        node_name: "node-a".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        tls: TlsConfig {
            certificate: "/unused".into(),
            private_key: "/unused".into(),
            client_ca: "/unused".into(),
            client_name: "openshell-gateway".into(),
        },
        state_dir: state_dir.to_path_buf(),
        backend: "firecracker".into(),
        firecracker: Some(FirecrackerConfig {
            binary: "/nonexistent/firecracker".into(),
            process_mode: ProcessMode::Direct,
            jailer: None,
            stop_grace_seconds: 1,
        }),
        guest: Some(GuestConfig {
            kernel: "/unused".into(),
            init: "/unused".into(),
            sandbox: "/unused".into(),
            extra_boot_args: String::new(),
            log_level: "info".into(),
        }),
        network: NetworkConfig {
            mode: NetworkMode::Kernel,
            guest_pool: "10.239.0.0/28".into(),
            nft_table: "openshell_sandboxd".into(),
            allowed_supervisor_endpoints: vec![SUPERVISOR.parse().unwrap()],
            masquerade: true,
            verify_interval_seconds: 1,
            startup_selftest: crate::config::StartupSelfTest::Off,
            drop_events: crate::config::DropEventConfig::default(),
        },
        capacity: CapacityConfig {
            vcpus: 4,
            cpu_millis: 4000,
            memory_mib: 2048,
            disk_mib: 8192,
            max_instances: 3,
            max_concurrent_boots: 2,
            max_concurrent_image_preparations: 1,
            runtime_overhead_mib: 32,
            default_reservation_ttl_seconds: 60,
            default_writable_disk_mib: 64,
        },
        images: ImageConfig::default(),
    }
}

/// Parts of a manager over `config`, with the Firecracker adapter built
/// from the configuration without probing the (stand-in) binary.
fn parts(config: NodeConfig, network: Arc<RecordingNetwork>) -> NodeManagerParts {
    let images = ImageCache::open(config.state_dir.join("images"), Vec::new(), None, 1).unwrap();
    let backend = Arc::new(FirecrackerBackend::new(
        config.firecracker.clone().unwrap(),
        "Firecracker v1.17.0".into(),
    ));
    NodeManagerParts {
        config,
        images,
        network,
        runtime_disk: Some(RuntimeDisk {
            path: "/unused".into(),
            digest: "sha256:runtime".into(),
        }),
        kernel_digest: "sha256:kernel".into(),
        backend,
    }
}

async fn manager(state_dir: &std::path::Path, network: Arc<RecordingNetwork>) -> Arc<NodeManager> {
    NodeManager::start(parts(test_config(state_dir), network))
        .await
        .unwrap()
}

fn reserve_request(sandbox: &str, generation: &str, memory_mib: u64) -> proto::ReserveRequest {
    proto::ReserveRequest {
        reservation_id: format!("{sandbox}.{generation}"),
        sandbox_id: sandbox.into(),
        generation: generation.into(),
        resources: Some(proto::Resources {
            vcpus: 1,
            cpu_millis: 1000,
            memory_mib,
            disk_mib: 64,
        }),
        ttl_seconds: 0,
        workspace: "default".into(),
    }
}

fn prepare_request(sandbox: &str, generation: &str, image: &str) -> proto::PrepareInstanceRequest {
    proto::PrepareInstanceRequest {
        reservation_id: format!("{sandbox}.{generation}"),
        sandbox_id: sandbox.into(),
        generation: generation.into(),
        image: image.into(),
        identity: None,
        supervisor_endpoints: vec![SUPERVISOR.into()],
        writable_disk_mib: 64,
    }
}

/// Missing host tools fail the test unless `OPENSHELL_SANDBOXD_ALLOW_SKIP` is set,
/// so a PATH without `/usr/sbin` cannot turn disk tests into silent passes.
fn require(tool: &str, present: bool) -> bool {
    assert!(
        present || std::env::var_os("OPENSHELL_SANDBOXD_ALLOW_SKIP").is_some(),
        "{tool} is unavailable (is /usr/sbin on PATH?); set OPENSHELL_SANDBOXD_ALLOW_SKIP=1 to skip"
    );
    if !present {
        eprintln!("skipping: {tool} unavailable");
    }
    present
}

fn tools_available() -> bool {
    let present = std::process::Command::new("mkfs.ext4")
        .arg("-V")
        .output()
        .is_ok();
    require("mkfs.ext4 (e2fsprogs)", present)
}

#[tokio::test(flavor = "multi_thread")]
async fn reservations_are_atomic_idempotent_and_bounded() {
    let directory = tempfile::tempdir().unwrap();
    let manager = manager(directory.path(), Arc::new(RecordingNetwork::default())).await;

    let first = manager
        .reserve(reserve_request("sandbox-a", "gen-1", 512))
        .await
        .unwrap();
    assert_eq!(
        manager
            .reserve(reserve_request("sandbox-a", "gen-1", 512))
            .await
            .unwrap()
            .expires_at_ms,
        first.expires_at_ms
    );
    let mut conflicting = reserve_request("sandbox-a", "gen-1", 1024);
    conflicting.reservation_id.clone_from(&first.reservation_id);
    assert_eq!(
        manager.reserve(conflicting).await.unwrap_err().code(),
        tonic::Code::AlreadyExists
    );
    manager
        .reserve(reserve_request("sandbox-b", "gen-1", 1024))
        .await
        .unwrap();
    assert_eq!(
        manager
            .reserve(reserve_request("sandbox-c", "gen-1", 512))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::ResourceExhausted
    );
    manager.release(&first.reservation_id).await.unwrap();
    manager.release(&first.reservation_id).await.unwrap();
    manager
        .reserve(reserve_request("sandbox-c", "gen-1", 512))
        .await
        .unwrap();
    manager.set_draining(true).await;
    assert_eq!(
        manager
            .reserve(reserve_request("sandbox-d", "gen-1", 64))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    manager
        .reserve(reserve_request("sandbox-c", "gen-1", 512))
        .await
        .unwrap();
    let status = manager.status().await;
    assert!(status.draining);
    assert_eq!(status.reservations.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_reservations_are_reclaimed_and_survive_restart_otherwise() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(RecordingNetwork::default());
    let manager = manager(directory.path(), network.clone()).await;
    manager
        .reserve(reserve_request("sandbox-a", "gen-1", 512))
        .await
        .unwrap();
    {
        let mut state = manager.state.lock().await;
        state
            .reservations
            .get_mut("sandbox-a.gen-1")
            .unwrap()
            .expires_at_ms = 0;
    }
    manager
        .reserve(reserve_request("sandbox-b", "gen-1", 512))
        .await
        .unwrap();
    assert!(manager.reclaim_expired().await);
    let status = manager.status().await;
    assert_eq!(status.reservations.len(), 1);
    assert_eq!(status.reservations[0].sandbox_id, "sandbox-b");
    drop(manager);
    let restarted = self::manager(directory.path(), network).await;
    assert_eq!(restarted.status().await.reservations.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn prepare_binds_one_generation_with_verified_fence_evidence() {
    if !tools_available() {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let layout = directory.path().join("layout");
    let image = write_layout(&layout);
    let network = Arc::new(RecordingNetwork::default());
    let manager = manager(&directory.path().join("state"), network.clone()).await;

    assert_eq!(
        manager
            .prepare_instance(prepare_request("sandbox-a", "gen-1", &image))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    manager
        .reserve(reserve_request("sandbox-a", "gen-1", 512))
        .await
        .unwrap();
    let mut widened = prepare_request("sandbox-a", "gen-1", &image);
    widened.supervisor_endpoints.push("1.1.1.1:443".into());
    assert_eq!(
        manager.prepare_instance(widened).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );

    let prepared = manager
        .prepare_instance(prepare_request("sandbox-a", "gen-1", &image))
        .await
        .unwrap();
    let identity = prepared.identity.clone().unwrap();
    assert_eq!((identity.uid, identity.gid), (1234, 1234));
    let evidence: FirecrackerFenceEvidence =
        serde_json::from_slice(&prepared.fence_evidence).unwrap();
    evidence
        .check(
            "gen-1",
            &prepared.instance_id,
            &[SUPERVISOR.parse().unwrap()],
        )
        .unwrap();
    assert_eq!(
        evidence.network.guest_ipv4,
        prepared.network.as_ref().unwrap().guest_ipv4
    );

    let repeated = manager
        .prepare_instance(prepare_request("sandbox-a", "gen-1", &image))
        .await
        .unwrap();
    assert_eq!(repeated.instance_id, prepared.instance_id);
    assert_eq!(repeated.fence_evidence, prepared.fence_evidence);

    assert_eq!(
        manager
            .reserve(reserve_request("sandbox-a", "gen-2", 512))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );

    let bundle = BootBundle {
        version: BOOT_BUNDLE_VERSION,
        mode: GuestMode::Sandbox,
        sandbox_id: "sandbox-a".into(),
        generation: "gen-1".into(),
        instance_id: prepared.instance_id.clone(),
        hostname: "sandbox-a".into(),
        uid: 1234,
        gid: 1234,
        workdir: "/sandbox".into(),
        log_level: "info".into(),
        boundary_config: "{}".into(),
        tls_certificate_chain_pem: "cert".into(),
        tls_private_key_pem: "key".into(),
        runtime_env: BTreeMap::new(),
        privileged: false,
    };
    let boot = |evidence: Vec<u8>| proto::BootInstanceRequest {
        instance_id: prepared.instance_id.clone(),
        sandbox_id: "sandbox-a".into(),
        generation: "gen-1".into(),
        boot_bundle: bundle.encode_config_drive().unwrap(),
        fence_evidence: evidence,
    };
    let mut forged = evidence.clone();
    forged.network.egress_allow.push("1.1.1.1:443".into());
    assert_eq!(
        manager
            .boot_instance(boot(forged.canonical_json()))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    *network.tampered.lock().unwrap() = true;
    assert_eq!(
        manager
            .boot_instance(boot(prepared.fence_evidence.clone()))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    *network.tampered.lock().unwrap() = false;
    let mut other = bundle.clone();
    other.uid = 4321;
    let mut request = boot(prepared.fence_evidence.clone());
    request.boot_bundle = other.encode_config_drive().unwrap();
    assert_eq!(
        manager.boot_instance(request).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );

    assert!(manager.stop_instance("sandbox-a", "gen-1").await.unwrap());
    assert!(!manager.stop_instance("sandbox-a", "gen-1").await.unwrap());
    assert!(network.bindings.lock().unwrap().is_empty());
    let disk = directory.path().join("state/disks/sandbox-a.ext4");
    assert!(disk.exists());
    assert!(manager.status().await.reservations.is_empty());

    manager
        .reserve(reserve_request("sandbox-a", "gen-2", 512))
        .await
        .unwrap();
    let second = manager
        .prepare_instance(prepare_request("sandbox-a", "gen-2", &image))
        .await
        .unwrap();
    assert_ne!(second.instance_id, prepared.instance_id);
    assert!(!manager.stop_instance("sandbox-a", "gen-1").await.unwrap());
    assert_eq!(network.bindings.lock().unwrap().len(), 1);

    assert!(manager.delete_instance("sandbox-a").await.unwrap());
    assert!(!manager.delete_instance("sandbox-a").await.unwrap());
    assert!(!disk.exists());
    assert!(network.bindings.lock().unwrap().is_empty());
    assert!(manager.status().await.instances.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn fence_drops_are_reported_against_the_instance_without_breaking_the_fence() {
    if !tools_available() {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let layout = directory.path().join("layout");
    let image = write_layout(&layout);
    let network = Arc::new(RecordingNetwork::default());
    let manager = manager(&directory.path().join("state"), network.clone()).await;
    manager
        .reserve(reserve_request("sandbox-a", "gen-1", 512))
        .await
        .unwrap();
    let prepared = manager
        .prepare_instance(prepare_request("sandbox-a", "gen-1", &image))
        .await
        .unwrap();
    let tap = instance_record(&manager, "sandbox-a").await.link.tap_device;

    // The first verification is a baseline.
    assert!(!manager.verify_fence().await);
    assert!(manager.fence_events.lock().unwrap().is_empty());

    *network.drops.lock().unwrap() = BTreeMap::from([
        (
            (DropClass::Spoofed, tap.clone()),
            DropCount {
                packets: 2,
                bytes: 120,
            },
        ),
        // A TAP no instance holds is not attributable.
        (
            (DropClass::Egress, "osnd9999999999".to_string()),
            DropCount {
                packets: 7,
                bytes: 420,
            },
        ),
    ]);
    assert!(!manager.verify_fence().await);
    let events = manager
        .fence_events
        .lock()
        .unwrap()
        .iter()
        .map(|event| event.to_json().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 2, "{events:#?}");
    for event in &events {
        openshell_ocsf_validate::validate_event(event).unwrap();
        assert_eq!(event["device"]["uid"], prepared.instance_id.as_str());
        assert_eq!(event["device"]["container"]["uid"], "sandbox-a");
        let details = &event["unmapped"]["fence_drop"];
        assert_eq!(details["drop_class"], "spoofed");
        assert_eq!(details["packets"], 2);
        assert_eq!(details["generation"], "gen-1");
        assert_eq!(details["tap_device"], tap.as_str());
        assert_eq!(details["node_name"], "node-a");
    }
    assert_eq!(events[0]["class_uid"], 4001);
    assert_eq!(events[1]["class_uid"], 2004);
    // Counting drops is not drift: the instance keeps its fence.
    let instance = instance_record(&manager, "sandbox-a").await;
    assert!(instance.fence_intact);
    assert_eq!(instance.phase, InstancePhaseRecord::Prepared);
}

#[tokio::test(flavor = "multi_thread")]
async fn each_sandbox_runs_as_its_own_host_id_until_it_is_deleted() {
    if !tools_available() {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let image = write_layout(&directory.path().join("layout"));
    let network = Arc::new(RecordingNetwork::default());
    let state_dir = directory.path().join("state");
    let config = || {
        let mut config = test_config(&state_dir);
        let firecracker = config.firecracker.as_mut().unwrap();
        firecracker.process_mode = ProcessMode::Jailer;
        firecracker.jailer = Some(JailerConfig {
            binary: "/nonexistent/jailer".into(),
            chroot_base: directory.path().join("jail"),
            uid: 10123,
            gid: 10123,
            id_range_start: Some(1_000_000),
            id_count: 3,
            parent_cgroup: "openshell-sandboxd".into(),
        });
        config.capacity.max_instances = 4;
        config.network.guest_pool = "10.239.0.0/26".into();
        config
    };
    let manager = NodeManager::start(parts(config(), network.clone()))
        .await
        .unwrap();
    let prepare = |manager: Arc<NodeManager>, sandbox: &'static str, generation: &'static str| {
        let image = image.clone();
        async move {
            manager
                .reserve(reserve_request(sandbox, generation, 256))
                .await
                .unwrap();
            manager
                .prepare_instance(prepare_request(sandbox, generation, &image))
                .await
                .unwrap()
        }
    };
    let host_id = |manager: Arc<NodeManager>, sandbox: &'static str| async move {
        let state = manager.state.lock().await;
        let record = state.sandboxes.get(sandbox).unwrap();
        assert_eq!(record.instance.as_ref().unwrap().host_id, record.host_id);
        record.host_id.unwrap()
    };
    let owner = |tap: &str| network.owners.lock().unwrap()[tap];

    let a = prepare(manager.clone(), "sandbox-a", "gen-1").await;
    let b = prepare(manager.clone(), "sandbox-b", "gen-1").await;
    assert_eq!(host_id(manager.clone(), "sandbox-a").await, 1_000_000);
    assert_eq!(host_id(manager.clone(), "sandbox-b").await, 1_000_001);
    assert_eq!(
        owner(&a.network.unwrap().tap_device),
        Some((1_000_000, 1_000_000))
    );
    assert_eq!(
        owner(&b.network.unwrap().tap_device),
        Some((1_000_001, 1_000_001))
    );

    assert!(manager.stop_instance("sandbox-a", "gen-1").await.unwrap());
    prepare(manager.clone(), "sandbox-a", "gen-2").await;
    assert_eq!(host_id(manager.clone(), "sandbox-a").await, 1_000_000);

    assert!(manager.delete_instance("sandbox-a").await.unwrap());
    prepare(manager.clone(), "sandbox-c", "gen-1").await;
    assert_eq!(host_id(manager.clone(), "sandbox-c").await, 1_000_000);

    drop(manager);
    let restarted = NodeManager::start(parts(config(), network.clone()))
        .await
        .unwrap();
    assert_eq!(host_id(restarted.clone(), "sandbox-b").await, 1_000_001);
    prepare(restarted.clone(), "sandbox-d", "gen-1").await;
    assert_eq!(host_id(restarted.clone(), "sandbox-d").await, 1_000_002);

    restarted
        .reserve(reserve_request("sandbox-e", "gen-1", 256))
        .await
        .unwrap();
    let exhausted = restarted
        .prepare_instance(prepare_request("sandbox-e", "gen-1", &image))
        .await
        .unwrap_err();
    assert_eq!(exhausted.code(), tonic::Code::ResourceExhausted);
    assert!(exhausted.message().contains("host ID"), "{exhausted}");
    let state = restarted.state.lock().await;
    assert!(state.pending_slots.is_empty() && state.pending_host_ids.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_rebinds_prepared_instances_and_retires_dead_running_ones() {
    if !tools_available() {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let image = write_layout(&directory.path().join("layout"));
    let state = directory.path().join("state");
    let network = Arc::new(RecordingNetwork::default());
    let manager = manager(&state, network.clone()).await;
    for sandbox in ["sandbox-a", "sandbox-b"] {
        manager
            .reserve(reserve_request(sandbox, "gen-1", 256))
            .await
            .unwrap();
        manager
            .prepare_instance(prepare_request(sandbox, "gen-1", &image))
            .await
            .unwrap();
    }
    {
        let mut guard = manager.state.lock().await;
        let record = guard.sandboxes.get_mut("sandbox-b").unwrap();
        let instance = record.instance.as_mut().unwrap();
        instance.phase = InstancePhaseRecord::Running;
        instance.pid = Some(i32::MAX - 1);
        instance.pid_start_ticks = Some(1);
        let record = record.clone();
        manager.persist_sandbox(&record).unwrap();
    }
    drop(manager);
    let restarted = self::manager(&state, Arc::new(RecordingNetwork::default())).await;
    let status = restarted.status().await;
    let phase_of = |sandbox: &str| {
        status
            .instances
            .iter()
            .find(|inst| inst.sandbox_id == sandbox)
            .map(|inst| proto::InstancePhase::try_from(inst.phase).unwrap())
    };
    assert_eq!(phase_of("sandbox-a"), Some(proto::InstancePhase::Prepared));
    assert_eq!(phase_of("sandbox-b"), Some(proto::InstancePhase::Stopped));
    assert_eq!(status.reservations.len(), 1);
    assert_eq!(status.reservations[0].sandbox_id, "sandbox-a");
}

// ---- Boot journaling, process discovery, and interrupted stops ------------

struct Child(Option<std::process::Child>);

impl Child {
    fn spawn(command: &mut std::process::Command) -> Self {
        use std::os::unix::process::CommandExt as _;
        command
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        Self(Some(command.spawn().unwrap()))
    }

    fn pid(&self) -> i32 {
        i32::try_from(self.0.as_ref().unwrap().id()).unwrap()
    }

    fn wait_for_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + timeout;
        let child = self.0.as_mut().unwrap();
        while std::time::Instant::now() < deadline {
            if let Some(status) = child.try_wait().unwrap() {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }

    fn running(&mut self) -> bool {
        self.0.as_mut().unwrap().try_wait().unwrap().is_none()
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            if let Ok(pid) = i32::try_from(child.id()) {
                let _ = nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn fake_firecracker(directory: &std::path::Path) -> Option<PathBuf> {
    std::fs::create_dir_all(directory).unwrap();
    let source = directory.join("fake-firecracker.c");
    std::fs::write(
        &source,
        "#include <signal.h>\n#include <unistd.h>\nstatic volatile sig_atomic_t stop;\n\
         static void on_term(int s) { (void)s; stop = 1; }\n\
         int main(void) { signal(SIGTERM, on_term); while (!stop) pause(); return 0; }\n",
    )
    .unwrap();
    let binary = directory.join("firecracker");
    let built = std::process::Command::new("cc")
        .arg("-O1")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .status()
        .ok();
    require("cc", built.is_some()).then(|| {
        assert!(
            built.unwrap().success(),
            "compiling the stand-in VMM failed"
        );
        binary
    })
}

async fn try_manager_with_fake_vmm(
    state_dir: &std::path::Path,
    network: Arc<RecordingNetwork>,
    firecracker: &std::path::Path,
) -> anyhow::Result<Arc<NodeManager>> {
    let mut config = test_config(state_dir);
    if let Some(adapter) = config.firecracker.as_mut() {
        adapter.binary = firecracker.to_path_buf();
    }
    NodeManager::start(parts(config, network)).await
}

async fn manager_with_fake_vmm(
    state_dir: &std::path::Path,
    network: Arc<RecordingNetwork>,
    firecracker: &std::path::Path,
) -> Arc<NodeManager> {
    try_manager_with_fake_vmm(state_dir, network, firecracker)
        .await
        .unwrap()
}

fn boot_request(
    prepared: &proto::PrepareInstanceResponse,
    sandbox: &str,
    generation: &str,
) -> proto::BootInstanceRequest {
    let identity = prepared.identity.clone().unwrap();
    let bundle = BootBundle {
        version: BOOT_BUNDLE_VERSION,
        mode: GuestMode::Sandbox,
        sandbox_id: sandbox.into(),
        generation: generation.into(),
        instance_id: prepared.instance_id.clone(),
        hostname: sandbox.into(),
        uid: identity.uid,
        gid: identity.gid,
        workdir: "/sandbox".into(),
        log_level: "info".into(),
        boundary_config: "{}".into(),
        tls_certificate_chain_pem: "cert".into(),
        tls_private_key_pem: "key".into(),
        runtime_env: BTreeMap::new(),
        privileged: false,
    };
    proto::BootInstanceRequest {
        instance_id: prepared.instance_id.clone(),
        sandbox_id: sandbox.into(),
        generation: generation.into(),
        boot_bundle: bundle.encode_config_drive().unwrap(),
        fence_evidence: prepared.fence_evidence.clone(),
    }
}

async fn instance_record(manager: &NodeManager, sandbox: &str) -> InstanceRecord {
    manager.state.lock().await.sandboxes[sandbox]
        .instance
        .clone()
        .unwrap()
}

fn orphan_launch(
    firecracker: &std::path::Path,
    state: &std::path::Path,
    instance_id: &str,
) -> Child {
    let instance_dir = state.join("instances").join(instance_id);
    Child::spawn(
        std::process::Command::new(firecracker)
            .arg("--api-sock")
            .arg(instance_dir.join("api.sock"))
            .arg("--config-file")
            .arg(instance_dir.join("firecracker.json"))
            .args(["--id", instance_id]),
    )
}

async fn journal_boot(manager: &NodeManager, sandbox: &str) -> InstanceRecord {
    let inst = instance_record(manager, sandbox).await;
    manager
        .set_phase(sandbox, &inst.instance_id, InstancePhaseRecord::Booting, "")
        .await
        .unwrap();
    inst
}

struct Fixture {
    directory: tempfile::TempDir,
    state: PathBuf,
    firecracker: PathBuf,
    network: Arc<RecordingNetwork>,
    manager: Arc<NodeManager>,
}

async fn fixture(sandboxes: &[&str]) -> Option<Fixture> {
    if !tools_available() {
        return None;
    }
    let directory = tempfile::tempdir().unwrap();
    let firecracker = fake_firecracker(directory.path())?;
    let image = write_layout(&directory.path().join("layout"));
    let state = directory.path().join("state");
    let network = Arc::new(RecordingNetwork::default());
    let manager = manager_with_fake_vmm(&state, network.clone(), &firecracker).await;
    for sandbox in sandboxes {
        manager
            .reserve(reserve_request(sandbox, "gen-1", 256))
            .await
            .unwrap();
        manager
            .prepare_instance(prepare_request(sandbox, "gen-1", &image))
            .await
            .unwrap();
    }
    Some(Fixture {
        directory,
        state,
        firecracker,
        network,
        manager,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_boot_rpc_still_records_the_started_instance() {
    let Some(fixture) = fixture(&["boot-cancel"]).await else {
        return;
    };
    let manager = fixture.manager.clone();
    let inst = instance_record(&manager, "boot-cancel").await;
    let prepared = manager
        .prepare_instance(prepare_request("boot-cancel", "gen-1", "unused"))
        .await
        .unwrap();
    let instance_dir = fixture.state.join("instances").join(&inst.instance_id);

    let gate = Arc::new(Semaphore::new(0));
    *manager.after_spawn.lock().unwrap() = Some(gate.clone());
    let rpc = tokio::spawn({
        let manager = manager.clone();
        let request = boot_request(&prepared, "boot-cancel", "gen-1");
        async move { manager.boot_instance(request).await }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let spawned = loop {
        if let Discovery::Found(process) = manager.backend.discover(
            &inst.instance_id,
            &instance_dir,
            manager.backend.host_identity(inst.host_id),
        ) {
            break process;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the runtime was not spawned"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(
        instance_record(&manager, "boot-cancel").await.phase,
        InstancePhaseRecord::Booting
    );
    rpc.abort();
    let _ = rpc.await;
    gate.add_permits(1);

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let recorded = instance_record(&manager, "boot-cancel").await;
        if recorded.phase == InstancePhaseRecord::Running {
            assert_eq!(recorded.pid, Some(spawned.pid));
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the started instance was never recorded"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(manager.stop_instance("boot-cancel", "gen-1").await.unwrap());
    assert!(!is_alive(&spawned));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_boot_interrupted_by_a_crash_is_recovered_from_the_journal() {
    let Some(fixture) = fixture(&["crash-spawned", "crash-unspawned"]).await else {
        return;
    };
    let spawned_inst = journal_boot(&fixture.manager, "crash-spawned").await;
    journal_boot(&fixture.manager, "crash-unspawned").await;
    let mut orphan = orphan_launch(
        &fixture.firecracker,
        &fixture.state,
        &spawned_inst.instance_id,
    );
    drop(fixture.manager);

    let restarted = manager_with_fake_vmm(
        &fixture.state,
        fixture.network.clone(),
        &fixture.firecracker,
    )
    .await;
    let recovered = instance_record(&restarted, "crash-spawned").await;
    assert_eq!(recovered.phase, InstancePhaseRecord::Running);
    assert_eq!(recovered.pid, Some(orphan.pid()));
    assert_eq!(
        instance_record(&restarted, "crash-unspawned").await.phase,
        InstancePhaseRecord::Prepared
    );
    assert!(
        restarted
            .stop_instance("crash-spawned", "gen-1")
            .await
            .unwrap()
    );
    assert!(
        orphan
            .wait_for_exit(Duration::from_secs(5))
            .is_some_and(|status| status.success())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unrelated_processes_naming_the_instance_are_never_adopted_or_signaled() {
    let Some(fixture) = fixture(&["decoy"]).await else {
        return;
    };
    let inst = journal_boot(&fixture.manager, "decoy").await;
    let instance_dir = fixture.state.join("instances").join(&inst.instance_id);
    let decoy = fake_firecracker(&fixture.state.join("decoy")).expect("decoy build");
    let mut other_executable = Child::spawn(
        std::process::Command::new(&decoy)
            .arg("--config-file")
            .arg(instance_dir.join("firecracker.json"))
            .args(["--id", &inst.instance_id]),
    );
    let mut other_config = Child::spawn(std::process::Command::new(&fixture.firecracker).args([
        "--config-file",
        "/tmp/elsewhere.json",
        "--id",
        &inst.instance_id,
    ]));
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        other_executable.running() && other_config.running(),
        "decoys must be running"
    );
    drop(fixture.manager);
    let restarted = manager_with_fake_vmm(
        &fixture.state,
        fixture.network.clone(),
        &fixture.firecracker,
    )
    .await;
    let recovered = instance_record(&restarted, "decoy").await;
    assert_eq!(
        recovered.phase,
        InstancePhaseRecord::Prepared,
        "nothing may be adopted"
    );
    assert_eq!(recovered.pid, None);
    assert!(
        other_executable.running(),
        "an unrelated process was signaled"
    );
    assert!(other_config.running(), "an unrelated process was signaled");
}

#[tokio::test(flavor = "multi_thread")]
async fn ambiguous_matches_are_neither_adopted_nor_signaled() {
    let Some(fixture) = fixture(&["twins"]).await else {
        return;
    };
    let inst = journal_boot(&fixture.manager, "twins").await;
    let mut first = orphan_launch(&fixture.firecracker, &fixture.state, &inst.instance_id);
    let mut second = orphan_launch(&fixture.firecracker, &fixture.state, &inst.instance_id);
    drop(fixture.manager);
    let restarted = manager_with_fake_vmm(
        &fixture.state,
        fixture.network.clone(),
        &fixture.firecracker,
    )
    .await;
    let recovered = instance_record(&restarted, "twins").await;
    assert_eq!(recovered.phase, InstancePhaseRecord::Failed);
    assert!(
        recovered.message.contains("2 processes match"),
        "{}",
        recovered.message
    );
    assert!(
        first.running() && second.running(),
        "an ambiguous match was signaled"
    );
    assert!(fixture.network.bindings.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unverifiable_interrupted_boot_is_terminated() {
    let Some(fixture) = fixture(&["unverified"]).await else {
        return;
    };
    let inst = journal_boot(&fixture.manager, "unverified").await;
    let mut orphan = orphan_launch(&fixture.firecracker, &fixture.state, &inst.instance_id);
    drop(fixture.manager);
    let network = Arc::new(RecordingNetwork::default());
    *network.hide_taps.lock().unwrap() = true;
    let restarted = manager_with_fake_vmm(&fixture.state, network, &fixture.firecracker).await;
    assert!(
        orphan
            .wait_for_exit(Duration::from_secs(5))
            .is_some_and(|status| status.success()),
        "the unverified instance kept running"
    );
    assert_eq!(
        instance_record(&restarted, "unverified").await.phase,
        InstancePhaseRecord::Prepared
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_interrupted_by_a_crash_is_finished_at_restart() {
    let Some(fixture) = fixture(&["stop-crash"]).await else {
        return;
    };
    let prepared = fixture
        .manager
        .prepare_instance(prepare_request("stop-crash", "gen-1", "unused"))
        .await
        .unwrap();
    fixture
        .manager
        .boot_instance(boot_request(&prepared, "stop-crash", "gen-1"))
        .await
        .unwrap();
    let running = instance_record(&fixture.manager, "stop-crash").await;
    let process = instance_process(&running).unwrap();
    assert!(is_alive(&process));
    fixture
        .manager
        .set_phase(
            "stop-crash",
            &running.instance_id,
            InstancePhaseRecord::Stopping,
            "",
        )
        .await
        .unwrap();
    drop(fixture.manager);

    let restarted = manager_with_fake_vmm(
        &fixture.state,
        fixture.network.clone(),
        &fixture.firecracker,
    )
    .await;
    assert!(
        !is_alive(&process),
        "a persisted stop must not leave the instance running"
    );
    let inst = instance_record(&restarted, "stop-crash").await;
    assert_eq!(inst.phase, InstancePhaseRecord::Stopped);
    assert!(restarted.status().await.reservations.is_empty());
    assert!(fixture.network.bindings.lock().unwrap().is_empty());
    assert!(fixture.state.join("disks/stop-crash.ext4").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_reservations_never_overcommit() {
    let directory = tempfile::tempdir().unwrap();
    let manager = manager(directory.path(), Arc::new(RecordingNetwork::default())).await;
    let attempts = (0..12)
        .map(|index| {
            let manager = manager.clone();
            tokio::spawn(async move {
                manager
                    .reserve(reserve_request(&format!("sandbox-{index}"), "gen-1", 512))
                    .await
            })
        })
        .collect::<Vec<_>>();
    let mut granted = 0;
    for attempt in attempts {
        match attempt.await.unwrap() {
            Ok(_) => granted += 1,
            Err(status) => assert_eq!(status.code(), tonic::Code::ResourceExhausted),
        }
    }
    assert_eq!(granted, 3);
    let status = manager.status().await;
    assert_eq!(status.reservations.len(), 3);
    assert!(status.committed.unwrap().memory_mib <= status.allocatable.unwrap().memory_mib);
    drop(manager);
    let restarted = self::manager(directory.path(), Arc::new(RecordingNetwork::default())).await;
    assert_eq!(restarted.status().await.reservations.len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reservation_cancelled_while_persisting_is_finished_not_stranded() {
    let directory = tempfile::tempdir().unwrap();
    let manager = manager(directory.path(), Arc::new(RecordingNetwork::default())).await;
    let gate = Arc::new(Semaphore::new(0));
    *manager.before_reservation_persist.lock().unwrap() = Some(gate.clone());
    let rpc = tokio::spawn({
        let manager = manager.clone();
        async move {
            manager
                .reserve(reserve_request("cancelled", "gen-1", 512))
                .await
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !manager
        .state
        .lock()
        .await
        .pending_reservations
        .contains("cancelled.gen-1")
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the reservation was never admitted"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        manager
            .reserve(reserve_request("cancelled", "gen-1", 512))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    rpc.abort();
    let _ = rpc.await;
    *manager.before_reservation_persist.lock().unwrap() = None;
    gate.add_permits(1);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while manager
        .state
        .lock()
        .await
        .pending_reservations
        .contains("cancelled.gen-1")
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the pending marker was stranded"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    manager
        .reserve(reserve_request("cancelled", "gen-1", 512))
        .await
        .unwrap();
    manager
        .state
        .lock()
        .await
        .reservations
        .get_mut("cancelled.gen-1")
        .unwrap()
        .expires_at_ms = 0;
    assert!(manager.reclaim_expired().await);
    assert!(manager.status().await.reservations.is_empty());
    drop(manager);
    let restarted = self::manager(directory.path(), Arc::new(RecordingNetwork::default())).await;
    assert!(restarted.status().await.reservations.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn status_advertises_the_backend_identity() {
    let directory = tempfile::tempdir().unwrap();
    let manager = manager(directory.path(), Arc::new(RecordingNetwork::default())).await;
    let status = manager.status().await;
    let backend = status.backend.expect("backend identity");
    assert_eq!(backend.name, "firecracker");
    assert_eq!(backend.profile, "direct");
    assert_eq!(backend.version, "Firecracker v1.17.0");
    assert_eq!(
        backend.fence_evidence_schema,
        openshell_sandboxd_backend_firecracker::evidence::FENCE_SCHEMA
    );
    assert!(backend.capabilities.is_sorted());
    assert!(
        backend
            .capabilities
            .iter()
            .any(|cap| cap == capability::GRACEFUL_FLUSH_STOP)
    );
}

struct KillOnDrop(InstanceProcess);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if is_alive(&self.0) {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(self.0.pid),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
}

fn rebind_record(state: &std::path::Path, sandbox: &str, backend: (&str, &str)) {
    edit_record(state, sandbox, |inst| {
        inst.insert(
            "backend".into(),
            serde_json::json!({"name": backend.0, "profile": backend.1}),
        );
    });
}

fn edit_record(
    state: &std::path::Path,
    sandbox: &str,
    edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
) {
    let path = state.join(format!("inventory/sandboxes/{sandbox}.json"));
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(record["instance"].as_object_mut().unwrap());
    crate::state::write_atomic(&path, &serde_json::to_vec(&record).unwrap()).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn active_instances_of_another_backend_or_profile_are_never_adopted_or_signaled() {
    let Some(fixture) = fixture(&["bound"]).await else {
        return;
    };
    let prepared = fixture
        .manager
        .prepare_instance(prepare_request("bound", "gen-1", "unused"))
        .await
        .unwrap();
    fixture
        .manager
        .boot_instance(boot_request(&prepared, "bound", "gen-1"))
        .await
        .unwrap();
    let running = instance_record(&fixture.manager, "bound").await;
    assert_eq!(
        running.backend,
        BackendBinding {
            name: "firecracker".into(),
            profile: "direct".into()
        },
        "new records carry the launching backend"
    );
    let process = instance_process(&running).unwrap();
    let _guard = KillOnDrop(process);
    drop(fixture.manager);

    for (name, profile) in [("cloud-hypervisor", "direct"), ("firecracker", "jailer")] {
        rebind_record(&fixture.state, "bound", (name, profile));
        let refused = try_manager_with_fake_vmm(
            &fixture.state,
            fixture.network.clone(),
            &fixture.firecracker,
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("a manager started over a {name}/{profile} instance"))
        .to_string();
        assert!(
            refused.contains("another runtime backend or profile") && refused.contains("bound"),
            "{refused}"
        );
        assert!(
            is_alive(&process),
            "a {name}/{profile} instance was signaled"
        );
        assert!(
            !fixture.network.bindings.lock().unwrap().is_empty(),
            "a {name}/{profile} instance's network was touched"
        );
    }

    rebind_record(&fixture.state, "bound", ("firecracker", "direct"));
    let restarted = manager_with_fake_vmm(
        &fixture.state,
        fixture.network.clone(),
        &fixture.firecracker,
    )
    .await;
    let adopted = instance_record(&restarted, "bound").await;
    assert_eq!(adopted.phase, InstancePhaseRecord::Running);
    assert_eq!(adopted.pid, Some(process.pid));
    assert!(restarted.stop_instance("bound", "gen-1").await.unwrap());
    assert!(!is_alive(&process));
    drop(restarted);

    rebind_record(&fixture.state, "bound", ("cloud-hypervisor", "direct"));
    let restarted = manager_with_fake_vmm(
        &fixture.state,
        fixture.network.clone(),
        &fixture.firecracker,
    )
    .await;
    assert_eq!(
        instance_record(&restarted, "bound").await.phase,
        InstancePhaseRecord::Stopped
    );
    drop(restarted);

    edit_record(&fixture.state, "bound", |inst| {
        inst.insert("phase".into(), serde_json::json!("failed"));
    });
    let refused = try_manager_with_fake_vmm(
        &fixture.state,
        fixture.network.clone(),
        &fixture.firecracker,
    )
    .await
    .err()
    .expect("a manager started over a foreign failed instance")
    .to_string();
    assert!(
        refused.contains("termination was not confirmed"),
        "{refused}"
    );
    rebind_record(&fixture.state, "bound", ("firecracker", "direct"));
    manager_with_fake_vmm(
        &fixture.state,
        fixture.network.clone(),
        &fixture.firecracker,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_prepare_finishes_before_following_stop_and_leaves_no_resources() {
    let Some(fixture) = fixture(&[]).await else {
        return;
    };
    let image = write_layout(&fixture.directory.path().join("cancelled-image"));
    let manager = fixture.manager.clone();
    manager
        .reserve(reserve_request("cancelled-prepare", "gen-1", 256))
        .await
        .unwrap();
    let gate = Arc::new(Semaphore::new(0));
    *manager.before_prepare.lock().unwrap() = Some(gate.clone());
    let caller = {
        let manager = manager.clone();
        tokio::spawn(async move {
            manager
                .prepare_instance(prepare_request("cancelled-prepare", "gen-1", &image))
                .await
        })
    };
    let lock = manager.sandbox_lock("cancelled-prepare");
    tokio::time::timeout(Duration::from_secs(5), async {
        while lock.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    let stopped = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.stop_instance("cancelled-prepare", "gen-1").await })
    };
    gate.add_permits(1);
    assert!(
        tokio::time::timeout(Duration::from_secs(10), stopped)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    );
    let state = manager.state.lock().await;
    assert!(state.pending_slots.is_empty());
    assert!(state.reservations.is_empty());
    assert_eq!(
        state.sandboxes["cancelled-prepare"]
            .instance
            .as_ref()
            .unwrap()
            .phase,
        InstancePhaseRecord::Stopped
    );
    assert!(fixture.network.bindings.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fence_watcher_skips_stopping_instances_and_never_reinstalls_their_bindings() {
    let Some(fixture) = fixture(&["torn-down", "drifted"]).await else {
        return;
    };
    let manager = fixture.manager.clone();
    let links = {
        let mut state = manager.state.lock().await;
        let stopping = state
            .sandboxes
            .get_mut("torn-down")
            .unwrap()
            .instance
            .as_mut()
            .unwrap();
        stopping.phase = InstancePhaseRecord::Stopping;
        let torn_down = stopping.link.clone();
        let drifted = state.sandboxes["drifted"]
            .instance
            .as_ref()
            .unwrap()
            .link
            .clone();
        [torn_down, drifted]
    };
    for link in &links {
        fixture.network.detach(link).unwrap();
    }

    assert!(manager.verify_fence().await);
    let state = manager.state.lock().await;
    let stopping = state.sandboxes["torn-down"].instance.as_ref().unwrap();
    assert_eq!(stopping.phase, InstancePhaseRecord::Stopping);
    assert!(stopping.fence_intact);
    let drifted = state.sandboxes["drifted"].instance.as_ref().unwrap();
    assert_eq!(drifted.phase, InstancePhaseRecord::Failed);
    assert!(!drifted.fence_intact);
    assert!(fixture.network.bindings.lock().unwrap().is_empty());
}
