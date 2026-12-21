// SPDX-License-Identifier: Apache-2.0

//! Qualification of a kernel, runtime, and image combination on a real VM
//! backend (Firecracker).
//!
//! Boots one VM without a network device in capability-probe mode: the guest
//! init assembles the root exactly as for a sandbox and runs
//! `openshell-sandbox capability-probe-launch` as the resolved workload
//! identity. The probe actively exercises every kernel primitive the
//! capability-free sandbox needs (capabilities, `no_new_privs`, Landlock,
//! seccomp user notification, socket virtualization, loopback confinement,
//! the DNS relay) and prints a JSON report, which this module returns.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use openshell_sandboxd_backend_firecracker::FirecrackerBackend;
use openshell_sandboxd_backend_firecracker::config::{FirecrackerConfig, ProcessMode};
use openshell_sandboxd_backend_interface::{
    InstanceLaunch, NodeBackend as _, WorkloadMedia, is_alive,
};
use openshell_sandboxd_common::boot::{BOOT_BUNDLE_VERSION, BootBundle, GuestMode};

use crate::config::ImageConfig;
use crate::ext4::Ext4Tools;
use crate::image::{ImageCache, resolve_identity};

pub struct QualifyRequest {
    pub firecracker: PathBuf,
    pub kernel: PathBuf,
    pub init: PathBuf,
    pub sandbox: PathBuf,
    pub state_dir: PathBuf,
    pub image: String,
    pub user: String,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub timeout: Duration,
}

#[derive(Debug)]
pub struct QualifyReport {
    pub image_digest: String,
    pub runtime_digest: String,
    pub uid: u32,
    pub gid: u32,
    pub boot_to_exit: Duration,
    /// The probe's JSON report, when the guest produced one.
    pub report: Option<serde_json::Value>,
    pub console: String,
}

pub async fn qualify(request: QualifyRequest) -> anyhow::Result<QualifyReport> {
    let images = ImageCache::open(request.state_dir.join("images"), ImageConfig::default(), 1)?;
    let (image, _) = images.prepare(&request.image).await?;
    let identity = resolve_identity(&image.passwd, &image.group, &request.user, "")?;
    let runtime = crate::runtime::ensure_runtime_disk(
        &request.state_dir.join("runtime"),
        &request.init,
        &request.sandbox,
    )?;
    let instance_id = format!("{:010x}", rand_u64() & 0xff_ffff_ffff);
    let instance_dir = request.state_dir.join("instances").join(&instance_id);
    std::fs::create_dir_all(&instance_dir)?;
    let data_disk = instance_dir.join("data.ext4");
    Ext4Tools::default().create_writable(&data_disk, 256, "osnd-data")?;
    let bundle = BootBundle {
        version: BOOT_BUNDLE_VERSION,
        mode: GuestMode::CapabilityProbe,
        sandbox_id: "qualification".into(),
        generation: instance_id.clone(),
        instance_id: instance_id.clone(),
        hostname: "openshell-qualify".into(),
        uid: identity.uid,
        gid: identity.gid,
        workdir: "/sandbox".into(),
        log_level: "info".into(),
        boundary_config: String::new(),
        tls_certificate_chain_pem: String::new(),
        tls_private_key_pem: String::new(),
        runtime_env: std::collections::BTreeMap::new(),
        privileged: false,
    };
    let config_drive = instance_dir.join("config.img");
    crate::state::write_atomic(&config_drive, &bundle.encode_config_drive()?)?;
    let vmm = FirecrackerBackend::probe(FirecrackerConfig {
        binary: request.firecracker.clone(),
        process_mode: ProcessMode::Direct,
        jailer: None,
        stop_grace_seconds: 2,
    })?;
    let launch = InstanceLaunch {
        instance_id: instance_id.clone(),
        host: vmm.host_identity(None),
        instance_dir: instance_dir.clone(),
        media: WorkloadMedia::VmDisks {
            kernel: request.kernel.clone(),
            runtime_disk: runtime.path.clone(),
            image_disk: image.disk.clone(),
            data_disk,
            config_drive,
            extra_boot_args: String::new(),
        },
        link: None,
        vcpus: request.vcpus,
        memory_mib: request.memory_mib,
        cpu_millis: request.vcpus * 1000,
    };
    let started = Instant::now();
    let process = vmm.start(&launch)?;
    while is_alive(&process) && started.elapsed() < request.timeout {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let timed_out = is_alive(&process);
    vmm.terminate(&process).await;
    let boot_to_exit = started.elapsed();
    let console = std::fs::read_to_string(instance_dir.join("console.log")).unwrap_or_default();
    let report = console
        .lines()
        .filter_map(|line| line.find('{').map(|start| &line[start..]))
        .find_map(|json| {
            serde_json::from_str::<serde_json::Value>(json)
                .ok()
                .filter(|value| value.get("qualified").is_some())
        });
    let _ = std::fs::remove_dir_all(&instance_dir);
    if timed_out {
        anyhow::bail!(
            "qualification VM did not finish within {:?}:\n{console}",
            request.timeout
        );
    }
    Ok(QualifyReport {
        image_digest: image.digest.clone(),
        runtime_digest: runtime.digest,
        uid: identity.uid,
        gid: identity.gid,
        boot_to_exit,
        report,
        console,
    })
}

fn rand_u64() -> u64 {
    let bytes = openshell_crypto::random_bytes::<8>().unwrap_or_default();
    u64::from_le_bytes(bytes)
}
