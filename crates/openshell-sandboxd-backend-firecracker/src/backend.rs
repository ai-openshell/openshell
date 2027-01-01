// SPDX-License-Identifier: Apache-2.0

//! Linux Firecracker VMM backend implementation.

use std::ops::Range;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use futures::future::BoxFuture;
use openshell_sandboxd_backend_interface::process::{
    self, Discovery, InstanceProcess, LaunchCoordinates, now_ms, process_start_ticks,
};
use openshell_sandboxd_backend_interface::{
    BackendBinding, BackendDescription, BackendError, HostIdentity, InstanceLaunch, NodeBackend,
    RuntimeTelemetry, StopOutcome, WorkloadKind, WorkloadMedia, capability,
};
use openshell_sandboxd_common::fence::NetworkFenceEvidence;
use serde_json::json;

use crate::BACKEND_NAME;
use crate::config::{FirecrackerConfig, JailerConfig, ProcessMode};
use crate::evidence::{FENCE_SCHEMA, FirecrackerFenceEvidence};

/// Firecracker's host-side vsock socket in the instance directory (or chroot).
pub const CONTROL_SOCKET: &str = "vsock.sock";

/// Named pipe Firecracker writes its metrics to, in the instance directory
/// (or chroot). A pipe keeps disk use flat; Firecracker opens it
/// non-blocking, so an absent or slow reader costs lines, never a stall.
pub const METRICS_FIFO: &str = "metrics.fifo";

/// Firecracker's own log (warnings and errors only), next to the pipe.
pub const VMM_LOG: &str = "firecracker.log";

/// Kernel arguments every Firecracker guest gets before the operator's.
pub const BASE_BOOT_ARGS: &str = "console=ttyS0 reboot=k panic=-1 pci=off";

pub struct FirecrackerBackend {
    config: FirecrackerConfig,
    description: BackendDescription,
}

const fn profile(mode: &ProcessMode) -> &'static str {
    match mode {
        ProcessMode::Jailer => "jailer",
        ProcessMode::Direct => "direct",
    }
}

fn write_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)
}

/// First line of `binary --version`, if it starts with `expected`.
fn identify(binary: &Path, expected: &str) -> anyhow::Result<String> {
    let output = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| anyhow::anyhow!("run {} --version: {error}", binary.display()))?;
    let version = String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();
    anyhow::ensure!(
        output.status.success() && version.starts_with(expected),
        "{} is not {expected} (reported {version:?})",
        binary.display()
    );
    Ok(version)
}

/// Adapter base arguments followed by the operator's, without duplicates.
fn boot_args(extra: &str) -> String {
    let extra = extra.split_whitespace().collect::<Vec<_>>();
    BASE_BOOT_ARGS
        .split_whitespace()
        .filter(|token| !extra.contains(token))
        .chain(extra.iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Firecracker machine configuration for a VM launch.
///
/// The drive order matches `openshell-sandboxd-vm-init`: runtime root `/dev/vda`, image
/// `/dev/vdb`, data `/dev/vdc`, config drive `/dev/vdd`.
pub fn machine_config(
    launch: &InstanceLaunch,
    path: impl Fn(&Path, &str) -> String,
) -> Result<serde_json::Value, BackendError> {
    let WorkloadMedia::VmDisks {
        kernel,
        runtime_disk,
        image_disk,
        data_disk,
        config_drive,
        extra_boot_args,
    } = &launch.media
    else {
        return Err(BackendError::UnsupportedMedia(
            "firecracker requires VM disk media",
        ));
    };
    let mut args = boot_args(extra_boot_args);
    args.push_str(" root=/dev/vda ro rootfstype=ext4 init=/init");
    args.push_str(" openshell.image=/dev/vdb openshell.data=/dev/vdc openshell.config=/dev/vdd");
    if let Some(link) = &launch.link {
        args.push(' ');
        args.push_str(&link.kernel_ip_argument());
    }
    let network_interfaces = launch
        .link
        .as_ref()
        .map(|link| {
            vec![json!({
                "iface_id": "eth0",
                "guest_mac": link.guest_mac,
                "host_dev_name": link.tap_device,
            })]
        })
        .unwrap_or_default();
    Ok(json!({
        "boot-source": {
            "kernel_image_path": path(kernel, "vmlinux"),
            "boot_args": args,
        },
        "drives": [
            {"drive_id": "runtime", "path_on_host": path(runtime_disk, "runtime.ext4"), "is_root_device": true, "is_read_only": true},
            {"drive_id": "image", "path_on_host": path(image_disk, "image.ext4"), "is_root_device": false, "is_read_only": true},
            {"drive_id": "data", "path_on_host": path(data_disk, "data.ext4"), "is_root_device": false, "is_read_only": false, "cache_type": "Writeback"},
            {"drive_id": "config", "path_on_host": path(config_drive, "config.img"), "is_root_device": false, "is_read_only": true},
        ],
        "network-interfaces": network_interfaces,
        "vsock": {
            "guest_cid": openshell_sandboxd_common::boot::GUEST_VSOCK_CID,
            "uds_path": path(&launch.instance_dir.join(CONTROL_SOCKET), CONTROL_SOCKET),
        },
        "machine-config": {
            "vcpu_count": launch.vcpus,
            "mem_size_mib": launch.memory_mib,
            "smt": false,
        },
        "entropy": {},
        "metrics": {
            "metrics_path": path(&launch.instance_dir.join(METRICS_FIFO), METRICS_FIFO),
        },
        "logger": {
            "log_path": path(&launch.instance_dir.join(VMM_LOG), VMM_LOG),
            "level": "Warning",
            "show_level": true,
            "show_log_origin": false,
        },
    }))
}

impl FirecrackerBackend {
    /// Probe the configured Firecracker (and jailer) binaries on the host.
    pub fn probe(config: FirecrackerConfig) -> anyhow::Result<Self> {
        let version = identify(&config.binary, "Firecracker v")?;
        if config.process_mode == ProcessMode::Jailer {
            let jailer = config
                .jailer
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("firecracker.jailer is required in jailer mode"))?;
            identify(&jailer.binary, "Jailer v")?;
        }
        Ok(Self::new(config, version))
    }

    /// Construct an adapter with an already known VMM version.
    #[must_use]
    pub fn new(config: FirecrackerConfig, version: String) -> Self {
        let mut capabilities = vec![
            capability::GRACEFUL_FLUSH_STOP,
            capability::HOST_VSOCK_CONTROL,
            capability::PROCESS_ADOPTION,
            capability::SINGLE_TAP_NIC,
            capability::FLUSHING_WRITABLE_DISK,
        ];
        if config.process_mode == ProcessMode::Jailer {
            capabilities.push(capability::PROCESS_JAIL);
        }
        let mut capabilities = capabilities
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        capabilities.sort();
        let description = BackendDescription {
            binding: BackendBinding {
                name: BACKEND_NAME.to_string(),
                profile: profile(&config.process_mode).to_string(),
            },
            version,
            capabilities,
            fence_evidence_schema: FENCE_SCHEMA.to_string(),
            workload_kind: WorkloadKind::VmDisks,
        };
        Self {
            config,
            description,
        }
    }

    fn exec_name(&self) -> String {
        self.config
            .binary
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("firecracker")
            .to_string()
    }

    const fn jail(&self) -> Option<&JailerConfig> {
        match (&self.config.process_mode, &self.config.jailer) {
            (ProcessMode::Jailer, Some(jailer)) => Some(jailer),
            _ => None,
        }
    }

    fn jail_dir(&self, jailer: &JailerConfig, instance_id: &str) -> PathBuf {
        jailer.chroot_base.join(self.exec_name()).join(instance_id)
    }

    #[must_use]
    pub fn launch_coordinates(
        &self,
        instance_id: &str,
        instance_dir: &Path,
        host: HostIdentity,
    ) -> LaunchCoordinates {
        self.jail().map_or_else(
            || LaunchCoordinates {
                executable: self.config.binary.clone(),
                uid: nix::unistd::getuid().as_raw(),
                arguments: vec![
                    ("--id".into(), instance_id.into()),
                    (
                        "--config-file".into(),
                        instance_dir.join("firecracker.json").display().to_string(),
                    ),
                ],
            },
            |jailer| LaunchCoordinates {
                executable: self
                    .jail_dir(jailer, instance_id)
                    .join("root")
                    .join(self.exec_name()),
                uid: host.uid,
                arguments: vec![
                    ("--id".into(), instance_id.into()),
                    ("--config-file".into(), "/firecracker.json".into()),
                ],
            },
        )
    }

    #[must_use]
    pub fn control_socket(&self, instance_id: &str, instance_dir: &Path) -> PathBuf {
        self.jail().map_or_else(
            || instance_dir.join(CONTROL_SOCKET),
            |jailer| {
                self.jail_dir(jailer, instance_id)
                    .join("root")
                    .join(CONTROL_SOCKET)
            },
        )
    }

    const fn grace(&self) -> Duration {
        Duration::from_secs(self.config.stop_grace_seconds)
    }

    fn start_direct(&self, launch: &InstanceLaunch) -> Result<InstanceProcess, BackendError> {
        let config_path = launch.instance_dir.join("firecracker.json");
        let config = machine_config(launch, |path, _| path.display().to_string())?;
        write_atomic(
            &config_path,
            &serde_json::to_vec_pretty(&config).map_err(std::io::Error::other)?,
        )?;
        prepare_telemetry(&launch.instance_dir, None)?;
        let socket = launch.instance_dir.join("api.sock");
        let _ = std::fs::remove_file(&socket);
        let _ = std::fs::remove_file(launch.instance_dir.join(CONTROL_SOCKET));
        let console = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(launch.instance_dir.join("console.log"))?;
        let mut command = Command::new(&self.config.binary);
        command
            .arg("--api-sock")
            .arg(&socket)
            .arg("--config-file")
            .arg(&config_path)
            .arg("--id")
            .arg(&launch.instance_id)
            .stdin(Stdio::null())
            .stdout(console.try_clone()?)
            .stderr(console)
            .process_group(0);
        let mut child = command
            .spawn()
            .map_err(|error| BackendError::Start(error.to_string()))?;
        let pid = i32::try_from(child.id())
            .map_err(|_| BackendError::Start("PID out of range".into()))?;
        let start_ticks = process_start_ticks(pid)
            .ok_or_else(|| BackendError::Start("firecracker exited immediately".into()))?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(InstanceProcess {
            pid,
            start_ticks,
            started_at_ms: now_ms(),
        })
    }

    fn start_jailed(
        &self,
        launch: &InstanceLaunch,
        jailer: &JailerConfig,
    ) -> Result<InstanceProcess, BackendError> {
        use std::os::unix::fs::PermissionsExt as _;

        let WorkloadMedia::VmDisks {
            kernel,
            runtime_disk,
            image_disk,
            data_disk,
            config_drive,
            ..
        } = &launch.media
        else {
            return Err(BackendError::UnsupportedMedia(
                "firecracker requires VM disk media",
            ));
        };
        let exec_name = self.exec_name();
        let host = launch.host;
        let chroot = self.jail_dir(jailer, &launch.instance_id).join("root");
        std::fs::create_dir_all(&chroot)?;
        for (source, name, shared) in [
            (kernel, "vmlinux", true),
            (runtime_disk, "runtime.ext4", true),
            (image_disk, "image.ext4", true),
            (data_disk, "data.ext4", false),
            (config_drive, "config.img", false),
        ] {
            let target = chroot.join(name);
            let _ = std::fs::remove_file(&target);
            std::fs::hard_link(source, &target)?;
            if shared {
                share_read_only(&target)?;
            } else {
                std::os::unix::fs::chown(&target, Some(host.uid), Some(host.gid))?;
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
            }
        }
        let config = machine_config(launch, |_, name| format!("/{name}"))?;
        let config_path = chroot.join("firecracker.json");
        write_atomic(
            &config_path,
            &serde_json::to_vec_pretty(&config).map_err(std::io::Error::other)?,
        )?;
        std::os::unix::fs::chown(&config_path, Some(host.uid), Some(host.gid))?;
        prepare_telemetry(&chroot, Some(host))?;
        let quota = u64::from(launch.cpu_millis.max(100)) * 100;
        let memory_limit = (launch.memory_mib + 64) * (1 << 20);
        let status = Command::new(&jailer.binary)
            .args(["--id", &launch.instance_id])
            .arg("--exec-file")
            .arg(&self.config.binary)
            .args([
                "--uid",
                &host.uid.to_string(),
                "--gid",
                &host.gid.to_string(),
            ])
            .arg("--chroot-base-dir")
            .arg(&jailer.chroot_base)
            .args([
                "--cgroup-version",
                "2",
                "--parent-cgroup",
                &jailer.parent_cgroup,
            ])
            .args(["--cgroup", &format!("cpu.max={quota} 100000")])
            .args(["--cgroup", &format!("memory.max={memory_limit}")])
            .args(["--cgroup", "pids.max=64"])
            .arg("--daemonize")
            .args([
                "--",
                "--api-sock",
                "/api.sock",
                "--config-file",
                "/firecracker.json",
            ])
            .stdin(Stdio::null())
            .status()
            .map_err(|error| BackendError::Start(error.to_string()))?;
        if !status.success() {
            return Err(BackendError::Start(format!("jailer exited with {status}")));
        }
        let pid_file = chroot.join(format!("{exec_name}.pid"));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = std::fs::read_to_string(&pid_file)
                && let Ok(pid) = text.trim().parse::<i32>()
                && let Some(start_ticks) = process_start_ticks(pid)
            {
                return Ok(InstanceProcess {
                    pid,
                    start_ticks,
                    started_at_ms: now_ms(),
                });
            }
            if std::time::Instant::now() > deadline {
                return Err(BackendError::Start(
                    "jailer did not report a running VMM".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl NodeBackend for FirecrackerBackend {
    fn describe(&self) -> &BackendDescription {
        &self.description
    }

    fn host_id_range(&self) -> Option<Range<u32>> {
        self.jail().and_then(JailerConfig::id_range)
    }

    fn host_identity(&self, host_id: Option<u32>) -> HostIdentity {
        match (self.jail(), host_id) {
            (Some(_), Some(id)) => HostIdentity { uid: id, gid: id },
            (Some(jailer), None) => HostIdentity {
                uid: jailer.uid,
                gid: jailer.gid,
            },
            (None, _) => HostIdentity {
                uid: nix::unistd::getuid().as_raw(),
                gid: nix::unistd::getgid().as_raw(),
            },
        }
    }

    fn build_fence_evidence(
        &self,
        network: &NetworkFenceEvidence,
    ) -> Result<Vec<u8>, BackendError> {
        Ok(FirecrackerFenceEvidence::from_network(network).canonical_json())
    }

    fn start(&self, launch: &InstanceLaunch) -> Result<InstanceProcess, BackendError> {
        match (&self.config.process_mode, &self.config.jailer) {
            (ProcessMode::Direct, _) => self.start_direct(launch),
            (ProcessMode::Jailer, Some(jailer)) => self.start_jailed(launch, jailer),
            (ProcessMode::Jailer, None) => {
                Err(BackendError::Start("jailer is not configured".into()))
            }
        }
    }

    fn discover(&self, instance_id: &str, instance_dir: &Path, host: HostIdentity) -> Discovery {
        process::discover(&self.launch_coordinates(instance_id, instance_dir, host))
    }

    fn shutdown<'a>(
        &'a self,
        instance_id: &'a str,
        instance_dir: &'a Path,
        process: &'a InstanceProcess,
    ) -> BoxFuture<'a, StopOutcome> {
        Box::pin(async move {
            if !process::is_alive(process) {
                return StopOutcome::NotRunning;
            }
            let control = self.control_socket(instance_id, instance_dir);
            let outcome =
                match tokio::time::timeout(self.grace(), request_guest_shutdown(&control)).await {
                    Ok(Ok(())) => {
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                        while process::is_alive(process) && tokio::time::Instant::now() < deadline {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        StopOutcome::Flushed
                    }
                    Ok(Err(error)) => StopOutcome::Forced(error.to_string()),
                    Err(_) => {
                        StopOutcome::Forced("the guest did not confirm a flush in time".to_string())
                    }
                };
            process::terminate(process, self.grace()).await;
            outcome
        })
    }

    fn terminate<'a>(&'a self, process: &'a InstanceProcess) -> BoxFuture<'a, ()> {
        Box::pin(process::terminate(process, self.grace()))
    }

    fn cleanup(&self, instance_id: &str) {
        if let Some(jailer) = self.jail() {
            let _ = std::fs::remove_dir_all(self.jail_dir(jailer, instance_id));
        }
    }

    fn runtime_telemetry(
        &self,
        instance_id: &str,
        instance_dir: &Path,
    ) -> Option<RuntimeTelemetry> {
        let dir = self.jail().map_or_else(
            || instance_dir.to_path_buf(),
            |jailer| self.jail_dir(jailer, instance_id).join("root"),
        );
        Some(RuntimeTelemetry {
            metrics: dir.join(METRICS_FIFO),
            log: dir.join(VMM_LOG),
        })
    }
}

/// Create a fresh metrics pipe and an empty log in `dir`, readable and
/// writable only by the VMM's host identity (`owner`, or the current user).
fn prepare_telemetry(dir: &Path, owner: Option<HostIdentity>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let fifo = dir.join(METRICS_FIFO);
    let _ = std::fs::remove_file(&fifo);
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600))
        .map_err(std::io::Error::from)?;
    let log = dir.join(VMM_LOG);
    std::fs::write(&log, b"")?;
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600))?;
    if let Some(owner) = owner {
        for path in [&fifo, &log] {
            std::os::unix::fs::chown(path, Some(owner.uid), Some(owner.gid))?;
        }
    }
    Ok(())
}

fn share_read_only(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let metadata = std::fs::metadata(path)?;
    if metadata.uid() != 0 || metadata.gid() != 0 {
        std::os::unix::fs::chown(path, Some(0), Some(0))?;
    }
    if metadata.permissions().mode() & 0o7777 != 0o444 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444))?;
    }
    Ok(())
}

async fn request_guest_shutdown(control_socket: &Path) -> std::io::Result<()> {
    use openshell_sandboxd_common::boot::{
        CONTROL_FLUSHED_REPLY, CONTROL_SHUTDOWN_REQUEST, GUEST_CONTROL_VSOCK_PORT,
    };
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
    let stream = tokio::net::UnixStream::connect(control_socket).await?;
    let mut stream = tokio::io::BufReader::new(stream);
    stream
        .get_mut()
        .write_all(format!("CONNECT {GUEST_CONTROL_VSOCK_PORT}\n").as_bytes())
        .await?;
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    if !line.starts_with("OK ") {
        return Err(std::io::Error::other(
            "the guest control channel refused the connection",
        ));
    }
    stream.get_mut().write_all(CONTROL_SHUTDOWN_REQUEST).await?;
    let mut reply = vec![0_u8; CONTROL_FLUSHED_REPLY.len()];
    stream.read_exact(&mut reply).await?;
    if reply != CONTROL_FLUSHED_REPLY {
        return Err(std::io::Error::other("unexpected guest control reply"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct_config(binary: &Path) -> FirecrackerConfig {
        FirecrackerConfig {
            binary: binary.to_path_buf(),
            process_mode: ProcessMode::Direct,
            jailer: None,
            stop_grace_seconds: 1,
        }
    }

    #[tokio::test]
    async fn graceful_shutdown_speaks_the_firecracker_vsock_handshake() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join(CONTROL_SOCKET);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let guest = tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(line, "CONNECT 1024\n");
            stream
                .get_mut()
                .write_all(b"OK 1073741824\n")
                .await
                .unwrap();
            let mut request = [0_u8; 9];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"shutdown\n");
            stream.get_mut().write_all(b"flushed\n").await.unwrap();
        });
        request_guest_shutdown(&socket).await.unwrap();
        guest.await.unwrap();
        assert!(
            request_guest_shutdown(&directory.path().join("missing"))
                .await
                .is_err()
        );
    }

    #[test]
    fn machine_config_wires_disks_network_and_kernel_arguments() {
        let link = openshell_sandboxd_common::network::GuestPool::parse("10.239.0.0/22")
            .unwrap()
            .link(1, "0123456789")
            .unwrap();
        let launch = InstanceLaunch {
            instance_id: "0123456789".into(),
            host: HostIdentity { uid: 1, gid: 1 },
            instance_dir: "/state/instances/0123456789".into(),
            media: WorkloadMedia::VmDisks {
                kernel: "/k".into(),
                runtime_disk: "/r".into(),
                image_disk: "/i".into(),
                data_disk: "/d".into(),
                config_drive: "/c".into(),
                extra_boot_args: "quiet".into(),
            },
            link: Some(link),
            vcpus: 2,
            memory_mib: 512,
            cpu_millis: 1500,
        };
        let config = machine_config(&launch, |path, _| path.display().to_string()).unwrap();
        let boot_args = config["boot-source"]["boot_args"].as_str().unwrap();
        assert!(boot_args.starts_with("console=ttyS0 reboot=k panic=-1 pci=off quiet "));
        assert!(boot_args.contains("init=/init"));
        assert_eq!(
            config["network-interfaces"][0]["host_dev_name"],
            "osnd0123456789"
        );
        assert_eq!(config["drives"][2]["cache_type"], "Writeback");
        assert_eq!(
            config["metrics"]["metrics_path"],
            "/state/instances/0123456789/metrics.fifo"
        );
        assert_eq!(
            config["logger"]["log_path"],
            "/state/instances/0123456789/firecracker.log"
        );
        assert_eq!(config["logger"]["level"], "Warning");
        let jailed = machine_config(&launch, |_, name| format!("/{name}")).unwrap();
        assert_eq!(jailed["metrics"]["metrics_path"], "/metrics.fifo");
        assert_eq!(jailed["logger"]["log_path"], "/firecracker.log");
    }

    #[test]
    fn telemetry_is_a_private_pipe_and_an_empty_log() {
        use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(VMM_LOG), "stale line\n").unwrap();
        // A leftover regular file where the pipe goes is replaced.
        std::fs::write(directory.path().join(METRICS_FIFO), "stale").unwrap();
        prepare_telemetry(directory.path(), None).unwrap();
        let fifo = std::fs::metadata(directory.path().join(METRICS_FIFO)).unwrap();
        assert!(fifo.file_type().is_fifo());
        assert_eq!(fifo.permissions().mode() & 0o777, 0o600);
        let log = std::fs::metadata(directory.path().join(VMM_LOG)).unwrap();
        assert_eq!(log.len(), 0);
        assert_eq!(log.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn telemetry_paths_follow_the_process_mode() {
        let direct = FirecrackerBackend::new(
            direct_config(Path::new("/usr/bin/firecracker")),
            "Firecracker v1.17.0".into(),
        );
        assert_eq!(
            direct.runtime_telemetry("abc", Path::new("/state/instances/abc")),
            Some(RuntimeTelemetry {
                metrics: "/state/instances/abc/metrics.fifo".into(),
                log: "/state/instances/abc/firecracker.log".into(),
            })
        );
        let mut config = direct_config(Path::new("/usr/bin/firecracker"));
        config.process_mode = ProcessMode::Jailer;
        config.jailer = Some(JailerConfig {
            binary: "/usr/bin/jailer".into(),
            chroot_base: "/srv/jailer".into(),
            uid: 10123,
            gid: 10123,
            parent_cgroup: "openshell".into(),
            id_range_start: None,
            id_count: 0,
        });
        let jailed = FirecrackerBackend::new(config, "Firecracker v1.17.0".into());
        assert_eq!(
            jailed.runtime_telemetry("abc", Path::new("/state/instances/abc")),
            Some(RuntimeTelemetry {
                metrics: "/srv/jailer/firecracker/abc/root/metrics.fifo".into(),
                log: "/srv/jailer/firecracker/abc/root/firecracker.log".into(),
            })
        );
    }

    #[test]
    fn probing_refuses_binaries_that_are_not_firecracker() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let impostor = directory.path().join("impostor");
        std::fs::write(&impostor, "#!/bin/sh\necho 'cloud-hypervisor v48.0'\n").unwrap();
        let genuine = directory.path().join("genuine");
        std::fs::write(&genuine, "#!/bin/sh\necho 'Firecracker v1.17.0'\necho\n").unwrap();
        for script in [&impostor, &genuine] {
            std::fs::set_permissions(script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(FirecrackerBackend::probe(direct_config(&impostor)).is_err());
        let accepted = FirecrackerBackend::probe(direct_config(&genuine)).unwrap();
        assert_eq!(accepted.describe().version, "Firecracker v1.17.0");
    }
}
