// SPDX-License-Identifier: Apache-2.0

//! Protected VM guest runtime with boot-once BPF LSM sealing.

#![allow(unsafe_code)]

mod bpf_lsm;
pub(crate) mod path_view;
pub mod placement;
mod providers;

pub use providers::{ProviderFilesStage, StagedProviderGeneration};

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openshell_core::policy::SandboxPolicy;
use openshell_sandbox_backend::guest::{GuestAuditEvidence, GuestRuntimeProfile};

use crate::linux::workload_launcher::WorkloadLauncher;
use crate::network_broker::NetworkBroker;
use bpf_lsm::{BpfLsmHandle, SealConfig, kernel_dev};
use placement::GuestPlacement;

/// Runtime-private root tmpfs directory (holds bootstrap, CA material, state).
pub const RUNTIME_BASE_DIR: &str = "/run/openshell";
/// Runtime-owned CA material, bind-mounted read-only into the workload.
pub const RUNTIME_TLS_DIR: &str = "/run/openshell/tls";
/// Where the workload sees the CA material.
pub const WORKLOAD_TLS_DIR: &str = "/etc/openshell-tls";
/// Runtime-owned managed provider config root, bind-mounted read-only onto
/// `/run/openshell` inside the workload.
pub const RUNTIME_PROVIDERS_DIR: &str = "/run/openshell/providers-root";
/// Where the workload mounts the read-only managed provider root.
pub const WORKLOAD_PROVIDERS_ROOT: &str = "/run/openshell";
/// Runtime-owned freezer cgroup parent (outside the workload's cgroupns).
pub const WORKLOAD_CGROUP_DIR: &str = "/sys/fs/cgroup/openshell-workload";
/// Workload's child cgroup directory (the workload's cgroupns root).
pub const WORKLOAD_CGROUP_INIT_DIR: &str = "/sys/fs/cgroup/openshell-workload/init";
/// Leaf cgroup inside `init/` where workload processes are placed so workloads
/// (e.g. systemd) can enable `cgroup.subtree_control` on `init/` without EBUSY.
pub const WORKLOAD_CGROUP_APP_DIR: &str = "/sys/fs/cgroup/openshell-workload/init/workload";

/// Hidden subcommand for the workload namespace holder (workload PID 1).
pub const WORKLOAD_HOLD_ROLE: &str = "workload-hold";
/// Hidden subcommand for the cgroup freezer qualification canary.
pub const FREEZE_CANARY_ROLE: &str = "guest-freeze-canary";
/// Hidden subcommand for the post-seal BPF LSM active self-probe.
pub const SEAL_PROBE_ROLE: &str = "guest-seal-probe";
/// Hidden subcommand for placed SFTP helper (runs inside workload namespaces).
pub const SFTP_ROLE: &str = "sftp-server";

/// Active self-probe run in a fresh non-shim child after `load_and_seal`:
/// verifies that BPF LSM denies `bpf()` and `AF_VSOCK` for non-shim tasks.
pub fn run_seal_probe() -> io::Result<()> {
    // SAFETY: invalid BPF_MAP_CREATE call is rejected by lsm/bpf with EPERM
    // before attribute dereference.
    let bpf_rc = unsafe { libc::syscall(libc::SYS_bpf, 0, std::ptr::null::<u8>(), 0) };
    let bpf_err = io::Error::last_os_error().raw_os_error();
    if bpf_rc >= 0 || bpf_err != Some(libc::EPERM) {
        return Err(io::Error::other(format!(
            "BPF LSM did not block bpf() for non-shim task (rc={bpf_rc}, errno={bpf_err:?})"
        )));
    }
    // SAFETY: scalar socket(AF_VSOCK, SOCK_STREAM, 0) probe.
    let vsock_fd =
        unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    let vsock_err = io::Error::last_os_error().raw_os_error();
    if vsock_fd >= 0 {
        // SAFETY: close leaked probe descriptor before failing.
        unsafe { libc::close(vsock_fd) };
        return Err(io::Error::other(
            "BPF LSM did not block AF_VSOCK socket creation for non-shim task",
        ));
    }
    if vsock_err != Some(libc::EPERM) && vsock_err != Some(libc::EAFNOSUPPORT) {
        return Err(io::Error::other(format!(
            "unexpected AF_VSOCK probe errno={vsock_err:?}"
        )));
    }
    Ok(())
}

/// Freezer-qualification canary: arms a periodic `SIGCONT` timer and writes
/// progress bytes until killed. Proves `cgroup.freeze` holds even against a
/// hostile self-resuming workload.
pub fn run_freeze_canary() -> io::Result<()> {
    // SAFETY: zeroed sigevent/itimerspec for timer_create/timer_settime.
    unsafe {
        let mut event: libc::sigevent = std::mem::zeroed();
        event.sigev_notify = libc::SIGEV_SIGNAL;
        event.sigev_signo = libc::SIGCONT;
        let mut timer: libc::timer_t = std::mem::zeroed();
        if libc::timer_create(libc::CLOCK_MONOTONIC, &raw mut event, &raw mut timer) != 0 {
            return Err(io::Error::last_os_error());
        }
        let period = libc::timespec {
            tv_sec: 0,
            tv_nsec: 20_000_000,
        };
        let spec = libc::itimerspec {
            it_interval: period,
            it_value: period,
        };
        if libc::timer_settime(timer, 0, &raw const spec, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut stdout = io::stdout().lock();
    loop {
        stdout.write_all(b".")?;
        stdout.flush()?;
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Serve SFTP from the workspace descriptor pinned before workload launch.
pub fn run_sftp_helper(root: PathBuf, raw_fd: i32) -> miette::Result<()> {
    use miette::IntoDiagnostic as _;
    use std::os::fd::FromRawFd as _;

    if raw_fd < 3 {
        return Err(miette::miette!(
            "invalid SFTP workspace descriptor {raw_fd}"
        ));
    }
    // SAFETY: the shim duplicates the descriptor exclusively for this helper.
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };
    rustix::io::fcntl_setfd(&owned, rustix::io::FdFlags::CLOEXEC).into_diagnostic()?;
    let workspace = crate::sftp::WorkspaceRoot::from_owned_fd(owned, root);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .into_diagnostic()?;
    runtime.block_on(crate::sftp::serve(
        tokio::io::join(tokio::io::stdin(), tokio::io::stdout()),
        Arc::new(workspace),
    ))
}

/// Find a login shell confined to `workload_root`.
#[must_use]
pub fn find_workload_login_shell(workload_root: &Path) -> Option<String> {
    for candidate in ["/bin/bash", "/usr/bin/bash", "/bin/sh", "/usr/bin/sh"] {
        if path_view::is_executable_in_root(workload_root, Path::new(candidate)) {
            return Some(candidate.to_string());
        }
    }
    None
}

/// Detect a login shell inside `workload_root`, defaulting to `/bin/sh`.
#[must_use]
pub fn detect_workload_login_shell(workload_root: &Path) -> String {
    find_workload_login_shell(workload_root).unwrap_or_else(|| "/bin/sh".to_string())
}

/// Read an image-embedded sandbox policy confined to `workload_root`.
/// Result of discovering an image-embedded sandbox policy inside the workload root.
#[derive(Debug, PartialEq, Eq)]
pub enum DiscoveredImagePolicy {
    Found(String),
    Missing,
    Invalid,
}

pub fn discover_workload_image_policy(workload_root: &Path) -> DiscoveredImagePolicy {
    for path in [
        openshell_policy::CONTAINER_POLICY_PATH,
        openshell_policy::LEGACY_CONTAINER_POLICY_PATH,
    ] {
        match path_view::read_to_string_in_root(workload_root, Path::new(path), 1_048_576) {
            Ok(yaml) => return DiscoveredImagePolicy::Found(yaml),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return DiscoveredImagePolicy::Invalid,
        }
    }
    DiscoveredImagePolicy::Missing
}

fn freeze_cgroup() -> io::Result<bool> {
    let dir = Path::new(WORKLOAD_CGROUP_DIR);
    fs::write(dir.join("cgroup.freeze"), "1\n")?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let events = dir.join("cgroup.events");
    while Instant::now() < deadline {
        if fs::read_to_string(&events)?
            .lines()
            .any(|line| line.trim() == "frozen 1")
        {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(false)
}

fn qualify_cgroup_freezer() -> io::Result<bool> {
    fs::create_dir_all(WORKLOAD_CGROUP_INIT_DIR)?;
    let mut child = Command::new(std::env::current_exe()?)
        .arg(FREEZE_CANARY_ROLE)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let frozen = (|| {
        fs::write(
            Path::new(WORKLOAD_CGROUP_INIT_DIR).join("cgroup.procs"),
            format!("{}\n", child.id()),
        )?;
        child
            .stdout
            .as_mut()
            .ok_or_else(|| io::Error::other("missing canary stdout"))?
            .read_exact(&mut [0])?;
        freeze_cgroup()
    })();
    let _ = child.kill();
    let thawed = fs::write(Path::new(WORKLOAD_CGROUP_DIR).join("cgroup.freeze"), "0\n");
    let _ = child.wait();
    thawed?;
    frozen
}

fn qualify_seal_probe() -> anyhow::Result<()> {
    let status = Command::new(std::env::current_exe()?)
        .arg(SEAL_PROBE_ROLE)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map_err(|e| anyhow::anyhow!("run post-seal BPF LSM self-probe: {e}"))?;
    if !status.success() {
        anyhow::bail!("post-seal BPF LSM self-probe failed: {status}");
    }
    Ok(())
}

/// Active guest runtime owned by `BoundaryServer`.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independently measured startup security checks reported as audit evidence"
)]
pub struct GuestRuntime {
    pub(crate) profile: GuestRuntimeProfile,
    placement: Arc<GuestPlacement>,
    bpf_lsm: Mutex<BpfLsmHandle>,
    providers_stage: ProviderFilesStage,
    bpf_lsm_sealed: bool,
    vsock_blocked: bool,
    bpf_policy_enforced: AtomicBool,
    standing_freeze: bool,
    init_net_isolated: bool,
    seccomp_addfd_send: bool,
}

impl GuestRuntime {
    /// Bootstrap the guest runtime, qualify cgroup freeze, start the
    /// workload namespace holder, arm and freeze the boot-once BPF LSM, and
    /// return the runtime plus the networking `WorkloadLauncher` and `NetworkBroker`.
    pub(crate) fn start(
        profile: GuestRuntimeProfile,
        workload_root: PathBuf,
        protected_control_port: Option<u16>,
    ) -> anyhow::Result<(Arc<Self>, WorkloadLauncher, NetworkBroker)> {
        profile
            .validate()
            .map_err(|e| anyhow::anyhow!("invalid guest profile: {e}"))?;

        if !profile.is_root() {
            let abi = crate::sandbox::linux::require_landlock_abi()
                .map_err(|e| anyhow::anyhow!("qualify guest Landlock: {e}"))?;
            if abi < 6 {
                anyhow::bail!(
                    "standard VM workloads require Landlock ABI 6 signal scoping, found {abi}"
                );
            }
        }
        let uid = nix::unistd::geteuid().as_raw();
        if uid != 0 {
            anyhow::bail!("guest runtime requires guest root (UID 0), got UID {uid}");
        }

        // BPF identifies private runtime files by superblock, even when
        // the container shares its root filesystem with the workload.
        fs::create_dir_all(RUNTIME_BASE_DIR)?;
        let root_dev_raw = fs::metadata("/")?.dev();
        let parent_dev_raw = fs::metadata("/run").map_or(root_dev_raw, |m| m.dev());
        let runtime_dir_dev = fs::metadata(RUNTIME_BASE_DIR)?.dev();
        if runtime_dir_dev == root_dev_raw || runtime_dir_dev == parent_dev_raw {
            placement::mount_fs(
                "tmpfs",
                RUNTIME_BASE_DIR,
                libc::MS_NOSUID | libc::MS_NODEV,
                Some("mode=0700"),
            )?;
        }
        // The LSM denies all access to the runtime superblock. TLS and provider
        // files need separate superblocks so the workload can read them.
        let runtime_dev = fs::metadata(RUNTIME_BASE_DIR)?.dev();
        for (path, options) in [
            (RUNTIME_TLS_DIR, "size=256k,mode=0755"),
            (RUNTIME_PROVIDERS_DIR, "size=2m,mode=0755"),
        ] {
            fs::create_dir_all(path)?;
            if fs::metadata(path)?.dev() == runtime_dev {
                placement::mount_fs(
                    "tmpfs",
                    path,
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    Some(options),
                )?;
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        }
        let providers_stage = ProviderFilesStage::initialize(PathBuf::from(RUNTIME_PROVIDERS_DIR))?;

        let runtime_root_dev = kernel_dev(root_dev_raw);
        let runtime_sb_dev = kernel_dev(runtime_dev);
        let runtime_tls_dev = kernel_dev(fs::metadata(RUNTIME_TLS_DIR)?.dev());
        let runtime_providers_dev = kernel_dev(fs::metadata(RUNTIME_PROVIDERS_DIR)?.dev());
        let workload_root_dev = kernel_dev(fs::metadata(&workload_root)?.dev());
        let state_sb_dev = fs::metadata("/.openshell/state")
            .ok()
            .map(|meta| kernel_dev(meta.dev()))
            .filter(|&dev| dev != workload_root_dev && dev != runtime_sb_dev)
            .unwrap_or(0);
        let proc_sys_ino = fs::metadata("/proc/sys")?.ino();
        let proc_sysrq_ino = fs::metadata("/proc/sysrq-trigger").map_or(0, |meta| meta.ino());
        if workload_root_dev == runtime_root_dev {
            anyhow::bail!(
                "workload root {} must reside on a separate mount from runtime root /",
                workload_root.display()
            );
        }
        if runtime_sb_dev == workload_root_dev {
            anyhow::bail!(
                "runtime state dir {RUNTIME_BASE_DIR} must reside on a separate mount from workload root {}",
                workload_root.display()
            );
        }

        let standing_freeze = qualify_cgroup_freezer().map_err(|e| {
            anyhow::anyhow!("guest workloads require a working cgroup v2 freezer: {e}")
        })?;
        if !standing_freeze {
            anyhow::bail!("timed out freezing the workload cgroup");
        }
        let meta = fs::metadata(WORKLOAD_CGROUP_DIR)?;
        let (cgroup_sb_dev, freezer_cgroup_ino) = (kernel_dev(meta.dev()), meta.ino());

        // Measure init_net inode before launching workload-hold in CLONE_NEWNET.
        #[allow(clippy::cast_possible_truncation)]
        let init_net_inum = fs::metadata("/proc/self/ns/net")?.ino() as u32;

        // Spawn workload-hold in its dedicated mount, PID, cgroup, and net namespaces.
        let placement = Arc::new(
            GuestPlacement::start(workload_root, profile.authority)
                .map_err(|e| anyhow::anyhow!("start guest workload namespaces: {e}"))?,
        );
        let init_net_isolated = placement.workload_net_inum() != init_net_inum;
        if !init_net_isolated {
            anyhow::bail!("workload network namespace did not isolate from init_net");
        }

        // Arm and freeze the boot-once BPF LSM seal BEFORE starting any workload code.
        let shim_tgid = std::process::id();
        let mut bpf_lsm = BpfLsmHandle::load_and_seal(SealConfig {
            active: 1,
            shim_tgid,
            holder_tgid: placement.holder_pid(),
            runtime_sb_dev,
            runtime_root_dev,
            runtime_tls_dev,
            state_sb_dev,
            init_net_inum,
            freezer_cgroup_ino,
            cgroup_sb_dev,
            guest_parent_tgid: 0,
            proc_sys_ino,
            proc_sysrq_ino,
            runtime_providers_dev,
            pad: 0,
        })?;
        bpf_lsm.load_system_mounts(placement.holder_pid())?;
        bpf_lsm.spawn_telemetry_reader()?;

        // Actively verify from a non-shim child that BPF LSM blocks bpf() and AF_VSOCK.
        qualify_seal_probe()?;

        // Qualify seccomp_notify ADDFD support.
        let seccomp_probe = crate::linux::seccomp_notify::probe_notification_api()
            .map_err(|e| anyhow::anyhow!("seccomp_notify qualification failed: {e}"))?;
        let seccomp_addfd_send = seccomp_probe.addfd_send();

        // Start the networking-only seccomp_notify WorkloadLauncher (without
        // PR_SET_NO_NEW_PRIVS) and attach our guest placement.
        let (launcher, listener) = crate::linux::workload_launcher::start_guest_networking()
            .map_err(|e| anyhow::anyhow!("start guest workload launcher: {e}"))?;
        let launcher = launcher.with_guest_placement(Arc::clone(&placement));

        let broker = NetworkBroker::start(listener, protected_control_port)
            .map_err(|e| anyhow::anyhow!("start guest network broker: {e}"))?;

        let runtime = Arc::new(Self {
            profile,
            placement,
            bpf_lsm: Mutex::new(bpf_lsm),
            providers_stage,
            bpf_lsm_sealed: true,
            vsock_blocked: true,
            bpf_policy_enforced: AtomicBool::new(false),
            standing_freeze,
            init_net_isolated,
            seccomp_addfd_send,
        });

        Ok((runtime, launcher, broker))
    }

    #[must_use]
    pub fn workload_root(&self) -> &Path {
        self.placement.workload_root()
    }

    /// Apply startup filesystem policy before the first workload is spawned.
    pub fn apply_policy(&self, policy: &SandboxPolicy, workdir: &str) -> anyhow::Result<usize> {
        let mut lsm = self
            .bpf_lsm
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Resolve through the holder so paths see the workload's own mounts.
        let holder_root = PathBuf::from(format!("/proc/{}/root", self.placement.holder_pid()));
        let rules = lsm.apply_policy(&holder_root, policy, workdir)?;
        self.bpf_policy_enforced.store(true, Ordering::Release);
        Ok(rules)
    }

    /// Write supervisor CA certificate and bundle into `/run/openshell/tls`
    /// (visible read-only at `/etc/openshell-tls` inside the workload).
    pub fn install_ca_material(
        &self,
        cert_pem: &[u8],
        bundle_pem: &[u8],
    ) -> io::Result<(PathBuf, PathBuf)> {
        fs::create_dir_all(RUNTIME_TLS_DIR)?;
        let cert_path = Path::new(RUNTIME_TLS_DIR).join("ca.crt");
        let bundle_path = Path::new(RUNTIME_TLS_DIR).join("ca-bundle.crt");
        write_atomic(&cert_path, cert_pem, 0o644)?;
        write_atomic(&bundle_path, bundle_pem, 0o644)?;
        Ok((
            Path::new(WORKLOAD_TLS_DIR).join("ca.crt"),
            Path::new(WORKLOAD_TLS_DIR).join("ca-bundle.crt"),
        ))
    }

    /// Stage a complete generation of non-secret managed provider config files
    /// outside the published `/run/openshell/providers` directory.
    ///
    /// Call [`StagedProviderGeneration::commit`] to flip `providers` atomically
    /// to the staged generation, or drop the guard to clean up without
    /// altering the currently published generation.
    pub fn stage_provider_files(
        &self,
        files: &HashMap<String, String>,
    ) -> io::Result<StagedProviderGeneration<'_>> {
        self.providers_stage.stage(files)
    }

    /// Stage and atomically publish a complete generation of non-secret
    /// managed provider config files.
    pub fn install_provider_files(&self, files: &HashMap<String, String>) -> io::Result<usize> {
        self.stage_provider_files(files)?.commit()
    }

    /// Freeze the runtime-owned workload cgroup. Returns `true` if frozen.
    pub fn freeze_workload(&self) -> bool {
        freeze_cgroup().unwrap_or(false)
    }

    /// Thaw the runtime-owned workload cgroup.
    pub fn thaw_workload(&self) -> io::Result<()> {
        fs::write(Path::new(WORKLOAD_CGROUP_DIR).join("cgroup.freeze"), "0\n")
    }

    /// Kill every process in the workload cgroup (and terminate the holder).
    pub fn kill_workload(&self) {
        let kill_file = Path::new(WORKLOAD_CGROUP_DIR).join("cgroup.kill");
        if kill_file.exists() {
            let _ = fs::write(&kill_file, "1\n");
        }
        // SIGKILL reaches frozen tasks. Thawing would let them run during teardown.
        self.placement.terminate_holder();
    }

    /// Build the confirmation audit evidence validated by the supervisor.
    #[must_use]
    pub(crate) fn audit_evidence(
        &self,
        sandbox_dumpable: bool,
        core_limit_zero: bool,
        native_architecture: String,
        kernel_release: String,
    ) -> GuestAuditEvidence {
        GuestAuditEvidence {
            profile: self.profile,
            runtime_uid: nix::unistd::geteuid().as_raw(),
            workload_uid: self.profile.authority.credentials().0,
            sandbox_dumpable,
            core_limit_zero,
            native_architecture,
            kernel_release,
            separate_workload_root: self.workload_root() != Path::new("/"),
            bpf_lsm_sealed: self.bpf_lsm_sealed,
            bpf_policy_enforced: self.bpf_policy_enforced.load(Ordering::Acquire),
            init_net_isolated: self.init_net_isolated,
            vsock_blocked: self.vsock_blocked,
            network_mediation: true, // Broker health is checked before collecting evidence.
            seccomp_addfd_send: self.seccomp_addfd_send,
            standing_freeze: self.standing_freeze,
            landlock_applied: false,
        }
    }
}

fn write_atomic(path: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing file name"))?;
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    let mut file = File::create(&tmp)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_workload_image_policy_supports_canonical_legacy_and_fail_closed_errors() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            discover_workload_image_policy(root.path()),
            DiscoveredImagePolicy::Missing
        );

        // Sole legacy policy is returned when canonical path is absent.
        let legacy = root.path().join("etc/navigator/policy.yaml");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::write(&legacy, "version: 1\n").unwrap();
        assert_eq!(
            discover_workload_image_policy(root.path()),
            DiscoveredImagePolicy::Found("version: 1\n".to_string())
        );

        // Oversized canonical policy (> 1 MiB) fails closed as Invalid.
        let canonical = root.path().join("etc/openshell/policy.yaml");
        fs::create_dir_all(canonical.parent().unwrap()).unwrap();
        fs::write(&canonical, "a".repeat(1_048_577)).unwrap();
        assert_eq!(
            discover_workload_image_policy(root.path()),
            DiscoveredImagePolicy::Invalid
        );

        // Unreadable canonical policy (e.g. a directory) fails closed as Invalid.
        fs::remove_file(&canonical).unwrap();
        fs::create_dir(&canonical).unwrap();
        assert_eq!(
            discover_workload_image_policy(root.path()),
            DiscoveredImagePolicy::Invalid
        );

        // Valid canonical policy wins over legacy.
        fs::remove_dir(&canonical).unwrap();
        fs::write(&canonical, "version: 1\n# canonical\n").unwrap();
        assert_eq!(
            discover_workload_image_policy(root.path()),
            DiscoveredImagePolicy::Found("version: 1\n# canonical\n".to_string())
        );
    }
}
