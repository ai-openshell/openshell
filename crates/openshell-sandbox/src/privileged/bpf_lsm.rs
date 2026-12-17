// SPDX-License-Identifier: Apache-2.0

//! Boot-once BPF LSM loader, policy map updater, and ringbuf telemetry reader.

#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use aya::maps::{Array, HashMap as BpfHashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::{BtfTracePoint, Lsm, links::FdLink};
use aya::{Btf, Ebpf, Pod};
use openshell_core::policy::{LandlockCompatibility, SandboxPolicy};
use openshell_ocsf::{
    ActionId, ActivityId, ConfidenceId, DetectionFindingBuilder, DispositionId, FindingInfo,
    Process, ProcessActivityBuilder, SeverityId, StatusId, ocsf_emit,
};
use openshell_sandbox_backend::boundary_protocol::{KernelEventKindWire, KernelEventWire};
use tokio::io::unix::AsyncFd;

use super::path_view::{PolicyPathError, open_policy_path_in_root};

const BPF_MAP_FREEZE: libc::c_long = 22;
const OVERLAYFS_SUPER_MAGIC: i128 = 0x794c_7630;

const FS_RULE_RW: u32 = 1;
const FS_RULE_RO: u32 = 2;
const FS_RULE_DENY: u32 = 3;

const EVT_EXEC: u32 = 1;
const EVT_DENY_SEAL: u32 = 2;
const EVT_DENY_FS: u32 = 3;
const EVT_TASK_EXIT: u32 = 5;

static BPF_OBJECT_BYTES: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/openshell_lsm.bpf.o"));

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SealConfig {
    pub active: u32,
    pub shim_tgid: u32,
    pub holder_tgid: u32,
    pub runtime_sb_dev: u32,
    pub runtime_root_dev: u32,
    pub runtime_tls_dev: u32,
    pub state_sb_dev: u32,
    pub init_net_inum: u32,
    pub freezer_cgroup_ino: u64,
    pub cgroup_sb_dev: u32,
    pub guest_parent_tgid: u32,
    pub proc_sys_ino: u64,
    pub proc_sysrq_ino: u64,
    pub runtime_providers_dev: u32,
    pub pad: u32,
}

// SAFETY: `SealConfig` is a plain C-layout struct matching `struct seal_config`
// in `bpf/openshell_lsm.bpf.c` with no padding invariants.
unsafe impl Pod for SealConfig {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct PolicyConfig {
    fs_enabled: u32,
}

// SAFETY: `PolicyConfig` is a plain C-layout struct matching `struct policy_config`.
unsafe impl Pod for PolicyConfig {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct InodeKey {
    dev: u32,
    _pad: u32,
    ino: u64,
}

// SAFETY: `InodeKey` is a plain C-layout struct matching `struct inode_key`.
unsafe impl Pod for InodeKey {}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct TelemetryEvent {
    event_type: u32,
    reason: u32,
    pid: u32,
    tgid: u32,
    ppid: u32,
    uid: u32,
    euid: u32,
    egid: u32,
    dev: u32,
    _pad: u32,
    ino: u64,
    comm: [u8; 16],
}

/// Convert userspace `stat().st_dev` into Linux kernel `super_block->s_dev`
/// (`MKDEV(major, minor) = (major << 20) | minor`).
#[must_use]
pub fn kernel_dev(st_dev: u64) -> u32 {
    let major = libc::major(st_dev);
    let minor = libc::minor(st_dev);
    (major << 20) | minor
}

/// Parse `(kernel dev, mountpoint)` pairs from a mountinfo table.
fn parse_mountinfo(text: &str) -> Vec<(u32, PathBuf)> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let dev = fields.nth(2)?;
            let mountpoint = fields.nth(1)?;
            let (major, minor) = dev.split_once(':')?;
            let dev = (major.parse::<u32>().ok()? << 20) | minor.parse::<u32>().ok()?;
            Some((
                dev,
                PathBuf::from(super::placement::unescape_mountinfo_path(mountpoint)),
            ))
        })
        .collect()
}

/// Rule a mount root inherits from the most specific listed ancestor of its
/// mountpoint. Read-only wins a tie, and no ancestor means denied.
fn inherited_rule(listed: &[(PathBuf, u32)], mountpoint: &Path) -> u32 {
    listed
        .iter()
        .filter(|(path, _)| mountpoint.starts_with(path))
        .max_by_key(|(path, verdict)| (path.components().count(), *verdict == FS_RULE_RO))
        .map_or(FS_RULE_DENY, |(_, verdict)| *verdict)
}

fn freeze_map_fd(fd: i32) -> io::Result<()> {
    #[repr(C)]
    struct BpfMapFreezeAttr {
        map_fd: u32,
    }
    let attr = BpfMapFreezeAttr {
        map_fd: u32::try_from(fd)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative bpf map fd"))?,
    };
    // SAFETY: `SYS_bpf(BPF_MAP_FREEZE, ...)` reads only `map_fd` from `attr`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_FREEZE,
            &raw const attr,
            size_of::<BpfMapFreezeAttr>(),
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn install_mount_and_device_rules(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    let mut types: BpfHashMap<_, [u8; 16], u8> = BpfHashMap::try_from(
        ebpf.map_mut("guest_fs")
            .ok_or_else(|| anyhow::anyhow!("missing guest_fs map"))?,
    )?;
    for name in [
        "tmpfs", "ramfs", "overlay", "proc", "sysfs", "devpts", "cgroup2", "mqueue",
    ] {
        let mut key = [0; 16];
        key[..name.len()].copy_from_slice(name.as_bytes());
        types.insert(key, 1, 0)?;
    }
    let mut devices: BpfHashMap<_, u32, u8> = BpfHashMap::try_from(
        ebpf.map_mut("guest_devices")
            .ok_or_else(|| anyhow::anyhow!("missing guest_devices map"))?,
    )?;
    for &(_, major, minor) in super::placement::BASIC_DEVICES {
        devices.insert((major << 20) | minor, 1, 0)?;
    }
    devices.insert((5 << 20) | 2, 1, 0)?; // devpts ptmx
    for dev in super::placement::gpu_device_numbers() {
        devices.insert(dev, 1, 0)?;
    }
    Ok(())
}

// Socket options for broker-owned TCP and DNS sockets. Workload-local
// sockets are outside this list and remain under guest administration.
fn install_socket_options(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    let map = ebpf
        .map_mut("socket_options")
        .ok_or_else(|| anyhow::anyhow!("missing socket_options map"))?;
    let mut options: BpfHashMap<_, u64, u8> = BpfHashMap::try_from(map)?;
    for (level, names) in [
        (
            libc::SOL_SOCKET,
            &[
                libc::SO_TYPE,
                libc::SO_DOMAIN,
                libc::SO_PROTOCOL,
                libc::SO_ERROR,
                libc::SO_ACCEPTCONN,
                libc::SO_REUSEADDR,
                libc::SO_REUSEPORT,
                libc::SO_KEEPALIVE,
                libc::SO_BROADCAST,
                libc::SO_LINGER,
                libc::SO_OOBINLINE,
                libc::SO_RCVBUF,
                libc::SO_SNDBUF,
                libc::SO_RCVLOWAT,
                libc::SO_SNDLOWAT,
                libc::SO_RCVTIMEO,
                libc::SO_SNDTIMEO,
                libc::SO_TIMESTAMP,
                libc::SO_TIMESTAMPNS,
                libc::SO_RXQ_OVFL,
                libc::SO_COOKIE,
                libc::SO_NETNS_COOKIE,
            ][..],
        ),
        (
            libc::IPPROTO_TCP,
            &[
                libc::TCP_NODELAY,
                libc::TCP_CORK,
                libc::TCP_KEEPIDLE,
                libc::TCP_KEEPINTVL,
                libc::TCP_KEEPCNT,
                libc::TCP_USER_TIMEOUT,
                libc::TCP_INFO,
                libc::TCP_MAXSEG,
                libc::TCP_QUICKACK,
                libc::TCP_DEFER_ACCEPT,
                libc::TCP_CONGESTION,
            ][..],
        ),
        (
            libc::IPPROTO_IP,
            &[
                libc::IP_TTL,
                libc::IP_TOS,
                libc::IP_PKTINFO,
                libc::IP_RECVERR,
                libc::IP_RECVTTL,
                libc::IP_RECVTOS,
                libc::IP_MTU,
                libc::IP_MTU_DISCOVER,
            ][..],
        ),
        (
            libc::IPPROTO_IPV6,
            &[
                libc::IPV6_V6ONLY,
                libc::IPV6_UNICAST_HOPS,
                libc::IPV6_TCLASS,
                libc::IPV6_RECVPKTINFO,
                libc::IPV6_RECVERR,
                libc::IPV6_RECVHOPLIMIT,
                libc::IPV6_RECVTCLASS,
                libc::IPV6_MTU,
                libc::IPV6_MTU_DISCOVER,
            ][..],
        ),
    ] {
        for name in names {
            let key = (u64::try_from(level)? << 32) | u64::try_from(*name)?;
            options.insert(key, 1, 0)?;
        }
    }
    Ok(())
}

/// Owns the policy maps. The private bpffs mount retains the enforcement
/// links even if the shim dies before guest PID 1 can reap the workload.
pub struct BpfLsmHandle {
    ebpf: Ebpf,
    tracked_fs_keys: Vec<InodeKey>,
    #[allow(dead_code, reason = "held open for inode pinning lifetime")]
    pinned_fs_fds: Vec<OwnedFd>,
    system_mounts: Vec<SystemMount>,
}

/// Root of a mount the workload started with, keyed in `fs_rules` with the
/// rule its mountpoint inherits so bind mounts cannot relocate it.
struct SystemMount {
    guest_path: PathBuf,
    key: InodeKey,
    _fd: OwnedFd,
}

const LSM_HOOKS: &[(&str, &str)] = &[
    ("openshell_lsm_bpf", "bpf"),
    ("openshell_lsm_ptrace", "ptrace_access_check"),
    ("openshell_lsm_perf", "perf_event_alloc"),
    ("openshell_lsm_task_kill", "task_kill"),
    ("openshell_lsm_task_setrlimit", "task_setrlimit"),
    ("openshell_lsm_socket_create", "socket_create"),
    ("openshell_lsm_sb_remount", "sb_remount"),
    ("openshell_lsm_sb_umount", "sb_umount"),
    ("openshell_lsm_locked_down", "locked_down"),
    ("openshell_lsm_file_open", "file_open"),
    ("openshell_lsm_setsockopt", "socket_setsockopt"),
    ("openshell_lsm_getsockopt", "socket_getsockopt"),
    ("openshell_lsm_file_ioctl", "file_ioctl"),
    ("openshell_lsm_inode_create", "inode_create"),
    ("openshell_lsm_inode_unlink", "inode_unlink"),
    ("openshell_lsm_inode_rename", "inode_rename"),
    ("openshell_lsm_inode_setattr", "inode_setattr"),
    ("openshell_lsm_inode_setxattr", "inode_setxattr"),
    ("openshell_lsm_inode_removexattr", "inode_removexattr"),
    ("openshell_lsm_inode_link", "inode_link"),
    ("openshell_lsm_inode_mkdir", "inode_mkdir"),
    ("openshell_lsm_inode_rmdir", "inode_rmdir"),
    ("openshell_lsm_inode_symlink", "inode_symlink"),
    ("openshell_lsm_inode_mknod", "inode_mknod"),
    ("openshell_lsm_sb_mount", "sb_mount"),
    ("openshell_lsm_move_mount", "move_mount"),
    ("openshell_lsm_path_mknod", "path_mknod"),
    ("openshell_lsm_path_mkdir", "path_mkdir"),
    ("openshell_lsm_path_rmdir", "path_rmdir"),
    ("openshell_lsm_path_unlink", "path_unlink"),
    ("openshell_lsm_path_symlink", "path_symlink"),
    ("openshell_lsm_path_link", "path_link"),
    ("openshell_lsm_path_rename", "path_rename"),
    ("openshell_lsm_path_truncate", "path_truncate"),
    ("openshell_lsm_bprm_check", "bprm_check_security"),
    ("openshell_lsm_task_alloc", "task_alloc"),
    ("openshell_lsm_committed", "bprm_committed_creds"),
];

impl BpfLsmHandle {
    /// Load, attach, arm, and freeze the boot-once BPF LSM program.
    pub fn load_and_seal(mut cfg: SealConfig) -> anyhow::Result<Self> {
        use std::io::Read as _;
        let mut file = std::fs::File::open("/sys/kernel/btf/vmlinux")?;
        if nix::sys::statfs::fstatfs(&file)?.filesystem_type() != nix::sys::statfs::SYSFS_MAGIC {
            anyhow::bail!("kernel BTF must come from sysfs");
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let btf = Btf::parse(&bytes, aya::Endianness::default())?;
        let mut ebpf = aya::EbpfLoader::new()
            .btf(Some(&btf))
            .allow_unsupported_maps()
            .load(BPF_OBJECT_BYTES)
            .map_err(|e| anyhow::anyhow!("load openshell BPF LSM object: {e}"))?;

        for (name, tracepoint) in [
            ("openshell_exec", "sched_process_exec"),
            ("openshell_exit", "sched_process_exit"),
        ] {
            let program: &mut BtfTracePoint = ebpf
                .program_mut(name)
                .ok_or_else(|| anyhow::anyhow!("missing BPF program {name}"))?
                .try_into()?;
            program
                .load(tracepoint, &btf)
                .map_err(|e| anyhow::anyhow!("load {tracepoint}: {e}"))?;
            program.attach()?;
        }
        install_socket_options(&mut ebpf)?;
        install_mount_and_device_rules(&mut ebpf)?;
        let mut links = Vec::with_capacity(LSM_HOOKS.len());
        for &(prog_name, hook_name) in LSM_HOOKS {
            let program = ebpf
                .program_mut(prog_name)
                .ok_or_else(|| anyhow::anyhow!("missing BPF LSM program '{prog_name}'"))?;
            let lsm: &mut Lsm = program
                .try_into()
                .map_err(|e| anyhow::anyhow!("program '{prog_name}' is not an LSM program: {e}"))?;
            lsm.load(hook_name, &btf)
                .map_err(|e| anyhow::anyhow!("load BPF LSM hook '{hook_name}': {e}"))?;
            let link_id = lsm
                .attach()
                .map_err(|e| anyhow::anyhow!("attach BPF LSM hook '{hook_name}': {e}"))?;
            let link = lsm
                .take_link(link_id)
                .map_err(|e| anyhow::anyhow!("take BPF LSM link '{hook_name}': {e}"))?;
            links.push((hook_name, FdLink::from(link)));
        }

        // Measure our true root-PID-namespace TGID, parent TGID, and holder TGID
        // from inside the kernel via `openshell_lsm_bpf` / `openshell_lsm_ptrace`
        // before arming and freezing `seal_cfg`. This works both when running as
        // guest PID 1/2 (libkrun/Firecracker) and inside a child PID namespace
        // (Kata Containers on Kubernetes, where `kata-agent` is our parent task).
        let (kernel_tgid, guest_parent_tgid, kernel_holder_tgid) = {
            let map = ebpf
                .map("shim_id")
                .ok_or_else(|| anyhow::anyhow!("missing shim_id BPF map"))?;
            let array: Array<_, u32> =
                Array::try_from(map).map_err(|e| anyhow::anyhow!("open shim_id BPF array: {e}"))?;
            // First lookup triggers lsm/bpf (which populates shim_id[0..2]).
            let _ = array.get(&0, 0);
            let tgid = array
                .get(&0, 0)
                .map_err(|e| anyhow::anyhow!("read shim_id[0] BPF array: {e}"))?;
            let parent_tgid = array
                .get(&1, 0)
                .map_err(|e| anyhow::anyhow!("read shim_id[1] BPF array: {e}"))?;
            // Trigger lsm/ptrace_access_check on workload-hold so shim_id[2]
            // captures its true root-PID-namespace TGID even inside Kata.
            if cfg.holder_tgid != 0 {
                let _ = std::fs::read(format!("/proc/{}/environ", cfg.holder_tgid));
            }
            let holder_tgid = array
                .get(&2, 0)
                .map_err(|e| anyhow::anyhow!("read shim_id[2] BPF array: {e}"))?;
            (tgid, parent_tgid, holder_tgid)
        };
        if kernel_tgid == 0 {
            anyhow::bail!("BPF LSM failed to record kernel shim TGID");
        }
        cfg.shim_tgid = kernel_tgid;
        if kernel_holder_tgid != 0 {
            cfg.holder_tgid = kernel_holder_tgid;
        } else if kernel_tgid != std::process::id() {
            anyhow::bail!(
                "BPF LSM failed to identify the workload holder in the guest PID namespace"
            );
        }
        cfg.guest_parent_tgid = if kernel_tgid > 1 {
            guest_parent_tgid
        } else {
            0
        };
        cfg.active = 1;
        {
            let map = ebpf
                .map_mut("seal_cfg")
                .ok_or_else(|| anyhow::anyhow!("missing seal_cfg BPF map"))?;
            let mut array: Array<_, SealConfig> = Array::try_from(map)
                .map_err(|e| anyhow::anyhow!("open seal_cfg BPF array: {e}"))?;
            array
                .set(0, cfg, 0)
                .map_err(|e| anyhow::anyhow!("write seal_cfg BPF map: {e}"))?;
        }
        for map_name in [
            "seal_cfg",
            "shim_id",
            "socket_options",
            "guest_fs",
            "guest_devices",
        ] {
            let map = ebpf
                .map(map_name)
                .ok_or_else(|| anyhow::anyhow!("missing {map_name} BPF map"))?;
            let (aya::maps::Map::Array(data) | aya::maps::Map::HashMap(data)) = map else {
                anyhow::bail!("unexpected {map_name} map type");
            };
            let info = data
                .info()
                .map_err(|e| anyhow::anyhow!("read {map_name} BPF map info: {e}"))?;
            let map_fd = info
                .fd()
                .map_err(|e| anyhow::anyhow!("open {map_name} BPF map fd: {e}"))?;
            freeze_map_fd(map_fd.as_fd().as_raw_fd())
                .map_err(|e| anyhow::anyhow!("freeze {map_name} BPF map: {e}"))?;
        }

        // The holder has already pivoted away from the private runtime mount.
        // The pins live until the guest mount namespace is destroyed.
        let pins = Path::new(super::RUNTIME_BASE_DIR).join("seal");
        std::fs::create_dir(&pins)?;
        super::placement::mount_fs(
            "bpf",
            &pins,
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            None,
        )?;
        for (name, link) in links {
            link.pin(pins.join(name))?;
        }
        tracing::info!(
            hooks = LSM_HOOKS.len(),
            shim_tgid = cfg.shim_tgid,
            runtime_sb_dev = cfg.runtime_sb_dev,
            init_net_inum = cfg.init_net_inum,
            freezer_cgroup_ino = cfg.freezer_cgroup_ino,
            "boot-once BPF LSM seal armed and frozen"
        );

        Ok(Self {
            ebpf,
            tracked_fs_keys: Vec::new(),
            pinned_fs_fds: Vec::new(),
            system_mounts: Vec::new(),
        })
    }

    /// Record the mounts visible in the workload mount namespace of
    /// `holder_pid`. Call once, before any workload process starts: unlisted
    /// paths on these filesystems are denied, while filesystems the workload
    /// mounts later are not.
    pub fn load_system_mounts(&mut self, holder_pid: u32) -> anyhow::Result<()> {
        let mountinfo = std::fs::read_to_string(format!("/proc/{holder_pid}/mountinfo"))
            .map_err(|e| anyhow::anyhow!("read workload mountinfo: {e}"))?;
        let holder_root = PathBuf::from(format!("/proc/{holder_pid}/root"));
        let mut devs = Vec::new();
        let mut mounts: Vec<SystemMount> = Vec::new();
        for (dev, guest_path) in parse_mountinfo(&mountinfo) {
            devs.push(dev);
            if mounts.iter().any(|mount| mount.guest_path == guest_path) {
                continue;
            }
            let (fd, st_dev, st_ino) =
                super::path_view::open_stat_in_root(&holder_root, &guest_path).map_err(|e| {
                    anyhow::anyhow!("open workload mount {}: {e}", guest_path.display())
                })?;
            let key = InodeKey {
                dev: kernel_dev(st_dev),
                _pad: 0,
                ino: st_ino,
            };
            devs.push(key.dev);
            mounts.push(SystemMount {
                guest_path,
                key,
                _fd: fd,
            });
        }

        let map = self
            .ebpf
            .map_mut("policy_sbs")
            .ok_or_else(|| anyhow::anyhow!("missing policy_sbs BPF map"))?;
        let mut sb_map: BpfHashMap<_, u32, u8> = BpfHashMap::try_from(map)
            .map_err(|e| anyhow::anyhow!("open policy_sbs BPF map: {e}"))?;
        for dev in devs {
            sb_map
                .insert(dev, 1, 0)
                .map_err(|e| anyhow::anyhow!("insert policy_sbs BPF entry: {e}"))?;
        }
        self.system_mounts = mounts;
        Ok(())
    }

    /// Populate startup `filesystem_policy` rules in the BPF LSM maps
    /// from `policy`. Like Landlock, a non-empty allowlist denies every path
    /// outside it.
    pub fn apply_policy(
        &mut self,
        workload_root: &Path,
        policy: &SandboxPolicy,
        workdir: &str,
    ) -> anyhow::Result<usize> {
        let workload_root_dev =
            std::fs::metadata(workload_root).map_or(0, |meta| kernel_dev(meta.dev()));
        let mut entries: Vec<(InodeKey, u32)> = Vec::new();
        let mut pinned_fds: Vec<OwnedFd> = Vec::new();
        let hard_requirement = matches!(
            policy.landlock.compatibility,
            LandlockCompatibility::HardRequirement
        );

        let mut rw_paths: Vec<PathBuf> = policy.filesystem.read_write.clone();
        if policy.filesystem.include_workdir
            && !workdir.is_empty()
            && !rw_paths.iter().any(|p| p == Path::new(workdir))
        {
            rw_paths.push(PathBuf::from(workdir));
        }

        let mut listed: Vec<(PathBuf, u32)> = Vec::new();
        let mut push_path = |path: &Path, verdict: u32| -> anyhow::Result<()> {
            match open_policy_path_in_root(workload_root, path, &rw_paths) {
                Ok((fd, st_dev, st_ino, resolved)) => {
                    if verdict == FS_RULE_RW && resolved == Path::new("/") {
                        anyhow::bail!(
                            "writable filesystem policy path resolves to root: {}",
                            path.display()
                        );
                    }
                    listed.push((resolved, verdict));
                    let kdev = kernel_dev(st_dev);
                    entries.push((
                        InodeKey {
                            dev: kdev,
                            _pad: 0,
                            ino: st_ino,
                        },
                        verdict,
                    ));
                    // On overlayfs without xino, lower-layer regular files report
                    // the lower filesystem's st_dev while dentry->d_sb->s_dev is
                    // the overlay superblock. Register both keys so file rules match.
                    if workload_root_dev != 0
                        && kdev != workload_root_dev
                        && rustix::fs::fstatfs(&fd)
                            .is_ok_and(|stat| i128::from(stat.f_type) == OVERLAYFS_SUPER_MAGIC)
                    {
                        entries.push((
                            InodeKey {
                                dev: workload_root_dev,
                                _pad: 0,
                                ino: st_ino,
                            },
                            verdict,
                        ));
                    }
                    pinned_fds.push(fd);
                    Ok(())
                }
                Err(PolicyPathError::UnsafeSymlink) => {
                    anyhow::bail!(
                        "filesystem policy path traverses a symlink beneath a workload-modifiable directory: {}",
                        path.display()
                    );
                }
                Err(PolicyPathError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                    tracing::debug!(
                        path = %path.display(),
                        %error,
                        "skipping missing filesystem_policy path in BPF LSM map"
                    );
                    Ok(())
                }
                Err(PolicyPathError::Io(error)) if hard_requirement => {
                    anyhow::bail!(
                        "failed to resolve filesystem_policy path {} under hard_requirement: {error}",
                        path.display()
                    );
                }
                Err(PolicyPathError::Io(error)) => {
                    tracing::warn!(
                        path = %path.display(),
                        %error,
                        "skipping inaccessible filesystem_policy path in BPF LSM map"
                    );
                    Ok(())
                }
            }
        };

        // Insert read_write before read_only so an explicit read_only rule wins
        // if the same inode appears in both lists, while more-specific read_write
        // subdirectories still match first during d_parent ancestor walks.
        for rw_path in &rw_paths {
            push_path(rw_path, FS_RULE_RW)?;
        }
        for ro_path in &policy.filesystem.read_only {
            push_path(ro_path, FS_RULE_RO)?;
        }
        if !rw_paths.is_empty() || !policy.filesystem.read_only.is_empty() {
            for mount in &self.system_mounts {
                if mount.guest_path == Path::new(super::WORKLOAD_TLS_DIR)
                    || mount.guest_path == Path::new(super::WORKLOAD_PROVIDERS_ROOT)
                {
                    // Runtime-staged TLS certs and managed provider config files
                    // stay readable under strict allowlists and never writable.
                    entries.retain(|(key, _)| *key != mount.key);
                    entries.push((mount.key, FS_RULE_RO));
                    continue;
                }
                if entries.iter().any(|(key, _)| *key == mount.key) {
                    continue;
                }
                entries.push((mount.key, inherited_rule(&listed, &mount.guest_path)));
            }
        }

        // Start may resolve a different workdir than the initial attach.
        let new_keys: Vec<InodeKey> = entries.iter().map(|(k, _)| *k).collect();
        let stale: Vec<InodeKey> = self
            .tracked_fs_keys
            .iter()
            .copied()
            .filter(|old| !new_keys.contains(old))
            .collect();

        {
            let map = self
                .ebpf
                .map_mut("fs_rules")
                .ok_or_else(|| anyhow::anyhow!("missing fs_rules BPF map"))?;
            let mut fs_map: BpfHashMap<_, InodeKey, u32> = BpfHashMap::try_from(map)
                .map_err(|e| anyhow::anyhow!("open fs_rules BPF map: {e}"))?;
            for &(key, verdict) in &entries {
                fs_map
                    .insert(key, verdict, 0)
                    .map_err(|e| anyhow::anyhow!("insert fs_rules BPF entry: {e}"))?;
            }
            for key in stale {
                let _ = fs_map.remove(&key);
            }
        }
        self.tracked_fs_keys = new_keys;
        self.pinned_fs_fds = pinned_fds;

        let fs_enabled = u32::from(!rw_paths.is_empty() || !policy.filesystem.read_only.is_empty());
        {
            let map = self
                .ebpf
                .map_mut("policy_cfg")
                .ok_or_else(|| anyhow::anyhow!("missing policy_cfg BPF map"))?;
            let mut array: Array<_, PolicyConfig> = Array::try_from(map)
                .map_err(|e| anyhow::anyhow!("open policy_cfg BPF map: {e}"))?;
            array
                .set(0, PolicyConfig { fs_enabled }, 0)
                .map_err(|e| anyhow::anyhow!("update policy_cfg BPF map: {e}"))?;
        }

        tracing::info!(
            rules = entries.len(),
            fs_enabled = fs_enabled != 0,
            "updated BPF LSM filesystem policy map"
        );
        Ok(entries.len())
    }

    /// Spawn a background tokio task that drains kernel-sourced telemetry from
    /// the BPF ringbuf, emits OCSF events to the console, and records them in
    /// the kernel event log the supervisor relays to its OCSF export.
    pub fn spawn_telemetry_reader(&mut self) -> anyhow::Result<()> {
        let log = crate::kernel_events::log();
        log.mark_monitor_present();
        let Some(map) = self.ebpf.take_map("telemetry_rb") else {
            log.record_monitor_stopped();
            return Ok(());
        };
        let ring = RingBuf::try_from(map)
            .map_err(|e| anyhow::anyhow!("open telemetry_rb BPF ringbuf: {e}"))?;
        let drops: Option<PerCpuArray<MapData, u64>> = self
            .ebpf
            .take_map("telemetry_drops")
            .map(PerCpuArray::try_from)
            .transpose()
            .map_err(|e| anyhow::anyhow!("open telemetry_drops BPF map: {e}"))?;
        // SAFETY: `ring` owns its valid BPF ringbuf file descriptor for the
        // entire lifetime of `async_fd`.
        let async_fd = unsafe { AsyncFd::register(ring) }
            .map_err(|e| anyhow::anyhow!("register telemetry_rb with tokio: {e}"))?;
        tokio::spawn(async move {
            // Reports the end of reading however the task ends, including a
            // panic or cancellation, so the supervisor does not go silent.
            let _stopped = MonitorStopped;
            let mut async_fd = async_fd;
            let mut reported_drops = 0;
            loop {
                let Ok(mut guard) = async_fd.readable_mut().await else {
                    break;
                };
                while let Some(item) = guard.get_inner_mut().next() {
                    if item.len() >= size_of::<TelemetryEvent>() {
                        // SAFETY: `TelemetryEvent` is a plain `#[repr(C)]` POD
                        // written by the BPF ringbuf producer; `read_unaligned`
                        // handles any ringbuf buffer alignment.
                        let evt = unsafe {
                            std::ptr::read_unaligned(item.as_ptr().cast::<TelemetryEvent>())
                        };
                        emit_telemetry_ocsf(&evt);
                        if let Some(event) = telemetry_wire(&evt) {
                            log.record(event);
                        }
                    }
                }
                guard.clear_ready();
                // A drop means the ring was full, so the reader wakes to drain
                // it and reads the counter right after.
                if let Some(drops) = &drops {
                    let total = drop_total(drops);
                    log.record_dropped(total.saturating_sub(reported_drops));
                    reported_drops = reported_drops.max(total);
                }
            }
        });
        Ok(())
    }
}

/// Records that the runtime stopped reading the kernel monitor when dropped.
struct MonitorStopped;

impl Drop for MonitorStopped {
    fn drop(&mut self) {
        crate::kernel_events::log().record_monitor_stopped();
    }
}

/// Events the BPF program could not queue, summed over CPUs.
fn drop_total(drops: &PerCpuArray<MapData, u64>) -> u64 {
    drops.get(&0, 0).map_or(0, |values| {
        values
            .iter()
            .fold(0_u64, |sum, value| sum.saturating_add(*value))
    })
}

fn telemetry_comm(evt: &TelemetryEvent) -> String {
    let nul = evt
        .comm
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(evt.comm.len());
    String::from_utf8_lossy(&evt.comm[..nul]).into_owned()
}

/// The kernel event log entry for a ringbuf record, `None` for an unknown
/// event type.
fn telemetry_wire(evt: &TelemetryEvent) -> Option<KernelEventWire> {
    let kind = match evt.event_type {
        EVT_EXEC => KernelEventKindWire::Exec,
        EVT_TASK_EXIT => KernelEventKindWire::Exit,
        EVT_DENY_SEAL => KernelEventKindWire::SealDenied,
        EVT_DENY_FS => KernelEventKindWire::FilesystemDenied,
        _ => return None,
    };
    Some(KernelEventWire {
        kind,
        reason: evt.reason,
        pid: evt.pid,
        tgid: evt.tgid,
        ppid: evt.ppid,
        uid: evt.uid,
        euid: evt.euid,
        egid: evt.egid,
        dev: evt.dev,
        ino: evt.ino,
        comm: telemetry_comm(evt),
        ..crate::kernel_events::empty(kind)
    })
}

fn emit_telemetry_ocsf(evt: &TelemetryEvent) {
    let comm = telemetry_comm(evt);
    let mut proc_info = Process::new(&comm, i64::from(evt.tgid));
    if evt.euid != u32::MAX && evt.egid != u32::MAX {
        proc_info.user = Some(openshell_ocsf::User::workload(evt.euid, evt.egid, []));
    }
    let actor = Process::new("openshell-sandbox", i64::from(std::process::id()));

    match evt.event_type {
        EVT_EXEC => {
            let event = ProcessActivityBuilder::new(openshell_ocsf::ctx::ctx())
                .activity(ActivityId::Open)
                .severity(SeverityId::Informational)
                .status(StatusId::Success)
                .process(proc_info)
                .actor_process(actor)
                .message(format!(
                    "bpf-lsm exec pid={} ppid={} uid={} comm={comm} ino={}",
                    evt.tgid, evt.ppid, evt.uid, evt.ino
                ))
                .build();
            ocsf_emit!(event);
        }
        EVT_TASK_EXIT => {
            let event = ProcessActivityBuilder::new(openshell_ocsf::ctx::ctx())
                .activity(ActivityId::Close)
                .severity(SeverityId::Informational)
                .status(StatusId::Success)
                .process(proc_info)
                .actor_process(actor)
                .message(format!(
                    "bpf-lsm exit pid={} ppid={} uid={} comm={comm}",
                    evt.tgid, evt.ppid, evt.uid
                ))
                .build();
            ocsf_emit!(event);
        }
        EVT_DENY_SEAL => {
            let finding = DetectionFindingBuilder::new(openshell_ocsf::ctx::ctx())
                .activity(ActivityId::Open)
                .action(ActionId::Denied)
                .disposition(DispositionId::Blocked)
                .severity(SeverityId::High)
                .confidence(ConfidenceId::High)
                .is_alert(true)
                .finding_info(FindingInfo::new(
                    "sandbox-bpf-lsm-seal-denied",
                    "BPF LSM shim seal violation",
                ))
                .message(format!(
                    "bpf-lsm seal denied reason={} pid={} uid={} comm={comm} dev={} ino={}",
                    evt.reason, evt.tgid, evt.uid, evt.dev, evt.ino
                ))
                .build();
            ocsf_emit!(finding);
        }
        EVT_DENY_FS => {
            let event = ProcessActivityBuilder::new(openshell_ocsf::ctx::ctx())
                .activity(ActivityId::Open)
                .action(ActionId::Denied)
                .disposition(DispositionId::Blocked)
                .severity(SeverityId::Medium)
                .status(StatusId::Failure)
                .process(proc_info)
                .actor_process(actor)
                .message(format!(
                    "bpf-lsm filesystem policy denied rule={} pid={} uid={} comm={comm} dev={} ino={}",
                    evt.reason, evt.tgid, evt.uid, evt.dev, evt.ino
                ))
                .build();
            ocsf_emit!(event);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mountinfo_reads_kernel_dev_and_unescaped_mountpoint() {
        let text = "22 1 0:21 / / rw,relatime - overlay overlay rw\n\
                    23 22 0:5 / /proc rw - proc proc rw\n\
                    24 22 8:16 /vol /data\\040dir rw - ext4 /dev/sdb rw\n";
        assert_eq!(
            parse_mountinfo(text),
            vec![
                (21, PathBuf::from("/")),
                (5, PathBuf::from("/proc")),
                ((8 << 20) | 16, PathBuf::from("/data dir")),
            ]
        );
    }

    fn telemetry(event_type: u32) -> TelemetryEvent {
        let mut comm = [0; 16];
        comm[..7].copy_from_slice(b"bpftool");
        TelemetryEvent {
            event_type,
            reason: 4,
            pid: 41,
            tgid: 40,
            ppid: 2,
            uid: 0,
            euid: 0,
            egid: 0,
            dev: (8 << 20) | 1,
            _pad: 0,
            ino: 99,
            comm,
        }
    }

    #[test]
    fn telemetry_records_map_to_kernel_events() {
        for (event_type, kind) in [
            (EVT_EXEC, KernelEventKindWire::Exec),
            (EVT_TASK_EXIT, KernelEventKindWire::Exit),
            (EVT_DENY_SEAL, KernelEventKindWire::SealDenied),
            (EVT_DENY_FS, KernelEventKindWire::FilesystemDenied),
        ] {
            let event = telemetry_wire(&telemetry(event_type)).expect("known event type");
            assert_eq!(event.kind, kind);
            assert_eq!(event.comm, "bpftool");
            assert_eq!(
                (event.reason, event.pid, event.tgid, event.ppid),
                (4, 41, 40, 2)
            );
            assert_eq!(
                (event.dev, event.ino, event.dropped),
                ((8 << 20) | 1, 99, 0)
            );
        }
        assert!(telemetry_wire(&telemetry(42)).is_none());

        let mut full = telemetry(EVT_EXEC);
        full.comm = [b'a'; 16];
        assert_eq!(telemetry_wire(&full).unwrap().comm, "a".repeat(16));
    }

    #[test]
    fn inherited_rule_uses_most_specific_listed_ancestor() {
        let listed = vec![
            (PathBuf::from("/"), FS_RULE_RO),
            (PathBuf::from("/sandbox"), FS_RULE_RW),
            (PathBuf::from("/tmp"), FS_RULE_RW),
            (PathBuf::from("/tmp"), FS_RULE_RO),
        ];
        assert_eq!(inherited_rule(&listed, Path::new("/proc")), FS_RULE_RO);
        assert_eq!(
            inherited_rule(&listed, Path::new("/sandbox/cache")),
            FS_RULE_RW
        );
        assert_eq!(inherited_rule(&listed, Path::new("/tmp")), FS_RULE_RO);
        assert_eq!(inherited_rule(&listed, Path::new("/sandboxed")), FS_RULE_RO);

        let listed = vec![(PathBuf::from("/sandbox"), FS_RULE_RW)];
        assert_eq!(inherited_rule(&listed, Path::new("/")), FS_RULE_DENY);
        assert_eq!(inherited_rule(&listed, Path::new("/dev")), FS_RULE_DENY);
    }
}
