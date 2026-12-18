// SPDX-License-Identifier: Apache-2.0

//! The holder is PID 1 in the workload's private PID, mount, cgroup and network
//! namespaces.
//!
//! The launcher selects the child PID namespace before fork. The
//! child joins the remaining namespaces and installs seccomp before dropping
//! kernel-escape capabilities. It keeps UID 0 in the guest's user namespace.

#![allow(unsafe_code)]

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use super::{
    RUNTIME_PROVIDERS_DIR, RUNTIME_TLS_DIR, WORKLOAD_CGROUP_APP_DIR, WORKLOAD_CGROUP_DIR,
    WORKLOAD_CGROUP_INIT_DIR, WORKLOAD_HOLD_ROLE, WORKLOAD_PROVIDERS_ROOT, WORKLOAD_TLS_DIR,
};
use crate::linux::child_seccomp::{self, ChildHardeningProgram};

/// Kernel capabilities dropped from the workload bounding and active sets.
/// Everything else (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`,
/// `CAP_SETUID`, `CAP_SETGID`, `CAP_MKNOD`, `CAP_DAC_OVERRIDE`, ...) stays
/// available to guest root.
const DROPPED_CAPS: [u32; 5] = [
    16, // CAP_SYS_MODULE
    17, // CAP_SYS_RAWIO
    22, // CAP_SYS_BOOT
    38, // CAP_PERFMON
    39, // CAP_BPF
];

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Drop `DROPPED_CAPS` from bounding, effective, permitted, and inheritable sets.
/// Async-signal-safe: only `prctl` and `capget`/`capset` syscalls.
fn drop_kernel_escape_capabilities() -> io::Result<()> {
    for cap in DROPPED_CAPS {
        // SAFETY: PR_CAPBSET_DROP takes scalar capability numbers.
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, libc::c_ulong::from(cap), 0, 0, 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINVAL) {
                return Err(err);
            }
        }
    }
    let mut header = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    // SAFETY: `header` and `data` match Linux v3 capget/capset ABI.
    if unsafe { libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for cap in DROPPED_CAPS {
        let word = (cap / 32) as usize;
        let bit = 1u32 << (cap % 32);
        data[word].effective &= !bit;
        data[word].permitted &= !bit;
        data[word].inheritable &= !bit;
    }
    // SAFETY: `header` and `data` are valid v3 capability buffers.
    if unsafe { libc::syscall(libc::SYS_capset, &raw mut header, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Drop ALL Linux capabilities (bounding, ambient, effective, permitted,
/// inheritable) for the long-lived `workload-hold` PID 1 reaper.
fn drop_all_capabilities() -> io::Result<()> {
    for cap in 0u32..64 {
        // SAFETY: PR_CAPBSET_DROP takes scalar capability numbers.
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, libc::c_ulong::from(cap), 0, 0, 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(err);
        }
    }
    // SAFETY: PR_CAP_AMBIENT_CLEAR_ALL takes no pointers.
    let _ = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    };
    let mut header = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapUserData::default(); 2];
    // SAFETY: `header` and `data` are valid v3 capability buffers.
    if unsafe { libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn cstring(value: &str) -> io::Result<CString> {
    CString::new(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

pub(super) fn mount_fs(
    fs: &str,
    target: impl AsRef<Path>,
    flags: libc::c_ulong,
    options: Option<&str>,
) -> io::Result<()> {
    let kind = cstring(fs)?;
    let path = target.as_ref();
    let target = CString::new(path.as_os_str().as_encoded_bytes())?;
    let data = options.map(cstring).transpose()?;
    mount_call(Some(&kind), &target, Some(&kind), flags, data.as_ref())
        .map_err(|e| io::Error::new(e.kind(), format!("mount {fs} on {}: {e}", path.display())))
}

fn mount_call(
    source: Option<&CString>,
    target: &CString,
    fstype: Option<&CString>,
    flags: libc::c_ulong,
    data: Option<&CString>,
) -> io::Result<()> {
    let src = source.map_or(std::ptr::null(), |s| s.as_ptr());
    let fs = fstype.map_or(std::ptr::null(), |s| s.as_ptr());
    let d = data.map_or(std::ptr::null(), |s| s.as_ptr().cast());
    // SAFETY: all non-null pointers are NUL-terminated CStrings alive for the call.
    if unsafe { libc::mount(src, target.as_ptr(), fs, flags, d) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn components(path: &str) -> io::Result<Vec<CString>> {
    path.trim_start_matches('/')
        .split('/')
        .map(|part| {
            if part.is_empty() || part == "." || part == ".." {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsafe workload mount target {path}"),
                ));
            }
            cstring(part)
        })
        .collect()
}

fn open_beneath_no_follow(root: RawFd, parts: &[CString], create: bool) -> io::Result<OwnedFd> {
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut current: Option<OwnedFd> = None;
    for part in parts {
        let parent = current.as_ref().map_or(root, AsRawFd::as_raw_fd);
        // SAFETY: `parent` is an open directory fd and `part` is NUL-terminated.
        let mut fd = unsafe { libc::openat(parent, part.as_ptr(), flags) };
        if fd < 0 && create && io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            // SAFETY: same.
            unsafe { libc::mkdirat(parent, part.as_ptr(), 0o755) };
            // SAFETY: same.
            fd = unsafe { libc::openat(parent, part.as_ptr(), flags) };
        }
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fresh descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: zeroed stat buffer for fstat.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `owned` is a live file descriptor and `st` is writable.
        if unsafe { libc::fstat(owned.as_raw_fd(), &raw mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        current = Some(owned);
    }
    current.ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))
}

fn bind_onto_pinned(
    workload_root_fd: RawFd,
    source: &str,
    target_rel: &str,
    read_only: bool,
    recursive: bool,
) -> io::Result<()> {
    let mut parts = components(target_rel)?;
    let leaf = parts
        .pop()
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    let parent_fd = if parts.is_empty() {
        None
    } else {
        Some(open_beneath_no_follow(workload_root_fd, &parts, true)?)
    };
    let parent_raw = parent_fd
        .as_ref()
        .map_or(workload_root_fd, AsRawFd::as_raw_fd);
    let src_meta = std::fs::symlink_metadata(source)?;
    if src_meta.is_dir() {
        // Ensure leaf directory exists without following symlinks.
        let _leaf_fd = open_beneath_no_follow(parent_raw, std::slice::from_ref(&leaf), true)?;
    } else {
        // Ensure leaf file mountpoint exists without following symlinks.
        // SAFETY: `parent_raw` is an open directory fd and `leaf` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                parent_raw,
                leaf.as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(err);
            }
        } else {
            // SAFETY: fresh descriptor.
            unsafe { libc::close(fd) };
        }
    }
    let src = cstring(source)?;
    // SAFETY: `fchdir` pins the parent directory by descriptor; mounting and
    // remounting `leaf` by single path component operates on the newly stacked
    // bind mount rather than the covered mountpoint dentry.
    if unsafe { libc::fchdir(parent_raw) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let bind_flags = if recursive {
        libc::MS_BIND | libc::MS_REC
    } else {
        libc::MS_BIND
    };
    mount_call(Some(&src), &leaf, None, bind_flags, None)
        .map_err(|e| io::Error::new(e.kind(), format!("bind {source} -> {target_rel}: {e}")))?;
    if read_only {
        mount_call(
            None,
            &leaf,
            None,
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            None,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("remount-ro {target_rel}: {e}")))?;
    }
    Ok(())
}

pub(super) fn unescape_mountinfo_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn is_excluded_container_submount(path: &str) -> bool {
    path == "/"
        || path == "/proc"
        || path.starts_with("/proc/")
        || path == "/dev"
        || path.starts_with("/dev/")
        || path == "/sys"
        || path.starts_with("/sys/")
        || path == "/run/openshell"
        || path.starts_with("/run/openshell/")
        || path == "/.openshell"
        || path.starts_with("/.openshell/")
        || path == "/etc/openshell-tls"
        || path.starts_with("/etc/openshell-tls/")
}

/// Collect container submounts (such as `/etc/hosts`, `/etc/resolv.conf`,
/// `/etc/hostname`, `/sandbox`, and user volume mounts) from
/// `/proc/self/mountinfo` in mount order, excluding runtime-owned and
/// virtual-FS paths.
fn collect_container_submounts() -> io::Result<Vec<(String, bool)>> {
    let text = std::fs::read_to_string("/proc/self/mountinfo")?;
    let mut seen = std::collections::HashSet::new();
    let mut mounts = Vec::new();
    for line in text.lines() {
        let mut fields = line.split(' ');
        let Some(mp_raw) = fields.nth(4) else {
            continue;
        };
        let Some(opts) = fields.next() else {
            continue;
        };
        let mp = unescape_mountinfo_path(mp_raw);
        if is_excluded_container_submount(&mp) || !seen.insert(mp.clone()) {
            continue;
        }
        let read_only = opts.split(',').any(|opt| opt == "ro");
        mounts.push((mp, read_only));
    }
    Ok(mounts)
}

struct CharDeviceSpec {
    rel_path: String,
    major: u32,
    minor: u32,
    mode: u32,
}

pub(super) fn gpu_device_numbers() -> impl Iterator<Item = u32> {
    collect_gpu_char_devices()
        .into_iter()
        .map(|dev| (dev.major << 20) | dev.minor)
}

fn collect_gpu_char_devices() -> Vec<CharDeviceSpec> {
    use std::os::unix::fs::FileTypeExt as _;

    let mut out = Vec::new();
    let collect_dir = |dir: &Path, prefix: &str, out: &mut Vec<CharDeviceSpec>| {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.starts_with("nvidia") {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if !meta.file_type().is_char_device() {
                continue;
            }
            let rdev = meta.rdev();
            out.push(CharDeviceSpec {
                rel_path: format!("{prefix}{name_str}"),
                major: libc::major(rdev),
                minor: libc::minor(rdev),
                mode: meta.mode() & 0o777,
            });
        }
    };
    collect_dir(Path::new("/dev"), "", &mut out);
    collect_dir(Path::new("/dev/nvidia-caps"), "nvidia-caps/", &mut out);
    out
}

fn mknod_char_device(path: &Path, major: u32, minor: u32, mode: u32) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let path_c = cstring(
        path.to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 dev path"))?,
    )?;
    let dev = libc::makedev(major, minor);
    // SAFETY: `path_c` is a valid NUL-terminated path for creating a char node.
    if unsafe { libc::mknod(path_c.as_ptr(), libc::S_IFCHR | mode, dev) } != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
    }
    // SAFETY: `path_c` is valid; ensure exact mode regardless of umask.
    let _ = unsafe { libc::chmod(path_c.as_ptr(), mode) };
    Ok(())
}

pub(super) const BASIC_DEVICES: &[(&str, u32, u32)] = &[
    ("null", 1, 3),
    ("zero", 1, 5),
    ("full", 1, 7),
    ("random", 1, 8),
    ("urandom", 1, 9),
    ("tty", 5, 0),
];

fn setup_minimal_dev(gpu_devices: &[CharDeviceSpec]) -> io::Result<()> {
    std::fs::create_dir_all("/dev")?;
    mount_fs(
        "tmpfs",
        "/dev",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("mode=0755,size=64k"),
    )?;
    for &(name, major, minor) in BASIC_DEVICES {
        mknod_char_device(&Path::new("/dev").join(name), major, minor, 0o666)?;
    }
    for dev in gpu_devices {
        mknod_char_device(
            &Path::new("/dev").join(&dev.rel_path),
            dev.major,
            dev.minor,
            dev.mode,
        )?;
    }
    for (link, target) in [
        ("/dev/ptmx", "pts/ptmx"),
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
    ] {
        let _ = std::os::unix::fs::symlink(target, link);
    }
    Ok(())
}

fn remount_path_read_only(path: &str) {
    if !Path::new(path).exists() {
        return;
    }
    let Ok(target) = cstring(path) else {
        return;
    };
    if mount_call(Some(&target), &target, None, libc::MS_BIND, None).is_ok() {
        let _ = mount_call(
            None,
            &target,
            None,
            libc::MS_BIND
                | libc::MS_REMOUNT
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOEXEC,
            None,
        );
    }
}

/// Entrypoint of the hidden `workload-hold` role.
///
/// Runs as workload PID 1 inside its own PID, mount, cgroup, and loopback-only
/// network namespaces. Pivots into `--root`, mounts a minimal `/dev`, fresh
/// `/proc` (with `/proc/sys` read-only), read-only `/sys`, `/dev/shm`, and
/// read-only `/etc/openshell-tls`, signals readiness on stdout (`"OK\n"`),
/// and reaps workload orphans until signaled to exit.
pub fn run_workload_hold(workload_root: &Path) -> io::Result<()> {
    // Bring up loopback in the fresh CLONE_NEWNET namespace.
    crate::linux::netif::loopback_up()?;

    // Snapshot any explicitly provisioned NVIDIA GPU char devices before
    // pivoting away from host `/dev` (block devices are never copied).
    let gpu_devices = collect_gpu_char_devices();

    // Private mount propagation so nothing propagates back to PID 1's tree.
    let slash = cstring("/")?;
    mount_call(None, &slash, None, libc::MS_REC | libc::MS_PRIVATE, None)?;

    // Determine the target mount point for `pivot_root`.
    // - Dedicated workload disk (VM driver): `workload_root` is e.g. `/newroot`,
    //   separate from the read-only runtime root `/`.
    // - Container root (Kata Pod): `workload_root` is `/`; bind `/` (non-recursively,
    //   so runtime submounts under `/run/openshell` and `/.openshell` are excluded)
    //   onto `/run/openshell/workload` and pivot into it.
    let container_root_mode = workload_root == Path::new("/");
    let container_submounts = if container_root_mode {
        collect_container_submounts()?
    } else {
        Vec::new()
    };
    let pivot_target: PathBuf = if container_root_mode {
        let target = PathBuf::from("/run/openshell/workload");
        std::fs::create_dir_all(&target)?;
        let target_c = cstring("/run/openshell/workload")?;
        mount_call(Some(&slash), &target_c, None, libc::MS_BIND, None)
            .map_err(|e| io::Error::new(e.kind(), format!("bind / -> workload root: {e}")))?;
        target
    } else {
        let root_c = cstring(workload_root.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 workload root")
        })?)?;
        mount_call(
            Some(&root_c),
            &root_c,
            None,
            libc::MS_BIND | libc::MS_REC,
            None,
        )?;
        workload_root.to_path_buf()
    };

    let root_dir = File::open(&pivot_target)?;
    let root_fd = root_dir.as_raw_fd();

    if container_root_mode {
        // Preserve non-runtime container submounts (kubelet /etc/hosts,
        // /etc/resolv.conf, /etc/hostname, /sandbox PVC, user volume mounts)
        // non-recursively in mount order so runtime mounts under /run/openshell
        // and /.openshell never leak into the workload mount namespace.
        for (mp, read_only) in &container_submounts {
            bind_onto_pinned(root_fd, mp, mp, *read_only, false)?;
        }
        // Mask /.openshell with an empty read-only tmpfs so runtime binaries
        // and bootstrap staging paths are inaccessible to workload processes.
        if pivot_target.join(".openshell").is_dir() {
            let parts = components("/.openshell")?;
            let target_fd = open_beneath_no_follow(root_fd, &parts, false)?;
            rustix::process::fchdir(&target_fd)?;
            mount_fs(
                "tmpfs",
                ".",
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                Some("size=4k,mode=0555"),
            )?;
        }
    }
    if Path::new(RUNTIME_TLS_DIR).is_dir() {
        bind_onto_pinned(root_fd, RUNTIME_TLS_DIR, WORKLOAD_TLS_DIR, true, true)?;
    }
    if Path::new(RUNTIME_PROVIDERS_DIR).is_dir() {
        bind_onto_pinned(
            root_fd,
            RUNTIME_PROVIDERS_DIR,
            WORKLOAD_PROVIDERS_ROOT,
            true,
            true,
        )?;
    }

    // Pivot into workload_root and unmount the old runtime root completely so
    // no runtime paths exist in the workload's mount namespace.
    rustix::process::fchdir(&root_dir)?;
    drop(root_dir);
    let dot = c".";
    // SAFETY: `dot` is a valid NUL-terminated path for `pivot_root(".", ".")`.
    if unsafe { libc::syscall(libc::SYS_pivot_root, dot.as_ptr(), dot.as_ptr()) } != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("pivot_root: {e}")));
    }
    // SAFETY: `dot` is a valid NUL-terminated path detaching the old root mount.
    if unsafe { libc::umount2(dot.as_ptr(), libc::MNT_DETACH) } != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("umount old root: {e}")));
    }
    rustix::process::chdir("/")?;

    // Mount procfs from inside the child PID namespace to hide the shim.
    let restricted = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    std::fs::create_dir_all("/proc")?;
    mount_fs("proc", "/proc", restricted, None)?;
    for ro_proc in [
        "/proc/sys",
        "/proc/sysrq-trigger",
        "/proc/bus",
        "/proc/irq",
        "/proc/fs",
    ] {
        remount_path_read_only(ro_proc);
    }

    // Fresh sysfs exposes only the workload net namespace and no shim submounts.
    std::fs::create_dir_all("/sys")?;
    mount_fs("sysfs", "/sys", restricted | libc::MS_RDONLY, None)?;
    setup_minimal_dev(&gpu_devices)?;
    std::fs::create_dir_all("/dev/pts")?;
    std::fs::create_dir_all("/dev/shm")?;
    let _ = std::fs::create_dir_all("/tmp");
    mount_fs(
        "devpts",
        "/dev/pts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0620"),
    )?;
    mount_fs(
        "tmpfs",
        "/dev/shm",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=1777,size=512m"),
    )?;
    mount_fs("cgroup2", "/sys/fs/cgroup", restricted, None)?;

    // Harden workload PID 1 before signaling readiness: install the privileged
    // seccomp filter, disable core dumps / privilege escalation, and drop all
    // Linux capabilities since the reaper loop only calls `waitpid(-1)`.
    let mut hardening: ChildHardeningProgram = child_seccomp::prepare_privileged()?;
    // SAFETY: scalar prctl + seccomp install before dropping capabilities.
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        hardening.install_privileged()?;
    }
    drop_all_capabilities()?;

    // Signal readiness to openshell-sandbox on stdout, then stay alive as
    // workload PID 1 reaping any orphaned descendants.
    {
        let mut out = io::stdout().lock();
        out.write_all(b"OK\n")?;
        out.flush()?;
    }

    loop {
        let mut status = 0;
        // SAFETY: waitpid(-1, ...) reaps any orphaned child in this PID namespace.
        let pid = unsafe { libc::waitpid(-1, &raw mut status, 0) };
        if pid < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ECHILD) {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
}

/// Session setup for a placed child process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildSession {
    Pipes,
    Terminal,
}

/// Manages the pinned workload namespaces and places every workload child.
pub struct PrivilegedPlacement {
    workload_root: PathBuf,
    // A path on the holder's pivoted mount tree, never the shim's /newroot.
    pivot_root: OwnedFd,
    holder: Mutex<Child>,
    holder_pid: u32,
    init_pid_ns: OwnedFd,
    workload_pid_ns: OwnedFd,
    workload_mnt_ns: OwnedFd,
    workload_net_ns: OwnedFd,
    workload_cgroup_ns: OwnedFd,
    workload_cgroup_procs: CString,
    workload_net_inum: u32,
}

// Called after fork. A prebuilt C string keeps open and write allocation-free.
fn join_cgroup(procs: &std::ffi::CStr) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags, open};
    let fd = open(procs, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())?;
    if rustix::io::write(&fd, b"0\n")? != 2 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

impl PrivilegedPlacement {
    /// Start the `workload-hold` namespace holder and pin all workload namespace fds.
    pub fn start(workload_root: PathBuf) -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let init_pid_ns = File::open("/proc/self/ns/pid")?.into();

        std::fs::create_dir_all(WORKLOAD_CGROUP_APP_DIR)?;
        // Controller delegation is best effort. Placement in the freezer is mandatory.
        let _ = std::fs::write(
            Path::new(WORKLOAD_CGROUP_DIR).join("cgroup.subtree_control"),
            "+cpu +memory +pids",
        );
        let init_procs = cstring(&format!("{WORKLOAD_CGROUP_INIT_DIR}/cgroup.procs"))?;
        let app_procs = cstring(&format!("{WORKLOAD_CGROUP_APP_DIR}/cgroup.procs"))?;

        // Fork the holder into its own PID, mount, network, and cgroup namespaces.
        // We unshare(CLONE_NEWPID) on a short-lived helper thread so the main
        // runtime thread's `pid_ns_for_children` is never disturbed.
        let root_arg = workload_root.clone();
        let holder_procs = app_procs.clone();
        let holder = std::thread::Builder::new()
            .name("openshell-holder-spawn".to_string())
            .spawn(move || -> io::Result<Child> {
                // SAFETY: unshare(CLONE_NEWPID) on this dedicated short-lived thread
                // makes its immediate child PID 1 of the new PID namespace.
                if unsafe { libc::unshare(libc::CLONE_NEWPID) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut cmd = Command::new(&exe);
                cmd.args([WORKLOAD_HOLD_ROLE, "--root"]).arg(root_arg);
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit());

                // SAFETY: pre_exec runs only async-signal-safe syscalls.
                unsafe {
                    cmd.pre_exec(move || {
                        join_cgroup(&init_procs)?;
                        if libc::unshare(
                            libc::CLONE_NEWNS | libc::CLONE_NEWNET | libc::CLONE_NEWCGROUP,
                        ) != 0
                        {
                            return Err(io::Error::last_os_error());
                        }
                        // Leave the cgroup namespace root empty for controller delegation.
                        join_cgroup(&holder_procs)
                    });
                }
                cmd.spawn()
            })
            .map_err(|e| io::Error::other(format!("spawn holder thread: {e}")))?
            .join()
            .map_err(|_| io::Error::other("holder spawn thread panicked"))??;

        let mut holder = holder;
        let holder_pid = holder.id();

        // Wait for "OK\n" from workload-hold so mount/net/proc setup is complete.
        let mut stdout = holder
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("workload-hold stdout missing"))?;
        let mut buf = [0u8; 3];
        stdout.read_exact(&mut buf).map_err(|e| {
            let _ = holder.kill();
            let _ = holder.wait();
            io::Error::other(format!("workload-hold failed before ready: {e}"))
        })?;
        if &buf != b"OK\n" {
            let _ = holder.kill();
            let _ = holder.wait();
            return Err(io::Error::other(
                "workload-hold sent unexpected readiness token",
            ));
        }

        let workload_pid_ns: OwnedFd = File::open(format!("/proc/{holder_pid}/ns/pid"))?.into();
        let workload_mnt_ns: OwnedFd = File::open(format!("/proc/{holder_pid}/ns/mnt"))?.into();
        let net_file = File::open(format!("/proc/{holder_pid}/ns/net"))?;
        #[allow(clippy::cast_possible_truncation)]
        let workload_net_inum = net_file.metadata()?.ino() as u32;
        let workload_net_ns: OwnedFd = net_file.into();
        let workload_cgroup_ns = File::open(format!("/proc/{holder_pid}/ns/cgroup"))?.into();
        let pivot_root = File::open(format!("/proc/{holder_pid}/root"))?.into();
        Ok(Self {
            workload_root,
            pivot_root,
            holder: Mutex::new(holder),
            holder_pid,
            init_pid_ns,
            workload_pid_ns,
            workload_mnt_ns,
            workload_net_ns,
            workload_cgroup_ns,
            workload_cgroup_procs: app_procs,
            workload_net_inum,
        })
    }

    #[must_use]
    pub fn workload_root(&self) -> &Path {
        &self.workload_root
    }

    #[must_use]
    pub fn pivot_root(&self) -> &OwnedFd {
        &self.pivot_root
    }

    #[must_use]
    pub const fn holder_pid(&self) -> u32 {
        self.holder_pid
    }

    #[must_use]
    pub const fn workload_net_inum(&self) -> u32 {
        self.workload_net_inum
    }

    /// Execute `spawn_fn` with `pid_ns_for_children` temporarily switched to the
    /// workload's PID namespace (must be called on the single-threaded
    /// `WorkloadLauncher` thread).
    pub fn with_workload_pid_ns<T>(
        &self,
        spawn_fn: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        // SAFETY: switching `pid_ns_for_children` on the serialized launcher
        // thread puts the immediate forked child inside the workload PID ns.
        if unsafe { libc::setns(self.workload_pid_ns.as_raw_fd(), libc::CLONE_NEWPID) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let result = spawn_fn();
        // Always restore the launcher thread's `pid_ns_for_children`.
        // SAFETY: `init_pid_ns` is the launcher's original PID namespace fd.
        let _ = unsafe { libc::setns(self.init_pid_ns.as_raw_fd(), libc::CLONE_NEWPID) };
        result
    }

    /// Install the async-signal-safe `pre_exec` placement hook onto `cmd`.
    pub fn install(
        &self,
        cmd: &mut Command,
        workdir: &str,
        session: ChildSession,
    ) -> io::Result<()> {
        let mut hardening: ChildHardeningProgram = child_seccomp::prepare_privileged()?;
        let mnt_fd = self.workload_mnt_ns.as_raw_fd();
        let net_fd = self.workload_net_ns.as_raw_fd();
        let cgroup_fd = self.workload_cgroup_ns.as_raw_fd();
        let cgroup_procs = self.workload_cgroup_procs.clone();
        let workdir_c = cstring(if workdir.is_empty() { "/" } else { workdir })?;
        let slash_c = cstring("/")?;

        // SAFETY: Every operation inside `pre_exec` uses pre-allocated memory
        // and async-signal-safe Linux syscalls.
        unsafe {
            cmd.pre_exec(move || {
                // Join the leaf before switching to the holder's cgroup namespace.
                join_cgroup(&cgroup_procs)?;
                for (fd, ns) in [
                    (cgroup_fd, libc::CLONE_NEWCGROUP),
                    (net_fd, libc::CLONE_NEWNET),
                    (mnt_fd, libc::CLONE_NEWNS),
                ] {
                    if libc::setns(fd, ns) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if session == ChildSession::Terminal {
                    #[allow(clippy::cast_possible_truncation, trivial_numeric_casts)]
                    if libc::ioctl(0, libc::TIOCSCTTY as libc::Ioctl, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if libc::chdir(workdir_c.as_ptr()) != 0 {
                    let _ = libc::chdir(slash_c.as_ptr());
                }
                // Install seccomp while CAP_SYS_ADMIN is effective.
                hardening.install_privileged()?;
                drop_kernel_escape_capabilities()
            });
        }
        Ok(())
    }

    /// Terminate the workload namespace holder when shutting down.
    pub fn terminate_holder(&self) {
        if let Ok(mut holder) = self.holder.lock() {
            let _ = holder.kill();
            let _ = holder.wait();
        }
    }
}

/// Pin the helper in the shim's mount namespace. The command owns both
/// descriptors until spawn, so a workload overmount of /proc cannot redirect it.
pub(crate) fn install_sftp_exec(
    command: &mut Command,
    workspace: &crate::sftp::WorkspaceRoot,
) -> io::Result<()> {
    let exe = File::open("/proc/self/exe")?;
    let root_fd = rustix::io::fcntl_dupfd_cloexec(workspace.as_fd(), 3)?;
    let role = cstring(super::SFTP_ROLE)?;
    let root = CString::new(workspace.path().as_os_str().as_encoded_bytes())?;
    let number = cstring(&root_fd.as_raw_fd().to_string())?;
    // SAFETY: the closure owns the strings and descriptors. After fork we
    // build argv on the stack and perform only fcntl and execveat.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(root_fd.as_raw_fd(), libc::F_SETFD, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            let argv = [
                c"openshell-sandbox".as_ptr(),
                role.as_ptr(),
                c"--root".as_ptr(),
                root.as_ptr(),
                c"--root-fd".as_ptr(),
                number.as_ptr(),
                std::ptr::null(),
            ];
            let envp: [*const libc::c_char; 1] = [std::ptr::null()];
            libc::syscall(
                libc::SYS_execveat,
                exe.as_raw_fd(),
                c"".as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            Err(io::Error::last_os_error())
        });
    }
    Ok(())
}

impl Drop for PrivilegedPlacement {
    fn drop(&mut self) {
        self.terminate_holder();
    }
}
