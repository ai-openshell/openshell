// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Disk-backed provider files under `/run/openshell/providers`.
//!
//! Each provider's files are materialized as regular `0400` files inside a
//! driver-provisioned `tmpfs` (or memory-backed `emptyDir`) at
//! `/run/openshell/providers/<provider>/<name>`.
//!
//! Because files live on the real filesystem, workloads open them directly in
//! the kernel with zero seccomp user-notification overhead on `O_RDONLY` opens.
//! Read-only confinement for the workload is enforced by the mandatory
//! capability-free Landlock baseline (`sandbox::linux::landlock`), which keeps
//! `/run`, `/run/openshell`, and `/run/openshell/providers` read-only for the
//! workload while the broker retains full write access to perform live updates.
//!
//! This module also keeps write-open mediation for `/proc/*/comm` so
//! `pthread_setname_np` and CUDA's `cuInit` can rename threads while `/proc`
//! remains read-only under Landlock.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rustix::fs::{AtFlags, Dir, Mode, OFlags};

use crate::linux::seccomp_notify::{Notification, NotificationListener};
use crate::linux::task_memory;

const PREFIX: &str = "/run/openshell/providers/";
const PROC_PREFIX: &str = "/proc/";
const MAX_FILE_BYTES: usize = 64 * 1024;
const MAX_TOTAL_BYTES: usize = 512 * 1024;
const MAX_PATH_BYTES: usize = 4_096;

const FILE_MODE: Mode = Mode::from_raw_mode(0o400);
const DIR_MODE: Mode = Mode::from_raw_mode(0o700);

struct ProviderDir {
    fd: OwnedFd,
    files: HashMap<String, Vec<u8>>,
}

struct DiskState {
    root: PathBuf,
    root_fd: Option<OwnedFd>,
    providers: HashMap<String, ProviderDir>,
    nonce: u64,
}

impl DiskState {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            root_fd: None,
            providers: HashMap::new(),
            nonce: 0,
        }
    }
}

/// The provider files of one sandbox.
#[derive(Clone)]
pub struct ProviderFiles {
    state: Arc<Mutex<DiskState>>,
}

impl Default for ProviderFiles {
    fn default() -> Self {
        Self::at_root(PathBuf::from(
            openshell_sandbox_backend::PROVIDER_FILES_RUNTIME_DIR,
        ))
    }
}

impl ProviderFiles {
    pub(crate) fn at_root(root: PathBuf) -> Self {
        Self {
            state: Arc::new(Mutex::new(DiskState::new(root))),
        }
    }

    pub(crate) fn validate(desired: &HashMap<String, String>) -> io::Result<()> {
        if desired.len() > 64 || desired.values().map(String::len).sum::<usize>() > MAX_TOTAL_BYTES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "provider file set is too large",
            ));
        }
        for (path, content) in desired {
            let _ = parse_provider_path(path)?;
            if content.len() > MAX_FILE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "provider file exceeds 64 KiB",
                ));
            }
        }
        Ok(())
    }

    /// Reconcile the on-disk provider files to match `desired`.
    ///
    /// Writes and atomically renames all desired files before removing stale
    /// files or detached provider directories so a write failure does not wipe
    /// existing files first.
    pub(crate) fn replace(&self, desired: HashMap<String, String>) -> io::Result<()> {
        Self::validate(&desired)?;
        let mut by_provider: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
        for (path, content) in desired {
            let (provider, name) = parse_provider_path(&path)?;
            by_provider
                .entry(provider.to_string())
                .or_default()
                .insert(name.to_string(), content.into_bytes());
        }

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !ensure_root(&mut state, !by_provider.is_empty())? {
            return Ok(());
        }
        reconcile_locked(&mut state, by_provider)
    }

    /// Handle write `open`/`openat`/`openat2` notifications for `/proc/*/comm`.
    ///
    /// Read-only `open`/`openat` calls are allowed directly in BPF and never
    /// reach this handler.
    pub fn handle_open(
        listener: &NotificationListener,
        notification: Notification,
    ) -> io::Result<()> {
        let syscall = i64::from(notification.syscall);
        let path_address = if syscall == libc::SYS_openat || syscall == libc::SYS_openat2 {
            notification.args[1]
        } else {
            notification.args[0]
        };
        let mut start = [0u8; 6];
        if task_memory::read_exact(notification.tid, path_address, &mut start).is_err() {
            return listener.respond_continue(notification.id);
        }
        if start == *b"/proc/" && handle_thread_comm_open(listener, notification, path_address)? {
            return Ok(());
        }
        listener.respond_continue(notification.id)
    }
}

fn ensure_root(state: &mut DiskState, require_present: bool) -> io::Result<bool> {
    if state.root_fd.is_some() {
        return Ok(true);
    }
    let open_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rustix::fs::open(&state.root, open_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) if !require_present => return Ok(false),
        Err(rustix::io::Errno::NOENT) => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "provider files root {} is missing (driver must mount it before launch)",
                    state.root.display()
                ),
            ));
        }
        Err(error) => return Err(error.into()),
    };

    // Sweep any leftover files or directories from a prior container restart
    // (for example, a Kubernetes memory emptyDir that outlived the process).
    sweep_dir_except(&fd, &HashSet::new())?;
    state.root_fd = Some(fd);
    Ok(true)
}

fn reconcile_locked(
    state: &mut DiskState,
    by_provider: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
) -> io::Result<()> {
    let root_fd = state
        .root_fd
        .as_ref()
        .ok_or_else(|| io::Error::other("provider root not initialized"))?;

    // Phase 1: create/update all desired providers and files before removing
    // anything, so a write failure (e.g. ENOSPC) leaves existing files intact.
    let mut updated_providers: HashMap<String, ProviderDir> = HashMap::new();
    for (provider, desired_files) in &by_provider {
        let mut existing = state.providers.remove(provider);
        if let Some(entry) = existing.take() {
            updated_providers.insert(provider.clone(), entry);
        } else {
            let fd = open_or_create_provider_dir(root_fd, provider)?;
            updated_providers.insert(
                provider.clone(),
                ProviderDir {
                    fd,
                    files: HashMap::new(),
                },
            );
        }
        let provider_fd = &updated_providers[provider].fd;
        // Restore 0700 on our pinned provider directory in case the workload
        // called chmod(0) on it (Landlock does not mediate chmod).
        let _ = rustix::fs::fchmod(provider_fd, DIR_MODE);

        let mut next_files = HashMap::with_capacity(desired_files.len());
        for (name, content) in desired_files {
            let unchanged = updated_providers[provider]
                .files
                .get(name)
                .is_some_and(|prev| prev == content);
            if !unchanged {
                write_atomic_file(provider_fd, name, content, &mut state.nonce)?;
            }
            next_files.insert(name.clone(), content.clone());
        }
        if let Some(entry) = updated_providers.get_mut(provider) {
            entry.files = next_files;
        }
    }

    // Phase 2: remove stale files inside kept providers and detached providers.
    for entry in updated_providers.values() {
        let keep: HashSet<&[u8]> = entry.files.keys().map(String::as_bytes).collect();
        sweep_dir_except(&entry.fd, &keep)?;
    }

    state.providers = updated_providers;
    let keep_providers: HashSet<&[u8]> = state.providers.keys().map(String::as_bytes).collect();
    let root_fd = state
        .root_fd
        .as_ref()
        .ok_or_else(|| io::Error::other("provider root not initialized"))?;
    sweep_dir_except(root_fd, &keep_providers)?;
    Ok(())
}

fn open_or_create_provider_dir(root_fd: &OwnedFd, provider: &str) -> io::Result<OwnedFd> {
    match rustix::fs::mkdirat(root_fd, provider, DIR_MODE) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let fd = rustix::fs::openat(
        root_fd,
        provider,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(fd)
}

fn write_atomic_file(
    dir_fd: &OwnedFd,
    name: &str,
    content: &[u8],
    nonce: &mut u64,
) -> io::Result<()> {
    *nonce = nonce.wrapping_add(1);
    let tmp_name = format!(".tmp.{}.{}", std::process::id(), *nonce);
    let fd = rustix::fs::openat(
        dir_fd,
        tmp_name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FILE_MODE,
    )?;
    let mut file = std::fs::File::from(fd);
    if let Err(error) = file.write_all(content) {
        drop(file);
        let _ = rustix::fs::unlinkat(dir_fd, tmp_name.as_str(), AtFlags::empty());
        return Err(error);
    }
    drop(file);
    if let Err(error) = rustix::fs::renameat(dir_fd, tmp_name.as_str(), dir_fd, name) {
        let _ = rustix::fs::unlinkat(dir_fd, tmp_name.as_str(), AtFlags::empty());
        return Err(error.into());
    }
    Ok(())
}

fn sweep_dir_except(dir_fd: &OwnedFd, keep: &HashSet<&[u8]>) -> io::Result<()> {
    // Restore 0700 if owned by us so a workload `chmod 000` cannot wedge
    // cleanup or rotation. Ignore EPERM on root-owned mounts (e.g. K8s emptyDir).
    let _ = rustix::fs::fchmod(dir_fd, DIR_MODE);
    let dup = rustix::fs::openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let dir = Dir::new(dup)?;
    let mut to_remove: Vec<(CString, bool)> = Vec::new();
    for entry in dir {
        let entry = entry?;
        let name: &CStr = entry.file_name();
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." || keep.contains(bytes) {
            continue;
        }
        let is_dir = rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|stat| (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR);
        to_remove.push((name.to_owned(), is_dir));
    }

    for (name, is_dir) in to_remove {
        if is_dir {
            let _ = rustix::fs::chmodat(dir_fd, name.as_c_str(), DIR_MODE, AtFlags::empty());
            if let Ok(child_fd) = rustix::fs::openat(
                dir_fd,
                name.as_c_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                sweep_dir_except(&child_fd, &HashSet::new())?;
            }
            match rustix::fs::unlinkat(dir_fd, name.as_c_str(), AtFlags::REMOVEDIR) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
        } else {
            match rustix::fs::unlinkat(dir_fd, name.as_c_str(), AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn parse_provider_path(path: &str) -> io::Result<(&str, &str)> {
    let suffix = path.strip_prefix(PREFIX).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider file escapes managed root",
        )
    })?;
    let (provider, name) = suffix.split_once('/').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider file must name a provider and file",
        )
    })?;
    if !safe_component(provider) || !safe_component(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid provider file path",
        ));
    }
    Ok((provider, name))
}

/// Serve a write open of the caller's own thread name file.
///
/// `pthread_setname_np` and CUDA's `cuInit` rename threads by writing
/// `/proc/<pid>/task/<tid>/comm`. Landlock keeps `/proc` read-only, so the
/// broker opens the caller's own `comm` file and injects the descriptor; no
/// syscall is continued. The kernel's `comm_write` accepts a write only from
/// the target's own thread group, so a substituted path or reused thread ID
/// cannot rename another process's thread through the descriptor. Returns
/// `false` when the open is not such a request and normal mediation applies.
///
/// Called only for a path whose first six bytes were seen to be `/proc/`.
/// That is a hint, not authority: the path is read whole here and decided
/// from that copy alone.
fn handle_thread_comm_open(
    listener: &NotificationListener,
    notification: Notification,
    path_address: u64,
) -> io::Result<bool> {
    let Ok(flags) = open_flags(&notification) else {
        return Ok(false);
    };
    let access = flags & libc::O_ACCMODE;
    // Reads are already allowed by the read-only /proc rule (and only reach
    // here via openat2).
    if access == libc::O_RDONLY {
        return Ok(false);
    }
    let Ok(path) = read_path(notification.tid, path_address) else {
        return Ok(false);
    };
    let Some(caller_group) = thread_group_of(notification.tid) else {
        return Ok(false);
    };
    let Some(target) = comm_target(&path, notification.tid, caller_group) else {
        return Ok(false);
    };
    // Anything else, including another process's thread, is left to
    // Landlock, which denies the write.
    if thread_group_of(target) != Some(caller_group) {
        return Ok(false);
    }
    // A shell redirect opens with O_CREAT|O_TRUNC; both are no-ops on an
    // existing comm file. O_EXCL fails as it would natively.
    if flags & libc::O_EXCL != 0 {
        listener.respond_errno(notification.id, libc::EEXIST)?;
        return Ok(true);
    }
    if flags & (libc::O_TMPFILE | libc::O_DIRECTORY | libc::O_PATH) != 0 {
        listener.respond_errno(notification.id, libc::EINVAL)?;
        return Ok(true);
    }
    let file = std::fs::OpenOptions::new()
        .read(access == libc::O_RDWR)
        .write(true)
        .open(format!("/proc/{caller_group}/task/{target}/comm"))?;
    listener.add_fd_and_send(
        notification.id,
        file.as_raw_fd(),
        flags & libc::O_CLOEXEC != 0,
    )?;
    Ok(true)
}

/// Resolve the thread whose `comm` file `path` names, if it is the caller's
/// own thread group.
fn comm_target(path: &str, caller_tid: u32, caller_group: u32) -> Option<u32> {
    let parts = path
        .strip_prefix(PROC_PREFIX)?
        .split('/')
        .collect::<Vec<_>>();
    let own_group = |part: &str| part == "self" || part.parse::<u32>().ok() == Some(caller_group);
    match parts.as_slice() {
        ["thread-self", "comm"] => Some(caller_tid),
        [group, "comm"] if own_group(group) => Some(caller_group),
        [group, "task", tid, "comm"] if own_group(group) => tid.parse().ok(),
        _ => None,
    }
}

/// Thread group (process) ID of a thread, from its procfs status.
fn thread_group_of(tid: u32) -> Option<u32> {
    std::fs::read_to_string(format!("/proc/{tid}/status"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))?
        .trim()
        .parse()
        .ok()
}

fn read_c_bytes(tid: u32, mut address: u64, max_len: usize) -> Result<Vec<u8>, i32> {
    if address == 0 {
        return Err(libc::EFAULT);
    }
    let mut bytes = Vec::with_capacity(128.min(max_len));
    while bytes.len() < max_len {
        let page_remaining = 4_096usize - usize::try_from(address % 4_096).unwrap_or(0);
        let length = page_remaining.min(max_len - bytes.len());
        let mut chunk = vec![0u8; length];
        if task_memory::read_exact(tid, address, &mut chunk).is_err() {
            return Err(libc::EFAULT);
        }
        if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&chunk[..end]);
            return Ok(bytes);
        }
        bytes.extend_from_slice(&chunk);
        address = address.checked_add(length as u64).ok_or(libc::EFAULT)?;
    }
    Err(libc::ENAMETOOLONG)
}

fn read_path(tid: u32, address: u64) -> io::Result<String> {
    let bytes = read_c_bytes(tid, address, MAX_PATH_BYTES).map_err(io::Error::from_raw_os_error)?;
    String::from_utf8(bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn open_flags(notification: &Notification) -> io::Result<i32> {
    let syscall = i64::from(notification.syscall);
    if syscall == libc::SYS_openat2 {
        let size = notification.args[3];
        if !(24..=4_096).contains(&size) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let mut raw = [0u8; 24];
        task_memory::read_exact(notification.tid, notification.args[2], &mut raw)?;
        let flags = u64::from_ne_bytes(raw[0..8].try_into().expect("8 bytes"));
        let resolve = u64::from_ne_bytes(raw[16..24].try_into().expect("8 bytes"));
        if resolve != 0 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        return i32::try_from(flags).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL));
    } else if syscall == libc::SYS_openat {
        return Ok(crate::linux::seccomp_notify::scalar_int(
            notification.args[2],
        ));
    }
    Ok(crate::linux::seccomp_notify::scalar_int(
        notification.args[1],
    ))
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use super::*;

    const CONFIG: &str = "/run/openshell/providers/acme/client.toml";
    const KEY: &str = "/run/openshell/providers/acme/key.pem";
    const TOKEN: &str = "/run/openshell/providers/other/token";

    fn files(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(path, content)| ((*path).to_string(), (*content).to_string()))
            .collect()
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    #[test]
    fn disk_lifecycle_replaces_updates_and_removes_files() {
        let root = tempfile::tempdir().unwrap();
        let store = ProviderFiles::at_root(root.path().to_path_buf());

        store
            .replace(files(&[(CONFIG, "v1"), (TOKEN, "tok1")]))
            .unwrap();
        let config_path = root.path().join("acme/client.toml");
        let token_path = root.path().join("other/token");
        assert_eq!(std::fs::read(&config_path).unwrap(), b"v1");
        assert_eq!(std::fs::read(&token_path).unwrap(), b"tok1");
        assert_eq!(mode(&config_path), 0o400);

        // An open reader keeps reading the old inode across atomic replacement.
        let mut old_reader = std::fs::File::open(&config_path).unwrap();
        store
            .replace(files(&[(CONFIG, "v2"), (KEY, "secret")]))
            .unwrap();
        let mut old_content = String::new();
        old_reader.read_to_string(&mut old_content).unwrap();
        assert_eq!(old_content, "v1");

        assert_eq!(std::fs::read(&config_path).unwrap(), b"v2");
        assert_eq!(
            std::fs::read(root.path().join("acme/key.pem")).unwrap(),
            b"secret"
        );
        assert!(!token_path.exists());
        assert!(!root.path().join("other").exists());

        store.replace(HashMap::new()).unwrap();
        assert!(!root.path().join("acme").exists());
    }

    #[test]
    fn chmod_zero_provider_dir_does_not_wedge_updates_or_detach() {
        let root = tempfile::tempdir().unwrap();
        let store = ProviderFiles::at_root(root.path().to_path_buf());
        store.replace(files(&[(CONFIG, "v1")])).unwrap();

        let acme_dir = root.path().join("acme");
        rustix::fs::chmod(&acme_dir, Mode::from_raw_mode(0o000)).unwrap();

        store.replace(files(&[(CONFIG, "v2")])).unwrap();
        assert_eq!(std::fs::read(acme_dir.join("client.toml")).unwrap(), b"v2");

        rustix::fs::chmod(&acme_dir, Mode::from_raw_mode(0o000)).unwrap();
        store.replace(HashMap::new()).unwrap();
        assert!(!acme_dir.exists());
    }

    #[test]
    fn missing_root_fails_closed_for_non_empty_replace() {
        let parent = tempfile::tempdir().unwrap();
        let missing = parent.path().join("does-not-exist");
        let store = ProviderFiles::at_root(missing.clone());

        store.replace(HashMap::new()).unwrap();
        assert!(!missing.exists());

        let err = store.replace(files(&[(CONFIG, "v1")])).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!missing.exists());
    }

    #[test]
    fn startup_sweep_cleans_stale_nested_and_non_utf8_entries() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("stale/nested")).unwrap();
        std::fs::write(root.path().join("stale/nested/old"), b"leftover").unwrap();
        std::fs::write(root.path().join(".tmp.1.1"), b"crash").unwrap();
        let non_utf8 = root
            .path()
            .join(std::ffi::OsStr::from_bytes(b"bad-\xff-name"));
        std::fs::write(&non_utf8, b"junk").unwrap();

        let store = ProviderFiles::at_root(root.path().to_path_buf());
        store.replace(files(&[(CONFIG, "fresh")])).unwrap();

        assert!(!root.path().join("stale").exists());
        assert!(!root.path().join(".tmp.1.1").exists());
        assert!(!non_utf8.exists());
        assert_eq!(
            std::fs::read(root.path().join("acme/client.toml")).unwrap(),
            b"fresh"
        );
    }

    #[test]
    fn failed_replace_leaves_existing_files_untouched() {
        let root = tempfile::tempdir().unwrap();
        let store = ProviderFiles::at_root(root.path().to_path_buf());
        store.replace(files(&[(CONFIG, "good")])).unwrap();

        let error = store
            .replace(files(&[
                ("/run/openshell/providers/acme/good", "ok"),
                ("/etc/passwd", "escape"),
            ]))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            std::fs::read(root.path().join("acme/client.toml")).unwrap(),
            b"good"
        );
    }

    #[test]
    fn rejects_invalid_paths_and_sizes() {
        for bad in [
            "/etc/hosts",
            "/run/openshell/providers/",
            "/run/openshell/providers/acme",
            "/run/openshell/providers/acme/",
            "/run/openshell/providers/../escape",
            "/run/openshell/providers/acme/sub/file",
            "/run/openshell/providers/acme/bad name",
        ] {
            let error = ProviderFiles::validate(&files(&[(bad, "x")])).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "accepted {bad}");
        }

        let oversized = "a".repeat(MAX_FILE_BYTES + 1);
        let error = ProviderFiles::validate(&files(&[(CONFIG, &oversized)])).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn comm_target_accepts_only_own_thread_group() {
        assert_eq!(comm_target("/proc/thread-self/comm", 42, 40), Some(42));
        assert_eq!(comm_target("/proc/self/comm", 42, 40), Some(40));
        assert_eq!(comm_target("/proc/40/comm", 42, 40), Some(40));
        assert_eq!(comm_target("/proc/self/task/42/comm", 42, 40), Some(42));
        assert_eq!(comm_target("/proc/40/task/42/comm", 42, 40), Some(42));
        assert_eq!(comm_target("/proc/40/task/99/comm", 42, 40), Some(99));
        assert_eq!(comm_target("/proc/1/comm", 42, 40), None);
        assert_eq!(comm_target("/proc/1/task/42/comm", 42, 40), None);
        assert_eq!(comm_target("/proc/self/status", 42, 40), None);
        assert_eq!(comm_target("/proc/self/task/42/comm/extra", 42, 40), None);
    }
}
