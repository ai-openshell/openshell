// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Disk-backed read-only provider files and unprivileged metadata confinement.
//!
//! `openshell-sandbox` materializes provider files under `/run/openshell/providers`
//! (mode `0400` files inside `0500` directories) using pinned directory fds and
//! atomic `renameat` replacement. Because ordinary reads, stats, and writes
//! stay in the kernel, only rare mode/ACL-changing syscalls (`chmod*`,
//! `setxattr*`) and `/proc/*/comm` write opens reach the broker.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use rustix::fs::{AtFlags, Dir, Mode, OFlags, XattrFlags};

use crate::linux::seccomp_notify::{Notification, NotificationListener};
use crate::linux::task_memory;

const PREFIX: &str = "/run/openshell/providers/";
const PROC_PREFIX: &str = "/proc/";
const PRIVATE_ROOT_PREFIX: &str = "/.openshell";
const MAX_FILE_BYTES: usize = 65_536;
pub const MAX_TOTAL_BYTES: usize = 262_144;
const MAX_PATH_BYTES: usize = 4_096;
const MAX_XATTR_NAME_BYTES: usize = 256;
const MAX_XATTR_VALUE_BYTES: usize = 65_536;

/// Owner read-only mode for materialized provider files.
const FILE_MODE: Mode = Mode::from_bits_truncate(0o400);
/// Owner read+traverse mode for locked provider directories.
const DIR_LOCKED_MODE: Mode = Mode::from_bits_truncate(0o500);
/// Temporary owner read+write+traverse mode used only while mutating a directory.
const DIR_UNLOCKED_MODE: Mode = Mode::from_bits_truncate(0o700);

/// Linux `SYS_fchmodat2` (identical on `x86_64` and `aarch64`).
pub const SYS_FCHMODAT2: i64 = 452;
/// Linux `SYS_setxattrat` (identical on `x86_64` and `aarch64`, Linux 6.13+).
pub const SYS_SETXATTRAT: i64 = 463;

/// Unprivileged confinement syscalls that can relax `0400`/`0500` mode bits
/// or POSIX ACLs on same-UID provider files.
pub fn metadata_confinement_syscalls() -> Vec<i64> {
    #[allow(unused_mut)] // SYS_chmod is x86_64-only.
    let mut syscalls = vec![
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        SYS_FCHMODAT2,
        libc::SYS_setxattr,
        libc::SYS_lsetxattr,
        libc::SYS_fsetxattr,
        SYS_SETXATTRAT,
    ];
    #[cfg(target_arch = "x86_64")]
    syscalls.push(libc::SYS_chmod);
    syscalls
}

pub fn is_metadata_confinement_syscall(syscall: i64) -> bool {
    #[cfg(target_arch = "x86_64")]
    if syscall == libc::SYS_chmod {
        return true;
    }
    matches!(
        syscall,
        libc::SYS_fchmod
            | libc::SYS_fchmodat
            | SYS_FCHMODAT2
            | libc::SYS_setxattr
            | libc::SYS_lsetxattr
            | libc::SYS_fsetxattr
            | SYS_SETXATTRAT
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct InodeId {
    dev: u64,
    ino: u64,
}

impl InodeId {
    fn from_stat(stat: &rustix::fs::Stat) -> Self {
        Self {
            dev: stat.st_dev,
            ino: stat.st_ino,
        }
    }
}

struct FileEntry {
    content: Box<[u8]>,
    inode: InodeId,
}

struct ProviderDir {
    fd: OwnedFd,
    inode: InodeId,
    files: HashMap<String, FileEntry>,
}

struct DiskState {
    root: PathBuf,
    root_fd: Option<OwnedFd>,
    root_inode: Option<InodeId>,
    root_owned: bool,
    providers: HashMap<String, ProviderDir>,
    nonce: u64,
}

impl DiskState {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            root_fd: None,
            root_inode: None,
            root_owned: false,
            providers: HashMap::new(),
            nonce: 0,
        }
    }

    fn collect_protected_inodes(&self) -> HashSet<InodeId> {
        let mut inodes = HashSet::new();
        if let Some(inode) = self.root_inode {
            inodes.insert(inode);
        }
        for provider in self.providers.values() {
            inodes.insert(provider.inode);
            for file in provider.files.values() {
                inodes.insert(file.inode);
            }
        }
        inodes
    }
}

struct Inner {
    state: Mutex<DiskState>,
    protected_inodes: RwLock<HashSet<InodeId>>,
}

/// The provider files of one sandbox.
#[derive(Clone)]
pub struct ProviderFiles {
    inner: Arc<Inner>,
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
            inner: Arc::new(Inner {
                state: Mutex::new(DiskState::new(root)),
                protected_inodes: RwLock::new(HashSet::new()),
            }),
        }
    }

    /// Initialize and lock the provider root directory if it already exists.
    ///
    /// Called at sandbox startup so `/run/openshell/providers` is locked to
    /// `0500` and recorded in the protected inode set even before any provider
    /// is attached.
    pub(crate) fn initialize_if_present(&self) -> io::Result<()> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = self.ensure_root(&mut state, false)?;
        self.sync_protected_inodes(&state);
        Ok(())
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

    /// Atomically reconcile the on-disk provider files to match `desired`.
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
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.ensure_root(&mut state, !by_provider.is_empty())? {
            return Ok(());
        }

        let needs_root_unlock = state.root_owned
            && (by_provider
                .keys()
                .any(|provider| !state.providers.contains_key(provider))
                || state
                    .providers
                    .keys()
                    .any(|provider| !by_provider.contains_key(provider)));
        if needs_root_unlock && let Some(root_fd) = state.root_fd.as_ref() {
            rustix::fs::fchmod(root_fd, DIR_UNLOCKED_MODE)?;
        }

        let result = self.reconcile_locked(&mut state, by_provider);

        if needs_root_unlock && let Some(root_fd) = state.root_fd.as_ref() {
            let _ = rustix::fs::fchmod(root_fd, DIR_LOCKED_MODE);
        }
        self.sync_protected_inodes(&state);
        result
    }

    fn ensure_root(&self, state: &mut DiskState, create_if_missing: bool) -> io::Result<bool> {
        if state.root_fd.is_some() {
            return Ok(true);
        }
        let open_flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::open(&state.root, open_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) if !create_if_missing => return Ok(false),
            Err(rustix::io::Errno::NOENT) => {
                std::fs::create_dir_all(&state.root)?;
                rustix::fs::open(&state.root, open_flags, Mode::empty())?
            }
            Err(error) => return Err(error.into()),
        };
        let inode = InodeId::from_stat(&rustix::fs::fstat(&fd)?);
        let root_owned = match rustix::fs::fchmod(&fd, DIR_LOCKED_MODE) {
            Ok(()) => true,
            Err(rustix::io::Errno::PERM) => false,
            Err(error) => return Err(error.into()),
        };
        state.root_fd = Some(fd);
        state.root_inode = Some(inode);
        state.root_owned = root_owned;
        self.insert_protected_inode(inode);
        Ok(true)
    }

    fn reconcile_locked(
        &self,
        state: &mut DiskState,
        by_provider: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    ) -> io::Result<()> {
        // Remove detached providers first so space inside the 1 MiB tmpfs is freed
        // before writing replacements.
        let removed_providers: Vec<String> = state
            .providers
            .keys()
            .filter(|name| !by_provider.contains_key(name.as_str()))
            .cloned()
            .collect();
        for provider_name in removed_providers {
            if let Some(provider_dir) = state.providers.remove(&provider_name) {
                let _ = rustix::fs::fchmod(&provider_dir.fd, DIR_UNLOCKED_MODE);
                for file_name in provider_dir.files.keys() {
                    let _ = rustix::fs::unlinkat(&provider_dir.fd, file_name, AtFlags::empty());
                }
                let _ = sweep_unexpected_entries(&provider_dir.fd, &HashMap::new());
                drop(provider_dir);
                if let Some(root_fd) = state.root_fd.as_ref() {
                    let _ = rustix::fs::unlinkat(root_fd, &provider_name, AtFlags::REMOVEDIR);
                }
            }
        }

        for (provider_name, desired_files) in by_provider {
            if !state.providers.contains_key(&provider_name) {
                let root_fd = state
                    .root_fd
                    .as_ref()
                    .ok_or_else(|| io::Error::other("provider root fd not initialized"))?;
                match rustix::fs::mkdirat(root_fd, &provider_name, DIR_UNLOCKED_MODE) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(error) => return Err(error.into()),
                }
                let dir_fd = rustix::fs::openat(
                    root_fd,
                    &provider_name,
                    OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )?;
                let inode = InodeId::from_stat(&rustix::fs::fstat(&dir_fd)?);
                self.insert_protected_inode(inode);
                rustix::fs::fchmod(&dir_fd, DIR_LOCKED_MODE)?;
                state.providers.insert(
                    provider_name.clone(),
                    ProviderDir {
                        fd: dir_fd,
                        inode,
                        files: HashMap::new(),
                    },
                );
            }

            let nonce = &mut state.nonce;
            let provider_dir = state
                .providers
                .get_mut(&provider_name)
                .ok_or_else(|| io::Error::other("missing provider directory state"))?;
            self.reconcile_provider_dir(provider_dir, desired_files, nonce)?;
        }

        Ok(())
    }

    fn reconcile_provider_dir(
        &self,
        provider_dir: &mut ProviderDir,
        desired_files: BTreeMap<String, Vec<u8>>,
        nonce: &mut u64,
    ) -> io::Result<()> {
        let removed_files: Vec<String> = provider_dir
            .files
            .keys()
            .filter(|name| !desired_files.contains_key(name.as_str()))
            .cloned()
            .collect();

        let mut to_write: Vec<(String, Vec<u8>)> = Vec::new();
        for (name, bytes) in desired_files {
            let unchanged = provider_dir.files.get(&name).is_some_and(|existing| {
                existing.content.as_ref() == bytes.as_slice()
                    && rustix::fs::statat(&provider_dir.fd, &name, AtFlags::SYMLINK_NOFOLLOW)
                        .is_ok_and(|stat| InodeId::from_stat(&stat) == existing.inode)
            });
            if !unchanged {
                to_write.push((name, bytes));
            }
        }

        if removed_files.is_empty() && to_write.is_empty() {
            return Ok(());
        }

        rustix::fs::fchmod(&provider_dir.fd, DIR_UNLOCKED_MODE)?;
        let update_result = (|| -> io::Result<()> {
            for (name, bytes) in to_write {
                *nonce = nonce.wrapping_add(1);
                let tmp_name = format!(".tmp.{nonce}");
                let tmp_fd = rustix::fs::openat(
                    &provider_dir.fd,
                    &tmp_name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_bits_truncate(0o600),
                )?;
                let mut file = File::from(tmp_fd);
                let write_result = (|| -> io::Result<InodeId> {
                    file.write_all(&bytes)?;
                    rustix::fs::fchmod(&file, FILE_MODE)?;
                    Ok(InodeId::from_stat(&rustix::fs::fstat(&file)?))
                })();
                let inode = match write_result {
                    Ok(inode) => inode,
                    Err(error) => {
                        drop(file);
                        let _ = rustix::fs::unlinkat(&provider_dir.fd, &tmp_name, AtFlags::empty());
                        return Err(error);
                    }
                };
                drop(file);
                // Register the inode before renameat makes it visible in the directory.
                self.insert_protected_inode(inode);
                if let Err(error) =
                    rustix::fs::renameat(&provider_dir.fd, &tmp_name, &provider_dir.fd, &name)
                {
                    let _ = rustix::fs::unlinkat(&provider_dir.fd, &tmp_name, AtFlags::empty());
                    return Err(error.into());
                }
                provider_dir.files.insert(
                    name,
                    FileEntry {
                        content: bytes.into_boxed_slice(),
                        inode,
                    },
                );
            }

            for name in removed_files {
                match rustix::fs::unlinkat(&provider_dir.fd, &name, AtFlags::empty()) {
                    Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                    Err(error) => return Err(error.into()),
                }
                provider_dir.files.remove(&name);
            }
            Ok(())
        })();

        let relock_result = rustix::fs::fchmod(&provider_dir.fd, DIR_LOCKED_MODE);
        update_result?;
        relock_result?;

        // Verify post-lock entries and sweep anything raced into the directory
        // during the microsecond unlock window.
        let unexpected = list_unexpected_entries(&provider_dir.fd, &provider_dir.files)?;
        if !unexpected.is_empty() {
            rustix::fs::fchmod(&provider_dir.fd, DIR_UNLOCKED_MODE)?;
            let sweep = sweep_entries(&provider_dir.fd, &unexpected);
            let _ = rustix::fs::fchmod(&provider_dir.fd, DIR_LOCKED_MODE);
            sweep?;
        }

        for (name, entry) in &provider_dir.files {
            let stat = rustix::fs::statat(&provider_dir.fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
            if InodeId::from_stat(&stat) != entry.inode {
                return Err(io::Error::other(
                    "provider file inode changed concurrently during publication",
                ));
            }
        }

        Ok(())
    }

    fn insert_protected_inode(&self, inode: InodeId) {
        self.inner
            .protected_inodes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(inode);
    }

    fn sync_protected_inodes(&self, state: &DiskState) {
        let next = state.collect_protected_inodes();
        *self
            .inner
            .protected_inodes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }

    fn is_protected_inode(&self, inode: InodeId) -> bool {
        self.inner
            .protected_inodes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&inode)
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

    /// Handle unprivileged `chmod*` and `setxattr*` notifications without
    /// returning `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
    pub(crate) fn handle_metadata_mutation(
        &self,
        listener: &NotificationListener,
        notification: Notification,
    ) -> io::Result<()> {
        let syscall = i64::from(notification.syscall);
        if syscall == SYS_SETXATTRAT {
            return listener.respond_errno(notification.id, libc::ENOSYS);
        }

        let outcome = match syscall {
            #[cfg(target_arch = "x86_64")]
            libc::SYS_chmod => self.emulate_chmod(
                listener,
                notification,
                TargetSpec::Path {
                    dirfd: libc::AT_FDCWD,
                    path_address: notification.args[0],
                    nofollow: false,
                    empty_path: false,
                },
                notification.args[1],
            ),
            libc::SYS_fchmod => self.emulate_chmod(
                listener,
                notification,
                TargetSpec::Fd(crate::linux::seccomp_notify::scalar_int(
                    notification.args[0],
                )),
                notification.args[1],
            ),
            libc::SYS_fchmodat => self.emulate_chmod(
                listener,
                notification,
                TargetSpec::Path {
                    dirfd: crate::linux::seccomp_notify::scalar_int(notification.args[0]),
                    path_address: notification.args[1],
                    nofollow: false,
                    empty_path: false,
                },
                notification.args[2],
            ),
            SYS_FCHMODAT2 => {
                let flags = crate::linux::seccomp_notify::scalar_int(notification.args[3]);
                let allowed = libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH;
                if flags & !allowed != 0 {
                    return listener.respond_errno(notification.id, libc::EINVAL);
                }
                self.emulate_chmod(
                    listener,
                    notification,
                    TargetSpec::Path {
                        dirfd: crate::linux::seccomp_notify::scalar_int(notification.args[0]),
                        path_address: notification.args[1],
                        nofollow: flags & libc::AT_SYMLINK_NOFOLLOW != 0,
                        empty_path: flags & libc::AT_EMPTY_PATH != 0,
                    },
                    notification.args[2],
                )
            }
            libc::SYS_setxattr | libc::SYS_lsetxattr => self.emulate_setxattr(
                listener,
                notification,
                TargetSpec::Path {
                    dirfd: libc::AT_FDCWD,
                    path_address: notification.args[0],
                    nofollow: syscall == libc::SYS_lsetxattr,
                    empty_path: false,
                },
                notification.args[1],
                notification.args[2],
                notification.args[3],
                notification.args[4],
            ),
            libc::SYS_fsetxattr => self.emulate_setxattr(
                listener,
                notification,
                TargetSpec::Fd(crate::linux::seccomp_notify::scalar_int(
                    notification.args[0],
                )),
                notification.args[1],
                notification.args[2],
                notification.args[3],
                notification.args[4],
            ),
            _ => return listener.respond_errno(notification.id, libc::ENOSYS),
        };

        match outcome {
            Ok(BrokerOutcome::Success) => listener.respond_value(notification.id, 0),
            Ok(BrokerOutcome::Errno(errno)) => listener.respond_errno(notification.id, errno),
            Ok(BrokerOutcome::Stale) => Ok(()),
            Err(error) => {
                let errno = error.raw_os_error().unwrap_or(libc::EIO);
                listener.respond_errno(notification.id, errno)
            }
        }
    }

    fn resolve_target(
        &self,
        tid: u32,
        spec: TargetSpec,
    ) -> Result<(OwnedFd, rustix::fs::Stat), i32> {
        let target_fd = match spec {
            TargetSpec::Fd(fd) => open_task_fd(tid, fd)?,
            TargetSpec::Path {
                dirfd,
                path_address,
                nofollow,
                empty_path,
            } => {
                let path = read_c_bytes(tid, path_address, MAX_PATH_BYTES)?;
                if path.is_empty() {
                    if empty_path {
                        open_task_fd(tid, dirfd)?
                    } else {
                        return Err(libc::ENOENT);
                    }
                } else {
                    let mut flags = OFlags::PATH | OFlags::CLOEXEC;
                    if nofollow {
                        flags |= OFlags::NOFOLLOW;
                    }
                    let os_path = OsStr::from_bytes(&path);
                    if path[0] == b'/' {
                        rustix::fs::open(os_path, flags, Mode::empty())
                            .map_err(rustix::io::Errno::raw_os_error)?
                    } else {
                        let base = open_task_base_dir(tid, dirfd)?;
                        rustix::fs::openat(&base, os_path, flags, Mode::empty())
                            .map_err(rustix::io::Errno::raw_os_error)?
                    }
                }
            }
        };

        let stat = rustix::fs::fstat(&target_fd).map_err(rustix::io::Errno::raw_os_error)?;
        if self.is_protected_inode(InodeId::from_stat(&stat)) {
            return Err(libc::EPERM);
        }
        if is_under_private_root(&target_fd) {
            return Err(libc::EACCES);
        }
        Ok((target_fd, stat))
    }

    fn emulate_chmod(
        &self,
        listener: &NotificationListener,
        notification: Notification,
        spec: TargetSpec,
        mode_arg: u64,
    ) -> io::Result<BrokerOutcome> {
        let nofollow = matches!(spec, TargetSpec::Path { nofollow: true, .. });
        let (target_fd, stat) = match self.resolve_target(notification.tid, spec) {
            Ok(resolved) => resolved,
            Err(errno) => return Ok(BrokerOutcome::Errno(errno)),
        };
        if nofollow && (stat.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            return Ok(BrokerOutcome::Errno(libc::EOPNOTSUPP));
        }
        if !validate_notification_alive(listener, notification.id)? {
            return Ok(BrokerOutcome::Stale);
        }
        let proc_path = format!("/proc/self/fd/{}", target_fd.as_raw_fd());
        let mode_bits = u32::try_from(mode_arg & 0o7777).unwrap_or(0);
        let mode = Mode::from_bits_truncate(mode_bits);
        match rustix::fs::chmod(proc_path, mode) {
            Ok(()) => Ok(BrokerOutcome::Success),
            Err(errno) => Ok(BrokerOutcome::Errno(errno.raw_os_error())),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emulate_setxattr(
        &self,
        listener: &NotificationListener,
        notification: Notification,
        spec: TargetSpec,
        name_address: u64,
        value_address: u64,
        size_arg: u64,
        flags_arg: u64,
    ) -> io::Result<BrokerOutcome> {
        let nofollow = matches!(spec, TargetSpec::Path { nofollow: true, .. });
        let (target_fd, stat) = match self.resolve_target(notification.tid, spec) {
            Ok(resolved) => resolved,
            Err(errno) => return Ok(BrokerOutcome::Errno(errno)),
        };
        let name_bytes = match read_c_bytes(notification.tid, name_address, MAX_XATTR_NAME_BYTES) {
            Ok(bytes) => bytes,
            Err(errno) => return Ok(BrokerOutcome::Errno(errno)),
        };
        if name_bytes.is_empty() {
            return Ok(BrokerOutcome::Errno(libc::ERANGE));
        }
        let size = usize::try_from(size_arg).unwrap_or(usize::MAX);
        if size > MAX_XATTR_VALUE_BYTES {
            return Ok(BrokerOutcome::Errno(libc::E2BIG));
        }
        let mut value = vec![0u8; size];
        if size > 0 && task_memory::read_exact(notification.tid, value_address, &mut value).is_err()
        {
            return Ok(BrokerOutcome::Errno(libc::EFAULT));
        }
        let raw_flags = crate::linux::seccomp_notify::scalar_int(flags_arg);
        let xattr_flags = match raw_flags {
            0 => XattrFlags::empty(),
            x if x == libc::XATTR_CREATE => XattrFlags::CREATE,
            x if x == libc::XATTR_REPLACE => XattrFlags::REPLACE,
            _ => return Ok(BrokerOutcome::Errno(libc::EINVAL)),
        };
        if nofollow && (stat.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            // An unprivileged process with CapDrop: ALL cannot set xattrs on a symlink.
            return Ok(BrokerOutcome::Errno(libc::EPERM));
        }
        if !validate_notification_alive(listener, notification.id)? {
            return Ok(BrokerOutcome::Stale);
        }
        let proc_path = format!("/proc/self/fd/{}", target_fd.as_raw_fd());
        match rustix::fs::setxattr(
            proc_path,
            OsStr::from_bytes(&name_bytes),
            &value,
            xattr_flags,
        ) {
            Ok(()) => Ok(BrokerOutcome::Success),
            Err(errno) => Ok(BrokerOutcome::Errno(errno.raw_os_error())),
        }
    }
}

enum TargetSpec {
    Fd(i32),
    Path {
        dirfd: i32,
        path_address: u64,
        nofollow: bool,
        empty_path: bool,
    },
}

enum BrokerOutcome {
    Success,
    Errno(i32),
    Stale,
}

fn validate_notification_alive(listener: &NotificationListener, id: u64) -> io::Result<bool> {
    match listener.validate_id(id) {
        Ok(()) => Ok(true),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(error) => Err(error),
    }
}

fn open_task_fd(tid: u32, fd: i32) -> Result<OwnedFd, i32> {
    if fd < 0 {
        return Err(libc::EBADF);
    }
    rustix::fs::open(
        format!("/proc/{tid}/fd/{fd}"),
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| {
        if errno == rustix::io::Errno::NOENT {
            libc::EBADF
        } else {
            errno.raw_os_error()
        }
    })
}

fn open_task_base_dir(tid: u32, dirfd: i32) -> Result<OwnedFd, i32> {
    if dirfd == libc::AT_FDCWD {
        return rustix::fs::open(
            format!("/proc/{tid}/cwd"),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix::io::Errno::raw_os_error);
    }
    if dirfd < 0 {
        return Err(libc::EBADF);
    }
    rustix::fs::open(
        format!("/proc/{tid}/fd/{dirfd}"),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| {
        if errno == rustix::io::Errno::NOENT {
            libc::EBADF
        } else {
            errno.raw_os_error()
        }
    })
}

fn is_under_private_root(fd: &OwnedFd) -> bool {
    let Ok(target) = rustix::fs::readlink(format!("/proc/self/fd/{}", fd.as_raw_fd()), Vec::new())
    else {
        return false;
    };
    let bytes = target.as_bytes();
    let prefix = PRIVATE_ROOT_PREFIX.as_bytes();
    bytes == prefix || (bytes.starts_with(prefix) && bytes.get(prefix.len()) == Some(&b'/'))
}

fn list_unexpected_entries(
    dir_fd: &OwnedFd,
    expected: &HashMap<String, FileEntry>,
) -> io::Result<Vec<(String, bool)>> {
    let dup = rustix::fs::openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let dir = Dir::new(dup)?;
    let mut unexpected = Vec::new();
    for entry in dir {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy();
        if name == "." || name == ".." {
            continue;
        }
        if !expected.contains_key(name.as_ref()) {
            let is_dir = rustix::fs::statat(dir_fd, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|stat| (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR);
            unexpected.push((name.into_owned(), is_dir));
        }
    }
    Ok(unexpected)
}

fn sweep_unexpected_entries(
    dir_fd: &OwnedFd,
    expected: &HashMap<String, FileEntry>,
) -> io::Result<()> {
    let unexpected = list_unexpected_entries(dir_fd, expected)?;
    sweep_entries(dir_fd, &unexpected)
}

fn sweep_entries(dir_fd: &OwnedFd, entries: &[(String, bool)]) -> io::Result<()> {
    for (name, is_dir) in entries {
        let flags = if *is_dir {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        match rustix::fs::unlinkat(dir_fd, name, flags) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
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
    // Reads are already allowed by the read-only /proc rule.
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

    fn disk_path(root: &Path, virtual_path: &str) -> PathBuf {
        let suffix = virtual_path.strip_prefix(PREFIX).unwrap();
        root.join(suffix)
    }

    #[test]
    fn comm_target_matches_only_own_thread_group() {
        let caller_tid = 200;
        let group = 100;
        for (path, expected) in [
            ("/proc/thread-self/comm", Some(caller_tid)),
            ("/proc/self/comm", Some(group)),
            ("/proc/100/comm", Some(group)),
            ("/proc/self/task/200/comm", Some(200)),
            ("/proc/self/task/201/comm", Some(201)),
            ("/proc/100/task/200/comm", Some(200)),
            ("/proc/999/comm", None),
            ("/proc/999/task/200/comm", None),
            ("/proc/self/mem", None),
            ("/proc/self/task/200/mem", None),
            ("/proc/self/task/not-a-tid/comm", None),
        ] {
            assert_eq!(comm_target(path, caller_tid, group), expected, "{path}");
        }
    }

    #[test]
    fn paths_cannot_escape_the_managed_tree() {
        let valid = CONFIG;
        assert!(ProviderFiles::validate(&HashMap::from([(valid.into(), "ok".into())])).is_ok());
        for path in [
            "/etc/passwd",
            "/run/openshell/providers/acme/../passwd",
            "/run/openshell/providers/acme/sub/file",
            "/run/openshell/providers/../client.toml",
            "/run/openshell/providers/only-one",
        ] {
            assert!(
                ProviderFiles::validate(&HashMap::from([(path.into(), "ok".into())])).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn disk_files_publish_preserve_unchanged_inodes_update_and_detach() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("providers");
        std::fs::create_dir(&root).unwrap();
        let provider_files = ProviderFiles::at_root(root.clone());
        provider_files.initialize_if_present().unwrap();

        provider_files
            .replace(files(&[(CONFIG, "version = 1\n"), (KEY, "key-1")]))
            .unwrap();

        let config_path = disk_path(&root, CONFIG);
        let key_path = disk_path(&root, KEY);
        let token_path = disk_path(&root, TOKEN);

        // Mode is 0400 on files and 0500 on directories.
        let config_meta = std::fs::metadata(&config_path).unwrap();
        assert_eq!(config_meta.mode() & 0o7777, 0o400);
        assert_eq!(
            std::fs::metadata(config_path.parent().unwrap())
                .unwrap()
                .mode()
                & 0o7777,
            0o500
        );
        assert_eq!(std::fs::metadata(&root).unwrap().mode() & 0o7777, 0o500);

        // Hold an open fd across an update; it keeps reading the old unlinked inode.
        let mut held = File::open(&config_path).unwrap();
        let old_config_ino = config_meta.ino();
        let old_key_ino = std::fs::metadata(&key_path).unwrap().ino();

        provider_files
            .replace(files(&[
                (CONFIG, "version = 2\n"),
                (KEY, "key-1"),
                (TOKEN, "token"),
            ]))
            .unwrap();

        let mut held_content = String::new();
        held.read_to_string(&mut held_content).unwrap();
        assert_eq!(held_content, "version = 1\n");

        assert_eq!(
            std::fs::read_to_string(&config_path).unwrap(),
            "version = 2\n"
        );
        assert_ne!(
            std::fs::metadata(&config_path).unwrap().ino(),
            old_config_ino
        );
        // Unchanged file keeps its inode.
        assert_eq!(std::fs::metadata(&key_path).unwrap().ino(), old_key_ino);
        assert_eq!(std::fs::read_to_string(&token_path).unwrap(), "token");

        // Detach acme: files and empty provider dir are removed.
        provider_files.replace(files(&[(TOKEN, "token")])).unwrap();
        assert!(!config_path.exists());
        assert!(!key_path.exists());
        assert!(!config_path.parent().unwrap().exists());
        assert_eq!(std::fs::read_to_string(&token_path).unwrap(), "token");

        // Detach all: root stays present and locked at 0500.
        provider_files.replace(HashMap::new()).unwrap();
        assert!(!token_path.exists());
        assert_eq!(std::fs::metadata(&root).unwrap().mode() & 0o7777, 0o500);

        // Unlock so tempfile::TempDir cleanup can remove the directory.
        rustix::fs::chmod(&root, DIR_UNLOCKED_MODE).unwrap();
    }

    #[test]
    fn failed_replace_leaves_existing_files_untouched() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("providers");
        std::fs::create_dir(&root).unwrap();
        let provider_files = ProviderFiles::at_root(root.clone());
        provider_files
            .replace(files(&[(CONFIG, "version = 1\n")]))
            .unwrap();

        let err = provider_files
            .replace(files(&[("/run/openshell/providers/a/../b", "x")]))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            std::fs::read_to_string(disk_path(&root, CONFIG)).unwrap(),
            "version = 1\n"
        );

        provider_files.replace(HashMap::new()).unwrap();
        rustix::fs::chmod(&root, DIR_UNLOCKED_MODE).unwrap();
    }
}
