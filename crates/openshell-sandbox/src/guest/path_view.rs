// SPDX-License-Identifier: Apache-2.0

//! Confined lookups inside the separate workload root using `openat2(RESOLVE_IN_ROOT)`.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};

fn open_in_root(root: &Path, guest_path: &Path, flags: OFlags) -> io::Result<OwnedFd> {
    // IN_ROOT treats absolute paths and absolute symlink targets as relative to root.
    let path = if guest_path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        guest_path
    };
    Ok(openat2(
        File::open(root)?,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::IN_ROOT,
    )?)
}

/// Resolve a workload path to its pinned `O_PATH` descriptor and `(st_dev, st_ino)` confined to `root`.
pub fn open_stat_in_root(root: &Path, guest_path: &Path) -> io::Result<(OwnedFd, u64, u64)> {
    let fd = open_in_root(root, guest_path, OFlags::PATH)?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    let (dev, ino) = (meta.dev(), meta.ino());
    Ok((file.into(), dev, ino))
}

/// Read a bounded file inside `root` confined with `RESOLVE_IN_ROOT`.
///
/// Fails with `InvalidData` if the file contains more than `max_bytes` bytes.
pub fn read_to_string_in_root(
    root: &Path,
    guest_path: &Path,
    max_bytes: usize,
) -> io::Result<String> {
    use std::io::Read as _;
    let fd = open_in_root(root, guest_path, OFlags::RDONLY)?;
    let file = File::from(fd);
    let mut out = String::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_string(&mut out)?;
    if out.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds {max_bytes}-byte limit"),
        ));
    }
    Ok(out)
}

/// Check whether `guest_path` is an executable regular file inside `root`.
pub fn is_executable_in_root(root: &Path, guest_path: &Path) -> bool {
    let Ok(fd) = open_in_root(root, guest_path, OFlags::PATH) else {
        return false;
    };
    let file = File::from(fd);
    let Ok(meta) = file.metadata() else {
        return false;
    };
    meta.is_file() && (meta.mode() & 0o111) != 0
}

/// Failure when resolving a `filesystem_policy` path inside `root`.
#[derive(Debug)]
pub enum PolicyPathError {
    /// A symlink was encountered beneath a directory the workload can modify.
    UnsafeSymlink,
    /// Underlying OS error (e.g., `NotFound`, `PermissionDenied`, `ELOOP`).
    Io(io::Error),
}

impl From<io::Error> for PolicyPathError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rustix::io::Errno> for PolicyPathError {
    fn from(errno: rustix::io::Errno) -> Self {
        Self::Io(io::Error::from(errno))
    }
}

fn pending_components(path: &Path) -> VecDeque<OsString> {
    let mut out = VecDeque::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push_back(part.to_os_string()),
            Component::ParentDir => out.push_back(OsString::from("..")),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    out
}

/// Guest root can modify any non-root-owned directory and anything beneath a
/// read-write policy path; the BPF LSM denies writes everywhere else.
fn dir_writable_by_workload(
    fd: &OwnedFd,
    current_guest_path: &Path,
    rw_prefixes: &[PathBuf],
) -> Result<bool, PolicyPathError> {
    let stat = rustix::fs::fstat(fd)?;
    Ok(stat.st_uid != 0
        || rw_prefixes
            .iter()
            .any(|prefix| current_guest_path.starts_with(prefix)))
}

/// Resolve a `filesystem_policy` path confined to `root`, returning its pinned
/// `O_PATH` descriptor, `(st_dev, st_ino)`, and symlink-free guest path.
///
/// Follows symlinks only beneath directories the workload cannot modify
/// (preserving immutable image aliases like `/bin -> usr/bin`) while rejecting
/// any symlink beneath a workload-modifiable directory with
/// [`PolicyPathError::UnsafeSymlink`].
pub fn open_policy_path_in_root(
    root: &Path,
    guest_path: &Path,
    rw_prefixes: &[PathBuf],
) -> Result<(OwnedFd, u64, u64, PathBuf), PolicyPathError> {
    use rustix::fs::{FileType, fstat, open, openat, readlinkat};

    if !guest_path.is_absolute() {
        return Err(PolicyPathError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "filesystem policy paths must be absolute",
        )));
    }
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root_flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::DIRECTORY;
    let root_fd = open(root, root_flags, Mode::empty())?;
    let mut directory = open(root, root_flags, Mode::empty())?;
    let mut current_guest = PathBuf::from("/");
    let mut mutable_ancestor = dir_writable_by_workload(&directory, &current_guest, rw_prefixes)?;
    let mut parents = Vec::new();
    let mut pending = pending_components(guest_path);
    let mut symlinks = 0_u32;

    while let Some(component) = pending.pop_front() {
        // Resolve '..' only after visiting the preceding directory. Never walk
        // through its physical parent, which could be outside this root.
        if component == ".." {
            if let Some(parent) = parents.pop() {
                directory = parent;
                current_guest.pop();
            }
            continue;
        }
        let fd = openat(&directory, &component, flags, Mode::empty())?;
        let stat = fstat(&fd)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Symlink => {
                if mutable_ancestor {
                    return Err(PolicyPathError::UnsafeSymlink);
                }
                symlinks += 1;
                if symlinks > 40 {
                    return Err(rustix::io::Errno::LOOP.into());
                }
                let target = PathBuf::from(OsString::from_vec(
                    readlinkat(&fd, "", Vec::new())?.into_bytes(),
                ));
                if target.is_absolute() {
                    directory = openat(&root_fd, ".", flags | OFlags::DIRECTORY, Mode::empty())?;
                    parents.clear();
                    current_guest = PathBuf::from("/");
                    mutable_ancestor |=
                        dir_writable_by_workload(&directory, &current_guest, rw_prefixes)?;
                }
                let mut target_components = pending_components(&target);
                target_components.append(&mut pending);
                pending = target_components;
            }
            FileType::Directory => {
                current_guest.push(&component);
                mutable_ancestor |= dir_writable_by_workload(&fd, &current_guest, rw_prefixes)?;
                parents.push(directory);
                directory = fd;
            }
            _ if pending.is_empty() => {
                current_guest.push(&component);
                directory = fd;
            }
            _ => return Err(rustix::io::Errno::NOTDIR.into()),
        }
    }

    // Linux is authoritative for trailing slashes, magic links and races.
    let (fd, dev, ino) = open_stat_in_root(root, guest_path)?;
    let walked = fstat(&directory)?;
    if (walked.st_dev, walked.st_ino) != (dev, ino) {
        return Err(PolicyPathError::UnsafeSymlink);
    }
    Ok((fd, dev, ino, current_guest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_policy_path_in_root_rejects_mutable_symlinks_and_allows_immutable_aliases() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("usr/bin")).unwrap();
        std::os::unix::fs::symlink("usr/bin", root.path().join("bin")).unwrap();
        let sandbox_dir = root.path().join("sandbox");
        std::fs::create_dir_all(&sandbox_dir).unwrap();
        std::os::unix::fs::symlink("/usr/bin", sandbox_dir.join("leaf")).unwrap();
        std::os::unix::fs::symlink("/usr", sandbox_dir.join("parent")).unwrap();
        let rw = vec![PathBuf::from("/sandbox")];
        let root_owned = nix::unistd::geteuid().is_root();

        if root_owned {
            let (_, _, _, resolved) = open_policy_path_in_root(root.path(), Path::new("/bin"), &rw)
                .expect("root-owned /bin alias should resolve");
            assert_eq!(resolved, Path::new("/usr/bin"));
            std::fs::create_dir(root.path().join("data")).unwrap();
            std::fs::create_dir(root.path().join("usr/data")).unwrap();
            std::os::unix::fs::symlink("../data", root.path().join("usr/alias")).unwrap();
            let (_, _, _, target) =
                open_policy_path_in_root(root.path(), Path::new("/usr/alias"), &rw).unwrap();
            assert_eq!(target, Path::new("/data"));
            std::os::unix::fs::symlink("missing/..", root.path().join("workspace")).unwrap();
            assert!(open_policy_path_in_root(root.path(), Path::new("/workspace"), &rw).is_err());
        }
        for path in ["/sandbox/leaf", "/sandbox/parent/leaf"] {
            let err = open_policy_path_in_root(root.path(), Path::new(path), &rw).unwrap_err();
            assert!(matches!(err, PolicyPathError::UnsafeSymlink), "{path}");
        }
    }
}
