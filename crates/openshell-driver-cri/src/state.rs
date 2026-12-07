// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Driver-owned host directories that replace Docker volumes.
//!
//! Each sandbox gets `<state_dir>/<sandbox_label>/<sandbox_id>`, created 0700
//! and owned by root. Its subdirectories are bind-mounted into the two pods;
//! `driver/` is never mounted.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use tonic::Status;

/// A numeric owner for a directory or file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// The host paths of one sandbox's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPaths {
    root: PathBuf,
}

impl SandboxPaths {
    /// Paths for `sandbox_id` under `state_dir/namespace`.
    pub fn new(state_dir: &Path, namespace: &str, sandbox_id: &str) -> Result<Self, Status> {
        if !is_safe_id(sandbox_id) {
            return Err(Status::invalid_argument(format!(
                "sandbox id '{sandbox_id}' cannot name a state directory"
            )));
        }
        Ok(Self {
            root: namespace_dir(state_dir, namespace).join(sandbox_id),
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Driver-private records. Never mounted.
    #[must_use]
    pub fn driver(&self) -> PathBuf {
        self.root.join("driver")
    }

    /// Shared channel: workload read-write, supervisor read-only.
    #[must_use]
    pub fn channel(&self) -> PathBuf {
        self.root.join("channel")
    }

    /// Workload-owned bootstrap material inside the channel.
    #[must_use]
    pub fn channel_sandbox(&self) -> PathBuf {
        self.channel().join("sandbox")
    }

    /// Supervisor-owned socket directory: supervisor read-write, workload
    /// read-only.
    #[must_use]
    pub fn control(&self) -> PathBuf {
        self.root.join("control")
    }

    /// Supervisor-only credentials. Never mounted into the workload.
    #[must_use]
    pub fn supervisor(&self) -> PathBuf {
        self.root.join("supervisor")
    }

    /// Writable `/run` for the read-only supervisor root filesystem.
    #[must_use]
    pub fn supervisor_run(&self) -> PathBuf {
        self.root.join("supervisor-run")
    }

    /// Writable `/tmp` for the supervisor.
    #[must_use]
    pub fn supervisor_tmp(&self) -> PathBuf {
        self.root.join("supervisor-tmp")
    }

    /// Writable `/var/log` for the supervisor.
    #[must_use]
    pub fn supervisor_log(&self) -> PathBuf {
        self.root.join("supervisor-log")
    }

    /// Workload-owned directory for the public supervisor CA.
    #[must_use]
    pub fn workload_ca(&self) -> PathBuf {
        self.root.join("workload-ca")
    }

    /// The default `/sandbox` workspace, retained across stop and start.
    #[must_use]
    pub fn workspace(&self) -> PathBuf {
        self.root.join("workspace")
    }

    /// CRI container log directory.
    #[must_use]
    pub fn logs(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// The supervisor readiness socket as seen from the host.
    #[must_use]
    pub fn supervisor_health_socket(&self) -> PathBuf {
        self.supervisor_run().join("openshell/health.sock")
    }

    /// Create the directory tree, replacing any leftover from a failed
    /// attempt. Requires root to set ownership.
    pub fn create(&self, workload: Owner, supervisor: Owner) -> Result<(), Status> {
        remove_tree(&self.root)?;
        let parent = self
            .root
            .parent()
            .ok_or_else(|| Status::internal("state directory has no parent"))?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|error| io_status("create state directory", parent, &error))?;
        make_dir(&self.root, 0o700, None)?;
        for (path, mode, owner) in [
            (self.driver(), 0o700, None),
            (self.channel(), 0o755, None),
            (self.channel_sandbox(), 0o711, Some(workload)),
            // Mount point for the control directory inside the channel.
            (self.channel().join("control"), 0o755, None),
            (self.control(), 0o755, None),
            (self.control().join("supervisor"), 0o711, Some(supervisor)),
            (self.supervisor(), 0o700, Some(supervisor)),
            (self.supervisor_run(), 0o700, Some(supervisor)),
            (self.supervisor_tmp(), 0o1777, None),
            (self.supervisor_log(), 0o700, Some(supervisor)),
            (self.workload_ca(), 0o755, Some(workload)),
            (self.workspace(), 0o700, Some(workload)),
            (self.logs(), 0o700, None),
        ] {
            make_dir(&path, mode, owner)?;
        }
        Ok(())
    }

    /// Remove the whole tree. A missing tree is removed.
    pub fn remove(&self) -> Result<(), Status> {
        remove_tree(&self.root)
    }

    #[must_use]
    pub fn exists(&self) -> bool {
        self.root.is_dir()
    }
}

/// `state_dir/namespace`.
#[must_use]
pub fn namespace_dir(state_dir: &Path, namespace: &str) -> PathBuf {
    state_dir.join(namespace)
}

/// The sandbox ids with a state directory under `state_dir/namespace`.
pub fn sandbox_ids(state_dir: &Path, namespace: &str) -> Result<Vec<String>, Status> {
    let dir = namespace_dir(state_dir, namespace);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_status("list state directory", &dir, &error)),
    };
    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| io_status("list state directory", &dir, &error))?;
        if let Some(name) = entry.file_name().to_str()
            && is_safe_id(name)
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
        {
            ids.push(name.to_string());
        }
    }
    ids.sort();
    Ok(ids)
}

/// Write `contents` to `path` atomically with `mode`, owned by `owner` (or
/// root when `None`).
pub fn write_file(
    path: &Path,
    contents: &[u8],
    mode: u32,
    owner: Option<Owner>,
) -> Result<(), Status> {
    let parent = path
        .parent()
        .ok_or_else(|| Status::internal("state file has no parent"))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Status::internal("state file has no name"))?;
    let temporary = parent.join(format!(".{name}.tmp"));
    let _ = fs::remove_file(&temporary);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|error| io_status("create state file", &temporary, &error))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .map_err(|error| io_status("write state file", &temporary, &error))?;
    drop(file);
    if let Some(owner) = owner {
        chown(&temporary, owner)?;
    }
    fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))
        .map_err(|error| io_status("restrict state file", &temporary, &error))?;
    fs::rename(&temporary, path).map_err(|error| io_status("replace state file", path, &error))
}

/// Read a driver-private file.
pub fn read_file(path: &Path) -> Result<Vec<u8>, Status> {
    fs::read(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Status::failed_precondition(format!("sandbox state file {} is missing", path.display()))
        } else {
            io_status("read state file", path, &error)
        }
    })
}

fn make_dir(path: &Path, mode: u32, owner: Option<Owner>) -> Result<(), Status> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|error| io_status("create state directory", path, &error))?;
    if let Some(owner) = owner {
        chown(path, owner)?;
    }
    // Apply the mode after the umask and after chown, which clears setid bits.
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|error| io_status("set state directory mode", path, &error))
}

fn chown(path: &Path, owner: Owner) -> Result<(), Status> {
    nix::unistd::chown(
        path,
        Some(nix::unistd::Uid::from_raw(owner.uid)),
        Some(nix::unistd::Gid::from_raw(owner.gid)),
    )
    .map_err(|error| {
        Status::internal(format!(
            "set owner {}:{} on {}: {error}; the CRI driver must run as root",
            owner.uid,
            owner.gid,
            path.display()
        ))
    })
}

fn remove_tree(path: &Path) -> Result<(), Status> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_status("remove state directory", path, &error)),
    }
}

fn io_status(operation: &str, path: &Path, error: &std::io::Error) -> Status {
    Status::internal(format!("{operation} {}: {error}", path.display()))
}

/// Ids are used as one path component.
fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current_owner() -> Owner {
        Owner {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn ids_must_be_a_single_safe_component() {
        let dir = tempfile::tempdir().unwrap();
        for id in ["", ".", "..", "a/b", "../x", "a b"] {
            assert!(
                SandboxPaths::new(dir.path(), "default", id).is_err(),
                "{id:?}"
            );
        }
        let paths = SandboxPaths::new(dir.path(), "default", "sb-1").unwrap();
        assert_eq!(paths.root(), dir.path().join("default/sb-1"));
    }

    #[test]
    fn layout_has_private_root_and_scoped_owners() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SandboxPaths::new(dir.path(), "default", "sb-1").unwrap();
        let owner = current_owner();
        // A leftover from an earlier attempt is replaced.
        fs::create_dir_all(paths.root().join("stale")).unwrap();
        paths.create(owner, owner).unwrap();
        assert!(!paths.root().join("stale").exists());
        assert_eq!(mode(paths.root()), 0o700);
        assert_eq!(mode(&paths.driver()), 0o700);
        assert_eq!(mode(&paths.channel_sandbox()), 0o711);
        assert_eq!(mode(&paths.supervisor()), 0o700);
        assert_eq!(mode(&paths.supervisor_tmp()), 0o1777);
        assert!(paths.channel().join("control").is_dir());
        paths.remove().unwrap();
        assert!(!paths.exists());
    }

    #[test]
    fn secrets_are_written_atomically_with_their_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.json");
        write_file(&path, b"one", 0o400, Some(current_owner())).unwrap();
        assert_eq!(mode(&path), 0o400);
        // Rotation replaces a read-only file.
        write_file(&path, b"two", 0o400, Some(current_owner())).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert!(!dir.path().join(".auth.json.tmp").exists());
        assert_eq!(
            read_file(&dir.path().join("missing")).unwrap_err().code(),
            tonic::Code::FailedPrecondition
        );
    }

    #[test]
    fn orphan_listing_reads_only_sandbox_directories() {
        let dir = tempfile::tempdir().unwrap();
        assert!(sandbox_ids(dir.path(), "default").unwrap().is_empty());
        let namespace = namespace_dir(dir.path(), "default");
        fs::create_dir_all(namespace.join("b")).unwrap();
        fs::create_dir_all(namespace.join("a")).unwrap();
        fs::write(namespace.join("file"), b"").unwrap();
        fs::create_dir_all(namespace.join("bad name")).unwrap();
        assert_eq!(sandbox_ids(dir.path(), "default").unwrap(), ["a", "b"]);
    }
}
