// SPDX-License-Identifier: Apache-2.0

//! Durable node-local inventory.
//!
//! One JSON record per sandbox and per reservation under the state
//! directory, each replaced atomically (write, fsync, rename, fsync the
//! directory). After a restart `openshell-sandboxd` rebuilds its in-memory view
//! from these records and reconciles them with live processes, TAP devices,
//! and the fence before it accepts new work.

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use openshell_sandboxd_backend_interface::BackendBinding;
use openshell_sandboxd_common::network::GuestLink;
use serde::{Deserialize, Serialize};

/// Replace `path` with `bytes` atomically and durably.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("path has no parent directory"))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("record"),
        uuid::Uuid::new_v4().simple()
    ));
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&temporary, path)?;
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRecord {
    pub vcpus: u32,
    pub cpu_millis: u32,
    pub memory_mib: u64,
    pub disk_mib: u64,
}

impl ResourceRecord {
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            vcpus: self.vcpus.saturating_add(other.vcpus),
            cpu_millis: self.cpu_millis.saturating_add(other.cpu_millis),
            memory_mib: self.memory_mib.saturating_add(other.memory_mib),
            disk_mib: self.disk_mib.saturating_add(other.disk_mib),
        }
    }

    /// Whether `self` fits within `limit`.
    #[must_use]
    pub const fn fits(self, limit: Self) -> bool {
        self.vcpus <= limit.vcpus
            && self.cpu_millis <= limit.cpu_millis
            && self.memory_mib <= limit.memory_mib
            && self.disk_mib <= limit.disk_mib
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstancePhaseRecord {
    Prepared,
    /// Journaled before the runtime process is spawned: a restart that finds
    /// this phase discovers the process by its instance ID instead of losing it.
    Booting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub uid: u32,
    pub gid: u32,
    pub source: String,
}

/// One runtime instance generation of a sandbox on this node.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceRecord {
    pub instance_id: String,
    pub generation: String,
    pub reservation_id: String,
    pub phase: InstancePhaseRecord,
    pub link: GuestLink,
    pub image_reference: String,
    pub image_digest: String,
    pub identity: IdentityRecord,
    pub resources: ResourceRecord,
    /// Host ID this generation runs as (see [`SandboxRecord::host_id`]);
    /// `None` runs it as the backend's shared identity.
    #[serde(default)]
    pub host_id: Option<u32>,
    pub supervisor_endpoints: Vec<SocketAddr>,
    /// Canonical backend-schema fence evidence produced when the fence was
    /// installed.
    #[serde(default)]
    pub fence_evidence: Vec<u8>,
    #[serde(default)]
    pub pid: Option<i32>,
    /// `/proc/<pid>/stat` start time, guarding against PID reuse.
    #[serde(default)]
    pub pid_start_ticks: Option<u64>,
    #[serde(default)]
    pub started_at_ms: Option<i64>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub message: String,
    #[serde(default = "default_true")]
    pub fence_intact: bool,
    /// Runtime backend and profile that launch (or launched) this instance.
    pub backend: BackendBinding,
}

const fn default_true() -> bool {
    true
}

/// Everything this node holds for one sandbox.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SandboxRecord {
    pub sandbox_id: String,
    #[serde(default)]
    pub workspace: String,
    /// Private writable disk; retained across stop/start on this node.
    pub writable_disk: Option<PathBuf>,
    pub writable_disk_mib: u64,
    /// Host ID from the backend's range, held by this sandbox until the
    /// node deletes it.
    #[serde(default)]
    pub host_id: Option<u32>,
    pub instance: Option<InstanceRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReservationRecord {
    pub reservation_id: String,
    pub sandbox_id: String,
    pub generation: String,
    pub resources: ResourceRecord,
    pub expires_at_ms: i64,
    pub bound: bool,
    #[serde(default)]
    pub workspace: String,
}

/// File-backed inventory.
pub struct Inventory {
    sandboxes: PathBuf,
    reservations: PathBuf,
}

impl Inventory {
    pub fn open(state_dir: &Path) -> std::io::Result<Self> {
        let sandboxes = state_dir.join("inventory").join("sandboxes");
        let reservations = state_dir.join("inventory").join("reservations");
        std::fs::create_dir_all(&sandboxes)?;
        std::fs::create_dir_all(&reservations)?;
        Ok(Self {
            sandboxes,
            reservations,
        })
    }

    fn record_path(directory: &Path, id: &str) -> std::io::Result<PathBuf> {
        if !openshell_sandboxd_common::ids::is_valid_sandbox_id(id) {
            return Err(std::io::Error::other("invalid inventory record ID"));
        }
        Ok(directory.join(format!("{id}.json")))
    }

    fn load<T: serde::de::DeserializeOwned>(directory: &Path) -> std::io::Result<Vec<T>> {
        let mut records = Vec::new();
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            let bytes = std::fs::read(&path)?;
            match serde_json::from_slice(&bytes) {
                Ok(record) => records.push(record),
                Err(error) => {
                    // Never silently drop a record: an instance it describes may run.
                    return Err(std::io::Error::other(format!(
                        "inventory record {} is unreadable: {error}",
                        path.display()
                    )));
                }
            }
        }
        Ok(records)
    }

    pub fn load_sandboxes(&self) -> std::io::Result<Vec<SandboxRecord>> {
        Self::load(&self.sandboxes)
    }

    pub fn load_reservations(&self) -> std::io::Result<Vec<ReservationRecord>> {
        Self::load(&self.reservations)
    }

    pub fn put_sandbox(&self, record: &SandboxRecord) -> std::io::Result<()> {
        write_atomic(
            &Self::record_path(&self.sandboxes, &record.sandbox_id)?,
            &serde_json::to_vec_pretty(record).map_err(std::io::Error::other)?,
        )
    }

    pub fn remove_sandbox(&self, sandbox_id: &str) -> std::io::Result<()> {
        remove_durably(&Self::record_path(&self.sandboxes, sandbox_id)?)
    }

    pub fn put_reservation(&self, record: &ReservationRecord) -> std::io::Result<()> {
        write_atomic(
            &Self::record_path(&self.reservations, &record.reservation_id)?,
            &serde_json::to_vec_pretty(record).map_err(std::io::Error::other)?,
        )
    }

    pub fn remove_reservation(&self, reservation_id: &str) -> std::io::Result<()> {
        remove_durably(&Self::record_path(&self.reservations, reservation_id)?)
    }
}

fn remove_durably(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_survive_reopen_and_removal_is_idempotent() {
        let directory = tempfile::tempdir().unwrap();
        let inventory = Inventory::open(directory.path()).unwrap();
        inventory
            .put_reservation(&ReservationRecord {
                reservation_id: "sandbox-a.gen-1".into(),
                sandbox_id: "sandbox-a".into(),
                generation: "gen-1".into(),
                resources: ResourceRecord {
                    vcpus: 1,
                    cpu_millis: 1000,
                    memory_mib: 512,
                    disk_mib: 1024,
                },
                expires_at_ms: 1,
                bound: false,
                workspace: "default".into(),
            })
            .unwrap();
        let reopened = Inventory::open(directory.path()).unwrap();
        let reservations = reopened.load_reservations().unwrap();
        assert_eq!(reservations.len(), 1);
        assert_eq!(reservations[0].resources.memory_mib, 512);
        reopened.remove_reservation("sandbox-a.gen-1").unwrap();
        reopened.remove_reservation("sandbox-a.gen-1").unwrap();
        assert!(reopened.load_reservations().unwrap().is_empty());
        assert!(reopened.remove_reservation("../escape").is_err());
    }

    #[test]
    fn instance_records_round_trip_backend_bindings() {
        let record = InstanceRecord {
            instance_id: "0123456789".into(),
            generation: "gen-1".into(),
            reservation_id: "sandbox-a.gen-1".into(),
            phase: InstancePhaseRecord::Running,
            link: openshell_sandboxd_common::network::GuestPool::parse("10.239.0.0/28")
                .unwrap()
                .link(0, "0123456789")
                .unwrap(),
            image_reference: "alpine:3.20".into(),
            image_digest: "sha256:a".into(),
            identity: IdentityRecord {
                uid: 1000,
                gid: 1000,
                source: "node-image:default".into(),
            },
            resources: ResourceRecord {
                vcpus: 1,
                cpu_millis: 1000,
                memory_mib: 512,
                disk_mib: 1024,
            },
            host_id: None,
            supervisor_endpoints: vec!["10.96.100.10:7443".parse().unwrap()],
            fence_evidence: Vec::new(),
            pid: Some(42),
            pid_start_ticks: Some(7),
            started_at_ms: None,
            exit_code: None,
            message: String::new(),
            fence_intact: true,
            backend: BackendBinding {
                name: "firecracker".into(),
                profile: "jailer".into(),
            },
        };
        let reread: InstanceRecord =
            serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();
        assert_eq!(reread.backend, record.backend);
    }

    #[test]
    fn unreadable_records_stop_the_load() {
        let directory = tempfile::tempdir().unwrap();
        let inventory = Inventory::open(directory.path()).unwrap();
        std::fs::write(
            directory.path().join("inventory/sandboxes/broken.json"),
            b"{not json",
        )
        .unwrap();
        assert!(inventory.load_sandboxes().is_err());
    }
}
