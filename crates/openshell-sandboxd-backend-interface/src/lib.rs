// SPDX-License-Identifier: Apache-2.0

//! Runtime-neutral backend contract for `openshell-sandboxd` and
//! `openshell-sandboxd-scheduler`.
//!
//! `openshell-sandboxd` owns host orchestration (reservations, capacity, OCI image
//! caching, TAP devices and the nftables fence, durable inventory/journaling,
//! and the control API). Everything specific to a sandbox runtime (Firecracker,
//! Cloud Hypervisor, gVisor, etc.) implements [`NodeBackend`] on the node side
//! and [`FenceEvidenceValidator`] on the scheduler side.

pub mod evidence;
pub mod process;

use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};

use futures::future::BoxFuture;
use openshell_sandboxd_common::fence::NetworkFenceEvidence;
use openshell_sandboxd_common::network::GuestLink;
use serde::{Deserialize, Serialize};

pub use crate::evidence::{
    EvidenceError, EvidenceRegistry, FenceEvidenceValidator, ValidatedFenceEvidence,
};
pub use crate::process::{Discovery, InstanceProcess, LaunchCoordinates, is_alive, now_ms};

/// Capability identifiers a runtime backend may advertise.
pub mod capability {
    /// Stop asks the guest to stop its workload and flush storage over a
    /// host-initiated control channel before termination.
    pub const GRACEFUL_FLUSH_STOP: &str = "graceful-flush-stop";
    /// The host-to-guest control channel is vsock, initiated by the host only.
    pub const HOST_VSOCK_CONTROL: &str = "host-initiated-vsock-control";
    /// Running instances outlive `openshell-sandboxd` and are adopted by PID and start time.
    pub const PROCESS_ADOPTION: &str = "process-adoption";
    /// Each instance process runs chrooted as a dedicated user in its own cgroup.
    pub const PROCESS_JAIL: &str = "process-jail";
    /// Exactly one guest NIC, backed by one host TAP device.
    pub const SINGLE_TAP_NIC: &str = "single-tap-nic";
    /// Writable disk caching honors guest flushes with host fsync.
    pub const FLUSHING_WRITABLE_DISK: &str = "flushing-writable-disk";
}

/// Which runtime backend and profile launched an instance.
///
/// Persisted with every instance record; recovery acts only on instances whose
/// binding the running backend admits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendBinding {
    pub name: String,
    /// Adapter-specific confinement/process profile (for example `"direct"` or
    /// `"jailer"`).
    #[serde(default)]
    pub profile: String,
}

impl BackendBinding {
    /// Whether a backend bound as `self` may adopt, signal, boot, or stop an
    /// instance recorded with `recorded`.
    #[must_use]
    pub fn admits(&self, recorded: &Self) -> bool {
        self.name == recorded.name
            && (recorded.profile.is_empty() || recorded.profile == self.profile)
    }
}

impl fmt::Display for BackendBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.profile.is_empty() {
            write!(formatter, "{} (profile not recorded)", self.name)
        } else {
            write!(formatter, "{}/{}", self.name, self.profile)
        }
    }
}

/// What kind of prepared storage media a backend expects from `openshell-sandboxd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadKind {
    /// VM backends (Firecracker, Cloud Hypervisor): kernel + ext4 disks + config drive.
    VmDisks,
    /// Container/sandbox backends (gVisor): OCI rootfs bundle + config directory.
    OciBundle,
}

/// Identity, capabilities, and evidence schema of a runtime backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendDescription {
    pub binding: BackendBinding,
    /// The underlying runtime's own version string.
    pub version: String,
    /// Sorted [`capability`] identifiers.
    pub capabilities: Vec<String>,
    /// Fence evidence schema this backend emits and validates.
    pub fence_evidence_schema: String,
    /// Storage layout `openshell-sandboxd` prepares for this backend.
    pub workload_kind: WorkloadKind,
}

/// Host user and group a runtime process executes as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIdentity {
    pub uid: u32,
    pub gid: u32,
}

/// Prepared workload storage passed to [`NodeBackend::start`].
#[derive(Clone, Debug)]
pub enum WorkloadMedia {
    /// Disks prepared for VM backends.
    VmDisks {
        kernel: PathBuf,
        /// Read-only guest runtime (`openshell-sandboxd-vm-init` and `openshell-sandbox`).
        runtime_disk: PathBuf,
        /// Read-only OCI image disk.
        image_disk: PathBuf,
        /// Sandbox's private writable disk.
        data_disk: PathBuf,
        /// Read-only boot bundle drive.
        config_drive: PathBuf,
        /// Operator-configured kernel arguments; the backend adds its own.
        extra_boot_args: String,
    },
    /// Prepared OCI bundle for container-style backends such as gVisor.
    OciBundle {
        bundle_dir: PathBuf,
        rootfs_dir: PathBuf,
        config_dir: PathBuf,
    },
}

/// Runtime-neutral inputs for launching one sandbox instance.
#[derive(Clone, Debug)]
pub struct InstanceLaunch {
    pub instance_id: String,
    /// Host identity the runtime process runs as; see [`NodeBackend::host_identity`].
    pub host: HostIdentity,
    /// Node-private directory of this instance.
    pub instance_dir: PathBuf,
    pub media: WorkloadMedia,
    pub link: Option<GuestLink>,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub cpu_millis: u32,
}

/// How a stop ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopOutcome {
    /// The guest stopped its workload, flushed storage, and exited cleanly.
    Flushed,
    /// The runtime was terminated without a confirmed flush.
    Forced(String),
    /// The instance was not running.
    NotRunning,
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("start instance: {0}")]
    Start(String),
    #[error("instance files: {0}")]
    Files(#[from] std::io::Error),
    #[error("unsupported workload media: {0}")]
    UnsupportedMedia(&'static str),
    #[error("encode fence evidence: {0}")]
    Evidence(String),
}

/// Pluggable node-side runtime backend (Firecracker, Cloud Hypervisor, gVisor, etc.).
/// Host paths where an instance's runtime writes its own telemetry.
///
/// `metrics` is a named pipe carrying one JSON object per line; `log` is a
/// small text file holding the runtime's warning and error lines. Both are
/// written by the (possibly compromised) runtime process, so readers treat
/// their contents as untrusted and bound what they keep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeTelemetry {
    pub metrics: PathBuf,
    pub log: PathBuf,
}

pub trait NodeBackend: Send + Sync {
    fn describe(&self) -> &BackendDescription;

    /// Host IDs the node allocates one per sandbox, each used as both the UID
    /// and GID of that sandbox's runtime process; `None` when every instance
    /// shares one host identity.
    fn host_id_range(&self) -> Option<Range<u32>>;

    /// Host identity an instance runs as and that owns its TAP device.
    fn host_identity(&self, host_id: Option<u32>) -> HostIdentity;

    /// Wrap `openshell-sandboxd`'s verified [`NetworkFenceEvidence`] into this
    /// backend's canonical JSON evidence schema.
    fn build_fence_evidence(&self, network: &NetworkFenceEvidence)
    -> Result<Vec<u8>, BackendError>;

    /// Start the instance. Blocking; called off the async runtime.
    fn start(&self, launch: &InstanceLaunch) -> Result<InstanceProcess, BackendError>;

    /// Find the live process of a journaled launch of `instance_id` whose PID
    /// was never recorded. Must match only exact launch coordinates for this
    /// backend and report multiple matches as ambiguous.
    fn discover(&self, instance_id: &str, instance_dir: &Path, host: HostIdentity) -> Discovery;

    /// Stop the instance gracefully over the backend's guest control transport,
    /// then guarantee termination.
    fn shutdown<'a>(
        &'a self,
        instance_id: &'a str,
        instance_dir: &'a Path,
        process: &'a InstanceProcess,
    ) -> BoxFuture<'a, StopOutcome>;

    /// Terminate the instance without asking the guest. Returns once it is gone.
    fn terminate<'a>(&'a self, process: &'a InstanceProcess) -> BoxFuture<'a, ()>;

    /// Remove files the backend keeps outside `instance_dir` (for example a
    /// jailer chroot).
    fn cleanup(&self, instance_id: &str);

    /// Where the runtime of `instance_id` writes its own telemetry, if this
    /// backend configures any.
    fn runtime_telemetry(
        &self,
        _instance_id: &str,
        _instance_dir: &Path,
    ) -> Option<RuntimeTelemetry> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bindings_admit_only_their_own_backend_and_profile() {
        let direct = BackendBinding {
            name: "firecracker".into(),
            profile: "direct".into(),
        };
        let jailer = BackendBinding {
            name: "firecracker".into(),
            profile: "jailer".into(),
        };
        let other = BackendBinding {
            name: "cloud-hypervisor".into(),
            profile: "direct".into(),
        };
        assert!(direct.admits(&direct));
        assert!(!direct.admits(&jailer));
        assert!(!direct.admits(&other));
    }
}
