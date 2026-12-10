// SPDX-License-Identifier: Apache-2.0

//! The per-generation boot bundle and its read-only config drive encoding.
//!
//! For VM backends, `openshell-sandboxd` writes one bundle per sandbox generation
//! into a small raw file attached as a read-only block device. Guest init reads
//! the raw device once before any workload code runs, stages the boundary
//! configuration and TLS identity on a private tmpfs, and never mounts the
//! device. The bundle carries the sandbox-side half of the launch material
//! only; supervisor credentials never enter the guest.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// First bytes of a config drive.
pub const CONFIG_DRIVE_MAGIC: &[u8; 8] = b"OSNDBT01";
/// Largest bundle the guest accepts.
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;
/// Config drives are padded to a multiple of this size.
pub const CONFIG_DRIVE_ALIGNMENT: usize = 4096;
/// Guest path of the boundary configuration `openshell-sandbox` consumes.
pub const GUEST_BOUNDARY_CONFIG_PATH: &str = "/.openshell/state/bootstrap.json";
/// Guest path of the generation's TLS server certificate chain.
pub const GUEST_TLS_CERTIFICATE_PATH: &str = "/.openshell/state/sandbox.crt";
/// Guest path of the generation's TLS server private key.
pub const GUEST_TLS_PRIVATE_KEY_PATH: &str = "/.openshell/state/sandbox.key";
/// Runtime-private tmpfs of a privileged guest. The privileged runtime keeps
/// it out of the workload's mount namespace and its BPF LSM seal guards it
/// from guest root.
pub const PRIVILEGED_RUNTIME_DIR: &str = "/run/openshell";
/// Privileged-guest counterparts of the boundary configuration and TLS
/// identity paths above.
pub const PRIVILEGED_BOUNDARY_CONFIG_PATH: &str = "/run/openshell/bootstrap/bootstrap.json";
pub const PRIVILEGED_TLS_CERTIFICATE_PATH: &str = "/run/openshell/bootstrap/sandbox.crt";
pub const PRIVILEGED_TLS_PRIVATE_KEY_PATH: &str = "/run/openshell/bootstrap/sandbox.key";
/// Guest path of the static sandbox runtime binary.
pub const GUEST_SANDBOX_BINARY: &str = "/opt/openshell/bin/openshell-sandbox";
/// Memory-backed parent of the supervisor's interception CA material inside
/// the guest.
///
/// Must equal `openshell_sandbox_backend::SUPERVISOR_CA_RUNTIME_ROOT`;
/// the unprivileged sandbox runtime creates its `material` child there.
pub const GUEST_SUPERVISOR_CA_ROOT: &str = "/run/openshell-supervisor-ca";
/// vsock port the guest init accepts host shutdown requests on. Only the
/// host (CID 2) may connect; guests have no loopback vsock transport.
pub const GUEST_CONTROL_VSOCK_PORT: u32 = 1024;
/// Guest CID assigned to every VM; vsock CIDs are per-VM, so they need not be
/// unique across a node.
pub const GUEST_VSOCK_CID: u32 = 3;
/// Host shutdown request on the control channel.
pub const CONTROL_SHUTDOWN_REQUEST: &[u8] = b"shutdown\n";
/// Guest answer once every filesystem is flushed, just before power-off.
pub const CONTROL_FLUSHED_REPLY: &[u8] = b"flushed\n";
/// Seconds the guest init gives `openshell-sandbox` to stop its workload on
/// a shutdown request before killing every guest process.
pub const GUEST_STOP_GRACE_SECONDS: u64 = 5;

/// Guest sysfs file holding the MAC address of the VM's only NIC.
///
/// Bound as a runtime resource-claim file so the boundary configuration only
/// admits the NIC `openshell-sandboxd` created for this generation.
pub const GUEST_NIC_ADDRESS_PATH: &str = "/sys/class/net/eth0/address";

/// What the guest init runs once the root is prepared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestMode {
    /// Run `openshell-sandbox launch-capability-free` with the bundle's
    /// boundary configuration.
    Sandbox,
    /// Run `openshell-sandbox capability-probe-launch` and power off. Used to
    /// qualify a kernel, runtime, and image combination.
    CapabilityProbe,
}

/// Sandbox-side launch inputs for one instance generation.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootBundle {
    pub version: u32,
    pub mode: GuestMode,
    pub sandbox_id: String,
    pub generation: String,
    pub instance_id: String,
    pub hostname: String,
    /// Workload identity resolved by `openshell-sandboxd` from the immutable image.
    pub uid: u32,
    pub gid: u32,
    /// Directory created for and owned by the workload identity.
    pub workdir: String,
    /// `openshell-sandbox` log level.
    pub log_level: String,
    /// JSON-encoded `openshell_sandbox_backend::boundary_protocol::BoundaryConfig`.
    pub boundary_config: String,
    pub tls_certificate_chain_pem: String,
    pub tls_private_key_pem: String,
    /// Extra environment for `openshell-sandbox` itself (never the workload;
    /// workload environment travels inside the boundary configuration).
    #[serde(default)]
    pub runtime_env: BTreeMap<String, String>,
    /// Run `openshell-sandbox --privileged`: the workload runs as guest root
    /// behind the boot-once BPF LSM seal instead of capability-free as
    /// `uid`/`gid`.
    #[serde(default)]
    pub privileged: bool,
}

impl std::fmt::Debug for BootBundle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BootBundle")
            .field("mode", &self.mode)
            .field("sandbox_id", &self.sandbox_id)
            .field("generation", &self.generation)
            .field("instance_id", &self.instance_id)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("privileged", &self.privileged)
            .finish_non_exhaustive()
    }
}

pub const BOOT_BUNDLE_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigDriveError {
    #[error("config drive does not start with the OpenShell boot magic")]
    Magic,
    #[error("config drive bundle is truncated or too large")]
    Length,
    #[error("config drive bundle is not valid: {0}")]
    Decode(String),
    #[error("unsupported boot bundle version {0}")]
    Version(u32),
    #[error("boot bundle is incomplete: {0}")]
    Incomplete(&'static str),
}

impl BootBundle {
    /// Reject bundles a guest must not boot.
    pub fn validate(&self) -> Result<(), ConfigDriveError> {
        if self.version != BOOT_BUNDLE_VERSION {
            return Err(ConfigDriveError::Version(self.version));
        }
        if self.sandbox_id.is_empty() || self.generation.is_empty() || self.instance_id.is_empty() {
            return Err(ConfigDriveError::Incomplete("identity"));
        }
        if self.uid == 0 || self.gid == 0 {
            return Err(ConfigDriveError::Incomplete(
                "the capability-free workload identity cannot be root",
            ));
        }
        if !self.workdir.starts_with('/') {
            return Err(ConfigDriveError::Incomplete("workdir must be absolute"));
        }
        if self.privileged && self.mode != GuestMode::Sandbox {
            return Err(ConfigDriveError::Incomplete(
                "only a sandbox guest can run privileged",
            ));
        }
        if self.mode == GuestMode::Sandbox
            && (self.boundary_config.is_empty()
                || self.tls_certificate_chain_pem.is_empty()
                || self.tls_private_key_pem.is_empty())
        {
            return Err(ConfigDriveError::Incomplete("boundary configuration"));
        }
        Ok(())
    }

    /// Encode as config drive contents: magic, little-endian u64 length,
    /// JSON, zero padding to [`CONFIG_DRIVE_ALIGNMENT`].
    pub fn encode_config_drive(&self) -> Result<Vec<u8>, ConfigDriveError> {
        self.validate()?;
        let json = serde_json::to_vec(self)
            .map_err(|error| ConfigDriveError::Decode(error.to_string()))?;
        if json.len() > MAX_BUNDLE_BYTES {
            return Err(ConfigDriveError::Length);
        }
        let mut drive = Vec::with_capacity(16 + json.len() + CONFIG_DRIVE_ALIGNMENT);
        drive.extend_from_slice(CONFIG_DRIVE_MAGIC);
        drive.extend_from_slice(&(json.len() as u64).to_le_bytes());
        drive.extend_from_slice(&json);
        let padded = drive.len().div_ceil(CONFIG_DRIVE_ALIGNMENT) * CONFIG_DRIVE_ALIGNMENT;
        drive.resize(padded, 0);
        Ok(drive)
    }

    /// Decode config drive contents. Errors never quote bundle values.
    pub fn decode_config_drive(drive: &[u8]) -> Result<Self, ConfigDriveError> {
        if drive.len() < 16 || &drive[..8] != CONFIG_DRIVE_MAGIC {
            return Err(ConfigDriveError::Magic);
        }
        let mut length = [0_u8; 8];
        length.copy_from_slice(&drive[8..16]);
        let length =
            usize::try_from(u64::from_le_bytes(length)).map_err(|_| ConfigDriveError::Length)?;
        if length > MAX_BUNDLE_BYTES || drive.len() < 16 + length {
            return Err(ConfigDriveError::Length);
        }
        let bundle: Self = serde_json::from_slice(&drive[16..16 + length])
            .map_err(|_| ConfigDriveError::Decode("bundle JSON is malformed".to_string()))?;
        bundle.validate()?;
        Ok(bundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle() -> BootBundle {
        BootBundle {
            version: BOOT_BUNDLE_VERSION,
            mode: GuestMode::Sandbox,
            sandbox_id: "sandbox-1".into(),
            generation: "generation-1".into(),
            instance_id: "0123456789".into(),
            hostname: "sandbox-1".into(),
            uid: 1000,
            gid: 1000,
            workdir: "/sandbox".into(),
            log_level: "info".into(),
            boundary_config: "{}".into(),
            tls_certificate_chain_pem: "certificate".into(),
            tls_private_key_pem: "secret-key".into(),
            runtime_env: BTreeMap::new(),
            privileged: false,
        }
    }

    #[test]
    fn privileged_bundles_round_trip_and_default_to_capability_free() {
        let mut privileged = bundle();
        privileged.privileged = true;
        let drive = privileged.encode_config_drive().unwrap();
        assert!(BootBundle::decode_config_drive(&drive).unwrap().privileged);
        let mut probe = privileged;
        probe.mode = GuestMode::CapabilityProbe;
        assert!(probe.encode_config_drive().is_err());

        let mut legacy = serde_json::to_value(bundle()).unwrap();
        legacy.as_object_mut().unwrap().remove("privileged");
        let legacy: BootBundle = serde_json::from_value(legacy).unwrap();
        assert!(!legacy.privileged);
    }

    #[test]
    fn config_drive_round_trips_and_is_aligned() {
        let drive = bundle().encode_config_drive().unwrap();
        assert_eq!(drive.len() % CONFIG_DRIVE_ALIGNMENT, 0);
        let decoded = BootBundle::decode_config_drive(&drive).unwrap();
        assert_eq!(decoded.sandbox_id, "sandbox-1");
        assert_eq!(decoded.tls_private_key_pem, "secret-key");
    }

    #[test]
    fn malformed_drives_fail_without_quoting_secrets() {
        assert_eq!(
            BootBundle::decode_config_drive(b"not a drive at all").unwrap_err(),
            ConfigDriveError::Magic
        );
        let mut drive = bundle().encode_config_drive().unwrap();
        drive[8..16].copy_from_slice(&(u64::MAX).to_le_bytes());
        assert_eq!(
            BootBundle::decode_config_drive(&drive).unwrap_err(),
            ConfigDriveError::Length
        );
        let mut drive = bundle().encode_config_drive().unwrap();
        drive[16] = b'!';
        let error = BootBundle::decode_config_drive(&drive).unwrap_err();
        assert!(!error.to_string().contains("secret-key"));
    }

    #[test]
    fn root_identities_and_missing_boundaries_are_refused() {
        let mut root = bundle();
        root.uid = 0;
        assert!(root.encode_config_drive().is_err());
        let mut missing = bundle();
        missing.boundary_config.clear();
        assert!(missing.encode_config_drive().is_err());
        let mut probe = missing;
        probe.mode = GuestMode::CapabilityProbe;
        assert!(probe.encode_config_drive().is_ok());
    }

    #[test]
    fn debug_output_omits_keys() {
        assert!(!format!("{:?}", bundle()).contains("secret-key"));
    }
}
