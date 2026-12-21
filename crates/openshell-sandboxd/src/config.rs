// SPDX-License-Identifier: Apache-2.0

//! Node daemon configuration (TOML).

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

#[cfg(feature = "firecracker")]
pub use openshell_sandboxd_backend_firecracker::config::{
    FirecrackerConfig, JailerConfig, ProcessMode,
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Node name (for example the Kubernetes node name); defaults to `$NODE_NAME`.
    #[serde(default)]
    pub node_name: String,
    /// Address the authenticated control API listens on.
    pub listen: SocketAddr,
    pub tls: TlsConfig,
    /// Durable node-local state: inventory, disks, image cache, instance files.
    pub state_dir: PathBuf,
    /// Runtime backend adapter name (default: `"firecracker"`).
    #[serde(default = "default_backend")]
    pub backend: String,
    /// Firecracker adapter settings; required when `backend = "firecracker"`.
    #[cfg(feature = "firecracker")]
    #[serde(default)]
    pub firecracker: Option<FirecrackerConfig>,
    /// Guest kernel and init binaries; required by VM backends (`WorkloadKind::VmDisks`).
    #[serde(default)]
    pub guest: Option<GuestConfig>,
    pub network: NetworkConfig,
    pub capacity: CapacityConfig,
    #[serde(default)]
    pub images: ImageConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    /// CA that issues the gateway scheduler's client certificate.
    pub client_ca: PathBuf,
    /// DNS SAN the client certificate must carry.
    #[serde(default = "default_client_name")]
    pub client_name: String,
}

fn default_backend() -> String {
    "firecracker".to_string()
}

fn default_client_name() -> String {
    "openshell-gateway".to_string()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestConfig {
    /// Uncompressed guest kernel (aarch64 `Image`, `x86_64` `vmlinux`).
    pub kernel: PathBuf,
    /// Static guest init (`openshell-sandboxd-vm-init`).
    pub init: PathBuf,
    /// Static `openshell-sandbox`.
    pub sandbox: PathBuf,
    /// Kernel arguments added after the backend's own.
    #[serde(default = "default_boot_args")]
    pub extra_boot_args: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

fn default_boot_args() -> String {
    "quiet".to_string()
}

fn default_log_level() -> String {
    "info".to_string()
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    /// TAP devices and the nftables fence (requires `CAP_NET_ADMIN`).
    #[default]
    Kernel,
    /// No guest networking: only capability-probe instances can run. For
    /// unprivileged development hosts.
    Disabled,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default)]
    pub mode: NetworkMode,
    /// IPv4 pool carved into one `/30` per instance.
    pub guest_pool: String,
    /// nftables table holding the guest fence.
    #[serde(default = "default_table")]
    pub nft_table: String,
    /// Supervisor routed-listener endpoints guests may reach. A
    /// `PrepareInstance` naming anything else is refused.
    pub allowed_supervisor_endpoints: Vec<SocketAddr>,
    /// Masquerade guest traffic to the node address so cluster networking
    /// accepts it.
    #[serde(default = "default_true")]
    pub masquerade: bool,
    /// Seconds between live fence verifications.
    #[serde(default = "default_fence_interval")]
    pub verify_interval_seconds: u64,
    /// Behavioral fence self-test before serving: `denials` (default) refuses
    /// to start unless every denial probe is dropped; `full` also requires
    /// the supervisor endpoint to answer; `off` skips it.
    #[serde(default)]
    pub startup_selftest: StartupSelfTest,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum StartupSelfTest {
    Off,
    #[default]
    Denials,
    Full,
}

fn default_table() -> String {
    "openshell_sandboxd".to_string()
}

fn default_true() -> bool {
    true
}

fn default_fence_interval() -> u64 {
    5
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityConfig {
    pub vcpus: u32,
    pub cpu_millis: u32,
    pub memory_mib: u64,
    pub disk_mib: u64,
    #[serde(alias = "max_vms")]
    pub max_instances: u32,
    #[serde(default = "default_boots")]
    pub max_concurrent_boots: usize,
    #[serde(default = "default_preparations")]
    pub max_concurrent_image_preparations: usize,
    /// Fixed per-instance memory overhead charged on top of guest memory.
    #[serde(default = "default_overhead", alias = "vmm_overhead_mib")]
    pub runtime_overhead_mib: u64,
    #[serde(default = "default_reservation_ttl")]
    pub default_reservation_ttl_seconds: u32,
    #[serde(default = "default_disk")]
    pub default_writable_disk_mib: u64,
}

fn default_boots() -> usize {
    16
}

fn default_preparations() -> usize {
    2
}

fn default_overhead() -> u64 {
    32
}

fn default_reservation_ttl() -> u32 {
    60
}

fn default_disk() -> u64 {
    4096
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageConfig {
    /// Registries reached over plain HTTP (development only).
    #[serde(default)]
    pub insecure_registries: Vec<String>,
    /// Largest uncompressed image accepted.
    #[serde(default)]
    pub max_image_bytes: Option<u64>,
    /// Path to a Docker `config.json` (or `.dockerconfigjson`) file or a
    /// directory containing one. When unset, falls back to `$DOCKER_CONFIG`.
    #[serde(default)]
    pub docker_config: Option<PathBuf>,
    /// Allow ambient cloud metadata credentials (for example GCP metadata
    /// `oauth2accesstoken` for `*.pkg.dev`, `gcr.io`, and `*.gcr.io`) when no
    /// explicit Docker config entry matches the registry.
    #[serde(default = "default_true")]
    pub cloud_metadata_auth: bool,
}

impl Default for ImageConfig {
    fn default() -> Self {
        Self {
            insecure_registries: Vec::new(),
            max_image_bytes: None,
            docker_config: None,
            cloud_metadata_auth: true,
        }
    }
}

/// Planned backends that are not implemented yet.
pub const PLANNED_BACKENDS: &[&str] = &["cloud-hypervisor", "gvisor"];

/// Validate that a configured backend name is known and enabled in this build.
pub fn check_backend_name(name: &str) -> anyhow::Result<()> {
    #[cfg(feature = "firecracker")]
    if name == openshell_sandboxd_backend_firecracker::BACKEND_NAME {
        return Ok(());
    }
    if PLANNED_BACKENDS.contains(&name) {
        anyhow::bail!("runtime backend '{name}' is planned but not implemented yet");
    }
    anyhow::bail!("unknown runtime backend '{name}'")
}

impl NodeConfig {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let mut config: Self = toml::from_str(&text)?;
        if config.node_name.is_empty() {
            config.node_name = std::env::var("NODE_NAME").unwrap_or_default();
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.node_name.is_empty(),
            "node_name or $NODE_NAME is required"
        );
        openshell_sandboxd_common::network::GuestPool::parse(&self.network.guest_pool)?;
        anyhow::ensure!(
            !self.network.allowed_supervisor_endpoints.is_empty(),
            "network.allowed_supervisor_endpoints must name the shared supervisor"
        );
        anyhow::ensure!(
            self.network
                .nft_table
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
            "network.nft_table must be an identifier"
        );
        anyhow::ensure!(
            self.capacity.max_instances > 0,
            "capacity.max_instances must be positive"
        );
        check_backend_name(&self.backend)?;
        #[cfg(feature = "firecracker")]
        if self.backend == openshell_sandboxd_backend_firecracker::BACKEND_NAME {
            let firecracker = self.firecracker.as_ref().ok_or_else(|| {
                anyhow::anyhow!("backend 'firecracker' needs a [firecracker] table")
            })?;
            firecracker.validate(self.capacity.max_instances)?;
            anyhow::ensure!(
                self.guest.is_some(),
                "backend 'firecracker' needs a [guest] table"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
node_name = "n"
listen = "0.0.0.0:7700"
state_dir = "/var/lib/openshell-sandboxd/state"
[tls]
certificate = "/c"
private_key = "/k"
client_ca = "/ca"
[guest]
kernel = "/vmlinux"
init = "/init"
sandbox = "/sandbox"
[network]
guest_pool = "10.239.0.0/20"
allowed_supervisor_endpoints = ["10.96.100.10:7443"]
[capacity]
vcpus = 4
cpu_millis = 4000
memory_mib = 4096
disk_mib = 8192
max_instances = 4
"#;
    const FIRECRACKER_TABLE: &str = "[firecracker]\nbinary = \"/fc\"\nprocess_mode = \"direct\"\n";

    fn parse(text: &str) -> anyhow::Result<NodeConfig> {
        let config: NodeConfig = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn configurations_without_a_backend_key_mean_firecracker() {
        let config = parse(&format!("{BASE}{FIRECRACKER_TABLE}")).unwrap();
        assert_eq!(config.backend, "firecracker");
        assert_eq!(config.guest.as_ref().unwrap().extra_boot_args, "quiet");
        let explicit = parse(&format!(
            "backend = \"firecracker\"\n{BASE}{FIRECRACKER_TABLE}"
        ))
        .unwrap();
        assert_eq!(explicit.backend, "firecracker");
    }

    #[test]
    fn unimplemented_or_unknown_backends_fail_validation() {
        for planned_name in PLANNED_BACKENDS {
            let planned = parse(&format!(
                "backend = \"{planned_name}\"\n{BASE}{FIRECRACKER_TABLE}"
            ))
            .unwrap_err()
            .to_string();
            assert!(planned.contains("planned but not implemented"), "{planned}");
        }
        let unknown = parse(&format!("backend = \"qemu\"\n{BASE}{FIRECRACKER_TABLE}"))
            .unwrap_err()
            .to_string();
        assert!(unknown.contains("unknown runtime backend"), "{unknown}");
        let missing = parse(BASE).unwrap_err().to_string();
        assert!(missing.contains("[firecracker]"), "{missing}");
    }

    #[test]
    fn per_sandbox_host_ids_are_validated() {
        let jailer = |extra: &str| {
            format!(
                "{BASE}[firecracker]\nbinary = \"/fc\"\n[firecracker.jailer]\nbinary = \"/j\"\nchroot_base = \"/srv\"\nuid = 10123\ngid = 10123\n{extra}"
            )
        };
        let shared = parse(&jailer("")).unwrap();
        assert_eq!(shared.firecracker.unwrap().jailer.unwrap().id_range(), None);
        let ranged = parse(&jailer("id_range_start = 1000000\nid_count = 1024\n")).unwrap();
        assert_eq!(
            ranged.firecracker.unwrap().jailer.unwrap().id_range(),
            Some(1_000_000..1_001_024)
        );
        for (extra, expected) in [
            ("id_range_start = 0\n", "root"),
            ("id_range_start = 10000\n", "outside"),
            ("id_range_start = 1000000\nid_count = 2\n", "max_instances"),
            ("id_range_start = 4294967000\n", "overflows"),
        ] {
            let error = parse(&jailer(extra)).unwrap_err().to_string();
            assert!(error.contains(expected), "{extra}: {error}");
        }
    }

    #[test]
    fn image_auth_configuration_defaults_and_overrides() {
        let defaults = parse(&format!("{BASE}{FIRECRACKER_TABLE}")).unwrap();
        assert!(defaults.images.insecure_registries.is_empty());
        assert_eq!(defaults.images.max_image_bytes, None);
        assert_eq!(defaults.images.docker_config, None);
        assert!(defaults.images.cloud_metadata_auth);

        let explicit = parse(&format!(
            "{BASE}{FIRECRACKER_TABLE}[images]\ninsecure_registries = [\"localhost:5000\"]\nmax_image_bytes = 1048576\ndocker_config = \"/etc/openshell-sandboxd/registry-auth\"\ncloud_metadata_auth = false\n"
        ))
        .unwrap();
        assert_eq!(explicit.images.insecure_registries, vec!["localhost:5000"]);
        assert_eq!(explicit.images.max_image_bytes, Some(1_048_576));
        assert_eq!(
            explicit.images.docker_config,
            Some(PathBuf::from("/etc/openshell-sandboxd/registry-auth"))
        );
        assert!(!explicit.images.cloud_metadata_auth);

        let unknown = parse(&format!(
            "{BASE}{FIRECRACKER_TABLE}[images]\nunknown_key = true\n"
        ));
        assert!(unknown.is_err());
    }
}
