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
    /// Attributed OCSF events for traffic the fence drops.
    #[serde(default)]
    pub drop_events: DropEventConfig,
}

/// OCSF events for fence drops, written as JSON lines to standard output on
/// every fence verification that finds new drops.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DropEventConfig {
    pub enabled: bool,
    /// Reports one instance may make back to back.
    pub burst: u32,
    /// Seconds for an instance to earn one more report once its burst is
    /// spent.
    pub refill_seconds: u64,
    /// An instance raises at most one egress-bypass finding per this many
    /// seconds. Spoofed-source drops raise a finding with every report.
    pub finding_window_seconds: u64,
    /// Events one verification may emit across the node; reports over it
    /// are deferred behind one summary event.
    pub node_ceiling: usize,
}

/// Default fence drop event limits, shared with the reporter's defaults.
pub const DEFAULT_DROP_BURST: u32 = 5;
pub const DEFAULT_DROP_REFILL_SECONDS: u64 = 60;
pub const DEFAULT_DROP_FINDING_WINDOW_SECONDS: u64 = 600;
pub const DEFAULT_DROP_NODE_CEILING: usize = 256;

impl Default for DropEventConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            burst: DEFAULT_DROP_BURST,
            refill_seconds: DEFAULT_DROP_REFILL_SECONDS,
            finding_window_seconds: DEFAULT_DROP_FINDING_WINDOW_SECONDS,
            node_ceiling: DEFAULT_DROP_NODE_CEILING,
        }
    }
}

impl DropEventConfig {
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn limits(&self) -> crate::fence_drops::DropReportLimits {
        let millis = |seconds: u64| i64::try_from(seconds.saturating_mul(1000)).unwrap_or(i64::MAX);
        crate::fence_drops::DropReportLimits {
            burst: self.burst,
            refill_ms: millis(self.refill_seconds),
            finding_window_ms: millis(self.finding_window_seconds),
            node_ceiling: self.node_ceiling,
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.enabled {
            anyhow::ensure!(
                self.burst > 0 && self.refill_seconds > 0 && self.node_ceiling > 0,
                "network.drop_events burst, refill_seconds, and node_ceiling must be positive"
            );
        }
        Ok(())
    }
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

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ImageConfig {
    /// Registries reached over plain HTTP (development only).
    #[serde(default)]
    pub insecure_registries: Vec<String>,
    /// Largest uncompressed image accepted.
    #[serde(default)]
    pub max_image_bytes: Option<u64>,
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
        self.network.drop_events.validate()?;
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

    #[cfg(target_os = "linux")]
    #[test]
    fn drop_events_default_on_and_are_tunable_and_validated() {
        let config = parse(&format!("{BASE}{FIRECRACKER_TABLE}")).unwrap();
        let events = config.network.drop_events;
        assert!(events.enabled);
        assert_eq!(
            events.limits(),
            crate::fence_drops::DropReportLimits::default()
        );
        let with = |table: &str| {
            format!("{BASE}{FIRECRACKER_TABLE}").replace(
                "[capacity]",
                &format!("[network.drop_events]\n{table}\n[capacity]"),
            )
        };
        let tuned = parse(&with("burst = 2\nrefill_seconds = 30\nnode_ceiling = 10")).unwrap();
        let limits = tuned.network.drop_events.limits();
        assert_eq!((limits.burst, limits.refill_ms), (2, 30_000));
        assert_eq!(limits.node_ceiling, 10);
        assert_eq!(limits.finding_window_ms, 600_000);
        assert!(parse(&with("burst = 0")).is_err());
        assert!(parse(&with("enabled = false\nburst = 0")).is_ok());
        assert!(parse(&with("bogus = 1")).is_err());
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
}
