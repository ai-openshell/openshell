// SPDX-License-Identifier: Apache-2.0

//! Firecracker backend configuration types.

use std::ops::Range;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ProcessMode {
    /// Run each VM through the Firecracker jailer: chroot, dedicated UID/GID,
    /// cgroup outside `openshell-sandboxd`'s own, daemonized so VMs survive restarts.
    #[default]
    Jailer,
    /// Spawn Firecracker directly as `openshell-sandboxd`'s user (development/tests).
    Direct,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerConfig {
    pub binary: PathBuf,
    #[serde(default)]
    pub process_mode: ProcessMode,
    #[serde(default)]
    pub jailer: Option<JailerConfig>,
    /// Seconds a stopping VM gets to flush storage before termination.
    #[serde(default = "default_stop_grace")]
    pub stop_grace_seconds: u64,
}

const fn default_stop_grace() -> u64 {
    15
}

impl FirecrackerConfig {
    /// Static configuration validation (does not probe host binaries).
    pub fn validate(&self, max_instances: u32) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.stop_grace_seconds > 0,
            "firecracker.stop_grace_seconds must be positive"
        );
        if self.process_mode == ProcessMode::Jailer {
            let jailer = self
                .jailer
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("firecracker.jailer is required in jailer mode"))?;
            jailer.validate(max_instances)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailerConfig {
    pub binary: PathBuf,
    pub chroot_base: PathBuf,
    /// Shared identity of VMs without a per-sandbox host ID.
    pub uid: u32,
    pub gid: u32,
    /// First of `id_count` host IDs reserved for per-sandbox VMM UID/GIDs.
    #[serde(default)]
    pub id_range_start: Option<u32>,
    #[serde(default = "default_id_count")]
    pub id_count: u32,
    /// cgroup v2 parent of every jailed VM.
    #[serde(default = "default_parent_cgroup")]
    pub parent_cgroup: String,
}

impl JailerConfig {
    /// Host IDs handed out one per sandbox, when configured.
    #[must_use]
    pub fn id_range(&self) -> Option<Range<u32>> {
        let start = self.id_range_start?;
        Some(start..start.checked_add(self.id_count)?)
    }

    pub fn validate(&self, max_instances: u32) -> anyhow::Result<()> {
        let Some(start) = self.id_range_start else {
            return Ok(());
        };
        let range = self
            .id_range()
            .ok_or_else(|| anyhow::anyhow!("firecracker.jailer ID range overflows"))?;
        anyhow::ensure!(
            start > 0,
            "firecracker.jailer.id_range_start must not include root"
        );
        anyhow::ensure!(
            self.id_count >= max_instances,
            "firecracker.jailer.id_count must cover capacity.max_instances"
        );
        anyhow::ensure!(
            !range.contains(&self.uid) && !range.contains(&self.gid),
            "the shared firecracker.jailer uid/gid must lie outside the per-sandbox ID range"
        );
        Ok(())
    }
}

const fn default_id_count() -> u32 {
    65_536
}

fn default_parent_cgroup() -> String {
    "openshell-sandboxd".to_string()
}
