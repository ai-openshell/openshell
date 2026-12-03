// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
pub struct Config {
    pub machines: Vec<Machine>,
    pub environments: Vec<Environment>,
    pub installers: Vec<Installer>,
    pub testsuites: Vec<Testsuite>,
}

/// What a [`Machine`] is.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MachineKind {
    /// A QEMU VM booted from `base_image`.
    #[default]
    Qemu,
    /// The machine tmachine is running on. Provisioning runs the playbooks
    /// against it and changes it for good, so that needs `TMACHINE_ALLOW_HOST=1`.
    /// With no playbooks it changes nothing and needs no opt-in.
    Host,
}

#[derive(Clone, Deserialize)]
pub struct Machine {
    pub name: String,
    #[serde(default)]
    pub kind: MachineKind,
    /// The disk image of a `qemu` machine. A `host` machine has none.
    #[serde(default)]
    pub base_image: Option<PathBuf>,
}

impl Machine {
    /// The disk image of a `qemu` machine.
    pub fn qemu_image(&self) -> Result<&Path> {
        match (self.kind, &self.base_image) {
            (MachineKind::Qemu, Some(image)) => Ok(image),
            (MachineKind::Qemu, None) => bail!("machine {:?} has no base_image", self.name),
            (MachineKind::Host, _) => bail!(
                "machine {:?} is the host, so it has no disk image to set up or cache",
                self.name
            ),
        }
    }
}

#[derive(Clone, Deserialize)]
pub struct Environment {
    pub name: String,
    pub machine: String,
    pub setup: Setup,
}

#[derive(Clone, Deserialize)]
pub struct Setup {
    pub use_galaxy: bool,
    pub playbooks: Vec<PathBuf>,
    /// Files the setup playbooks read, such as a service's fixture data.
    #[serde(default)]
    pub inputs: BTreeMap<String, PathBuf>,
}

#[derive(Clone, Deserialize)]
pub struct Installer {
    pub name: String,
    pub use_galaxy: bool,
    pub playbooks: Vec<PathBuf>,
    pub inputs: BTreeMap<String, PathBuf>,
}

#[derive(Clone, Deserialize)]
pub struct Testsuite {
    pub name: String,
    pub playbooks: Vec<PathBuf>,
    pub inputs: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub interactive: bool,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let yaml = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read configuration from {}", path.display()))?;
        let config: Self = serde_saphyr::from_str(&yaml)
            .with_context(|| format!("failed to parse configuration from {}", path.display()))?;
        config
            .validate()
            .with_context(|| format!("invalid configuration in {}", path.display()))?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        for machine in &self.machines {
            match (machine.kind, &machine.base_image) {
                (MachineKind::Qemu, None) => {
                    bail!(
                        "machine {:?} is a qemu machine and needs a base_image",
                        machine.name
                    )
                }
                (MachineKind::Host, Some(_)) => {
                    bail!(
                        "machine {:?} is the host and can't have a base_image",
                        machine.name
                    )
                }
                _ => {}
            }
        }
        for environment in &self.environments {
            ensure!(
                self.machines.iter().any(|m| m.name == environment.machine),
                "environment {:?} uses machine {:?}, which is not defined",
                environment.name,
                environment.machine
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENVIRONMENT: &str = "
environments:
  - name: e
    machine: m
    setup: { use_galaxy: false, playbooks: [] }
installers: []
testsuites: []
";

    fn parse(machines: &str) -> Result<Config> {
        let config: Config =
            serde_saphyr::from_str(&format!("machines:\n{machines}{ENVIRONMENT}"))?;
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn a_machine_with_a_base_image_is_qemu() {
        let config = parse("  - { name: m, base_image: /disk.qcow2 }").unwrap();
        assert_eq!(config.machines[0].kind, MachineKind::Qemu);
        assert_eq!(
            config.machines[0].qemu_image().unwrap(),
            Path::new("/disk.qcow2")
        );
    }

    #[test]
    fn a_host_machine_has_no_base_image() {
        let config = parse("  - { name: m, kind: host }").unwrap();
        assert_eq!(config.machines[0].kind, MachineKind::Host);
        let error = config.machines[0].qemu_image().unwrap_err();
        assert!(error.to_string().contains("is the host"), "{error:#}");
    }

    #[test]
    fn rejects_inconsistent_machines() {
        assert!(parse("  - { name: m }").is_err());
        assert!(parse("  - { name: m, kind: host, base_image: /disk.qcow2 }").is_err());
        assert!(parse("  - { name: m, kind: container }").is_err());
    }

    #[test]
    fn rejects_an_environment_with_an_unknown_machine() {
        let error = parse("  - { name: other, kind: host }").err().unwrap();
        assert!(format!("{error:#}").contains("not defined"), "{error:#}");
    }
}
