// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
pub struct Config {
    pub machines: Vec<Machine>,
    pub environments: Vec<Environment>,
    pub installers: Vec<Installer>,
    pub testsuites: Vec<Testsuite>,
}

#[derive(Clone, Deserialize)]
pub struct Machine {
    pub name: String,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub rootfs_layer: PathBuf,
    #[serde(default)]
    pub selinux: bool,
}

#[derive(Clone, Deserialize)]
pub struct Environment {
    pub name: String,
    pub machine: String,
    /// Ordered Nix-built OCI-style `.tar.zst` layers applied on top of
    /// `Machine::rootfs_layer`.
    #[serde(default)]
    pub layers: Vec<PathBuf>,
    /// Optional read-only ext4 inputs disk attached as `/dev/vdb`.
    #[serde(default)]
    pub inputs_disk: Option<PathBuf>,
    /// Optional install-time Ansible hook for environment fixtures built from
    /// the commit under test (e.g., `middleware-http-hooks`).
    #[serde(default)]
    pub install: Option<EnvironmentInstall>,
}

#[derive(Clone, Deserialize)]
pub struct EnvironmentInstall {
    pub playbooks: Vec<PathBuf>,
    #[serde(default)]
    pub inputs: BTreeMap<String, PathBuf>,
}

#[derive(Clone, Deserialize)]
pub struct Installer {
    pub name: String,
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
        serde_saphyr::from_str(&yaml)
            .with_context(|| format!("failed to parse configuration from {}", path.display()))
    }
}
