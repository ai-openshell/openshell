// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
pub struct Config {
    pub environments: Vec<Environment>,
    pub installers: Vec<Installer>,
    pub testsuites: Vec<Testsuite>,
}

#[derive(Clone, Deserialize)]
pub struct Environment {
    pub name: String,
    pub setup: Setup,
    /// Playbooks that need the build under test, run in the install layer
    /// before the installer's.
    #[serde(default)]
    pub install: Stage,
}

#[derive(Clone, Deserialize)]
pub struct Setup {
    /// The Nix derivation that builds the environment's setup disk, which
    /// tmachine realises (from a binary cache when it can).
    pub layer: PathBuf,
}

#[derive(Clone, Default, Deserialize)]
pub struct Stage {
    #[serde(default)]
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
