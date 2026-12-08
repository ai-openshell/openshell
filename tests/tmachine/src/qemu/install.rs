// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use blake3::Hasher;

use crate::config::{Environment, Installer};

use super::ansible_hash::hash_sources;
use super::layer::{cached_layer, hash_files, hash_inputs};
use super::setup::setup;

const INSTALL_CACHE_VERSION: &[u8] = b"tmachine-install-blake3-v2";

pub async fn install(environment: &Environment, installer: &Installer) -> Result<PathBuf> {
    let setup_disk = setup(environment).await?;
    // The environment's own install playbooks run first: they set up what
    // the installer reads, such as gateway overrides.
    let playbooks = [
        &environment.install.playbooks[..],
        &installer.stage.playbooks[..],
    ]
    .concat();
    let mut inputs = environment.install.inputs.clone();
    inputs.extend(installer.stage.inputs.clone());
    if playbooks.is_empty() && inputs.is_empty() {
        return Ok(setup_disk);
    }

    let hash = install_hash(&setup_disk, &playbooks, &inputs)?;
    cached_layer(&setup_disk, &hash, &playbooks, &inputs).await
}

fn install_hash(
    setup_disk: &Path,
    playbooks: &[PathBuf],
    inputs: &BTreeMap<String, PathBuf>,
) -> Result<String> {
    let mut hasher = Hasher::new();
    hasher.update(INSTALL_CACHE_VERSION);
    // Setup disks are Nix store paths, so the path names the contents.
    let setup_disk = setup_disk.as_os_str().as_encoded_bytes();
    hasher.update(&(setup_disk.len() as u64).to_le_bytes());
    hasher.update(setup_disk);
    hash_sources(&mut hasher).context("failed to hash Ansible sources")?;
    hash_files(&mut hasher, playbooks).context("failed to hash install playbooks")?;
    hash_inputs(&mut hasher, inputs)?;
    Ok(hasher.finalize().to_hex().to_string())
}
