// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result};
use blake3::Hasher;

use crate::config::{Environment, Installer};

use super::ansible_hash::hash_sources;
use super::layer::{INSTALL_DISKS, cached_layer, hash_files, hash_inputs};
use super::setup::{EnvironmentDisk, setup};

const INSTALL_CACHE_VERSION: &[u8] = b"tmachine-install-blake3-v3";

/// Set up the environment and install OpenShell on an overlay of its setup
/// disk. Returns the environment's boot files and the installed disk.
pub async fn install(
    environment: &Environment,
    installer: &Installer,
) -> Result<(EnvironmentDisk, PathBuf)> {
    let env_disk = setup(environment).await?;

    let mut playbooks = Vec::new();
    let mut inputs: BTreeMap<String, PathBuf> = BTreeMap::new();
    if let Some(env_install) = &environment.install {
        playbooks.extend(env_install.playbooks.iter().cloned());
        inputs.extend(
            env_install
                .inputs
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
    }
    playbooks.extend(installer.playbooks.iter().cloned());
    inputs.extend(installer.inputs.iter().map(|(k, v)| (k.clone(), v.clone())));

    if playbooks.is_empty() && inputs.is_empty() {
        let rootfs = env_disk.rootfs();
        return Ok((env_disk, rootfs));
    }

    let hash = install_hash(&env_disk, &playbooks, &inputs)?;
    let disk = cached_layer(INSTALL_DISKS, &env_disk, &hash, &playbooks, &inputs).await?;
    Ok((env_disk, disk))
}

fn install_hash(
    env_disk: &EnvironmentDisk,
    playbooks: &[PathBuf],
    inputs: &BTreeMap<String, PathBuf>,
) -> Result<String> {
    let mut hasher = Hasher::new();
    hasher.update(INSTALL_CACHE_VERSION);
    // The store path changes whenever the setup disk, kernel or inputs disk do.
    let setup = env_disk.path().as_os_str().as_encoded_bytes();
    hasher.update(&(setup.len() as u64).to_le_bytes());
    hasher.update(setup);
    hash_sources(&mut hasher).context("failed to hash Ansible sources")?;
    hash_files(&mut hasher, playbooks).context("failed to hash install playbooks")?;
    hash_inputs(&mut hasher, inputs)?;
    Ok(hasher.finalize().to_hex().to_string())
}
