// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result};
use blake3::Hasher;

use crate::config::{Environment, Installer, Machine};

use super::ansible_hash::hash_sources;
use super::layer::{INSTALL_DISKS, cached_layer, hash_files, hash_inputs};
use super::setup::{setup, setup_layer_key};

const INSTALL_CACHE_VERSION: &[u8] = b"tmachine-install-blake3-v2";

pub async fn install(
    machine: &Machine,
    environment: &Environment,
    installer: &Installer,
) -> Result<PathBuf> {
    let setup_disk = setup(machine, environment).await?;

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
        return Ok(setup_disk);
    }

    let setup_key = setup_layer_key(machine, environment)?;
    let hash = install_hash(&setup_key, environment, &playbooks, &inputs)?;
    cached_layer(
        INSTALL_DISKS,
        machine,
        environment,
        &setup_disk,
        &hash,
        &playbooks,
        &inputs,
    )
    .await
}

fn install_hash(
    setup_key: &str,
    environment: &Environment,
    playbooks: &[PathBuf],
    inputs: &BTreeMap<String, PathBuf>,
) -> Result<String> {
    let mut hasher = Hasher::new();
    hasher.update(INSTALL_CACHE_VERSION);
    hasher.update(&(setup_key.len() as u64).to_le_bytes());
    hasher.update(setup_key.as_bytes());
    if let Some(inputs_disk) = &environment.inputs_disk {
        let bytes = inputs_disk.as_os_str().as_encoded_bytes();
        hasher.update(&[1]);
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    } else {
        hasher.update(&[0]);
    }
    hash_sources(&mut hasher).context("failed to hash Ansible sources")?;
    hash_files(&mut hasher, playbooks).context("failed to hash install playbooks")?;
    hash_inputs(&mut hasher, inputs)?;
    Ok(hasher.finalize().to_hex().to_string())
}
