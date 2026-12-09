// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use anyhow::{Context, Result};
use blake3::Hasher;
use directories::ProjectDirs;

use crate::config::{Environment, Machine};

use super::assemble::{ASSEMBLER_VERSION, DEFAULT_DISK_SIZE, assemble_ext4};
use super::layer::SETUP_DISKS;

/// Materialize (or reuse) the environment's local `rootfs.ext4` image from its
/// ordered Nix-built file layers without booting a VM.
pub async fn setup(machine: &Machine, environment: &Environment) -> Result<PathBuf> {
    let key = setup_layer_key(machine, environment)?;
    let project_dirs =
        ProjectDirs::from("com", "nvidia", "tmachine").context("resolve tmachine cache dir")?;
    let disks_dir = project_dirs.cache_dir().join(SETUP_DISKS);
    std::fs::create_dir_all(&disks_dir)
        .with_context(|| format!("create setup disk cache directory {}", disks_dir.display()))?;

    let disk = disks_dir.join(format!("{key}.ext4"));
    if disk.exists() {
        return Ok(disk);
    }

    let tmp_disk = disks_dir.join(format!("{key}.{}.tmp", std::process::id()));
    let mut layers = Vec::with_capacity(1 + environment.layers.len());
    layers.push(machine.rootfs_layer.clone());
    layers.extend(environment.layers.iter().cloned());

    let tmp_clone = tmp_disk.clone();
    let assemble_res = tokio::task::spawn_blocking(move || {
        assemble_ext4(&layers, &tmp_clone, DEFAULT_DISK_SIZE, "tmachine-root")
    })
    .await
    .context("join ext4 assembly task")?;

    if let Err(err) = assemble_res {
        let _ = std::fs::remove_file(&tmp_disk);
        return Err(err).with_context(|| {
            format!(
                "assemble ext4 rootfs for environment {:?}",
                environment.name
            )
        });
    }

    std::fs::rename(&tmp_disk, &disk).with_context(|| {
        format!(
            "move assembled setup disk {} into cache {}",
            tmp_disk.display(),
            disk.display()
        )
    })?;
    Ok(disk)
}

/// The cache key that names the environment's local ext4 rootfs
/// (`disks/setup/<key>.ext4`).
///
/// Keyed solely by the assembler version, virtual disk size, SELinux flag, and
/// Nix store paths of the layer tarballs (which are already content-addressed
/// by Nix).
pub fn setup_layer_key(machine: &Machine, environment: &Environment) -> Result<String> {
    let mut hasher = Hasher::new();
    hasher.update(ASSEMBLER_VERSION.as_bytes());
    hasher.update(b"\0");
    hasher.update(DEFAULT_DISK_SIZE.as_bytes());
    hasher.update(b"\0");
    hasher.update(&[u8::from(machine.selinux)]);

    let update_path = |hasher: &mut Hasher, path: &std::path::Path| {
        let bytes = path.as_os_str().as_encoded_bytes();
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };

    update_path(&mut hasher, &machine.rootfs_layer);
    hasher.update(&(environment.layers.len() as u64).to_le_bytes());
    for layer in &environment.layers {
        update_path(&mut hasher, layer);
    }

    Ok(hasher.finalize().to_hex().to_string())
}
