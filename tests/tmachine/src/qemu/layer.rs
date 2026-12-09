// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::fs::{File, metadata};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use blake3::Hasher;
use directories::ProjectDirs;

use crate::config::{Environment, Machine};

use super::img::QemuImage;
use super::session::{poweroff_guest, wait_for_guest_ready};
use super::vm::{LAYER_POWER_OFF_TIMEOUT, QemuVm};

/// Where setup rootfs images are materialized locally from Nix file layers.
pub(super) const SETUP_DISKS: &str = "disks/setup";
/// Where install layers are kept. They hold the build under test, so CI leaves
/// them out of its cache.
pub(super) const INSTALL_DISKS: &str = "disks/install";

pub(super) async fn cached_layer(
    disks: &str,
    machine: &Machine,
    environment: &Environment,
    base_image: &Path,
    hash: &str,
    playbooks: &[PathBuf],
    inputs: &BTreeMap<String, PathBuf>,
) -> Result<PathBuf> {
    let project_dirs =
        ProjectDirs::from("com", "nvidia", "tmachine").context("resolve tmachine cache dir")?;
    let disks_dir = project_dirs.cache_dir().join(disks);
    std::fs::create_dir_all(&disks_dir)
        .with_context(|| format!("create layer cache directory {}", disks_dir.display()))?;

    let disk = disks_dir.join(format!("{hash}.qcow2"));
    if disk.exists() {
        return Ok(disk);
    }

    let temporary_disk = disks_dir.join(format!("{hash}.{}.tmp", std::process::id()));
    if temporary_disk.exists() {
        std::fs::remove_file(&temporary_disk)?;
    }

    let image = QemuImage::create(base_image, temporary_disk.clone()).await?;
    let mut vm = QemuVm::start(machine, &image, environment.inputs_disk.as_deref()).await?;
    let provision = async {
        wait_for_guest_ready(&mut vm).await?;
        run_playbooks(playbooks, inputs).await?;
        // A layer is only cached after a clean power-off, so failing here is an
        // error rather than something to log and move past.
        if poweroff_guest().await.is_err() {
            vm.shutdown_qmp()
                .await
                .context("power off the VM via QMP")?;
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;

    if let Err(err) = provision {
        vm.kill().await;
        let _ = std::fs::remove_file(&temporary_disk);
        return Err(err);
    }

    if let Err(err) = vm.wait(LAYER_POWER_OFF_TIMEOUT).await {
        let _ = std::fs::remove_file(&temporary_disk);
        return Err(err);
    }

    std::fs::rename(&temporary_disk, &disk).with_context(|| {
        format!(
            "move cached layer {} to {}",
            temporary_disk.display(),
            disk.display()
        )
    })?;
    Ok(disk)
}

pub(super) async fn run_playbooks(
    playbooks: &[PathBuf],
    inputs: &BTreeMap<String, PathBuf>,
) -> Result<()> {
    for playbook in playbooks {
        crate::ansible::run(playbook, inputs)
            .await
            .with_context(|| format!("failed to run playbook {}", playbook.display()))?;
    }
    Ok(())
}

pub(super) fn hash_inputs(hasher: &mut Hasher, inputs: &BTreeMap<String, PathBuf>) -> Result<()> {
    hasher.update(&(inputs.len() as u64).to_le_bytes());

    for (name, file) in inputs {
        hasher.update(&(name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        if file.exists() {
            hash_file(hasher, file).with_context(|| {
                format!("failed to hash input {name:?} from {}", file.display())
            })?;
        } else {
            let value = file.as_os_str().as_encoded_bytes();
            hasher.update(&(value.len() as u64).to_le_bytes());
            hasher.update(value);
        }
    }
    Ok(())
}

pub(super) fn hash_files(hasher: &mut Hasher, files: &[PathBuf]) -> Result<()> {
    hasher.update(&(files.len() as u64).to_le_bytes());

    for file in files {
        let path = file.as_os_str().as_encoded_bytes();
        hasher.update(&(path.len() as u64).to_le_bytes());
        hasher.update(path);
        hash_file(hasher, file)?;
    }
    Ok(())
}

pub(super) fn hash_file(hasher: &mut Hasher, file: &Path) -> Result<()> {
    let size = metadata(file)
        .with_context(|| format!("failed to read metadata for {}", file.display()))?
        .len();
    hasher.update(&size.to_le_bytes());
    let file_handle =
        File::open(file).with_context(|| format!("failed to open {}", file.display()))?;
    hasher
        .update_reader(file_handle)
        .with_context(|| format!("failed to read {} while hashing", file.display()))?;
    Ok(())
}
