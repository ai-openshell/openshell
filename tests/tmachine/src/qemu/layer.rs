// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::fs::{File, metadata};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use blake3::Hasher;
use directories::ProjectDirs;

use super::img::QemuImage;
use super::vm::{LAYER_POWER_OFF_TIMEOUT, QemuVm};

/// Where install layers are kept, under tmachine's cache directory.
const INSTALL_DISKS: &str = "disks/install";

pub(super) fn cache_dir() -> PathBuf {
    ProjectDirs::from("com", "nvidia", "tmachine")
        .unwrap()
        .cache_dir()
        .to_path_buf()
}

pub(super) async fn cached_layer(
    base_image: &Path,
    hash: &str,
    playbooks: &[PathBuf],
    inputs: &BTreeMap<String, PathBuf>,
) -> Result<PathBuf> {
    let disks_dir = cache_dir().join(INSTALL_DISKS);
    std::fs::create_dir_all(&disks_dir).unwrap();

    let disk = disks_dir.join(format!("{hash}.qcow2"));
    if disk.exists() {
        return Ok(disk);
    }

    let temporary_disk = disks_dir.join(format!("{hash}.tmp"));
    if temporary_disk.exists() {
        std::fs::remove_file(&temporary_disk).unwrap();
    }

    let image = QemuImage::create(base_image, temporary_disk.clone()).await;
    let vm = QemuVm::start(&image).await?;
    run_playbooks(playbooks, inputs).await?;
    // A layer is only cached after a clean power-off, so failing here is an
    // error rather than something to log and move past.
    vm.shutdown().await.context("power off the VM")?;
    vm.wait(LAYER_POWER_OFF_TIMEOUT).await?;

    std::fs::rename(temporary_disk, &disk).unwrap();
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
        if file.starts_with("/nix/store/") {
            // Nix store paths are immutable and name their contents; hashing by
            // path supports store directories (such as RPM sets) and avoids
            // reading multi-hundred-MB image archives on every run.
            let value = file.as_os_str().as_encoded_bytes();
            hasher.update(&(value.len() as u64).to_le_bytes());
            hasher.update(value);
        } else if file.exists() {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_inputs_hashes_nix_store_paths_without_opening_them() {
        let mut inputs = BTreeMap::new();
        inputs.insert(
            "spiffe_rpms".to_string(),
            PathBuf::from("/nix/store/00000000000000000000000000000000-fedora-spiffe-rpms"),
        );
        inputs.insert("environment_driver".to_string(), PathBuf::from("podman"));

        let mut first = Hasher::new();
        hash_inputs(&mut first, &inputs).unwrap();

        inputs.insert(
            "spiffe_rpms".to_string(),
            PathBuf::from("/nix/store/11111111111111111111111111111111-fedora-spiffe-rpms"),
        );
        let mut second = Hasher::new();
        hash_inputs(&mut second, &inputs).unwrap();

        assert_ne!(first.finalize(), second.finalize());
    }
}
