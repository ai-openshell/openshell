// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use blake3::Hasher;

use super::layer::hash_file;

/// An environment's boot files, prepared by the caller (the Nix wrappers
/// build `tmachine-envs.<environment>`): the qcow2 setup disk, the distro
/// kernel and initrd, and the read-only inputs disk if the environment has
/// one.
#[derive(Clone, Debug)]
pub struct EnvironmentDisk {
    dir: PathBuf,
}

impl EnvironmentDisk {
    /// Use the environment directory `dir`, which must hold `rootfs.qcow2`,
    /// `vmlinuz` and `initrd`, and may hold `inputs.ext4`.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        let dir = dir
            .canonicalize()
            .with_context(|| format!("environment directory {}", dir.display()))?;
        for file in ["rootfs.qcow2", "vmlinuz", "initrd"] {
            ensure!(
                dir.join(file).is_file(),
                "environment directory {} has no {file}",
                dir.display()
            );
        }
        Ok(Self { dir })
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Identifies the environment's files, for the install cache: the Nix
    /// store path, which changes whenever they do, or else a hash of the
    /// files.
    pub(super) fn identity(&self) -> Result<Vec<u8>> {
        if self.dir.starts_with("/nix/store") {
            return Ok(self.dir.as_os_str().as_encoded_bytes().to_vec());
        }
        let mut hasher = Hasher::new();
        let files = [
            Some(self.rootfs()),
            Some(self.kernel()),
            Some(self.initrd()),
            self.inputs(),
        ];
        for file in files.into_iter().flatten() {
            hash_file(&mut hasher, &file).with_context(|| format!("hash {}", file.display()))?;
        }
        Ok(hasher.finalize().as_bytes().to_vec())
    }

    pub fn rootfs(&self) -> PathBuf {
        self.dir.join("rootfs.qcow2")
    }

    pub(super) fn kernel(&self) -> PathBuf {
        self.dir.join("vmlinuz")
    }

    pub(super) fn initrd(&self) -> PathBuf {
        self.dir.join("initrd")
    }

    pub(super) fn inputs(&self) -> Option<PathBuf> {
        let inputs = self.dir.join("inputs.ext4");
        inputs.exists().then_some(inputs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_requires_the_boot_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(EnvironmentDisk::open(dir.path()).is_err());
        for file in ["rootfs.qcow2", "vmlinuz", "initrd"] {
            std::fs::write(dir.path().join(file), file).unwrap();
        }
        let disk = EnvironmentDisk::open(dir.path()).unwrap();
        assert!(disk.inputs().is_none());
    }

    #[test]
    fn identity_outside_the_store_changes_with_the_files() {
        let dir = tempfile::tempdir().unwrap();
        for file in ["rootfs.qcow2", "vmlinuz", "initrd"] {
            std::fs::write(dir.path().join(file), file).unwrap();
        }
        let disk = EnvironmentDisk::open(dir.path()).unwrap();
        let before = disk.identity().unwrap();
        std::fs::write(dir.path().join("rootfs.qcow2"), "changed").unwrap();
        assert_ne!(before, disk.identity().unwrap());
    }
}
