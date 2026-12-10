// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, ensure};
use tokio::process::Command;

use crate::config::Environment;

/// An environment's boot files, built by the flake's
/// `tmachine-envs.<environment>` attribute: the sparse `rootfs.ext4` setup
/// disk assembled from its layers, the distro kernel and initrd, and its
/// read-only inputs disk if it has one.
#[derive(Clone, Debug)]
pub struct EnvironmentDisk {
    dir: PathBuf,
}

impl EnvironmentDisk {
    /// The Nix store path of the environment's boot files. It changes
    /// whenever the disk's contents would.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    pub fn rootfs(&self) -> PathBuf {
        self.dir.join("rootfs.ext4")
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

/// Build (or reuse) the environment's boot files with Nix. Nix fetches only
/// this environment's base image, layers and inputs disk, and assembles the
/// setup disk locally.
pub async fn setup(environment: &Environment) -> Result<EnvironmentDisk> {
    let root = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .stderr(Stdio::inherit())
        .output()
        .await
        .context("find the repository root with git")?;
    ensure!(
        root.status.success(),
        "tmachine must run inside the OpenShell repository"
    );
    let root = String::from_utf8(root.stdout).context("repository root is not UTF-8")?;
    let installable = format!("{}#tmachine-envs.{}", root.trim(), environment.name);

    let output = Command::new("nix")
        .args(["build", "--no-link", "--print-out-paths", &installable])
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .await
        .context("run nix build")?;
    ensure!(
        output.status.success(),
        "nix build {installable} failed ({})",
        output.status
    );
    let dir = String::from_utf8(output.stdout).context("nix build output is not UTF-8")?;
    Ok(EnvironmentDisk {
        dir: PathBuf::from(dir.trim()),
    })
}
