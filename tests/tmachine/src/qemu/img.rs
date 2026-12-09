// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use tokio::process::Command;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BackingFormat {
    Raw,
    Qcow2,
}

impl BackingFormat {
    pub(super) fn from_path(path: &Path) -> Self {
        match path.extension().and_then(|e| e.to_str()) {
            Some("ext4" | "raw" | "img") => Self::Raw,
            _ => Self::Qcow2,
        }
    }

    fn as_qemu_arg(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Qcow2 => "qcow2",
        }
    }
}

pub(super) struct QemuImage {
    path: PathBuf,
}

impl QemuImage {
    pub(super) async fn create(base_image: &Path, path: PathBuf) -> Result<Self> {
        if path.exists() {
            return Ok(Self { path });
        }

        let format = BackingFormat::from_path(base_image);
        let base_image = std::fs::canonicalize(base_image)
            .with_context(|| format!("canonicalize backing disk {}", base_image.display()))?;
        let status = Command::new("qemu-img")
            .args(["create", "-f", "qcow2", "-F", format.as_qemu_arg(), "-b"])
            .arg(&base_image)
            .arg(&path)
            .status()
            .await
            .context("run qemu-img create")?;

        ensure!(
            status.success(),
            "qemu-img create failed for {} (backing {}): {status}",
            path.display(),
            base_image.display()
        );
        Ok(Self { path })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}
