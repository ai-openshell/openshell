// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;
use std::process::Stdio;

use anyhow::{Context, Result, ensure};
use directories::ProjectDirs;
use tokio::process::Command;

use crate::config::Environment;

/// The environment's setup disk, built by Nix or substituted from a binary
/// cache. A garbage collector root keeps it, since cached install layers are
/// overlays on it.
pub async fn setup(environment: &Environment) -> Result<PathBuf> {
    let project_dirs = ProjectDirs::from("com", "nvidia", "tmachine").unwrap();
    let roots = project_dirs.cache_dir().join("gcroots");
    std::fs::create_dir_all(&roots).with_context(|| format!("create {}", roots.display()))?;
    let output = Command::new("nix-store")
        .arg("--realise")
        .arg(&environment.setup.layer)
        .arg("--add-root")
        .arg(roots.join(&environment.name))
        .stderr(Stdio::inherit())
        .output()
        .await
        .context("run nix-store --realise")?;
    ensure!(
        output.status.success(),
        "nix-store --realise {} exited with {}",
        environment.setup.layer.display(),
        output.status
    );
    let stdout = String::from_utf8(output.stdout).context("read nix-store output")?;
    let disk = stdout.lines().next().with_context(|| {
        format!(
            "nix-store printed no output path for {}",
            environment.setup.layer.display()
        )
    })?;
    std::fs::canonicalize(disk).with_context(|| format!("resolve {disk}"))
}
