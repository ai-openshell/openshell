// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, bail, ensure};
use tokio::process::Command;

use crate::config::Environment;

use super::layer::cache_dir;

/// The environment's setup disk, built by Nix or substituted from a binary
/// cache. A garbage collector root keeps it, since cached install layers are
/// overlays on it.
pub async fn setup(environment: &Environment) -> Result<PathBuf> {
    let roots = cache_dir().join("gcroots");
    std::fs::create_dir_all(&roots).with_context(|| format!("create {}", roots.display()))?;
    let root = roots.join(&environment.name);

    // Fast path: the store path is already present locally (always true on CI
    // after `Prepare the setup disk`, and on repeat local runs) — pin a GC
    // root without evaluating the flake.
    let disk = if environment.layer.exists() {
        realise_store_path(&environment.layer, &root).await?
    } else {
        build_layer(&environment.name, &root).await?
    };

    std::fs::canonicalize(&disk).with_context(|| format!("resolve {}", disk.display()))
}

async fn realise_store_path(layer: &Path, root: &Path) -> Result<PathBuf> {
    let output = Command::new("nix-store")
        .arg("--realise")
        .arg(layer)
        .arg("--add-root")
        .arg(root)
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .output()
        .await
        .context("run nix-store --realise")?;
    ensure!(
        output.status.success(),
        "nix-store --realise {} exited with {}",
        layer.display(),
        output.status
    );
    first_output_line(output.stdout, "nix-store")
}

async fn build_layer(name: &str, root: &Path) -> Result<PathBuf> {
    let repo_root = find_repo_root()?;
    let installable = format!(".#tmachine-layers.{name}");
    let output = Command::new("nix")
        .current_dir(&repo_root)
        .arg("build")
        .arg("--out-link")
        .arg(root)
        .arg("--print-out-paths")
        .arg(&installable)
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .output()
        .await
        .context("run nix build")?;
    ensure!(
        output.status.success(),
        "nix build {installable} exited with {}",
        output.status
    );
    first_output_line(output.stdout, "nix build")
}

fn find_repo_root() -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("read current directory")?;
    for dir in cwd.ancestors() {
        if dir.join("flake.nix").is_file() {
            return Ok(dir.to_path_buf());
        }
    }
    bail!(
        "could not locate flake.nix above {} to build the setup layer",
        cwd.display()
    )
}

fn first_output_line(stdout: Vec<u8>, tool: &str) -> Result<PathBuf> {
    let stdout = String::from_utf8(stdout).with_context(|| format!("read {tool} output"))?;
    let line = stdout
        .lines()
        .next()
        .with_context(|| format!("{tool} printed no output path"))?;
    Ok(PathBuf::from(line))
}
