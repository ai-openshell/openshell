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
    realise_nix_path(
        &environment.layer,
        &format!(".#tmachine-layers.{}", environment.name),
        &environment.name,
    )
    .await
}

/// Ensure a Nix store path is present locally and pinned with a GC root.
pub(super) async fn realise_nix_path(
    store_path: &Path,
    installable: &str,
    root_name: &str,
) -> Result<PathBuf> {
    let roots = cache_dir().join("gcroots");
    std::fs::create_dir_all(&roots).with_context(|| format!("create {}", roots.display()))?;
    let root = roots.join(root_name);

    // Fast path: realise the store path directly from the local store or a
    // configured binary cache (Cachix) without evaluating the flake. Fall back
    // to `nix build` only on a cache miss (or transient substitution failure).
    let resolved = if store_path.exists() {
        realise_store_path(store_path, &root, true).await?
    } else if let Ok(path) = realise_store_path(store_path, &root, false).await {
        path
    } else {
        build_installable(installable, &root).await?
    };

    std::fs::canonicalize(&resolved).with_context(|| format!("resolve {}", resolved.display()))
}

async fn realise_store_path(
    store_path: &Path,
    root: &Path,
    inherit_stderr: bool,
) -> Result<PathBuf> {
    let output = Command::new("nix-store")
        .arg("--realise")
        .arg(store_path)
        .arg("--add-root")
        .arg(root)
        .stderr(if inherit_stderr {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .kill_on_drop(true)
        .output()
        .await
        .context("run nix-store --realise")?;
    ensure!(
        output.status.success(),
        "nix-store --realise {} exited with {}",
        store_path.display(),
        output.status
    );
    first_output_line(output.stdout, "nix-store")
}

async fn build_installable(installable: &str, root: &Path) -> Result<PathBuf> {
    let repo_root = find_repo_root()?;
    let output = Command::new("nix")
        .current_dir(&repo_root)
        .arg("build")
        .arg("--out-link")
        .arg(root)
        .arg("--print-out-paths")
        .arg(installable)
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
