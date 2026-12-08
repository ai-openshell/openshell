// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, bail, ensure};
use tokio::process::Command;

use crate::config::Environment;

/// The environment's setup disk, built by Nix or substituted from a binary
/// cache.
pub async fn setup(environment: &Environment) -> Result<PathBuf> {
    realise_nix_path(
        &environment.layer,
        &format!(".#tmachine-layers.{}", environment.name),
    )
    .await
}

/// Ensure a Nix store path is present locally, substituting directly from a
/// configured binary cache before falling back to `nix build <installable>`.
pub(super) async fn realise_nix_path(store_path: &Path, installable: &str) -> Result<PathBuf> {
    realise_nix_path_with(store_path, installable, Path::new("nix")).await
}

async fn realise_nix_path_with(
    store_path: &Path,
    installable: &str,
    nix_bin: &Path,
) -> Result<PathBuf> {
    // Fast path: realise the store path directly from the local store or a
    // configured binary cache (Cachix) without evaluating the flake. Fall back
    // to building the flake installable only on a cache miss (or transient
    // substitution failure).
    let resolved = if store_path.exists() {
        realise_store_path(nix_bin, store_path, true).await?
    } else if let Ok(path) = realise_store_path(nix_bin, store_path, false).await {
        path
    } else {
        build_installable(nix_bin, installable).await?
    };

    let canonical = std::fs::canonicalize(&resolved)
        .with_context(|| format!("resolve {}", resolved.display()))?;
    let expected = std::fs::canonicalize(store_path)
        .with_context(|| format!("resolve expected store path {}", store_path.display()))?;
    ensure!(
        canonical == expected,
        "realised {} for {installable}, expected {}",
        canonical.display(),
        expected.display()
    );
    Ok(canonical)
}

async fn realise_store_path(
    nix_bin: &Path,
    store_path: &Path,
    inherit_stderr: bool,
) -> Result<PathBuf> {
    let output = Command::new(nix_bin)
        .arg("build")
        .arg("--no-link")
        .arg("--print-out-paths")
        .arg(store_path)
        .stderr(if inherit_stderr {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .kill_on_drop(true)
        .output()
        .await
        .context("run nix build on store path")?;
    ensure!(
        output.status.success(),
        "nix build {} exited with {}",
        store_path.display(),
        output.status
    );
    first_output_line(output.stdout, "nix build")
}

async fn build_installable(nix_bin: &Path, installable: &str) -> Result<PathBuf> {
    let repo_root = find_repo_root()?;
    let output = Command::new(nix_bin)
        .current_dir(&repo_root)
        .arg("build")
        .arg("--no-link")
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

pub(super) fn find_repo_root() -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("read current directory")?;
    for dir in cwd.ancestors() {
        if dir.join("flake.nix").is_file() {
            return Ok(dir.to_path_buf());
        }
    }
    bail!(
        "could not locate flake.nix above {} to build tmachine layers",
        cwd.display()
    )
}

pub(super) fn first_output_line(stdout: Vec<u8>, tool: &str) -> Result<PathBuf> {
    let stdout = String::from_utf8(stdout).with_context(|| format!("read {tool} output"))?;
    let line = stdout
        .lines()
        .next()
        .with_context(|| format!("{tool} printed no output path"))?;
    Ok(PathBuf::from(line))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use super::*;

    fn write_executable(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn realise_resolves_expected_store_path() {
        let dir = tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir_all(&store).unwrap();

        let expected =
            store.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tmachine-setup-ubuntu-k3s.qcow2");
        std::fs::write(&expected, b"setup").unwrap();

        let nix_stub = dir.path().join("nix-stub");
        write_executable(
            &nix_stub,
            "#!/bin/sh\nset -eu\n# args: build --no-link --print-out-paths <target>\nprintf '%s\\n' \"$4\"\n",
        );

        let resolved = realise_nix_path_with(&expected, ".#tmachine-layers.ubuntu-k3s", &nix_stub)
            .await
            .unwrap();

        assert_eq!(resolved, std::fs::canonicalize(&expected).unwrap());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn realise_rejects_mismatched_store_path() {
        let dir = tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir_all(&store).unwrap();

        let expected = store.join("11111111111111111111111111111111-expected.qcow2");
        let wrong = store.join("22222222222222222222222222222222-wrong.qcow2");
        std::fs::write(&expected, b"expected").unwrap();
        std::fs::write(&wrong, b"wrong").unwrap();

        let nix_stub = dir.path().join("nix-wrong");
        write_executable(
            &nix_stub,
            &format!("#!/bin/sh\nset -eu\nprintf '%s\\n' '{}'\n", wrong.display()),
        );

        let err = realise_nix_path_with(&expected, ".#tmachine-layers.ubuntu-k3s", &nix_stub)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("expected"),
            "unexpected error: {err:#}"
        );
    }
}
