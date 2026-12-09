// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, bail, ensure};
use tempfile::{TempDir, tempdir};
use tokio::process::Command;

use crate::config::Environment;

/// A Nix store path kept alive by an operation-scoped indirect GC root
/// (`nix build --out-link`) inside a private temporary directory.
///
/// Dropping this handle removes the symlink so Nix GC can reclaim the store
/// object once the operation or VM session finishes.
#[derive(Debug)]
pub(super) struct RootedPath {
    path: PathBuf,
    _root_dir: TempDir,
}

impl RootedPath {
    pub(super) fn new(path: PathBuf, root_dir: TempDir) -> Self {
        Self {
            path,
            _root_dir: root_dir,
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    pub(super) fn root_dir(&self) -> &Path {
        self._root_dir.path()
    }

    pub(super) fn into_path(self) -> PathBuf {
        self.path
    }
}

/// The environment's setup disk, built by Nix or substituted from a binary
/// cache.
pub async fn setup(environment: &Environment) -> Result<PathBuf> {
    Ok(setup_rooted(environment).await?.into_path())
}

/// Realise the environment's setup disk and keep it pinned with an
/// operation-scoped GC root until the returned handle is dropped.
pub(super) async fn setup_rooted(environment: &Environment) -> Result<RootedPath> {
    realise_nix_path_rooted(
        &environment.layer,
        &format!(".#tmachine-layers.{}", environment.name),
    )
    .await
}

/// Ensure a Nix store path is present locally and pinned with an
/// operation-scoped GC root, substituting directly from a configured binary
/// cache before falling back to `nix build <installable>`.
pub(super) async fn realise_nix_path_rooted(
    store_path: &Path,
    installable: &str,
) -> Result<RootedPath> {
    realise_nix_path_with(store_path, installable, Path::new("nix")).await
}

/// Pin an existing store path with an operation-scoped GC root so Nix garbage
/// collection cannot remove it while an install build is running.
pub(super) async fn pin_store_path(nix_bin: &Path, store_path: &Path) -> Result<RootedPath> {
    let root_dir = tempdir().context("create Nix GC root directory")?;
    let root_link = root_dir.path().join("root");
    let resolved = realise_store_path(nix_bin, store_path, &root_link, true).await?;
    verify_rooted_path(
        &resolved,
        &root_link,
        store_path,
        &store_path.display().to_string(),
    )?;
    let canonical = std::fs::canonicalize(&resolved)
        .with_context(|| format!("resolve {}", resolved.display()))?;
    Ok(RootedPath::new(canonical, root_dir))
}

pub(super) async fn realise_nix_path_with(
    store_path: &Path,
    installable: &str,
    nix_bin: &Path,
) -> Result<RootedPath> {
    let root_dir = tempdir().context("create Nix GC root directory")?;
    let store_link = root_dir.path().join("store-root");
    let build_link = root_dir.path().join("build-root");

    // Fast path: realise and root the store path directly from the local store
    // or a configured binary cache (Cachix) without evaluating the flake. Fall
    // back to building the flake installable on a cache miss or if the object
    // was just garbage-collected.
    let (resolved, root_link) =
        if let Ok(path) = realise_store_path(nix_bin, store_path, &store_link, false).await {
            (path, store_link)
        } else {
            let path = build_installable(nix_bin, installable, &build_link).await?;
            (path, build_link)
        };

    verify_rooted_path(&resolved, &root_link, store_path, installable)?;
    let canonical = std::fs::canonicalize(&resolved)
        .with_context(|| format!("resolve {}", resolved.display()))?;
    Ok(RootedPath::new(canonical, root_dir))
}

pub(super) fn verify_rooted_path(
    resolved: &Path,
    root_link: &Path,
    expected_path: &Path,
    label: &str,
) -> Result<()> {
    let canonical = std::fs::canonicalize(resolved)
        .with_context(|| format!("resolve {}", resolved.display()))?;
    let rooted = std::fs::canonicalize(root_link)
        .with_context(|| format!("resolve GC root {}", root_link.display()))?;
    let expected = std::fs::canonicalize(expected_path)
        .with_context(|| format!("resolve expected store path {}", expected_path.display()))?;
    ensure!(
        canonical == expected,
        "realised {} for {label}, expected {}",
        canonical.display(),
        expected.display()
    );
    ensure!(
        rooted == expected,
        "GC root {} points to {} for {label}, expected {}",
        root_link.display(),
        rooted.display(),
        expected.display()
    );
    Ok(())
}

pub(super) async fn run_nix_capture_stdout(
    command: &mut Command,
    inherit_stderr: bool,
    context: &str,
) -> Result<(std::process::ExitStatus, Vec<u8>)> {
    // Use spawn + wait_with_output instead of Command::output because
    // Command::output overrides Stdio::inherit()/null() on stderr with a pipe.
    let output = command
        .stdout(Stdio::piped())
        .stderr(if inherit_stderr {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("spawn {context}"))?
        .wait_with_output()
        .await
        .with_context(|| format!("wait for {context}"))?;
    Ok((output.status, output.stdout))
}

async fn realise_store_path(
    nix_bin: &Path,
    store_path: &Path,
    root_link: &Path,
    inherit_stderr: bool,
) -> Result<PathBuf> {
    let mut command = Command::new(nix_bin);
    command
        .arg("build")
        .arg("--out-link")
        .arg(root_link)
        .arg("--print-out-paths")
        .arg(store_path);
    let (status, stdout) =
        run_nix_capture_stdout(&mut command, inherit_stderr, "nix build on store path").await?;
    ensure!(
        status.success(),
        "nix build {} exited with {}",
        store_path.display(),
        status
    );
    first_output_line(stdout, "nix build")
}

async fn build_installable(nix_bin: &Path, installable: &str, root_link: &Path) -> Result<PathBuf> {
    let repo_root = find_repo_root()?;
    let mut command = Command::new(nix_bin);
    command
        .current_dir(&repo_root)
        .arg("build")
        .arg("-L")
        .arg("--out-link")
        .arg(root_link)
        .arg("--print-out-paths")
        .arg(installable);
    let (status, stdout) = run_nix_capture_stdout(&mut command, true, "nix build").await?;
    ensure!(
        status.success(),
        "nix build {installable} exited with {status}"
    );
    first_output_line(stdout, "nix build")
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
    async fn realise_pins_expected_store_path_with_operation_scoped_root() {
        let dir = tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir_all(&store).unwrap();

        let expected =
            store.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tmachine-setup-ubuntu-k3s.qcow2");
        std::fs::write(&expected, b"setup").unwrap();

        let nix_stub = dir.path().join("nix-stub");
        write_executable(
            &nix_stub,
            "#!/bin/sh\nset -eu\n# args: build --out-link <link> --print-out-paths <target>\nln -s \"$5\" \"$3\"\nprintf '%s\\n' \"$5\"\n",
        );

        let rooted = realise_nix_path_with(&expected, ".#tmachine-layers.ubuntu-k3s", &nix_stub)
            .await
            .unwrap();

        let canonical_expected = std::fs::canonicalize(&expected).unwrap();
        assert_eq!(rooted.path(), canonical_expected.as_path());
        let root_link = rooted.root_dir().join("store-root");
        assert!(root_link.is_symlink());
        assert_eq!(
            std::fs::canonicalize(&root_link).unwrap(),
            canonical_expected
        );

        drop(rooted);
        assert!(!root_link.exists());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn concurrent_realisations_keep_independent_roots() {
        let dir = tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir_all(&store).unwrap();

        let first = store.join("11111111111111111111111111111111-tmachine-setup-ubuntu-k3s.qcow2");
        let second = store.join("22222222222222222222222222222222-tmachine-setup-ubuntu-k3s.qcow2");
        std::fs::write(&first, b"first").unwrap();
        std::fs::write(&second, b"second").unwrap();

        let barrier = dir.path().join("second-published");
        let nix_stub = dir.path().join("nix-barrier");
        write_executable(
            &nix_stub,
            &format!(
                "#!/bin/sh\nset -eu\nlink=\"$3\"\ntarget=\"$5\"\nln -s \"$target\" \"$link\"\nif [ \"$target\" = \"{}\" ]; then\n  for _ in $(seq 1 50); do\n    [ -e \"{}\" ] && break\n    sleep 0.02\n  done\nelse\n  : > \"{}\"\nfi\nprintf '%s\\n' \"$target\"\n",
                first.display(),
                barrier.display(),
                barrier.display(),
            ),
        );

        let (first_res, second_res) = tokio::join!(
            realise_nix_path_with(&first, ".#tmachine-layers.ubuntu-k3s", &nix_stub),
            realise_nix_path_with(&second, ".#tmachine-layers.ubuntu-k3s", &nix_stub),
        );
        let first_rooted = first_res.unwrap();
        let second_rooted = second_res.unwrap();

        assert_eq!(
            first_rooted.path(),
            std::fs::canonicalize(&first).unwrap().as_path()
        );
        assert_eq!(
            second_rooted.path(),
            std::fs::canonicalize(&second).unwrap().as_path()
        );
        let first_link = first_rooted.root_dir().join("store-root");
        let second_link = second_rooted.root_dir().join("store-root");
        assert_ne!(first_link, second_link);
        assert_eq!(
            std::fs::canonicalize(&first_link).unwrap(),
            std::fs::canonicalize(&first).unwrap()
        );
        assert_eq!(
            std::fs::canonicalize(&second_link).unwrap(),
            std::fs::canonicalize(&second).unwrap()
        );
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
            &format!(
                "#!/bin/sh\nset -eu\nln -s '{}' \"$3\"\nprintf '%s\\n' '{}'\n",
                wrong.display(),
                wrong.display()
            ),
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
