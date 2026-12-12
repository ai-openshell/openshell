// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, bail, ensure};
use blake3::Hasher;

use super::layer::hash_file;

/// The environment variable naming a program that prints an environment's
/// directory, given its name (see [`EnvironmentDisk::resolve`]).
pub const RESOLVE_ENVIRONMENT: &str = "TMACHINE_RESOLVE_ENVIRONMENT";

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

    /// Use `dir` if given; otherwise run the program named by
    /// [`RESOLVE_ENVIRONMENT`] with the environment's name as its only
    /// argument and use the directory it prints. The Nix wrappers set it to
    /// a script that builds `tmachine-envs.<environment>`.
    pub fn resolve(environment: &str, dir: Option<&Path>) -> Result<Self> {
        if let Some(dir) = dir {
            return Self::open(dir);
        }
        let resolver = std::env::var_os(RESOLVE_ENVIRONMENT).with_context(|| {
            format!(
                "no environment directory: pass --environment-dir, or set {RESOLVE_ENVIRONMENT} \
                 to a program that prints it (`nix run .#tmachine` and \
                 `.#openshell-test-runner` do)"
            )
        })?;
        Self::resolve_with(Path::new(&resolver), environment)
    }

    fn resolve_with(resolver: &Path, environment: &str) -> Result<Self> {
        let output = std::process::Command::new(resolver)
            .arg(environment)
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output()
            .with_context(|| format!("run {}", resolver.display()))?;
        ensure!(
            output.status.success(),
            "{} {environment} failed ({})",
            resolver.display(),
            output.status
        );
        let stdout = String::from_utf8(output.stdout).context("resolver output is not UTF-8")?;
        let mut lines = stdout.lines().filter(|line| !line.trim().is_empty());
        let (Some(dir), None) = (lines.next(), lines.next()) else {
            bail!(
                "{} {environment} must print one directory, printed {stdout:?}",
                resolver.display()
            );
        };
        Self::open(dir.trim())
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

    fn boot_files(dir: &Path) {
        for file in ["rootfs.qcow2", "vmlinuz", "initrd"] {
            std::fs::write(dir.join(file), file).unwrap();
        }
    }

    fn resolver(dir: &Path, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("resolve");
        std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn resolve_runs_the_resolver_with_the_name() {
        let env = tempfile::tempdir().unwrap();
        boot_files(env.path());
        let bin = tempfile::tempdir().unwrap();
        // Prints the directory only for the expected name, passed as one
        // argument even with shell metacharacters in it.
        let script = format!(
            "[ \"$#\" = 1 ] && [ \"$1\" = 'a b;$(x)' ] && echo {}",
            env.path().display()
        );
        let disk =
            EnvironmentDisk::resolve_with(&resolver(bin.path(), &script), "a b;$(x)").unwrap();
        assert_eq!(disk.path(), env.path().canonicalize().unwrap());
    }

    #[test]
    fn resolve_fails_on_a_failing_or_ambiguous_resolver() {
        let bin = tempfile::tempdir().unwrap();
        let failing = resolver(bin.path(), "exit 3");
        assert!(EnvironmentDisk::resolve_with(&failing, "env").is_err());
        let two = tempfile::tempdir().unwrap();
        let ambiguous = resolver(two.path(), "echo /a; echo /b");
        assert!(EnvironmentDisk::resolve_with(&ambiguous, "env").is_err());
    }

    #[test]
    fn resolve_prefers_the_given_directory() {
        let env = tempfile::tempdir().unwrap();
        boot_files(env.path());
        let disk = EnvironmentDisk::resolve("any", Some(env.path())).unwrap();
        assert_eq!(disk.path(), env.path().canonicalize().unwrap());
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
