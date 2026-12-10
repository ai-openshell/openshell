// SPDX-License-Identifier: Apache-2.0

//! ext4 images built with e2fsprogs.
//!
//! `mkfs.ext4 -d` copies a directory tree into a new filesystem without
//! mounting anything. Ownership and mode bits come from the source tree, which
//! is only exact when `openshell-sandboxd` extracts images as root. To produce
//! identical images in every case, the caller records the intended owner and
//! mode of every entry and this module applies them with `debugfs` after the
//! filesystem is built.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ownership {
    pub uid: u32,
    pub gid: u32,
    /// Full `st_mode` (file type and permission bits).
    pub mode: u32,
}

/// Intended metadata of entries, keyed by absolute in-image path.
pub type OwnershipMap = BTreeMap<String, Ownership>;

#[derive(Debug, thiserror::Error)]
pub enum Ext4Error {
    #[error("{tool} failed: {message}")]
    Tool { tool: &'static str, message: String },
    #[error("ext4 image I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("path cannot be expressed to debugfs: {0}")]
    Path(String),
}

pub struct Ext4Tools {
    pub mkfs: PathBuf,
    pub debugfs: PathBuf,
}

impl Default for Ext4Tools {
    fn default() -> Self {
        Self {
            mkfs: PathBuf::from("mkfs.ext4"),
            debugfs: PathBuf::from("debugfs"),
        }
    }
}

fn run(tool: &'static str, command: &mut Command) -> Result<(), Ext4Error> {
    let output = command.output().map_err(|error| Ext4Error::Tool {
        tool,
        message: error.to_string(),
    })?;
    if !output.status.success() {
        return Err(Ext4Error::Tool {
            tool,
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Size for an image holding `content_bytes` of files: content plus 25%
/// slack and a fixed allowance for filesystem metadata, rounded to MiB.
#[must_use]
pub fn image_size_mib(content_bytes: u64) -> u64 {
    let mib = content_bytes.div_ceil(1 << 20);
    mib + mib / 4 + 64
}

impl Ext4Tools {
    /// Build a read-only image of `source` at `output`. No journal: the image
    /// is immutable once built.
    pub fn build_image(
        &self,
        source: &Path,
        output: &Path,
        size_mib: u64,
        label: &str,
        ownership: &OwnershipMap,
    ) -> Result<(), Ext4Error> {
        if output.exists() {
            std::fs::remove_file(output)?;
        }
        let file = std::fs::File::create(output)?;
        file.set_len(size_mib * (1 << 20))?;
        drop(file);
        run(
            "mkfs.ext4",
            Command::new(&self.mkfs)
                .arg("-q")
                .arg("-F")
                .args(["-t", "ext4"])
                .args(["-O", "^has_journal"])
                .args(["-i", "8192"])
                .args(["-L", label])
                .args(["-E", "root_owner=0:0"])
                .arg("-d")
                .arg(source)
                .arg(output),
        )?;
        self.apply_ownership(output, ownership)
    }

    /// Create an empty writable filesystem of `size_mib` at `output`. The file
    /// is sparse, so unused space costs nothing on the host.
    pub fn create_writable(
        &self,
        output: &Path,
        size_mib: u64,
        label: &str,
    ) -> Result<(), Ext4Error> {
        let file = std::fs::File::create(output)?;
        file.set_len(size_mib * (1 << 20))?;
        drop(file);
        run(
            "mkfs.ext4",
            Command::new(&self.mkfs)
                .arg("-q")
                .arg("-F")
                .args(["-t", "ext4"])
                .args(["-L", label])
                .args([
                    "-E",
                    "root_owner=0:0,lazy_itable_init=1,lazy_journal_init=1",
                ])
                .arg(output),
        )
    }

    fn apply_ownership(&self, image: &Path, ownership: &OwnershipMap) -> Result<(), Ext4Error> {
        if ownership.is_empty() {
            return Ok(());
        }
        let mut script = tempfile_in(image)?;
        for (path, owner) in ownership {
            let quoted = debugfs_path(path)?;
            writeln!(script.1, "sif {quoted} uid {}", owner.uid)?;
            writeln!(script.1, "sif {quoted} gid {}", owner.gid)?;
            writeln!(script.1, "sif {quoted} mode 0{:o}", owner.mode)?;
        }
        script.1.flush()?;
        drop(script.1);
        let result = Command::new(&self.debugfs)
            .arg("-w")
            .arg("-f")
            .arg(&script.0)
            .arg(image)
            .output();
        let _ = std::fs::remove_file(&script.0);
        let output = result.map_err(|error| Ext4Error::Tool {
            tool: "debugfs",
            message: error.to_string(),
        })?;
        // debugfs reports per-command failures on stderr but exits 0.
        let stderr = String::from_utf8_lossy(&output.stderr);
        let failures = stderr
            .lines()
            .filter(|line| !line.starts_with("debugfs ") && !line.trim().is_empty())
            .collect::<Vec<_>>();
        if !output.status.success() || !failures.is_empty() {
            return Err(Ext4Error::Tool {
                tool: "debugfs",
                message: failures.join("; "),
            });
        }
        Ok(())
    }
}

fn tempfile_in(near: &Path) -> Result<(PathBuf, std::fs::File), Ext4Error> {
    let path = near.with_extension(format!("debugfs-{}", uuid::Uuid::new_v4().simple()));
    let file = std::fs::File::create(&path)?;
    Ok((path, file))
}

/// debugfs takes paths in double quotes; it has no escape for `"` or newline.
fn debugfs_path(path: &str) -> Result<String, Ext4Error> {
    if !path.starts_with('/') || path.contains('"') || path.contains('\n') {
        return Err(Ext4Error::Path(path.to_string()));
    }
    Ok(format!("\"{path}\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Missing e2fsprogs fails the test unless `OPENSHELL_SANDBOXD_ALLOW_SKIP` is
    /// set, so a PATH without `/usr/sbin` cannot turn these into silent passes.
    fn tools_available() -> bool {
        let present = Command::new("mkfs.ext4").arg("-V").output().is_ok()
            && Command::new("debugfs").arg("-V").output().is_ok();
        assert!(
            present || std::env::var_os("OPENSHELL_SANDBOXD_ALLOW_SKIP").is_some(),
            "mkfs.ext4/debugfs unavailable (is /usr/sbin on PATH?); set OPENSHELL_SANDBOXD_ALLOW_SKIP=1 to skip"
        );
        if !present {
            eprintln!("skipping: e2fsprogs unavailable");
        }
        present
    }

    #[test]
    fn images_carry_recorded_ownership_and_modes() {
        if !tools_available() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("tree");
        std::fs::create_dir_all(source.join("etc")).unwrap();
        std::fs::write(source.join("etc/shadow"), b"root:*:1::::::\n").unwrap();
        std::fs::write(source.join("tool"), b"#!/bin/sh\n").unwrap();
        let mut ownership = OwnershipMap::new();
        ownership.insert(
            "/etc/shadow".into(),
            Ownership {
                uid: 0,
                gid: 42,
                mode: 0o100_640,
            },
        );
        ownership.insert(
            "/tool".into(),
            Ownership {
                uid: 0,
                gid: 0,
                mode: 0o104_755,
            },
        );
        let image = directory.path().join("image.ext4");
        Ext4Tools::default()
            .build_image(&source, &image, 16, "test", &ownership)
            .unwrap();
        let stat = Command::new("debugfs")
            .args(["-R", "stat /etc/shadow"])
            .arg(&image)
            .output()
            .unwrap();
        let stat = String::from_utf8_lossy(&stat.stdout);
        assert!(stat.contains("Mode:  0640"), "{stat}");
        assert!(stat.contains("User:     0   Group:    42"), "{stat}");
        let stat = Command::new("debugfs")
            .args(["-R", "stat /tool"])
            .arg(&image)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&stat.stdout).contains("Mode:  04755"));
    }

    #[test]
    fn writable_disks_are_sparse_filesystems() {
        use std::os::unix::fs::MetadataExt as _;
        if !tools_available() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let disk = directory.path().join("data.ext4");
        Ext4Tools::default()
            .create_writable(&disk, 512, "data")
            .unwrap();
        let metadata = std::fs::metadata(&disk).unwrap();
        assert_eq!(metadata.len(), 512 << 20);
        assert!(
            metadata.blocks() * 512 < 64 << 20,
            "writable disk should be sparse"
        );
    }

    #[test]
    fn debugfs_paths_cannot_inject_commands() {
        assert!(debugfs_path("/a\"\nrm /").is_err());
        assert!(debugfs_path("relative").is_err());
        assert_eq!(debugfs_path("/a b").unwrap(), "\"/a b\"");
    }
}
