// SPDX-License-Identifier: Apache-2.0

//! Atomically publish managed provider files on the guest's read-only bind mount.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rustix::fs::{CWD, RenameFlags, renameat_with};

use crate::provider_files::{ProviderFiles, validate_path};

const PUBLISHED: &str = "providers";
const INACTIVE: &str = ".providers.next";

/// Two permanent directories on the guest's read-only provider mount.
/// A lookup can hold either directory long after publication switches.
pub struct ProviderFilesStage {
    base_dir: PathBuf,
    writer: Mutex<()>,
}

/// Dropping a staged update discards its files without changing either directory.
pub struct StagedProviderGeneration<'a> {
    base_dir: &'a Path,
    staged: tempfile::TempDir,
    paths: BTreeSet<PathBuf>,
    _guard: MutexGuard<'a, ()>,
}

impl ProviderFilesStage {
    /// Start with empty directories on the fresh provider tmpfs.
    pub fn initialize(base_dir: PathBuf) -> io::Result<Self> {
        for name in [PUBLISHED, INACTIVE] {
            let dir = base_dir.join(name);
            fs::create_dir(&dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
        }
        Ok(Self {
            base_dir,
            writer: Mutex::new(()),
        })
    }

    /// Prepare all file contents before touching the inactive directory.
    pub fn stage(
        &self,
        files: &HashMap<String, String>,
    ) -> io::Result<StagedProviderGeneration<'_>> {
        ProviderFiles::validate(files)?;
        let guard = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let staged = tempfile::tempdir_in(&self.base_dir)?;
        let mut paths = BTreeSet::new();
        let mut entries: Vec<_> = files.iter().collect();
        entries.sort_unstable_by_key(|(path, _)| *path);
        for (guest_path, content) in entries {
            let (provider, name) = validate_path(guest_path)?;
            let path = Path::new(provider).join(name);
            fs::create_dir_all(staged.path().join(provider))?;
            let mut file = File::create(staged.path().join(&path))?;
            file.write_all(content.as_bytes())?;
            file.set_permissions(fs::Permissions::from_mode(0o444))?;
            paths.insert(path);
        }
        Ok(StagedProviderGeneration {
            base_dir: &self.base_dir,
            staged,
            paths,
            _guard: guard,
        })
    }
}

impl StagedProviderGeneration<'_> {
    /// Publish the complete tree with one exchange. Readers may already have
    /// resolved either directory component, so never unlink a surviving name
    /// or truncate a file when reusing the inactive tree.
    pub fn commit(self) -> io::Result<usize> {
        let published = self.base_dir.join(PUBLISHED);
        let inactive = self.base_dir.join(INACTIVE);
        for path in &self.paths {
            let dest = inactive.join(path);
            if let Some(dir) = dest.parent() {
                fs::create_dir_all(dir)?;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
            }
            fs::rename(self.staged.path().join(path), dest)?;
        }
        self.prune(&inactive)?;
        renameat_with(CWD, &inactive, CWD, &published, RenameFlags::EXCHANGE)?;
        // Publication has succeeded. Retry any failed cleanup before reuse.
        let _ = self.prune(&inactive);
        Ok(self.paths.len())
    }

    fn prune(&self, root: &Path) -> io::Result<()> {
        for provider in fs::read_dir(root)? {
            let provider = provider?;
            let mut empty = true;
            for file in fs::read_dir(provider.path())? {
                let file = file?;
                let path = PathBuf::from(provider.file_name()).join(file.file_name());
                if self.paths.contains(&path) {
                    empty = false;
                } else {
                    fs::remove_file(file.path())?;
                }
            }
            if empty {
                fs::remove_dir(provider.path())?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd as _;

    #[test]
    fn refresh_preserves_in_flight_lookups_across_directory_reuse() {
        let root = tempfile::tempdir().unwrap();
        let stage = ProviderFilesStage::initialize(root.path().to_path_buf()).unwrap();
        let publish = |value: &str| {
            let files = HashMap::from([(
                "/run/openshell/providers/acme/config".into(),
                value.to_owned(),
            )]);
            stage.stage(&files).unwrap().commit().unwrap();
        };
        publish("first");
        // Pause lookup at each directory component before opening the file.
        let providers = root.path().join("providers");
        let dir = File::open(&providers).unwrap();
        let acme = File::open(providers.join("acme")).unwrap();
        for value in ["second", "third", "fourth"] {
            publish(value);
            assert_eq!(
                fs::read_to_string(providers.join("acme/config")).unwrap(),
                value
            );
            for (fd, path) in [(&dir, "acme/config"), (&acme, "config")] {
                let path = format!("/proc/self/fd/{}/{path}", fd.as_raw_fd());
                let contents = fs::read_to_string(path).unwrap();
                assert!(matches!(
                    contents.as_str(),
                    "first" | "second" | "third" | "fourth"
                ));
            }
        }
    }

    #[test]
    fn unpublished_generations_are_discarded_and_empty_snapshots_clear_files() {
        let root = tempfile::tempdir().unwrap();
        let stage = ProviderFilesStage::initialize(root.path().to_path_buf()).unwrap();
        let file = root.path().join(PUBLISHED).join("acme/config");
        let files = HashMap::from([(
            "/run/openshell/providers/acme/config".into(),
            "initial".into(),
        )]);
        assert_eq!(stage.stage(&files).unwrap().commit().unwrap(), 1);
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o444
        );

        let empty = HashMap::new();
        drop(stage.stage(&empty).unwrap());
        assert_eq!(fs::read_to_string(&file).unwrap(), "initial");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);

        assert_eq!(stage.stage(&empty).unwrap().commit().unwrap(), 0);
        assert!(!file.exists());
        assert!(!root.path().join(INACTIVE).join("acme").exists());
    }
}
