// SPDX-License-Identifier: Apache-2.0

//! The read-only guest runtime disk shared by every VM instance on a node.
//!
//! It is the VM's boot root and contains only `openshell-sandboxd-vm-init` and the
//! static `openshell-sandbox`. The disk is content-addressed by the SHA-256 of
//! both binaries, so upgrading either produces a new disk while running
//! instances keep the one they booted with.

use std::path::{Path, PathBuf};

use crate::ext4::{Ext4Tools, Ownership, OwnershipMap};

#[derive(Clone, Debug)]
pub struct RuntimeDisk {
    pub path: PathBuf,
    /// `sha256:<hex>` over the init and sandbox binaries.
    pub digest: String,
}

fn sha256_file(path: &Path) -> anyhow::Result<[u8; 32]> {
    let bytes =
        std::fs::read(path).map_err(|error| anyhow::anyhow!("read {}: {error}", path.display()))?;
    Ok(openshell_crypto::sha256(&bytes)?)
}

/// Build (or reuse) the runtime disk for `init` and `sandbox` under
/// `directory`.
pub fn ensure_runtime_disk(
    directory: &Path,
    init: &Path,
    sandbox: &Path,
) -> anyhow::Result<RuntimeDisk> {
    let mut combined = Vec::with_capacity(64);
    combined.extend_from_slice(&sha256_file(init)?);
    combined.extend_from_slice(&sha256_file(sandbox)?);
    let digest = hex::encode(openshell_crypto::sha256(&combined)?);
    let path = directory.join(format!("runtime-{}.ext4", &digest[..16]));
    let result = RuntimeDisk {
        path: path.clone(),
        digest: format!("sha256:{digest}"),
    };
    if path.exists() {
        return Ok(result);
    }
    std::fs::create_dir_all(directory)?;
    let scratch = tempdir_in(directory)?;
    let tree = scratch.join("tree");
    for subdir in ["proc", "sys", "dev", "run", "opt/openshell/bin"] {
        std::fs::create_dir_all(tree.join(subdir))?;
    }
    std::fs::copy(init, tree.join("init"))?;
    std::fs::copy(sandbox, tree.join("opt/openshell/bin/openshell-sandbox"))?;
    let mut ownership = OwnershipMap::new();
    for (entry_path, mode) in [
        ("/init", 0o100_555),
        ("/opt/openshell/bin/openshell-sandbox", 0o100_555),
        ("/opt", 0o040_755),
        ("/opt/openshell", 0o040_755),
        ("/opt/openshell/bin", 0o040_755),
        ("/proc", 0o040_555),
        ("/sys", 0o040_555),
        ("/dev", 0o040_755),
        ("/run", 0o040_755),
    ] {
        ownership.insert(
            entry_path.to_string(),
            Ownership {
                uid: 0,
                gid: 0,
                mode,
            },
        );
    }
    let content = std::fs::metadata(init)?.len() + std::fs::metadata(sandbox)?.len();
    let partial = scratch.join("runtime.ext4");
    Ext4Tools::default().build_image(
        &tree,
        &partial,
        crate::ext4::image_size_mib(content),
        "osnd-runtime",
        &ownership,
    )?;
    std::fs::rename(&partial, &path)?;
    let _ = std::fs::remove_dir_all(&scratch);
    Ok(result)
}

fn tempdir_in(directory: &Path) -> std::io::Result<PathBuf> {
    let path = directory.join(format!(".build-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&path)?;
    Ok(path)
}
