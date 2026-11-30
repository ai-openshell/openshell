// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Build script for openshell-driver-vm.
//!
//! This crate embeds the sandbox, host supervisor, and minimal libkrun runtime
//! artifacts it needs to boot VMs without a separate VM runtime binary.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::{env, fs};

fn main() {
    if env::var_os("CARGO_FEATURE_COMPUTE_DRIVER").is_none() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    embed_runtime_artifacts(&out_dir);
    write_guest_runtime_identity(&out_dir);
}

/// The guest runtime identity (`rootfs::sandbox_guest_runtime_identity`):
/// SHA-256 over the embedded sandbox, vm-init and umoci blobs and the guest
/// init script, exactly the bytes the crate embeds. It keys the image
/// cache, so a changed guest runtime invalidates cached root disks. Hashed
/// here once instead of in every image preparation worker, a fresh process
/// per sandbox launch.
fn write_guest_runtime_identity(out_dir: &Path) {
    const GUEST_INIT_SCRIPT: &str = "scripts/openshell-vm-sandbox-init.sh";
    println!("cargo:rerun-if-changed={GUEST_INIT_SCRIPT}");
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let mut hasher = Sha256::new();
    for path in [
        out_dir.join("openshell-sandbox.zst"),
        out_dir.join("openshell-vm-init.zst"),
        out_dir.join("umoci.zst"),
        manifest_dir.join(GUEST_INIT_SCRIPT),
    ] {
        let bytes = fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "read {} for the guest runtime identity: {e}",
                path.display()
            )
        });
        hasher.update(&bytes);
    }
    let identity = format!("{:x}", hasher.finalize());
    let path = out_dir.join("guest-runtime-identity");
    fs::write(&path, identity).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

fn embed_runtime_artifacts(out_dir: &Path) {
    println!("cargo:rerun-if-env-changed=OPENSHELL_VM_RUNTIME_COMPRESSED_DIR");

    if let Ok(dir) = env::var("OPENSHELL_VM_RUNTIME_COMPRESSED_DIR") {
        println!("cargo:rerun-if-changed={dir}");
        for name in &[
            "libkrun.so.zst",
            "libkrunfw.so.5.zst",
            "libkrun.dylib.zst",
            "libkrunfw.5.dylib.zst",
            "openshell-sandbox.zst",
            "openshell-supervisor.zst",
            "openshell-vm-init.zst",
            "umoci.zst",
        ] {
            println!("cargo:rerun-if-changed={dir}/{name}");
        }
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    let (libkrun_name, libkrunfw_name) = match target_os.as_str() {
        "macos" => ("libkrun.dylib", "libkrunfw.5.dylib"),
        "linux" => ("libkrun.so", "libkrunfw.so.5"),
        _ => {
            println!("cargo:warning=VM runtime not available for {target_os}-{target_arch}");
            generate_stub_resources(
                out_dir,
                &[
                    "libkrun",
                    "libkrunfw",
                    "openshell-sandbox.zst",
                    "openshell-supervisor.zst",
                    "openshell-vm-init.zst",
                    "umoci.zst",
                ],
            );
            return;
        }
    };

    let compressed_dir = if let Ok(dir) = env::var("OPENSHELL_VM_RUNTIME_COMPRESSED_DIR") {
        PathBuf::from(dir)
    } else {
        println!("cargo:warning=OPENSHELL_VM_RUNTIME_COMPRESSED_DIR not set");
        println!("cargo:warning=Run: mise run vm:setup && mise run vm:supervisor");
        generate_stub_resources(
            out_dir,
            &[
                &format!("{libkrun_name}.zst"),
                &format!("{libkrunfw_name}.zst"),
                "openshell-sandbox.zst",
                "openshell-supervisor.zst",
                "openshell-vm-init.zst",
                "umoci.zst",
            ],
        );
        return;
    };

    assert!(
        compressed_dir.is_dir(),
        "Compressed runtime dir not found: {}. Run: mise run vm:setup && mise run vm:supervisor",
        compressed_dir.display()
    );

    let files = [
        (format!("{libkrun_name}.zst"), format!("{libkrun_name}.zst")),
        (
            format!("{libkrunfw_name}.zst"),
            format!("{libkrunfw_name}.zst"),
        ),
        (
            "openshell-sandbox.zst".to_string(),
            "openshell-sandbox.zst".to_string(),
        ),
        (
            "openshell-supervisor.zst".to_string(),
            "openshell-supervisor.zst".to_string(),
        ),
        (
            "openshell-vm-init.zst".to_string(),
            "openshell-vm-init.zst".to_string(),
        ),
        ("umoci.zst".to_string(), "umoci.zst".to_string()),
    ];

    for (src_name, _) in &files {
        let src_path = compressed_dir.join(src_name);
        let metadata = fs::metadata(&src_path).unwrap_or_else(|e| {
            panic!(
                "Required compressed artifact unavailable: {}: {e}",
                src_path.display()
            )
        });
        assert!(
            metadata.is_file(),
            "Required compressed artifact is not a file: {}",
            src_path.display()
        );
        assert!(
            metadata.len() != 0,
            "Required compressed artifact is empty: {}",
            src_path.display()
        );
    }

    for (src_name, dst_name) in &files {
        let src_path = compressed_dir.join(src_name);
        let dst_path = out_dir.join(dst_name);

        if dst_path.exists() {
            let _ = fs::remove_file(&dst_path);
        }
        fs::copy(&src_path, &dst_path).unwrap_or_else(|e| {
            panic!(
                "Failed to copy {} to {}: {}",
                src_path.display(),
                dst_path.display(),
                e
            )
        });
        let size = fs::metadata(&dst_path).map_or(0, |m| m.len());
        println!("cargo:warning=Embedded {src_name}: {size} bytes");
    }
}

fn generate_stub_resources(out_dir: &Path, names: &[&str]) {
    for name in names {
        let path = out_dir.join(name);
        if !path.exists() {
            fs::write(&path, b"")
                .unwrap_or_else(|e| panic!("Failed to write stub {}: {}", path.display(), e));
        }
    }
}
