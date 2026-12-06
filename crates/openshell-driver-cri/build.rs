// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-env-changed=PROTOC");
    let proto_root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?).join("proto");
    let api = proto_root.join("api.proto");
    println!("cargo:rerun-if-changed={}", api.display());

    let mut config = tonic_prost_build::Config::new();
    // A caller-supplied PROTOC is used as-is; otherwise use the vendored one.
    if std::env::var_os("PROTOC").is_none() {
        config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    }
    // The fake runtime in the tests serves the generated server stubs and
    // implements only the RPCs the driver calls.
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .generate_default_stubs(true)
        .compile_with_config(config, &[api], &[proto_root])?;
    Ok(())
}
