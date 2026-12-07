// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! CRI compute driver: runs sandboxes directly on containerd or CRI-O
//! through the Kubernetes Container Runtime Interface.

#![allow(clippy::result_large_err)]

pub mod client;
mod config;
mod driver;
mod grpc;
mod image;
pub mod isolation;
pub mod launch;
pub mod otel_tracing;
pub mod spec;
pub mod state;

/// Generated CRI v1 client and server stubs.
pub mod cri {
    #![allow(
        clippy::all,
        clippy::pedantic,
        clippy::nursery,
        unused_qualifications,
        rust_2018_idioms
    )]
    tonic::include_proto!("runtime.v1");
}

pub use config::{CriComputeConfig, DEFAULT_STATE_DIR};
pub use driver::CriComputeDriver;
pub use grpc::ComputeDriverService;
