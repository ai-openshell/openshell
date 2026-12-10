// SPDX-License-Identifier: Apache-2.0

//! Firecracker runtime backend and fence-evidence validator.
//!
//! All Firecracker-specific code lives in this crate: machine configuration,
//! kernel boot arguments (`pci=off`, serial console), jailer confinement,
//! vsock `CONNECT` graceful stop, process discovery coordinates, and the
//! `openshell.firecracker.fence.v1` evidence schema + validator.

pub mod config;
pub mod evidence;

#[cfg(target_os = "linux")]
mod backend;

#[cfg(target_os = "linux")]
pub use crate::backend::{BASE_BOOT_ARGS, CONTROL_SOCKET, FirecrackerBackend, machine_config};

/// Backend identifier advertised in `NodeStatus.backend.name`.
pub const BACKEND_NAME: &str = "firecracker";
