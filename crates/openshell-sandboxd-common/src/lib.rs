// SPDX-License-Identifier: Apache-2.0

//! Runtime-neutral types shared by `openshell-sandboxd`, `openshell-sandboxd-scheduler`,
//! and guest init binaries.
//!
//! This crate is deliberately free of TLS and async dependencies so static
//! guest init binaries can link it directly.

pub mod boot;
pub mod fence;
pub mod ids;
pub mod network;
pub mod resources;
