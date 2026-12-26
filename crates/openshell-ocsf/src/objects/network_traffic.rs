// SPDX-License-Identifier: Apache-2.0

//! OCSF `network_traffic` object.

use serde::{Deserialize, Serialize};

/// OCSF Network Traffic object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTraffic {
    /// Bytes in both directions.
    pub(crate) bytes: u64,

    /// Bytes from the destination to the source.
    pub(crate) bytes_in: u64,

    /// Bytes from the source to the destination.
    pub(crate) bytes_out: u64,
}

impl NetworkTraffic {
    #[must_use]
    pub const fn new(bytes_in: u64, bytes_out: u64) -> Self {
        Self {
            bytes: bytes_in.saturating_add(bytes_out),
            bytes_in,
            bytes_out,
        }
    }
}
