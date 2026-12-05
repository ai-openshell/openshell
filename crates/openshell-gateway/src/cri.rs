// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The CRI compute driver, launched as a subprocess.
//!
//! The `openshell-driver-cri` subprocess owns its `[openshell.drivers.cri]`
//! table. The gateway reads only the keys it owns and forwards the rest as
//! TOML text on stdin; see [`crate::local_driver`]. The driver is selected
//! only explicitly and takes no part in automatic detection.

use crate::local_driver::LocalDriver;

pub const CRI: LocalDriver = LocalDriver {
    name: "cri",
    drop_legacy_keys: |_| {},
    retry_unavailable: None,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_owned_keys_are_removed_and_the_rest_is_forwarded() {
        let table: toml::map::Map<String, toml::Value> = toml::from_str(
            "allow_driver_config = true\nsocket_path = \"/run/containerd/containerd.sock\"\nruntime_handler = \"runsc\"",
        )
        .unwrap();
        let plan = CRI.plan(table, None).unwrap();
        let forwarded: toml::map::Map<String, toml::Value> = toml::from_str(&plan.table).unwrap();
        assert!(!forwarded.contains_key("allow_driver_config"));
        assert_eq!(
            forwarded["socket_path"].as_str(),
            Some("/run/containerd/containerd.sock")
        );
        assert_eq!(forwarded["runtime_handler"].as_str(), Some("runsc"));
        assert!(CRI.socket_dir().ends_with("run/cri"));
    }
}
