// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! What a gateway-launched CRI driver needs before it serves: the one place
//! the operator's table is parsed, and the backend check.

use crate::CriComputeConfig;

/// Settings the gateway supplies through `Configure`, so the table cannot
/// set them.
const GATEWAY_SUPPLIED_KEYS: &[&str] =
    &["allow_driver_config", "resource_admission", "guest_tls_ca"];

/// Parse and validate the operator's `[openshell.drivers.cri]` table.
///
/// This is the only place the table is parsed. It has no side effects: it
/// needs neither the gateway context nor the runtime. An empty table selects
/// the defaults.
pub fn settings_from_table(table: &str) -> Result<CriComputeConfig, String> {
    let keys: toml::Table =
        toml::from_str(table).map_err(|error| format!("invalid cri driver table: {error}"))?;
    if let Some(key) = GATEWAY_SUPPLIED_KEYS
        .iter()
        .find(|key| keys.contains_key(**key))
    {
        return Err(format!(
            "invalid cri driver table: `{key}` is supplied by the gateway and cannot be set here"
        ));
    }
    let config: CriComputeConfig =
        toml::from_str(table).map_err(|error| format!("invalid cri driver table: {error}"))?;
    if !config.grpc_endpoint.trim().is_empty() {
        openshell_driver_sdk::validate_grpc_endpoint(&config.grpc_endpoint)?;
    }
    config.validate_table().map_err(|error| error.to_string())?;
    Ok(config)
}

/// Check that a CRI runtime answers with `config`, reports `RuntimeReady`
/// and `NetworkReady`, and serves CRI v1. Creates nothing.
pub async fn check_backend(config: &CriComputeConfig) -> Result<(), String> {
    crate::client::connect_and_check(config.socket_path.as_deref())
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_table_selects_the_defaults() {
        let config = settings_from_table("").unwrap();
        assert!(!config.allow_driver_config);
        assert_eq!(config.sandbox_label, "default");
        assert_eq!(
            config.state_dir,
            std::path::PathBuf::from(crate::config::DEFAULT_STATE_DIR)
        );
    }

    #[test]
    fn operator_keys_are_accepted() {
        let config = settings_from_table(
            "socket_path = \"unix:///run/cri-lab/crio/crio.sock\"\nruntime_handler = \"crun\"\nstate_dir = \"/tmp/cri-state\"\nimage_pull_policy = \"always\"\nsandbox_label = \"mine\"\ngrpc_endpoint = \"http://127.0.0.1:8080\"\nsandbox_pids_limit = 512\nhttps_proxy = \"http://proxy.example:3128\"",
        )
        .unwrap();
        assert_eq!(config.runtime_handler, "crun");
        assert_eq!(config.sandbox_label, "mine");
        assert_eq!(config.sandbox_pids_limit.unwrap().get(), 512);
    }

    #[test]
    fn gateway_supplied_keys_are_rejected() {
        for key in [
            "allow_driver_config = true",
            "resource_admission = {}",
            "guest_tls_ca = \"/ca.pem\"",
        ] {
            let error = settings_from_table(key).unwrap_err();
            assert!(error.contains("supplied by the gateway"), "{key}: {error}");
        }
    }

    #[test]
    fn unknown_keys_bad_values_and_docker_only_keys_are_rejected() {
        for table in [
            "no_such_key = 1",
            "grpc_endpoint = \"ftp://gw:1\"",
            "image_pull_policy = \"newer\"",
            "sandbox_pids_limit = 0",
            "enable_bind_mounts = true",
            "persist_workspace = true",
            "supervisor_network_mode = \"bridge\"",
            "state_dir = \"relative\"",
        ] {
            assert!(settings_from_table(table).is_err(), "{table}");
        }
    }

    #[tokio::test]
    async fn an_unreachable_socket_is_reported_not_created() {
        let config = settings_from_table("socket_path = \"/nonexistent/cri.sock\"").unwrap();
        let error = check_backend(&config).await.unwrap_err();
        assert!(error.contains("/nonexistent/cri.sock"), "{error}");
    }
}
