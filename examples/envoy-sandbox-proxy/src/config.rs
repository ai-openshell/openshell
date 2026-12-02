// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use serde::Deserialize;

use crate::cache;

pub const DEFAULT_MAX_CONNECTIONS_PER_HOST: usize = 64;
pub const DEFAULT_MAX_ROUTES: usize = 4096;
pub const DEFAULT_MAX_LEASE_SECS: u64 = 15;

#[derive(Clone, Debug, Deserialize)]
pub struct ProxyConfig {
    pub gateway_endpoint: String,
    #[serde(default)]
    pub workspace: String,
    #[serde(default)]
    pub workspaces: Vec<String>,
    #[serde(default)]
    pub all_workspaces: bool,
    #[serde(default)]
    pub retain_stale_routes: bool,
    #[serde(default)]
    pub readiness_address: Option<std::net::SocketAddr>,
    #[serde(default)]
    pub gateway_ca: Option<PathBuf>,
    #[serde(default)]
    pub discovery_client_cert: Option<PathBuf>,
    #[serde(default)]
    pub discovery_client_key: Option<PathBuf>,
    #[serde(default)]
    pub discovery_token_file: Option<PathBuf>,
    #[serde(default)]
    pub allow_insecure_gateway: bool,
    #[serde(default = "default_max_connections_per_host")]
    pub max_connections_per_host: usize,
    #[serde(default = "default_max_routes")]
    pub max_routes: usize,
    #[serde(default = "default_max_lease_secs")]
    pub max_lease_secs: u64,
}

fn default_max_connections_per_host() -> usize {
    DEFAULT_MAX_CONNECTIONS_PER_HOST
}

fn default_max_routes() -> usize {
    DEFAULT_MAX_ROUTES
}

fn default_max_lease_secs() -> u64 {
    DEFAULT_MAX_LEASE_SECS
}

impl ProxyConfig {
    pub fn selection(&self) -> openshell_core::proto::WorkspaceSelector {
        use openshell_core::proto::{
            all_workspaces_selector, workspace_selector, workspaces_selector,
        };
        if self.all_workspaces {
            all_workspaces_selector()
        } else if !self.workspaces.is_empty() {
            workspaces_selector(self.workspaces.clone())
        } else {
            workspace_selector(&self.workspace)
        }
    }

    pub fn allows_workspace(&self, name: &str) -> bool {
        self.all_workspaces || self.workspace == name || self.workspaces.iter().any(|w| w == name)
    }

    pub fn parse_and_validate(raw: &[u8]) -> Result<Self, String> {
        let cfg: Self = serde_json::from_slice(raw)
            .map_err(|err| format!("invalid filter_config JSON: {err}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        let gateway = url::Url::parse(&self.gateway_endpoint)
            .map_err(|_| "invalid gateway_endpoint URL".to_string())?;
        if !gateway.username().is_empty()
            || gateway.password().is_some()
            || gateway.query().is_some()
            || gateway.fragment().is_some()
            || gateway.path() != "/"
            || gateway.host_str().is_none()
        {
            return Err("invalid gateway origin or workspace".to_string());
        }
        let selections = usize::from(!self.workspace.is_empty())
            + usize::from(!self.workspaces.is_empty())
            + usize::from(self.all_workspaces);
        if selections != 1
            || (!self.workspace.is_empty() && !cache::valid_workspace(&self.workspace))
            || self
                .workspaces
                .iter()
                .any(|name| !cache::valid_workspace(name))
        {
            return Err("select a workspace, workspaces, or all_workspaces".to_string());
        }
        if gateway.scheme() != "https" {
            let loopback = gateway.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            if gateway.scheme() != "http"
                || !loopback
                || !self.allow_insecure_gateway
                || self.discovery_token_file.is_some()
                || self.discovery_client_cert.is_some()
                || self.discovery_client_key.is_some()
                || self.gateway_ca.is_some()
            {
                return Err(
                    "discovery requires HTTPS; plaintext is limited to credential-free loopback development"
                        .to_string(),
                );
            }
        }
        if self.discovery_token_file.is_some()
            && (self.discovery_client_cert.is_some() || self.discovery_client_key.is_some())
        {
            return Err("choose bearer credentials or a discovery client certificate".to_string());
        }
        if self.discovery_client_cert.is_some() != self.discovery_client_key.is_some() {
            return Err("client certificate and key must be configured together".to_string());
        }
        if self.max_connections_per_host == 0
            || self.max_connections_per_host > tokio::sync::Semaphore::MAX_PERMITS
            || self.max_routes == 0
            || self.max_lease_secs == 0
        {
            return Err("limits must be positive".to_string());
        }
        Ok(())
    }
}
