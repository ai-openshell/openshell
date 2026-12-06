// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Operator configuration for the CRI compute driver.

use std::net::IpAddr;
use std::path::PathBuf;

use openshell_core::{
    Error, ImagePullPolicy, Result as CoreResult, SupervisorIpv6EgressConfig, UpstreamProxyConfig,
};

/// Default directory for driver-owned per-sandbox state.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/openshell/cri";

/// Gateway-local configuration for the CRI compute driver
/// (`[openshell.drivers.cri]`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CriComputeConfig {
    /// Permit caller-supplied driver JSON. Supplied by the gateway.
    pub allow_driver_config: bool,
    /// Operator-owned external attachment approval policy. Supplied by the
    /// gateway.
    pub resource_admission: openshell_core::resource_admission::ResourceAdmissionConfig,

    /// CRI runtime Unix socket. When unset, the driver tries containerd and
    /// then CRI-O at their standard paths.
    pub socket_path: Option<PathBuf>,

    /// CRI `RuntimeClass` handler for both pods, such as `runc` or `crun`.
    /// Empty selects the runtime's default handler.
    pub runtime_handler: String,

    /// Directory for driver-owned per-sandbox state.
    pub state_dir: PathBuf,

    /// Default OCI image for sandboxes.
    pub default_image: String,

    /// Image pull policy for sandbox images.
    pub image_pull_policy: ImagePullPolicy,

    /// Value of the `openshell.ai/sandbox-namespace` label on driver-owned pods.
    pub sandbox_label: String,

    /// Gateway gRPC endpoint the supervisor connects back to.
    pub grpc_endpoint: String,

    /// Override the trusted host address for `host.openshell.internal`.
    pub host_gateway_ip: Option<IpAddr>,

    /// Image containing the trusted `openshell-sandbox` binary.
    pub sandbox_runtime_image: Option<String>,

    /// Image containing the trusted `openshell-supervisor` binary.
    pub supervisor_image: Option<String>,

    /// Unix socket path used for interactive sandbox access.
    pub ssh_socket_path: String,

    /// Cgroup PID limit for each workload container. Omit the field to use
    /// `OpenShell`'s default sandbox process limit.
    #[serde(
        default = "openshell_core::config::default_sandbox_pids_limit",
        skip_serializing_if = "Option::is_none"
    )]
    pub sandbox_pids_limit: Option<std::num::NonZeroI64>,

    /// Corporate forward-proxy settings supplied to the supervisor.
    #[serde(flatten)]
    pub upstream_proxy: UpstreamProxyConfig,

    /// Gateway-host PEM CA bundle trusted for the corporate proxy.
    pub proxy_ca_bundle: Option<PathBuf>,

    /// Policy DNS IPv6 egress mode and NAT64 prefixes supplied to the
    /// supervisor.
    #[serde(flatten)]
    pub ipv6_egress: SupervisorIpv6EgressConfig,

    /// Gateway CA for an `https://` endpoint. Supplied by the gateway.
    #[serde(skip)]
    pub guest_tls_ca: Option<PathBuf>,

    /// OTLP exports passed to supervisors. Supplied by the gateway.
    #[serde(skip)]
    pub supervisor_otlp: openshell_core::sandbox_env::SupervisorOtlp,

    /// Gateway name passed to supervisors. Supplied by the gateway.
    #[serde(skip)]
    pub supervisor_gateway_name: Option<String>,
}

impl Default for CriComputeConfig {
    fn default() -> Self {
        Self {
            allow_driver_config: false,
            resource_admission:
                openshell_core::resource_admission::ResourceAdmissionConfig::default(),
            socket_path: None,
            runtime_handler: String::new(),
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            default_image: openshell_core::image::default_sandbox_image(),
            image_pull_policy: ImagePullPolicy::default(),
            sandbox_label: "default".to_string(),
            grpc_endpoint: String::new(),
            host_gateway_ip: None,
            sandbox_runtime_image: None,
            supervisor_image: None,
            ssh_socket_path: openshell_core::container_paths::SSH_SOCKET_PATH.to_string(),
            sandbox_pids_limit: openshell_core::config::default_sandbox_pids_limit(),
            upstream_proxy: UpstreamProxyConfig::default(),
            proxy_ca_bundle: None,
            ipv6_egress: SupervisorIpv6EgressConfig::default(),
            guest_tls_ca: None,
            supervisor_otlp: openshell_core::sandbox_env::SupervisorOtlp::default(),
            supervisor_gateway_name: None,
        }
    }
}

impl CriComputeConfig {
    /// The checks that need neither the gateway nor the runtime.
    pub fn validate_table(&self) -> CoreResult<()> {
        self.resource_admission.validate().map_err(Error::config)?;
        if let Some(socket) = self.socket_path.as_deref() {
            let path = crate::client::socket_file(socket);
            if !path.is_absolute() || path.to_str().is_none() {
                return Err(Error::config(format!(
                    "cri socket_path must be an absolute UTF-8 path or unix:// URL: {}",
                    socket.display()
                )));
            }
        }
        if !self.state_dir.is_absolute() || self.state_dir.to_str().is_none() {
            return Err(Error::config(format!(
                "cri state_dir must be an absolute UTF-8 path: {}",
                self.state_dir.display()
            )));
        }
        if !self.runtime_handler.is_empty() && !is_name(&self.runtime_handler) {
            return Err(Error::config(format!(
                "cri runtime_handler '{}' must be 1-63 characters of [A-Za-z0-9._-]",
                self.runtime_handler
            )));
        }
        if !is_name(&self.sandbox_label) {
            return Err(Error::config(format!(
                "cri sandbox_label '{}' must be 1-63 characters of [A-Za-z0-9._-]",
                self.sandbox_label
            )));
        }
        if self.default_image.trim().is_empty() {
            return Err(Error::config("cri default_image must not be empty"));
        }
        if self
            .sandbox_pids_limit
            .is_some_and(|value| value.get() <= 0)
        {
            return Err(Error::config(
                "cri sandbox_pids_limit must be positive when set",
            ));
        }
        if self.image_pull_policy == ImagePullPolicy::Newer {
            return Err(Error::config(
                "cri image_pull_policy = \"newer\" is supported only by the Podman compute driver",
            ));
        }
        if let Some(ip) = self.host_gateway_ip
            && (ip.is_unspecified() || ip.is_multicast())
        {
            return Err(Error::config(format!("invalid cri host_gateway_ip '{ip}'")));
        }
        self.upstream_proxy.validate().map_err(Error::config)?;
        if let Some(path) = self.upstream_proxy.proxy_auth_file.as_ref() {
            let raw = openshell_core::driver_utils::read_upstream_proxy_credential_file(
                path.to_str()
                    .ok_or_else(|| Error::config("proxy_auth_file must be valid UTF-8"))?,
            )
            .map_err(Error::config)?;
            openshell_core::driver_utils::parse_upstream_proxy_credential(&raw)
                .map_err(|error| Error::config(format!("proxy_auth_file is invalid: {error}")))?;
        }
        if let Some(path) = self.proxy_ca_bundle.as_ref() {
            if self.upstream_proxy.https_proxy.is_none() {
                return Err(Error::config(
                    "proxy_ca_bundle is set but no https_proxy is configured",
                ));
            }
            let path = path
                .to_str()
                .filter(|path| !path.is_empty())
                .ok_or_else(|| Error::config("proxy_ca_bundle must be a non-empty UTF-8 path"))?;
            openshell_core::driver_utils::read_upstream_proxy_ca_bundle_file(
                path,
                "proxy_ca_bundle",
            )
            .map_err(Error::config)?;
        }
        self.ipv6_egress.validate().map_err(Error::config)?;
        Ok(())
    }
}

/// A runtime handler or label value usable as a path component and label.
fn is_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let config = CriComputeConfig::default();
        config.validate_table().unwrap();
        assert_eq!(config.state_dir, PathBuf::from(DEFAULT_STATE_DIR));
        assert_eq!(config.sandbox_label, "default");
        assert!(config.runtime_handler.is_empty());
    }

    #[test]
    fn names_reject_path_components_and_long_values() {
        for value in ["", ".", "..", "a/b", "a b", &"x".repeat(64)] {
            assert!(!is_name(value), "{value:?}");
        }
        for value in ["runc", "kata-qemu", "runsc", "gvisor_1.0"] {
            assert!(is_name(value), "{value:?}");
        }
    }

    #[test]
    fn invalid_values_are_rejected() {
        let cases = [
            CriComputeConfig {
                state_dir: PathBuf::from("relative"),
                ..CriComputeConfig::default()
            },
            CriComputeConfig {
                socket_path: Some(PathBuf::from("relative.sock")),
                ..CriComputeConfig::default()
            },
            CriComputeConfig {
                runtime_handler: "bad/handler".to_string(),
                ..CriComputeConfig::default()
            },
            CriComputeConfig {
                sandbox_label: String::new(),
                ..CriComputeConfig::default()
            },
            CriComputeConfig {
                image_pull_policy: ImagePullPolicy::Newer,
                ..CriComputeConfig::default()
            },
            CriComputeConfig {
                host_gateway_ip: Some(IpAddr::from([0, 0, 0, 0])),
                ..CriComputeConfig::default()
            },
            CriComputeConfig {
                proxy_ca_bundle: Some(PathBuf::from("/ca.pem")),
                ..CriComputeConfig::default()
            },
        ];
        for config in cases {
            assert!(config.validate_table().is_err(), "{config:?}");
        }
    }

    #[test]
    fn a_unix_url_socket_is_accepted() {
        CriComputeConfig {
            socket_path: Some(PathBuf::from("unix:///run/containerd/containerd.sock")),
            ..CriComputeConfig::default()
        }
        .validate_table()
        .unwrap();
    }
}
