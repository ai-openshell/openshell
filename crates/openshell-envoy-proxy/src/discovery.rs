// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use envoy_proxy_dynamic_modules_rust_sdk::{envoy_log_info, envoy_log_warn};
use openshell_core::proto::{
    GetServiceRouteSnapshotRequest, WatchServiceRoutesRequest, workspace_selector,
};
use openshell_sdk::{AuthConfig, ClientConfig, ClientIdentity, OpenShellClient};
use tonic::{Code, Status};

use crate::cache::RouteRegistry;
use crate::config::ProxyConfig;

/// Spawns a dedicated background Tokio runtime thread that keeps `registry`
/// synchronized with `openshell.v1.ServiceDiscovery` and enforces lease expiry
/// even during control-plane outages.
pub fn spawn_background(cfg: ProxyConfig, registry: Arc<RouteRegistry>) {
    std::thread::Builder::new()
        .name("openshell-discovery".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio discovery runtime");
            rt.block_on(async move {
                let sweep_registry = registry.clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_millis(200));
                    loop {
                        interval.tick().await;
                        let revoked = sweep_registry.sweep_expired();
                        if revoked > 0 {
                            envoy_log_info!(
                                "openshell-envoy-proxy: expired {} active connection(s)",
                                revoked
                            );
                        }
                    }
                });
                run_loop(cfg, registry).await;
            });
        })
        .expect("spawn openshell discovery thread");
}

async fn read_file(path: &Path) -> Result<Vec<u8>, Status> {
    let metadata = tokio::fs::metadata(path)
        .await
        .map_err(|_| Status::unavailable("credential file unavailable"))?;
    if metadata.len() > 1024 * 1024 {
        return Err(Status::invalid_argument("credential file too large"));
    }
    tokio::fs::read(path)
        .await
        .map_err(|_| Status::unavailable("credential file unavailable"))
}

async fn connect_client(cfg: &ProxyConfig) -> Result<OpenShellClient, Status> {
    let mut client_cfg = ClientConfig::new(&cfg.gateway_endpoint);
    if let Some(path) = &cfg.gateway_ca {
        client_cfg.ca_cert = Some(read_file(path).await?);
    }
    if let (Some(cert), Some(key)) = (&cfg.discovery_client_cert, &cfg.discovery_client_key) {
        client_cfg.client_identity = Some(ClientIdentity::new(
            read_file(cert).await?,
            read_file(key).await?,
        ));
    }
    if let Some(path) = &cfg.discovery_token_file {
        let bytes = read_file(path).await?;
        let token = std::str::from_utf8(&bytes)
            .map_err(|_| Status::invalid_argument("invalid token encoding"))?
            .trim();
        if token.is_empty() {
            return Err(Status::invalid_argument("empty discovery token"));
        }
        client_cfg.auth = Some(AuthConfig::oidc(token));
    }
    OpenShellClient::connect(client_cfg)
        .await
        .map_err(|err| Status::unavailable(format!("gateway connection failed: {err}")))
}

async fn consume_once(cfg: &ProxyConfig, registry: &RouteRegistry) -> Result<(), Status> {
    let client = connect_client(cfg).await?;
    let mut grpc = client.raw_service_discovery();
    let scope = Some(workspace_selector(&cfg.workspace));

    let initial = tokio::time::timeout(
        Duration::from_secs(10),
        grpc.get_service_route_snapshot(GetServiceRouteSnapshotRequest {
            workspace_scope: scope.clone(),
        }),
    )
    .await
    .map_err(|_| Status::deadline_exceeded("snapshot timeout"))??
    .into_inner()
    .snapshot
    .ok_or_else(|| Status::data_loss("snapshot missing"))?;

    registry
        .replace_snapshot(initial, &cfg.workspace)
        .map_err(Status::data_loss)?;
    registry.set_ready(true);

    let mut stream = grpc
        .watch_service_routes(WatchServiceRoutesRequest {
            workspace_scope: scope,
        })
        .await?
        .into_inner();

    loop {
        let message = tokio::time::timeout(Duration::from_secs(70), stream.message())
            .await
            .map_err(|_| Status::deadline_exceeded("watch stalled"))??;
        let Some(message) = message else {
            return Ok(());
        };
        let snapshot = message
            .snapshot
            .ok_or_else(|| Status::data_loss("snapshot missing"))?;
        registry
            .replace_snapshot(snapshot, &cfg.workspace)
            .map_err(Status::data_loss)?;
        registry.set_ready(true);
    }
}

async fn run_loop(cfg: ProxyConfig, registry: Arc<RouteRegistry>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match consume_once(&cfg, &registry).await {
            Ok(()) => {
                registry.set_ready(false);
                backoff = Duration::from_secs(1);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(err) => {
                registry.set_ready(false);
                if matches!(
                    err.code(),
                    Code::PermissionDenied
                        | Code::Unauthenticated
                        | Code::InvalidArgument
                        | Code::FailedPrecondition
                        | Code::DataLoss
                ) {
                    let revoked = registry.clear_and_revoke_all();
                    envoy_log_warn!(
                        "openshell-envoy-proxy: hard discovery error ({:?}), cleared cache and revoked {} connection(s)",
                        err.code(),
                        revoked
                    );
                } else {
                    envoy_log_warn!(
                        "openshell-envoy-proxy: transient discovery error ({:?}): {}",
                        err.code(),
                        err.message()
                    );
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}
