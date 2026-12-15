// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use envoy_proxy_dynamic_modules_rust_sdk::{envoy_log_info, envoy_log_warn};
use openshell_core::proto::WatchServiceRoutesRequest;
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
                if let Some(address) = cfg.readiness_address {
                    let listener = tokio::net::TcpListener::bind(address).await
                        .expect("bind discovery readiness address");
                    let health_registry = registry.clone();
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let permits = Arc::new(tokio::sync::Semaphore::new(16));
                        while let Ok((mut stream, _)) = listener.accept().await {
                            openshell_core::net::set_tcp_nodelay_best_effort(&stream);
                            let Ok(permit) = permits.clone().try_acquire_owned() else {continue;};
                            let registry = health_registry.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let mut request = [0u8; 1024];
                                if !matches!(tokio::time::timeout(Duration::from_secs(2), stream.read(&mut request)).await, Ok(Ok(n)) if n > 0) {return;}
                                let response = if registry.is_ready() {
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK".as_slice()
                                } else {
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
                                };
                                let _ = tokio::time::timeout(Duration::from_secs(2), stream.write_all(response)).await;
                            });
                        }
                    });
                }
                let mut subscriptions = tokio::task::JoinSet::new();
                for scope in cfg.subscriptions() {
                    subscriptions.spawn(run_loop(scope, registry.clone()));
                }
                while let Some(result) = subscriptions.join_next().await {
                    if let Err(error) = result {
                        envoy_log_warn!("openshell-envoy-proxy: discovery task stopped: {}", error);
                    }
                }
            });
        })
        .expect("spawn openshell discovery thread");
}

async fn read_file(path: &Path) -> Result<Vec<u8>, Status> {
    use tokio::io::AsyncReadExt as _;
    const MAX_BYTES: usize = 1024 * 1024;
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| Status::unavailable("credential file unavailable"))?;
    if !file
        .metadata()
        .await
        .map_err(|_| Status::unavailable("credential file unavailable"))?
        .is_file()
    {
        return Err(Status::invalid_argument("credential file must be regular"));
    }
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| Status::unavailable("credential file unavailable"))?;
    if bytes.len() > MAX_BYTES {
        return Err(Status::invalid_argument("credential file too large"));
    }
    Ok(bytes)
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
        .map_err(|_| Status::unavailable("gateway connection failed"))
}

async fn consume_once(cfg: &ProxyConfig, registry: &RouteRegistry) -> Result<(), Status> {
    let client = connect_client(cfg).await?;
    let mut grpc = client.raw_service_discovery();
    // The watch's first message is a full snapshot. Avoid collecting it twice.
    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        grpc.watch_service_routes(WatchServiceRoutesRequest {
            workspace_scope: Some(cfg.selection()),
        }),
    )
    .await
    .map_err(|_| Status::deadline_exceeded("watch initialization timeout"))??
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
            .replace_snapshot(snapshot, cfg)
            .map_err(Status::data_loss)?;
    }
}

/// Hard errors withdraw only this subscription; transient failures keep its view.
pub(crate) fn handle_discovery_error(
    cfg: &ProxyConfig,
    registry: &RouteRegistry,
    code: Code,
) -> Option<usize> {
    matches!(
        code,
        Code::NotFound
            | Code::PermissionDenied
            | Code::Unauthenticated
            | Code::InvalidArgument
            | Code::FailedPrecondition
            | Code::DataLoss
    )
    .then(|| registry.clear_and_revoke(cfg))
}

async fn run_loop(cfg: ProxyConfig, registry: Arc<RouteRegistry>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match consume_once(&cfg, &registry).await {
            Ok(()) => {
                backoff = Duration::from_secs(1);
            }
            Err(err) => {
                if let Some(revoked) = handle_discovery_error(&cfg, &registry, err.code()) {
                    envoy_log_warn!(
                        "openshell-envoy-proxy: hard discovery error ({:?}), cleared subscription and revoked {} connection(s)",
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
