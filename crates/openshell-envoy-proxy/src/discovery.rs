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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use openshell_core::proto::{
        GetServiceRouteSnapshotRequest, GetServiceRouteSnapshotResponse, ServiceRouteSnapshot,
        WatchServiceRoutesResponse,
        service_discovery_server::{ServiceDiscovery, ServiceDiscoveryServer},
    };
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa};
    use std::{os::unix::fs::symlink, sync::Mutex};
    use tonic::{Request, Response};

    struct Discovery(Arc<Mutex<Vec<Vec<u8>>>>);

    #[tonic::async_trait]
    impl ServiceDiscovery for Discovery {
        async fn get_service_route_snapshot(
            &self,
            _: Request<GetServiceRouteSnapshotRequest>,
        ) -> Result<Response<GetServiceRouteSnapshotResponse>, Status> {
            Err(Status::unimplemented("watch only"))
        }

        type WatchServiceRoutesStream =
            tokio_stream::Iter<std::array::IntoIter<Result<WatchServiceRoutesResponse, Status>, 1>>;

        async fn watch_service_routes(
            &self,
            request: Request<WatchServiceRoutesRequest>,
        ) -> Result<Response<Self::WatchServiceRoutesStream>, Status> {
            let certificates = request.peer_certs().expect("mTLS client certificate");
            self.0.lock().unwrap().push(certificates[0].to_vec());
            // A normal gateway also ends each bounded watch, causing reconnect.
            Ok(Response::new(tokio_stream::iter([Ok(
                WatchServiceRoutesResponse {
                    snapshot: Some(ServiceRouteSnapshot {
                        routes: vec![],
                        revision: "ready".into(),
                    }),
                },
            )])))
        }
    }

    #[tokio::test]
    async fn reconnect_presents_the_renewed_projected_client_certificate() {
        openshell_crypto::tls::ensure_default_provider();
        let directory = tempfile::tempdir().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer_key = openshell_crypto::pki::generate_keypair().unwrap();
        let issuer = openshell_crypto::pki::self_signed(params, &issuer_key).unwrap();
        let server_key = openshell_crypto::pki::generate_keypair().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server =
            openshell_crypto::pki::signed_by(params, &server_key, &issuer, &issuer_key).unwrap();
        std::fs::write(directory.path().join("ca.crt"), issuer.pem()).unwrap();

        let mut expected = Vec::new();
        for generation in ["v1", "v2"] {
            let path = directory.path().join(generation);
            std::fs::create_dir(&path).unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.distinguished_name.push(DnType::CommonName, "router");
            params
                .distinguished_name
                .push(DnType::OrganizationalUnitName, "discovery");
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let key = openshell_crypto::pki::generate_keypair().unwrap();
            let cert =
                openshell_crypto::pki::signed_by(params, &key, &issuer, &issuer_key).unwrap();
            expected.push(cert.der().to_vec());
            std::fs::write(path.join("tls.crt"), cert.pem()).unwrap();
            std::fs::write(path.join("tls.key"), key.serialize_pem().unwrap()).unwrap();
        }
        symlink("v1", directory.path().join("..data")).unwrap();
        symlink("..data/tls.crt", directory.path().join("tls.crt")).unwrap();
        symlink("..data/tls.key", directory.path().join("tls.key")).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let tls = tonic::transport::ServerTlsConfig::new()
            .identity(tonic::transport::Identity::from_pem(
                server.pem(),
                server_key.serialize_pem().unwrap(),
            ))
            .client_ca_root(tonic::transport::Certificate::from_pem(issuer.pem()));
        let service = ServiceDiscoveryServer::new(Discovery(observed.clone()));
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(service)
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let config = ProxyConfig::parse_and_validate(
            serde_json::to_string(&serde_json::json!({
                "gateway_endpoint": format!("https://localhost:{}", address.port()),
                "workspace": "default",
                "gateway_ca": directory.path().join("ca.crt"),
                "discovery_client_cert": directory.path().join("tls.crt"),
                "discovery_client_key": directory.path().join("tls.key"),
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();
        let registry = RouteRegistry::new(10, 10, Duration::from_secs(15), true, 1);
        tokio::time::timeout(Duration::from_secs(10), consume_once(&config, &registry))
            .await
            .unwrap()
            .unwrap();
        assert!(registry.is_ready());
        // Match cert-manager Secret projection: atomically replace ..data.
        symlink("v2", directory.path().join("..data-next")).unwrap();
        std::fs::rename(
            directory.path().join("..data-next"),
            directory.path().join("..data"),
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(10), consume_once(&config, &registry))
            .await
            .unwrap()
            .unwrap();
        assert!(registry.is_ready());
        assert_eq!(*observed.lock().unwrap(), expected);
    }
}
