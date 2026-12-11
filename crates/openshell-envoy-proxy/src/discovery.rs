// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use envoy_proxy_dynamic_modules_rust_sdk::{envoy_log_info, envoy_log_warn};
use openshell_core::proto::{
    ServiceRouteSnapshot, WatchServiceRoutesRequest, WatchServiceRoutesResponse,
};
use openshell_sdk::OpenShellClient;
use tonic::{Code, Status};

use crate::cache::RouteRegistry;
use crate::config::ProxyConfig;
use crate::credentials::{Credentials, RELOAD_INTERVAL};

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

async fn open_watch(
    cfg: &ProxyConfig,
    credentials: &Credentials,
) -> Result<
    (
        tonic::Streaming<WatchServiceRoutesResponse>,
        ServiceRouteSnapshot,
    ),
    Status,
> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let client = OpenShellClient::connect(credentials.client_config(cfg)?)
            .await
            .map_err(|_| Status::unavailable("gateway connection failed"))?;
        let mut grpc = client.raw_service_discovery();
        // Authenticate and receive a complete view before replacing a live watch.
        let mut stream = grpc
            .watch_service_routes(WatchServiceRoutesRequest {
                workspace_scope: Some(cfg.selection()),
            })
            .await?
            .into_inner();
        let snapshot = stream
            .message()
            .await?
            .and_then(|message| message.snapshot)
            .ok_or_else(|| Status::data_loss("initial snapshot missing"))?;
        Ok((stream, snapshot))
    })
    .await
    .map_err(|_| Status::deadline_exceeded("watch initialization timeout"))?
}

async fn consume_once(
    cfg: &ProxyConfig,
    registry: &RouteRegistry,
    reload_interval: Duration,
    credentials: &mut VecDeque<Credentials>,
) -> Result<(), Status> {
    let (mut stream, initial) = reconnect(cfg, credentials).await?;
    registry
        .replace_snapshot(initial, cfg)
        .map_err(Status::data_loss)?;

    let mut replacements = tokio::task::JoinSet::new();
    let mut reload = tokio::time::interval(reload_interval);
    reload.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let idle = tokio::time::sleep(Duration::from_secs(70));
    tokio::pin!(idle);
    loop {
        let message = tokio::select! {
            message = stream.message() => message?,
            () = &mut idle => return Err(Status::deadline_exceeded("watch stalled")),
            replacement = replacements.join_next(), if !replacements.is_empty() => {
                match replacement {
                    Some(Ok(Ok((next, next_stream, snapshot)))) => {
                        registry.replace_snapshot(snapshot, cfg).map_err(Status::data_loss)?;
                        accept_credentials(credentials, next);
                        stream = next_stream;
                        idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(70));
                    }
                    _ => {
                        envoy_log_warn!("openshell-envoy-proxy: replacement discovery credentials not ready; keeping authenticated watch");
                    }
                }
                continue;
            }
            _ = reload.tick() => {
                if !replacements.is_empty() { continue; }
                match Credentials::load(cfg).await {
                    Ok(current) if credentials.front() != Some(&current) => {
                        let cfg = cfg.clone();
                        replacements.spawn(async move {
                            let (stream, snapshot) = open_watch(&cfg, &current).await?;
                            Ok::<_, Status>((current, stream, snapshot))
                        });
                    }
                    Ok(_) => {},
                    Err(error) => {
                        envoy_log_warn!(
                            "openshell-envoy-proxy: credential reload unavailable ({:?}); keeping authenticated watch",
                            error.code()
                        );
                    }
                }
                continue;
            }
        };
        let Some(message) = message else {
            return Ok(());
        };
        let snapshot = message
            .snapshot
            .ok_or_else(|| Status::data_loss("snapshot missing"))?;
        registry
            .replace_snapshot(snapshot, cfg)
            .map_err(Status::data_loss)?;
        idle.as_mut()
            .reset(tokio::time::Instant::now() + Duration::from_secs(70));
    }
}

async fn reconnect(
    cfg: &ProxyConfig,
    credentials: &mut VecDeque<Credentials>,
) -> Result<
    (
        tonic::Streaming<WatchServiceRoutesResponse>,
        ServiceRouteSnapshot,
    ),
    Status,
> {
    // A server closes watches periodically. Keep reauthenticating the last
    // accepted credential while a replacement's grant is still propagating.
    // Every new TLS session/RPC still checks expiry and revocation on the server.
    let mut previous_error = None;
    for (index, current) in credentials.iter().enumerate() {
        match open_watch(cfg, current).await {
            Ok(watch) => {
                credentials.swap(0, index);
                return Ok(watch);
            }
            Err(error) => {
                previous_error.get_or_insert(error);
            }
        }
    }
    let next = Credentials::load(cfg)
        .await
        .map_err(|error| previous_error.clone().unwrap_or(error))?;
    if credentials.contains(&next) {
        return Err(
            previous_error.unwrap_or_else(|| Status::unavailable("discovery reconnect failed"))
        );
    }
    let watch = open_watch(cfg, &next)
        .await
        .map_err(|error| previous_error.unwrap_or(error))?;
    accept_credentials(credentials, next);
    Ok(watch)
}

fn accept_credentials(history: &mut VecDeque<Credentials>, next: Credentials) {
    history.retain(|current| current != &next);
    history.push_front(next);
    // One preceding accepted identity bridges HA replicas whose Secret
    // projections lag. Both must reauthenticate normally; expiry is unchanged.
    history.truncate(2);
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
    let mut credentials = VecDeque::new();
    loop {
        match consume_once(&cfg, &registry, RELOAD_INTERVAL, &mut credentials).await {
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

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::{
        GetServiceRouteSnapshotRequest, GetServiceRouteSnapshotResponse,
        service_discovery_server::{ServiceDiscovery, ServiceDiscoveryServer},
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        pin::Pin,
        sync::Mutex,
        task::{Context, Poll},
    };
    use tokio::sync::mpsc;
    use tonic::{Request, Response};

    struct HeldWatch {
        token: String,
        dropped: mpsc::UnboundedSender<String>,
        responses: mpsc::UnboundedReceiver<Result<WatchServiceRoutesResponse, Status>>,
    }
    impl tokio_stream::Stream for HeldWatch {
        type Item = Result<WatchServiceRoutesResponse, Status>;
        fn poll_next(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            self.responses.poll_recv(context)
        }
    }
    impl Drop for HeldWatch {
        fn drop(&mut self) {
            let _ = self.dropped.send(self.token.clone());
        }
    }
    type WatchStreams = Arc<
        Mutex<BTreeMap<String, mpsc::UnboundedSender<Result<WatchServiceRoutesResponse, Status>>>>,
    >;
    struct Discovery {
        accepted: Arc<Mutex<BTreeSet<String>>>,
        attempts: mpsc::UnboundedSender<(String, bool)>,
        dropped: mpsc::UnboundedSender<String>,
        streams: WatchStreams,
    }
    #[tonic::async_trait]
    impl ServiceDiscovery for Discovery {
        async fn get_service_route_snapshot(
            &self,
            _: Request<GetServiceRouteSnapshotRequest>,
        ) -> Result<Response<GetServiceRouteSnapshotResponse>, Status> {
            Err(Status::unimplemented("watch only"))
        }
        type WatchServiceRoutesStream = HeldWatch;
        async fn watch_service_routes(
            &self,
            request: Request<WatchServiceRoutesRequest>,
        ) -> Result<Response<HeldWatch>, Status> {
            let token = request
                .metadata()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let accepted = self.accepted.lock().unwrap().contains(&token);
            self.attempts.send((token.clone(), accepted)).unwrap();
            if !accepted {
                return Err(Status::permission_denied("grant not projected yet"));
            }
            let (sender, responses) = mpsc::unbounded_channel();
            sender
                .send(Ok(WatchServiceRoutesResponse {
                    snapshot: Some(ServiceRouteSnapshot {
                        revision: "ready".into(),
                        routes: vec![],
                    }),
                }))
                .unwrap();
            self.streams.lock().unwrap().insert(token.clone(), sender);
            Ok(Response::new(HeldWatch {
                token,
                dropped: self.dropped.clone(),
                responses,
            }))
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rotation_warms_an_authorized_watch_before_retiring_the_old_identity() {
        openshell_crypto::tls::ensure_default_provider();
        let dir = tempfile::tempdir().unwrap();
        let server_key =
            openshell_crypto::pki::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(dir.path().join("ca.crt"), server_key.cert.pem()).unwrap();
        std::fs::write(dir.path().join("token"), "old").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(Mutex::new(BTreeSet::from(["Bearer old".into()])));
        let (attempts, mut observed) = mpsc::unbounded_channel();
        let (dropped, mut retired) = mpsc::unbounded_channel();
        let streams = Arc::new(Mutex::new(BTreeMap::new()));
        let tls = tonic::transport::ServerTlsConfig::new().identity(
            tonic::transport::Identity::from_pem(
                server_key.cert.pem(),
                server_key.key_pair.serialize_pem().unwrap(),
            ),
        );
        let mut tasks = tokio::task::JoinSet::new();
        let watch_streams = streams.clone();
        let watch_accepted = accepted.clone();
        tasks.spawn(async move {
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(ServiceDiscoveryServer::new(Discovery {
                    accepted: watch_accepted,
                    attempts,
                    dropped,
                    streams: watch_streams,
                }))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let cfg = ProxyConfig::parse_and_validate(serde_json::to_string(&serde_json::json!({
            "gateway_endpoint":format!("https://localhost:{}", address.port()), "workspace":"default",
            "gateway_ca":dir.path().join("ca.crt"), "discovery_token_file":dir.path().join("token"),
        })).unwrap().as_bytes()).unwrap();
        let registry = Arc::new(RouteRegistry::new(10, 10, Duration::from_secs(15), true, 1));
        let task_registry = registry.clone();
        tasks.spawn(async move {
            let mut credentials = VecDeque::new();
            loop {
                consume_once(
                    &cfg,
                    &task_registry,
                    Duration::from_millis(20),
                    &mut credentials,
                )
                .await
                .unwrap();
            }
        });
        let first = tokio::time::timeout(Duration::from_secs(5), observed.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first, ("Bearer old".into(), true));
        std::fs::write(dir.path().join("token"), "new").unwrap();
        let rejected = tokio::time::timeout(Duration::from_secs(5), observed.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rejected, ("Bearer new".into(), false));
        assert!(
            retired.try_recv().is_err(),
            "replacement rejection must keep the old authenticated watch"
        );
        assert!(registry.is_ready());
        // Periodic server closure must reconnect with the last authorized
        // identity while the newly projected identity is still not granted.
        streams.lock().unwrap().remove("Bearer old");
        let closed = tokio::time::timeout(Duration::from_secs(5), retired.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(closed, "Bearer old");
        loop {
            let attempt = tokio::time::timeout(Duration::from_secs(5), observed.recv())
                .await
                .unwrap()
                .unwrap();
            if attempt.1 {
                assert_eq!(attempt.0, "Bearer old");
                break;
            }
        }
        assert!(registry.is_ready());
        accepted.lock().unwrap().insert("Bearer new".into());
        loop {
            let attempt = tokio::time::timeout(Duration::from_secs(5), observed.recv())
                .await
                .unwrap()
                .unwrap();
            if attempt.1 {
                assert_eq!(attempt.0, "Bearer new");
                break;
            }
        }
        let old = tokio::time::timeout(Duration::from_secs(5), retired.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(old, "Bearer old");
        assert!(registry.is_ready());
        // A reconnect may land on an HA replica whose public grants still lag.
        accepted.lock().unwrap().remove("Bearer new");
        streams.lock().unwrap().remove("Bearer new");
        let closed = tokio::time::timeout(Duration::from_secs(5), retired.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(closed, "Bearer new");
        loop {
            let attempt = tokio::time::timeout(Duration::from_secs(5), observed.recv())
                .await
                .unwrap()
                .unwrap();
            if attempt.1 {
                assert_eq!(attempt.0, "Bearer old");
                break;
            }
        }
        assert!(
            registry.is_ready(),
            "fallback still requires successful server authentication"
        );
    }
}
