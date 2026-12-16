// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openshell_core::proto::{
    DiscoveredServiceRoute, GetServiceRouteSnapshotRequest, GetServiceRouteSnapshotResponse,
    ServiceRouteEndpoint, ServiceRouteSnapshot, WatchServiceRoutesRequest,
    WatchServiceRoutesResponse,
    service_discovery_server::{ServiceDiscovery, ServiceDiscoveryServer},
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tonic::codegen::tokio_stream::wrappers::BroadcastStream;
use tonic::{Request, Response, Status};

const ENVOY_IMAGE: &str = "envoyproxy/envoy:v1.40.0@sha256:459f2a6404c340fe6afccd69d85527012d47f3c036765493e6f8f3113fa384de";

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_millis(),
    )
    .expect("timestamp")
}

fn tls_client_hello(host: &str) -> Vec<u8> {
    let config = openshell_crypto::tls::client_builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), host.to_owned().try_into().unwrap())
            .unwrap();
    let mut bytes = Vec::new();
    client.write_tls(&mut bytes).unwrap();
    bytes
}

struct MockDiscovery {
    current: Arc<Mutex<ServiceRouteSnapshot>>,
    tx: broadcast::Sender<ServiceRouteSnapshot>,
}

impl MockDiscovery {
    fn publish(&self, snapshot: ServiceRouteSnapshot) {
        *self.current.lock().unwrap() = snapshot.clone();
        let _ = self.tx.send(snapshot);
    }
}

#[tonic::async_trait]
impl ServiceDiscovery for MockDiscovery {
    async fn get_service_route_snapshot(
        &self,
        _request: Request<GetServiceRouteSnapshotRequest>,
    ) -> Result<Response<GetServiceRouteSnapshotResponse>, Status> {
        let snapshot = self.current.lock().unwrap().clone();
        Ok(Response::new(GetServiceRouteSnapshotResponse {
            snapshot: Some(snapshot),
        }))
    }

    type WatchServiceRoutesStream = std::pin::Pin<
        Box<dyn tokio_stream::Stream<Item = Result<WatchServiceRoutesResponse, Status>> + Send>,
    >;

    async fn watch_service_routes(
        &self,
        _request: Request<WatchServiceRoutesRequest>,
    ) -> Result<Response<Self::WatchServiceRoutesStream>, Status> {
        let rx = self.tx.subscribe();
        let initial = self.current.lock().unwrap().clone();
        let stream = async_stream_watch(initial, rx);
        Ok(Response::new(stream))
    }
}

fn async_stream_watch(
    initial: ServiceRouteSnapshot,
    rx: broadcast::Receiver<ServiceRouteSnapshot>,
) -> std::pin::Pin<
    Box<dyn tokio_stream::Stream<Item = Result<WatchServiceRoutesResponse, Status>> + Send>,
> {
    use tokio_stream::StreamExt as _;
    let first = tokio_stream::once(Ok(WatchServiceRoutesResponse {
        snapshot: Some(initial),
    }));
    let updates = BroadcastStream::new(rx).filter_map(|item| {
        item.ok().map(|snapshot| {
            Ok(WatchServiceRoutesResponse {
                snapshot: Some(snapshot),
            })
        })
    });
    Box::pin(first.chain(updates))
}

fn route_snapshot(
    revision: &str,
    hostname: &str,
    endpoint: SocketAddr,
    version: &str,
    ttl_ms: i64,
) -> ServiceRouteSnapshot {
    ServiceRouteSnapshot {
        revision: revision.into(),
        routes: vec![DiscoveredServiceRoute {
            workspace: "default".into(),
            sandbox: "demo".into(),
            name: "web".into(),
            hostname: hostname.into(),
            installation_version: version.into(),
            endpoint: Some(ServiceRouteEndpoint {
                host: endpoint.ip().to_string(),
                port: u32::from(endpoint.port()),
            }),
            expires_at: openshell_core::time::timestamp_from_millis(now_ms() + ttl_ms).ok(),
            ..Default::default()
        }],
    }
}

struct EnvoyGuard {
    container_name: String,
    child: Child,
    // Removed after Drop has stopped Envoy and released its bootstrap mount.
    _bootstrap_dir: tempfile::TempDir,
}

impl Drop for EnvoyGuard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.wait();
    }
}

async fn assert_closed(stream: &mut tokio::net::TcpStream, context: &str) {
    let mut buf = [0u8; 16];
    match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("timed out waiting for connection close")
    {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("{context}: expected EOF or ConnectionReset, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Docker and a Linux module or OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_IMAGE"]
async fn envoy_tls_passthrough() -> Result<(), Box<dyn std::error::Error>> {
    let (envoy_image, mounted_so) = if let Ok(image) =
        std::env::var("OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_IMAGE")
    {
        (image, None)
    } else {
        let so_path = std::env::var("OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_MODULE").map_err(
                |_| "set OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_IMAGE or OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_MODULE",
            )?;
        let so_abs = std::fs::canonicalize(&so_path)
            .map_err(|e| format!("cannot find dynamic module at {so_path}: {e}"))?;
        (ENVOY_IMAGE.to_string(), Some(so_abs))
    };

    let bootstrap_dir = tempfile::Builder::new()
        .prefix("openshell-envoy-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let credentials = bootstrap_dir.path().join("discovery");
    std::fs::create_dir(&credentials)?;
    // The private parent protects the host files. The mounted child is readable
    // by Envoy's unprivileged container identity.
    std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o755))?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer_key = openshell_crypto::pki::generate_keypair()?;
    let issuer = openshell_crypto::pki::self_signed(params, &issuer_key)?;
    let server_key = openshell_crypto::pki::generate_keypair()?;
    let mut params = CertificateParams::new(vec!["localhost".into()])?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = openshell_crypto::pki::signed_by(params, &server_key, &issuer, &issuer_key)?;
    let client_key = openshell_crypto::pki::generate_keypair()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client = openshell_crypto::pki::signed_by(params, &client_key, &issuer, &issuer_key)?;
    for (name, contents) in [
        ("ca.crt", issuer.pem()),
        ("tls.crt", client.pem()),
        ("tls.key", client_key.serialize_pem()?),
    ] {
        let path = credentials.join(name);
        std::fs::write(&path, contents)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444))?;
    }
    let tls = tonic::transport::ServerTlsConfig::new()
        .identity(tonic::transport::Identity::from_pem(
            server.pem(),
            server_key.serialize_pem()?,
        ))
        .client_ca_root(tonic::transport::Certificate::from_pem(issuer.pem()));
    // Choosing the host interface with UDP connect sends no packets. Advertise
    // a routable address, since production discovery rejects loopback backends.
    let probe = UdpSocket::bind("0.0.0.0:0")?;
    probe.connect("192.0.2.1:9")?;
    let host_ip = probe.local_addr()?.ip();

    // 1. Bind two mock supervisor backends (owner-1 and owner-2).
    let backend1 = TcpListener::bind("0.0.0.0:0").await?;
    let backend1_addr = SocketAddr::new(host_ip, backend1.local_addr()?.port());
    let backend2 = TcpListener::bind("0.0.0.0:0").await?;
    let backend2_addr = SocketAddr::new(host_ip, backend2.local_addr()?.port());

    // 2. Bind mock ServiceDiscovery gRPC server.
    let discovery_listener = TcpListener::bind("127.0.0.1:0").await?;
    let discovery_port = discovery_listener.local_addr()?.port();

    let original_deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    let initial = route_snapshot(
        "rev-1",
        "demo.example.com",
        backend1_addr,
        "owner-1",
        12_000,
    );
    let (tx, _) = broadcast::channel(16);
    let discovery_state = Arc::new(MockDiscovery {
        current: Arc::new(Mutex::new(initial)),
        tx,
    });

    let discovery_service = {
        let current = discovery_state.current.clone();
        let tx = discovery_state.tx.clone();
        ServiceDiscoveryServer::new(MockDiscovery { current, tx })
    };
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(discovery_listener);
    let _discovery_task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(discovery_service)
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    // 3. Pick free ports for Envoy listener & admin and write temp envoy.yaml.
    let envoy_port = {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        l.local_addr()?.port()
    };
    let admin_port = {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        l.local_addr()?.port()
    };
    let readiness_port = {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        l.local_addr()?.port()
    };
    let envoy_yaml = format!(
        r#"admin:
  address:
    socket_address:
      address: 127.0.0.1
      port_value: {admin_port}

static_resources:
  listeners:
    - name: sandbox_tls_passthrough
      address:
        socket_address:
          address: 127.0.0.1
          port_value: {envoy_port}
      listener_filters:
        - name: envoy.filters.listener.tls_inspector
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector
            enable_ja3_fingerprinting: false
      filter_chains:
        - filters:
            - name: envoy.filters.network.dynamic_modules
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.dynamic_modules.v3.DynamicModuleNetworkFilter
                dynamic_module_config:
                  name: openshell_service_router_envoy
                filter_name: sandbox_sni_router
                filter_config:
                  "@type": type.googleapis.com/google.protobuf.StringValue
                  value: '{{"gateway_endpoint":"https://localhost:{discovery_port}","workspaces":["default"],"gateway_ca":"/etc/openshell/discovery/ca.crt","discovery_client_cert":"/etc/openshell/discovery/tls.crt","discovery_client_key":"/etc/openshell/discovery/tls.key","readiness_address":"127.0.0.1:{readiness_port}"}}'
            - name: envoy.filters.network.tcp_proxy
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
                stat_prefix: sandbox_passthrough
                cluster: supervisor_original_dst

  clusters:
    - name: supervisor_original_dst
      connect_timeout: 5s
      type: ORIGINAL_DST
      lb_policy: CLUSTER_PROVIDED
      original_dst_lb_config:
        metadata_key:
          key: openshell.sandbox_proxy
          path:
            - key: upstream
"#
    );

    let tmp_cfg = bootstrap_dir.path().join("envoy.yaml");
    std::fs::write(&tmp_cfg, &envoy_yaml)?;
    // The private parent directory prevents host-side replacement; Envoy's
    // container UID must be able to read the bind-mounted file itself.
    std::fs::set_permissions(&tmp_cfg, std::fs::Permissions::from_mode(0o644))?;

    let container_name = format!("openshell-envoy-e2e-{envoy_port}");
    println!(
        "Starting Envoy ({envoy_image}) on 127.0.0.1:{envoy_port} (discovery=https://localhost:{discovery_port})..."
    );
    let mut docker_args = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--name".to_string(),
        container_name.clone(),
        "--network=host".to_string(),
        "-e".to_string(),
        "ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/usr/local/lib".to_string(),
        "-v".to_string(),
        format!("{}:/etc/envoy/envoy.yaml:ro", tmp_cfg.display()),
        "-v".to_string(),
        format!("{}:/etc/openshell/discovery:ro", credentials.display()),
    ];
    if let Some(so_abs) = &mounted_so {
        docker_args.push("-v".to_string());
        docker_args.push(format!(
            "{}:/usr/local/lib/libopenshell_service_router_envoy.so:ro",
            so_abs.display()
        ));
    }
    docker_args.extend([
        envoy_image,
        "--disable-hot-restart".to_string(),
        "-c".to_string(),
        "/etc/envoy/envoy.yaml".to_string(),
        "--log-level".to_string(),
        "info".to_string(),
    ]);
    let child = Command::new("docker").args(&docker_args).spawn()?;
    let _guard = EnvoyGuard {
        container_name,
        child,
        _bootstrap_dir: bootstrap_dir,
    };

    // Wait for both the initial discovery snapshot and Envoy's bound listener.
    let envoy_addr: SocketAddr = format!("127.0.0.1:{envoy_port}").parse()?;
    let readiness_addr: SocketAddr = format!("127.0.0.1:{readiness_port}").parse()?;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(mut stream) =
                openshell_core::net::connect_tcp_nodelay_best_effort(readiness_addr).await
            {
                stream
                    .write_all(b"GET /ready HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await?;
                let mut response = Vec::new();
                stream.read_to_end(&mut response).await?;
                if response.starts_with(b"HTTP/1.1 200 ")
                    && openshell_core::net::connect_tcp_nodelay_best_effort(envoy_addr)
                        .await
                        .is_ok()
                {
                    return Ok::<(), std::io::Error>(());
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| "Envoy did not receive its initial discovery snapshot")??;

    // Test 1: Unknown SNI is rejected without dialing backend.
    println!("[1/4] Testing unknown SNI rejection...");
    {
        let mut client = openshell_core::net::connect_tcp_nodelay_best_effort(envoy_addr).await?;
        client
            .write_all(&tls_client_hello("unknown.example.com"))
            .await?;
        assert_closed(&mut client, "unknown SNI").await;
    }
    println!("  PASS: unknown SNI closed immediately");

    // Test 2: Known SNI relays ClientHello bytes verbatim and preserves bidirectional stream.
    println!("[2/4] Testing TLS passthrough + lease renewal...");
    let mut client1 = openshell_core::net::connect_tcp_nodelay_best_effort(envoy_addr).await?;
    let hello = tls_client_hello("demo.example.com");
    client1.write_all(&hello).await?;

    let (mut peer1, _) = tokio::time::timeout(Duration::from_secs(3), backend1.accept()).await??;
    let mut received = vec![0u8; hello.len()];
    peer1.read_exact(&mut received).await?;
    assert_eq!(
        received, hello,
        "ClientHello bytes must pass through unchanged"
    );

    peer1.write_all(b"hello-from-owner-1").await?;
    let mut resp = [0u8; 18];
    client1.read_exact(&mut resp).await?;
    assert_eq!(&resp, b"hello-from-owner-1");

    // Lease-only renewal (same version & endpoint) must keep live stream open.
    let renewed_deadline = tokio::time::Instant::now() + Duration::from_secs(14);
    discovery_state.publish(route_snapshot(
        "rev-2",
        "demo.example.com",
        backend1_addr,
        "owner-1",
        14_000,
    ));
    tokio::time::sleep_until(original_deadline + Duration::from_millis(500)).await;
    assert!(tokio::time::Instant::now() < renewed_deadline);
    peer1.write_all(b"still-alive").await?;
    let mut alive = [0u8; 11];
    tokio::time::timeout(Duration::from_secs(1), client1.read_exact(&mut alive)).await??;
    assert_eq!(&alive, b"still-alive");
    println!("  PASS: ClientHello preserved verbatim and lease renewal kept stream open");

    // Test 3: HA takeover (installation_version + endpoint change) immediately severs old stream
    // and routes new connections to owner-2.
    println!("[3/4] Testing HA takeover (active revocation + reroute to owner-2)...");
    discovery_state.publish(route_snapshot(
        "rev-3",
        "demo.example.com",
        backend2_addr,
        "owner-2",
        14_000,
    ));
    assert_closed(&mut client1, "HA takeover old stream").await;

    let mut client2 = openshell_core::net::connect_tcp_nodelay_best_effort(envoy_addr).await?;
    client2.write_all(&hello).await?;
    let (mut peer2, _) = tokio::time::timeout(Duration::from_secs(3), backend2.accept()).await??;
    let mut received2 = vec![0u8; hello.len()];
    peer2.read_exact(&mut received2).await?;
    assert_eq!(received2, hello);
    peer2.write_all(b"owner-2-ok").await?;
    let mut resp2 = [0u8; 10];
    client2.read_exact(&mut resp2).await?;
    assert_eq!(&resp2, b"owner-2-ok");
    println!("  PASS: old stream severed and new stream routed to owner-2");

    // Test 4: Route withdrawal immediately severs active stream.
    println!("[4/4] Testing route withdrawal revocation...");
    discovery_state.publish(ServiceRouteSnapshot {
        revision: "rev-4".into(),
        routes: vec![],
    });
    assert_closed(&mut client2, "route withdrawal").await;
    println!("  PASS: active stream severed on route withdrawal");

    println!("All Envoy dynamic-module ORIGINAL_DST e2e checks passed!");
    Ok(())
}
