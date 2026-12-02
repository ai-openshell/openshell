// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::l7::tls::{self, CertCache, SandboxCa};
use crate::opa::OpaEngine;
use crate::test_support::{executable_path, policy_with_native_executable_paths};
use openshell_core::proposals::AgentProposals;
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject as _};
use std::time::Duration;
use tokio_rustls::TlsConnector;

const HOST: &str = "host.openshell.internal";
const LOOPBACK: &str = "127.0.0.1:0";
const DEADLINE: Duration = Duration::from_secs(10);
const TLS_ONLY: &str = "        allowed_transports: [tls]\n";
const PLAINTEXT_ONLY: &str = "        allowed_transports: [plaintext]\n";
const BOTH_TRANSPORTS: &str = "        allowed_transports: [tls, plaintext]\n";
const CREDENTIALED: &str = "        provider_credentialed: true\n";
const ORIGIN_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\norigin-ok";

async fn proxy_connection(
    port: u16,
    endpoint_fields: &str,
    tls_state: Option<Arc<ProxyTlsState>>,
    upstream_proxy: Option<UpstreamProxyConfig>,
) -> (TcpStream, JoinHandle<Result<()>>) {
    let policy = policy_with_native_executable_paths(&format!(
        r#"
network_policies:
  api:
    name: api
    endpoints:
      - host: {HOST}
        port: {port}
        protocol: rest
        enforcement: enforce
{endpoint_fields}        rules:
          - allow: {{ method: GET, path: /status }}
    binaries:
      - path: /usr/bin/test-client
"#,
    ));
    let engine = Arc::new(
        OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), &policy)
            .expect("load transport policy"),
    );
    let identity = ContractBinaryIdentity {
        executable: ContractExecutableIdentity {
            path: executable_path("/usr/bin/test-client"),
            digest: Some("00".repeat(32).parse().unwrap()),
        },
        ancestors: Vec::new(),
        cmdline_paths: Vec::new(),
        process: None,
    };
    let listener = TcpListener::bind(LOOPBACK).await.unwrap();
    let client = connect_tcp_nodelay_best_effort(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, peer) = listener.accept().await.unwrap();
    let addresses = Some((peer, server.local_addr().unwrap()));
    let (_, resolver) = SecretResolver::from_provider_env(
        [(
            "TRANSPORT_TEST_TOKEN".to_string(),
            "test-origin-token".to_string(),
        )]
        .into_iter()
        .collect(),
    );
    let task = tokio::spawn(Box::pin(handle_mediated_connection(
        tokio::io::BufReader::new(Box::new(server)),
        Some(Ok(identity)),
        addresses,
        None, // transparent_open
        None, // policy_dns
        engine.into(),
        Arc::new(BinaryIdentityCache::new()),
        Arc::new(AtomicU32::new(0)),
        tls_state,
        None, // policy_local_ctx
        AgentProposals::default(),
        Arc::new(Some("127.0.0.1".parse().unwrap())), // backend-pinned gateway
        Arc::new(None),                               // trusted_host_gateway
        Arc::new(upstream_proxy),
        None,                   // provider_credentials
        resolver.map(Arc::new), // secret_resolver
        None,                   // denial_tx
        None,                   // activity_tx
        None,                   // endpoint_observation_tx
        None,                   // required_proxy_authorization
    )));
    (client, task)
}

async fn read_headers(stream: &mut (impl TokioAsyncRead + Unpin)) -> Vec<u8> {
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        headers.push(stream.read_u8().await.expect("complete HTTP headers"));
    }
    headers
}

async fn start_connect(client: &mut TcpStream, port: u16) {
    let authority = format!("{HOST}:{port}");
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let response = read_headers(client).await;
    assert!(
        response.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{}",
        String::from_utf8_lossy(&response)
    );
}

fn request(port: u16, absolute_form: bool) -> Vec<u8> {
    let target = if absolute_form {
        format!("http://{HOST}:{port}/status")
    } else {
        "/status".to_string()
    };
    format!("GET {target} HTTP/1.1\r\nHost: {HOST}:{port}\r\nAuthorization: Bearer openshell:resolve:env:TRANSPORT_TEST_TOKEN\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

async fn respond_from_origin(mut stream: impl TokioAsyncRead + TokioAsyncWrite + Unpin) {
    let headers = read_headers(&mut stream).await;
    assert!(headers.starts_with(b"GET /status HTTP/1.1\r\n"));
    let headers = String::from_utf8_lossy(&headers);
    let auth: Vec<_> = headers
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.trim())
        })
        .collect();
    assert_eq!(auth, ["Bearer test-origin-token"]);
    stream.write_all(ORIGIN_RESPONSE).await.unwrap();
    stream.shutdown().await.unwrap();
}

fn assert_origin_response(response: &[u8]) {
    let response = String::from_utf8_lossy(response);
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.ends_with("\r\n\r\norigin-ok"), "{response}");
}

fn assert_transport_denial(response: &[u8]) {
    let response = String::from_utf8_lossy(response);
    assert!(
        response.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "{response}"
    );
    let (_, body) = response.split_once("\r\n\r\n").unwrap();
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(body["error"], "transport_not_allowed");
}

// The upstream proxy fixture makes logical port 443 testable without a
// privileged listener. It also supplies the actual origin on the tunnel.
async fn upstream_listener() -> (TcpListener, UpstreamProxyConfig) {
    let listener = TcpListener::bind(LOOPBACK).await.unwrap();
    let upstream = UpstreamProxyConfig::from_args(&upstream_proxy::UpstreamProxyArgs {
        https_proxy: Some(format!("http://{}", listener.local_addr().unwrap())),
        ..Default::default()
    })
    .unwrap()
    .unwrap();
    (listener, upstream)
}

async fn accept_origin(listener: &TcpListener, port: u16) -> TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    let headers = read_headers(&mut socket).await;
    assert!(headers.starts_with(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n").as_bytes()));
    socket
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .unwrap();
    socket
}

async fn assert_no_origin_connection(listener: &TcpListener) {
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "the transport denial opened an origin connection"
    );
}

fn trust_ca(ca: &SandboxCa) -> Arc<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.cert_pem().as_bytes()).unwrap())
        .unwrap();
    Arc::new(
        openshell_crypto::tls::client_builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[tokio::test]
async fn connect_enforces_plaintext_transport_before_sending_application_bytes() {
    for (port, endpoint_fields, allowed) in [
        (443, "", false),
        (443, TLS_ONLY, false),
        (8443, CREDENTIALED, false),
        (443, PLAINTEXT_ONLY, true),
        (443, BOTH_TRANSPORTS, true),
    ] {
        tokio::time::timeout(DEADLINE, async {
            let (listener, upstream) = upstream_listener().await;
            // Plaintext is usable without a TLS context, including on mixed endpoints.
            let tls = (!allowed).then(|| {
                let ca = SandboxCa::generate().unwrap();
                let roots = trust_ca(&ca);
                Arc::new(ProxyTlsState::new(CertCache::new(ca), roots))
            });
            let (mut client, proxy) =
                proxy_connection(port, endpoint_fields, tls, Some(upstream)).await;
            let listener = Arc::new(listener);
            let origin = allowed.then(|| {
                let listener = Arc::clone(&listener);
                tokio::spawn(async move {
                    respond_from_origin(accept_origin(&listener, port).await).await;
                })
            });

            start_connect(&mut client, port).await;
            client.write_all(&request(port, false)).await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            if allowed {
                assert_origin_response(&response);
            } else {
                assert_transport_denial(&response);
            }
            proxy.await.unwrap().unwrap();
            if let Some(origin) = origin {
                origin.await.unwrap();
            } else {
                assert_no_origin_connection(&listener).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("plaintext CONNECT timed out for {port} with {endpoint_fields:?}")
        });
    }
}

#[tokio::test]
async fn tls_connect_requires_an_allowed_transport_and_a_trusted_origin() {
    for (endpoint_fields, origin_name, trusted) in [
        ("", HOST, true),
        (TLS_ONLY, HOST, true),
        (BOTH_TRANSPORTS, HOST, true),
        (TLS_ONLY, "wrong.example.test", true),
        (TLS_ONLY, HOST, false),
        (PLAINTEXT_ONLY, HOST, true),
    ] {
        tokio::time::timeout(DEADLINE, async {
            let port = 443;
            let plaintext_only = endpoint_fields == PLAINTEXT_ONLY;
            let origin_verified = trusted && origin_name == HOST;
            let (listener, upstream) = upstream_listener().await;
            let proxy_ca = SandboxCa::generate().unwrap();
            let client_roots = trust_ca(&proxy_ca);
            let origin_ca = SandboxCa::generate().unwrap();
            let origin_roots = if trusted {
                trust_ca(&origin_ca)
            } else {
                Arc::clone(&client_roots)
            };
            let origin_tls =
                ProxyTlsState::new(CertCache::new(origin_ca), Arc::clone(&origin_roots));
            let proxy_tls = Arc::new(ProxyTlsState::new(CertCache::new(proxy_ca), origin_roots));
            let (mut client, proxy) =
                proxy_connection(port, endpoint_fields, Some(proxy_tls), Some(upstream)).await;
            let listener = Arc::new(listener);
            let origin = (!plaintext_only).then(|| {
                let listener = Arc::clone(&listener);
                tokio::spawn(async move {
                    let socket = accept_origin(&listener, port).await;
                    let tls = tls::tls_terminate_client(socket, &origin_tls, origin_name).await;
                    if origin_verified {
                        respond_from_origin(tls.expect("verified origin TLS handshake")).await;
                    } else {
                        assert!(tls.is_err(), "unverified origin completed a TLS handshake");
                    }
                })
            });

            start_connect(&mut client, port).await;
            let downstream_tls = TlsConnector::from(client_roots)
                .connect(ServerName::try_from(HOST).unwrap(), client)
                .await;
            if plaintext_only {
                assert!(
                    downstream_tls.is_err(),
                    "plaintext-only policy accepted TLS"
                );
            } else {
                let mut downstream_tls = downstream_tls.expect("sandbox TLS handshake");
                let write = downstream_tls.write_all(&request(port, false)).await;
                if origin_verified {
                    write.unwrap();
                    let mut response = read_headers(&mut downstream_tls).await;
                    let mut body = [0; 9];
                    downstream_tls.read_exact(&mut body).await.unwrap();
                    response.extend_from_slice(&body);
                    assert_origin_response(&response);
                } else {
                    let mut response = Vec::new();
                    let _ = downstream_tls.read_to_end(&mut response).await;
                    assert!(response.is_empty(), "unverified origin returned a response");
                }
            }
            let result = proxy.await.unwrap();
            if plaintext_only || origin_verified {
                result.unwrap();
            } else {
                assert!(
                    result.is_err(),
                    "proxy accepted an invalid origin certificate"
                );
            }
            if let Some(origin) = origin {
                origin.await.unwrap();
            } else {
                assert_no_origin_connection(&listener).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("TLS CONNECT timed out with {endpoint_fields:?} and {origin_name}")
        });
    }
}

#[tokio::test]
async fn absolute_form_http_enforces_the_same_transport_policy() {
    for (endpoint_fields, allowed) in [
        (TLS_ONLY, false),
        (CREDENTIALED, false),
        (PLAINTEXT_ONLY, true),
    ] {
        tokio::time::timeout(DEADLINE, async {
            let listener = TcpListener::bind(LOOPBACK).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (mut client, proxy) = proxy_connection(port, endpoint_fields, None, None).await;
            client.write_all(&request(port, true)).await.unwrap();
            let mut response = Vec::new();
            if allowed {
                let (origin, _) = listener.accept().await.unwrap();
                respond_from_origin(origin).await;
                client.read_to_end(&mut response).await.unwrap();
                assert_origin_response(&response);
            } else {
                client.read_to_end(&mut response).await.unwrap();
                assert_transport_denial(&response);
                assert_no_origin_connection(&listener).await;
            }
            proxy.await.unwrap().unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("absolute-form HTTP timed out with {endpoint_fields:?}"));
    }
}

#[tokio::test]
async fn mixed_transports_never_fall_back_to_an_opaque_tunnel() {
    let (listener, upstream) = upstream_listener().await;
    let (mut client, proxy) = proxy_connection(443, BOTH_TRANSPORTS, None, Some(upstream)).await;
    start_connect(&mut client, 443).await;
    client.write_all(b"SSH-2.0-test\r\n").await.unwrap();
    client.shutdown().await.unwrap();
    tokio::time::timeout(DEADLINE, proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_no_origin_connection(&listener).await;
}

#[tokio::test]
async fn credentialed_sibling_intersects_to_tls_across_paths() {
    let port = 8443;
    let policy = policy_with_native_executable_paths(&format!(
        r#"
network_policies:
  auth_api:
    name: auth_api
    endpoints:
      - host: {HOST}
        port: {port}
        path: /auth/**
        protocol: rest
        enforcement: enforce
        provider_credentialed: true
        rules:
          - allow: {{ method: GET, path: /auth/token }}
    binaries:
      - path: /usr/bin/test-client
  public_api:
    name: public_api
    endpoints:
      - host: {HOST}
        port: {port}
        path: /status
        protocol: rest
        enforcement: enforce
        rules:
          - allow: {{ method: GET, path: /status }}
    binaries:
      - path: /usr/bin/test-client
"#,
    ));
    let engine = Arc::new(
        OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), &policy)
            .expect("load sibling transport policy"),
    );
    let identity = ContractBinaryIdentity {
        executable: ContractExecutableIdentity {
            path: executable_path("/usr/bin/test-client"),
            digest: Some("00".repeat(32).parse().unwrap()),
        },
        ancestors: Vec::new(),
        cmdline_paths: Vec::new(),
        process: None,
    };
    let (listener, upstream) = upstream_listener().await;
    let ca = SandboxCa::generate().unwrap();
    let roots = trust_ca(&ca);
    let tls_state = Arc::new(ProxyTlsState::new(CertCache::new(ca), roots));
    let proxy_listener = TcpListener::bind(LOOPBACK).await.unwrap();
    let mut client = connect_tcp_nodelay_best_effort(proxy_listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, peer) = proxy_listener.accept().await.unwrap();
    let addresses = Some((peer, server.local_addr().unwrap()));
    let proxy = tokio::spawn(Box::pin(handle_mediated_connection(
        tokio::io::BufReader::new(Box::new(server)),
        Some(Ok(identity)),
        addresses,
        None,
        None,
        engine.into(),
        Arc::new(BinaryIdentityCache::new()),
        Arc::new(AtomicU32::new(0)),
        Some(tls_state),
        None,
        AgentProposals::default(),
        Arc::new(Some("127.0.0.1".parse().unwrap())),
        Arc::new(None),
        Arc::new(Some(upstream)),
        None,
        None,
        None,
        None,
        None,
        None,
    )));

    start_connect(&mut client, port).await;
    client.write_all(&request(port, false)).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_transport_denial(&response);
    proxy.await.unwrap().unwrap();
    assert_no_origin_connection(&listener).await;
}

#[test]
fn raw_transparent_tcp_fails_closed_for_inspected_http_endpoints() {
    let binary_path = executable_path("/usr/bin/test-client");
    for (port, endpoint_yaml, expected_rejected) in [
        (443, "        protocol: rest\n        access: full\n", true),
        (8443, "        protocol: rest\n        access: full\n", true),
        (
            8443,
            "        protocol: rest\n        access: full\n        allowed_transports: [plaintext]\n",
            true,
        ),
        (8443, "        protocol: tcp\n", false),
        (8443, "", false),
        (8443, "        tls: skip\n", false),
    ] {
        let policy = policy_with_native_executable_paths(&format!(
            r#"
network_policies:
  api:
    name: api
    endpoints:
      - host: {HOST}
        port: {port}
{endpoint_yaml}    binaries:
      - path: /usr/bin/test-client
"#,
        ));
        let engine: PolicyEngine = Arc::new(
            OpaEngine::from_strings(include_str!("../../data/sandbox-policy.rego"), &policy)
                .expect("load transparent policy"),
        )
        .into();
        let input = crate::policy_types::NetworkInput {
            host: HOST.to_string(),
            port,
            binary_path: binary_path.clone(),
            binary_sha256: String::new(),
            ancestors: Vec::new(),
            cmdline_paths: Vec::new(),
        };
        let authorization = engine.authorize_egress(&input).expect("authorize");
        assert!(
            matches!(authorization.action, NetworkAction::Allow { .. }),
            "expected allow for {endpoint_yaml:?}"
        );
        let decision = EgressDecision {
            intent: EgressIntent::transparent_tcp(HOST.to_string(), port),
            action: authorization.action.clone(),
            policy_generation: authorization.generation,
            engine: "opa",
            identity: ProcessIdentityEvidence::Available,
            endpoint: EndpointDecision::from_authorization(&authorization),
            binary: Some(binary_path.clone()),
            binary_pid: None,
            ancestors: Vec::new(),
            cmdline_paths: Vec::new(),
            process: None,
        };
        let rejected = reject_inspected_transparent_tcp(
            &decision,
            SocketAddr::from(([127, 0, 0, 1], 40_000)),
            &None,
        )
        .expect("transport check");
        assert_eq!(
            rejected, expected_rejected,
            "transparent TCP rejection mismatch for port {port} ({endpoint_yaml:?})"
        );
    }
}
