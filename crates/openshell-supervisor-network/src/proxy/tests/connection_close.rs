// SPDX-License-Identifier: Apache-2.0

use super::*;
use openshell_ocsf::test_support::OcsfCapture;
use tokio::io::DuplexStream;
use tracing::instrument::WithSubscriber as _;
use tracing_subscriber::layer::SubscriberExt as _;

const WORKLOAD: &str = "192.0.2.20:42123";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
const REST_ENDPOINT: &str = "        protocol: rest
        enforcement: enforce
        rules:
          - allow: { method: GET, path: /allowed }";
// Debug-build policy evaluation is slow when tests run in parallel.
const SCENARIO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn engine(ip: Ipv4Addr, port: u16, endpoint: &str) -> Arc<OpaEngine> {
    Arc::new(
        native_identity_engine(
            include_str!("../../../data/sandbox-policy.rego"),
            &format!(
                r#"
network_policies:
  metered:
    name: metered
    endpoints:
      - host: "{ip}"
        port: {port}
        allowed_ips: ["{ip}/32"]
{endpoint}
    binaries:
      - path: /usr/bin/curl
"#
            ),
        )
        .unwrap(),
    )
}

fn tls_state() -> Arc<ProxyTlsState> {
    use crate::l7::tls::{CertCache, SandboxCa};
    let ca = SandboxCa::generate().unwrap();
    let config = Arc::new(
        openshell_crypto::tls::client_builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    Arc::new(ProxyTlsState::new(CertCache::new(ca), config))
}

/// Run one CONNECT through the proxy, capturing the OCSF records it emits.
fn connect(
    engine: &Arc<OpaEngine>,
    tls: Option<Arc<ProxyTlsState>>,
    capture: &OcsfCapture,
) -> (JoinHandle<Result<()>>, DuplexStream) {
    let (proxy, workload) = tokio::io::duplex(8192);
    let identity = Ok(ContractBinaryIdentity {
        executable: ContractExecutableIdentity {
            path: executable_path("/usr/bin/curl"),
            digest: Some("44".repeat(32).parse().unwrap()),
        },
        ancestors: Vec::new(),
        cmdline_paths: Vec::new(),
        process: None,
    });
    let handler = tokio::spawn(
        handle_mediated_connection(
            tokio::io::BufReader::new(Box::new(proxy)),
            Some(identity),
            Some((
                WORKLOAD.parse().unwrap(),
                "192.0.2.10:3128".parse().unwrap(),
            )),
            None,
            None,
            PolicyEngine::from(Arc::clone(engine)),
            Arc::new(BinaryIdentityCache::new()),
            Arc::new(AtomicU32::new(0)),
            tls,
            None,
            AgentProposals::default(),
            Arc::new(None),
            Arc::new(None),
            Arc::new(None),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .with_subscriber(tracing_subscriber::registry().with(capture.clone())),
    );
    (handler, workload)
}

async fn establish(workload: &mut DuplexStream, target: SocketAddr) -> Vec<u8> {
    workload
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    read_http_headers_with_timeout(workload, SCENARIO_TIMEOUT).await
}

async fn within<T>(scenario: impl Future<Output = T>) -> T {
    tokio::time::timeout(SCENARIO_TIMEOUT, scenario)
        .await
        .expect("scenario did not finish")
}

async fn finished(handler: JoinHandle<Result<()>>) -> Result<()> {
    tokio::time::timeout(SCENARIO_TIMEOUT, handler)
        .await
        .expect("connection handler did not finish")
        .unwrap()
}

/// The allowed Open and the Close of one connection, which share its uid.
fn open_and_close(capture: &OcsfCapture) -> (serde_json::Value, serde_json::Value) {
    let records = capture.json_events();
    let network = |activity: u8| {
        records
            .iter()
            .filter(|record| {
                record["class_uid"] == 4001
                    && record["activity_id"] == activity
                    && (activity != 1 || record["action_id"] == 1)
            })
            .collect::<Vec<_>>()
    };
    let opens = network(1);
    let closes = network(2);
    assert_eq!(opens.len(), 1, "{records:?}");
    assert_eq!(closes.len(), 1, "{records:?}");
    let (open, close) = (opens[0].clone(), closes[0].clone());
    let uid = close["connection_info"]["uid"].as_str().unwrap();
    assert!(uuid::Uuid::parse_str(uid).is_ok(), "{close:?}");
    assert_eq!(open["connection_info"]["uid"], uid, "{open:?}");
    assert_eq!(open["action_id"], 1);
    assert_eq!(close["dst_endpoint"], open["dst_endpoint"]);
    assert_eq!(close["src_endpoint"]["ip"], "192.0.2.20");
    assert_eq!(close["firewall_rule"]["name"], "metered");
    openshell_ocsf_validate::validate_event(&close)
        .unwrap_or_else(|e| panic!("Close must be schema-valid: {e}"));
    (open, close)
}

#[tokio::test]
async fn raw_tunnel_close_reports_destination_totals() {
    let Some(ip) = non_loopback_test_ipv4() else {
        eprintln!("skipping: no routable non-loopback IPv4 test address");
        return;
    };
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let engine = engine(ip, target.port(), "        tls: skip");
    let capture = OcsfCapture::default();
    let (handler, mut workload) = connect(&engine, None, &capture);

    let destination = async {
        let (mut upstream, _) = listener.accept().await.unwrap();
        let mut request = [0; 12];
        upstream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request-body");
        upstream.write_all(b"pong").await.unwrap();
        upstream.shutdown().await.unwrap();
    };
    let client = async {
        assert!(
            establish(&mut workload, target)
                .await
                .starts_with(b"HTTP/1.1 200 ")
        );
        workload.write_all(b"request-body").await.unwrap();
        workload.shutdown().await.unwrap();
        let mut response = Vec::new();
        workload.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"pong");
    };
    within(async { tokio::join!(destination, client) }).await;
    finished(handler).await.unwrap();

    let (_, close) = open_and_close(&capture);
    assert_eq!(close["status_id"], 1, "{close:?}");
    assert!(close.get("status_detail").is_none());
    assert_eq!(close["cumulative_traffic"]["bytes_out"], 12);
    assert_eq!(close["cumulative_traffic"]["bytes_in"], 4);
    assert!(close["duration"].as_i64().unwrap() >= 0);
}

#[tokio::test]
async fn workload_abort_on_a_raw_tunnel_reports_a_successful_close() {
    let Some(ip) = non_loopback_test_ipv4() else {
        eprintln!("skipping: no routable non-loopback IPv4 test address");
        return;
    };
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let engine = engine(ip, target.port(), "        tls: skip");
    let capture = OcsfCapture::default();
    let (handler, mut workload) = connect(&engine, None, &capture);

    let destination = async {
        let (mut upstream, _) = listener.accept().await.unwrap();
        // More than the workload's buffer, so the relay is still writing when
        // the workload goes away.
        let _ = upstream.write_all(&vec![0_u8; 64 * 1024]).await;
        let _ = upstream.read_to_end(&mut Vec::new()).await;
    };
    let client = async move {
        assert!(
            establish(&mut workload, target)
                .await
                .starts_with(b"HTTP/1.1 200 ")
        );
        let mut first = [0; 1];
        workload.read_exact(&mut first).await.unwrap();
        drop(workload);
    };
    let ((), (), result) =
        within(async { tokio::join!(destination, client, finished(handler)) }).await;
    assert!(result.is_err(), "the relay sees the workload's abort");

    let (_, close) = open_and_close(&capture);
    assert_eq!(close["status_id"], 1, "{close:?}");
    assert!(close.get("status_detail").is_none(), "{close:?}");
    assert!(close["cumulative_traffic"]["bytes_in"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn inspected_http_close_reports_bytes_exchanged_with_the_destination() {
    let Some(ip) = non_loopback_test_ipv4() else {
        eprintln!("skipping: no routable non-loopback IPv4 test address");
        return;
    };
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let engine = engine(ip, target.port(), REST_ENDPOINT);
    let capture = OcsfCapture::default();
    // A REST route needs TLS termination state even for plaintext HTTP.
    let (handler, mut workload) = connect(&engine, Some(tls_state()), &capture);

    let destination = async {
        let (mut upstream, _) = listener.accept().await.unwrap();
        let mut received = read_http_headers_with_timeout(&mut upstream, SCENARIO_TIMEOUT).await;
        assert!(received.starts_with(b"GET /allowed HTTP/1.1\r\n"));
        upstream.write_all(RESPONSE).await.unwrap();
        upstream.read_to_end(&mut received).await.unwrap();
        received.len()
    };
    let client = async {
        assert!(
            establish(&mut workload, target)
                .await
                .starts_with(b"HTTP/1.1 200 ")
        );
        workload
            .write_all(
                format!("GET /allowed HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        workload.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    };
    let (forwarded, ()) = within(async { tokio::join!(destination, client) }).await;
    finished(handler).await.unwrap();

    let (open, close) = open_and_close(&capture);
    assert!(
        open["message"]
            .as_str()
            .unwrap()
            .starts_with("CONNECT_L7 allowed ")
    );
    assert_eq!(close["status_id"], 1, "{close:?}");
    assert_eq!(close["cumulative_traffic"]["bytes_out"], forwarded);
    assert_eq!(close["cumulative_traffic"]["bytes_in"], RESPONSE.len());
}

#[tokio::test]
async fn denied_inspected_request_reports_a_rejected_close() {
    let Some(ip) = non_loopback_test_ipv4() else {
        eprintln!("skipping: no routable non-loopback IPv4 test address");
        return;
    };
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let engine = engine(ip, target.port(), REST_ENDPOINT);
    let capture = OcsfCapture::default();
    let (handler, mut workload) = connect(&engine, Some(tls_state()), &capture);

    let _upstream = within(async {
        assert!(
            establish(&mut workload, target)
                .await
                .starts_with(b"HTTP/1.1 200 ")
        );
        let (upstream, _) = listener.accept().await.unwrap();
        workload
            .write_all(format!("GET /denied HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        workload.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 403 "), "{response:?}");
        upstream
    })
    .await;
    finished(handler).await.unwrap();

    let (_, close) = open_and_close(&capture);
    assert_eq!(close["status_id"], 2, "{close:?}");
    assert!(
        close["status_detail"].as_str().unwrap().contains("denied"),
        "{close:?}"
    );
    assert_eq!(close["cumulative_traffic"]["bytes_out"], 0);
    let denials: Vec<_> = capture
        .json_events()
        .into_iter()
        .filter(|record| record["class_uid"] == 4002 && record["action_id"] == 2)
        .collect();
    assert!(!denials.is_empty());
    for denial in denials {
        assert_eq!(
            denial["connection_info"]["uid"], close["connection_info"]["uid"],
            "{denial:?}"
        );
        openshell_ocsf_validate::validate_event(&denial)
            .unwrap_or_else(|e| panic!("denial must be schema-valid: {e}"));
    }
}

#[tokio::test]
async fn upstream_http_failure_reports_an_interrupted_close() {
    let Some(ip) = non_loopback_test_ipv4() else {
        eprintln!("skipping: no routable non-loopback IPv4 test address");
        return;
    };
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let engine = engine(ip, target.port(), REST_ENDPOINT);
    let capture = OcsfCapture::default();
    let (handler, mut workload) = connect(&engine, Some(tls_state()), &capture);

    let destination = async {
        let (mut upstream, _) = listener.accept().await.unwrap();
        read_http_headers_with_timeout(&mut upstream, SCENARIO_TIMEOUT).await;
    };
    let client = async {
        assert!(
            establish(&mut workload, target)
                .await
                .starts_with(b"HTTP/1.1 200 ")
        );
        workload
            .write_all(format!("GET /allowed HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        workload.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 502 "), "{response:?}");
    };
    within(async { tokio::join!(destination, client) }).await;
    finished(handler).await.unwrap();

    let (_, close) = open_and_close(&capture);
    assert_eq!(close["status_id"], 2, "{close:?}");
    assert!(
        close["status_detail"]
            .as_str()
            .unwrap()
            .contains("upstream"),
        "{close:?}"
    );
}

#[tokio::test]
async fn unsolicited_idle_upstream_data_reports_one_interrupted_close() {
    let Some(ip) = non_loopback_test_ipv4() else {
        eprintln!("skipping: no routable non-loopback IPv4 test address");
        return;
    };
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let engine = engine(ip, target.port(), REST_ENDPOINT);
    let capture = OcsfCapture::default();
    let (handler, mut workload) = connect(&engine, Some(tls_state()), &capture);

    let (answered, response_delivered) = tokio::sync::oneshot::channel();
    let destination = async {
        let (mut upstream, _) = listener.accept().await.unwrap();
        read_http_headers_with_timeout(&mut upstream, SCENARIO_TIMEOUT).await;
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        response_delivered.await.unwrap();
        upstream.write_all(b"unsolicited").await.unwrap();
        upstream
    };
    let client = async {
        assert!(
            establish(&mut workload, target)
                .await
                .starts_with(b"HTTP/1.1 200 ")
        );
        workload
            .write_all(format!("GET /allowed HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = read_http_headers_with_timeout(&mut workload, SCENARIO_TIMEOUT).await;
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        answered.send(()).unwrap();
        workload.read_to_end(&mut response).await.unwrap();
    };
    let (_upstream, ()) = within(async { tokio::join!(destination, client) }).await;
    finished(handler).await.unwrap();

    let (_, close) = open_and_close(&capture);
    assert_eq!(close["status_id"], 2, "{close:?}");
    assert!(
        close["status_detail"]
            .as_str()
            .unwrap()
            .contains("unsolicited"),
        "{close:?}"
    );
}

#[tokio::test]
async fn policy_change_reports_an_interrupted_close() {
    let Some(ip) = non_loopback_test_ipv4() else {
        eprintln!("skipping: no routable non-loopback IPv4 test address");
        return;
    };
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let engine = engine(ip, target.port(), "        tls: skip");
    let capture = OcsfCapture::default();
    let (handler, mut workload) = connect(&engine, None, &capture);

    let _upstream = within(async {
        assert!(
            establish(&mut workload, target)
                .await
                .starts_with(b"HTTP/1.1 200 ")
        );
        let (mut upstream, _) = listener.accept().await.unwrap();
        workload.write_all(b"ping").await.unwrap();
        let mut request = [0; 4];
        upstream.read_exact(&mut request).await.unwrap();
        upstream
    })
    .await;
    engine
        .enter_fail_closed("candidate policy validation failed")
        .unwrap();
    finished(handler).await.unwrap();

    let (_, close) = open_and_close(&capture);
    assert_eq!(close["status_id"], 2, "{close:?}");
    assert!(
        close["status_detail"]
            .as_str()
            .unwrap()
            .contains("policy changed"),
        "{close:?}"
    );
    assert_eq!(close["cumulative_traffic"]["bytes_out"], 4);
}

#[tokio::test]
async fn denied_connect_has_no_close() {
    let Some(ip) = non_loopback_test_ipv4() else {
        eprintln!("skipping: no routable non-loopback IPv4 test address");
        return;
    };
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let engine = engine(ip, target.port().wrapping_add(1), "        tls: skip");
    let capture = OcsfCapture::default();
    let (handler, mut workload) = connect(&engine, None, &capture);

    assert!(
        within(establish(&mut workload, target))
            .await
            .starts_with(b"HTTP/1.1 403 ")
    );
    finished(handler).await.unwrap();

    let records = capture.json_events();
    assert!(
        records
            .iter()
            .any(|record| record["class_uid"] == 4001 && record["action_id"] == 2),
        "{records:?}"
    );
    assert!(
        !records
            .iter()
            .any(|record| record["class_uid"] == 4001 && record["activity_id"] == 2),
        "{records:?}"
    );
}
