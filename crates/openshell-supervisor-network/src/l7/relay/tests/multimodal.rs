// SPDX-License-Identifier: Apache-2.0

use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use openshell_core::proto::HttpBodyMode;
use tokio::io::{AsyncBufReadExt as _, BufReader};

const POLICY: &str = r#"
network_middlewares:
  guard:
    middleware: test/session-echo
    on_error: fail_closed
    endpoints:
      include: ["api.example.test"]
network_policies:
  model:
    name: model
    endpoints:
      - host: api.example.test
        port: 8080
        protocol: rest
        enforcement: enforce
        rules:
          - allow:
              method: POST
              path: "/v1/responses"
    binaries:
      - { path: /usr/bin/curl }
"#;

#[tokio::test]
async fn duplex_inspects_tools_before_streaming_a_large_image() {
    let image = STANDARD.encode(vec![0x42; 5 * 1024 * 1024]);
    for chunked in [false, true] {
        for tool in ["lookup", "delete"] {
            let body = format!(r#"{{"tools":[{{"name":"{tool}"}}],"image":"{image}"}}"#);
            assert!(body.len() > 4 * 1024 * 1024);
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                exchange(body.as_bytes(), chunked, tool == "lookup"),
            )
            .await
            .expect("model request stalled");
        }
    }
}

async fn exchange(body: &[u8], chunked: bool, allowed: bool) {
    let engine = OpaEngine::from_strings(TEST_POLICY, POLICY).unwrap();
    let preflights = Arc::default();
    engine.set_middleware_runner_for_tests(openshell_supervisor_middleware::ChainRunner::new(
        Arc::new(HookEchoRequestStage {
            // A fixed JSON serialization for this fixture, not a general JSON parser.
            required_prefix: br#"{"tools":[{"name":"lookup"}],"#,
            header_mutations: Vec::new(),
            drop_body: false,
            reject: false,
            preflights: Arc::clone(&preflights),
        }),
    ));
    let input = NetworkInput {
        host: "api.example.test".into(),
        port: 8080,
        binary_path: PathBuf::from("/usr/bin/curl"),
        binary_sha256: "unused".into(),
        ancestors: vec![],
        cmdline_paths: vec![],
    };
    let (endpoint, generation) = engine
        .query_endpoint_config_with_generation(&input)
        .unwrap();
    let config = crate::l7::parse_l7_config(&endpoint.unwrap()).unwrap();
    let tunnel = engine.clone_engine_for_tunnel(generation).unwrap();
    let (env, resolver) = SecretResolver::from_provider_env(TestHashMap::from([(
        "API_TOKEN".to_string(),
        "test-model-token".to_string(),
    )]));
    let ctx = L7EvalContext {
        host: input.host,
        port: input.port,
        request_default_port: Some(443),
        policy_name: "model".into(),
        binary_path: "/usr/bin/curl".into(),
        secret_resolver: Some(Arc::new(resolver.unwrap())),
        ..Default::default()
    };
    let (app, mut client) = tokio::io::duplex(64 * 1024);
    let (mut server, upstream) = tokio::io::duplex(64 * 1024);
    let relay = tokio::spawn(async move {
        relay_rest(&config, &tunnel, &mut client, &mut server, &ctx)
            .await
            .unwrap();
    });
    let (mut reader, mut writer) = tokio::io::split(app);
    let framing = if chunked {
        "Transfer-Encoding: chunked".to_owned()
    } else {
        format!("Content-Length: {}", body.len())
    };
    let head = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: api.example.test:8080\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\n{framing}\r\n\r\n",
        env["API_TOKEN"]
    );
    let upload = async {
        writer.write_all(head.as_bytes()).await?;
        if chunked {
            // Split the tool name across HTTP chunks.
            for part in [&body[..21], &body[21..]] {
                writer
                    .write_all(format!("{:x}\r\n", part.len()).as_bytes())
                    .await?;
                writer.write_all(part).await?;
                writer.write_all(b"\r\n").await?;
            }
            writer.write_all(b"0\r\n\r\n").await
        } else {
            writer.write_all(body).await
        }
    };
    let provider = async {
        let mut upstream = BufReader::new(upstream);
        if !allowed {
            assert_eq!(
                upstream.read(&mut [0]).await.unwrap(),
                0,
                "denied request reached provider"
            );
            return;
        }
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(upstream.read_line(&mut headers).await.unwrap(), 0);
        }
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-model-token")
        );
        let mut received = Vec::new();
        if chunked {
            loop {
                let mut size = String::new();
                upstream.read_line(&mut size).await.unwrap();
                let count = usize::from_str_radix(size.trim(), 16).unwrap();
                let start = received.len();
                assert!(start + count <= body.len());
                received.resize(start + count, 0);
                upstream.read_exact(&mut received[start..]).await.unwrap();
                let mut end = [0; 2];
                upstream.read_exact(&mut end).await.unwrap();
                assert_eq!(&end, b"\r\n");
                if count == 0 {
                    break;
                }
            }
        } else {
            received.resize(body.len(), 0);
            upstream.read_exact(&mut received).await.unwrap();
        }
        assert!(received == body, "streamed model request changed");
        upstream
            .get_mut()
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    };
    let mut response = String::new();
    let (sent, (), read) = tokio::join!(upload, provider, reader.read_to_string(&mut response));
    read.unwrap();
    relay.await.unwrap();
    if allowed {
        sent.unwrap();
        assert!(response.starts_with("HTTP/1.1 204"), "{response}");
    } else {
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("unexpected_tools"), "{response}");
    }
    let preflights = preflights.lock().unwrap();
    assert_eq!(preflights.len(), 1);
    let offer = &preflights[0];
    assert!(
        offer
            .permitted_body_modes
            .contains(&(HttpBodyMode::Duplex as i32))
    );
    assert_eq!(
        offer
            .permitted_body_modes
            .contains(&(HttpBodyMode::WholeBody as i32)),
        chunked
    );
    assert_eq!(offer.limits.as_ref().unwrap().max_output_body_bytes, None);
    assert!(!format!("{offer:?}").contains("test-model-token"));
}
