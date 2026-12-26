// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use openshell_otel::{OtlpExportConfig, OtlpTarget, OtlpTls, Protocol, ServiceName};
use openshell_otel_test_support::{OtlpTestCollector, ServerTls, TestPki, spawn_trace_export};

#[path = "../../../tests/support/environment.rs"]
mod test_environment;

async fn delivered(endpoint: &str, protocol: Protocol, tls: Option<&OtlpTls>) -> bool {
    let mut target = OtlpTarget::new(&OtlpExportConfig {
        endpoint,
        service_name: ServiceName::Fixed("ca-test"),
        service_version: None,
        resource_attributes: Vec::new(),
    })
    .unwrap()
    .with_protocol(protocol);
    if let Some(tls) = tls {
        target = target.with_tls(tls.clone());
    }
    let provider = target.tracer_provider().unwrap();
    spawn_trace_export(provider, "ca-span")
        .await
        .unwrap()
        .is_ok()
}

#[tokio::test]
async fn a_ca_file_replaces_the_platform_roots() {
    let fixtures = test_environment::fixture_dir().unwrap();
    let roots = fixtures.path().join("ca.pem");
    test_environment::Environment::new()
        .set("SSL_CERT_FILE", &roots)
        .set("OTEL_TRACES_SAMPLER", "parentbased_always_on")
        .run_async(async {
            let platform = TestPki::generate();
            let configured = TestPki::generate();
            std::fs::write(&roots, &platform.ca_pem).unwrap();
            let ca_file = OtlpTls::from_pem(Some(configured.ca_pem.as_bytes()), None).unwrap();

            let server = ServerTls::server_only(&platform);
            for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
                let collector =
                    OtlpTestCollector::start_with_tls(&server, protocol == Protocol::HttpProtobuf)
                        .await;
                let endpoint = collector.endpoint();
                assert!(
                    delivered(endpoint, protocol, None).await,
                    "{protocol:?}: the platform roots trust the collector"
                );
                assert!(
                    !delivered(endpoint, protocol, Some(&ca_file)).await,
                    "{protocol:?}: a CA file that does not trust the collector replaces them"
                );
            }
        })
        .await;
}
