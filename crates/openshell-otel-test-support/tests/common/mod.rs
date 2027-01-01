// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared TLS export scenario for tests that override the platform trust roots.

use openshell_otel::{OtlpExportConfig, ServiceName, provider_for};
use openshell_otel_test_support::{OtlpTestServer, ReceivedTraces, ServerTls, TestPki};
use tracing_subscriber::layer::SubscriberExt as _;

#[path = "../../../../tests/support/environment.rs"]
mod test_environment;

/// Export one gzip span and assert on the flush outcome and collector data.
/// The child process trusts the collector's CA when `server_trusted` is set.
pub async fn check_export_over_tls(server_trusted: bool, check: impl FnOnce(bool, ReceivedTraces)) {
    let fixtures = test_environment::fixture_dir().unwrap();
    let roots = fixtures.path().join("ca.pem");
    test_environment::Environment::new()
        .set("SSL_CERT_FILE", &roots)
        .set("OTEL_TRACES_SAMPLER", "parentbased_always_on")
        .set("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip")
        .remove("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION")
        .run_async(async {
            let trusted = TestPki::generate();
            std::fs::write(&roots, &trusted.ca_pem).unwrap();
            let server = if server_trusted {
                ServerTls::server_only(&trusted)
            } else {
                ServerTls::server_only(&TestPki::generate())
            };
            let (flushed, received) = export_span_over_tls(&server).await;
            check(flushed, received);
        })
        .await;
}

async fn export_span_over_tls(server: &ServerTls) -> (bool, ReceivedTraces) {
    let collector = OtlpTestServer::start_with_tls(server).await;
    let (provider, error) = provider_for(Some(OtlpExportConfig {
        endpoint: collector.endpoint(),
        service_name: ServiceName::Fixed("tls-test"),
        service_version: None,
        resource_attributes: Vec::new(),
    }));
    assert!(error.is_none(), "{error:?}");
    let provider = provider.unwrap();
    let subscriber =
        tracing_subscriber::registry().with(openshell_otel::layer(&provider, "tls-test"));
    tracing::subscriber::with_default(subscriber, || drop(tracing::info_span!("tls.span")));
    let flushed = tokio::task::spawn_blocking(move || {
        let flushed = provider.force_flush().is_ok();
        let _ = provider.shutdown();
        flushed
    })
    .await
    .unwrap();
    if flushed {
        collector.wait_for_export().await;
    }
    (flushed, collector.shutdown().await)
}
