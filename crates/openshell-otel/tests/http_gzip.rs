// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use openshell_otel::{OtlpExportConfig, OtlpTarget, Protocol, ServiceName};
use openshell_otel_test_support::{OtlpHttpTestServer, spawn_trace_export};

#[path = "../../../tests/support/environment.rs"]
mod test_environment;

#[tokio::test]
async fn http_exports_honor_the_compression_variable() {
    test_environment::Environment::new()
        .set("OTEL_TRACES_SAMPLER", "parentbased_always_on")
        .set("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip")
        .remove("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION")
        .run_async(async {
            let mut collector = OtlpHttpTestServer::start().await;
            let provider = OtlpTarget::new(&OtlpExportConfig {
                endpoint: collector.endpoint(),
                service_name: ServiceName::Fixed("gzip-test"),
                service_version: None,
                resource_attributes: Vec::new(),
            })
            .unwrap()
            .with_protocol(Protocol::HttpProtobuf)
            .tracer_provider()
            .expect("gzip is supported over HTTP");
            let flush = spawn_trace_export(provider, "gzip-span");

            assert_eq!(
                collector.next_export().await.headers["content-encoding"],
                "gzip"
            );
            flush.await.unwrap().expect("flush succeeds");
        })
        .await;
}
