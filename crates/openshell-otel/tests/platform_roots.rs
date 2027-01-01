// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use openshell_otel::{OtlpExportConfig, OtlpTarget, Protocol, ServiceName, SetupError, TlsError};

#[path = "../../../tests/support/environment.rs"]
mod test_environment;

fn target(endpoint: &str) -> OtlpTarget {
    OtlpTarget::new(&OtlpExportConfig {
        endpoint,
        service_name: ServiceName::Fixed("roots-test"),
        service_version: None,
        resource_attributes: Vec::new(),
    })
    .unwrap()
    .with_protocol(Protocol::HttpProtobuf)
}

#[tokio::test]
async fn only_https_collectors_need_platform_roots() {
    let fixtures = test_environment::fixture_dir().unwrap();
    let empty = fixtures.path().join("empty.pem");
    test_environment::Environment::new()
        .set("SSL_CERT_FILE", &empty)
        .set("SSL_CERT_DIR", &empty)
        .run(|| {
            std::fs::File::create(&empty).unwrap();
            assert!(target("http://collector:4318").tracer_provider().is_ok());
            assert!(matches!(
                target("https://collector:4318").tracer_provider(),
                Err(SetupError::Tls(TlsError::NoPlatformRoots))
            ));
        });
}
