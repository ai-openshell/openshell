// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn host_registration_reads_only_the_supervisor_pod_and_service() {
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
        observed.fetch_add(1, Ordering::SeqCst);
        let object = match request.uri().path() {
            "/api/v1/namespaces/openshell/pods/host" => serde_json::json!({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": { "name": "host", "namespace": "openshell", "uid": "pod-uid", "labels": { "app": "supervisor" } },
                "spec": { "containers": [{ "name": "supervisor", "ports": [{ "name": "app", "containerPort": 9443 }], "env": [{ "name": "OPENSHELL_APP_LISTENER_ENABLED", "value": "true" }] }] },
                "status": { "phase": "Running", "podIP": "10.0.0.7" }
            }),
            "/api/v1/namespaces/openshell/services/supervisor" => serde_json::json!({
                "apiVersion": "v1", "kind": "Service", "metadata": { "name": "supervisor" }, "spec": { "selector": { "app": "supervisor" } }
            }),
            other => panic!("unexpected Kubernetes lookup: {other}"),
        };
        async move {
            Ok::<_, std::convert::Infallible>(http::Response::new(http_body_util::Full::new(
                bytes::Bytes::from(serde_json::to_vec(&object).unwrap()),
            )))
        }
    });
    let mut config = KubernetesComputeConfig::default();
    config.sandbox_runtime.app_listener.common.enabled = true;
    config.sandbox_runtime.app_listener.common.port = 9443;
    let mut driver = KubernetesComputeDriver::new_for_test(config);
    driver.client = Client::new(service, "openshell");
    driver.shared_supervisor = Some(SharedSupervisor::new(
        crate::config::SharedSupervisorConfig {
            service_name: "supervisor".into(),
            service_namespace: "openshell".into(),
            runtime_port: 5500,
            token_secret_name: "token".into(),
            service_account_name: None,
            require_identity_token: false,
        },
        SharedSupervision::new(),
    ));
    let endpoint = driver
        .supervisor_app_endpoint("host", "10.0.0.7:5500")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(endpoint.host, "10.0.0.7");
    assert_eq!(endpoint.port, 9443);
    assert!(
        driver
            .supervisor_app_endpoint("host", "10.0.0.8:5500")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(requests.load(Ordering::SeqCst), 4);
}
