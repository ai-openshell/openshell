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
        },
        SharedSupervision::new(),
    ));
    let endpoint = driver
        .supervisor_host_app_endpoint("host", "10.0.0.7:5500")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(endpoint.host, "10.0.0.7");
    assert_eq!(endpoint.port, 9443);
    assert!(
        driver
            .supervisor_host_app_endpoint("host", "10.0.0.8:5500")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(requests.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn indexed_resolution_uses_point_reads_and_rejects_recreated_resources() {
    let config = KubernetesComputeConfig::default();
    let metadata = ObjectMeta {
        namespace: Some("openshell".into()),
        name: Some("team-a--sandbox".into()),
        uid: Some("original".into()),
        labels: Some(BTreeMap::from([
            (LABEL_SANDBOX_ID.into(), "sandbox-id".into()),
            (LABEL_MANAGED_BY.into(), LABEL_MANAGED_BY_VALUE.into()),
            (LABEL_GATEWAY_ID.into(), config.gateway_id.clone()),
        ])),
        ..Default::default()
    };
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    let response_metadata = metadata.clone();
    let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
        let count = observed.fetch_add(1, Ordering::SeqCst);
        assert_eq!(request.method(), http::Method::GET);
        assert_eq!(
            request.uri().path(),
            "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes/team-a--sandbox"
        );
        assert!(
            request.uri().query().is_none(),
            "renewals must not submit label-selected LISTs"
        );
        let mut metadata = response_metadata.clone();
        if count == 2 {
            metadata.uid = Some("recreated".into());
        }
        async move {
            Ok::<_, std::convert::Infallible>(http::Response::new(http_body_util::Full::new(bytes::Bytes::from(
                serde_json::to_vec(&serde_json::json!({
                    "apiVersion":"agents.x-k8s.io/v1beta1", "kind":"Sandbox", "metadata":metadata
                })).unwrap()
            ))))
        }
    });
    let client = Client::new(service, "openshell");
    let mut driver = KubernetesComputeDriver::new_for_test(config);
    driver.client = client;
    driver
        .sandbox_api_version
        .set(SANDBOX_VERSION_V1BETA1)
        .unwrap();
    driver
        .app_endpoint_index
        .observe(Event::InitApply(metadata));
    driver.app_endpoint_index.observe(Event::InitDone);
    assert!(
        driver
            .app_endpoint_sandbox("sandbox-id")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        driver
            .app_endpoint_sandbox("sandbox-id")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        driver
            .app_endpoint_sandbox("sandbox-id")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(requests.load(Ordering::SeqCst), 3);
    driver.app_endpoint_index.observe(Event::Init);
    assert!(
        driver
            .app_endpoint_sandbox("sandbox-id")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        requests.load(Ordering::SeqCst),
        3,
        "unavailable index must fail closed without a fallback LIST"
    );
}
