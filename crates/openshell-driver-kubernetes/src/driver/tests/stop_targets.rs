// SPDX-License-Identifier: Apache-2.0

use super::*;
use http::{Method, StatusCode};
use serde_json::json;

const POD: &str = "/api/v1/namespaces/openshell/pods/os-supervisor-sandbox-1";
const SANDBOX: &str = "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes/sandbox-cr";

#[tokio::test]
async fn conditional_stop_is_an_optional_driver_capability() {
    use openshell_core::extension_protocol::{
        COMPUTE_CONDITIONAL_STOP, ExtensionFamily, gateway_metadata, has_capability,
        validate_gateway_metadata,
    };
    let (driver, _, _) = scripted_driver(KubernetesComputeConfig::default(), vec![]);
    let meta = driver.capabilities().unwrap().extension.unwrap();
    assert!(has_capability(
        &meta.supported_capabilities,
        COMPUTE_CONDITIONAL_STOP
    ));
    assert!(!has_capability(
        &meta.required_capabilities,
        COMPUTE_CONDITIONAL_STOP
    ));
    let mut gateway = gateway_metadata(ExtensionFamily::Compute);
    validate_gateway_metadata(
        ExtensionFamily::Compute,
        "kubernetes",
        Some(&meta),
        Some(gateway.clone()),
    )
    .unwrap();
    gateway
        .supported_capabilities
        .retain(|name| name != "openshell.compute.restart-settlement");
    assert!(
        validate_gateway_metadata(
            ExtensionFamily::Compute,
            "kubernetes",
            Some(&meta),
            Some(gateway)
        )
        .is_err()
    );
}

fn get_supervisor(uid: &str) -> KubeTestStep {
    (
        Method::GET,
        POD,
        kube_test_response(
            StatusCode::OK,
            json!({
                "apiVersion":"v1", "kind":"Pod",
                "metadata":{"name":"os-supervisor-sandbox-1","uid":uid},
                "spec":{"containers":[]}
            }),
        ),
    )
}

#[tokio::test]
async fn conditional_stop_does_not_delete_a_new_supervisor_at_the_same_name() {
    let (driver, steps, bodies) = scripted_driver(
        KubernetesComputeConfig::default(),
        vec![get_supervisor("replacement")],
    );
    let result = driver
        .delete_sandbox_runtime_supervisor_pod(
            "sandbox-1",
            "openshell",
            stop_target::Supervisor::Required("original"),
        )
        .await;
    assert!(matches!(
        result,
        Err(KubernetesDriverError::Precondition(_))
    ));
    assert!(steps.lock().unwrap().is_empty());
    assert!(bodies.lock().unwrap().is_empty());
}

#[tokio::test]
async fn conditional_stop_pins_the_delete_even_if_the_pod_changes_after_read() {
    let (driver, steps, bodies) = scripted_driver(
        KubernetesComputeConfig::default(),
        vec![
            get_supervisor("original"),
            (
                Method::DELETE,
                POD,
                kube_test_response(
                    StatusCode::CONFLICT,
                    json!({
                        "apiVersion":"v1","kind":"Status","status":"Failure",
                        "message":"uid changed","reason":"Conflict","code":409
                    }),
                ),
            ),
        ],
    );
    driver
        .delete_sandbox_runtime_supervisor_pod(
            "sandbox-1",
            "openshell",
            stop_target::Supervisor::Required("original"),
        )
        .await
        .unwrap_err();
    assert!(steps.lock().unwrap().is_empty());
    let requests = bodies.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["preconditions"]["uid"], "original");
}

#[tokio::test]
async fn conditional_stop_reconciliation_can_finish_after_the_original_pod_is_gone() {
    for suspending in [false, true] {
        let phase = if suspending {
            SandboxRuntimeBootstrapPhase::Suspending
        } else {
            SandboxRuntimeBootstrapPhase::Releasing
        };
        let object = json!({
            "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
            "metadata":{"name":"sandbox-cr","namespace":"openshell","resourceVersion":"42",
                "annotations":{
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION:"stop",
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE:phase.as_str(),
                    ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID:"original",
                    SANDBOX_POD_NAME_ANNOTATION:"workload-pod"
                }}
        });
        let mut flow = Vec::new();
        if suspending {
            flow.push((
                Method::GET,
                "/api/v1/namespaces/openshell/pods/workload-pod",
                kube_test_not_found("pods", "workload-pod"),
            ));
        }
        flow.push(get_supervisor("replacement"));
        // No DELETE of the new UID. Only the original revision can advance.
        flow.push((
            Method::PATCH,
            SANDBOX,
            kube_test_response(StatusCode::OK, object.clone()),
        ));
        let (driver, steps, bodies) = scripted_driver(KubernetesComputeConfig::default(), flow);
        let api = KubernetesComputeDriver::agent_sandbox_api(
            driver.client.clone(),
            SANDBOX_VERSION_V1BETA1,
            "openshell",
        );
        let current = serde_json::from_value(object).unwrap();
        if suspending {
            driver
                .reconcile_sandbox_runtime_suspending(
                    &api,
                    &current,
                    "sandbox-1",
                    "openshell",
                    "sandbox-cr",
                )
                .await;
        } else {
            driver
                .reconcile_sandbox_runtime_control_release(
                    &api,
                    &current,
                    "sandbox-1",
                    "openshell",
                    "sandbox-cr",
                )
                .await;
        }
        assert!(steps.lock().unwrap().is_empty(), "{phase:?}");
        let requests = bodies.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["metadata"]["resourceVersion"], "42");
    }
}

#[tokio::test]
async fn conditional_stop_revalidates_the_list_before_mutating_or_acknowledging() {
    for stage in ["begin", "release", "poll", "completed", "partial"] {
        let target = StopRuntimeTarget {
            sandbox_id: "sandbox-1".into(),
            generation: "g1".into(),
            runtime_identity: "kubernetes://openshell/owner/original".into(),
        };
        let mut listed = json!({
            "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
            "metadata":{"name":"sandbox-cr","namespace":"openshell","resourceVersion":"42",
                "uid":"owner","labels":{ LABEL_SANDBOX_ID:"sandbox-1" },
                "annotations":{
                    ANNOTATION_SANDBOX_RUNTIME_GENERATION:"local",
                    ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION:"g1",
                    ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID:"original"
                }}
        });
        let complete = matches!(stage, "completed" | "partial");
        if complete {
            listed["spec"] = json!({"operatingMode":"Suspended"});
            listed["status"] = json!({"conditions":[{"type":"Suspended","status":"True"}]});
            listed["metadata"]["annotations"] = json!({});
        } else if stage != "begin" {
            let phase = if stage == "release" {
                SandboxRuntimeBootstrapPhase::Releasing
            } else {
                SandboxRuntimeBootstrapPhase::Suspending
            };
            listed["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE] =
                json!(phase.as_str());
        }
        let mut live = listed.clone();
        live["metadata"]["resourceVersion"] = json!("43");
        if stage != "completed" {
            live["metadata"]["annotations"]
                [ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION] = json!("g2");
        }
        let mut flow = vec![
            (
                Method::GET,
                "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes",
                kube_test_response(
                    StatusCode::OK,
                    json!({
                        "apiVersion":"agents.x-k8s.io/v1beta1","kind":"SandboxList","items":[listed]
                    }),
                ),
            ),
            (
                Method::GET,
                SANDBOX,
                kube_test_response(StatusCode::OK, live),
            ),
        ];
        if stage == "completed" {
            flow.push((
                Method::GET,
                "/api/v1/namespaces/openshell/pods/sandbox-cr",
                kube_test_not_found("pods", "sandbox-cr"),
            ));
        }
        let (driver, steps, bodies) = scripted_driver(KubernetesComputeConfig::default(), flow);
        driver
            .sandbox_api_version
            .set(SANDBOX_VERSION_V1BETA1)
            .unwrap();
        let result = driver.stop_with_target("sandbox-1", Some(&target)).await;
        if stage == "completed" {
            result.unwrap();
        } else {
            assert!(
                matches!(result, Err(KubernetesDriverError::Precondition(_))),
                "{stage}: {result:?}"
            );
        }
        assert!(steps.lock().unwrap().is_empty());
        assert!(bodies.lock().unwrap().is_empty());
    }
}

#[test]
fn conditional_stop_start_retry_does_not_rotate_the_new_workload() {
    let current: DynamicObject = serde_json::from_value(json!({
        "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
        "metadata":{"namespace":"ns","uid":"resource","resourceVersion":"19",
            "labels":{LABEL_SANDBOX_ID:"box"},
            "annotations":{
                ANNOTATION_SANDBOX_RUNTIME_GENERATION:"local",
                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION:"g2",
                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID:"worker-2",
                ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID:"s2"
            }}
    }))
    .unwrap();
    let mut pod = Pod::default();
    pod.metadata.uid = Some("worker-2".into());
    let first = "kubernetes://ns/resource/s1";
    let second = "kubernetes://ns/resource/s2";
    assert!(
        matches!(restart::classify(&current,"box","g2",first,Some(&pod)),Ok(restart::Decision::AlreadyRunning(id)) if id == second)
    );
    assert!(restart::classify(&current, "box", "g1", first, Some(&pod)).is_err());
    assert!(restart::classify(&current, "box", "g2", first, None).is_err());
    let deleting: Pod = serde_json::from_value(json!({
        "metadata":{"uid":"worker-2","deletionTimestamp":"2026-12-31T12:20:00Z"},
        "spec":{"containers":[]}
    }))
    .unwrap();
    assert!(restart::classify(&current, "box", "g2", first, Some(&deleting)).is_err());
    for phase in ["Succeeded", "Failed", "Running"] {
        let exited: Pod = serde_json::from_value(json!({
            "metadata":{"uid":"worker-2"}, "spec":{"containers":[]},
            "status":{"phase":phase,"containerStatuses":[{
                "name":"agent","state":{"terminated":{"exitCode":0}},
                "image":"test","imageID":"digest","ready":false,"restartCount":0
            }]}
        }))
        .unwrap();
        assert!(restart::classify(&current, "box", "g2", first, Some(&exited)).is_err());
    }
    let mut bootstrap = current.clone();
    let annotations = bootstrap.metadata.annotations.as_mut().unwrap();
    annotations.insert(
        ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING.into(),
        "true".into(),
    );
    annotations.insert(
        ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.into(),
        "restart".into(),
    );
    annotations.insert(
        ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.into(),
        "released".into(),
    );
    // The asynchronous Ready condition can lag the successful Start.
    // A replay may adopt the exact live Pod but never rotate it.
    assert!(matches!(
        restart::classify(&bootstrap, "box", "g2", first, Some(&pod)),
        Ok(restart::Decision::AlreadyRunning(_))
    ));
    // The Gateway may have received the canonical exit while the access
    // plane and Pod are still running. It alone can authorize a new Start.
    assert!(matches!(
        restart::classify(&bootstrap, "box", "g3", second, Some(&pod)),
        Ok(restart::Decision::Rotate(_))
    ));
    assert!(restart::classify(&bootstrap, "box", "g3", first, Some(&pod)).is_err());
    let exited: Pod = serde_json::from_value(json!({
        "metadata":{"uid":"worker-2"}, "spec":{"containers":[]}, "status":{"phase":"Succeeded"}
    }))
    .unwrap();
    assert!(
        matches!(restart::classify(&bootstrap, "box", "g3", second, Some(&exited)),
        Ok(restart::Decision::Rotate(t)) if t.generation=="g2" && t.runtime_identity==second)
    );
    assert!(restart::classify(&bootstrap, "box", "g3", first, Some(&exited)).is_err());
    let mut different = exited;
    different.metadata.uid = Some("unrelated".into());
    assert!(restart::classify(&bootstrap, "box", "g3", second, Some(&different)).is_err());
    assert!(restart::classify(&bootstrap, "box", "g3", second, None).is_err());
    bootstrap.metadata.annotations.as_mut().unwrap().insert(
        ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.into(),
        "preparing".into(),
    );
    assert!(restart::classify(&bootstrap, "box", "g2", first, Some(&pod)).is_err());
    assert!(restart::preparing(&bootstrap, "resource", "local"));
    assert!(!restart::preparing(&bootstrap, "resource", "another"));
    assert!(!restart::preparing(&bootstrap, "new-resource", "local"));
    assert!(!restart::preparing(&current, "resource", "local"));
    let mut incomplete = current.clone();
    incomplete.metadata.annotations.as_mut().unwrap().insert(
        ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID.to_owned(),
        String::new(),
    );
    let mut unbound = Pod::default();
    unbound.metadata.uid = Some(String::new());
    assert!(restart::classify(&incomplete, "box", "g2", first, Some(&unbound)).is_err());
    assert!(
        matches!(restart::classify(&current,"box","g3",second,Some(&pod)),Ok(restart::Decision::Rotate(t)) if t.runtime_identity == second && t.generation == "g2")
    );
}

#[tokio::test]
async fn conditional_stop_rechecks_unbound_release_after_observing_the_pod() {
    for phase in [
        SandboxRuntimeBootstrapPhase::Releasing,
        SandboxRuntimeBootstrapPhase::Suspending,
    ] {
        let mut flow = Vec::new();
        if phase == SandboxRuntimeBootstrapPhase::Suspending {
            flow.push((
                Method::GET,
                "/api/v1/namespaces/openshell/pods/workload-pod",
                kube_test_not_found("pods", "workload-pod"),
            ));
        }
        let mut object = json!({
            "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
            "metadata":{"name":"sandbox-cr","namespace":"openshell","uid":"resource","resourceVersion":"42",
                "annotations":{
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION:"stop",
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE:phase.as_str(),
                    SANDBOX_POD_NAME_ANNOTATION:"workload-pod"
                }}
        });
        let original: DynamicObject = serde_json::from_value(object.clone()).unwrap();
        object["metadata"]["resourceVersion"] = json!("45");
        object["metadata"]["annotations"] = json!({
            ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID:"replacement"
        });
        flow.push(get_supervisor("replacement"));
        flow.push((
            Method::GET,
            SANDBOX,
            kube_test_response(StatusCode::OK, object),
        ));
        let (driver, steps, bodies) = scripted_driver(KubernetesComputeConfig::default(), flow);
        let api = KubernetesComputeDriver::agent_sandbox_api(
            driver.client.clone(),
            SANDBOX_VERSION_V1BETA1,
            "openshell",
        );
        if phase == SandboxRuntimeBootstrapPhase::Releasing {
            driver
                .reconcile_sandbox_runtime_control_release(
                    &api,
                    &original,
                    "sandbox-1",
                    "openshell",
                    "sandbox-cr",
                )
                .await;
        } else {
            driver
                .reconcile_sandbox_runtime_suspending(
                    &api,
                    &original,
                    "sandbox-1",
                    "openshell",
                    "sandbox-cr",
                )
                .await;
        }
        assert!(steps.lock().unwrap().is_empty());
        assert!(bodies.lock().unwrap().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn conditional_stop_resolves_ambiguous_restart_before_returning_to_gateway() {
    let original: DynamicObject = serde_json::from_value(json!({
        "apiVersion":"agents.x-k8s.io/v1beta1", "kind":"Sandbox",
        "metadata":{"name":"sandbox-cr","namespace":"openshell","uid":"resource",
          "resourceVersion":"40","labels":{LABEL_SANDBOX_ID:"sandbox-1"}},
        "spec":{"operatingMode":"Suspended"}
    }))
    .unwrap();
    for case in [
        "released",
        "offline",
        "preparing",
        "replaced",
        "other_pod",
        "gone",
        "replaced_supervisor",
        "exited_after_release",
        "node_undispatched",
        "running_after_release",
    ] {
        let rollback = matches!(case, "preparing" | "node_undispatched");
        let phase = if rollback || case == "running_after_release" {
            "preparing"
        } else {
            "released"
        };
        let mut current = serde_json::to_value(&original).unwrap();
        current["metadata"]["resourceVersion"] = json!("41");
        current["metadata"]["annotations"] = json!({
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING:"true",
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION:"restart",
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE:phase,
            ANNOTATION_SANDBOX_RUNTIME_GENERATION:"attempt2",
            ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION:"g2",
            ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID:"workload-2",
            ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID:"s2"
        });
        current["spec"]["operatingMode"] = json!("Running");
        let mut config = KubernetesComputeConfig::default();
        if case == "node_undispatched" {
            config.supervisor_topology = Some(SupervisorTopology::Node);
            current["metadata"]["annotations"][ANNOTATION_SUPERVISOR_TOPOLOGY] = json!("node");
            current["metadata"]["annotations"][ANNOTATION_SUPERVISOR_SESSION] =
                json!(openshell_sandbox_backend::runtime_routed::new_route_handle());
            current["metadata"]["annotations"]
                .as_object_mut()
                .unwrap()
                .remove(ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID);
        }
        if case == "replaced" {
            current["metadata"]["uid"] = json!("different");
        }
        let mut flow = Vec::new();
        let began = tokio::time::Instant::now();
        if case == "offline" {
            for _ in 0..40 {
                flow.push((Method::GET, SANDBOX, kube_test_response(StatusCode::SERVICE_UNAVAILABLE,
                    json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"ServiceUnavailable",
                           "message":"temporary disconnect","code":503}))));
            }
        }
        flow.push((
            Method::GET,
            SANDBOX,
            kube_test_response(StatusCode::OK, current.clone()),
        ));
        if case == "running_after_release" {
            let path = "/api/v1/namespaces/openshell/pods/sandbox-cr";
            let unavailable = || {
                kube_test_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"ServiceUnavailable","message":"temporarily unavailable","code":503}),
                )
            };
            let observed = |phase: &str| {
                kube_test_response(
                    StatusCode::OK,
                    json!({"apiVersion":"v1","kind":"Pod","metadata":{"uid":"workload-2","name":"sandbox-cr"},"spec":{"containers":[]},"status":{"phase":phase}}),
                )
            };
            let read = || {
                (
                    Method::GET,
                    SANDBOX,
                    kube_test_response(StatusCode::OK, current.clone()),
                )
            };
            // One transient workload read, a pending Pod, then a transient
            // supervisor read. Each probe must first re-read the Sandbox.
            flow.extend([
                (Method::GET, path, unavailable()),
                read(),
                (Method::GET, path, observed("Pending")),
                (Method::GET, POD, unavailable()),
                read(),
            ]);
        }
        if rollback {
            let gates = if case == "node_undispatched" {
                json!([])
            } else {
                json!([{"name":SANDBOX_BOOTSTRAP_SCHEDULING_GATE}])
            };
            flow.push((Method::GET, "/api/v1/namespaces/openshell/pods/sandbox-cr", kube_test_response(StatusCode::OK,
                  json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"sandbox-cr","uid":"workload-2"},
                    "spec":{"containers":[],"schedulingGates":gates}}))));
            current["metadata"]["resourceVersion"] = json!("42");
            current["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE] =
                json!("suspending");
            flow.push((
                Method::PATCH,
                SANDBOX,
                kube_test_response(StatusCode::OK, current.clone()),
            ));
            // Another controller finishes suspension during the wait.
            let mut done = serde_json::to_value(&original).unwrap();
            done["metadata"]["resourceVersion"] = json!("43");
            done["status"] = json!({"conditions":[{"type":"Suspended","status":"True"}]});
            flow.push((
                Method::GET,
                SANDBOX,
                kube_test_response(StatusCode::OK, done),
            ));
            flow.push((
                Method::GET,
                "/api/v1/namespaces/openshell/pods/sandbox-cr",
                kube_test_not_found("pods", "sandbox-cr"),
            ));
        } else if case != "replaced" {
            let uid = if case == "other_pod" {
                "workload-3"
            } else {
                "workload-2"
            };
            flow.push((
                Method::GET,
                "/api/v1/namespaces/openshell/pods/sandbox-cr",
                kube_test_response(
                    StatusCode::OK,
                    json!({"apiVersion":"v1","kind":"Pod",
                    "metadata":{"uid":uid,"name":"sandbox-cr"},"spec":{"containers":[]},
                    "status":{"phase":match case {"running_after_release"=>"Pending", "exited_after_release"=>"Succeeded",_=>"Unknown"}}}),
                ),
            ));
        }
        match case {
            "running_after_release" => {
                // A queue or a slow image pull can keep the Pod Pending for
                // longer than the observation window. Release does not wait
                // on Running. The gateway owns the readiness deadline.
                flow.push(get_supervisor("s2"));
                flow.push((
                    Method::GET,
                    SANDBOX,
                    kube_test_response(StatusCode::OK, current.clone()),
                ));
                current["metadata"]["resourceVersion"] = json!("42");
                current["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE] =
                    json!("released");
                flow.push((
                    Method::PATCH,
                    SANDBOX,
                    kube_test_response(StatusCode::OK, current),
                ));
            }
            "released" | "offline" => flow.push(get_supervisor("s2")),
            "gone" => flow.push((
                Method::GET,
                POD,
                kube_test_not_found("pods", "os-supervisor-sandbox-1"),
            )),
            "replaced_supervisor" => flow.push(get_supervisor("other")),
            _ => {}
        }
        let (driver, steps, bodies) = scripted_driver(config, flow);
        let api = KubernetesComputeDriver::agent_sandbox_api(
            driver.client.clone(),
            SANDBOX_VERSION_V1BETA1,
            "openshell",
        );
        let result = driver
            .resolve_restart(
                &api,
                &original,
                "sandbox-1",
                "attempt2",
                "g2",
                &KubernetesDriverError::RestartUnsettled,
            )
            .await;
        if case == "offline" {
            assert!(began.elapsed() > kubernetes_sandbox_stop_timeout(&original));
        }
        match case {
            "released" | "offline" | "running_after_release" | "exited_after_release" => {
                assert_eq!(
                    result.unwrap().as_deref(),
                    Some("kubernetes://openshell/resource/s2")
                );
            }
            "preparing" | "node_undispatched" => assert_eq!(result.unwrap(), None),
            _ => assert!(result.is_err()),
        }
        assert!(steps.lock().unwrap().is_empty(), "{case}");
        let mutations = bodies.lock().unwrap();
        if rollback {
            assert_eq!(mutations.len(), 1);
            assert_eq!(mutations[0]["metadata"]["resourceVersion"], "41");
            assert_eq!(mutations[0]["spec"]["operatingMode"], "Suspended");
        } else if case == "running_after_release" {
            assert_eq!(mutations.len(), 1);
            assert_eq!(mutations[0]["metadata"]["resourceVersion"], "41");
            assert_eq!(
                mutations[0]["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE],
                "released"
            );
            assert!(mutations[0].get("spec").is_none());
        } else {
            assert!(mutations.is_empty());
        }
    }
}

#[test]
fn conditional_stop_retrying_a_start_claim_only_accepts_incidental_changes() {
    let original: DynamicObject = serde_json::from_value(json!({
        "apiVersion":"agents.x-k8s.io/v1beta1", "kind":"Sandbox",
        "metadata":{"name":"sandbox-cr","namespace":"openshell","uid":"resource",
            "resourceVersion":"40","generation":10,"labels":{LABEL_SANDBOX_ID:"sandbox-1"}},
        "spec":{"operatingMode":"Suspended"}
    }))
    .unwrap();
    let mut updated = original.clone();
    updated.metadata.resource_version = Some("41".into());
    assert!(restart::can_claim(&original, &updated));
    updated.metadata.uid = Some("replacement".into());
    assert!(!restart::can_claim(&original, &updated));
    updated.metadata.uid = original.metadata.uid.clone();
    updated.metadata.generation = Some(11);
    assert!(!restart::can_claim(&original, &updated));
    updated.metadata.generation = original.metadata.generation;
    updated.metadata.annotations = Some(BTreeMap::from([(
        ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING.into(),
        "true".into(),
    )]));
    assert!(!restart::can_claim(&original, &updated));
}

#[tokio::test]
async fn conditional_stop_late_cleanup_uses_the_physical_attempt_not_the_logical_generation() {
    let previous = serde_json::from_value(json!({
        "apiVersion":"agents.x-k8s.io/v1beta1", "kind":"Sandbox",
        "metadata":{"name":"sandbox-cr","namespace":"openshell","uid":"resource","resourceVersion":"42",
            "annotations":{
                ANNOTATION_SANDBOX_RUNTIME_GENERATION:"oldattempt",
                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION:"g2",
                ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID:"old-supervisor"
            }}
    })).unwrap();
    let ok = || {
        kube_test_response(
            StatusCode::OK,
            json!({"kind":"Status","status":"Success","code":200}),
        )
    };
    // Both attempts have Gateway generation g2. Only the prior
    // physical attempt may be cleaned up. No Secret reads are allowed.
    let (driver, steps, _) = scripted_driver(
        KubernetesComputeConfig::default(),
        vec![
            get_supervisor("new-supervisor"),
            (
                Method::DELETE,
                "/api/v1/namespaces/openshell/secrets/os-sandbox-sandbox-1-oldattempt",
                ok(),
            ),
            (
                Method::DELETE,
                "/api/v1/namespaces/openshell/secrets/os-supervisor-sandbox-1-oldattempt",
                ok(),
            ),
        ],
    );
    let api = KubernetesComputeDriver::agent_sandbox_api(
        driver.client.clone(),
        SANDBOX_VERSION_V1BETA1,
        "openshell",
    );
    driver
        .cleanup_stopped_generation(&api.api, &previous, "sandbox-1", "openshell", None)
        .await
        .unwrap();
    assert!(steps.lock().unwrap().is_empty());
}

#[tokio::test]
async fn conditional_stop_create_rollback_never_deletes_a_replacement() {
    let created = scheduled_sandbox(SandboxRuntimeBootstrapPhase::Preparing, 1);
    for same in [true, false] {
        let mut current = serde_json::to_value(&created).unwrap();
        current["metadata"]["resourceVersion"] = json!("42");
        if !same {
            current["metadata"]["uid"] = json!("new-resource");
        }
        let mut steps = vec![(
            Method::GET,
            SANDBOX,
            kube_test_response(StatusCode::OK, current.clone()),
        )];
        if same {
            steps.push((
                Method::DELETE,
                SANDBOX,
                kube_test_response(StatusCode::OK, current),
            ));
        }
        let (driver, left, writes) = scripted_driver(KubernetesComputeConfig::default(), steps);
        let api = KubernetesComputeDriver::agent_sandbox_api(
            driver.client.clone(),
            SANDBOX_VERSION_V1BETA1,
            "openshell",
        );
        driver.rollback_created(&api, &created).await;
        assert!(left.lock().unwrap().is_empty());
        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), usize::from(same));
        if same {
            assert_eq!(writes[0]["preconditions"]["uid"], "cr-uid");
            assert_eq!(writes[0]["preconditions"]["resourceVersion"], "42");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn conditional_stop_unsubmitted_restart_is_an_ordinary_failure() {
    let original: DynamicObject = serde_json::from_value(json!({
        "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
        "metadata":{"name":"sandbox-cr","namespace":"openshell","uid":"resource",
            "resourceVersion":"40","labels":{LABEL_SANDBOX_ID:"sandbox-1"}},
        "spec":{"operatingMode":"Suspended"}
    }))
    .unwrap();
    let (driver, steps, bodies) = scripted_driver(
        KubernetesComputeConfig::default(),
        vec![(
            Method::GET,
            SANDBOX,
            kube_test_response(
                StatusCode::FORBIDDEN,
                json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","message":"read failed","code":403}),
            ),
        )],
    );
    let api = KubernetesComputeDriver::agent_sandbox_api(
        driver.client,
        SANDBOX_VERSION_V1BETA1,
        "openshell",
    );
    let result = restart::claim(&api.api, "sandbox-cr", &original, "attempt2").await;
    assert!(matches!(result, Err(KubernetesDriverError::Message(_))));
    assert!(steps.lock().unwrap().is_empty());
    assert!(bodies.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn conditional_stop_a_rejected_supervisor_waits_for_a_stopped_snapshot() {
    // The supervisor POST failed after the restart claim. The Gateway
    // immediately reads the driver on error. Returning at Suspending makes
    // that read ambiguous and can leave a rejected Start eligible for replay.
    let stopped = json!({
        "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
        "metadata":{"name":"sandbox-cr","namespace":"openshell","uid":"resource",
            "resourceVersion":"40","labels":{LABEL_SANDBOX_ID:"sandbox-1"}},
        "spec":{"operatingMode":"Suspended"},
        "status":{"conditions":[{"type":"Suspended","status":"True"}]}
    });
    let original: DynamicObject = serde_json::from_value(stopped.clone()).unwrap();
    let mut current = stopped.clone();
    current["metadata"]["resourceVersion"] = json!("41");
    current["metadata"]["annotations"] = json!({
        ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING:"true",
        ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION:"restart",
        ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE:"preparing",
        ANNOTATION_SANDBOX_RUNTIME_GENERATION:"attempt2"
    });
    let mut suspending = current.clone();
    suspending["metadata"]["resourceVersion"] = json!("42");
    suspending["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION] =
        json!("stop");
    suspending["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE] =
        json!("suspending");
    let mut done = stopped;
    done["metadata"]["resourceVersion"] = json!("43");
    let kube = |method, row| (method, SANDBOX, kube_test_response(StatusCode::OK, row));
    let flow = vec![
        kube(Method::GET, current),
        kube(Method::PATCH, suspending.clone()),
        kube(Method::GET, suspending),
        (
            Method::GET,
            "/api/v1/namespaces/openshell/pods/sandbox-cr",
            kube_test_not_found("pods", "sandbox-cr"),
        ),
        (
            Method::GET,
            POD,
            kube_test_not_found("pods", "os-supervisor-sandbox-1"),
        ),
        (
            Method::DELETE,
            "/api/v1/namespaces/openshell/secrets/os-sandbox-sandbox-1-attempt2",
            kube_test_not_found("secrets", "os-sandbox-sandbox-1-attempt2"),
        ),
        (
            Method::DELETE,
            "/api/v1/namespaces/openshell/secrets/os-supervisor-sandbox-1-attempt2",
            kube_test_not_found("secrets", "os-supervisor-sandbox-1-attempt2"),
        ),
        kube(Method::PATCH, done.clone()),
        kube(Method::GET, done),
        (
            Method::GET,
            "/api/v1/namespaces/openshell/pods/sandbox-cr",
            kube_test_not_found("pods", "sandbox-cr"),
        ),
    ];
    let (driver, steps, bodies) = scripted_driver(KubernetesComputeConfig::default(), flow);
    let api = KubernetesComputeDriver::agent_sandbox_api(
        driver.client.clone(),
        SANDBOX_VERSION_V1BETA1,
        "openshell",
    );
    let refused = KubernetesDriverError::Message("supervisor create rejected by quota".into());
    let result = driver
        .resolve_restart(&api, &original, "sandbox-1", "attempt2", "g2", &refused)
        .await;
    assert_eq!(result.unwrap(), None);
    assert!(
        steps.lock().unwrap().is_empty(),
        "returned before the driver confirmed suspension"
    );
    let writes = bodies.lock().unwrap();
    let final_patch = writes.last().unwrap();
    assert_eq!(final_patch["metadata"]["resourceVersion"], "42");
    assert_eq!(
        final_patch["metadata"]["annotations"].get(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING),
        Some(&serde_json::Value::Null)
    );
}

#[tokio::test(start_paused = true)]
async fn conditional_stop_a_rollback_requires_the_current_stopped_observation() {
    for version in [SANDBOX_VERSION_V1BETA1, SANDBOX_VERSION_V1ALPHA1] {
        let mut stopped = json!({
            "apiVersion":format!("agents.x-k8s.io/{version}"),"kind":"Sandbox",
            "metadata":{"name":"sandbox-cr","namespace":"openshell","uid":"resource",
                "generation":11,"resourceVersion":"41","labels":{LABEL_SANDBOX_ID:"sandbox-1"}},
            "spec":{"replicas":0}
        });
        let path = if version == SANDBOX_VERSION_V1ALPHA1 {
            "/apis/agents.x-k8s.io/v1alpha1/namespaces/openshell/sandboxes/sandbox-cr"
        } else {
            stopped["spec"] = json!({"operatingMode":"Suspended"});
            stopped["status"] =
                json!({"conditions":[{"type":"Suspended","status":"True","observedGeneration":9}]});
            SANDBOX
        };
        let original: DynamicObject = serde_json::from_value(stopped.clone()).unwrap();
        let absent = || {
            (
                Method::GET,
                "/api/v1/namespaces/openshell/pods/sandbox-cr",
                kube_test_not_found("pods", "sandbox-cr"),
            )
        };
        let mut flow = vec![
            (
                Method::GET,
                path,
                kube_test_response(StatusCode::OK, stopped.clone()),
            ),
            absent(),
        ];
        if version == SANDBOX_VERSION_V1BETA1 {
            stopped["metadata"]["resourceVersion"] = json!("42");
            stopped["status"]["conditions"][0]["observedGeneration"] = json!(11);
            flow.extend([
                (
                    Method::GET,
                    path,
                    kube_test_response(StatusCode::OK, stopped),
                ),
                absent(),
            ]);
        }
        let (driver, steps, bodies) = scripted_driver(KubernetesComputeConfig::default(), flow);
        let api =
            KubernetesComputeDriver::agent_sandbox_api(driver.client.clone(), version, "openshell");
        let result = driver
            .resolve_restart(
                &api,
                &original,
                "sandbox-1",
                "attempt2",
                "g2",
                &KubernetesDriverError::RestartUnsettled,
            )
            .await;
        assert_eq!(result.unwrap(), None);
        assert!(
            steps.lock().unwrap().is_empty(),
            "{version} rollback was not confirmed"
        );
        assert!(bodies.lock().unwrap().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn conditional_stop_a_failed_restart_cannot_hold_the_lifecycle_lock_forever() {
    let original: DynamicObject = serde_json::from_value(json!({
        "apiVersion":"agents.x-k8s.io/v1beta1", "kind":"Sandbox",
        "metadata":{"name":"sandbox-cr","namespace":"openshell","uid":"resource",
          "resourceVersion":"40","labels":{LABEL_SANDBOX_ID:"sandbox-1"}},
        "spec":{"operatingMode":"Suspended"}
    }))
    .unwrap();
    for code in [StatusCode::FORBIDDEN, StatusCode::SERVICE_UNAVAILABLE] {
        let flow = (0..128).map(|_| (Method::GET, SANDBOX, kube_test_response(code,
            json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":code.canonical_reason(),
                "message":"lookup unavailable","code":code.as_u16()})))).collect();
        let (driver, steps, bodies) = scripted_driver(KubernetesComputeConfig::default(), flow);
        let api = KubernetesComputeDriver::agent_sandbox_api(
            driver.client.clone(),
            SANDBOX_VERSION_V1BETA1,
            "openshell",
        );
        let outcome = tokio::time::timeout(
            Duration::from_secs(130),
            driver.resolve_restart(
                &api,
                &original,
                "sandbox-1",
                "attempt2",
                "g2",
                &KubernetesDriverError::RestartUnsettled,
            ),
        )
        .await
        .expect("an unreachable API must not keep the driver locked");
        assert!(outcome.is_err());
        if code == StatusCode::FORBIDDEN {
            assert_eq!(steps.lock().unwrap().len(), 127);
        }
        assert!(bodies.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn conditional_stop_rechecks_a_concurrent_suspension_at_the_final_patch() {
    let target = StopRuntimeTarget {
        sandbox_id: "sandbox-1".to_owned(),
        generation: "g1".to_owned(),
        runtime_identity: "kubernetes://openshell/owner/original".into(),
    };
    for conflict in [false, true] {
        for replacement in [false, true] {
            let mut done = json!({
                "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
                "metadata":{"name":"sandbox-cr","namespace":"openshell","resourceVersion":"42",
                    "uid":"owner","labels":{LABEL_SANDBOX_ID:"sandbox-1"}},
                "spec":{"operatingMode":"Suspended"},
                "status":{"conditions":[{"type":"Suspended","status":"True"}]}
            });
            let mut flow = vec![];
            if conflict {
                let mut current = done.clone();
                current["metadata"]["annotations"] = json!({
                    ANNOTATION_SANDBOX_RUNTIME_GENERATION:"original-generation",
                    ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION:"g1",
                    ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID:"original",
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE:"suspending"
                });
                flow.push((
                    Method::GET,
                    SANDBOX,
                    kube_test_response(StatusCode::OK, current),
                ));
                flow.push((Method::PATCH,SANDBOX,kube_test_response(StatusCode::CONFLICT,json!({
                    "apiVersion":"v1","kind":"Status","status":"Failure","message":"changed","reason":"Conflict","code":409
                }))));
            }
            done["metadata"]["resourceVersion"] = json!("43");
            if replacement {
                done["metadata"]["uid"] = json!("replacement");
            }
            flow.push((
                Method::GET,
                SANDBOX,
                kube_test_response(StatusCode::OK, done),
            ));
            let (driver, steps, bodies) = scripted_driver(KubernetesComputeConfig::default(), flow);
            let api = KubernetesComputeDriver::agent_sandbox_api(
                driver.client.clone(),
                SANDBOX_VERSION_V1BETA1,
                "openshell",
            );
            let result = stop_target::patch(
                &api.api,
                "sandbox-cr",
                Some(&target),
                sandbox_runtime_suspension_completion_patch,
            )
            .await;
            if replacement {
                assert!(matches!(
                    result,
                    Err(KubernetesDriverError::Precondition(_))
                ));
            } else {
                assert_eq!(result.unwrap(), stop_target::PatchOutcome::ConfirmSuspended);
            }
            assert!(steps.lock().unwrap().is_empty());
            assert_eq!(bodies.lock().unwrap().len(), usize::from(conflict));
        }
    }
}

#[tokio::test]
async fn conditional_stop_a_lost_gate_reply_releases_the_observed_pod_only() {
    for uid in ["s2", "replacement"] {
        let (driver, steps, _) = scripted_driver(
            KubernetesComputeConfig::default(),
            vec![
                (
                    Method::PATCH,
                    POD,
                    kube_test_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"ServiceUnavailable","message":"lost response","code":503}),
                    ),
                ),
                get_supervisor(uid),
            ],
        );
        let pods = Api::<Pod>::namespaced(driver.client, "openshell");
        let result = release_bootstrap_gate(&pods, "os-supervisor-sandbox-1", "s2").await;
        assert_eq!(result.is_ok(), uid == "s2");
        assert!(steps.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn conditional_stop_supervisor_read_failure_before_mutation_is_retryable() {
    let current: DynamicObject = serde_json::from_value(json!({
        "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
        "metadata":{"name":"sandbox-cr","namespace":"openshell","uid":"owner",
                    "annotations":{ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID:"s2"}}
    }))
    .unwrap();
    let (driver, steps, bodies) = scripted_driver(
        KubernetesComputeConfig::default(),
        vec![
            (
                Method::GET,
                POD,
                kube_test_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"ServiceUnavailable","message":"retry","code":503}),
                ),
            ),
            get_supervisor("s2"),
        ],
    );
    let pods = Api::<Pod>::namespaced(driver.client, "openshell");
    let error = restart::confirm_supervisor(&pods, &current, "sandbox-1")
        .await
        .unwrap_err();
    assert!(!matches!(error, KubernetesDriverError::RestartUnsettled));
    restart::confirm_supervisor(&pods, &current, "sandbox-1")
        .await
        .unwrap();
    assert!(steps.lock().unwrap().is_empty());
    assert!(bodies.lock().unwrap().is_empty());
}

#[tokio::test]
async fn conditional_stop_release_rechecks_the_workload_and_phase_after_conflict() {
    for replacement in [false, true] {
        let mut row = json!({"apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
        "metadata":{"namespace":"openshell","name":"sandbox-cr","uid":"owner","resourceVersion":"11",
        "annotations":{
         ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE:"preparing",
         ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID:"workload"
        }}});
        let original = row.clone();
        row["metadata"]["resourceVersion"] = json!("12");
        if replacement {
            row["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID] =
                json!("replacement");
        } else {
            row["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE] =
                json!("suspending");
        }
        let (driver, steps, bodies) = scripted_driver(
            KubernetesComputeConfig::default(),
            vec![
                (
                    Method::GET,
                    SANDBOX,
                    kube_test_response(StatusCode::OK, original),
                ),
                (
                    Method::PATCH,
                    SANDBOX,
                    kube_test_response(
                        StatusCode::CONFLICT,
                        json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"Conflict","message":"resource changed","code":409}),
                    ),
                ),
                (
                    Method::GET,
                    SANDBOX,
                    kube_test_response(StatusCode::OK, row),
                ),
            ],
        );
        let api = KubernetesComputeDriver::agent_sandbox_api(
            driver.client,
            SANDBOX_VERSION_V1BETA1,
            "openshell",
        );
        assert!(
            mark_generation_released(&api.api, "sandbox-cr", "owner", "workload", None)
                .await
                .is_err()
        );
        assert!(steps.lock().unwrap().is_empty());
        let writes = bodies.lock().unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0]["metadata"]["resourceVersion"], "11");
    }
}

#[tokio::test]
async fn conditional_stop_requires_an_unambiguous_sandbox_lookup() {
    let target = StopRuntimeTarget {
        sandbox_id: "sandbox-1".into(),
        generation: "g1".into(),
        runtime_identity: "kubernetes://openshell/owner/original".into(),
    };
    let one = json!({
        "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
        "metadata":{"name":"sandbox-cr","namespace":"openshell","resourceVersion":"42",
            "uid":"owner","labels":{LABEL_SANDBOX_ID:"sandbox-1"},
            "annotations":{
                ANNOTATION_SANDBOX_RUNTIME_GENERATION:"local",
                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION:"g1",
                ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID:"original"
            }},
        "spec":{"operatingMode":"Running"}
    });
    let mut other = one.clone();
    other["metadata"]["uid"] = json!("other");
    other["metadata"]["name"] = json!("other-cr");
    for rows in [[other.clone(), one.clone()], [one, other]] {
        let flow = vec![(
            Method::GET,
            "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes",
            kube_test_response(
                StatusCode::OK,
                json!({
                    "apiVersion":"agents.x-k8s.io/v1beta1","kind":"SandboxList","items":rows
                }),
            ),
        )];
        let (driver, _, bodies) = scripted_driver(KubernetesComputeConfig::default(), flow);
        driver
            .sandbox_api_version
            .set(SANDBOX_VERSION_V1BETA1)
            .unwrap();
        assert!(matches!(
            driver.stop_with_target("sandbox-1", Some(&target)).await,
            Err(KubernetesDriverError::Precondition(_))
        ));
        assert!(bodies.lock().unwrap().is_empty());
    }
}
