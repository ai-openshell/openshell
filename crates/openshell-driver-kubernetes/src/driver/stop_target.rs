// SPDX-License-Identifier: Apache-2.0
//! Bind each resource mutation to the runtime identified by the Gateway.
//! A resourceVersion protects one write. It cannot identify the intended run.
use super::{
    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE, ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID,
    ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION,
    ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID, ANNOTATION_SUPERVISOR_SESSION, Api, DynamicObject,
    KubernetesDriverError, LABEL_SANDBOX_ID, SupervisorPlacement, kubernetes_runtime_identity,
    parse_kubernetes_runtime_identity, patch_dynamic_object_if,
    sandbox_runtime_bootstrap_in_progress, sandbox_runtime_bootstrap_phase,
    sandbox_runtime_generation, sandbox_runtime_should_run, supervisor_placement, warm_pool,
};
use openshell_core::proto::compute::v1::StopRuntimeTarget;

pub(super) fn changed() -> KubernetesDriverError {
    KubernetesDriverError::Precondition("sandbox stop target changed".into())
}

pub(super) enum Supervisor<'a> {
    // The caller supplied an explicit target. A mismatch is an error.
    Required(&'a str),
    // A background reconciler or legacy stop only needs the old UID gone.
    Observed(&'a str),
    // A failed bootstrap can leave no recorded supervisor UID. A replacement
    // must claim the Sandbox before creating its Pod, so read the Pod first
    // and then verify that the original Sandbox revision is still current.
    Unbound(&'a Api<DynamicObject>, &'a DynamicObject),
}

impl<'a> Supervisor<'a> {
    pub(super) fn select(
        api: &'a Api<DynamicObject>,
        object: &'a DynamicObject,
        target: Option<&StopRuntimeTarget>,
    ) -> Result<Self, KubernetesDriverError> {
        match target {
            Some(_) => supervisor_uid(object)
                .map(Self::Required)
                .ok_or_else(changed),
            None => Ok(supervisor_uid(object).map_or(Self::Unbound(api, object), Self::Observed)),
        }
    }

    pub(super) async fn may_delete(
        &self,
        actual: Option<&str>,
    ) -> Result<bool, KubernetesDriverError> {
        match self {
            Self::Required(uid) if actual != Some(*uid) => Err(changed()),
            Self::Observed(uid) => Ok(actual == Some(*uid)),
            Self::Required(_) => Ok(true),
            Self::Unbound(api, original) => {
                check_revision(api, original).await?;
                Ok(true)
            }
        }
    }
}

pub(super) async fn check_revision(
    api: &Api<DynamicObject>,
    original: &DynamicObject,
) -> Result<(), KubernetesDriverError> {
    let name = original.metadata.name.as_deref().ok_or_else(changed)?;
    let uid = original
        .metadata
        .uid
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(changed)?;
    let version = original
        .metadata
        .resource_version
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(changed)?;
    let current = api
        .get(name)
        .await
        .map_err(KubernetesDriverError::from_kube)?;
    if current.metadata.uid.as_deref() != Some(uid)
        || current.metadata.resource_version.as_deref() != Some(version)
    {
        return Err(changed());
    }
    Ok(())
}

pub(super) fn supervisor_uid(object: &DynamicObject) -> Option<&str> {
    object
        .metadata
        .annotations
        .as_ref()?
        .get(ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID)
        .map(String::as_str)
        .filter(|id| !id.is_empty())
}

fn same_resource(object: &DynamicObject, target: &StopRuntimeTarget) -> bool {
    let meta = &object.metadata;
    !target.sandbox_id.is_empty()
        && meta.deletion_timestamp.is_none()
        && meta
            .resource_version
            .as_deref()
            .is_some_and(|v| !v.is_empty())
        && meta.labels.as_ref().and_then(|l| l.get(LABEL_SANDBOX_ID)) == Some(&target.sandbox_id)
        && meta
            .annotations
            .as_ref()
            .and_then(|a| a.get(LABEL_SANDBOX_ID))
            .is_none_or(|id| id == &target.sandbox_id)
}

pub(super) fn bound_identity(object: &DynamicObject) -> Option<String> {
    let namespace = object
        .metadata
        .namespace
        .as_deref()
        .filter(|v| !v.is_empty())?;
    let uid = object.metadata.uid.as_deref().filter(|v| !v.is_empty())?;
    let supervisor = match supervisor_placement(object).ok()? {
        SupervisorPlacement::Dedicated => supervisor_uid(object)?.to_owned(),
        SupervisorPlacement::Shared { route } => route,
    };
    Some(kubernetes_runtime_identity(namespace, uid, &supervisor))
}

pub(super) fn gateway_generation(object: &DynamicObject) -> Option<&str> {
    object
        .metadata
        .annotations
        .as_ref()?
        .get(ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION)
        .map(String::as_str)
        .or_else(|| warm_pool::claimed_gateway_generation(object))
}

fn matches_target(object: &DynamicObject, target: &StopRuntimeTarget) -> bool {
    same_resource(object, target)
        && !target.generation.is_empty()
        && gateway_generation(object) == Some(target.generation.as_str())
        && sandbox_runtime_generation(object).is_some_and(|id| !id.is_empty())
        && bound_identity(object).as_ref() == Some(&target.runtime_identity)
}

/// Only the first read can prove rejection before dispatch. A partial
/// binding or a later conflict leaves the outcome unknown.
pub(super) fn admit(
    object: &DynamicObject,
    target: Option<&StopRuntimeTarget>,
) -> Result<(), KubernetesDriverError> {
    if let Some(t) = target
        && !matches_target(object, t)
        && same_resource(object, t)
        && object.metadata.deletion_timestamp.is_none()
        && sandbox_runtime_should_run(object)
        && !sandbox_runtime_bootstrap_in_progress(object)
        && sandbox_runtime_generation(object).is_some_and(|g| !g.is_empty())
        && gateway_generation(object).is_some_and(|g| !g.is_empty())
        && bound_identity(object).is_some()
    {
        return Err(KubernetesDriverError::StopTargetChanged);
    }
    check(object, target)
}

pub(super) fn check(
    object: &DynamicObject,
    target: Option<&StopRuntimeTarget>,
) -> Result<(), KubernetesDriverError> {
    if target.is_some_and(|t| !matches_target(object, t)) {
        return Err(changed());
    }
    Ok(())
}

// A concurrent reconciler may already have removed the generation bindings.
// Acknowledge only after the caller checks termination. Never write this case.
pub(super) fn already_cleared(object: &DynamicObject, target: Option<&StopRuntimeTarget>) -> bool {
    let Some(target) = target else { return false };
    let Ok(expected) = parse_kubernetes_runtime_identity(&target.runtime_identity) else {
        return false;
    };
    same_resource(object, target)
        && !sandbox_runtime_should_run(object)
        && sandbox_runtime_bootstrap_phase(object).is_none()
        && sandbox_runtime_generation(object).is_none()
        && object.metadata.annotations.as_ref().is_none_or(|a| {
            ![
                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION,
                ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID,
                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID,
                ANNOTATION_SUPERVISOR_SESSION,
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE,
            ]
            .iter()
            .any(|key| a.contains_key(*key))
        })
        && object.metadata.namespace.as_ref() == Some(&expected.namespace)
        && object.metadata.uid.as_ref() == Some(&expected.resource_uid)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum PatchOutcome {
    Applied,
    // A reconciler won the race. Recheck suspension and Pod absence before
    // acknowledging. A cleared object is never a candidate for another write.
    ConfirmSuspended,
}

pub(super) async fn patch(
    api: &Api<DynamicObject>,
    name: &str,
    target: Option<&StopRuntimeTarget>,
    mut make_patch: impl FnMut(&str) -> serde_json::Value,
) -> Result<PatchOutcome, KubernetesDriverError> {
    let mut cleared = false;
    let updated = patch_dynamic_object_if(api, name, |object, version| {
        if already_cleared(object, target) {
            cleared = true;
            return None;
        }
        check(object, target).ok()?;
        Some(make_patch(version))
    })
    .await?;
    if updated.is_some() {
        Ok(PatchOutcome::Applied)
    } else if cleared {
        Ok(PatchOutcome::ConfirmSuspended)
    } else if target.is_some() {
        Err(changed())
    } else {
        Err(KubernetesDriverError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        ANNOTATION_SANDBOX_RUNTIME_GENERATION, KubernetesComputeDriver, SANDBOX_VERSION_V1BETA1,
        sandbox_runtime_stop_begin_patch,
    };
    use super::*;
    use kube::Client;
    use std::sync::Arc;

    #[test]
    fn conditional_stop_checks_the_generation_and_the_supervisor_on_every_read() {
        let target = StopRuntimeTarget {
            sandbox_id: "sb".into(),
            runtime_identity: "kubernetes://ns/resource/supervisor-one".into(),
            generation: "g1".into(),
        };
        let mut current: DynamicObject = serde_json::from_value(serde_json::json!({
            "apiVersion": "test/v1", "kind": "Sandbox",
            "metadata": {
                "name": "slot", "namespace": "ns", "uid": "resource",
                "resourceVersion": "1",
                "labels": { LABEL_SANDBOX_ID: "sb" },
                "annotations": {
                    ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION: "g1",
                    ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID: "supervisor-one",
                    ANNOTATION_SANDBOX_RUNTIME_GENERATION: "local-one"
                }
            }
        }))
        .unwrap();
        assert!(matches_target(&current, &target));
        current.metadata.resource_version = Some("2".into());
        assert!(matches_target(&current, &target));
        for (key, wrong) in [
            (ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION, "g2"),
            (ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID, "supervisor-two"),
        ] {
            let mut replacement = current.clone();
            let annotations = replacement.metadata.annotations.as_mut().unwrap();
            annotations.insert(key.into(), wrong.into());
            replacement.data["spec"] = serde_json::json!({"operatingMode":"Running"});
            assert!(!matches_target(&replacement, &target));
            assert!(matches!(
                admit(&replacement, Some(&target)),
                Err(KubernetesDriverError::StopTargetChanged)
            ));
            // The same mismatch later in a request does not imply that no
            // work was dispatched.
            assert!(matches!(
                check(&replacement, Some(&target)),
                Err(KubernetesDriverError::Precondition(_))
            ));
            replacement
                .metadata
                .annotations
                .as_mut()
                .unwrap()
                .remove(key);
            assert!(!matches_target(&replacement, &target));
        }
        let mut reassigned = current.clone();
        reassigned
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .insert(LABEL_SANDBOX_ID.into(), "another-sandbox".into());
        assert!(!matches_target(&reassigned, &target));
        reassigned.metadata.labels = None;
        assert!(!matches_target(&reassigned, &target));
        let mut missing_version = current.clone();
        missing_version.metadata.resource_version = None;
        assert!(!matches_target(&missing_version, &target));
        let mut mismatch = current.clone();
        mismatch
            .metadata
            .annotations
            .as_mut()
            .unwrap()
            .insert(LABEL_SANDBOX_ID.into(), "different".into());
        assert!(!matches_target(&mismatch, &target));
        current.metadata.uid = Some("recreated".into());
        assert!(!matches_target(&current, &target));
    }

    #[tokio::test]
    async fn conditional_stop_conflict_rechecks_the_live_generation() {
        use http::{Method, StatusCode};
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // First patch conflicts. Only an unrelated metadata change permits a retry.
        for scenario in ["generation", "label", "version", "unrelated"] {
            let replace = scenario != "unrelated";
            let count = Arc::new(AtomicUsize::new(0));
            let sequence = count.clone();
            let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
                let index = sequence.fetch_add(1, Ordering::SeqCst);
                async move {
                    let mut current = json!({
                        "apiVersion":"agents.x-k8s.io/v1beta1", "kind":"Sandbox",
                        "metadata":{
                            "name":"slot", "uid":"resource", "namespace":"ns",
                            "resourceVersion":index.to_string(),
                            "labels": { LABEL_SANDBOX_ID: "sb" },
                            "annotations":{
                                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION:"g1",
                                ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID:"supervisor",
                                ANNOTATION_SANDBOX_RUNTIME_GENERATION:"local"
                            }
                        }
                    });
                    if index >= 2 {
                        let meta = &mut current["metadata"];
                        match scenario {
                            "generation" => {
                                meta["annotations"]
                                    [ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION] =
                                    json!("g2");
                            }
                            "label" => meta["labels"][LABEL_SANDBOX_ID] = json!("changed"),
                            "version" => meta["resourceVersion"] = serde_json::Value::Null,
                            _ => {}
                        }
                    }
                    let (status, body) = match (index, request.method()) {
                        (0 | 2, &Method::GET) => (StatusCode::OK, current),
                        (1, &Method::PATCH) => (
                            StatusCode::CONFLICT,
                            json!({
                                "kind":"Status", "apiVersion":"v1","status":"Failure",
                                "message":"object changed", "reason":"Conflict","code":409
                            }),
                        ),
                        (3, &Method::PATCH) if !replace => (StatusCode::OK, current),
                        _ => panic!("attempted to patch a replacement"),
                    };
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(status)
                            .header(http::header::CONTENT_TYPE, "application/json")
                            .body(kube::client::Body::from(body.to_string().into_bytes()))
                            .unwrap(),
                    )
                }
            });
            let api = KubernetesComputeDriver::agent_sandbox_api(
                Client::new(service, "ns"),
                SANDBOX_VERSION_V1BETA1,
                "ns",
            );
            let target = StopRuntimeTarget {
                sandbox_id: "sb".into(),
                generation: "g1".into(),
                runtime_identity: "kubernetes://ns/resource/supervisor".into(),
            };
            let result = patch(
                &api.api,
                "slot",
                Some(&target),
                sandbox_runtime_stop_begin_patch,
            )
            .await;
            if replace {
                assert!(matches!(
                    result,
                    Err(KubernetesDriverError::Precondition(_))
                ));
                assert_eq!(count.load(Ordering::SeqCst), 3);
            } else {
                result.unwrap();
                assert_eq!(count.load(Ordering::SeqCst), 4);
            }
        }
    }
}
