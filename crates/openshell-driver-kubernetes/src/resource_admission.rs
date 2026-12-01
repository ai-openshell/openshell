// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Closed workload-reference inventory and metadata-only resource resolution.

use kube::{
    Api, Client,
    api::ApiResource,
    core::{DynamicObject, GroupVersionKind},
};
use openshell_core::proto::datamodel::v1::ImageMount;
use openshell_core::resource_admission::{
    AdmittedImageMount, ImageMountAdmissionRecord, ResourceAdmissionConfig,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use tonic::Status;

pub const IDENTITIES: &str = "openshell.ai/resource-admission-identities";
pub const CONFIG_USED: &str = "openshell.ai/caller-driver-config-used";
pub const IMAGE_MOUNTS: &str = "openshell.ai/image-mount-admission";
pub type Identities = BTreeMap<String, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    /// Data-bearing resources selected for one `OpenShell` workspace.
    Workspace,
    /// Operator infrastructure intentionally reusable across workspaces.
    Shared,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Reference {
    kind: &'static str,
    name: String,
    scope: Scope,
}

fn resource_description(reference: &Reference, namespace: &str, cluster: bool) -> String {
    if cluster {
        format!("{} '{}'", reference.kind, reference.name)
    } else {
        format!("{} '{}/{}'", reference.kind, namespace, reference.name)
    }
}

fn contextualize(status: Status, resource: &str) -> Status {
    Status::new(status.code(), format!("{resource}: {}", status.message()))
}

fn metadata_lookup_error(error: kube::Error, resource: &str) -> Status {
    match error {
        kube::Error::Api(response) if response.code == 404 => {
            Status::failed_precondition(format!("{resource} does not exist"))
        }
        kube::Error::Api(response) if response.code == 403 => Status::unavailable(format!(
            "gateway is forbidden from reading metadata for {resource} (Kubernetes 403); check gateway RBAC"
        )),
        kube::Error::Api(response) if response.code == 401 => Status::unavailable(format!(
            "gateway authentication was rejected while reading metadata for {resource} (Kubernetes 401)"
        )),
        kube::Error::Api(response) => Status::unavailable(format!(
            "Kubernetes API returned {} ({}) while reading metadata for {resource}",
            response.code, response.reason
        )),
        kube::Error::RustlsTls(_) | kube::Error::TlsRequired => Status::unavailable(format!(
            "Kubernetes API TLS failed while reading metadata for {resource}"
        )),
        kube::Error::Auth(_) => Status::unavailable(format!(
            "Kubernetes client authentication failed while reading metadata for {resource}"
        )),
        kube::Error::HyperError(_) | kube::Error::Service(_) => Status::unavailable(format!(
            "Kubernetes API connection failed while reading metadata for {resource}"
        )),
        _ => Status::unavailable(format!(
            "Kubernetes client failed while reading metadata for {resource}"
        )),
    }
}

fn reference(refs: &mut BTreeSet<Reference>, kind: &'static str, name: Option<&str>, scope: Scope) {
    if let Some(name) = name.filter(|name| !name.is_empty()) {
        refs.insert(Reference {
            kind,
            name: name.into(),
            scope,
        });
    }
}

fn inventory(
    spec: &Value,
    private_secret: &str,
    gateway_pull_secrets: &BTreeSet<String>,
    image_mount_record: Option<&ImageMountAdmissionRecord>,
) -> Result<BTreeSet<Reference>, Status> {
    validate_image_mount_inventory(spec, image_mount_record)?;
    let deny = || {
        Status::failed_precondition("workload contains an unsupported external resource attachment")
    };
    let mut refs = BTreeSet::new();
    reference(
        &mut refs,
        "RuntimeClass",
        spec["runtimeClassName"].as_str(),
        Scope::Shared,
    );
    reference(
        &mut refs,
        "PriorityClass",
        spec["priorityClassName"].as_str(),
        Scope::Shared,
    );
    // With automatic and projected tokens prohibited, the workload gets no
    // ServiceAccount credentials. Selecting the Pod's identity is not a grant.
    if spec["automountServiceAccountToken"] != false
        || spec
            .get("resourceClaims")
            .is_some_and(|v| v.as_array().is_none_or(|a| !a.is_empty()))
    {
        return Err(deny());
    }
    // Gateway-wide image-pull Secrets are selected by operator configuration;
    // the kubelet resolves them and they are not caller data attachments. A
    // caller-selected pull Secret (a name not in the gateway-wide set) is a
    // workspace-scoped reference admitted like a caller PVC.
    for entry in spec["imagePullSecrets"].as_array().into_iter().flatten() {
        let name = entry["name"].as_str();
        if name.is_some_and(|name| gateway_pull_secrets.contains(name)) {
            continue;
        }
        reference(&mut refs, "Secret", name, Scope::Workspace);
    }
    for volume in spec["volumes"].as_array().into_iter().flatten() {
        let object = volume.as_object().ok_or_else(deny)?;
        let sources: Vec<_> = object.keys().filter(|key| key.as_str() != "name").collect();
        if sources.len() != 1 {
            return Err(deny());
        }
        match sources[0].as_str() {
            "emptyDir" | "downwardAPI" => {}
            "persistentVolumeClaim" => reference(
                &mut refs,
                "PersistentVolumeClaim",
                volume["persistentVolumeClaim"]["claimName"].as_str(),
                Scope::Workspace,
            ),
            // Image volumes are admitted by the independent expected identity
            // record. They are not Kubernetes objects and must not be assigned
            // a synthetic UID in the external-resource inventory.
            "image" => {}
            "secret" if volume["secret"]["secretName"].as_str() == Some(private_secret) => {}
            // The typed Kubernetes driver config does not expose Secret or
            // ConfigMap volumes. The closed-set fallback rejects them instead
            // of expanding gateway RBAC for attachments callers cannot request.
            _ => return Err(deny()),
        }
    }
    for field in ["containers", "initContainers", "ephemeralContainers"] {
        for container in spec[field].as_array().into_iter().flatten() {
            if container["envFrom"]
                .as_array()
                .is_some_and(|env| !env.is_empty())
            {
                return Err(deny());
            }
            for env in container["env"].as_array().into_iter().flatten() {
                if !env["valueFrom"]["secretKeyRef"].is_null()
                    || !env["valueFrom"]["configMapKeyRef"].is_null()
                {
                    return Err(deny());
                }
            }
            for field in ["requests", "limits"] {
                for (resource, _) in container["resources"][field]
                    .as_object()
                    .into_iter()
                    .flatten()
                {
                    if resource.contains('/') && resource != "nvidia.com/gpu" {
                        return Err(deny());
                    }
                }
            }
        }
    }
    Ok(refs)
}

/// Verify that rendered image volumes still match the separately persisted
/// operator-admitted identity record. This runs even with resource admission
/// disabled because syntax, target isolation, and read-only behavior remain
/// mandatory.
pub fn validate_image_mount_inventory(
    spec: &Value,
    image_mount_record: Option<&ImageMountAdmissionRecord>,
) -> Result<(), Status> {
    let deny = || {
        Status::failed_precondition(
            "workload image-volume inventory does not match admitted image mounts",
        )
    };

    let volumes = spec["volumes"].as_array().cloned().unwrap_or_default();
    let mut image_volumes = BTreeMap::<String, String>::new();
    for volume in &volumes {
        let Some(object) = volume.as_object() else {
            return Err(deny());
        };
        if !object.contains_key("image") {
            continue;
        }
        let source_keys = object
            .keys()
            .filter(|key| key.as_str() != "name")
            .collect::<Vec<_>>();
        if source_keys.len() != 1 || source_keys[0].as_str() != "image" {
            return Err(deny());
        }
        let name = volume["name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .ok_or_else(deny)?;
        let image = volume["image"].as_object().ok_or_else(deny)?;
        if image
            .keys()
            .any(|key| !matches!(key.as_str(), "reference" | "pullPolicy"))
        {
            return Err(deny());
        }
        let reference = image["reference"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(deny)?;
        if let Some(policy) = image.get("pullPolicy") {
            if !policy
                .as_str()
                .is_some_and(|policy| matches!(policy, "Always" | "IfNotPresent" | "Never"))
            {
                return Err(deny());
            }
        }
        if image_volumes
            .insert(name.to_string(), reference.to_string())
            .is_some()
        {
            return Err(deny());
        }
    }

    let Some(record) = image_mount_record else {
        return if image_volumes.is_empty() {
            Ok(())
        } else {
            Err(deny())
        };
    };
    if record.version != 1 {
        return Err(deny());
    }

    let expected_mounts = record
        .mounts
        .iter()
        .map(|mount| ImageMount {
            image: format!(
                "{}/{}@{}",
                mount.identity.registry, mount.identity.repository, mount.identity.digest
            ),
            target: mount.target.clone(),
        })
        .collect::<Vec<_>>();
    let expected = openshell_core::image_mounts::validate_image_mounts_with_context(
        &expected_mounts,
        Some(crate::driver::WORKSPACE_MOUNT_PATH),
        crate::driver::KUBERNETES_DRIVER_PROTECTED_MOUNT_PATHS,
        &[],
    )
    .map_err(|_| deny())?;
    for (raw, validated) in record.mounts.iter().zip(&expected) {
        if raw.identity != validated.image.identity || raw.target != validated.target {
            return Err(deny());
        }
    }

    if image_volumes.len() != record.mounts.len() {
        return Err(deny());
    }
    let mut remaining: Vec<&AdmittedImageMount> = record.mounts.iter().collect();
    let mut actual_mounts = Vec::with_capacity(image_volumes.len());
    let mut mounted_names = BTreeSet::new();
    let mut existing_targets = Vec::new();

    for container in spec["containers"].as_array().into_iter().flatten() {
        let is_agent = container["name"].as_str() == Some("agent");
        for mount in container["volumeMounts"].as_array().into_iter().flatten() {
            let Some(name) = mount["name"].as_str() else {
                if is_agent {
                    return Err(deny());
                }
                continue;
            };
            if let Some(reference) = image_volumes.get(name) {
                if !is_agent
                    || mount["readOnly"] != true
                    || !mount["subPath"].is_null()
                    || !mount["subPathExpr"].is_null()
                    || !mount["mountPropagation"].is_null()
                    || !mount["recursiveReadOnly"].is_null()
                    || !mounted_names.insert(name.to_string())
                {
                    return Err(deny());
                }
                let target = mount["mountPath"].as_str().ok_or_else(deny)?;
                actual_mounts.push(ImageMount {
                    image: reference.clone(),
                    target: target.to_string(),
                });
            } else if is_agent {
                if let Some(target) = mount["mountPath"].as_str() {
                    existing_targets.push(target.to_string());
                }
            }
        }
    }
    for field in ["initContainers", "ephemeralContainers"] {
        for container in spec[field].as_array().into_iter().flatten() {
            for mount in container["volumeMounts"].as_array().into_iter().flatten() {
                if mount["name"]
                    .as_str()
                    .is_some_and(|name| image_volumes.contains_key(name))
                {
                    return Err(deny());
                }
            }
        }
    }
    if mounted_names.len() != image_volumes.len() {
        return Err(deny());
    }

    let actual = openshell_core::image_mounts::validate_image_mounts_with_context(
        &actual_mounts,
        Some(crate::driver::WORKSPACE_MOUNT_PATH),
        crate::driver::KUBERNETES_DRIVER_PROTECTED_MOUNT_PATHS,
        &existing_targets
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    )
    .map_err(|_| deny())?;
    for mount in &actual {
        let canonical_reference = format!(
            "{}/{}@{}",
            mount.image.identity.registry,
            mount.image.identity.repository,
            mount.image.identity.digest
        );
        if actual_mounts
            .iter()
            .find(|candidate| candidate.target == mount.target)
            .is_none_or(|candidate| candidate.image != canonical_reference)
        {
            return Err(deny());
        }
        let Some(index) = remaining.iter().position(|expected| {
            expected.identity == mount.image.identity && expected.target == mount.target
        }) else {
            return Err(deny());
        };
        remaining.remove(index);
    }
    if remaining.is_empty() {
        Ok(())
    } else {
        Err(deny())
    }
}

/// Resolve references selected through the OpenShell-owned Pod template.
/// Kubernetes control-plane mutations of the eventual live Pod are outside the
/// workspace-user authorization boundary and are not inventoried here.
#[allow(clippy::too_many_arguments)]
pub async fn admit(
    client: &Client,
    policy: &ResourceAdmissionConfig,
    workspace: &str,
    namespace: &str,
    spec: &Value,
    private_secret: &str,
    gateway_pull_secrets: &BTreeSet<String>,
    image_mount_record: Option<&ImageMountAdmissionRecord>,
) -> Result<Identities, Status> {
    policy.validate().map_err(Status::failed_precondition)?;
    if !policy.enabled {
        return Ok(BTreeMap::new());
    }
    let mut identities = BTreeMap::new();
    for reference in inventory(
        spec,
        private_secret,
        gateway_pull_secrets,
        image_mount_record,
    )? {
        let (group, version, plural, cluster) = match reference.kind {
            "PersistentVolumeClaim" => ("", "v1", "persistentvolumeclaims", false),
            "Secret" => ("", "v1", "secrets", false),
            "RuntimeClass" => ("node.k8s.io", "v1", "runtimeclasses", true),
            "PriorityClass" => ("scheduling.k8s.io", "v1", "priorityclasses", true),
            _ => unreachable!("closed resource inventory"),
        };
        let resource = ApiResource::from_gvk_with_plural(
            &GroupVersionKind::gvk(group, version, reference.kind),
            plural,
        );
        let api: Api<DynamicObject> = if cluster {
            Api::all_with(client.clone(), &resource)
        } else {
            Api::namespaced_with(client.clone(), namespace, &resource)
        };
        let description = resource_description(&reference, namespace, cluster);
        let object = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            api.get_metadata(&reference.name),
        )
        .await
        .map_err(|_| {
            Status::unavailable(format!(
                "Kubernetes API timed out while reading metadata for {description}"
            ))
        })?
        .map_err(|error| metadata_lookup_error(error, &description))?;
        let metadata = object.metadata;
        if metadata.deletion_timestamp.is_some() {
            return Err(Status::failed_precondition(format!(
                "{description} is being deleted"
            )));
        }
        let uid = metadata.uid.filter(|uid| !uid.is_empty()).ok_or_else(|| {
            Status::failed_precondition(format!("{description} has no Kubernetes UID"))
        })?;
        let labels = metadata
            .labels
            .as_ref()
            .into_iter()
            .flat_map(|labels| labels.iter());
        match reference.scope {
            Scope::Workspace => policy
                .admit(workspace, labels)
                .map_err(|status| contextualize(status, &description))?,
            Scope::Shared => policy
                .admit_shared(labels)
                .map_err(|status| contextualize(status, &description))?,
        }
        identities.insert(
            format!(
                "{}/{}/{}",
                reference.kind,
                if cluster { "" } else { namespace },
                reference.name
            ),
            uid,
        );
    }
    Ok(identities)
}

pub fn check_record(
    annotations: Option<&BTreeMap<String, String>>,
    allow_config: bool,
) -> Result<Identities, Status> {
    let annotations = annotations.ok_or_else(|| {
        Status::failed_precondition("sandbox lacks admission provenance; recreate it")
    })?;
    match annotations.get(CONFIG_USED).map(String::as_str) {
        Some("false") => {}
        Some("true") if allow_config => {}
        _ => {
            return Err(Status::failed_precondition(
                "sandbox driver config is disabled or lacks admission provenance; recreate it",
            ));
        }
    }
    annotations
        .get(IDENTITIES)
        .ok_or_else(|| {
            Status::failed_precondition("sandbox lacks resource identities; recreate it")
        })
        .and_then(|value| {
            serde_json::from_str(value)
                .map_err(|_| Status::failed_precondition("invalid resource admission record"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pvc_admission_uses_resource_metadata_not_namespace_or_read_only() {
        for (labels, allowed) in [
            (serde_json::json!({}), false),
            (
                serde_json::json!({"openshell.ai/sandbox-attachable":"true","openshell.ai/sandbox-attachable-workspace":"other"}),
                false,
            ),
            (
                serde_json::json!({"openshell.ai/sandbox-attachable":"true","openshell.ai/sandbox-attachable-workspace":"team-a"}),
                true,
            ),
        ] {
            for read_only in [false, true] {
                let labels = labels.clone();
                let service = tower::service_fn(
                    move |request: http::Request<kube::client::Body>| {
                        assert_eq!(request.method(), http::Method::GET);
                        assert_eq!(
                            request.uri().path(),
                            "/api/v1/namespaces/shared/persistentvolumeclaims/openshell-data-openshell-0"
                        );
                        assert!(
                            request.headers()["accept"]
                                .to_str()
                                .unwrap()
                                .contains("PartialObjectMetadata")
                        );
                        let body = serde_json::json!({"apiVersion":"meta.k8s.io/v1","kind":"PartialObjectMetadata",
                        "metadata":{"name":"openshell-data-openshell-0","namespace":"shared","uid":"fixture-pvc","labels":labels}});
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                http::Response::builder()
                                    .header("content-type", "application/json")
                                    .body(kube::client::Body::from(body.to_string().into_bytes()))
                                    .unwrap(),
                            )
                        }
                    },
                );
                let client = Client::new(service, "shared");
                let spec = serde_json::json!({"automountServiceAccountToken":false,"volumes":[{
                    "name":"data","persistentVolumeClaim":{"claimName":"openshell-data-openshell-0","readOnly":read_only}}]});
                let result = admit(
                    &client,
                    &ResourceAdmissionConfig::default(),
                    "team-a",
                    "shared",
                    &spec,
                    "private",
                    &BTreeSet::new(),
                    None,
                )
                .await;
                assert_eq!(result.is_ok(), allowed, "{result:?}");
                if let Ok(identities) = result {
                    assert_eq!(identities.len(), 1);
                }
            }
        }
    }

    #[tokio::test]
    async fn metadata_lookup_errors_identify_the_resource_and_failure_class() {
        for (http_status, reason, expected_code, expected_message) in [
            (
                404,
                "NotFound",
                tonic::Code::FailedPrecondition,
                "does not exist",
            ),
            (
                403,
                "Forbidden",
                tonic::Code::Unavailable,
                "check gateway RBAC",
            ),
            (
                503,
                "ServiceUnavailable",
                tonic::Code::Unavailable,
                "Kubernetes API returned 503 (ServiceUnavailable)",
            ),
        ] {
            let service = tower::service_fn(
                move |_request: http::Request<kube::client::Body>| async move {
                    let body = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Status",
                        "status": "Failure",
                        "message": "fixture failure",
                        "reason": reason,
                        "code": http_status,
                    });
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(http_status)
                            .header("content-type", "application/json")
                            .body(kube::client::Body::from(body.to_string().into_bytes()))
                            .unwrap(),
                    )
                },
            );
            let client = Client::new(service, "shared");
            let spec = serde_json::json!({
                "automountServiceAccountToken": false,
                "volumes": [{
                    "name": "data",
                    "persistentVolumeClaim": {"claimName": "team-data"}
                }]
            });

            let error = admit(
                &client,
                &ResourceAdmissionConfig::default(),
                "team-a",
                "shared",
                &spec,
                "private",
                &BTreeSet::new(),
                None,
            )
            .await
            .expect_err("lookup must fail");

            assert_eq!(error.code(), expected_code);
            assert!(
                error
                    .message()
                    .contains("PersistentVolumeClaim 'shared/team-data'"),
                "unexpected error: {error}"
            );
            assert!(
                error.message().contains(expected_message),
                "unexpected error: {error}"
            );
        }
    }

    #[tokio::test]
    async fn label_denial_identifies_the_resource() {
        let service = tower::service_fn(|_request: http::Request<kube::client::Body>| async move {
            let body = serde_json::json!({
                "apiVersion": "meta.k8s.io/v1",
                "kind": "PartialObjectMetadata",
                "metadata": {
                    "name": "kata",
                    "uid": "runtime-class-uid",
                    "labels": {}
                }
            });
            Ok::<_, std::convert::Infallible>(
                http::Response::builder()
                    .header("content-type", "application/json")
                    .body(kube::client::Body::from(body.to_string().into_bytes()))
                    .unwrap(),
            )
        });
        let client = Client::new(service, "shared");
        let spec = serde_json::json!({
            "automountServiceAccountToken": false,
            "runtimeClassName": "kata"
        });

        let error = admit(
            &client,
            &ResourceAdmissionConfig::default(),
            "team-a",
            "shared",
            &spec,
            "private",
            &BTreeSet::new(),
            None,
        )
        .await
        .expect_err("unlabelled RuntimeClass must be denied");

        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            error.message(),
            "RuntimeClass 'kata': external resource not admitted by required labels; set \
             openshell.ai/sandbox-attachable=true"
        );
    }

    #[tokio::test]
    async fn caller_image_pull_secret_admitted_by_workspace_labels() {
        for (labels, allowed) in [
            (serde_json::json!({}), false),
            (
                serde_json::json!({"openshell.ai/sandbox-attachable":"true","openshell.ai/sandbox-attachable-workspace":"other"}),
                false,
            ),
            (
                serde_json::json!({"openshell.ai/sandbox-attachable":"true","openshell.ai/sandbox-attachable-workspace":"team-a"}),
                true,
            ),
        ] {
            let labels = labels.clone();
            let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
                assert_eq!(request.method(), http::Method::GET);
                assert_eq!(
                    request.uri().path(),
                    "/api/v1/namespaces/shared/secrets/acme-registry"
                );
                let labels = labels.clone();
                async move {
                    let body = serde_json::json!({"apiVersion":"meta.k8s.io/v1","kind":"PartialObjectMetadata",
                            "metadata":{"name":"acme-registry","namespace":"shared","uid":"fixture-secret","labels":labels}});
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .header("content-type", "application/json")
                            .body(kube::client::Body::from(body.to_string().into_bytes()))
                            .unwrap(),
                    )
                }
            });
            let client = Client::new(service, "shared");
            let spec = serde_json::json!({"automountServiceAccountToken":false,
                "imagePullSecrets":[{"name":"gateway-wide"},{"name":"acme-registry"}]});
            let gateway = BTreeSet::from(["gateway-wide".to_string()]);
            let result = admit(
                &client,
                &ResourceAdmissionConfig::default(),
                "team-a",
                "shared",
                &spec,
                "private",
                &gateway,
                None,
            )
            .await;
            assert_eq!(result.is_ok(), allowed, "{result:?}");
            if let Ok(identities) = result {
                assert_eq!(identities.len(), 1);
                assert!(identities.contains_key("Secret/shared/acme-registry"));
            } else {
                assert_eq!(result.unwrap_err().code(), tonic::Code::FailedPrecondition);
            }
        }
    }

    #[tokio::test]
    async fn missing_caller_image_pull_secret_rejects_like_unapproved() {
        let service = tower::service_fn(|_request: http::Request<kube::client::Body>| async move {
            let body = serde_json::json!({
                "apiVersion": "v1", "kind": "Status", "status": "Failure",
                "message": "secrets \"acme-registry\" not found", "reason": "NotFound", "code": 404,
            });
            Ok::<_, std::convert::Infallible>(
                http::Response::builder()
                    .status(404)
                    .header("content-type", "application/json")
                    .body(kube::client::Body::from(body.to_string().into_bytes()))
                    .unwrap(),
            )
        });
        let client = Client::new(service, "shared");
        let spec = serde_json::json!({"automountServiceAccountToken":false,
            "imagePullSecrets":[{"name":"acme-registry"}]});
        let error = admit(
            &client,
            &ResourceAdmissionConfig::default(),
            "team-a",
            "shared",
            &spec,
            "private",
            &BTreeSet::new(),
            None,
        )
        .await
        .expect_err("missing Secret must be rejected");
        // A missing Secret and an unapproved Secret both surface as
        // FailedPrecondition, but with different messages: a missing Secret
        // reports "does not exist" while an unapproved one reports the label
        // admission failure. This test pins the missing-Secret path.
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(
            error.message().contains("Secret 'shared/acme-registry'"),
            "{error}"
        );
    }

    #[test]
    fn inventories_supported_external_resources() {
        let pod = serde_json::json!({"automountServiceAccountToken":false,"runtimeClassName":"r","priorityClassName":"p",
            "volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"gateway-db","readOnly":true}}],
            "imagePullSecrets":[{"name":"regcred"}]});
        // regcred is gateway-wide, so it is skipped: RuntimeClass, PriorityClass, PVC.
        let gateway = BTreeSet::from(["regcred".to_string()]);
        let refs = inventory(&pod, "private", &gateway, None).unwrap();
        assert_eq!(refs.len(), 3);
        assert!(
            refs.iter()
                .any(|r| r.name == "gateway-db" && r.scope == Scope::Workspace)
        );
        assert!(
            refs.iter()
                .any(|r| r.name == "r" && r.scope == Scope::Shared)
        );
        assert!(refs.iter().all(|r| r.kind != "Secret"));
    }

    #[test]
    fn inventories_caller_image_pull_secrets_as_workspace_secrets() {
        let pod = serde_json::json!({"automountServiceAccountToken":false,
            "imagePullSecrets":[{"name":"gateway-wide"},{"name":"acme-registry"}]});
        let gateway = BTreeSet::from(["gateway-wide".to_string()]);
        let refs = inventory(&pod, "private", &gateway, None).unwrap();
        // Only the caller name becomes a workspace-scoped Secret reference.
        assert_eq!(refs.len(), 1);
        let secret = refs.iter().next().unwrap();
        assert_eq!(secret.kind, "Secret");
        assert_eq!(secret.name, "acme-registry");
        assert_eq!(secret.scope, Scope::Workspace);
    }

    #[test]
    fn normalized_gateway_pull_secret_is_not_inventoried_as_caller() {
        // Regression: the Pod renderer trims names, so a gateway-wide Secret
        // configured as " regcred " renders as "regcred". Once the configured
        // names are normalized the exemption set matches, so the rendered name
        // is recognized as gateway-owned and inventory requests no Secret
        // lookup — a gateway-only, feature-disabled config keeps working.
        let pod = serde_json::json!({"automountServiceAccountToken":false,
            "imagePullSecrets":[{"name":"regcred"}]});
        let gateway = BTreeSet::from(["regcred".to_string()]);
        let refs = inventory(&pod, "private", &gateway, None).unwrap();
        assert!(
            refs.iter().all(|r| r.kind != "Secret"),
            "a trimmed gateway-wide name must not be inventoried as a caller Secret: {refs:?}"
        );
    }

    #[test]
    fn image_volume_inventory_requires_the_admitted_read_only_mapping() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let reference = format!("registry.example.com/team/tools@{digest}");
        let record = ImageMountAdmissionRecord {
            version: 1,
            workspace: "team-a".into(),
            mounts: vec![AdmittedImageMount {
                identity: openshell_core::image_mounts::ImageIdentity {
                    registry: "registry.example.com".into(),
                    repository: "team/tools".into(),
                    digest,
                },
                target: "/opt/tools".into(),
                approval: openshell_core::resource_admission::ImageMountApproval::ExactDigest,
            }],
        };
        let pod = serde_json::json!({
            "automountServiceAccountToken": false,
            "volumes": [{
                "name": "openshell-image-mount-0",
                "image": {"reference": reference, "pullPolicy": "IfNotPresent"}
            }],
            "containers": [{
                "name": "agent",
                "volumeMounts": [{
                    "name": "openshell-image-mount-0",
                    "mountPath": "/opt/tools",
                    "readOnly": true
                }]
            }]
        });
        assert!(validate_image_mount_inventory(&pod, Some(&record)).is_ok());
        assert!(validate_image_mount_inventory(&pod, None).is_err());

        for (field, value) in [
            ("readOnly", serde_json::json!(false)),
            ("mountPath", serde_json::json!("/opt/other")),
            ("subPath", serde_json::json!("bin")),
            ("subPathExpr", serde_json::json!("$(SUBPATH)")),
        ] {
            let mut mutated = pod.clone();
            mutated["containers"][0]["volumeMounts"][0][field] = value;
            assert!(
                validate_image_mount_inventory(&mutated, Some(&record)).is_err(),
                "accepted mutated image mount field {field}"
            );
        }

        let mut mismatched = pod.clone();
        mismatched["volumes"][0]["image"]["reference"] =
            "registry.example.com/team/other@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into();
        assert!(validate_image_mount_inventory(&mismatched, Some(&record)).is_err());

        let mut multiple_sources = pod.clone();
        multiple_sources["volumes"][0]["emptyDir"] = serde_json::json!({});
        assert!(validate_image_mount_inventory(&multiple_sources, Some(&record)).is_err());

        let mut invalid_pull_policy = pod.clone();
        invalid_pull_policy["volumes"][0]["image"]["pullPolicy"] = serde_json::json!(false);
        assert!(validate_image_mount_inventory(&invalid_pull_policy, Some(&record)).is_err());

        let mut init_mount = pod.clone();
        init_mount["initContainers"] = serde_json::json!([{
            "name":"init",
            "volumeMounts":[{"name":"openshell-image-mount-0","mountPath":"/tools","readOnly":true}]
        }]);
        assert!(validate_image_mount_inventory(&init_mount, Some(&record)).is_err());

        let mut mixed_target = pod;
        mixed_target["containers"][0]["volumeMounts"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"name":"legacy", "mountPath":"/opt", "readOnly":true}));
        assert!(validate_image_mount_inventory(&mixed_target, Some(&record)).is_err());
    }

    #[test]
    fn rejects_unsupported_volume_sources_but_allows_gpu() {
        let gateway = BTreeSet::new();
        for kind in ["hostPath", "csi", "projected", "configMap"] {
            assert!(inventory(&serde_json::json!({"automountServiceAccountToken":false,"volumes":[{"name":"x",kind:{}}]}), "private", &gateway, None).is_err());
        }
        assert!(inventory(&serde_json::json!({"automountServiceAccountToken":false,"volumes":[{"name":"x","secret":{"secretName":"external"}}]}), "private", &gateway, None).is_err());
        assert!(inventory(&serde_json::json!({"automountServiceAccountToken":false,"volumes":[{"name":"x","secret":{"secretName":"private"}}]}), "private", &gateway, None).is_ok());
        assert!(inventory(&serde_json::json!({"automountServiceAccountToken":false,"containers":[{"envFrom":[{"secretRef":{"name":"external"}}]}]}), "private", &gateway, None).is_err());
        assert!(inventory(&serde_json::json!({"automountServiceAccountToken":false,"containers":[{"env":[{"valueFrom":{"configMapKeyRef":{"name":"external"}}}]}]}), "private", &gateway, None).is_err());
        assert!(inventory(&serde_json::json!({"automountServiceAccountToken":false,"containers":[{"resources":{"limits":{"nvidia.com/gpu":"1"}}}]}), "private", &gateway, None).is_ok());
        assert!(inventory(&serde_json::json!({"automountServiceAccountToken":false,"volumes":[{"name":"x","image":{"reference":"registry.example/team/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}]}), "private", &gateway, None).is_err());
    }
    #[test]
    fn legacy_and_forbidden_config_records_fail_closed() {
        assert!(check_record(None, true).is_err());
        let record = BTreeMap::from([
            (CONFIG_USED.into(), "true".into()),
            (IDENTITIES.into(), "{}".into()),
        ]);
        assert!(check_record(Some(&record), false).is_err());
        assert!(check_record(Some(&record), true).is_ok());
    }
}
