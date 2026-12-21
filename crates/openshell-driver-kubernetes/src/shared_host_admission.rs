// SPDX-License-Identifier: Apache-2.0

//! Validate an injected shared host before it receives instance credentials.

use std::{future::Future, pin::Pin};

use k8s_openapi::api::{
    apps::v1::{Deployment, ReplicaSet},
    core::v1::{Pod, Service},
};
use kube::{Api, Client};

use crate::config::{SharedSupervisorConfig, TrustedSidecarConfig};

pub struct SharedHostAdmission {
    pub client: Client,
    pub config: SharedSupervisorConfig,
    pub contract: TrustedSidecarConfig,
}

impl SharedHostAdmission {
    async fn check(&self, name: &str, uid: &str) -> Result<(), String> {
        let namespace = &self.config.service_namespace;
        let pod = Api::<Pod>::namespaced(self.client.clone(), namespace)
            .get(name)
            .await
            .map_err(|error| format!("read supervisor Pod: {error}"))?;
        if pod.metadata.uid.as_deref() != Some(uid) || pod.metadata.deletion_timestamp.is_some() {
            return Err("supervisor Pod identity is stale".into());
        }
        let owner = pod
            .metadata
            .owner_references
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|owner| owner.controller == Some(true))
            .filter(|owner| owner.kind == "ReplicaSet" && owner.api_version == "apps/v1")
            .ok_or("shared supervisor must be owned by a ReplicaSet")?;
        let replicas = Api::<ReplicaSet>::namespaced(self.client.clone(), namespace)
            .get(&owner.name)
            .await
            .map_err(|error| format!("read supervisor ReplicaSet: {error}"))?;
        if replicas.metadata.uid.as_deref() != Some(&owner.uid)
            || replicas.metadata.deletion_timestamp.is_some()
        {
            return Err("supervisor ReplicaSet identity is stale".into());
        }
        let owner = replicas
            .metadata
            .owner_references
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|owner| owner.controller == Some(true))
            .filter(|owner| {
                owner.kind == "Deployment"
                    && owner.api_version == "apps/v1"
                    && owner.name == self.config.service_name
            })
            .ok_or("shared supervisor ReplicaSet has an unexpected Deployment owner")?;
        let deployment = Api::<Deployment>::namespaced(self.client.clone(), namespace)
            .get(&owner.name)
            .await
            .map_err(|error| format!("read supervisor Deployment: {error}"))?;
        if deployment.metadata.uid.as_deref() != Some(&owner.uid)
            || deployment.metadata.deletion_timestamp.is_some()
        {
            return Err("supervisor Deployment identity is stale".into());
        }
        let template = replicas
            .spec
            .and_then(|spec| spec.template)
            .ok_or("supervisor ReplicaSet has no Pod template")?;
        let mut expected = Pod {
            metadata: template.metadata.unwrap_or_default(),
            spec: template.spec,
            ..Pod::default()
        };
        // Ownership was checked against live controller UIDs above. Admission
        // must preserve this binding while comparing the pre-injection template.
        expected
            .metadata
            .owner_references
            .clone_from(&pod.metadata.owner_references);
        let spec = expected
            .spec
            .as_ref()
            .ok_or("supervisor template has no spec")?;
        if spec.service_account_name.as_ref() != self.config.service_account_name.as_ref()
            || spec.containers.len() != 1
            || spec.containers[0].name != "supervisor"
            || !spec.volumes.iter().flatten().any(|volume| {
                volume.secret.as_ref().is_some_and(|secret| {
                    secret.secret_name.as_deref() == Some(self.config.token_secret_name.as_str())
                })
            })
        {
            return Err("supervisor template does not match the configured native host".into());
        }
        let service = Api::<Service>::namespaced(self.client.clone(), namespace)
            .get(&self.config.service_name)
            .await
            .map_err(|error| format!("read supervisor Service: {error}"))?;
        let selector = service
            .spec
            .and_then(|spec| spec.selector)
            .filter(|selector| !selector.is_empty())
            .ok_or("supervisor Service has no selector")?;
        if !selector.iter().all(|(key, value)| {
            expected
                .metadata
                .labels
                .as_ref()
                .and_then(|labels| labels.get(key))
                == Some(value)
        }) {
            return Err("supervisor template is not selected by its Service".into());
        }
        self.contract.validate_supervisor(&pod, &expected)
    }
}

impl openshell_supervisor_control::HostAdmission for SharedHostAdmission {
    fn validate<'a>(
        &'a self,
        name: &'a str,
        uid: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            tokio::time::timeout(std::time::Duration::from_secs(5), self.check(name, uid))
                .await
                .map_err(|_| "supervisor host admission timed out".to_string())?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_supervisor_control::HostAdmission as _;
    use serde_json::{Value, json};

    fn fixture(change: usize) -> SharedHostAdmission {
        let (mut expected, mut admitted) = crate::sidecar_admission::tests::supervisor_fixture();
        expected.spec.as_mut().unwrap().scheduling_gates = None;
        admitted.spec.as_mut().unwrap().scheduling_gates = None;
        let template = json!({"metadata":{"labels":{"role":"supervisor"}},"spec":expected.spec});
        admitted.metadata.name = Some("host-abc".into());
        admitted.metadata.uid = Some("pod-uid".into());
        admitted.metadata.owner_references = Some(serde_json::from_value(json!([{
            "apiVersion":"apps/v1","kind":"ReplicaSet","name":"host-rs","uid":"rs-uid","controller":true
        }])).unwrap());
        let mut pod = serde_json::to_value(admitted).unwrap();
        match change {
            1 => pod["spec"]["initContainers"][0]["volumeMounts"]
                .as_array_mut()
                .unwrap()
                .push(json!({"name":"bootstrap","mountPath":"/stolen"})),
            2 => pod["spec"]["containers"][0]["command"] = json!(["tampered"]),
            3 => pod["metadata"]["uid"] = json!("replaced-pod"),
            4 => pod["metadata"]["ownerReferences"][0]["uid"] = json!("stale-rs"),
            5 => pod["spec"]["initContainers"] = json!([]),
            _ => {}
        }
        let resources = std::collections::BTreeMap::from([
            ("/api/v1/namespaces/ns/pods/host-abc".to_string(), pod),
            (
                "/apis/apps/v1/namespaces/ns/replicasets/host-rs".to_string(),
                json!({
                    "apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"host-rs","uid":"rs-uid",
                        "ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"host","uid":"deployment-uid","controller":true}]},
                    "spec":{"selector":{"matchLabels":{"role":"supervisor"}},"template":template}
                }),
            ),
            (
                "/apis/apps/v1/namespaces/ns/deployments/host".to_string(),
                json!({
                    "apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"host","uid":"deployment-uid"}
                }),
            ),
            (
                "/api/v1/namespaces/ns/services/host".to_string(),
                json!({
                    "apiVersion":"v1","kind":"Service","metadata":{"name":"host"},"spec":{"selector":{"role":"supervisor"}}
                }),
            ),
        ]);
        let client = Client::new(
            tower::service_fn(move |request: http::Request<kube::client::Body>| {
                let payload = resources
                    .get(request.uri().path())
                    .cloned()
                    .unwrap_or(Value::Null);
                async move {
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(if payload.is_null() { 404 } else { 200 })
                            .body(http_body_util::Full::new(bytes::Bytes::from(
                                payload.to_string(),
                            )))
                            .unwrap(),
                    )
                }
            }),
            "ns",
        );
        SharedHostAdmission {
            client,
            config: SharedSupervisorConfig {
                service_name: "host".into(),
                service_namespace: "ns".into(),
                runtime_port: 5500,
                token_secret_name: "private-supervisor".into(),
                service_account_name: Some("sandbox".into()),
                require_identity_token: true,
            },
            contract: crate::sidecar_admission::tests::contract(),
        }
    }

    #[tokio::test]
    async fn shared_hosts_are_checked_against_their_controller_before_assignments() {
        fixture(0).validate("host-abc", "pod-uid").await.unwrap();
        for change in 1..=5 {
            assert!(
                fixture(change)
                    .validate("host-abc", "pod-uid")
                    .await
                    .is_err(),
                "accepted unsafe host mutation {change}"
            );
        }
    }
}
