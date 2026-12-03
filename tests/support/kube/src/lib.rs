// SPDX-License-Identifier: Apache-2.0

//! Kubernetes access for driver suites.
//!
//! A Kubernetes environment publishes how tests reach its cluster:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `OPENSHELL_TEST_KUBECONFIG` | A kubeconfig file whose current context is the cluster the gateway runs in |
//! | `OPENSHELL_TEST_KUBE_NAMESPACE` | The namespace of the gateway's Helm release, where it creates sandboxes |
//! | `OPENSHELL_TEST_KUBE_RELEASE` | The gateway's Helm release name |
//!
//! Under `openshell-test-runner`, the tmachine `k3s` and `k3s-ha` installers
//! publish them (`tests/tmachine/ansible/playbooks/openshell-k3s.yaml`). The
//! client is built only from these variables; it never reads `KUBECONFIG` or
//! `~/.kube/config`, so a test can't reach a cluster the environment didn't
//! name. A missing variable fails the test; it never skips it.

use std::fmt;

use kube::api::{ApiResource, DynamicObject, ListParams, PostParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::{Api, Client, Config};
use testkit::{Error, Result};

pub use k8s_openapi;
pub use kube;

pub const KUBECONFIG_ENV: &str = "OPENSHELL_TEST_KUBECONFIG";
pub const NAMESPACE_ENV: &str = "OPENSHELL_TEST_KUBE_NAMESPACE";
pub const RELEASE_ENV: &str = "OPENSHELL_TEST_KUBE_RELEASE";

/// The Agent Sandbox API group the Kubernetes driver stores sandboxes in.
pub const SANDBOX_GROUP: &str = "agents.x-k8s.io";
/// The label the driver puts on each sandbox's objects with its name.
pub const SANDBOX_NAME_LABEL: &str = "openshell.ai/sandbox-name";
/// The label the driver puts on each sandbox's objects with its ID.
pub const SANDBOX_ID_LABEL: &str = "openshell.ai/sandbox-id";

/// Add context to a Kubernetes client result.
pub trait KubeResultExt<T> {
    fn kube_context(self, context: impl fmt::Display) -> Result<T>;
}

impl<T> KubeResultExt<T> for kube::Result<T> {
    fn kube_context(self, context: impl fmt::Display) -> Result<T> {
        self.map_err(|error| Error::msg(format!("{context}: {error}")))
    }
}

/// The cluster the gateway runs in, and the release's namespace.
#[derive(Clone)]
pub struct Cluster {
    client: Client,
    namespace: String,
    release: String,
}

impl Cluster {
    /// Connect to the cluster the environment publishes.
    pub async fn from_env() -> Result<Self> {
        let path = testkit::required_env(KUBECONFIG_ENV, "a kubeconfig for the gateway's cluster")?;
        let namespace =
            testkit::required_env(NAMESPACE_ENV, "the namespace of the gateway's Helm release")?;
        let release = testkit::required_env(RELEASE_ENV, "the gateway's Helm release name")?;
        let kubeconfig = Kubeconfig::read_from(&path)
            .map_err(|error| Error::msg(format!("read {KUBECONFIG_ENV} {path}: {error}")))?;
        let config = Config::from_custom_kubeconfig(kubeconfig, &KubeConfigOptions::default())
            .await
            .map_err(|error| Error::msg(format!("load {KUBECONFIG_ENV} {path}: {error}")))?;
        openshell_crypto::tls::ensure_default_provider();
        let client = Client::try_from(config).kube_context("build the Kubernetes client")?;
        Ok(Self {
            client,
            namespace,
            release,
        })
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn release(&self) -> &str {
        &self.release
    }

    /// An API for namespaced objects in the release's namespace.
    pub fn api<K>(&self) -> Api<K>
    where
        K: kube::Resource<Scope = k8s_openapi::NamespaceResourceScope>,
        <K as kube::Resource>::DynamicType: Default,
    {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    /// An API for namespaced objects in another namespace.
    pub fn api_in<K>(&self, namespace: &str) -> Api<K>
    where
        K: kube::Resource<Scope = k8s_openapi::NamespaceResourceScope>,
        <K as kube::Resource>::DynamicType: Default,
    {
        Api::namespaced(self.client.clone(), namespace)
    }

    /// An API for cluster-scoped objects.
    pub fn cluster_api<K>(&self) -> Api<K>
    where
        K: kube::Resource<Scope = k8s_openapi::ClusterResourceScope>,
        <K as kube::Resource>::DynamicType: Default,
    {
        Api::all(self.client.clone())
    }

    /// The Agent Sandbox `Sandbox` resource at the version the cluster
    /// prefers, so tests follow the installed Agent Sandbox release.
    pub async fn sandbox_resource_type(&self) -> Result<ApiResource> {
        let group = kube::discovery::group(&self.client, SANDBOX_GROUP)
            .await
            .kube_context(format!("discover API group {SANDBOX_GROUP}"))?;
        let (resource, _) = group.recommended_kind("Sandbox").ok_or_else(|| {
            Error::msg(format!("API group {SANDBOX_GROUP} serves no Sandbox kind"))
        })?;
        Ok(resource)
    }

    /// The API for Agent Sandbox `Sandbox` objects in `namespace`.
    pub async fn sandbox_api_in(&self, namespace: &str) -> Result<Api<DynamicObject>> {
        let resource = self.sandbox_resource_type().await?;
        Ok(Api::namespaced_with(
            self.client.clone(),
            namespace,
            &resource,
        ))
    }

    /// The one Agent Sandbox `Sandbox` object the driver keeps for the
    /// sandbox named `name` in the release's namespace.
    pub async fn sandbox_object(&self, name: &str) -> Result<DynamicObject> {
        self.sandbox_object_in(&self.namespace, name).await
    }

    /// The one Agent Sandbox `Sandbox` object the driver keeps for the
    /// sandbox named `name` in `namespace`.
    pub async fn sandbox_object_in(&self, namespace: &str, name: &str) -> Result<DynamicObject> {
        let api = self.sandbox_api_in(namespace).await?;
        let list = api
            .list(&ListParams::default().labels(&format!("{SANDBOX_NAME_LABEL}={name}")))
            .await
            .kube_context(format!("list Sandbox objects for {name} in {namespace}"))?;
        match <[DynamicObject; 1]>::try_from(list.items) {
            Ok([object]) => Ok(object),
            Err(items) => Err(Error::msg(format!(
                "expected one Sandbox object for {name} in {namespace}, found {}",
                items.len()
            ))),
        }
    }

    /// Replace a `Sandbox` object with `object`, which must carry the
    /// resource version it was read at.
    pub async fn replace_sandbox_object(&self, object: &DynamicObject) -> Result<DynamicObject> {
        let namespace = object
            .metadata
            .namespace
            .as_deref()
            .unwrap_or(&self.namespace);
        let name = object
            .metadata
            .name
            .as_deref()
            .ok_or_else(|| Error::msg("Sandbox object has no name"))?;
        self.sandbox_api_in(namespace)
            .await?
            .replace(name, &PostParams::default(), object)
            .await
            .kube_context(format!("replace Sandbox object {namespace}/{name}"))
    }
}

/// The sandbox ID the driver labelled `object` with.
pub fn sandbox_id(object: &DynamicObject) -> Result<&str> {
    object
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(SANDBOX_ID_LABEL))
        .map(String::as_str)
        .ok_or_else(|| Error::msg(format!("Sandbox object has no {SANDBOX_ID_LABEL} label")))
}
