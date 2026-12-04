// SPDX-License-Identifier: Apache-2.0

//! The release's workloads: the gateway's replica count, and restarting a
//! Deployment and waiting for its rollout.

use std::time::Duration;

use k8s_openapi::api::apps::v1::{Deployment, StatefulSet};
use kube::Api;
use kube::api::{DynamicObject, Patch, PatchParams};
use testkit::{Error, Result};

use crate::{Cluster, KubeResultExt as _};

/// The number of gateway replicas a high-availability environment runs.
pub const GATEWAY_REPLICAS_ENV: &str = "OPENSHELL_TEST_GATEWAY_REPLICAS";

/// The gateway's replica count, from [`GATEWAY_REPLICAS_ENV`]. Fails unless
/// the environment runs at least two.
pub fn gateway_replicas() -> Result<usize> {
    let value = testkit::required_env(GATEWAY_REPLICAS_ENV, "the gateway's replica count")?;
    let replicas = value
        .parse::<usize>()
        .map_err(|error| Error::msg(format!("{GATEWAY_REPLICAS_ENV}={value:?}: {error}")))?;
    testkit::ensure!(
        replicas >= 2,
        "{GATEWAY_REPLICAS_ENV}={replicas}; a high-availability gateway runs at least two replicas"
    );
    Ok(replicas)
}

/// Bound on a Deployment's rollout, as `kubectl rollout status --timeout=300s`.
pub const ROLLOUT_TIMEOUT: Duration = Duration::from_mins(5);

impl Cluster {
    /// Restart Deployment `name` the way `kubectl rollout restart` does, by
    /// changing its Pod template.
    pub async fn restart_deployment(&self, name: &str) -> Result {
        self.api::<Deployment>()
            .patch(
                name,
                &PatchParams::default(),
                &Patch::Merge(restart_patch()?),
            )
            .await
            .kube_context(format!("restart Deployment {name}"))?;
        Ok(())
    }

    /// Wait until Deployment `name` has rolled out its current template to
    /// every replica, as `kubectl rollout status` does.
    pub async fn wait_for_rollout(&self, name: &str) -> Result {
        let api = self.api::<Deployment>();
        let started = tokio::time::Instant::now();
        loop {
            let deployment = api
                .get(name)
                .await
                .kube_context(format!("get Deployment {name}"))?;
            let want = deployment
                .spec
                .as_ref()
                .and_then(|spec| spec.replicas)
                .unwrap_or(1);
            let status = deployment.status.unwrap_or_default();
            let observed = status.observed_generation >= deployment.metadata.generation;
            let counts = [
                status.replicas.unwrap_or(0),
                status.updated_replicas.unwrap_or(0),
                status.available_replicas.unwrap_or(0),
            ];
            if observed && counts.iter().all(|count| *count == want) {
                return Ok(());
            }
            testkit::ensure!(
                started.elapsed() < ROLLOUT_TIMEOUT,
                "Deployment {name} did not roll out within {ROLLOUT_TIMEOUT:?}: observed={observed} want={want} replicas/updated/available={counts:?}"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// Restart the gateway, a Deployment or a StatefulSet named after the
    /// release, and wait until every replica runs the new template.
    pub async fn restart_gateway(&self) -> Result {
        let name = self.release();
        let deployment = self
            .api::<Deployment>()
            .get_opt(name)
            .await
            .kube_context(format!("get Deployment {name}"))?;
        if deployment.is_some() {
            self.restart_deployment(name).await?;
            return self.wait_for_rollout(name).await;
        }
        let api = self.api::<StatefulSet>();
        api.patch(
            name,
            &PatchParams::default(),
            &Patch::Merge(restart_patch()?),
        )
        .await
        .kube_context(format!("restart StatefulSet {name}"))?;
        let started = tokio::time::Instant::now();
        loop {
            let set = api
                .get(name)
                .await
                .kube_context(format!("get StatefulSet {name}"))?;
            let want = set
                .spec
                .as_ref()
                .and_then(|spec| spec.replicas)
                .unwrap_or(1);
            let status = set.status.unwrap_or_default();
            let observed = status.observed_generation >= set.metadata.generation;
            let revised = status.update_revision.is_some()
                && status.current_revision == status.update_revision;
            let counts = [
                status.replicas,
                status.updated_replicas.unwrap_or(0),
                status.ready_replicas.unwrap_or(0),
            ];
            if observed && revised && counts.iter().all(|count| *count == want) {
                return Ok(());
            }
            testkit::ensure!(
                started.elapsed() < ROLLOUT_TIMEOUT,
                "StatefulSet {name} did not roll out within {ROLLOUT_TIMEOUT:?}: observed={observed} revised={revised} want={want} replicas/updated/ready={counts:?}"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// The API for Agent Sandbox `Sandbox` objects in every namespace.
    pub fn sandbox_api_all(&self) -> Api<DynamicObject> {
        Api::all_with(self.client().clone(), &self.sandbox_resource)
    }
}

/// The template change `kubectl rollout restart` makes.
fn restart_patch() -> Result<serde_json::Value> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| Error::msg(error.to_string()))?
        .as_millis();
    Ok(serde_json::json!({
        "spec": { "template": { "metadata": { "annotations": {
            "openshell.ai/test-restarted-at": now.to_string()
        } } } }
    }))
}
