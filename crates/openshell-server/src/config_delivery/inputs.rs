// SPDX-License-Identifier: Apache-2.0

//! Header-only inventory of the inputs used by a successful configuration build.

use std::collections::BTreeMap;

use openshell_core::proto::{
    ObjectMeta, PolicySource, Sandbox, SandboxConfigSnapshot, SandboxSpec,
};
use tonic::Status;

use super::SandboxConfigInputs;
use super::session::ConfigFingerprint;
use crate::ServerState;
use crate::persistence::object_view::{ConfigInputInventoryParams, ObjectVersion};
use crate::persistence::{ObjectId, ObjectName, ObjectWorkspace, PersistenceError};
use crate::provider_profile_sources::{CachedProfileVersion, EffectiveProviderProfileCatalog};

// A bounded optimization: larger inventories use the existing full build path.
const MAX_INPUT_HEADER_BYTES: usize = 1024 * 1024;

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InputVersions {
    objects: BTreeMap<String, ObjectVersion>,
    profiles: BTreeMap<String, CachedProfileVersion>,
}

impl InputVersions {
    pub(super) async fn capture(
        state: &ServerState,
        sandbox: &Sandbox,
    ) -> Result<Option<Self>, Status> {
        if sandbox.parent.is_some() {
            // A parent can revoke a provider without changing the child's record.
            return Ok(None);
        }
        let Some(profiles) = state.provider_profile_sources.cached_versions() else {
            return Ok(None);
        };
        let params = ConfigInputInventoryParams {
            sandbox_id: sandbox.object_id(),
            workspace: sandbox.object_workspace(),
            sandbox_name: sandbox.object_name(),
            global_policy_scope: "__global__",
            providers: sandbox
                .spec
                .as_ref()
                .map_or(&[], |spec| spec.providers.as_slice()),
            include_service_endpoints: state.config.supervisor_app_listener.enabled,
            max_bytes: MAX_INPUT_HEADER_BYTES,
        };
        let versions = match state.store.config_input_versions(&params).await {
            Ok(versions) => versions,
            Err(PersistenceError::ViewCapacity) => return Ok(None),
            Err(error) => {
                return Err(Status::internal(format!(
                    "fetch config input versions failed: {error}"
                )));
            }
        };
        let objects = versions
            .into_iter()
            .map(|mut version| {
                // Policy contents are immutable; status updates do not change configuration.
                if version.object_type == "sandbox_policy" {
                    version.resource_version = 0;
                    version.updated_at_ms = 0;
                    version.payload_bytes = 0;
                }
                (version.id.clone(), version)
            })
            .collect();
        Ok(Some(Self { objects, profiles }))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum InventoryCheck {
    Unchanged,
    Changed,
    Unavailable,
}

#[derive(Clone, Debug)]
pub struct BuildInputs {
    versions: InputVersions,
    sandbox_spec: Option<SandboxSpec>,
    sandbox_name: String,
    sandbox_workspace: String,
    admission_instance_id: String,
    sandbox_id: String,
    pub(super) fingerprint: ConfigFingerprint,
}

fn admission_instance_id(sandbox: &Sandbox) -> &str {
    sandbox
        .status
        .as_ref()
        .and_then(|status| status.configuration_admission.as_ref())
        .map_or("", |admission| admission.instance_id.as_str())
}

impl BuildInputs {
    pub(super) fn new(
        versions: Option<InputVersions>,
        inputs: &SandboxConfigInputs,
        config: &SandboxConfigSnapshot,
    ) -> Option<Self> {
        let versions = versions?;
        for entry in inputs.provider_versions() {
            let (kind, id, version) = entry?;
            let object = versions.objects.get(id)?;
            if object.object_type != kind || object.resource_version != version {
                return None;
            }
        }
        Self::from_versions(versions, inputs.sandbox(), inputs.catalog(), config)
    }

    fn from_versions(
        mut versions: InputVersions,
        sandbox: &Sandbox,
        catalog: &EffectiveProviderProfileCatalog,
        config: &SandboxConfigSnapshot,
    ) -> Option<Self> {
        if versions.objects.get(sandbox.object_id())?.resource_version
            != sandbox.metadata.as_ref()?.resource_version
        {
            return None;
        }
        // The global revision read is best effort. Never pin a failed read at zero.
        if config.policy_source() == PolicySource::Global && config.global_policy_version == 0 {
            return None;
        }
        for route in &config.service_routes {
            let endpoint = versions.objects.get(&route.endpoint_id)?;
            if endpoint.object_type != "service_endpoint"
                || endpoint.resource_version != route.resource_version
            {
                return None;
            }
        }
        let catalog_profiles = catalog.cached_versions();
        if !versions.profiles.keys().eq(catalog_profiles.keys()) {
            return None;
        }
        // Bind saved profile markers to the exact cached snapshots used by the
        // build so mid-build refreshes and rollbacks (A -> B -> A) cannot pair
        // stale markers with a different built policy.
        versions.profiles = catalog_profiles.clone();
        Some(Self {
            versions,
            sandbox_spec: sandbox.spec.clone(),
            sandbox_name: sandbox.object_name().to_string(),
            sandbox_workspace: sandbox.object_workspace().to_string(),
            admission_instance_id: admission_instance_id(sandbox).to_string(),
            sandbox_id: sandbox.object_id().to_string(),
            fingerprint: ConfigFingerprint::of(config),
        })
    }

    pub(super) async fn unchanged(
        &mut self,
        state: &ServerState,
    ) -> Result<InventoryCheck, Status> {
        let sandbox = Sandbox {
            metadata: Some(ObjectMeta {
                id: self.sandbox_id.clone(),
                name: self.sandbox_name.clone(),
                workspace: self.sandbox_workspace.clone(),
                ..Default::default()
            }),
            spec: self.sandbox_spec.clone(),
            ..Default::default()
        };
        let Some(mut current) = InputVersions::capture(state, &sandbox).await? else {
            return Ok(InventoryCheck::Unavailable);
        };
        if current == self.versions {
            return Ok(InventoryCheck::Unchanged);
        }
        let Some(old_sandbox) = self.versions.objects.get(&self.sandbox_id) else {
            return Ok(InventoryCheck::Changed);
        };
        let Some(new_sandbox) = current
            .objects
            .insert(self.sandbox_id.clone(), old_sandbox.clone())
        else {
            return Ok(InventoryCheck::Changed);
        };
        // Only read a payload when the sandbox header is the sole difference.
        if current != self.versions {
            return Ok(InventoryCheck::Changed);
        }
        let Some(sandbox) = state
            .store
            .get_message::<Sandbox>(&self.sandbox_id)
            .await
            .map_err(|error| Status::internal(format!("fetch sandbox failed: {error}")))?
        else {
            return Ok(InventoryCheck::Changed);
        };
        if sandbox.parent.is_some() {
            return Ok(InventoryCheck::Unavailable);
        }
        if sandbox.metadata.as_ref().map(|meta| meta.resource_version)
            != Some(new_sandbox.resource_version)
            || sandbox.spec != self.sandbox_spec
            || sandbox.object_name() != self.sandbox_name
            || sandbox.object_workspace() != self.sandbox_workspace
            || admission_instance_id(&sandbox) != self.admission_instance_id
        {
            return Ok(InventoryCheck::Changed);
        }
        self.versions
            .objects
            .insert(self.sandbox_id.clone(), new_sandbox);
        Ok(InventoryCheck::Unchanged)
    }
}
