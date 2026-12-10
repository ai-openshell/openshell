// SPDX-License-Identifier: Apache-2.0

//! Gateway-owned sandbox placement persistence contract.
//!
//! Compute drivers that schedule sandboxes onto host nodes (such as
//! `openshell-sandboxd-scheduler`) need durable placement records and encrypted
//! launch material without direct access to the gateway database. The gateway
//! implements [`SandboxPlacementStore`] on top of its persistence backend and
//! hands it to the driver through `ComputeDriverBuildContext`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use thiserror::Error;

/// Lifecycle phase of a durable sandbox placement record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementPhase {
    Placing,
    Launching,
    Running,
    Stopping,
    Stopped,
    Deleting,
    Failed,
}

impl PlacementPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Placing => "placing",
            Self::Launching => "launching",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Deleting => "deleting",
            Self::Failed => "failed",
        }
    }
}

/// Durable non-secret placement metadata for one sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPlacement {
    pub sandbox_id: String,
    pub name: String,
    pub workspace: String,
    /// Sanitized `DriverSandbox` protobuf encoding (no secret material).
    pub spec: Vec<u8>,
    pub phase: PlacementPhase,
    pub node: Option<String>,
    pub generation: Option<String>,
    pub reservation_id: Option<String>,
    pub instance_id: Option<String>,
    pub route: Option<String>,
    pub fence_evidence: Option<Vec<u8>>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub identity_source: Option<String>,
    pub image_digest: Option<String>,
    pub message: String,
    pub updated_at_ms: i64,
    /// Optimistic concurrency control version owned by the gateway store.
    /// `0` means the record has not been persisted yet.
    pub resource_version: u64,
}

/// Separate secret launch-material record used for shared-supervisor recovery.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredLaunchMaterial {
    pub sandbox_id: String,
    pub workspace: String,
    pub generation: String,
    pub route: String,
    pub launch_material: Vec<u8>,
}

impl std::fmt::Debug for StoredLaunchMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredLaunchMaterial")
            .field("sandbox_id", &self.sandbox_id)
            .field("workspace", &self.workspace)
            .field("generation", &self.generation)
            .field("route", &self.route)
            .field("launch_material_len", &self.launch_material.len())
            .finish()
    }
}

/// Errors returned by a [`SandboxPlacementStore`].
#[derive(Debug, Error)]
pub enum PlacementStoreError {
    /// Optimistic concurrency check failed because another replica updated the
    /// placement record first.
    #[error("sandbox placement version conflict")]
    Conflict,

    /// Underlying persistence failure.
    #[error("sandbox placement store error: {0}")]
    Backend(String),
}

/// Typed persistence contract for node-scheduled sandbox placements.
#[async_trait]
pub trait SandboxPlacementStore: Send + Sync {
    /// Fetch a placement record by sandbox ID.
    async fn get(&self, sandbox_id: &str) -> Result<Option<SandboxPlacement>, PlacementStoreError>;

    /// List all placement records across all workspaces.
    ///
    /// Never loads secret launch material.
    async fn list(&self) -> Result<Vec<SandboxPlacement>, PlacementStoreError>;

    /// Unconditionally upsert a placement record, returning its new resource
    /// version. Used by gateway lifecycle RPCs that already hold the
    /// per-sandbox mutation lock.
    async fn put(&self, record: &SandboxPlacement) -> Result<u64, PlacementStoreError>;

    /// Update an existing placement record only if its stored
    /// `resource_version` matches `expected_version`. Used by background
    /// reconcilers across HA replicas without nested DB advisory locks.
    async fn put_if_version(
        &self,
        record: &SandboxPlacement,
        expected_version: u64,
    ) -> Result<u64, PlacementStoreError>;

    /// Persist secret shared-supervisor launch material in its dedicated row.
    async fn put_launch_material(
        &self,
        material: &StoredLaunchMaterial,
    ) -> Result<(), PlacementStoreError>;

    /// Fetch secret shared-supervisor launch material for recovery.
    async fn get_launch_material(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<StoredLaunchMaterial>, PlacementStoreError>;

    /// Remove stored launch material for a sandbox.
    async fn delete_launch_material(&self, sandbox_id: &str) -> Result<(), PlacementStoreError>;

    /// Remove both the placement record and any associated launch material.
    async fn remove(&self, sandbox_id: &str) -> Result<(), PlacementStoreError>;
}

/// In-memory [`SandboxPlacementStore`] for unit tests and ephemeral contexts.
#[derive(Debug, Default)]
pub struct InMemorySandboxPlacementStore {
    inner: Mutex<InMemoryState>,
}

#[derive(Debug, Default)]
struct InMemoryState {
    placements: BTreeMap<String, SandboxPlacement>,
    launch_material: BTreeMap<String, StoredLaunchMaterial>,
}

impl InMemorySandboxPlacementStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl SandboxPlacementStore for InMemorySandboxPlacementStore {
    async fn get(&self, sandbox_id: &str) -> Result<Option<SandboxPlacement>, PlacementStoreError> {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(state.placements.get(sandbox_id).cloned())
    }

    async fn list(&self) -> Result<Vec<SandboxPlacement>, PlacementStoreError> {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(state.placements.values().cloned().collect())
    }

    async fn put(&self, record: &SandboxPlacement) -> Result<u64, PlacementStoreError> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next_version = state
            .placements
            .get(&record.sandbox_id)
            .map_or(1, |existing| existing.resource_version.saturating_add(1));
        let mut stored = record.clone();
        stored.resource_version = next_version;
        state.placements.insert(record.sandbox_id.clone(), stored);
        Ok(next_version)
    }

    async fn put_if_version(
        &self,
        record: &SandboxPlacement,
        expected_version: u64,
    ) -> Result<u64, PlacementStoreError> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(existing) = state.placements.get(&record.sandbox_id) else {
            return Err(PlacementStoreError::Conflict);
        };
        if existing.resource_version != expected_version {
            return Err(PlacementStoreError::Conflict);
        }
        let next_version = existing.resource_version.saturating_add(1);
        let mut stored = record.clone();
        stored.resource_version = next_version;
        state.placements.insert(record.sandbox_id.clone(), stored);
        Ok(next_version)
    }

    async fn put_launch_material(
        &self,
        material: &StoredLaunchMaterial,
    ) -> Result<(), PlacementStoreError> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .launch_material
            .insert(material.sandbox_id.clone(), material.clone());
        Ok(())
    }

    async fn get_launch_material(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<StoredLaunchMaterial>, PlacementStoreError> {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(state.launch_material.get(sandbox_id).cloned())
    }

    async fn delete_launch_material(&self, sandbox_id: &str) -> Result<(), PlacementStoreError> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.launch_material.remove(sandbox_id);
        Ok(())
    }

    async fn remove(&self, sandbox_id: &str) -> Result<(), PlacementStoreError> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.placements.remove(sandbox_id);
        state.launch_material.remove(sandbox_id);
        Ok(())
    }
}
