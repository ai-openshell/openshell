// SPDX-License-Identifier: Apache-2.0

//! Gateway-owned persistence for node-scheduled sandbox placements.
//!
//! Stores non-secret placement metadata (`sandbox_placement`) and secret
//! shared-supervisor launch material (`sandbox_launch_material`) as separate
//! rows in the gateway `objects` table, so frequent status listings never load
//! secret launch material and background reconcilers can update records with
//! optimistic concurrency (`WriteCondition::MatchResourceVersion`).

use std::sync::Arc;

use async_trait::async_trait;
use openshell_core::sandbox_placement::{
    PlacementPhase, PlacementStoreError, SandboxPlacement, SandboxPlacementStore,
    StoredLaunchMaterial,
};
use prost::Message;

use super::{ObjectCursor, PersistenceError, Store, WriteCondition};
use crate::storage_proto::{
    StoredPlacementPhase, StoredSandboxLaunchMaterial, StoredSandboxPlacement,
};

const PLACEMENT_OBJECT_TYPE: &str = "sandbox_placement";
const PLACEMENT_ID_PREFIX: &str = "sandbox-placement:";
const LAUNCH_MATERIAL_OBJECT_TYPE: &str = "sandbox_launch_material";
const LAUNCH_MATERIAL_ID_PREFIX: &str = "sandbox-launch-material:";
const PLACEMENT_PAGE_SIZE: u32 = 256;

fn placement_object_id(sandbox_id: &str) -> String {
    format!("{PLACEMENT_ID_PREFIX}{sandbox_id}")
}

fn launch_material_object_id(sandbox_id: &str) -> String {
    format!("{LAUNCH_MATERIAL_ID_PREFIX}{sandbox_id}")
}

/// [`SandboxPlacementStore`] backed by the gateway's [`Store`] (`SQLite` or
/// `PostgreSQL`).
#[derive(Debug, Clone)]
pub struct GatewaySandboxPlacementStore {
    store: Arc<Store>,
}

impl GatewaySandboxPlacementStore {
    pub const fn new(store: Arc<Store>) -> Self {
        Self { store }
    }
}

fn phase_to_proto(phase: PlacementPhase) -> i32 {
    match phase {
        PlacementPhase::Placing => StoredPlacementPhase::Placing as i32,
        PlacementPhase::Launching => StoredPlacementPhase::Launching as i32,
        PlacementPhase::Running => StoredPlacementPhase::Running as i32,
        PlacementPhase::Stopping => StoredPlacementPhase::Stopping as i32,
        PlacementPhase::Stopped => StoredPlacementPhase::Stopped as i32,
        PlacementPhase::Deleting => StoredPlacementPhase::Deleting as i32,
        PlacementPhase::Failed => StoredPlacementPhase::Failed as i32,
    }
}

fn phase_from_proto(phase: i32) -> PlacementPhase {
    match StoredPlacementPhase::try_from(phase).unwrap_or(StoredPlacementPhase::Unspecified) {
        StoredPlacementPhase::Placing => PlacementPhase::Placing,
        StoredPlacementPhase::Launching => PlacementPhase::Launching,
        StoredPlacementPhase::Running => PlacementPhase::Running,
        StoredPlacementPhase::Stopping => PlacementPhase::Stopping,
        StoredPlacementPhase::Stopped => PlacementPhase::Stopped,
        StoredPlacementPhase::Deleting => PlacementPhase::Deleting,
        StoredPlacementPhase::Failed | StoredPlacementPhase::Unspecified => PlacementPhase::Failed,
    }
}

fn encode_placement(record: &SandboxPlacement) -> Vec<u8> {
    let proto = StoredSandboxPlacement {
        sandbox_id: record.sandbox_id.clone(),
        name: record.name.clone(),
        workspace: record.workspace.clone(),
        spec: record.spec.clone(),
        phase: phase_to_proto(record.phase),
        node: record.node.clone(),
        generation: record.generation.clone(),
        reservation_id: record.reservation_id.clone(),
        instance_id: record.instance_id.clone(),
        route: record.route.clone(),
        fence_evidence: record.fence_evidence.clone(),
        uid: record.uid,
        gid: record.gid,
        identity_source: record.identity_source.clone(),
        image_digest: record.image_digest.clone(),
        message: record.message.clone(),
        updated_at_ms: record.updated_at_ms,
    };
    proto.encode_to_vec()
}

fn decode_placement(
    payload: &[u8],
    resource_version: u64,
) -> Result<SandboxPlacement, PlacementStoreError> {
    let proto = StoredSandboxPlacement::decode(payload)
        .map_err(|error| PlacementStoreError::Backend(format!("decode placement: {error}")))?;
    Ok(SandboxPlacement {
        sandbox_id: proto.sandbox_id,
        name: proto.name,
        workspace: proto.workspace,
        spec: proto.spec,
        phase: phase_from_proto(proto.phase),
        node: proto.node,
        generation: proto.generation,
        reservation_id: proto.reservation_id,
        instance_id: proto.instance_id,
        route: proto.route,
        fence_evidence: proto.fence_evidence,
        uid: proto.uid,
        gid: proto.gid,
        identity_source: proto.identity_source,
        image_digest: proto.image_digest,
        message: proto.message,
        updated_at_ms: proto.updated_at_ms,
        resource_version,
    })
}

fn map_error(error: PersistenceError) -> PlacementStoreError {
    match error {
        PersistenceError::Conflict { .. } => PlacementStoreError::Conflict,
        other => PlacementStoreError::Backend(other.to_string()),
    }
}

#[async_trait]
impl SandboxPlacementStore for GatewaySandboxPlacementStore {
    async fn get(&self, sandbox_id: &str) -> Result<Option<SandboxPlacement>, PlacementStoreError> {
        let object_id = placement_object_id(sandbox_id);
        let record = self
            .store
            .get(PLACEMENT_OBJECT_TYPE, &object_id)
            .await
            .map_err(map_error)?;
        record
            .map(|row| decode_placement(&row.payload, row.resource_version))
            .transpose()
    }

    async fn list(&self) -> Result<Vec<SandboxPlacement>, PlacementStoreError> {
        let mut results = Vec::new();
        let mut cursor: Option<ObjectCursor> = None;
        loop {
            let page = self
                .store
                .list_by_type_after(PLACEMENT_OBJECT_TYPE, cursor.as_ref(), PLACEMENT_PAGE_SIZE)
                .await
                .map_err(map_error)?;
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(ObjectCursor::from);
            let done = page.len() < PLACEMENT_PAGE_SIZE as usize;
            for row in page {
                results.push(decode_placement(&row.payload, row.resource_version)?);
            }
            if done {
                break;
            }
        }
        Ok(results)
    }

    async fn put(&self, record: &SandboxPlacement) -> Result<u64, PlacementStoreError> {
        let payload = encode_placement(record);
        let object_id = placement_object_id(&record.sandbox_id);
        let write = self
            .store
            .put_if(
                PLACEMENT_OBJECT_TYPE,
                &object_id,
                &object_id,
                &record.workspace,
                &payload,
                None,
                WriteCondition::Unconditional,
            )
            .await
            .map_err(map_error)?;
        Ok(write.resource_version)
    }

    async fn put_if_version(
        &self,
        record: &SandboxPlacement,
        expected_version: u64,
    ) -> Result<u64, PlacementStoreError> {
        let payload = encode_placement(record);
        let object_id = placement_object_id(&record.sandbox_id);
        let write = self
            .store
            .put_if(
                PLACEMENT_OBJECT_TYPE,
                &object_id,
                &object_id,
                &record.workspace,
                &payload,
                None,
                WriteCondition::MatchResourceVersion(expected_version),
            )
            .await
            .map_err(map_error)?;
        Ok(write.resource_version)
    }

    async fn put_launch_material(
        &self,
        material: &StoredLaunchMaterial,
    ) -> Result<(), PlacementStoreError> {
        let proto = StoredSandboxLaunchMaterial {
            sandbox_id: material.sandbox_id.clone(),
            workspace: material.workspace.clone(),
            generation: material.generation.clone(),
            route: material.route.clone(),
            launch_material: material.launch_material.clone(),
        };
        let payload = proto.encode_to_vec();
        let object_id = launch_material_object_id(&material.sandbox_id);
        self.store
            .put_if(
                LAUNCH_MATERIAL_OBJECT_TYPE,
                &object_id,
                &object_id,
                &material.workspace,
                &payload,
                None,
                WriteCondition::Unconditional,
            )
            .await
            .map_err(map_error)?;
        Ok(())
    }

    async fn get_launch_material(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<StoredLaunchMaterial>, PlacementStoreError> {
        let object_id = launch_material_object_id(sandbox_id);
        let record = self
            .store
            .get(LAUNCH_MATERIAL_OBJECT_TYPE, &object_id)
            .await
            .map_err(map_error)?;
        record
            .map(|row| {
                let proto = StoredSandboxLaunchMaterial::decode(row.payload.as_slice()).map_err(
                    |error| {
                        PlacementStoreError::Backend(format!("decode launch material: {error}"))
                    },
                )?;
                Ok(StoredLaunchMaterial {
                    sandbox_id: proto.sandbox_id,
                    workspace: proto.workspace,
                    generation: proto.generation,
                    route: proto.route,
                    launch_material: proto.launch_material,
                })
            })
            .transpose()
    }

    async fn delete_launch_material(&self, sandbox_id: &str) -> Result<(), PlacementStoreError> {
        let object_id = launch_material_object_id(sandbox_id);
        self.store
            .delete(LAUNCH_MATERIAL_OBJECT_TYPE, &object_id)
            .await
            .map_err(map_error)?;
        Ok(())
    }

    async fn remove(&self, sandbox_id: &str) -> Result<(), PlacementStoreError> {
        let material_id = launch_material_object_id(sandbox_id);
        let placement_id = placement_object_id(sandbox_id);
        self.store
            .delete(LAUNCH_MATERIAL_OBJECT_TYPE, &material_id)
            .await
            .map_err(map_error)?;
        self.store
            .delete(PLACEMENT_OBJECT_TYPE, &placement_id)
            .await
            .map_err(map_error)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::SqliteStore;

    async fn test_store() -> GatewaySandboxPlacementStore {
        let sqlite = SqliteStore::connect("sqlite::memory:", Some(1))
            .await
            .expect("in-memory sqlite");
        sqlite.migrate().await.expect("migrate sqlite");
        GatewaySandboxPlacementStore::new(Arc::new(Store::Sqlite(sqlite)))
    }

    fn sample_placement(id: &str) -> SandboxPlacement {
        SandboxPlacement {
            sandbox_id: id.into(),
            name: format!("sb-{id}"),
            workspace: "default".into(),
            spec: b"spec-bytes".to_vec(),
            phase: PlacementPhase::Running,
            node: Some("node-a".into()),
            generation: Some("gen-1".into()),
            reservation_id: Some("res-1".into()),
            instance_id: Some("inst-1".into()),
            route: Some("route-1".into()),
            fence_evidence: Some(b"evidence".to_vec()),
            uid: Some(1000),
            gid: Some(1000),
            identity_source: Some("image".into()),
            image_digest: Some("sha256:abc".into()),
            message: String::new(),
            updated_at_ms: 1_700_000_000_000,
            resource_version: 0,
        }
    }

    #[tokio::test]
    async fn placement_roundtrip_cas_and_separate_launch_material() {
        let store = test_store().await;
        let rec = sample_placement("sb-1");

        let v1 = store.put(&rec).await.expect("put");
        assert!(v1 >= 1);

        let loaded = store.get("sb-1").await.expect("get").expect("present");
        assert_eq!(loaded.resource_version, v1);
        assert_eq!(loaded.node.as_deref(), Some("node-a"));
        assert_eq!(loaded.phase, PlacementPhase::Running);

        // CAS with stale version conflicts.
        let mut updated = loaded.clone();
        updated.phase = PlacementPhase::Stopped;
        let err = store
            .put_if_version(&updated, v1 + 99)
            .await
            .expect_err("stale version must conflict");
        assert!(matches!(err, PlacementStoreError::Conflict));

        // CAS with matching version succeeds.
        let v2 = store
            .put_if_version(&updated, v1)
            .await
            .expect("matching version succeeds");
        assert!(v2 > v1);

        // Launch material is stored separately and removed by `remove`.
        let material = StoredLaunchMaterial {
            sandbox_id: "sb-1".into(),
            workspace: "default".into(),
            generation: "gen-1".into(),
            route: "route-1".into(),
            launch_material: b"secret-launch-material".to_vec(),
        };
        store
            .put_launch_material(&material)
            .await
            .expect("put launch material");
        let got_material = store
            .get_launch_material("sb-1")
            .await
            .expect("get launch material")
            .expect("present");
        assert_eq!(got_material, material);

        let listed = store.list().await.expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].phase, PlacementPhase::Stopped);

        store.remove("sb-1").await.expect("remove");
        assert!(store.get("sb-1").await.expect("get after remove").is_none());
        assert!(
            store
                .get_launch_material("sb-1")
                .await
                .expect("material after remove")
                .is_none()
        );
    }
}
