// SPDX-License-Identifier: Apache-2.0

//! Single-host upgrades. Check the old store before `SQLx` runs any migrations.

use super::sqlite::SQLITE_MIGRATOR;
use super::{PersistenceError, PersistenceResult, SqliteStore, current_time_ms, map_db_error};
use futures::TryStreamExt;
use openshell_core::proto::{Sandbox, SandboxPhase};
use prost::Message;
use sqlx::Connection;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use std::path::Path;

// A private object avoids a new schema migration just to track gateway restarts.
const MARKER: &str = "local_gateway_runtime";

impl SqliteStore {
    pub(super) async fn migrate_local_gateway(
        &self,
        driver: &str,
        version: &str,
    ) -> PersistenceResult<()> {
        let runtime = format!("{driver}/{version}");
        let changed = {
            let mut conn = self.pool.acquire().await.map_err(|e| map_db_error(&e))?;
            let initialized: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='objects')",
            )
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| map_db_error(&e))?;
            if initialized {
                let previous: Option<(String, Vec<u8>)> =
                    sqlx::query_as("SELECT object_type, payload FROM objects WHERE id = ?1")
                        .bind(MARKER)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| map_db_error(&e))?;
                match previous {
                    Some((kind, _)) if kind != MARKER => {
                        return Err(PersistenceError::Config(
                            "gateway version record conflicts with an existing object".into(),
                        ));
                    }
                    Some((_, value)) if value == runtime.as_bytes() => false,
                    _ => {
                        // Older gateways have no marker. They may still have live containers.
                        require_inactive_sandboxes(&mut conn).await?;
                        true
                    }
                }
            } else {
                true
            }
        };
        self.migrate().await?;
        if changed {
            sqlx::query(
                "INSERT INTO objects (id, object_type, payload, created_at_ms, updated_at_ms)
                 VALUES (?1, ?1, ?2, ?3, ?3)
                 ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,
                   updated_at_ms=excluded.updated_at_ms, resource_version=resource_version+1
                 WHERE object_type=excluded.object_type",
            )
            .bind(MARKER)
            .bind(runtime.as_bytes())
            .bind(current_time_ms())
            .execute(&self.pool)
            .await
            .map_err(|e| map_db_error(&e))?;
        }
        Ok(())
    }
}

async fn require_inactive_sandboxes(conn: &mut SqliteConnection) -> PersistenceResult<()> {
    let mut rows = sqlx::query_as::<_, (String, Vec<u8>)>(
        "SELECT id, payload FROM objects WHERE object_type = 'sandbox'",
    )
    .fetch(conn);
    while let Some((id, payload)) = rows.try_next().await.map_err(|e| map_db_error(&e))? {
        let payload = super::migrate_legacy_time_fields("sandbox", &payload)
            .map_err(|_| PersistenceError::Decode(format!("cannot verify sandbox {id}")))?;
        let sandbox = Sandbox::decode(payload.as_slice())
            .map_err(|_| PersistenceError::Decode(format!("cannot verify sandbox {id}")))?;
        let phase = sandbox
            .status
            .map(|status| status.phase())
            .unwrap_or_default();
        if !matches!(phase, SandboxPhase::Stopped | SandboxPhase::Completed) {
            let meta = sandbox.metadata.unwrap_or_default();
            let workspace = if meta.workspace.is_empty() {
                "default"
            } else {
                &meta.workspace
            };
            let name = if meta.name.is_empty() {
                &id
            } else {
                &meta.name
            };
            return Err(PersistenceError::Config(format!(
                "refusing a gateway runtime change: sandbox {workspace}/{name} ({id}) is {phase:?}. Use the previous gateway to stop all Docker or Podman sandboxes before switching the gateway, supervisor and sandbox runtime together"
            )));
        }
    }
    Ok(())
}

fn migrations_through(last: i64) -> Migrator {
    Migrator::with_migrations(
        SQLITE_MIGRATOR
            .iter()
            .filter(|m| m.version <= last)
            .cloned()
            .collect(),
    )
}

// SQLx checksums describe the files that ran, not the schema left on disk.
// Reject missing history at the tail and indexes replaced under the same name.
async fn verify_schema(conn: &mut SqliteConnection, version: i64) -> PersistenceResult<()> {
    async fn schema(conn: &mut SqliteConnection) -> PersistenceResult<Vec<String>> {
        sqlx::query_scalar(
            "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL
             AND name NOT GLOB 'sqlite_*' AND name != '_sqlx_migrations' ORDER BY type, name",
        )
        .fetch_all(conn)
        .await
        .map_err(|e| map_db_error(&e))
    }

    let mut reference = SqliteConnection::connect("sqlite::memory:")
        .await
        .map_err(|e| map_db_error(&e))?;
    migrations_through(version)
        .run(&mut reference)
        .await
        .map_err(|e| super::map_migrate_error(&e))?;
    if schema(conn).await? != schema(&mut reference).await? {
        return Err(PersistenceError::Migration(format!(
            "SQLite schema does not match migration {version}"
        )));
    }
    Ok(())
}

/// Only undo complete, lossless migrations. Never start the normal store:
/// even connecting it would upgrade the database we are trying to roll back.
pub async fn downgrade(database: &Path, target: i64) -> PersistenceResult<()> {
    if !database.is_file() {
        return Err(PersistenceError::Config(
            "expected an existing SQLite database copy".into(),
        ));
    }
    let mut conn = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(database)
            .create_if_missing(false),
    )
    .await
    .map_err(|e| map_db_error(&e))?;
    let mut tx = conn
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| map_db_error(&e))?;
    let history = sqlx::query_as::<_, (i64, bool, Vec<u8>)>(
        "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| map_db_error(&e))?;
    let mut known = SQLITE_MIGRATOR.iter();
    for (version, success, checksum) in &history {
        if !success
            || known
                .next()
                .is_none_or(|m| m.version != *version || m.checksum != *checksum)
        {
            return Err(PersistenceError::Migration(format!(
                "incomplete or unrecognized migration history at {version}"
            )));
        }
    }
    let current = history.last().map_or(0, |(version, ..)| *version);
    // 0.1.15 uses schema 13 but does not write our version marker. Clear it
    // even on a same-schema rollback so the next upgrade checks live workloads.
    if !matches!((current, target), (9 | 10, 8) | (10, 9) | (13, 11 | 13)) {
        return Err(PersistenceError::Migration(format!(
            "cannot downgrade SQLite from {current} to {target}: only migrations 9 and 10 or migration 13 can be undone"
        )));
    }
    verify_schema(&mut tx, current).await?;
    require_inactive_sandboxes(&mut tx).await?;
    for (version, ..) in history.iter().rev().take_while(|(v, ..)| *v > target) {
        let undo = match version {
            13 => {
                let has_events: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sandbox_provisioning_events)")
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|e| map_db_error(&e))?;
                if has_events {
                    return Err(PersistenceError::Migration(
                        "cannot undo migration 13 without losing provisioning events".into(),
                    ));
                }
                "DROP TABLE sandbox_provisioning_events;"
            }
            10 => {
                "DROP INDEX mutation_admission_bucket_completed_idx;
                   DROP INDEX mutation_admission_completed_idx;"
            }
            9 => "DROP INDEX sandbox_pending_updates_idx;",
            _ => {
                return Err(PersistenceError::Migration(format!(
                    "cannot undo migration {version}"
                )));
            }
        };
        sqlx::raw_sql(undo)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_error(&e))?;
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version=?1")
            .bind(version)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_error(&e))?;
    }
    sqlx::query("DELETE FROM objects WHERE object_type=?1 AND id=?1")
        .bind(MARKER)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_error(&e))?;
    tx.commit().await.map_err(|e| map_db_error(&e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::SandboxStatus;

    async fn database(path: &Path, version: i64) -> SqliteStore {
        let store = SqliteStore::connect(&format!("sqlite://{}", path.display()), None)
            .await
            .unwrap();
        migrations_through(version).run(&store.pool).await.unwrap();
        store
    }

    async fn save(store: &SqliteStore, phase: SandboxPhase) {
        let mut sandbox = Sandbox {
            status: Some(SandboxStatus {
                phase: phase as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        let meta = sandbox.metadata.get_or_insert_default();
        meta.name = "worker".into();
        meta.workspace = "research".into();
        sqlx::query(
            "INSERT OR REPLACE INTO objects
            (id, object_type, payload, created_at_ms, updated_at_ms)
            VALUES ('live-workload', 'sandbox', ?, 1, 1)",
        )
        .bind(sandbox.encode_to_vec())
        .execute(&store.pool)
        .await
        .unwrap();
    }

    async fn latest(store: &SqliteStore) -> i64 {
        sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations")
            .fetch_one(&store.pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn gateway_checks_both_local_drivers_before_migrations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.db");
        let url = format!("sqlite://{}", path.display());
        let store = database(&path, 8).await;
        save(&store, SandboxPhase::Ready).await;
        for driver in ["docker", "podman"] {
            let result = crate::connect_store(
                &crate::Config::new(None),
                &url,
                driver,
                &mut crate::HealthListener::new(None),
                std::pin::pin!(std::future::pending()),
            )
            .await;
            let Err(err) = result else {
                panic!("expected {driver} to refuse the upgrade")
            };
            assert!(
                err.to_string()
                    .contains("research/worker (live-workload) is Ready")
            );
            assert_eq!(latest(&store).await, 8);
        }
        store
            .execute_for_test("UPDATE objects SET payload=X'FF' WHERE id='live-workload'")
            .await;
        let err = store
            .migrate_local_gateway("docker", "0.1.11")
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot verify sandbox live-workload")
        );
        assert_eq!(latest(&store).await, 8);
    }

    #[tokio::test]
    async fn refuses_before_migration_then_allows_a_clean_upgrade_and_restart() {
        let store = SqliteStore::connect("sqlite::memory:", None).await.unwrap();
        migrations_through(8).run(&store.pool).await.unwrap();
        save(&store, SandboxPhase::Suspended).await;
        let err = store
            .migrate_local_gateway("podman", "0.1.11")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Suspended"));
        assert_eq!(latest(&store).await, 8);
        save(&store, SandboxPhase::Stopped).await;
        store
            .migrate_local_gateway("podman", "0.1.11")
            .await
            .unwrap();
        save(&store, SandboxPhase::Ready).await;
        store
            .migrate_local_gateway("podman", "0.1.11")
            .await
            .unwrap();
        assert!(
            store
                .migrate_local_gateway("docker", "0.1.11")
                .await
                .is_err()
        );
        assert!(
            store
                .migrate_local_gateway("podman", "0.1.12")
                .await
                .is_err()
        );
        store
            .migrate_local_gateway("podman", "0.1.11")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn downgrade_preserves_writes_and_older_gateway_can_reopen_and_upgrade_again() {
        for (from, to) in [(10, 8), (10, 9), (9, 8), (13, 11)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("gateway.db");
            let url = format!("sqlite://{}", path.display());
            let store = database(&path, from).await;
            save(&store, SandboxPhase::Completed).await;
            store.close().await;
            downgrade(&path, to).await.unwrap();
            let store = SqliteStore::connect(&url, None).await.unwrap();
            migrations_through(to).run(&store.pool).await.unwrap();
            assert_eq!(latest(&store).await, to);
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE id='live-workload'")
                    .fetch_one(&store.pool)
                    .await
                    .unwrap();
            assert_eq!(count, 1);
            migrations_through(from).run(&store.pool).await.unwrap();
            assert_eq!(latest(&store).await, from);
        }
    }

    #[tokio::test]
    async fn rejects_active_workloads_irreversible_history_and_tampered_checksums() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.db");
        assert!(downgrade(&path, 8).await.is_err());
        assert!(!path.exists());
        let store = database(&path, 10).await;
        save(&store, SandboxPhase::Starting).await;
        assert!(
            downgrade(&path, 8)
                .await
                .unwrap_err()
                .to_string()
                .contains("live-workload")
        );
        save(&store, SandboxPhase::Stopped).await;
        assert!(downgrade(&path, 7).await.is_err());
        assert!(downgrade(&path, 10).await.is_err());
        migrations_through(11).run(&store.pool).await.unwrap();
        assert!(
            downgrade(&path, 8)
                .await
                .unwrap_err()
                .to_string()
                .contains("only migrations")
        );
        store
            .execute_for_test("UPDATE _sqlx_migrations SET checksum=X'00' WHERE version=9")
            .await;
        assert!(
            downgrade(&path, 8)
                .await
                .unwrap_err()
                .to_string()
                .contains("history at 9")
        );
        assert_eq!(latest(&store).await, 11);
    }

    #[tokio::test]
    async fn same_schema_rollback_invalidates_the_restart_marker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.db");
        let store = database(&path, 13).await;
        store
            .migrate_local_gateway("docker", "0.1.16")
            .await
            .unwrap();
        store.close().await;
        downgrade(&path, 13).await.unwrap();
        let store = database(&path, 13).await;
        save(&store, SandboxPhase::Ready).await;
        let err = store
            .migrate_local_gateway("docker", "0.1.16")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("live-workload"));
    }

    #[tokio::test]
    async fn downgrade_never_discards_provisioning_events() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.db");
        let store = database(&path, 13).await;
        save(&store, SandboxPhase::Stopped).await;
        store.execute_for_test(
            "INSERT INTO sandbox_provisioning_events (sandbox_id, event_key, payload, expires_at_ms)
             VALUES ('live-workload', X'01', X'02', 1)",
        ).await;
        assert!(
            downgrade(&path, 11)
                .await
                .unwrap_err()
                .to_string()
                .contains("losing provisioning events")
        );
        assert_eq!(latest(&store).await, 13);
        let payload: Vec<u8> =
            sqlx::query_scalar("SELECT payload FROM sandbox_provisioning_events")
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(payload, [2]);
    }

    #[tokio::test]
    async fn schema_drift_leaves_indexes_and_history_intact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.db");
        let store = database(&path, 10).await;
        store
            .execute_for_test("DROP INDEX sandbox_pending_updates_idx")
            .await;
        store
            .execute_for_test("CREATE INDEX sandbox_pending_updates_idx ON objects (name)")
            .await;
        assert!(
            downgrade(&path, 8)
                .await
                .unwrap_err()
                .to_string()
                .contains("schema")
        );
        store
            .execute_for_test("DROP INDEX sandbox_pending_updates_idx")
            .await;
        store
            .execute_for_test(super::super::sqlite::embedded_migration_sql(9).unwrap())
            .await;
        migrations_through(11).run(&store.pool).await.unwrap();
        store
            .execute_for_test("DELETE FROM _sqlx_migrations WHERE version=11")
            .await;
        assert!(
            downgrade(&path, 8)
                .await
                .unwrap_err()
                .to_string()
                .contains("schema")
        );
        assert_eq!(latest(&store).await, 10);
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master
            WHERE type='index' AND name LIKE 'mutation_admission%completed_idx'",
        )
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(count, 2);
    }
}
