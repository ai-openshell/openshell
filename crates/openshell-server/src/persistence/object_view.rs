// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Batched durable change tracking for derived in-memory views.

use std::collections::HashMap;

use sqlx::Row as _;

use super::{ObjectRecord, PersistenceResult, PostgresStore, SqliteStore, Store, map_db_error};

#[cfg(test)]
mod tests;

/// A small inventory entry. Payloads are fetched only for changed records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectVersion {
    pub id: String,
    pub object_type: String,
    pub workspace: String,
    pub name: String,
    pub scope: Option<String>,
    pub labels: Option<String>,
    pub resource_version: u64,
    pub updated_at_ms: i64,
}

/// The same authority predicates run against durable storage at admission and
/// against a synchronized object view during discovery publication.
#[async_trait::async_trait]
pub trait ObjectReader: Sync {
    async fn record(&self, object_type: &str, id: &str) -> PersistenceResult<Option<ObjectRecord>>;
    async fn named_record(
        &self,
        object_type: &str,
        workspace: &str,
        name: &str,
    ) -> PersistenceResult<Option<ObjectRecord>>;
}

#[async_trait::async_trait]
impl ObjectReader for Store {
    async fn record(&self, object_type: &str, id: &str) -> PersistenceResult<Option<ObjectRecord>> {
        self.get(object_type, id).await
    }

    async fn named_record(
        &self,
        object_type: &str,
        workspace: &str,
        name: &str,
    ) -> PersistenceResult<Option<ObjectRecord>> {
        self.get_by_name(object_type, workspace, name).await
    }
}

#[derive(Default)]
pub struct ObjectView {
    pub versions: HashMap<String, ObjectVersion>,
    pub records: HashMap<String, ObjectRecord>,
    names: HashMap<(String, String, String), String>,
}

impl ObjectView {
    /// One consistent version inventory detects writes and deletions made by
    /// any replica. Reading headers also detects a late-committing write; this
    /// does not depend on wall-clock or sequence allocation commit ordering.
    pub async fn synchronize(
        &mut self,
        store: &Store,
        workspace: &str,
        types: &[&str],
    ) -> PersistenceResult<Vec<ObjectVersion>> {
        self.synchronize_versions(store, store.object_versions(workspace, types).await?)
            .await
    }

    /// Refresh only the globally stored authority objects referenced by a
    /// workspace's installations, including removals and same-name replacements.
    pub async fn synchronize_named(
        &mut self,
        store: &Store,
        names: &[(&str, String)],
    ) -> PersistenceResult<Vec<ObjectVersion>> {
        self.synchronize_versions(store, store.named_object_versions(names).await?)
            .await
    }

    async fn synchronize_versions(
        &mut self,
        store: &Store,
        versions: Vec<ObjectVersion>,
    ) -> PersistenceResult<Vec<ObjectVersion>> {
        let mut versions: HashMap<_, _> = versions.into_iter().map(|v| (v.id.clone(), v)).collect();
        let changed: Vec<_> = versions
            .values()
            .filter(|v| self.versions.get(&v.id) != Some(*v))
            .cloned()
            .collect();
        let ids: Vec<_> = changed.iter().map(|v| v.id.as_str()).collect();
        let fetched = store.object_records(&ids).await?;
        // Configuration stamps must match their payload. Receipt/authority
        // renewal is expected during the read: use its newer identity and
        // deadline together, and let the common authority predicates check it.
        if changed.iter().any(|v| {
            fetched.get(&v.id).is_some_and(|r| {
                r.object_type != v.object_type
                    || r.workspace != v.workspace
                    || r.name != v.name
                    || (!v.object_type.starts_with("supervisor_")
                        && (r.resource_version != v.resource_version
                            || r.updated_at_ms != v.updated_at_ms))
            })
        }) {
            return Err(super::PersistenceError::Unavailable(
                "objects changed during view synchronization".into(),
            ));
        }
        for v in &changed {
            if let Some(record) = fetched.get(&v.id) {
                let current = versions.get_mut(&v.id).expect("inventoried object");
                current.resource_version = record.resource_version;
                current.updated_at_ms = record.updated_at_ms;
                current.labels.clone_from(&record.labels);
            } else {
                // A concurrent deletion is a withdrawal, not a reason to
                // retain the old object until its deadline.
                versions.remove(&v.id);
            }
        }
        let mut events = changed;
        events.extend(
            self.versions
                .values()
                // Invalidate the previous dependency as well when a name,
                // label or scope moves an object to another sandbox.
                .filter(|v| versions.get(&v.id) != Some(*v))
                .cloned(),
        );
        for event in &events {
            let name = (
                event.object_type.clone(),
                event.workspace.clone(),
                event.name.clone(),
            );
            if self.names.get(&name) == Some(&event.id) {
                self.names.remove(&name);
            }
            if !versions.contains_key(&event.id) {
                self.records.remove(&event.id);
            }
        }
        for (id, record) in fetched {
            self.names.insert(
                (
                    record.object_type.clone(),
                    record.workspace.clone(),
                    record.name.clone(),
                ),
                id.clone(),
            );
            self.records.insert(id, record);
        }
        self.versions = versions;
        Ok(events)
    }
}

#[async_trait::async_trait]
impl ObjectReader for ObjectView {
    async fn record(&self, object_type: &str, id: &str) -> PersistenceResult<Option<ObjectRecord>> {
        Ok(self
            .records
            .get(id)
            .filter(|r| r.object_type == object_type)
            .cloned())
    }

    async fn named_record(
        &self,
        object_type: &str,
        workspace: &str,
        name: &str,
    ) -> PersistenceResult<Option<ObjectRecord>> {
        Ok(self
            .names
            .get(&(object_type.into(), workspace.into(), name.into()))
            .and_then(|id| self.records.get(id))
            .cloned())
    }
}

impl Store {
    pub(crate) async fn object_versions(
        &self,
        workspace: &str,
        types: &[&str],
    ) -> PersistenceResult<Vec<ObjectVersion>> {
        match self {
            Self::Postgres(s) => s.object_versions(workspace, types).await,
            Self::Sqlite(s) => s.object_versions(workspace, types).await,
        }
    }

    pub(crate) async fn named_object_versions(
        &self,
        names: &[(&str, String)],
    ) -> PersistenceResult<Vec<ObjectVersion>> {
        match self {
            Self::Postgres(s) => s.named_object_versions(names).await,
            Self::Sqlite(s) => s.named_object_versions(names).await,
        }
    }

    pub(crate) async fn object_records(
        &self,
        ids: &[&str],
    ) -> PersistenceResult<HashMap<String, ObjectRecord>> {
        match self {
            Self::Postgres(s) => s.object_records(ids).await,
            Self::Sqlite(s) => s.object_records(ids).await,
        }
    }
}

const VERSION_SELECT: &str = "SELECT id, object_type, workspace, name, scope, CAST(labels AS TEXT) AS labels, resource_version, updated_at_ms FROM objects o WHERE ";

macro_rules! implement_view_reads {
    ($store:ty, $db:ty) => {
        impl $store {
            async fn object_versions(&self, workspace: &str, types: &[&str]) -> PersistenceResult<Vec<ObjectVersion>> {
                if types.is_empty() { return Ok(Vec::new()); }
                let mut sql = sqlx::QueryBuilder::<$db>::new(VERSION_SELECT);
                sql.push("workspace = ").push_bind(workspace).push(" AND object_type IN (");
                let mut items = sql.separated(", ");
                for kind in types { items.push_bind(*kind); }
                items.push_unseparated(")");
                sql.push(" AND (object_type <> 'sandbox' OR EXISTS (SELECT 1 FROM objects receipt WHERE receipt.object_type = 'supervisor_service_installation' AND receipt.name = o.id AND receipt.workspace = o.workspace))");
                self.read_object_versions(&mut sql).await
            }

            async fn named_object_versions(&self, names: &[(&str, String)]) -> PersistenceResult<Vec<ObjectVersion>> {
                let mut by_type: std::collections::BTreeMap<_, Vec<_>> = std::collections::BTreeMap::new();
                for (kind, name) in names {
                    by_type.entry(*kind).or_default().push(name);
                }
                let mut versions = Vec::new();
                // Grouping by type lets the existing (type, workspace, name)
                // index serve these lookups on both SQLite and PostgreSQL.
                for (kind, names) in by_type {
                    for batch in names.chunks(super::EXISTING_IDS_BATCH_SIZE - 1) {
                        let mut sql = sqlx::QueryBuilder::<$db>::new(VERSION_SELECT);
                        sql.push("workspace = '' AND object_type = ").push_bind(kind).push(" AND name IN (");
                        let mut items = sql.separated(", ");
                        for name in batch { items.push_bind(*name); }
                        items.push_unseparated(")");
                        versions.extend(self.read_object_versions(&mut sql).await?);
                    }
                }
                Ok(versions)
            }

            async fn read_object_versions(&self, sql: &mut sqlx::QueryBuilder<$db>) -> PersistenceResult<Vec<ObjectVersion>> {
                sql.build().fetch_all(&self.pool).await.map_err(|e| map_db_error(&e))?
                    .into_iter().map(|row| {
                        let version: i64 = row.get("resource_version");
                        Ok(ObjectVersion {
                            id: row.get("id"), object_type: row.get("object_type"), workspace: row.get("workspace"),
                            name: row.get::<Option<String>,_>("name").unwrap_or_default(), scope: row.get("scope"),
                            labels: row.get("labels"), resource_version: version.max(1).cast_unsigned(), updated_at_ms: row.get("updated_at_ms"),
                        })
                    }).collect()
            }

            async fn object_records(&self, ids: &[&str]) -> PersistenceResult<HashMap<String,ObjectRecord>> {
                let mut records = HashMap::new();
                for batch in ids.chunks(super::EXISTING_IDS_BATCH_SIZE) {
                    let mut sql = sqlx::QueryBuilder::<$db>::new("SELECT id, object_type, workspace, name, payload, created_at_ms, updated_at_ms, CAST(labels AS TEXT) AS labels, resource_version FROM objects WHERE id IN (");
                    let mut items = sql.separated(", ");
                    for id in batch { items.push_bind(*id); }
                    items.push_unseparated(")");
                    for row in sql.build().fetch_all(&self.pool).await.map_err(|e| map_db_error(&e))? {
                        let version: i64 = row.get("resource_version");
                        let record = ObjectRecord {
                            id: row.get("id"), object_type: row.get("object_type"), workspace: row.get("workspace"),
                            name: row.get::<Option<String>,_>("name").unwrap_or_default(), payload: row.get("payload"),
                            created_at_ms: row.get("created_at_ms"), updated_at_ms: row.get("updated_at_ms"), labels: row.get("labels"),
                            resource_version: version.max(1).cast_unsigned(),
                        };
                        records.insert(record.id.clone(), record);
                    }
                }
                Ok(records)
            }
        }
    }
}

implement_view_reads!(PostgresStore, sqlx::Postgres);
implement_view_reads!(SqliteStore, sqlx::Sqlite);
