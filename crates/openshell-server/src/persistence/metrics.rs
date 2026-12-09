// SPDX-License-Identifier: Apache-2.0

//! Logical store operations and `PostgreSQL` connection checkout, without object IDs or SQL.

use super::{PersistenceError, PersistenceResult};
use std::time::Instant;

pub const OPERATION_DURATION: &str = "openshell_server_database_operation_duration_seconds";
pub const POOL_WAIT: &str = "openshell_server_database_pool_acquire_duration_seconds";

pub fn describe() {
    metrics::describe_counter!(
        "openshell_server_database_operations_total",
        "Logical store calls, including cancelled calls; a call can execute multiple SQL statements."
    );
    metrics::describe_histogram!(
        OPERATION_DURATION,
        metrics::Unit::Seconds,
        "Logical store latency including connection checkout, SQL and decoding."
    );
    metrics::describe_counter!(
        "openshell_server_database_pool_acquires_total",
        "PostgreSQL connection checkout attempts, including failures and cancellation."
    );
    metrics::describe_histogram!(
        POOL_WAIT,
        metrics::Unit::Seconds,
        "PostgreSQL checkout latency including connection creation and credential refresh when required."
    );
}

fn object_label(object_type: &str) -> &'static str {
    match object_type {
        "sandbox" => "sandbox",
        "workspace" => "workspace",
        "provider" => "provider",
        "sandbox_policy" => "sandbox_policy",
        "draft_policy_chunk" => "draft_policy_chunk",
        "sandbox_settings" => "sandbox_settings",
        "gateway_settings" => "gateway_settings",
        "gateway_member" => "gateway_member",
        "supervisor_session_owner" => "supervisor_session_owner",
        "supervisor_pool_member" => "supervisor_pool_member",
        "supervisor_instance_owner" => "supervisor_instance_owner",
        "supervisor_instance_assignment" => "supervisor_instance_assignment",
        "supervisor_instance_retired" => "supervisor_instance_retired",
        "supervisor_instance_report" => "supervisor_instance_report",
        "supervisor_instance_material_candidate" => "supervisor_instance_material_candidate",
        "supervisor_pool_capacity" => "supervisor_pool_capacity",
        "supervisor_application_assignment" => "supervisor_application_assignment",
        "supervisor_service_installation" => "supervisor_service_installation",
        "service_endpoint" => "service_endpoint",
        "reconciler_lease" => "reconciler_lease",
        "warm_pool_journal" => "warm_pool_journal",
        "mutation_admission_v1" => "mutation_admission_v1",
        "config_update_operation" => "config_update_operation",
        "sandbox_image_state" => "sandbox_image_state",
        "sandbox_ssh_identity_v1" => "sandbox_ssh_identity_v1",
        "mixed" => "mixed",
        _ => "other",
    }
}

pub(super) struct OperationTimer {
    started: Instant,
    backend: &'static str,
    operation: &'static str,
    object_type: &'static str,
    outcome: &'static str,
}

impl OperationTimer {
    pub(super) fn new(store: &super::Store, operation: &'static str, object_type: &str) -> Self {
        Self {
            started: Instant::now(),
            backend: if store.is_single_replica() {
                "sqlite"
            } else {
                "postgres"
            },
            operation,
            object_type: object_label(object_type),
            outcome: "cancelled",
        }
    }

    pub(super) fn finish<T>(&mut self, result: &PersistenceResult<T>) {
        self.outcome = match result {
            Ok(_) => "success",
            Err(PersistenceError::Conflict { .. }) => "conflict",
            Err(PersistenceError::UniqueViolation { .. }) => "unique_violation",
            Err(PersistenceError::Unavailable(_)) => "unavailable",
            Err(PersistenceError::LockTimeout(_)) => "lock_timeout",
            Err(_) => "error",
        };
    }
}

impl Drop for OperationTimer {
    fn drop(&mut self) {
        let labels = [
            ("backend", self.backend),
            ("operation", self.operation),
            ("object_type", self.object_type),
            ("outcome", self.outcome),
        ];
        metrics::counter!("openshell_server_database_operations_total", &labels).increment(1);
        metrics::histogram!(OPERATION_DURATION, &labels)
            .record(self.started.elapsed().as_secs_f64());
    }
}

pub(super) struct PoolAcquire {
    started: Instant,
    pool: &'static str,
    outcome: &'static str,
}

impl PoolAcquire {
    pub(super) fn new(pool: &'static str) -> Self {
        Self {
            started: Instant::now(),
            pool,
            outcome: "cancelled",
        }
    }

    pub(super) fn finish<T>(&mut self, result: &Result<T, sqlx::Error>) {
        self.outcome = match result {
            Ok(_) => "success",
            Err(sqlx::Error::PoolTimedOut) => "timeout",
            Err(sqlx::Error::PoolClosed) => "closed",
            Err(_) => "error",
        };
    }
}

impl Drop for PoolAcquire {
    fn drop(&mut self) {
        let labels = [("pool", self.pool), ("outcome", self.outcome)];
        metrics::counter!("openshell_server_database_pool_acquires_total", &labels).increment(1);
        metrics::histogram!(POOL_WAIT, &labels).record(self.started.elapsed().as_secs_f64());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn store_metrics_classify_results_and_bound_labels() {
        let capture = crate::gateway_metrics::MetricsCapture::install();
        let store = super::super::test_store().await;
        store
            .get("supervisor_session_owner", "secret-object-id")
            .await
            .unwrap();
        store
            .get("unbounded-user-input", "another-secret-id")
            .await
            .unwrap();
        drop(OperationTimer::new(
            &store,
            "put_if",
            "supervisor_pool_member",
        ));
        let mut conflict = OperationTimer::new(&store, "put_if", "sandbox");
        conflict.finish::<()>(&Err(PersistenceError::Conflict {
            current_resource_version: None,
        }));
        drop(conflict);
        store.close_for_test().await;
        assert!(store.get("sandbox", "missing").await.is_err());
        let rendered = capture.render();
        for value in [
            "supervisor_session_owner",
            "supervisor_pool_member",
            "other",
            "cancelled",
            "conflict",
            "success",
            "error",
        ] {
            assert!(rendered.contains(value), "{value}: {rendered}");
        }
        for secret in [
            "secret-object-id",
            "another-secret-id",
            "unbounded-user-input",
        ] {
            assert!(!rendered.contains(secret));
        }
    }

    #[test]
    fn pool_metrics_include_failed_and_cancelled_acquisitions() {
        let capture = crate::gateway_metrics::MetricsCapture::install();
        drop(PoolAcquire::new("data"));
        let mut attempt = PoolAcquire::new("mutation_lock");
        attempt.finish::<()>(&Err(sqlx::Error::PoolTimedOut));
        drop(attempt);
        let rendered = capture.render();
        assert!(rendered.contains("pool=\"data\",outcome=\"cancelled\""));
        assert!(rendered.contains("pool=\"mutation_lock\",outcome=\"timeout\""));
    }
}
