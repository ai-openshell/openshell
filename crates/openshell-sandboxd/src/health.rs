// SPDX-License-Identifier: Apache-2.0

//! Dedicated HTTP health and Prometheus endpoints. Requests only read a bounded
//! observation; they never enumerate instances, acquire the manager lock, or
//! perform host work.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::{Router, routing::get};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusRecorder};
use openshell_sandboxd_proto::{NodeStatus, Resources};
use tokio::sync::watch;

/// The manager publishes at least every five seconds. Missing three heartbeats
/// makes readiness fail, independently of whether the HTTP listener responds.
pub const MAX_OBSERVATION_AGE: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    observed_at: Option<Instant>,
    draining: bool,
    allocatable: Resources,
    committed: Resources,
    instances: u32,
    max_instances: u32,
    active_boots: u32,
    active_image_preparations: u32,
}

impl From<&NodeStatus> for Snapshot {
    fn from(status: &NodeStatus) -> Self {
        Self {
            observed_at: Some(Instant::now()),
            draining: status.draining,
            allocatable: status.allocatable.unwrap_or_default(),
            committed: status.committed.unwrap_or_default(),
            instances: status.instance_count,
            max_instances: status.max_instances,
            active_boots: status.active_boots,
            active_image_preparations: status.active_image_preparations,
        }
    }
}

/// Lifecycle state shared by the control server and the HTTP listener.
pub struct Health {
    serving: AtomicBool,
    stopping: AtomicBool,
    observations: RwLock<Option<watch::Receiver<Snapshot>>>,
    recorder: PrometheusRecorder,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            serving: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            observations: RwLock::new(None),
            recorder: PrometheusBuilder::new().build_recorder(),
        }
    }
}

impl Health {
    pub fn attach(&self, observations: watch::Receiver<Snapshot>) {
        *self
            .observations
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(observations);
    }

    pub fn set_serving(&self, serving: bool) {
        self.serving.store(serving, Ordering::Release);
    }

    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        self.set_serving(false);
    }

    fn observation(&self) -> (Snapshot, bool) {
        let observations = self
            .observations
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        observations.as_ref().map_or_else(
            || (Snapshot::default(), false),
            |receiver| (receiver.borrow().clone(), receiver.has_changed().is_ok()),
        )
    }

    fn ready(&self, snapshot: &Snapshot, connected: bool) -> bool {
        self.serving.load(Ordering::Acquire)
            && !self.stopping.load(Ordering::Acquire)
            && connected
            && snapshot
                .observed_at
                .is_some_and(|time| time.elapsed() < MAX_OBSERVATION_AGE)
    }

    fn metrics(&self) -> String {
        let (snapshot, connected) = self.observation();
        metrics::with_local_recorder(&self.recorder, || {
            macro_rules! gauge {
                ($name:literal, $description:literal, $value:expr) => {
                    metrics::describe_gauge!(concat!("openshell_sandboxd_", $name), $description);
                    metrics::gauge!(concat!("openshell_sandboxd_", $name)).set(f64::from($value));
                };
            }
            gauge!(
                "ready",
                "Whether sandboxd is ready to serve node control operations.",
                u32::from(self.ready(&snapshot, connected))
            );
            gauge!(
                "draining",
                "Whether the node is draining.",
                u32::from(snapshot.draining)
            );
            gauge!(
                "instances",
                "Instances and unbound reservations holding a slot.",
                snapshot.instances
            );
            gauge!(
                "max_instances",
                "Configured node instance capacity.",
                snapshot.max_instances
            );
            gauge!(
                "active_boots",
                "Instance boots in progress.",
                snapshot.active_boots
            );
            gauge!(
                "active_image_preparations",
                "Image preparations in progress.",
                snapshot.active_image_preparations
            );
            for (kind, resources) in [
                ("allocatable", snapshot.allocatable),
                ("committed", snapshot.committed),
            ] {
                // Only these two fixed label values are used. No node, sandbox,
                // image, or reservation identifiers enter the metric registry.
                metrics::describe_gauge!(
                    "openshell_sandboxd_vcpus",
                    "Node vCPUs by allocation state."
                );
                metrics::gauge!("openshell_sandboxd_vcpus", "state" => kind)
                    .set(f64::from(resources.vcpus));
                metrics::describe_gauge!(
                    "openshell_sandboxd_cpu_cores",
                    "Node CPU capacity and commitments in cores by allocation state."
                );
                metrics::gauge!("openshell_sandboxd_cpu_cores", "state" => kind)
                    .set(f64::from(resources.cpu_millis) / 1000.0);
                metrics::describe_gauge!(
                    "openshell_sandboxd_memory_bytes",
                    "Node memory bytes by allocation state."
                );
                #[allow(clippy::cast_precision_loss)]
                let memory_bytes = resources.memory_mib as f64 * 1_048_576.0;
                metrics::gauge!("openshell_sandboxd_memory_bytes", "state" => kind)
                    .set(memory_bytes);
                metrics::describe_gauge!(
                    "openshell_sandboxd_disk_bytes",
                    "Node writable disk bytes by allocation state."
                );
                #[allow(clippy::cast_precision_loss)]
                let disk_bytes = resources.disk_mib as f64 * 1_048_576.0;
                metrics::gauge!("openshell_sandboxd_disk_bytes", "state" => kind).set(disk_bytes);
            }
        });
        self.recorder.handle().render()
    }
}

pub fn router(health: Arc<Health>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { (StatusCode::OK, "live\n") }))
        .route("/readyz", get(readiness))
        .route("/metrics", get(metrics))
        .with_state(health)
}

async fn readiness(State(health): State<Arc<Health>>) -> impl IntoResponse {
    let (snapshot, connected) = health.observation();
    if health.ready(&snapshot, connected) {
        (StatusCode::OK, "ready\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
    }
}

async fn metrics(State(health): State<Arc<Health>>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        health.metrics(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt as _;

    async fn request(health: &Arc<Health>, path: &str) -> (StatusCode, String) {
        let response = router(health.clone())
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        if path == "/metrics" {
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "text/plain; version=0.0.4; charset=utf-8"
            );
        }
        let body = to_bytes(response.into_body(), 65536).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn readiness_tracks_recovery_control_service_draining_and_shutdown() {
        let health = Arc::new(Health::default());
        assert_eq!(request(&health, "/healthz").await.0, StatusCode::OK);
        assert_eq!(
            request(&health, "/readyz").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let status = NodeStatus {
            instance_count: 4,
            max_instances: 4,
            ..NodeStatus::default()
        };
        let (sender, receiver) = watch::channel(Snapshot::from(&status));
        health.attach(receiver);
        // Recovery alone does not imply the control service is serving.
        assert_eq!(
            request(&health, "/readyz").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        health.set_serving(true);
        // A full node remains ready.
        assert_eq!(request(&health, "/readyz").await.0, StatusCode::OK);
        sender.send_modify(|snapshot| snapshot.draining = true);
        // Draining excludes new placements in the scheduler, but existing
        // instances still need the node's control API through discovery.
        assert_eq!(request(&health, "/readyz").await.0, StatusCode::OK);
        assert_eq!(request(&health, "/healthz").await.0, StatusCode::OK);
        sender.send_modify(|snapshot| snapshot.draining = false);
        assert_eq!(request(&health, "/readyz").await.0, StatusCode::OK);
        health.set_serving(false);
        assert_eq!(
            request(&health, "/readyz").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        health.set_serving(true);
        health.stop();
        assert_eq!(
            request(&health, "/readyz").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(request(&health, "/healthz").await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn stale_or_disconnected_manager_is_not_ready() {
        let health = Arc::new(Health::default());
        let (sender, receiver) = watch::channel(Snapshot::from(&NodeStatus::default()));
        health.attach(receiver);
        health.set_serving(true);
        assert_eq!(request(&health, "/readyz").await.0, StatusCode::OK);
        sender.send_modify(|snapshot| {
            snapshot.observed_at = Instant::now().checked_sub(MAX_OBSERVATION_AGE);
        });
        assert_eq!(
            request(&health, "/readyz").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        sender.send_replace(Snapshot::from(&NodeStatus::default()));
        assert_eq!(request(&health, "/readyz").await.0, StatusCode::OK);
        drop(sender);
        assert_eq!(
            request(&health, "/readyz").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn metrics_remain_available_while_unready_and_draining() {
        let health = Arc::new(Health::default());
        let (code, body) = request(&health, "/metrics").await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("openshell_sandboxd_ready 0"));

        let status = NodeStatus {
            draining: true,
            ..NodeStatus::default()
        };
        let (sender, receiver) = watch::channel(Snapshot::from(&status));
        health.attach(receiver);
        health.set_serving(true);
        for unready in [false, true] {
            if unready {
                sender.send_modify(|snapshot| {
                    snapshot.observed_at = Instant::now().checked_sub(MAX_OBSERVATION_AGE);
                });
            }
            let expected = if unready {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::OK
            };
            assert_eq!(request(&health, "/readyz").await.0, expected);
            let (code, body) = request(&health, "/metrics").await;
            assert_eq!(code, StatusCode::OK);
            assert!(body.contains("openshell_sandboxd_draining 1"));
            assert!(body.contains(&format!("openshell_sandboxd_ready {}", u8::from(!unready))));
        }
        health.stop();
        let (code, body) = request(&health, "/metrics").await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("openshell_sandboxd_ready 0"));
        assert!(body.contains("openshell_sandboxd_draining 1"));
    }

    #[tokio::test]
    async fn prometheus_reports_current_bounded_observations() {
        let health = Arc::new(Health::default());
        let status = NodeStatus {
            node_name: "private-node-name".into(),
            allocatable: Some(Resources {
                vcpus: 8,
                cpu_millis: 8000,
                memory_mib: 4096,
                disk_mib: 8192,
            }),
            committed: Some(Resources {
                vcpus: 2,
                cpu_millis: 2500,
                memory_mib: 512,
                disk_mib: 1024,
            }),
            instance_count: 2,
            max_instances: 8,
            active_boots: 1,
            active_image_preparations: 2,
            ..NodeStatus::default()
        };
        let (sender, receiver) = watch::channel(Snapshot::from(&status));
        health.attach(receiver);
        health.set_serving(true);
        let (code, body) = request(&health, "/metrics").await;
        assert_eq!(code, StatusCode::OK);
        for sample in [
            "openshell_sandboxd_ready 1",
            "openshell_sandboxd_draining 0",
            "openshell_sandboxd_instances 2",
            "openshell_sandboxd_active_boots 1",
            "openshell_sandboxd_active_image_preparations 2",
            "openshell_sandboxd_vcpus{state=\"allocatable\"} 8",
            "openshell_sandboxd_cpu_cores{state=\"allocatable\"} 8",
            "openshell_sandboxd_cpu_cores{state=\"committed\"} 2.5",
            "openshell_sandboxd_memory_bytes{state=\"committed\"} 536870912",
            "openshell_sandboxd_disk_bytes{state=\"committed\"} 1073741824",
        ] {
            assert!(body.contains(sample), "missing {sample}: {body}");
        }
        assert!(body.contains("# TYPE openshell_sandboxd_ready gauge"));
        assert!(!body.contains("private-node-name"));
        assert!(!body.contains("cpu_millicores"));
        sender.send_modify(|snapshot| {
            snapshot.draining = true;
            snapshot.instances = 3;
        });
        let (_, body) = request(&health, "/metrics").await;
        assert!(body.contains("openshell_sandboxd_ready 1"));
        assert!(body.contains("openshell_sandboxd_draining 1"));
        assert!(body.contains("openshell_sandboxd_instances 3"));
        assert_eq!(request(&health, "/unknown").await.0, StatusCode::NOT_FOUND);
    }
}
