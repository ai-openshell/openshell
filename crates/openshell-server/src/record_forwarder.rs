// SPDX-License-Identifier: Apache-2.0

//! Bounded forwarding of gateway records; no per-sandbox history or cursors.

use openshell_core::proto::{SandboxLogLine, SandboxStreamEvent};
use openshell_ocsf::OCSF_TARGET;
use prost::Message as _;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tracing::{Event, Subscriber};
use tracing_subscriber::{Layer, layer::Context};

pub(crate) fn describe_metrics() {
    metrics::describe_counter!(
        "openshell_log_forward_submitted_total",
        metrics::Unit::Count,
        "Gateway-origin records offered to the forwarding pipeline, including enqueue rejections."
    );
    metrics::describe_counter!(
        "openshell_log_forward_records_total",
        metrics::Unit::Count,
        "Terminal forwarding outcomes; unconfirmed does not prove loss or lack of supervisor storage."
    );
    metrics::describe_counter!(
        "openshell_log_forward_submitted_bytes_total",
        metrics::Unit::Bytes,
        "Encoded protobuf event bytes offered for forwarding."
    );
    metrics::describe_counter!(
        "openshell_log_forward_acknowledged_bytes_total",
        metrics::Unit::Bytes,
        "Encoded event bytes whose supervisor append returned success; not an fsync guarantee."
    );
    for name in [
        "openshell_log_forward_queue_wait_seconds",
        "openshell_log_forward_duration_seconds",
    ] {
        metrics::describe_histogram!(
            name,
            metrics::Unit::Seconds,
            "Gateway forwarding queue wait or enqueue-to-terminal-outcome duration."
        );
    }
    for (name, value) in [
        ("openshell_log_forward_queue_depth", 0.0),
        ("openshell_log_forward_in_flight", 0.0),
        ("openshell_log_forward_queue_capacity", 64.0),
        ("openshell_log_forward_concurrency_limit", 8.0),
    ] {
        metrics::describe_gauge!(
            name,
            metrics::Unit::Count,
            "Gateway forwarding transport occupancy or configured capacity, shared across sandboxes."
        );
        metrics::gauge!(name).set(value);
    }
}

#[derive(Debug)]
struct GaugeGuard(metrics::Gauge);
impl GaugeGuard {
    fn new(name: &'static str) -> Self {
        let gauge = metrics::gauge!(name);
        gauge.increment(1.0);
        Self(gauge)
    }
}
impl Drop for GaugeGuard {
    fn drop(&mut self) {
        self.0.decrement(1.0);
    }
}
#[derive(Debug)]
struct Delivery {
    id: String,
    event: SandboxStreamEvent,
    queued_at: std::time::Instant,
    kind: &'static str,
    bytes: u64,
    queued: GaugeGuard,
}

fn terminal(kind: &'static str, outcome: &'static str, stage: &'static str, code: tonic::Code) {
    metrics::counter!("openshell_log_forward_records_total", "kind" => kind, "outcome" => outcome, "stage" => stage, "code" => format!("{code:?}")).increment(1);
    if outcome != "acknowledged" {
        metrics::counter!("openshell_log_forward_dropped_total", "reason" => stage).increment(1);
    }
}

type Destination = Arc<Mutex<Option<mpsc::Sender<Delivery>>>>;

struct ForwardAttempt {
    kind: &'static str,
    queued_at: std::time::Instant,
    finished: bool,
    _inflight: GaugeGuard,
}
impl ForwardAttempt {
    fn finish(&mut self, outcome: &'static str, stage: &'static str, code: tonic::Code) {
        self.finished = true;
        terminal(self.kind, outcome, stage, code);
        metrics::histogram!("openshell_log_forward_duration_seconds", "kind" => self.kind, "outcome" => outcome).record(self.queued_at.elapsed().as_secs_f64());
    }
}
impl Drop for ForwardAttempt {
    fn drop(&mut self) {
        if !self.finished {
            self.finish("unconfirmed", "cancelled", tonic::Code::Cancelled);
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxRecordForwarder {
    destination: Destination,
    pub(crate) platform_event_bus: PlatformEventForwarder,
}

#[derive(Debug, Clone)]
pub(crate) struct PlatformEventForwarder {
    destination: Destination,
}

impl Default for SandboxRecordForwarder {
    fn default() -> Self {
        Self::new()
    }
}

impl SandboxRecordForwarder {
    pub fn new() -> Self {
        let destination = Arc::new(Mutex::new(None));
        Self {
            platform_event_bus: PlatformEventForwarder {
                destination: destination.clone(),
            },
            destination,
        }
    }

    pub(crate) fn start(&self, state: &Arc<crate::ServerState>) {
        let mut destination = self.destination.lock().expect("record destination lock");
        if destination.is_some() {
            return;
        }
        let (tx, mut rx) = mpsc::channel::<Delivery>(64);
        *destination = Some(tx);
        let state = Arc::downgrade(state);
        tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    delivery = rx.recv(), if tasks.len() < 8 => {
                        let Some(delivery) = delivery else { break; };
                        let Delivery { id, event, queued_at, kind, bytes, queued } = delivery;
                        drop(queued);
                        metrics::histogram!("openshell_log_forward_queue_wait_seconds", "kind" => kind).record(queued_at.elapsed().as_secs_f64());
                        let Some(state) = state.upgrade() else {
                            terminal(kind, "rejected", "shutdown", tonic::Code::Cancelled);
                            break;
                        };
                        let mut attempt = ForwardAttempt { kind, queued_at, finished: false, _inflight: GaugeGuard::new("openshell_log_forward_in_flight") };
                        tasks.spawn(async move {
                            let outcome = tokio::time::timeout(std::time::Duration::from_secs(6), crate::log_proxy::append(&state, &id, event)).await;
                            let (outcome, failure_stage, code) = match outcome {
                                Ok(Ok(())) => ("acknowledged", "reply", tonic::Code::Ok),
                                Ok(Err(error)) => (if error.stage == "no_owner" { "rejected" } else { "unconfirmed" }, error.stage, error.status.code()),
                                Err(_) => ("unconfirmed", "forward_timeout", tonic::Code::DeadlineExceeded),
                            };
                            attempt.finish(outcome, failure_stage, code);
                            if outcome == "acknowledged" {
                                metrics::counter!("openshell_log_forward_acknowledged_bytes_total", "kind" => kind).increment(bytes);
                            }
                        });
                    }
                }
            }
            rx.close();
            while let Ok(delivery) = rx.try_recv() {
                terminal(
                    delivery.kind,
                    "rejected",
                    "shutdown",
                    tonic::Code::Cancelled,
                );
            }
        });
    }

    pub(crate) fn layer<S: Subscriber>(&self) -> impl Layer<S> {
        SandboxLogLayer { bus: self.clone() }
    }

    pub fn publish_external(&self, log: SandboxLogLine) {
        let id = log.sandbox_id.clone();
        self.forward(
            &id,
            SandboxStreamEvent {
                payload: Some(openshell_core::proto::sandbox_stream_event::Payload::Log(
                    log,
                )),
                cursor: String::new(),
            },
        );
    }

    fn forward(&self, id: &str, event: SandboxStreamEvent) {
        deliver(&self.destination, id, event);
    }
}

impl PlatformEventForwarder {
    pub(crate) fn publish(&self, id: &str, event: SandboxStreamEvent) {
        deliver(&self.destination, id, event);
    }
}

fn deliver(destination: &Destination, id: &str, mut event: SandboxStreamEvent) {
    event.cursor.clear();
    let kind = match event.payload.as_ref() {
        Some(openshell_core::proto::sandbox_stream_event::Payload::Log(_)) => "log",
        Some(openshell_core::proto::sandbox_stream_event::Payload::Event(_)) => "event",
        _ => "other",
    };
    let bytes = event.encoded_len() as u64;
    metrics::counter!("openshell_log_forward_submitted_total", "kind" => kind).increment(1);
    metrics::counter!("openshell_log_forward_submitted_bytes_total", "kind" => kind)
        .increment(bytes);
    if bytes > 64 * 1024 {
        terminal(kind, "rejected", "oversize", tonic::Code::ResourceExhausted);
        return;
    }
    let destination = destination.lock().expect("record destination lock");
    let Some(tx) = destination.as_ref() else {
        terminal(kind, "rejected", "not_started", tonic::Code::Unavailable);
        return;
    };
    let delivery = Delivery {
        id: id.to_owned(),
        event,
        queued_at: std::time::Instant::now(),
        kind,
        bytes,
        queued: GaugeGuard::new("openshell_log_forward_queue_depth"),
    };
    if let Err(error) = tx.try_send(delivery) {
        let reason = if matches!(error, mpsc::error::TrySendError::Full(_)) {
            "queue_full"
        } else {
            "queue_closed"
        };
        terminal(kind, "rejected", reason, tonic::Code::ResourceExhausted);
    }
}

#[derive(Debug, Clone)]
struct SandboxLogLayer {
    bus: SandboxRecordForwarder,
}

impl<S> Layer<S> for SandboxLogLayer
where
    S: Subscriber,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if meta
            .target()
            .starts_with("openshell_server::supervisor_session")
            || meta.target().starts_with("openshell_server::log_proxy")
        {
            return;
        }
        let mut visitor = LogVisitor::default();
        event.record(&mut visitor);

        if meta.target() == OCSF_TARGET
            && let Some(ocsf) = openshell_ocsf::clone_current_event()
        {
            // The structured bridge carries no tracing fields. Route by the
            // trusted context identity, never by request-supplied resources.
            visitor.sandbox_id = ocsf.sandbox_id().map(str::to_string);
            visitor.message = Some(ocsf.format_shorthand());
        }

        let Some(sandbox_id) = visitor.sandbox_id else {
            return;
        };

        let msg = visitor.message.unwrap_or_else(|| meta.name().to_string());
        let level = display_level(meta.target(), &meta.level().to_string());

        let ts = openshell_core::time::now_ms();
        let log = SandboxLogLine {
            provenance: openshell_core::proto::SandboxLogProvenance::Live as i32,
            sandbox_id: sandbox_id.clone(),
            event_time: openshell_core::time::timestamp_from_millis(ts).ok(),
            level,
            target: meta.target().to_string(),
            message: msg,
            source: "gateway".to_string(),
            fields: HashMap::new(),
        };
        let evt = SandboxStreamEvent {
            payload: Some(openshell_core::proto::sandbox_stream_event::Payload::Log(
                log,
            )),
            // The supervisor stamps the cursor after storing this record.
            cursor: String::new(),
        };
        self.bus.forward(&sandbox_id, evt);
    }
}

#[derive(Debug, Default)]
struct LogVisitor {
    sandbox_id: Option<String>,
    message: Option<String>,
}

impl tracing::field::Visit for LogVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "sandbox_id" => self.sandbox_id = Some(value.to_string()),
            "message" => self.message = Some(value.to_string()),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "sandbox_id" => self.sandbox_id = Some(format!("{value:?}")),
            "message" => self.message = Some(format!("{value:?}")),
            _ => {}
        }
    }
}

fn display_level(target: &str, level: &str) -> String {
    if target == OCSF_TARGET {
        "OCSF".to_string()
    } else {
        level.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[test]
    fn forwarding_metrics_distinguish_queue_rejection_and_cancelled_delivery() {
        let metrics = crate::gateway_metrics::MetricsCapture::install();
        let forwarder = SandboxRecordForwarder::new();
        let line = || SandboxLogLine {
            sandbox_id: "sb-a".into(),
            message: "hello".into(),
            ..Default::default()
        };
        forwarder.publish_external(line());
        let (tx, mut rx) = mpsc::channel(1);
        *forwarder.destination.lock().unwrap() = Some(tx);
        forwarder.publish_external(line());
        forwarder.publish_external(line());
        assert_eq!(metrics.value("openshell_log_forward_queue_depth"), Some(1));
        drop(rx.try_recv().unwrap());
        assert_eq!(metrics.value("openshell_log_forward_queue_depth"), Some(0));
        drop(rx);
        forwarder.publish_external(line());
        let attempt = ForwardAttempt {
            kind: "log",
            queued_at: std::time::Instant::now(),
            finished: false,
            _inflight: GaugeGuard::new("openshell_log_forward_in_flight"),
        };
        drop(attempt);
        assert_eq!(metrics.value("openshell_log_forward_in_flight"), Some(0));
        let text = metrics.render();
        for reason in ["not_started", "queue_full", "queue_closed", "cancelled"] {
            assert!(
                text.contains(&format!(
                    "openshell_log_forward_dropped_total{{reason=\"{reason}\"}} 1"
                )),
                "{reason}: {text}"
            );
        }
        assert!(text.contains("outcome=\"unconfirmed\""));
        assert!(text.contains("code=\"Cancelled\""));
    }

    #[test]
    fn missing_owner_is_a_confirmed_rejection_not_a_reply_timeout() {
        let metrics = crate::gateway_metrics::MetricsCapture::install();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let state = crate::grpc::test_support::test_server_state().await;
                let error = crate::log_proxy::append(
                    &state,
                    "absent-sandbox",
                    SandboxStreamEvent::default(),
                )
                .await
                .err()
                .unwrap();
                assert_eq!(error.stage, "no_owner");
                assert_eq!(error.status.code(), tonic::Code::Unavailable);
                let forwarder = SandboxRecordForwarder::new();
                forwarder.start(&state);
                forwarder.publish_external(SandboxLogLine {
                    sandbox_id: "absent-sandbox".into(),
                    ..Default::default()
                });
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    while !metrics.render().contains("stage=\"no_owner\"") {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                assert!(metrics.render().contains("outcome=\"rejected\""));
                assert_eq!(metrics.value("openshell_log_forward_in_flight"), Some(0));
            });
    }

    #[test]
    fn forwarding_has_one_bounded_transport_queue_and_no_cursor_state() {
        let forwarder = SandboxRecordForwarder::new();
        let (tx, mut rx) = mpsc::channel(1);
        *forwarder.destination.lock().unwrap() = Some(tx);
        for id in ["sb-a", "sb-b", "sb-c"] {
            forwarder.publish_external(SandboxLogLine {
                sandbox_id: id.into(),
                message: "record".into(),
                ..Default::default()
            });
        }
        let Delivery { id, event, .. } = rx.try_recv().unwrap();
        assert_eq!(id, "sb-a");
        assert!(event.cursor.is_empty());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn gateway_capture_excludes_its_own_log_transport() {
        let forwarder = SandboxRecordForwarder::new();
        let (tx, mut rx) = mpsc::channel(4);
        *forwarder.destination.lock().unwrap() = Some(tx);
        let subscriber = tracing_subscriber::registry().with(forwarder.layer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "openshell_server::supervisor_session", sandbox_id = "sb-a", "relay opened");
            tracing::info!(target: "openshell_server::grpc::policy", sandbox_id = "sb-a", "policy changed");
        });
        let record = rx.try_recv().unwrap().event;
        let Some(openshell_core::proto::sandbox_stream_event::Payload::Log(line)) = record.payload
        else {
            panic!("expected log")
        };
        assert_eq!(line.source, "gateway");
        assert_eq!(line.message, "policy changed");
        assert!(rx.try_recv().is_err());
    }
}
