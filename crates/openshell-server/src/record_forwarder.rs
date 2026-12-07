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

type Delivery = (String, SandboxStreamEvent);
type Destination = Arc<Mutex<Option<mpsc::Sender<Delivery>>>>;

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
                        let Some((id, event)) = delivery else { break; };
                        let Some(state) = state.upgrade() else { break; };
                        tasks.spawn(async move {
                            let outcome = tokio::time::timeout(std::time::Duration::from_secs(6), crate::log_proxy::append(&state, &id, event)).await;
                            if !matches!(outcome, Ok(Ok(()))) {
                                metrics::counter!("openshell_log_forward_dropped_total", "reason" => "owner_unavailable").increment(1);
                            }
                        });
                    }
                }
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
    if event.encoded_len() > 64 * 1024 {
        metrics::counter!("openshell_log_forward_dropped_total", "reason" => "oversize")
            .increment(1);
        return;
    }
    let destination = destination.lock().expect("record destination lock");
    if destination
        .as_ref()
        .is_none_or(|tx| tx.try_send((id.to_owned(), event)).is_err())
    {
        metrics::counter!("openshell_log_forward_dropped_total", "reason" => "queue_unavailable")
            .increment(1);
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
        let (id, event) = rx.try_recv().unwrap();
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
        let (_, record) = rx.try_recv().unwrap();
        let Some(openshell_core::proto::sandbox_stream_event::Payload::Log(line)) = record.payload
        else {
            panic!("expected log")
        };
        assert_eq!(line.source, "gateway");
        assert_eq!(line.message, "policy changed");
        assert!(rx.try_recv().is_err());
    }
}
