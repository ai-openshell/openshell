// SPDX-License-Identifier: Apache-2.0

//! Process logging: plain diagnostics on one writer, OCSF events on another.
//!
//! OCSF events (runtime findings) are written one JSON object per line, with
//! nothing else on that writer, so a log collector can ship them unchanged:
//! the same contract as the supervisor's OCSF JSONL file. They never appear
//! among the plain logs, and the plain-log filter (`RUST_LOG`) does not
//! hide them.

use std::io::Write;

use openshell_ocsf::{OCSF_TARGET, OcsfJsonlLayer};
use tracing::Subscriber;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::{EnvFilter, Layer as _};

/// A subscriber writing plain logs that pass `filter` to `logs` and every
/// OCSF event to `ocsf`.
pub fn subscriber<L, O>(filter: EnvFilter, logs: L, ocsf: O) -> impl Subscriber + Send + Sync
where
    L: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
    O: Write + Send + 'static,
{
    let plain = tracing_subscriber::fmt::layer()
        .with_writer(logs)
        .with_filter(filter)
        .with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
            metadata.target() != OCSF_TARGET
        }));
    let events =
        OcsfJsonlLayer::new(ocsf).with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
            metadata.target() == OCSF_TARGET
        }));
    tracing_subscriber::registry().with(plain).with(events)
}

/// Plain logs to standard error, filtered by `RUST_LOG` (default `info`);
/// OCSF events to standard output.
pub fn init() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing::subscriber::set_global_default(subscriber(filter, std::io::stderr, std::io::stdout()))
        .expect("logging is initialized once");
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buffer {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[test]
    fn ocsf_events_are_pure_json_lines_apart_from_plain_logs() {
        let logs = Buffer::default();
        let ocsf = Buffer::default();
        let plain_writer = logs.clone();
        let subscriber = subscriber(
            // Even a filter that hides every plain log keeps OCSF events.
            EnvFilter::new("error"),
            move || plain_writer.clone(),
            ocsf.clone(),
        );
        let event = crate::runtime_telemetry::finding(
            "node-a",
            &crate::runtime_telemetry::InstanceFacts {
                instance_id: "0123456789".into(),
                sandbox_id: "sandbox-1".into(),
                generation: "gen-1".into(),
            },
            &std::iter::once(("seccomp.num_faults", 1)).collect(),
            true,
            0,
            &[],
            1_765_000_000_000,
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("plain info hidden by the filter");
            tracing::error!("plain error");
            openshell_ocsf::emit_ocsf_event(event);
        });
        let lines = ocsf.text();
        assert_eq!(lines.lines().count(), 1);
        assert!(lines.ends_with('\n'));
        let parsed: serde_json::Value = serde_json::from_str(lines.trim_end()).unwrap();
        assert_eq!(parsed["class_uid"], 2004);
        let plain = logs.text();
        assert!(plain.contains("plain error"));
        assert!(!plain.contains("plain info"));
        assert!(!plain.contains("class_uid"));
    }
}
