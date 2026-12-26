// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Tracing layer that writes OCSF shorthand to a writer.

use std::io::Write;
use std::sync::Mutex;

use jiff::Timestamp;
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

use crate::tracing_layers::event_bridge::{OCSF_TARGET, clone_current_event};

/// A tracing `Layer` that intercepts OCSF events and writes shorthand output.
///
/// Events with `target: "ocsf"` are formatted via `format_shorthand()`.
/// Non-OCSF events render their message followed by their fields.
///
/// Each line is prefixed with a UTC timestamp (`YYYY-MM-DDTHH:MM:SS.mmmZ`)
/// since this layer writes directly to a file with no outer display layer
/// to supply timestamps.
pub struct OcsfShorthandLayer<W: Write + Send + 'static> {
    writer: Mutex<W>,
    /// Whether to include non-OCSF events in the output.
    include_non_ocsf: bool,
}

impl<W: Write + Send + 'static> OcsfShorthandLayer<W> {
    /// Create a new shorthand layer writing to the given writer.
    #[must_use]
    pub fn new(writer: W) -> Self {
        Self {
            writer: Mutex::new(writer),
            include_non_ocsf: true,
        }
    }

    /// Set whether non-OCSF tracing events should be included.
    #[must_use]
    pub fn with_non_ocsf(mut self, include: bool) -> Self {
        self.include_non_ocsf = include;
        self
    }
}

impl<S, W> Layer<S> for OcsfShorthandLayer<W>
where
    S: Subscriber,
    W: Write + Send + 'static,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();

        let ts = Timestamp::now();

        if meta.target() == OCSF_TARGET {
            // This is an OCSF event — clone from thread-local (non-consuming)
            if let Some(ocsf_event) = clone_current_event() {
                let line = ocsf_event.format_shorthand();
                if let Ok(mut w) = self.writer.lock() {
                    let _ = write_record(&mut *w, format!("{ts:.3} OCSF {line}"));
                }
            }
        } else if self.include_non_ocsf {
            // Fallback: format non-OCSF events with basic format
            let level = meta.level();
            let target = meta.target();
            let mut fields = FieldVisitor::default();
            event.record(&mut fields);
            let body = fields.finish();
            if let Ok(mut w) = self.writer.lock() {
                let _ = write_record(&mut *w, format!("{ts:.3} {level} {target}: {body}"));
            }
        }
    }
}

/// Preserve one physical line for the entire rendered record, including its
/// target and any event fields. JSON serialization handles its own escaping.
fn write_record(writer: &mut impl Write, mut line: String) -> std::io::Result<()> {
    if line.contains(['\r', '\n']) {
        line = line.replace('\r', "\\r").replace('\n', "\\n");
    }
    line.push('\n');
    writer.write_all(line.as_bytes())
}

/// Collects the message and renders every other field as `name=value`.
#[derive(Default)]
struct FieldVisitor {
    message: String,
    fields: Vec<String>,
}

impl FieldVisitor {
    fn finish(self) -> String {
        let mut parts = Vec::with_capacity(self.fields.len() + 1);
        if !self.message.is_empty() {
            parts.push(self.message);
        }
        parts.extend(self.fields);
        parts.join(" ")
    }

    fn record_value(&mut self, field: &tracing::field::Field, value: String) {
        if field.name() == "message" {
            self.message = value;
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }
}

impl tracing::field::Visit for FieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.record_value(field, format!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.record_value(field, value.to_string());
    }
}

/// Test helper: wraps `Arc<Mutex<Vec<u8>>>` so it implements `Write + Send`.
#[cfg(test)]
struct SyncWriter(std::sync::Arc<Mutex<Vec<u8>>>);

#[cfg(test)]
impl Write for SyncWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.lock().unwrap().flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shorthand_layer_creation() {
        let buffer: Vec<u8> = Vec::new();
        let _layer = OcsfShorthandLayer::new(buffer);
    }

    #[test]
    fn test_shorthand_layer_with_non_ocsf_toggle() {
        let buffer: Vec<u8> = Vec::new();
        let layer = OcsfShorthandLayer::new(buffer).with_non_ocsf(false);
        assert!(!layer.include_non_ocsf);
    }

    #[test]
    fn test_non_ocsf_fallback_includes_timestamp() {
        use std::sync::Arc;
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;

        let buffer = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writer = SyncWriter(buffer.clone());
        let layer = OcsfShorthandLayer::new(writer).with_non_ocsf(true);

        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = subscriber.set_default();

        tracing::info!("test message");

        let output = buffer.lock().unwrap();
        let line = String::from_utf8_lossy(&output);
        let timestamp = line.split_once(' ').unwrap().0;
        timestamp.parse::<Timestamp>().unwrap();
        assert_eq!(timestamp.len(), 24);
        assert!(timestamp.ends_with('Z'));
        assert!(
            line.contains("test message"),
            "Expected message, got: {line}"
        );
    }

    fn render(emit: impl FnOnce()) -> String {
        use std::sync::Arc;
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;

        let buffer = Arc::new(Mutex::new(Vec::<u8>::new()));
        let layer = OcsfShorthandLayer::new(SyncWriter(buffer.clone()));
        let _guard = tracing_subscriber::registry().with(layer).set_default();
        emit();
        String::from_utf8_lossy(&buffer.lock().unwrap()).into_owned()
    }

    #[test]
    fn test_non_ocsf_fallback_includes_fields() {
        let error = "read control frame: deadline has elapsed";
        let line = render(|| tracing::warn!(%error, attempt = 2, "Boundary gRPC exchange failed"));
        assert!(
            line.trim_end().ends_with(
                "Boundary gRPC exchange failed error=read control frame: deadline has elapsed attempt=2"
            ),
            "got: {line}"
        );
    }

    #[test]
    fn test_non_ocsf_fallback_renders_fields_without_message() {
        let line = render(|| tracing::info!(id = "abc"));
        assert!(line.trim_end().ends_with(": id=abc"), "got: {line}");
    }

    #[test]
    fn test_non_ocsf_fallback_escapes_newline_in_field() {
        let line = render(|| tracing::info!(error = "a\nb", "failed"));
        assert_eq!(line.lines().count(), 1, "got: {line}");
        assert!(line.contains("error=a\\nb"), "got: {line}");
    }
}
