// SPDX-License-Identifier: Apache-2.0

//! Byte accounting and the Network Activity Close record for an established
//! proxied connection.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use openshell_ocsf::{
    ActionId, ActivityId, ConnectionInfo, DispositionId, Endpoint, FirewallRule,
    NetworkActivityBuilder, NetworkTraffic, Process, SeverityId, StatusId,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::relay::RelayEnd;
use crate::telemetry::egress_emit;

/// What the Close record says about the connection, fixed when it opens.
pub(super) struct CloseRecord {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) workload: SocketAddr,
    pub(super) actor: Process,
    pub(super) firewall_rule: FirewallRule,
}

#[derive(Default)]
struct Counters {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

/// Emits one Close record when dropped.
pub(super) struct ConnectionClose {
    uid: String,
    opened_ms: i64,
    opened: Instant,
    counters: Arc<Counters>,
    record: CloseRecord,
    /// `None` until the handler finishes, so a cancelled handler is reported.
    end: Option<Result<RelayEnd, String>>,
}

impl ConnectionClose {
    pub(super) fn open(record: CloseRecord) -> Self {
        Self {
            uid: uuid::Uuid::new_v4().to_string(),
            opened_ms: now_ms(),
            opened: Instant::now(),
            counters: Arc::default(),
            record,
            end: None,
        }
    }

    pub(super) fn uid(&self) -> &str {
        &self.uid
    }

    /// Count the bytes exchanged with the destination through `inner`.
    fn meter<T>(&self, inner: T) -> MeteredStream<T> {
        MeteredStream {
            inner,
            counters: self.counters.clone(),
        }
    }

    /// Run `relay` over the metered destination stream and record how it ended.
    pub(super) async fn relay<U>(
        mut self,
        upstream: U,
        relay: impl AsyncFnOnce(MeteredStream<U>) -> miette::Result<RelayEnd>,
    ) -> miette::Result<()> {
        let result =
            crate::telemetry::in_connection(self.uid.clone(), relay(self.meter(upstream))).await;
        self.finish(&result);
        result.map(|_| ())
    }

    /// Record how the connection's handler ended.
    fn finish(&mut self, result: &miette::Result<RelayEnd>) {
        self.end = Some(match result {
            Ok(end) => Ok(end.clone()),
            Err(error) if super::is_benign_relay_error(error) => Ok(RelayEnd::Closed),
            Err(error) => Err(error.to_string()),
        });
    }
}

/// The Close status detail, or `None` when the connection closed normally.
fn failure_detail(end: Option<&Result<RelayEnd, String>>) -> Option<String> {
    match end {
        Some(Ok(RelayEnd::Closed)) => None,
        Some(Ok(RelayEnd::PolicyChanged)) => {
            Some("connection closed because policy changed".to_string())
        }
        Some(Ok(RelayEnd::Stopped(detail)) | Err(detail)) => Some(detail.clone()),
        None => Some("connection handler stopped before the connection ended".to_string()),
    }
}

impl Drop for ConnectionClose {
    fn drop(&mut self) {
        let record = &self.record;
        let traffic = NetworkTraffic::new(
            self.counters.bytes_in.load(Ordering::Relaxed),
            self.counters.bytes_out.load(Ordering::Relaxed),
        );
        let builder = NetworkActivityBuilder::new(openshell_ocsf::ctx::ctx())
            .activity(ActivityId::Close)
            .action(ActionId::Allowed)
            .disposition(DispositionId::Allowed)
            .dst_endpoint(Endpoint::from_domain(&record.host, record.port))
            .actor_process(record.actor.clone())
            .firewall_rule_value(record.firewall_rule.clone())
            .connection_info(ConnectionInfo::new("tcp").with_uid(&self.uid))
            .time_range(
                self.opened_ms,
                self.opened_ms.saturating_add(elapsed_ms(self.opened)),
            )
            .cumulative_traffic(traffic)
            .src_endpoint_addr(record.workload.ip(), record.workload.port())
            .message(format!("CLOSE {}:{}", record.host, record.port));
        let builder = match failure_detail(self.end.as_ref()) {
            None => builder
                .severity(SeverityId::Informational)
                .status(StatusId::Success),
            Some(detail) => builder
                .severity(SeverityId::Low)
                .status(StatusId::Failure)
                .status_detail(openshell_ocsf::sanitize_reason_for_audit(&detail)),
        };
        egress_emit!(builder.build());
    }
}

fn elapsed_ms(since: Instant) -> i64 {
    i64::try_from(since.elapsed().as_millis()).unwrap_or(i64::MAX)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// A destination stream that counts the bytes read from and written to it.
pub(super) struct MeteredStream<T> {
    inner: T,
    counters: Arc<Counters>,
}

impl<T: AsyncRead + Unpin> AsyncRead for MeteredStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) {
            let read = (buf.filled().len() - before) as u64;
            self.counters.bytes_in.fetch_add(read, Ordering::Relaxed);
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for MeteredStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = poll {
            self.counters
                .bytes_out
                .fetch_add(written as u64, Ordering::Relaxed);
        }
        poll
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(written)) = poll {
            self.counters
                .bytes_out
                .fetch_add(written as u64, Ordering::Relaxed);
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_ocsf::test_support::OcsfCapture;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn record() -> CloseRecord {
        CloseRecord {
            host: "api.example.com".to_string(),
            port: 443,
            workload: "10.200.0.2:51234".parse().unwrap(),
            actor: Process::new("curl", 42),
            firewall_rule: FirewallRule::new("allowed", "opa").with_policy_generation(3),
        }
    }

    fn single_close(capture: &OcsfCapture) -> serde_json::Value {
        let events = capture.json_events();
        assert_eq!(events.len(), 1, "{events:?}");
        let close = events.into_iter().next().unwrap();
        openshell_ocsf_validate::validate_event(&close)
            .unwrap_or_else(|e| panic!("Close must be schema-valid: {e}"));
        close
    }

    #[tokio::test]
    async fn close_reports_destination_totals_and_lifetime() {
        let capture = OcsfCapture::default();
        let _guard = capture.install();
        let (proxy_side, mut destination) = tokio::io::duplex(64);
        let mut close = ConnectionClose::open(record());
        let uid = close.uid().to_string();
        let mut upstream = close.meter(proxy_side);

        upstream.write_all(b"request-body").await.unwrap();
        destination.write_all(b"pong").await.unwrap();
        let mut response = [0; 4];
        upstream.read_exact(&mut response).await.unwrap();
        let mut forwarded = [0; 12];
        destination.read_exact(&mut forwarded).await.unwrap();
        drop(upstream);
        close.finish(&Ok(RelayEnd::Closed));
        assert!(capture.events().is_empty(), "Close is emitted on drop");
        drop(close);

        let close = single_close(&capture);
        assert!(uuid::Uuid::parse_str(&uid).is_ok(), "{uid:?}");
        assert_eq!(close["activity_id"], 2);
        assert_eq!(close["status_id"], 1);
        assert!(close.get("status_detail").is_none());
        assert_eq!(close["severity_id"], 1);
        assert_eq!(close["action_id"], 1);
        assert_eq!(close["disposition_id"], 1);
        assert_eq!(close["connection_info"]["uid"], uid);
        assert_eq!(close["connection_info"]["protocol_name"], "tcp");
        assert_eq!(close["cumulative_traffic"]["bytes_out"], 12);
        assert_eq!(close["cumulative_traffic"]["bytes_in"], 4);
        assert_eq!(close["cumulative_traffic"]["bytes"], 16);
        assert_eq!(close["dst_endpoint"]["domain"], "api.example.com");
        assert_eq!(close["dst_endpoint"]["port"], 443);
        assert_eq!(close["src_endpoint"]["ip"], "10.200.0.2");
        assert_eq!(close["actor"]["process"]["pid"], 42);
        assert_eq!(close["firewall_rule"]["name"], "allowed");
        assert_eq!(close["firewall_rule"]["version"], "3");
        let start = close["start_time"].as_i64().unwrap();
        let end = close["end_time"].as_i64().unwrap();
        assert!(start <= end);
        assert_eq!(close["duration"], end - start);
    }

    #[tokio::test]
    async fn metered_stream_keeps_vectored_writes_and_counts_them() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (dialed, accepted) = tokio::join!(
            openshell_core::net::connect_tcp_nodelay_best_effort(addr),
            listener.accept()
        );
        let (mut destination, _) = accepted.unwrap();
        let close = ConnectionClose::open(record());
        let mut upstream = close.meter(dialed.unwrap());
        assert!(upstream.is_write_vectored());

        let bufs = [
            std::io::IoSlice::new(b"head"),
            std::io::IoSlice::new(b"body"),
        ];
        let written = upstream.write_vectored(&bufs).await.unwrap();
        assert_eq!(written, 8);
        let mut forwarded = [0; 8];
        destination.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(&forwarded, b"headbody");
        assert_eq!(close.counters.bytes_out.load(Ordering::Relaxed), 8);
    }

    #[tokio::test]
    async fn relay_meters_the_destination_and_reports_how_it_ended() {
        let capture = OcsfCapture::default();
        let _guard = capture.install();
        let (proxy_side, mut destination) = tokio::io::duplex(64);
        let close = ConnectionClose::open(record());
        let uid = close.uid().to_string();

        let peer = async {
            let mut forwarded = [0; 7];
            destination.read_exact(&mut forwarded).await.unwrap();
            destination.write_all(b"ok").await.unwrap();
        };
        let relay = close.relay(proxy_side, async |mut upstream| {
            upstream.write_all(b"request").await.unwrap();
            let mut response = [0; 2];
            upstream.read_exact(&mut response).await.unwrap();
            Ok(RelayEnd::PolicyChanged)
        });
        let ((), result) = tokio::join!(peer, relay);
        result.unwrap();

        let close = single_close(&capture);
        assert_eq!(close["connection_info"]["uid"], uid);
        assert_eq!(close["cumulative_traffic"]["bytes_out"], 7);
        assert_eq!(close["cumulative_traffic"]["bytes_in"], 2);
        assert_eq!(
            close["status_detail"],
            "connection closed because policy changed"
        );
    }

    #[tokio::test]
    async fn relay_error_reports_an_interrupted_close() {
        let capture = OcsfCapture::default();
        let _guard = capture.install();
        let mut close = ConnectionClose::open(record());
        close.finish(&Err(miette::miette!("upstream reset")));
        drop(close);

        let close = single_close(&capture);
        assert_eq!(close["activity_id"], 2);
        assert_eq!(close["status_id"], 2);
        assert_eq!(close["status_detail"], "upstream reset");
        assert_eq!(close["severity_id"], 2);
        assert_eq!(close["action_id"], 1);
        assert_eq!(close["disposition_id"], 1);
        assert_eq!(close["cumulative_traffic"]["bytes"], 0);
    }

    #[tokio::test]
    async fn benign_relay_errors_report_a_closed_connection() {
        for message in ["Connection reset by peer (os error 54)", "broken pipe"] {
            let capture = OcsfCapture::default();
            let _guard = capture.install();
            let mut close = ConnectionClose::open(record());
            close.finish(&Err(miette::miette!("{message}")));
            drop(close);

            let close = single_close(&capture);
            assert_eq!(close["status_id"], 1, "{message}");
            assert!(close.get("status_detail").is_none(), "{message}");
        }
    }

    #[tokio::test]
    async fn supervisor_ended_relays_report_an_interrupted_close() {
        for (end, detail) in [
            (
                RelayEnd::PolicyChanged,
                "connection closed because policy changed",
            ),
            (
                RelayEnd::stopped("request denied by policy"),
                "request denied by policy",
            ),
            (
                RelayEnd::stopped("HTTP upstream failed while idle"),
                "HTTP upstream failed while idle",
            ),
        ] {
            let capture = OcsfCapture::default();
            let _guard = capture.install();
            let mut close = ConnectionClose::open(record());
            close.finish(&Ok(end));
            drop(close);

            let close = single_close(&capture);
            assert_eq!(close["status_id"], 2, "{close:?}");
            assert_eq!(close["status_detail"], detail);
        }
    }

    #[tokio::test]
    async fn handler_stopped_before_finishing_reports_an_interrupted_close() {
        let capture = OcsfCapture::default();
        let _guard = capture.install();
        drop(ConnectionClose::open(record()));

        let close = single_close(&capture);
        assert_eq!(close["activity_id"], 2);
        assert_eq!(close["status_id"], 2);
        assert_eq!(
            close["status_detail"],
            "connection handler stopped before the connection ended"
        );
    }
}
