// SPDX-License-Identifier: Apache-2.0

//! Nonblocking capture, blocking-pool storage, and bounded reverse-relay reads.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use openshell_core::proto::{
    SandboxStreamEvent, SupervisorLogReply, SupervisorLogRequest, sandbox_stream_event::Payload,
    supervisor_log_request::Operation,
};
use openshell_core::supervisor_logs::write_reply;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore, mpsc};
use tonic::Status;

use super::{Entry, Limits, LocalLogStore, Record};
use crate::log_capture::LogSink;

#[cfg(test)]
mod tests;

static DIRECTORY: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Process startup config shared by dedicated and hosted supervisor instances.
pub fn set_directory(directory: std::path::PathBuf) -> io::Result<()> {
    if !directory.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "supervisor log directory must be absolute",
        ));
    }
    DIRECTORY
        .set(directory)
        .map_err(|_| io::Error::other("supervisor log directory already configured"))
}

pub fn directory() -> std::path::PathBuf {
    DIRECTORY.get().cloned().unwrap_or_else(|| {
        std::env::var_os("OPENSHELL_SUPERVISOR_LOG_DIRECTORY")
            .map_or_else(|| "/var/log/openshell-history".into(), Into::into)
    })
}

#[derive(Clone)]
pub struct LogRuntime {
    store: Arc<Mutex<LocalLogStore>>,
    pub(crate) submitted: Arc<AtomicU64>,
    processed: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    stopped: Arc<AtomicBool>,
    progress: Arc<Notify>,
    readers: Arc<Semaphore>,
}

pub struct LogWorker {
    runtime: LogRuntime,
    input: mpsc::Receiver<crate::log_capture::CapturedLine>,
}

impl LogRuntime {
    pub fn prepare(root: &Path, sandbox_id: &str) -> io::Result<(LogSink, LogWorker)> {
        let store = LocalLogStore::open(root, sandbox_id, Limits::default())?;
        let runtime = Self {
            store: Arc::new(Mutex::new(store)),
            submitted: Arc::new(AtomicU64::new(0)),
            processed: Arc::new(AtomicU64::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            stopped: Arc::new(AtomicBool::new(false)),
            progress: Arc::new(Notify::new()),
            readers: Arc::new(Semaphore::new(16)),
        };
        let (tx, input) = mpsc::channel(crate::log_capture::LOG_QUEUE_LINES);
        let mut sink = LogSink::new(sandbox_id, tx);
        sink.runtime = Some(runtime.clone());
        Ok((sink, LogWorker { runtime, input }))
    }

    pub fn record_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    async fn checkpoint(&self) -> Result<(), Status> {
        let target = self.submitted.load(Ordering::Acquire);
        loop {
            let progress = self.progress.notified();
            tokio::pin!(progress);
            progress.as_mut().enable();
            if self.processed.load(Ordering::Acquire) >= target {
                return Ok(());
            }
            if self.stopped.load(Ordering::Acquire) {
                return Err(Status::unavailable("supervisor log writer stopped"));
            }
            progress.await;
        }
    }

    async fn access<T: Send + 'static>(
        &self,
        action: impl FnOnce(&mut LocalLogStore) -> io::Result<T> + Send + 'static,
    ) -> Result<T, Status> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = store
                .lock()
                .map_err(|_| io::Error::other("log store lock poisoned"))?;
            action(&mut guard)
        })
        .await
        .map_err(|_| Status::internal("supervisor log task failed"))?
        .map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => Status::invalid_argument(error.to_string()),
            io::ErrorKind::NotFound => Status::out_of_range(error.to_string()),
            _ => Status::unavailable("supervisor log storage unavailable"),
        })
    }

    pub async fn serve(&self, request: SupervisorLogRequest, mut stream: tokio::io::DuplexStream) {
        let result = Box::pin(self.serve_inner(request, &mut stream)).await;
        if let Err(error) = result {
            let _ = write_reply(
                &mut stream,
                SupervisorLogReply {
                    error_code: error.code() as i32,
                    error: error.message().to_owned(),
                    end: true,
                    ..Default::default()
                },
            )
            .await;
        }
        let _ = stream.shutdown().await;
    }

    async fn serve_inner(
        &self,
        request: SupervisorLogRequest,
        stream: &mut tokio::io::DuplexStream,
    ) -> Result<(), Status> {
        let _permit = self
            .readers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("supervisor log reader limit reached"))?;
        self.checkpoint().await?;
        match request
            .operation
            .ok_or_else(|| Status::invalid_argument("missing log operation"))?
        {
            Operation::Append(event) => {
                self.access(move |store| match event.payload {
                    Some(Payload::Log(line)) => store.append_log(line, None).map(|_| ()),
                    Some(Payload::Event(event)) => store.append_platform(event).map(|_| ()),
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unsupported log record",
                    )),
                })
                .await?;
            }
            Operation::History(req) => {
                validate_time(req.since_time.as_ref())?;
                let limit = if req.lines == 0 {
                    2000
                } else {
                    req.lines.min(2000)
                };
                let records = self
                    .access(move |store| {
                        let mut records: Vec<_> = store
                            .tail(usize::MAX)
                            .into_iter()
                            .filter(|r| matches!(r.entry, Entry::Log { .. }))
                            .rev()
                            .take(limit as usize)
                            .collect();
                        records.reverse();
                        Ok(records)
                    })
                    .await?;
                write_reply(
                    stream,
                    SupervisorLogReply {
                        buffer_total: u32::try_from(records.len()).unwrap_or(u32::MAX),
                        ..Default::default()
                    },
                )
                .await?;
                for record in records {
                    let event = wire_record(&record);
                    if let Some(Payload::Log(ref line)) = event.payload
                        && matches_log(line, &req.sources, &req.min_level, req.since_time.as_ref())
                    {
                        write_reply(
                            stream,
                            SupervisorLogReply {
                                event: Some(event),
                                ..Default::default()
                            },
                        )
                        .await?;
                    }
                }
            }
            Operation::Watch(req) => {
                validate_time(req.since_time.as_ref())?;
                let log_tail = if req.log_tail_lines == 0 {
                    200
                } else {
                    req.log_tail_lines.min(2000)
                };
                let resume = req.resume_after_cursor.clone();
                let (mut subscription, first_page, watermark) = self
                    .access(move |store| {
                        let subscription = store.subscribe(None, usize::MAX)?;
                        let page = if resume.is_empty() {
                            None
                        } else {
                            Some(store.read_after(Some(&resume), 256)?)
                        };
                        Ok((subscription, page, store.sequence))
                    })
                    .await?;
                if let Some(mut page) = first_page {
                    loop {
                        let cursor = page.records.last().map(|r| r.cursor());
                        for record in &page.records {
                            if record.sequence <= watermark {
                                send_filtered(stream, record, &req).await?;
                            }
                        }
                        if !page.has_more
                            || page.records.last().is_some_and(|r| r.sequence >= watermark)
                        {
                            break;
                        }
                        page = self
                            .access(move |store| store.read_after(cursor.as_deref(), 256))
                            .await?;
                    }
                    subscription.replay.clear();
                }
                let mut logs_left = log_tail as usize;
                let mut events_left = req.event_tail as usize;
                // Select each source's newest requested records while retaining
                // their common sequence order in the output.
                let mut replay = Vec::new();
                for record in subscription.replay.into_iter().rev() {
                    match &record.entry {
                        Entry::Log { .. }
                            if req.follow_logs
                                && (logs_left > 0 || !req.resume_after_cursor.is_empty()) =>
                        {
                            logs_left = logs_left.saturating_sub(1);
                            replay.push(record);
                        }
                        Entry::Platform { .. }
                            if req.follow_events
                                && (events_left > 0 || !req.resume_after_cursor.is_empty()) =>
                        {
                            events_left = events_left.saturating_sub(1);
                            replay.push(record);
                        }
                        _ => {}
                    }
                }
                for record in replay.into_iter().rev() {
                    send_filtered(stream, &record, &req).await?;
                }
                let mut dropped = self.dropped.load(Ordering::Relaxed);
                if dropped > 0 {
                    send_warning(
                        stream,
                        &format!("supervisor dropped {dropped} log records before this read"),
                    )
                    .await?;
                }
                loop {
                    tokio::select! {
                        closed = stream.read_u8() => {
                            let _ = closed;
                            return Ok(());
                        }
                        next = subscription.receiver.recv() => match next {
                            Ok(record) => {
                                let current = self.dropped.load(Ordering::Relaxed);
                                if current > dropped {
                                    send_warning(stream, &format!("supervisor dropped {} log records", current - dropped)).await?;
                                    dropped = current;
                                }
                                if record.sequence > watermark { send_filtered(stream, &record, &req).await?; }
                            },
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => send_warning(stream, &format!("log reader skipped {count} records")).await?,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => return Err(Status::unavailable("supervisor log store closed")),
                        }
                    }
                }
            }
        }
        write_reply(
            stream,
            SupervisorLogReply {
                end: true,
                ..Default::default()
            },
        )
        .await
    }
}

impl LogWorker {
    pub async fn run(mut self) {
        let mut batch = Vec::with_capacity(64);
        while self.input.recv_many(&mut batch, 64).await != 0 {
            let count = batch.len() as u64;
            let lines = std::mem::take(&mut batch);
            let runtime = self.runtime.clone();
            let _ = self
                .runtime
                .access(move |store| {
                    for line in lines {
                        if store.append_log(line.line, line.ocsf).is_err() {
                            runtime.record_drop();
                        }
                    }
                    Ok(())
                })
                .await;
            self.runtime.processed.fetch_add(count, Ordering::Release);
            self.runtime.progress.notify_waiters();
        }
        let _ = self.runtime.access(|store| store.sync()).await;
    }
}

impl Drop for LogWorker {
    fn drop(&mut self) {
        self.runtime.stopped.store(true, Ordering::Release);
        self.runtime.progress.notify_waiters();
    }
}

fn wire_record(record: &Record) -> SandboxStreamEvent {
    let payload = match &record.entry {
        Entry::Log {
            event_time,
            source,
            level,
            target,
            message,
            fields,
            ..
        } => Payload::Log(openshell_core::proto::SandboxLogLine {
            sandbox_id: record.sandbox_id.clone(),
            event_time: event_time.as_ref().map(|t| prost_types::Timestamp {
                seconds: t.seconds,
                nanos: t.nanos,
            }),
            source: source.clone(),
            level: level.clone(),
            target: target.clone(),
            message: message.clone(),
            fields: fields.clone(),
        }),
        Entry::Platform {
            event_time,
            source,
            event_type,
            reason,
            message,
            metadata,
        } => Payload::Event(openshell_core::proto::PlatformEvent {
            event_time: event_time.as_ref().map(|t| prost_types::Timestamp {
                seconds: t.seconds,
                nanos: t.nanos,
            }),
            source: source.clone(),
            r#type: event_type.clone(),
            reason: reason.clone(),
            message: message.clone(),
            metadata: metadata.clone(),
        }),
    };
    SandboxStreamEvent {
        payload: Some(payload),
        cursor: record.cursor(),
    }
}

fn validate_time(time: Option<&prost_types::Timestamp>) -> Result<(), Status> {
    if let Some(time) = time {
        openshell_core::time::validate_timestamp(time)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
    }
    Ok(())
}

fn matches_log(
    line: &openshell_core::proto::SandboxLogLine,
    sources: &[String],
    level: &str,
    since: Option<&prost_types::Timestamp>,
) -> bool {
    (sources.is_empty() || openshell_core::supervisor_logs::source_matches(&line.source, sources))
        && openshell_core::supervisor_logs::level_matches(&line.level, level)
        && since.is_none_or(|since| {
            line.event_time
                .as_ref()
                .is_some_and(|t| (t.seconds, t.nanos) >= (since.seconds, since.nanos))
        })
}

async fn send_filtered(
    stream: &mut tokio::io::DuplexStream,
    record: &Record,
    req: &openshell_core::proto::WatchSandboxRequest,
) -> Result<(), Status> {
    let event = wire_record(record);
    let include = match &event.payload {
        Some(Payload::Log(line)) => {
            req.follow_logs
                && matches_log(
                    line,
                    &req.log_sources,
                    &req.log_min_level,
                    req.since_time.as_ref(),
                )
        }
        Some(Payload::Event(_)) => req.follow_events,
        _ => false,
    };
    if include {
        write_reply(
            stream,
            SupervisorLogReply {
                event: Some(event),
                ..Default::default()
            },
        )
        .await?;
    }
    Ok(())
}

async fn send_warning(stream: &mut tokio::io::DuplexStream, message: &str) -> Result<(), Status> {
    write_reply(
        stream,
        SupervisorLogReply {
            event: Some(SandboxStreamEvent {
                payload: Some(Payload::Warning(
                    openshell_core::proto::SandboxStreamWarning {
                        message: message.to_owned(),
                    },
                )),
                cursor: String::new(),
            }),
            ..Default::default()
        },
    )
    .await
}
