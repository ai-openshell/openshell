// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Retained I/O multiplexer for the canonical sandbox process.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::sync::watch;

use openshell_isolation_interface::contract::{
    BoundaryProcess, BoundarySignal, BoundaryTerminal, ProcessAttachment,
};

const OUTPUT_BUFFER_BYTES: usize = 1024 * 1024;
/// Output retained for a foreground create. One client reads the whole run, and it attaches
/// (and drains) after the workload has started, so the retention must cover a fast writer
/// rather than only a reconnect window. Output beyond it is reported, never silently dropped.
pub(crate) const FOREGROUND_OUTPUT_BUFFER_BYTES: usize = 64 * 1024 * 1024;
/// What each retained chunk of a foreground create costs beyond its bytes: its log entry and
/// the allocation behind it. Counting it keeps the cap a memory budget, so a workload that
/// writes one byte at a time cannot hold about a hundred times the cap.
const FOREGROUND_EVENT_OVERHEAD_BYTES: usize = 64;

#[derive(Clone, Debug)]
pub enum MainOutput {
    Stdout(Bytes),
    Stderr(Bytes),
    Exit(i32),
}

impl MainOutput {
    fn len(&self) -> usize {
        match self {
            Self::Stdout(data) | Self::Stderr(data) => data.len(),
            Self::Exit(_) => 0,
        }
    }
}

#[derive(Clone, Debug)]
struct SequencedOutput {
    sequence: u64,
    event: MainOutput,
}

#[derive(Debug)]
struct OutputLogState {
    events: VecDeque<SequencedOutput>,
    retained_bytes: usize,
    next_sequence: u64,
    /// Bytes kept before the oldest chunk is evicted.
    capacity: usize,
    /// Charged for every chunk on top of its bytes. Zero for a retained session.
    event_overhead: usize,
    /// The first subscriber of a foreground create starts at the first chunk ever published, so
    /// chunks evicted before it attached surface as a gap instead of looking like a complete
    /// stream. Cleared by that first subscribe: a later attach (for example a reconnect) gets
    /// the same replay window a retained session always had.
    replay_from_start: bool,
}

#[derive(Debug)]
struct OutputLog {
    state: Mutex<OutputLogState>,
    version: watch::Sender<u64>,
    terminal_reported: std::sync::atomic::AtomicBool,
    terminal_reported_notify: Notify,
}

impl OutputLog {
    fn new() -> Arc<Self> {
        let (version, _) = watch::channel(0);
        Arc::new(Self {
            state: Mutex::new(OutputLogState {
                events: VecDeque::new(),
                retained_bytes: 0,
                next_sequence: 0,
                capacity: OUTPUT_BUFFER_BYTES,
                event_overhead: 0,
                replay_from_start: false,
            }),
            version,
            terminal_reported: std::sync::atomic::AtomicBool::new(false),
            terminal_reported_notify: Notify::new(),
        })
    }

    fn publish(&self, event: MainOutput) {
        let version = {
            let mut state = self.state.lock().expect("main output log lock poisoned");
            let sequence = state.next_sequence;
            state.next_sequence = state
                .next_sequence
                .checked_add(1)
                .expect("main output sequence exhausted");
            state.retained_bytes += state.cost(&event);
            state.events.push_back(SequencedOutput { sequence, event });
            while state.retained_bytes > state.capacity {
                let Some(removed) = state.events.pop_front() else {
                    break;
                };
                state.retained_bytes = state
                    .retained_bytes
                    .saturating_sub(state.cost(&removed.event));
            }
            state.next_sequence
        };
        self.version.send_replace(version);
    }

    /// Retain `capacity` bytes and report, rather than hide, anything evicted before the first
    /// client attaches. Used for a foreground create, whose creating client attaches first.
    fn hold_for_foreground_client(&self, capacity: usize) {
        let mut state = self.state.lock().expect("main output log lock poisoned");
        state.capacity = capacity;
        state.event_overhead = FOREGROUND_EVENT_OVERHEAD_BYTES;
        // Chunks published before the mark are charged the same way, so eviction subtracts
        // exactly what was added.
        state.retained_bytes = state
            .events
            .iter()
            .map(|kept| state.cost(&kept.event))
            .sum();
        state.replay_from_start = true;
    }

    fn subscribe(self: &Arc<Self>) -> MainOutputCursor {
        let version = self.version.subscribe();
        let mut state = self.state.lock().expect("main output log lock poisoned");
        let next_sequence = if std::mem::take(&mut state.replay_from_start) {
            0
        } else {
            state.replay_window_start()
        };
        drop(state);
        MainOutputCursor {
            output: Arc::clone(self),
            next_sequence,
            version,
        }
    }
}

impl OutputLogState {
    /// What retaining `event` counts against `capacity`.
    fn cost(&self, event: &MainOutput) -> usize {
        event.len() + self.event_overhead
    }

    /// Sequence of the oldest chunk a late subscriber is replayed: the newest
    /// `OUTPUT_BUFFER_BYTES` of what is retained, which is everything retained under the
    /// default capacity.
    fn replay_window_start(&self) -> u64 {
        let mut bytes = 0usize;
        let mut start = self.next_sequence;
        for retained in self.events.iter().rev() {
            if bytes >= OUTPUT_BUFFER_BYTES {
                break;
            }
            bytes += retained.event.len();
            start = retained.sequence;
        }
        start
    }
}

#[derive(Debug)]
struct TerminalAttachmentState {
    active: usize,
    process_finished: bool,
    expectation: AttachmentExpectation,
    /// When the process finished with a declared attachment that had not opened.
    pending_since: Option<tokio::time::Instant>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AttachmentExpectation {
    None,
    /// A foreground client was declared but has not attached since the process finished.
    Pending,
    Satisfied,
    /// The declared client never attached within `UNOPENED_ATTACHMENT_TIMEOUT`.
    Expired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MainOutputLagged {
    pub skipped: u64,
}

pub struct MainOutputCursor {
    output: Arc<OutputLog>,
    next_sequence: u64,
    version: watch::Receiver<u64>,
}

impl MainOutputCursor {
    pub async fn recv(&mut self) -> Result<MainOutput, MainOutputLagged> {
        loop {
            let next = {
                let state = self
                    .output
                    .state
                    .lock()
                    .expect("main output log lock poisoned");
                let oldest = state
                    .events
                    .front()
                    .map_or(state.next_sequence, |event| event.sequence);
                if self.next_sequence < oldest {
                    let skipped = oldest - self.next_sequence;
                    self.next_sequence = oldest;
                    return Err(MainOutputLagged { skipped });
                }
                if self.next_sequence >= state.next_sequence {
                    None
                } else {
                    let offset = usize::try_from(self.next_sequence - oldest)
                        .expect("main output cursor offset exceeds usize");
                    let event = state
                        .events
                        .get(offset)
                        .expect("main output cursor references retained event")
                        .event
                        .clone();
                    self.next_sequence += 1;
                    Some(event)
                }
            };
            if let Some(event) = next {
                return Ok(event);
            }
            // The log owns a sender for the cursor lifetime, so closure is not
            // expected. A changed version means there is another event to read.
            let _ = self.version.changed().await;
        }
    }
}

pub struct MainSession {
    terminal: bool,
    /// The session's own sender into the process's stdin writer. Dropping it (with every
    /// attachment's clone) ends stdin once the bytes already accepted have been written.
    input: Mutex<Option<tokio::sync::mpsc::Sender<Vec<u8>>>>,
    /// A client's end of input ends the process's stdin (one-shot foreground create).
    foreground_create: std::sync::atomic::AtomicBool,
    /// Set once the first attachment of a foreground create has claimed the client role.
    foreground_client_claimed: std::sync::atomic::AtomicBool,
    output: Arc<OutputLog>,
    input_owner: Mutex<Option<u64>>,
    next_owner: AtomicU64,
    boundary_process: Option<Arc<dyn BoundaryProcess>>,
    boundary_terminal: Option<Arc<dyn BoundaryTerminal>>,
    readers_remaining: AtomicUsize,
    readers_done: Notify,
    finished: std::sync::atomic::AtomicBool,
    terminal_attachments: Mutex<TerminalAttachmentState>,
    terminal_attachments_done: Notify,
}

impl MainSession {
    const REMOTE_OUTPUT_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
    /// How long a declared foreground client may stay unattached after the process has finished.
    /// The CLI attaches within seconds of the sandbox being ready (its own relay-registration
    /// budget is 5 s), so a client still missing after this has gone (killed, connection lost).
    /// Without a bound its sandbox would wait for it forever and an ephemeral create would never
    /// be cleaned up.
    const UNOPENED_ATTACHMENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
    #[cfg(test)]
    pub fn inert() -> Arc<Self> {
        Self::inert_with_input().0
    }

    #[cfg(test)]
    pub fn inert_with_input() -> (Arc<Self>, tokio::sync::mpsc::Receiver<Vec<u8>>) {
        let (input, input_rx) = tokio::sync::mpsc::channel(64);
        let session = Arc::new(Self {
            terminal: false,
            input: Mutex::new(Some(input)),
            foreground_create: std::sync::atomic::AtomicBool::new(false),
            foreground_client_claimed: std::sync::atomic::AtomicBool::new(false),
            output: OutputLog::new(),
            input_owner: Mutex::new(None),
            next_owner: AtomicU64::new(1),
            boundary_process: None,
            boundary_terminal: None,
            readers_remaining: AtomicUsize::new(0),
            readers_done: Notify::new(),
            finished: std::sync::atomic::AtomicBool::new(false),
            terminal_attachments: Mutex::new(TerminalAttachmentState {
                active: 0,
                process_finished: false,
                expectation: AttachmentExpectation::None,
                pending_since: None,
            }),
            terminal_attachments_done: Notify::new(),
        });
        (session, input_rx)
    }

    /// Build the control-side multiplexer around a boundary-owned admitted
    /// process. Process lifecycle and PTY operations remain delegated to the
    /// boundary process handle.
    #[must_use]
    pub fn from_boundary(
        attachment: ProcessAttachment,
        process: Arc<dyn BoundaryProcess>,
    ) -> Arc<Self> {
        let ProcessAttachment {
            stdin,
            stdout,
            stderr,
            terminal,
        } = attachment;
        let terminal_mode = terminal.is_some();
        let (input, mut input_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let session = Arc::new(Self {
            terminal: terminal_mode,
            input: Mutex::new(Some(input)),
            foreground_create: std::sync::atomic::AtomicBool::new(false),
            foreground_client_claimed: std::sync::atomic::AtomicBool::new(false),
            output: OutputLog::new(),
            input_owner: Mutex::new(None),
            next_owner: AtomicU64::new(1),
            boundary_process: Some(process),
            boundary_terminal: terminal,
            readers_remaining: AtomicUsize::new(if terminal_mode { 1 } else { 2 }),
            readers_done: Notify::new(),
            finished: std::sync::atomic::AtomicBool::new(false),
            terminal_attachments: Mutex::new(TerminalAttachmentState {
                active: 0,
                process_finished: false,
                expectation: AttachmentExpectation::None,
                pending_since: None,
            }),
            terminal_attachments_done: Notify::new(),
        });
        let stdout_session = Arc::clone(&session);
        tokio::spawn(async move {
            let mut stdout = stdout;
            let mut buffer = [0u8; 4096];
            loop {
                match stdout.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => stdout_session
                        .publish(MainOutput::Stdout(Bytes::copy_from_slice(&buffer[..read]))),
                }
            }
            stdout_session.reader_finished();
        });
        if let Some(mut stderr) = stderr {
            let stderr_session = Arc::clone(&session);
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    match stderr.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => stderr_session
                            .publish(MainOutput::Stderr(Bytes::copy_from_slice(&buffer[..read]))),
                    }
                }
                stderr_session.reader_finished();
            });
        }
        tokio::spawn(async move {
            let mut stdin = stdin;
            // `recv` returns every byte accepted before the last sender was dropped, so a
            // closed input still drains first; then stdin is closed so the process sees EOF.
            while let Some(data) = input_rx.recv().await {
                if stdin.write_all(&data).await.is_err() {
                    break;
                }
                let _ = stdin.flush().await;
            }
            let _ = stdin.shutdown().await;
        });
        session
    }

    #[cfg(all(test, unix))]
    pub(crate) fn publish_test_output(&self, data: &'static [u8]) {
        self.publish(MainOutput::Stdout(Bytes::from_static(data)));
    }

    fn publish(&self, event: MainOutput) {
        self.output.publish(event);
    }

    fn reader_finished(&self) {
        if self.readers_remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.readers_done.notify_waiters();
        }
    }

    /// Publish the terminal event and retain the transport only when a real
    /// foreground attachment exists or the creating client declared one.
    ///
    /// Returns whether terminal delivery must complete before shutdown.
    pub async fn finish(&self, exit_code: i32, attachment_expected: bool) -> bool {
        self.wait_for_output_readers().await;
        self.complete_finish(exit_code, attachment_expected)
    }

    /// Finish a remotely owned process without allowing descendants that keep
    /// inherited output descriptors open to block terminal publication forever.
    pub async fn finish_remote(&self, exit_code: i32, attachment_expected: bool) -> bool {
        self.finish_remote_with_timeout(
            exit_code,
            attachment_expected,
            Self::REMOTE_OUTPUT_DRAIN_TIMEOUT,
        )
        .await
    }

    async fn finish_remote_with_timeout(
        &self,
        exit_code: i32,
        attachment_expected: bool,
        timeout: std::time::Duration,
    ) -> bool {
        let _ = tokio::time::timeout(timeout, self.wait_for_output_readers()).await;
        self.complete_finish(exit_code, attachment_expected)
    }

    async fn wait_for_output_readers(&self) {
        let notified = self.readers_done.notified();
        if self.readers_remaining.load(Ordering::Acquire) != 0 {
            notified.await;
        }
    }

    fn complete_finish(&self, exit_code: i32, attachment_expected: bool) -> bool {
        let delivery_pending = {
            let mut state = self
                .terminal_attachments
                .lock()
                .expect("terminal attachment lock poisoned");
            state.process_finished = true;
            state.expectation = if attachment_expected {
                if state.active == 0 && state.expectation != AttachmentExpectation::Satisfied {
                    state.pending_since = Some(tokio::time::Instant::now());
                    AttachmentExpectation::Pending
                } else {
                    AttachmentExpectation::Satisfied
                }
            } else {
                AttachmentExpectation::None
            };
            attachment_expected || state.active != 0
        };
        self.finished.store(true, Ordering::Release);
        self.publish(MainOutput::Exit(exit_code));
        delivery_pending
    }

    pub fn subscribe(&self) -> MainOutputCursor {
        self.output.subscribe()
    }

    /// Return the bounded output sequence range currently retained for a
    /// replacement supervisor. A nonzero first sequence is an explicit
    /// truncation watermark rather than silent data loss.
    #[must_use]
    pub fn output_window(&self) -> (u64, u64, bool) {
        let state = self
            .output
            .state
            .lock()
            .expect("main output log lock poisoned");
        let first_sequence = state
            .events
            .front()
            .map_or(state.next_sequence, |event| event.sequence);
        (first_sequence, state.next_sequence, first_sequence != 0)
    }

    /// Wait until the gateway durably acknowledges the main-process result.
    pub async fn wait_for_terminal_reported(&self) {
        let notified = self.output.terminal_reported_notify.notified();
        if self.output.terminal_reported.load(Ordering::Acquire) {
            return;
        }
        notified.await;
    }

    /// Release attached clients to receive their SSH exit status after the
    /// durable sandbox phase and exit code have been recorded.
    pub fn mark_terminal_reported(&self) {
        self.output.terminal_reported.store(true, Ordering::Release);
        self.output.terminal_reported_notify.notify_waiters();
    }

    /// Register a foreground main attachment while the process is live.
    pub fn begin_terminal_attachment(&self) -> Result<(), &'static str> {
        let mut state = self
            .terminal_attachments
            .lock()
            .expect("terminal attachment lock poisoned");
        if state.process_finished && state.expectation != AttachmentExpectation::Pending {
            return Err("canonical main process already finished");
        }
        state.active = state
            .active
            .checked_add(1)
            .expect("terminal attachment count exhausted");
        state.expectation = AttachmentExpectation::Satisfied;
        self.terminal_attachments_done.notify_waiters();
        Ok(())
    }

    /// Release a foreground main attachment after its SSH channel closes.
    pub fn end_terminal_attachment(&self) {
        let completed = {
            let mut state = self
                .terminal_attachments
                .lock()
                .expect("terminal attachment lock poisoned");
            debug_assert!(state.active != 0, "terminal attachment count underflow");
            if state.active == 0 {
                return;
            }
            state.active -= 1;
            state.active == 0
        };
        if completed {
            self.terminal_attachments_done.notify_waiters();
        }
    }

    /// Wait for the declared foreground attachment to start, then for every
    /// accepted attachment to close naturally. A declared attachment that never
    /// opens is given up on after `UNOPENED_ATTACHMENT_TIMEOUT`; once a client has
    /// attached the wait is natural and has no deadline.
    pub async fn wait_for_terminal_attachments(&self) {
        loop {
            let notified = self.terminal_attachments_done.notified();
            let (complete, give_up_at) = {
                let state = self
                    .terminal_attachments
                    .lock()
                    .expect("terminal attachment lock poisoned");
                let pending = state.expectation == AttachmentExpectation::Pending;
                (
                    state.active == 0 && !pending,
                    // Only a foreground create gives up on its client; every other session
                    // keeps waiting for it, as it always did.
                    (pending && self.foreground_create()).then(|| {
                        state
                            .pending_since
                            .unwrap_or_else(tokio::time::Instant::now)
                            + Self::UNOPENED_ATTACHMENT_TIMEOUT
                    }),
                )
            };
            if complete {
                return;
            }
            match give_up_at {
                Some(deadline) => {
                    if tokio::time::timeout_at(deadline, notified).await.is_err() {
                        self.expire_unopened_attachment();
                    }
                }
                None => notified.await,
            }
        }
    }

    /// Stop waiting for a declared attachment that never opened. A client that attaches
    /// after this is refused as for any finished process and reads the recorded result.
    fn expire_unopened_attachment(&self) {
        let expired = {
            let mut state = self
                .terminal_attachments
                .lock()
                .expect("terminal attachment lock poisoned");
            if state.expectation == AttachmentExpectation::Pending && state.active == 0 {
                state.expectation = AttachmentExpectation::Expired;
                true
            } else {
                false
            }
        };
        if expired {
            tracing::warn!(
                timeout_secs = Self::UNOPENED_ATTACHMENT_TIMEOUT.as_secs(),
                "foreground client never attached to the finished main process; releasing it"
            );
            self.terminal_attachments_done.notify_waiters();
        }
    }

    pub fn acquire_input(&self) -> Result<(u64, tokio::sync::mpsc::Sender<Vec<u8>>), &'static str> {
        let mut owner = self.input_owner.lock().expect("main input lock poisoned");
        if owner.is_some() {
            return Err("canonical main process already has an input owner");
        }
        let sender = self
            .input
            .lock()
            .expect("main input sender lock poisoned")
            .clone()
            .ok_or("canonical process stdin is closed")?;
        let id = self.next_owner.fetch_add(1, Ordering::Relaxed);
        *owner = Some(id);
        Ok((id, sender))
    }

    pub fn release_input(&self, id: u64) {
        let mut owner = self.input_owner.lock().expect("main input lock poisoned");
        if *owner == Some(id) {
            *owner = None;
        }
    }

    /// Mark this session as the main process of a foreground create on a backend that opts in.
    /// The client that creates it attaches for the run, so its end of input is the end of the
    /// process's stdin (`cmd < file`), and output is retained generously with anything evicted
    /// before that client attaches reported to it as lost. A later attach (a reconnect) is
    /// replayed the window a retained session always had. Terminal sessions are retained
    /// across attachments and are never marked.
    pub fn mark_foreground_create(&self) {
        self.mark_foreground_create_with_output(FOREGROUND_OUTPUT_BUFFER_BYTES);
    }

    pub(crate) fn mark_foreground_create_with_output(&self, output_bytes: usize) {
        if !self.terminal {
            self.foreground_create.store(true, Ordering::Release);
            self.output.hold_for_foreground_client(output_bytes);
        }
    }

    #[must_use]
    pub fn foreground_create(&self) -> bool {
        self.foreground_create.load(Ordering::Acquire)
    }

    /// Claim the role of the client that created a foreground create: true once, for the first
    /// attachment only. Only that client's end of input is the end of the process's stdin, and
    /// only its input is passed through untouched. A later attachment (a reconnect, or an
    /// unrelated `sandbox connect`) behaves as it does for any retained session.
    #[must_use]
    pub fn claim_foreground_client(&self) -> bool {
        self.foreground_create() && !self.foreground_client_claimed.swap(true, Ordering::AcqRel)
    }

    /// End the process's stdin on behalf of the input owner `id`: release its lease and drop the
    /// session's sender. Bytes already accepted are still written before stdin is closed, and no
    /// later attachment can take the input. A caller that is not the owner changes nothing.
    pub fn close_input(&self, id: u64) {
        let mut owner = self.input_owner.lock().expect("main input lock poisoned");
        if *owner == Some(id) {
            *owner = None;
            self.input
                .lock()
                .expect("main input sender lock poisoned")
                .take();
        }
    }

    pub async fn resize(&self, columns: u32, rows: u32, _pixel_width: u32, _pixel_height: u32) {
        if let Some(terminal) = self.boundary_terminal.as_ref() {
            let _ = terminal
                .resize(
                    u16::try_from(columns.max(1)).unwrap_or(u16::MAX),
                    u16::try_from(rows.max(1)).unwrap_or(u16::MAX),
                )
                .await;
        }
    }

    /// Delegate process-group signaling to the isolation backend.
    pub async fn signal_boundary_group(&self, signal: BoundarySignal) -> Result<(), String> {
        let process = self
            .boundary_process
            .as_ref()
            .ok_or_else(|| "no boundary process is attached".to_string())?;
        process
            .signal(signal)
            .await
            .map_err(|error| error.to_string())
    }

    #[must_use]
    pub const fn terminal(&self) -> bool {
        self.terminal
    }

    #[must_use]
    pub fn finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_isolation_interface::contract::{
        BackendError, BoundaryExitStatus, BoundaryInput, BoundaryOutput,
    };

    struct TestBoundaryProcess {
        signals: Mutex<Vec<BoundarySignal>>,
    }

    #[async_trait::async_trait]
    impl BoundaryProcess for TestBoundaryProcess {
        async fn wait(&self) -> Result<BoundaryExitStatus, BackendError> {
            Ok(BoundaryExitStatus::Exited(0))
        }

        async fn signal(&self, signal: BoundarySignal) -> Result<(), BackendError> {
            self.signals.lock().unwrap().push(signal);
            Ok(())
        }

        async fn terminate(&self) -> Result<(), BackendError> {
            Ok(())
        }
    }

    struct TestBoundaryTerminal {
        size: Mutex<Option<(u16, u16)>>,
    }

    #[async_trait::async_trait]
    impl BoundaryTerminal for TestBoundaryTerminal {
        async fn resize(&self, cols: u16, rows: u16) -> Result<(), BackendError> {
            *self.size.lock().unwrap() = Some((cols, rows));
            Ok(())
        }
    }

    #[tokio::test]
    async fn boundary_attachment_drives_main_io_signal_and_terminal() {
        let (stdin, mut stdin_peer) = tokio::io::duplex(1024);
        let (stdout, mut stdout_peer) = tokio::io::duplex(1024);
        let process = Arc::new(TestBoundaryProcess {
            signals: Mutex::new(Vec::new()),
        });
        let terminal = Arc::new(TestBoundaryTerminal {
            size: Mutex::new(None),
        });
        let stdin: BoundaryInput = Box::new(stdin);
        let stdout: BoundaryOutput = Box::new(stdout);
        let attachment = ProcessAttachment {
            stdin,
            stdout,
            stderr: None,
            terminal: Some(terminal.clone()),
        };
        let session = MainSession::from_boundary(attachment, process.clone());
        let mut output = session.subscribe();

        stdout_peer.write_all(b"ready\n").await.unwrap();
        assert!(matches!(
            output.recv().await.unwrap(),
            MainOutput::Stdout(data) if data == b"ready\n"[..]
        ));

        let (_owner, input) = session.acquire_input().unwrap();
        input.send(b"hello\n".to_vec()).await.unwrap();
        let mut received = [0_u8; 6];
        stdin_peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"hello\n");

        session.resize(120, 40, 0, 0).await;
        assert_eq!(*terminal.size.lock().unwrap(), Some((120, 40)));
        session
            .signal_boundary_group(BoundarySignal::Int)
            .await
            .unwrap();
        assert_eq!(*process.signals.lock().unwrap(), vec![BoundarySignal::Int]);
    }

    fn plain_session() -> (
        Arc<MainSession>,
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
    ) {
        let (stdin, stdin_peer) = tokio::io::duplex(64 * 1024);
        let (stdout, stdout_peer) = tokio::io::duplex(1024);
        let stdin: BoundaryInput = Box::new(stdin);
        let stdout: BoundaryOutput = Box::new(stdout);
        let session = MainSession::from_boundary(
            ProcessAttachment {
                stdin,
                stdout,
                stderr: None,
                terminal: None,
            },
            Arc::new(TestBoundaryProcess {
                signals: Mutex::new(Vec::new()),
            }),
        );
        (session, stdin_peer, stdout_peer)
    }

    const STDIN_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

    #[tokio::test]
    async fn close_input_ends_stdin_after_the_accepted_bytes_are_written() {
        let (session, mut peer, _stdout) = plain_session();
        let (owner, input) = session.acquire_input().unwrap();
        input.send(b"b\n".to_vec()).await.unwrap();
        input.send(b"a\n".to_vec()).await.unwrap();
        session.close_input(owner);
        drop(input);
        let mut received = Vec::new();
        tokio::time::timeout(STDIN_WAIT, peer.read_to_end(&mut received))
            .await
            .expect("the process must see EOF on stdin")
            .unwrap();
        assert_eq!(
            received, b"b\na\n",
            "every accepted byte arrives before EOF"
        );
    }

    #[tokio::test]
    async fn release_input_keeps_stdin_open_for_a_replacement_attachment() {
        let (session, mut peer, _stdout) = plain_session();
        let (owner, input) = session.acquire_input().unwrap();
        input.send(b"x".to_vec()).await.unwrap();
        session.release_input(owner);
        drop(input);
        let mut byte = [0_u8; 1];
        peer.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"x");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), peer.read(&mut byte))
                .await
                .is_err(),
            "a released lease must not close the process's stdin"
        );
        let (_next, input) = session
            .acquire_input()
            .expect("a replacement can take over");
        input.send(b"y".to_vec()).await.unwrap();
        peer.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"y");
    }

    #[tokio::test]
    async fn close_input_refuses_a_later_attachment() {
        let (session, _peer, _stdout) = plain_session();
        let (owner, _input) = session.acquire_input().unwrap();
        session.close_input(owner);
        assert_eq!(
            session.acquire_input().err(),
            Some("canonical process stdin is closed")
        );
    }

    #[tokio::test]
    async fn close_input_by_a_caller_that_is_not_the_owner_changes_nothing() {
        let (session, mut peer, _stdout) = plain_session();
        let (owner, input) = session.acquire_input().unwrap();
        session.close_input(owner + 1);
        assert_eq!(
            session.acquire_input().err(),
            Some("canonical main process already has an input owner"),
            "the owner still holds the lease"
        );
        input.send(b"z".to_vec()).await.unwrap();
        let mut byte = [0_u8; 1];
        peer.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"z");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), peer.read(&mut byte))
                .await
                .is_err(),
            "stdin stays open"
        );
    }

    #[tokio::test]
    async fn terminal_sessions_never_mark_foreground_create() {
        let (stdin, _stdin_peer) = tokio::io::duplex(1024);
        let (stdout, _stdout_peer) = tokio::io::duplex(1024);
        let stdin: BoundaryInput = Box::new(stdin);
        let stdout: BoundaryOutput = Box::new(stdout);
        let terminal = MainSession::from_boundary(
            ProcessAttachment {
                stdin,
                stdout,
                stderr: None,
                terminal: Some(Arc::new(TestBoundaryTerminal {
                    size: Mutex::new(None),
                })),
            },
            Arc::new(TestBoundaryProcess {
                signals: Mutex::new(Vec::new()),
            }),
        );
        terminal.mark_foreground_create();
        assert!(
            !terminal.foreground_create(),
            "a terminal session is retained"
        );
        let (plain, _peer, _stdout) = plain_session();
        assert!(
            !plain.foreground_create(),
            "off until a one-shot create enables it"
        );
        plain.mark_foreground_create();
        assert!(plain.foreground_create());
    }

    #[test]
    fn input_lease_has_one_owner_and_can_be_reacquired() {
        let session = MainSession::inert();
        let (first, _) = session.acquire_input().expect("first owner");
        assert!(session.acquire_input().is_err());

        session.release_input(first);
        let (second, _) = session.acquire_input().expect("replacement owner");
        assert_ne!(first, second);
    }

    #[tokio::test]
    async fn subscribers_receive_replay_then_live_output() {
        let session = MainSession::inert();
        session.publish(MainOutput::Stdout(Bytes::from_static(b"before")));

        let mut output = session.subscribe();
        assert!(matches!(
            output.recv().await.expect("replayed output"),
            MainOutput::Stdout(data) if data == b"before"[..]
        ));

        session.publish(MainOutput::Stderr(Bytes::from_static(b"after")));
        assert!(matches!(
            output.recv().await.expect("live output"),
            MainOutput::Stderr(data) if data == b"after"[..]
        ));
    }

    #[tokio::test]
    async fn finish_without_attachment_does_not_defer_shutdown() {
        let session = MainSession::inert();
        assert!(!session.finish(0, false).await);
        assert!(session.finished());
        assert!(session.begin_terminal_attachment().is_err());
    }

    #[tokio::test]
    async fn terminal_report_acknowledgement_is_independent_from_delivery() {
        let session = MainSession::inert();

        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                session.wait_for_terminal_reported(),
            )
            .await
            .is_err(),
            "draining output must not imply durable gateway persistence"
        );

        session.mark_terminal_reported();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            session.wait_for_terminal_reported(),
        )
        .await
        .expect("durable report acknowledgement should wake waiter");
    }

    #[tokio::test]
    async fn finish_waits_for_an_active_attachment_to_close_naturally() {
        let session = MainSession::inert();
        session
            .begin_terminal_attachment()
            .expect("begin terminal attachment");
        assert!(session.finish(0, false).await);

        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                session.wait_for_terminal_attachments(),
            )
            .await
            .is_err(),
            "an active attachment must keep terminal delivery open"
        );

        session.end_terminal_attachment();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            session.wait_for_terminal_attachments(),
        )
        .await
        .expect("closing the attachment should wake the waiter");
    }

    #[tokio::test]
    async fn remote_finish_bounds_output_drain_before_publishing_exit() {
        let mut session = MainSession::inert();
        Arc::get_mut(&mut session)
            .expect("sole test session reference")
            .readers_remaining = AtomicUsize::new(1);
        let mut output = session.subscribe();

        session
            .finish_remote_with_timeout(19, false, std::time::Duration::from_millis(10))
            .await;

        assert!(matches!(
            output
                .recv()
                .await
                .expect("terminal status after bounded drain"),
            MainOutput::Exit(19)
        ));
    }

    #[tokio::test]
    async fn declared_attachment_waits_for_connection_then_natural_close() {
        let session = MainSession::inert();
        assert!(session.finish(0, true).await);

        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                session.wait_for_terminal_attachments(),
            )
            .await
            .is_err(),
            "declared attachment must connect before delivery is complete"
        );

        session
            .begin_terminal_attachment()
            .expect("declared post-exit attachment");
        session.end_terminal_attachment();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            session.wait_for_terminal_attachments(),
        )
        .await
        .expect("natural attachment close should complete delivery");
    }

    const UNOPENED: std::time::Duration = MainSession::UNOPENED_ATTACHMENT_TIMEOUT;

    fn numbered_chunk(index: u32) -> MainOutput {
        let mut chunk = vec![b'x'; 1024];
        chunk[..4].copy_from_slice(&index.to_be_bytes());
        MainOutput::Stdout(Bytes::from(chunk))
    }

    fn chunk_index(event: &MainOutput) -> u32 {
        match event {
            MainOutput::Stdout(data) => u32::from_be_bytes(data[..4].try_into().unwrap()),
            other => panic!("expected stdout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn foreground_create_keeps_output_written_before_the_client_attaches() {
        let session = MainSession::inert();
        session.mark_foreground_create();
        // 4 MiB with nobody attached: four times the retention of a retained session.
        for index in 0..4096 {
            session.publish(numbered_chunk(index));
        }
        let mut cursor = session.subscribe();
        for expected in 0..4096 {
            let event = cursor.recv().await.expect("no chunk may be lost");
            assert_eq!(chunk_index(&event), expected, "first to last, in order");
        }
    }

    #[tokio::test]
    async fn foreground_create_reports_output_evicted_before_the_client_attached() {
        let session = MainSession::inert();
        session.mark_foreground_create_with_output(64 * 1024);
        for index in 0..200 {
            session.publish(numbered_chunk(index));
        }
        let mut cursor = session.subscribe();
        let lagged = cursor
            .recv()
            .await
            .expect_err("a gap at the start must be reported, not hidden");
        // Each 1 KiB chunk costs 1024 + 64 bytes, so 60 of them fit in 64 KiB.
        assert_eq!(lagged.skipped, 200 - 60, "the chunks that no longer fit");
        // After the report the retained tail is still delivered in order.
        assert_eq!(chunk_index(&cursor.recv().await.unwrap()), 200 - 60);
    }

    fn retained_events(session: &MainSession) -> usize {
        session
            .output
            .state
            .lock()
            .expect("output log lock")
            .events
            .len()
    }

    #[tokio::test]
    async fn foreground_output_cap_counts_the_memory_each_chunk_costs_not_only_its_bytes() {
        let session = MainSession::inert();
        session.mark_foreground_create_with_output(64 * 1024);
        // A workload writing one byte at a time: 100,000 chunks, 100,000 payload bytes. Each chunk
        // is a separate allocation plus a log entry, so counting only the payload would keep
        // all 64 Ki of the newest chunks (and about 100x the cap in memory).
        for _ in 0..100_000 {
            session.publish(MainOutput::Stdout(Bytes::from_static(b"x")));
        }
        assert!(
            retained_events(&session) <= 64 * 1024 / 64,
            "retained {} chunks for a 64 KiB cap",
            retained_events(&session)
        );
    }

    #[tokio::test]
    async fn foreground_output_cap_still_holds_chunks_that_fit_with_their_overhead() {
        let session = MainSession::inert();
        session.mark_foreground_create_with_output(64 * 1024);
        // Large chunks are dominated by their payload: two 30 KiB chunks fit in 64 KiB.
        session.publish(MainOutput::Stdout(Bytes::from(vec![b'a'; 30 * 1024])));
        session.publish(MainOutput::Stderr(Bytes::from(vec![b'b'; 30 * 1024])));
        assert_eq!(retained_events(&session), 2);
        let mut cursor = session.subscribe();
        assert!(cursor.recv().await.is_ok(), "nothing was evicted");
    }

    #[tokio::test]
    async fn retained_session_keeps_counting_only_payload_bytes() {
        let session = MainSession::inert();
        // Not a foreground create: the existing 1 MiB payload accounting is unchanged.
        for _ in 0..100_000 {
            session.publish(MainOutput::Stdout(Bytes::from_static(b"x")));
        }
        assert_eq!(retained_events(&session), 100_000);
    }

    #[tokio::test]
    async fn a_later_attach_to_a_foreground_create_gets_the_normal_replay_window() {
        let session = MainSession::inert();
        session.mark_foreground_create();
        for index in 0..4096 {
            session.publish(numbered_chunk(index));
        }
        // The creating client reads from the very first chunk.
        let mut first = session.subscribe();
        assert_eq!(chunk_index(&first.recv().await.unwrap()), 0);
        // A reconnect after that is not replayed 4 MiB again, only the usual 1 MiB window.
        let mut later = session.subscribe();
        assert_eq!(
            chunk_index(&later.recv().await.unwrap()),
            4096 - 1024,
            "newest 1 MiB, as a retained session replays"
        );
    }

    #[tokio::test]
    async fn retained_session_still_replays_from_the_oldest_retained_chunk() {
        let session = MainSession::inert();
        for index in 0..2048 {
            session.publish(numbered_chunk(index));
        }
        let mut cursor = session.subscribe();
        let first = cursor
            .recv()
            .await
            .expect("a retained session replays what it has");
        assert_eq!(
            chunk_index(&first),
            2048 - 1024,
            "1 MiB window, oldest first, no error"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn declared_attachment_that_never_opens_expires_so_delivery_can_finish() {
        let session = MainSession::inert();
        session.mark_foreground_create();
        assert!(session.finish(0, true).await);

        assert!(
            tokio::time::timeout(
                UNOPENED.saturating_sub(std::time::Duration::from_secs(1)),
                session.wait_for_terminal_attachments()
            )
            .await
            .is_err(),
            "a client still has its whole window to attach"
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            session.wait_for_terminal_attachments(),
        )
        .await
        .expect("a client that never attaches must not hold delivery forever");
    }

    #[tokio::test(start_paused = true)]
    async fn attachment_after_the_window_is_refused_as_finished() {
        let session = MainSession::inert();
        session.mark_foreground_create();
        assert!(session.finish(0, true).await);
        tokio::time::timeout(
            UNOPENED + std::time::Duration::from_secs(5),
            session.wait_for_terminal_attachments(),
        )
        .await
        .expect("the wait for a missing client must end");
        assert_eq!(
            session.begin_terminal_attachment(),
            Err("canonical main process already finished"),
            "a late client reads the recorded result instead"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn declared_attachment_of_a_session_that_is_not_a_foreground_create_never_expires() {
        // Backends that did not opt in keep waiting for their client as long as they always did.
        let session = MainSession::inert();
        assert!(session.finish(0, true).await);
        assert!(
            tokio::time::timeout(UNOPENED * 4, session.wait_for_terminal_attachments())
                .await
                .is_err(),
            "an unmarked session has no deadline for its declared client"
        );
        session
            .begin_terminal_attachment()
            .expect("a client attaching long after the workload finished still gets its result");
    }

    #[tokio::test(start_paused = true)]
    async fn attachment_within_the_window_is_waited_for_without_a_deadline() {
        let session = MainSession::inert();
        assert!(session.finish(0, true).await);
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        session
            .begin_terminal_attachment()
            .expect("attaching inside the window works");
        assert!(
            tokio::time::timeout(UNOPENED * 4, session.wait_for_terminal_attachments())
                .await
                .is_err(),
            "an attached client is never given up on"
        );
        session.end_terminal_attachment();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            session.wait_for_terminal_attachments(),
        )
        .await
        .expect("closing the attachment completes delivery");
    }

    #[tokio::test(start_paused = true)]
    async fn no_declared_attachment_means_no_wait_and_no_deadline() {
        let session = MainSession::inert();
        assert!(!session.finish(0, false).await);
        tokio::time::timeout(
            std::time::Duration::from_millis(1),
            session.wait_for_terminal_attachments(),
        )
        .await
        .expect("nothing was declared, so nothing is waited for");
    }

    #[tokio::test]
    async fn exit_is_retained_in_the_output_log() {
        let session = MainSession::inert();
        let _ = session.finish(0, false).await;

        let mut output = session.subscribe();
        assert!(matches!(
            output.recv().await.expect("replayed exit"),
            MainOutput::Exit(0)
        ));
    }

    #[tokio::test]
    async fn slow_subscriber_reports_evicted_events_then_resumes() {
        let session = MainSession::inert();
        let mut output = session.subscribe();
        let chunk = Bytes::from(vec![0; 4096]);
        for _ in 0..=(OUTPUT_BUFFER_BYTES / chunk.len()) {
            session.publish(MainOutput::Stdout(chunk.clone()));
        }

        let lag = output.recv().await.expect_err("oldest event was evicted");
        assert_eq!(lag.skipped, 1);
        assert!(matches!(
            output.recv().await.expect("resume at oldest retained event"),
            MainOutput::Stdout(data) if data.len() == chunk.len()
        ));
    }

    #[tokio::test]
    async fn signaling_without_boundary_is_rejected() {
        let session = MainSession::inert();
        assert_eq!(
            session
                .signal_boundary_group(BoundarySignal::Term)
                .await
                .unwrap_err(),
            "no boundary process is attached"
        );
    }
}
