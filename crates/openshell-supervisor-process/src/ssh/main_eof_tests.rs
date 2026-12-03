// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End of input on the canonical main channel, driven through a real SSH client.
//!
//! A one-shot foreground create attaches exactly one client, so that client's EOF must end the
//! process's stdin (`cmd < file`). A retained main session keeps its stdin open across
//! attachments, so EOF only releases the input lease there.

use super::*;
use openshell_isolation_interface::contract::{
    BackendError, BoundaryDuplexStream, BoundaryExec, BoundaryExitStatus, BoundaryInput,
    BoundaryLoopbackConnector, BoundaryOutput, BoundaryProcess, BoundarySignal, ExecSession,
    ExecSpec, LoopbackTarget, ProcessAttachment,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(300);

struct NoForward;

#[async_trait::async_trait]
impl BoundaryLoopbackConnector for NoForward {
    async fn connect(
        &self,
        _target: LoopbackTarget,
    ) -> std::result::Result<BoundaryDuplexStream, BackendError> {
        Err(BackendError::Unsupported(
            "forwarding is not used here".into(),
        ))
    }
}

struct NoExec;

#[async_trait::async_trait]
impl BoundaryExec for NoExec {
    async fn exec(&self, _spec: ExecSpec) -> std::result::Result<ExecSession, BackendError> {
        Err(BackendError::Unsupported("exec is not used here".into()))
    }
}

struct IdleProcess;

#[async_trait::async_trait]
impl BoundaryProcess for IdleProcess {
    async fn wait(&self) -> std::result::Result<BoundaryExitStatus, BackendError> {
        Ok(BoundaryExitStatus::Exited(0))
    }

    async fn signal(&self, _signal: BoundarySignal) -> std::result::Result<(), BackendError> {
        Ok(())
    }

    async fn terminate(&self) -> std::result::Result<(), BackendError> {
        Ok(())
    }
}

struct AcceptAnyKey;

impl russh::client::Handler for AcceptAnyKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(true)
    }
}

struct Harness {
    main: Arc<MainSession>,
    /// The process's stdin as the workload would read it.
    process_stdin: tokio::io::DuplexStream,
    process_stdout_writer: tokio::io::DuplexStream,
    process_stderr_peer: Option<tokio::io::DuplexStream>,
    client: russh::client::Handle<AcceptAnyKey>,
}

/// A supervisor SSH handler serving one client. `one_shot` marks the main session as a
/// foreground create (client EOF ends stdin), as the supervisor does at startup.
async fn harness(one_shot: bool) -> Harness {
    let (stdin, process_stdin) = tokio::io::duplex(256 * 1024);
    let (stdout, process_stdout) = tokio::io::duplex(1024);
    let (stderr, process_stderr) = tokio::io::duplex(1024);
    let stdin: BoundaryInput = Box::new(stdin);
    let stdout: BoundaryOutput = Box::new(stdout);
    let stderr: BoundaryOutput = Box::new(stderr);
    let main = MainSession::from_boundary(
        ProcessAttachment {
            stdin,
            stdout,
            stderr: Some(stderr),
            terminal: None,
        },
        Arc::new(IdleProcess),
    );
    if one_shot {
        main.mark_foreground_create();
    }
    let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
    let config =
        ssh_server_config(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
    let server_main = main.clone();
    tokio::spawn(async move {
        let _ = handle_connection(
            server_stream,
            config,
            Arc::new(NoForward),
            Arc::new(NoExec),
            Some(server_main),
            Duration::from_secs(30),
        )
        .await;
    });
    let mut client = russh::client::connect_stream(
        Arc::new(russh::client::Config::default()),
        client_stream,
        AcceptAnyKey,
    )
    .await
    .unwrap();
    assert!(matches!(
        client.authenticate_none("sandbox").await.unwrap(),
        russh::client::AuthResult::Success
    ));
    Harness {
        main,
        process_stdin,
        process_stdout_writer: process_stdout,
        process_stderr_peer: Some(process_stderr),
        client,
    }
}

async fn attach(
    client: &russh::client::Handle<AcceptAnyKey>,
) -> russh::Channel<russh::client::Msg> {
    let mut channel = client.channel_open_session().await.unwrap();
    channel
        .request_subsystem(true, "openshell-main")
        .await
        .unwrap();
    loop {
        match tokio::time::timeout(WAIT, channel.wait())
            .await
            .expect("the attach must be answered")
            .expect("the channel must stay open")
        {
            russh::ChannelMsg::Success => return channel,
            russh::ChannelMsg::Failure => panic!("the main attach was refused"),
            _ => {}
        }
    }
}

async fn assert_stdin_stays_open(process_stdin: &mut tokio::io::DuplexStream) {
    let mut byte = [0_u8; 1];
    assert!(
        tokio::time::timeout(QUIET, process_stdin.read(&mut byte))
            .await
            .is_err(),
        "the process's stdin must stay open (no EOF, no data)"
    );
}

async fn wait_for_release(main: &MainSession) {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Ok((owner, _)) = main.acquire_input() {
                main.release_input(owner);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("EOF must release the input lease");
}

#[tokio::test]
async fn one_shot_attachment_eof_ends_process_stdin_after_every_accepted_byte() {
    let mut run = harness(true).await;
    let channel = attach(&run.client).await;
    let mut expected = Vec::new();
    for chunk in 0..32_u8 {
        let block = vec![b'a' + (chunk % 26); 1024];
        channel.data(&block[..]).await.unwrap();
        expected.extend_from_slice(&block);
    }
    channel.eof().await.unwrap();

    let mut received = Vec::new();
    tokio::time::timeout(WAIT, run.process_stdin.read_to_end(&mut received))
        .await
        .expect("a finite stdin must reach EOF at the process")
        .unwrap();
    assert_eq!(received.len(), expected.len(), "no byte lost before EOF");
    assert_eq!(received, expected, "bytes arrive in order");
}

#[tokio::test]
async fn one_shot_attachment_eof_with_no_input_still_gives_the_process_eof() {
    let mut run = harness(true).await;
    let channel = attach(&run.client).await;
    channel.eof().await.unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(WAIT, run.process_stdin.read_to_end(&mut received))
        .await
        .expect("an empty stdin must reach EOF at the process")
        .unwrap();
    assert!(received.is_empty());
}

#[tokio::test]
async fn retained_attachment_eof_keeps_process_stdin_open_for_the_next_attachment() {
    let mut run = harness(false).await;
    let channel = attach(&run.client).await;
    channel.data(&b"first\n"[..]).await.unwrap();
    channel.eof().await.unwrap();
    let mut first = [0_u8; 6];
    tokio::time::timeout(WAIT, run.process_stdin.read_exact(&mut first))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&first, b"first\n");
    assert_stdin_stays_open(&mut run.process_stdin).await;

    wait_for_release(&run.main).await;
    let next = attach(&run.client).await;
    next.data(&b"second\n"[..]).await.unwrap();
    let mut second = [0_u8; 7];
    tokio::time::timeout(WAIT, run.process_stdin.read_exact(&mut second))
        .await
        .expect("a replacement attachment must be able to type")
        .unwrap();
    assert_eq!(&second, b"second\n");
}

#[tokio::test]
async fn one_shot_viewer_eof_does_not_end_process_stdin() {
    let mut run = harness(true).await;
    let owner = attach(&run.client).await;
    let viewer = attach(&run.client).await;
    viewer.eof().await.unwrap();

    owner.data(&b"still open\n"[..]).await.unwrap();
    let mut received = [0_u8; 11];
    tokio::time::timeout(WAIT, run.process_stdin.read_exact(&mut received))
        .await
        .expect("the owner must still reach the process")
        .unwrap();
    assert_eq!(&received, b"still open\n");
    assert_stdin_stays_open(&mut run.process_stdin).await;
}

#[tokio::test]
async fn one_shot_attachment_that_drops_without_eof_keeps_stdin_for_a_reconnect() {
    let mut run = harness(true).await;
    {
        let channel = attach(&run.client).await;
        channel.data(&b"partial"[..]).await.unwrap();
        // The transport goes away without an EOF: the CLI's reconnect logic may attach again.
        channel.close().await.unwrap();
    }
    let mut partial = [0_u8; 7];
    tokio::time::timeout(WAIT, run.process_stdin.read_exact(&mut partial))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&partial, b"partial");
    assert_stdin_stays_open(&mut run.process_stdin).await;
    wait_for_release(&run.main).await;
}

// ---- Output written before the client attaches (foreground create) ----

/// Write `bytes` to the process's stdout and wait until the supervisor has published them.
async fn write_process_output(run: &mut Harness, bytes: &[u8]) {
    run.process_stdout_writer.write_all(bytes).await.unwrap();
    let mut last = u64::MAX;
    loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let published = run.main.output_window().1;
        if published == last {
            break;
        }
        last = published;
    }
}

/// The process closes stdout and stderr, so the supervisor can publish its exit.
async fn end_process_output(run: &mut Harness) {
    run.process_stdout_writer.shutdown().await.unwrap();
    drop(run.process_stderr_peer.take());
}

/// Attach and collect stdout, stderr and the exit status until the channel closes.
async fn collect_attached_output(
    channel: &mut russh::Channel<russh::client::Msg>,
) -> (Vec<u8>, Vec<u8>, Option<u32>) {
    let (mut out, mut err, mut status) = (Vec::new(), Vec::new(), None);
    loop {
        match tokio::time::timeout(WAIT, channel.wait())
            .await
            .expect("the attached client must be released")
        {
            Some(russh::ChannelMsg::Data { data }) => out.extend_from_slice(&data),
            Some(russh::ChannelMsg::ExtendedData { data, .. }) => err.extend_from_slice(&data),
            Some(russh::ChannelMsg::ExitStatus { exit_status }) => status = Some(exit_status),
            Some(russh::ChannelMsg::Close) | None => return (out, err, status),
            Some(_) => {}
        }
    }
}

#[tokio::test]
async fn foreground_client_receives_output_the_workload_wrote_before_it_attached() {
    let mut run = harness(true).await;
    let mut expected = Vec::new();
    for index in 0..3072_u32 {
        let mut line = format!("line{index:06} ").into_bytes();
        line.resize(1024, b'x');
        *line.last_mut().unwrap() = b'\n';
        expected.extend_from_slice(&line);
    }
    // 3 MiB with nobody attached: three times the retention of a retained session.
    write_process_output(&mut run, &expected).await;
    end_process_output(&mut run).await;
    assert!(run.main.finish(0, true).await);
    run.main.mark_terminal_reported();

    let mut channel = attach(&run.client).await;
    let (out, err, status) = collect_attached_output(&mut channel).await;
    assert_eq!(
        out.len(),
        expected.len(),
        "no byte of the early output is lost"
    );
    assert_eq!(out, expected, "first line to last line, in order");
    assert!(err.is_empty(), "no diagnostic on a complete delivery");
    assert_eq!(status, Some(0));
}

#[tokio::test]
async fn foreground_client_is_told_when_output_was_dropped_before_it_attached() {
    let mut run = harness(true).await;
    run.main.mark_foreground_create_with_output(64 * 1024);
    write_process_output(&mut run, &vec![b'y'; 512 * 1024]).await;
    end_process_output(&mut run).await;
    assert!(run.main.finish(0, true).await);
    run.main.mark_terminal_reported();

    let mut channel = attach(&run.client).await;
    let (_out, err, status) = collect_attached_output(&mut channel).await;
    let message = String::from_utf8_lossy(&err);
    assert!(
        message.contains("output was lost before it reached the client"),
        "the client must be told, got {message:?}"
    );
    assert_eq!(status, Some(74), "never a clean exit when output was lost");
}

#[tokio::test]
async fn retained_session_attach_after_heavy_output_keeps_the_replay_behaviour() {
    let mut run = harness(false).await;
    write_process_output(&mut run, &vec![b'z'; 2 * 1024 * 1024]).await;
    let mut channel = attach(&run.client).await;
    // Not a foreground create: the attach replays the retained window and says nothing about
    // the older output, exactly as before.
    let mut received = 0;
    // The replay is the retained window; stop when it has all arrived.
    while let Ok(event) = tokio::time::timeout(Duration::from_millis(500), channel.wait()).await {
        match event {
            Some(russh::ChannelMsg::Data { data }) => received += data.len(),
            Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                assert!(
                    !String::from_utf8_lossy(&data).contains("output was lost"),
                    "a retained session keeps its own semantics"
                );
            }
            Some(_) => {}
            None => break,
        }
    }
    assert!(
        received > 0 && received <= 1024 * 1024,
        "only the 1 MiB retention window is replayed, got {received} bytes"
    );
}

/// Send `total` bytes of a recognisable pattern in 16 KiB writes, stopping if the channel closes.
async fn send_pattern(channel: &russh::Channel<russh::client::Msg>, total: usize) -> Vec<u8> {
    let mut sent = Vec::with_capacity(total);
    while sent.len() < total {
        let start = sent.len();
        let block: Vec<u8> = (0..16 * 1024)
            .map(|offset| b'a' + u8::try_from((start + offset) % 251 % 26).unwrap())
            .collect();
        // A write that never completes means the peer stopped taking input; report it as a
        // short send instead of hanging the test.
        match tokio::time::timeout(Duration::from_secs(10), channel.data(&block[..])).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => break,
            Err(_) => {
                eprintln!("send_pattern: a write stalled after {} bytes", sent.len());
                break;
            }
        }
        sent.extend_from_slice(&block);
    }
    sent
}

#[tokio::test]
async fn one_shot_large_stdin_reaches_a_slow_workload_without_loss() {
    let run = harness(true).await;
    let channel = attach(&run.client).await;
    let mut process_stdin = run.process_stdin;
    // The workload reads about 12 MB/s, far slower than the client can send.
    let reader = tokio::spawn(async move {
        let mut received = Vec::new();
        let mut buffer = vec![0_u8; 64 * 1024];
        loop {
            let read = process_stdin.read(&mut buffer).await.unwrap();
            if read == 0 {
                return received;
            }
            received.extend_from_slice(&buffer[..read]);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    // 6 MiB is 384 writes: far more than the 64-write queue in front of the workload.
    let sent = send_pattern(&channel, 6 * 1024 * 1024).await;
    let _ = channel.eof().await;
    let received = tokio::time::timeout(Duration::from_mins(1), reader)
        .await
        .expect("the workload must see EOF")
        .unwrap();
    assert_eq!(
        received.len(),
        sent.len(),
        "a finite stdin must reach a slow workload in full, not be cut off"
    );
    assert!(received == sent, "bytes arrive in order");
}

#[tokio::test]
async fn one_shot_attachment_survives_a_workload_that_stops_reading_stdin() {
    let mut run = harness(true).await;
    let mut channel = attach(&run.client).await;
    // The workload closes its stdin and keeps running (`head -c 10`, or a tool that ignores input).
    drop(std::mem::replace(
        &mut run.process_stdin,
        tokio::io::duplex(1).0,
    ));
    let _ = send_pattern(&channel, 1024 * 1024).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // It then writes its result and exits with its own status.
    write_process_output(&mut run, b"tail\n").await;
    end_process_output(&mut run).await;
    assert!(run.main.finish(7, true).await);
    run.main.mark_terminal_reported();

    let (out, _err, status) = collect_attached_output(&mut channel).await;
    assert_eq!(
        out, b"tail\n",
        "output written after stdin was closed still arrives"
    );
    assert_eq!(
        status,
        Some(7),
        "the workload's own exit status, not a clean exit from a closed attachment"
    );
}

#[tokio::test]
async fn retained_attachment_keeps_closing_when_its_stdin_queue_overflows() {
    let run = harness(false).await;
    let mut channel = attach(&run.client).await;
    // Nobody reads the process's stdin, so the queue fills. A retained session is not a foreground
    // create: its overflow handling is unchanged.
    let _ = send_pattern(&channel, 6 * 1024 * 1024).await;
    let (_out, err, _status) = collect_attached_output(&mut channel).await;
    assert!(
        String::from_utf8_lossy(&err).contains("canonical stdin buffer is full"),
        "a retained attachment still ends with the overflow message, got {:?}",
        String::from_utf8_lossy(&err)
    );
    drop(run.process_stdin);
}

// ---- Detach keys and later attachments ----

/// Everything until the channel closes or `QUIET` passes: whether the attachment was closed, and
/// the exit status it carried if so.
async fn closed_with_status(
    channel: &mut russh::Channel<russh::client::Msg>,
) -> Option<Option<u32>> {
    let mut status = None;
    loop {
        match tokio::time::timeout(QUIET, channel.wait()).await {
            Err(_) => return None,
            Ok(Some(russh::ChannelMsg::ExitStatus { exit_status })) => status = Some(exit_status),
            Ok(Some(russh::ChannelMsg::Close) | None) => return Some(status),
            Ok(Some(_)) => {}
        }
    }
}

#[tokio::test]
async fn one_shot_attachment_passes_bytes_that_look_like_detach_keys_to_the_process() {
    // Binary stdin (`tar -xf - < src.tar`) holds 0x04 and 0x10 0x11 as ordinary data.
    let mut run = harness(true).await;
    let mut channel = attach(&run.client).await;
    let bytes = b"a\x04b\x10\x11c".to_vec();
    channel.data(&bytes[..]).await.unwrap();
    let mut received = vec![0_u8; bytes.len()];
    tokio::time::timeout(WAIT, run.process_stdin.read_exact(&mut received))
        .await
        .expect("every byte must reach the process")
        .unwrap();
    assert_eq!(received, bytes, "bytes arrive unchanged");
    assert_eq!(
        closed_with_status(&mut channel).await,
        None,
        "the attachment stays open until the process ends"
    );
    channel.data(&b"d"[..]).await.unwrap();
    let mut next = [0_u8; 1];
    tokio::time::timeout(WAIT, run.process_stdin.read_exact(&mut next))
        .await
        .expect("input keeps flowing after those bytes")
        .unwrap();
    assert_eq!(&next, b"d");
}

#[tokio::test]
async fn retained_attachment_still_detaches_on_ctrl_d() {
    let mut run = harness(false).await;
    let mut channel = attach(&run.client).await;
    channel.data(&b"a\x04b"[..]).await.unwrap();
    let mut received = [0_u8; 1];
    tokio::time::timeout(WAIT, run.process_stdin.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        &received, b"a",
        "only what precedes the detach key is input"
    );
    assert!(
        closed_with_status(&mut channel).await.is_some(),
        "Ctrl-D ends a retained attachment"
    );
}

#[tokio::test]
async fn a_later_attachment_to_a_one_shot_process_does_not_end_its_stdin_on_eof() {
    let mut run = harness(true).await;
    {
        let channel = attach(&run.client).await;
        channel.data(&b"first"[..]).await.unwrap();
        channel.close().await.unwrap();
    }
    let mut first = [0_u8; 5];
    tokio::time::timeout(WAIT, run.process_stdin.read_exact(&mut first))
        .await
        .unwrap()
        .unwrap();
    wait_for_release(&run.main).await;

    // `sandbox connect <name> < NUL` later: its end of input is not the end of the process's.
    let later = attach(&run.client).await;
    later.eof().await.unwrap();
    assert_stdin_stays_open(&mut run.process_stdin).await;
    wait_for_release(&run.main).await;
}
