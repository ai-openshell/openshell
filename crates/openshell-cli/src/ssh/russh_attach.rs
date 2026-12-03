// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Non-terminal attach to the canonical main process on Windows without `ssh.exe`.
//!
//! Win32-OpenSSH's `ssh.exe` never exits in a non-interactive session (SSH logins, services and CI
//! runners run in Session 0) once it has written to an anonymous pipe, so a caller that captures
//! the CLI's stdout or stderr through pipes would hang. This module speaks SSH in-process with
//! `russh` over the same `ForwardTcp` tunnel the `ssh-proxy` `ProxyCommand` relays, so no `ssh.exe`
//! is started and no pipe is handed to it. A terminal attach (`--tty`) keeps using `ssh`.

// The tunnel and `run` are used only on Windows; the attach loop and its tests run everywhere.
#![cfg_attr(not(windows), allow(dead_code))]

use std::sync::Arc;
use std::time::Duration;

use miette::{IntoDiagnostic, Result, WrapErr};
use openshell_core::proto::{
    SshRelayTarget, TcpForwardFrame, TcpForwardInit, tcp_forward_frame, tcp_forward_init,
};
use russh::ChannelMsg;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{SshSessionConfig, grpc_server_from_ssh_gateway_url, open_forward_tcp};
use crate::tls::{TlsOptions, grpc_client};

/// `ssh` returns 255 when the connection ends without an exit status; keep that contract so a
/// transport loss is never reported as the workload's success.
const NO_EXIT_STATUS: i32 = 255;

/// Environment variable that keeps the `ssh` client for a non-terminal attach too.
const SSH_EXE_OVERRIDE: &str = "OPENSHELL_ATTACH_SSH_EXE";

/// Attach in-process only for a non-terminal main process. A terminal attach needs the real
/// `ssh` client for PTY handling (and the MXC driver rejects `--tty` today). Setting
/// `OPENSHELL_ATTACH_SSH_EXE=1` keeps the `ssh` client for a non-terminal attach as well.
pub(super) fn use_in_process_attach(main_terminal: bool) -> bool {
    in_process_attach(main_terminal, std::env::var_os(SSH_EXE_OVERRIDE).as_deref())
}

fn in_process_attach(main_terminal: bool, override_value: Option<&std::ffi::OsStr>) -> bool {
    !main_terminal && override_value != Some(std::ffi::OsStr::new("1"))
}

/// The wire carries a 32-bit status; keep every bit, as the process exit code of `ssh.exe` does
/// (a Windows crash code such as 0xC0000005 stays a negative `i32`).
fn exit_code_from_status(exit_status: u32) -> i32 {
    i32::from_ne_bytes(exit_status.to_ne_bytes())
}

/// The gateway authenticates the tunnel with the session token; the sandbox SSH server accepts
/// `none` auth and the CLI's ssh path already sets `StrictHostKeyChecking no`.
struct AcceptAnyServerKey;

impl russh::client::Handler for AcceptAnyServerKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Open the gateway tunnel (what `ssh-proxy` relays over stdio) as an in-process byte stream.
async fn open_tunnel(
    session: &SshSessionConfig,
    workspace: &str,
    tls: &TlsOptions,
) -> Result<tokio::io::DuplexStream> {
    let server = grpc_server_from_ssh_gateway_url(&session.gateway_url)?;
    let mut client = grpc_client(&server, tls).await?;
    let init = TcpForwardFrame {
        payload: Some(tcp_forward_frame::Payload::Init(TcpForwardInit {
            sandbox: session.sandbox_name.clone(),
            workspace: workspace.to_string(),
            service_id: format!("ssh-proxy:{}", session.sandbox_name),
            target: Some(tcp_forward_init::Target::Ssh(SshRelayTarget {})),
            authorization_token: session.token.clone(),
        })),
    };
    let (tx, response) = open_forward_tcp(&mut client, init, session.replica.as_ref()).await;
    let mut response = response.into_diagnostic()?.into_inner();

    let (local, remote) = tokio::io::duplex(64 * 1024);
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match remote_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = TcpForwardFrame {
                        payload: Some(tcp_forward_frame::Payload::Data(buf[..n].to_vec())),
                    };
                    if tx.send(frame).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    tokio::spawn(async move {
        while let Ok(Some(frame)) = response.message().await {
            if let Some(tcp_forward_frame::Payload::Data(data)) = frame.payload
                && !data.is_empty()
                && remote_write.write_all(&data).await.is_err()
            {
                break;
            }
        }
        let _ = remote_write.shutdown().await;
    });
    Ok(local)
}

/// Attach to `openshell-main` and stream it to this process's stdout/stderr. Returns the remote
/// exit status (255 when the transport ends without one, like `ssh`).
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) async fn run(
    session: &SshSessionConfig,
    workspace: &str,
    tls: &TlsOptions,
) -> Result<i32> {
    // Like `ssh` when its ProxyCommand fails: say why and report the transport-failure status, so
    // the caller's reconnect and terminal-result logic treats it the same way.
    let stream = match open_tunnel(session, workspace, tls).await {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!(
                "openshell: cannot open the sandbox tunnel: {}",
                error_chain(&error)
            );
            return Ok(NO_EXIT_STATUS);
        }
    };

    // stdin on a dedicated thread: a blocked console/pipe read must not hold runtime shutdown.
    let (stdin_tx, stdin_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    std::thread::Builder::new()
        .name("openshell-attach-stdin".into())
        .spawn(move || {
            use std::io::Read as _;
            let mut stdin = std::io::stdin().lock();
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stdin_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        })
        .into_diagnostic()?;

    attach_over(
        stream,
        stdin_rx,
        &mut tokio::io::stdout(),
        &mut tokio::io::stderr(),
    )
    .await
}

fn error_chain(error: &miette::Report) -> String {
    error
        .chain()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

type MainChannel = russh::Channel<russh::client::Msg>;

/// Handshake, authenticate and start the `openshell-main` subsystem on `stream`.
async fn connect_main<S>(
    stream: S,
) -> Result<(russh::client::Handle<AcceptAnyServerKey>, MainChannel)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Same dead-relay detection as the ssh path: ServerAliveInterval=15, CountMax=3.
    let config = russh::client::Config {
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        ..Default::default()
    };
    let mut handle = russh::client::connect_stream(Arc::new(config), stream, AcceptAnyServerKey)
        .await
        .into_diagnostic()
        .wrap_err("ssh handshake with the sandbox failed")?;
    match handle
        .authenticate_none("sandbox")
        .await
        .into_diagnostic()?
    {
        russh::client::AuthResult::Success => {}
        russh::client::AuthResult::Failure { .. } => {
            return Err(miette::miette!("the sandbox rejected SSH authentication"));
        }
    }
    let channel = handle.channel_open_session().await.into_diagnostic()?;
    channel
        .request_subsystem(true, "openshell-main")
        .await
        .into_diagnostic()?;
    Ok((handle, channel))
}

/// Run the SSH client over `stream`: authenticate, open the `openshell-main` subsystem, forward
/// `stdin` chunks (end of input is sent when `stdin` closes) and write the remote's two output
/// streams to `stdout` and `stderr` as they arrive. A failure before the attachment is up is
/// reported on `stderr` and returned as the transport-failure status, like `ssh`; only a local
/// write error is an `Err`.
async fn attach_over<S, O, E>(
    stream: S,
    mut stdin: tokio::sync::mpsc::Receiver<Vec<u8>>,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<i32>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    O: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let (handle, channel) = match connect_main(stream).await {
        Ok(attached) => attached,
        Err(error) => {
            let message = format!(
                "openshell: cannot attach to the sandbox: {}\n",
                error_chain(&error)
            );
            let _ = stderr.write_all(message.as_bytes()).await;
            let _ = stderr.flush().await;
            return Ok(NO_EXIT_STATUS);
        }
    };

    // Input is written from its own task. Writing waits for the remote's window credit, and
    // the client session only reads the socket (where that credit arrives) while the output
    // queue is drained, so one loop doing both can stall each other when a workload writes
    // output while it is still being fed.
    let (mut reader, writer) = channel.split();
    let input = tokio::spawn(async move {
        while let Some(bytes) = stdin.recv().await {
            if writer.data(&bytes[..]).await.is_err() {
                return;
            }
        }
        let _ = writer.eof().await;
    });

    let mut exit: Option<i32> = None;
    loop {
        match reader.wait().await {
            Some(ChannelMsg::Data { data }) => {
                stdout.write_all(&data[..]).await.into_diagnostic()?;
                stdout.flush().await.into_diagnostic()?;
            }
            Some(ChannelMsg::ExtendedData { data, .. }) => {
                stderr.write_all(&data[..]).await.into_diagnostic()?;
                stderr.flush().await.into_diagnostic()?;
            }
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                exit = Some(exit_code_from_status(exit_status));
            }
            Some(ChannelMsg::ExitSignal { .. }) => exit = exit.or(Some(NO_EXIT_STATUS)),
            Some(ChannelMsg::Close) | None => break,
            Some(_) => {}
        }
    }
    input.abort();
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    Ok(exit.unwrap_or(NO_EXIT_STATUS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};
    use russh::server::{Auth, ChannelOpenHandle, Session};
    use russh::{Channel, ChannelId};

    /// What the fake sandbox SSH server does once the `openshell-main` subsystem starts.
    #[derive(Clone)]
    enum Script {
        /// Write `out`/`err` chunks, then the exit status (if any), EOF and close.
        Emit {
            out: Vec<Vec<u8>>,
            err: Vec<Vec<u8>>,
            exit: Option<u32>,
        },
        /// Echo stdin to stdout; on EOF report exit 0 and close.
        EchoStdin,
        /// Like `EchoStdin`, but every stdin chunk comes back in pieces of this many bytes, as a
        /// line filter reading and writing its pipes in small blocks does.
        EchoPieces(usize),
        /// On the first stdin chunk report this exit status and close the channel, then ignore any
        /// further input (a workload that exits while the client is still sending).
        ExitOnFirstData(u32),
        /// Take input until `limit` bytes have arrived, then report this exit status and close the
        /// channel, as the supervisor does when its stdin queue overflows.
        ExitAfterBytes { status: u32, limit: usize },
    }

    struct FakeSandbox {
        script: Script,
        received: usize,
    }

    impl russh::server::Handler for FakeSandbox {
        type Error = russh::Error;

        async fn auth_none(&mut self, _user: &str) -> std::result::Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<russh::server::Msg>,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel: ChannelId,
            name: &str,
            session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            if name != "openshell-main" {
                session.channel_failure(channel)?;
                return Ok(());
            }
            session.channel_success(channel)?;
            if let Script::Emit { out, err, exit } = &self.script {
                for chunk in out {
                    session.data(channel, chunk.clone())?;
                }
                for chunk in err {
                    session.extended_data(channel, 1, chunk.clone())?;
                }
                if let Some(status) = exit {
                    session.exit_status_request(channel, *status)?;
                }
                session.eof(channel)?;
                session.close(channel)?;
            }
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            if matches!(self.script, Script::EchoStdin) {
                session.data(channel, data.to_vec())?;
            }
            if let Script::EchoPieces(piece) = self.script {
                for part in data.chunks(piece) {
                    session.data(channel, part.to_vec())?;
                }
            }
            self.received += data.len();
            if let Script::ExitAfterBytes { status, limit } = self.script
                && self.received >= limit
            {
                session.exit_status_request(channel, status)?;
                session.eof(channel)?;
                session.close(channel)?;
                self.script = Script::Emit {
                    out: Vec::new(),
                    err: Vec::new(),
                    exit: None,
                };
            }
            if let Script::ExitOnFirstData(status) = self.script {
                session.exit_status_request(channel, status)?;
                session.eof(channel)?;
                session.close(channel)?;
                // Later input is ignored, so the client gets no more window credit.
                self.script = Script::Emit {
                    out: Vec::new(),
                    err: Vec::new(),
                    exit: None,
                };
            }
            Ok(())
        }

        async fn channel_eof(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            if matches!(self.script, Script::EchoStdin | Script::EchoPieces(_)) {
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            }
            Ok(())
        }
    }

    struct Attached {
        status: Result<i32>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    }

    /// Attach to a fake sandbox over an in-memory stream. `stdin` chunks are queued first;
    /// `close_stdin` false keeps the input open for the whole attach (a caller that never closes it).
    async fn attach(script: Script, stdin: Vec<Vec<u8>>, close_stdin: bool) -> Attached {
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let mut config = russh::server::Config::default();
        config
            .keys
            .push(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
        tokio::spawn(async move {
            if let Ok(running) = russh::server::run_stream(
                Arc::new(config),
                server_stream,
                FakeSandbox {
                    script,
                    received: 0,
                },
            )
            .await
            {
                let _ = running.await;
            }
        });
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        for chunk in stdin {
            tx.send(chunk).await.unwrap();
        }
        let keep_open = if close_stdin { None } else { Some(tx.clone()) };
        drop(tx);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let status = tokio::time::timeout(
            Duration::from_secs(30),
            attach_over(client_stream, rx, &mut stdout, &mut stderr),
        )
        .await
        .expect("attach did not return: the caller would hang");
        drop(keep_open);
        Attached {
            status,
            stdout,
            stderr,
        }
    }

    /// Like `attach`, but a feeder task supplies `chunks` stdin chunks of `chunk_len` bytes as fast
    /// as the client takes them, then ends the input. Returns whether `attach_over` returned within
    /// `limit`, with its result if it did.
    async fn attach_streaming(
        script: Script,
        chunks: usize,
        chunk_len: usize,
        limit: Duration,
    ) -> Option<Attached> {
        attach_streaming_over(script, chunks, chunk_len, limit, 64 * 1024).await
    }

    /// `attach_streaming` over a transport that holds `transport_buffer` bytes in each direction.
    /// A real gateway tunnel holds megabytes in flight; a small buffer hides stalls that depend
    /// on the client's inbound queue filling up.
    async fn attach_streaming_over(
        script: Script,
        chunks: usize,
        chunk_len: usize,
        limit: Duration,
        transport_buffer: usize,
    ) -> Option<Attached> {
        let (client_stream, server_stream) = tokio::io::duplex(transport_buffer);
        let mut config = russh::server::Config::default();
        config
            .keys
            .push(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
        tokio::spawn(async move {
            if let Ok(running) = russh::server::run_stream(
                Arc::new(config),
                server_stream,
                FakeSandbox {
                    script,
                    received: 0,
                },
            )
            .await
            {
                let _ = running.await;
            }
        });
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        tokio::spawn(async move {
            for _ in 0..chunks {
                if tx.send(vec![b'x'; chunk_len]).await.is_err() {
                    break;
                }
            }
        });
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let status = tokio::time::timeout(
            limit,
            attach_over(client_stream, rx, &mut stdout, &mut stderr),
        )
        .await
        .ok()?;
        Some(Attached {
            status,
            stdout,
            stderr,
        })
    }

    fn emit(out: &[&str], err: &[&str], exit: Option<u32>) -> Script {
        Script::Emit {
            out: out.iter().map(|c| c.as_bytes().to_vec()).collect(),
            err: err.iter().map(|c| c.as_bytes().to_vec()).collect(),
            exit,
        }
    }

    #[test]
    fn exit_status_keeps_all_32_bits_like_the_ssh_process_exit_code() {
        for (wire, expected) in [
            (0_u32, 0_i32),
            (7, 7),
            (255, 255),
            (0xC000_0005, -1_073_741_819),
            (u32::MAX, -1),
        ] {
            assert_eq!(
                exit_code_from_status(wire),
                expected,
                "wire status {wire:#x}"
            );
        }
    }

    #[test]
    fn the_attach_override_selects_ssh_exe_only_when_set_to_one() {
        use std::ffi::OsStr;
        assert!(in_process_attach(false, None), "unset: in-process");
        assert!(
            !in_process_attach(false, Some(OsStr::new("1"))),
            "OPENSHELL_ATTACH_SSH_EXE=1 keeps ssh.exe"
        );
        for other in ["", "0", "true", "yes"] {
            assert!(
                in_process_attach(false, Some(OsStr::new(other))),
                "{other:?} does not enable the override"
            );
        }
        assert!(
            !in_process_attach(true, None) && !in_process_attach(true, Some(OsStr::new("1"))),
            "a terminal attach always keeps ssh"
        );
    }

    #[tokio::test]
    async fn attach_completes_when_a_filter_workload_echoes_bulk_stdin_while_output_flows() {
        // 8 MiB of stdin through a workload that writes it back in 4 KiB pieces, over a transport
        // that holds 4 MiB: the client must keep reading output while it waits to send input.
        let chunks = 512;
        let chunk_len = 16 * 1024;
        let run = attach_streaming_over(
            Script::EchoPieces(4096),
            chunks,
            chunk_len,
            Duration::from_secs(30),
            4 * 1024 * 1024,
        )
        .await
        .expect("attach did not return: stdin and output stalled each other");
        assert_eq!(run.status.unwrap(), 0);
        assert_eq!(run.stdout.len(), chunks * chunk_len, "every byte came back");
    }

    #[test]
    fn in_process_attach_is_used_only_for_a_non_terminal_main_process() {
        assert!(use_in_process_attach(false), "--no-tty attaches in-process");
        assert!(!use_in_process_attach(true), "a terminal attach keeps ssh");
    }

    #[tokio::test]
    async fn attach_returns_the_workload_status_and_keeps_stdout_and_stderr_separate() {
        let run = attach(
            emit(&["out-1\n", "out-2\n"], &["err-1\n"], Some(7)),
            vec![],
            true,
        )
        .await;
        assert_eq!(run.status.unwrap(), 7);
        assert_eq!(String::from_utf8(run.stdout).unwrap(), "out-1\nout-2\n");
        assert_eq!(String::from_utf8(run.stderr).unwrap(), "err-1\n");
    }

    #[tokio::test]
    async fn attach_returns_zero_for_a_successful_workload() {
        let run = attach(emit(&["ok\n"], &[], Some(0)), vec![], true).await;
        assert_eq!(run.status.unwrap(), 0);
        assert_eq!(String::from_utf8(run.stdout).unwrap(), "ok\n");
    }

    #[tokio::test]
    async fn attach_keeps_a_windows_crash_status_bit_for_bit() {
        let run = attach(emit(&[], &[], Some(0xC000_0005)), vec![], true).await;
        assert_eq!(run.status.unwrap(), -1_073_741_819);
    }

    #[tokio::test]
    async fn attach_without_an_exit_status_reports_a_transport_failure_not_success() {
        let run = attach(emit(&["partial\n"], &[], None), vec![], true).await;
        assert_eq!(run.status.unwrap(), 255);
        assert_eq!(String::from_utf8(run.stdout).unwrap(), "partial\n");
    }

    #[tokio::test]
    async fn attach_delivers_large_output_complete_and_in_order_on_both_streams() {
        // About 2 MiB per stream, far over the SSH window, written before the client reads.
        let pad = "x".repeat(1000);
        let out: Vec<String> = (1..=2048).map(|i| format!("o{i} {pad}\n")).collect();
        let err: Vec<String> = (1..=2048).map(|i| format!("e{i} {pad}\n")).collect();
        let script = Script::Emit {
            out: out.iter().map(|l| l.as_bytes().to_vec()).collect(),
            err: err.iter().map(|l| l.as_bytes().to_vec()).collect(),
            exit: Some(7),
        };
        let run = attach(script, vec![], true).await;
        assert_eq!(run.status.unwrap(), 7);
        let stdout = String::from_utf8(run.stdout).unwrap();
        let stderr = String::from_utf8(run.stderr).unwrap();
        for (label, text, prefix) in [("stdout", &stdout, "o"), ("stderr", &stderr, "e")] {
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 2048, "{label} line count");
            assert!(
                lines[0].starts_with(&format!("{prefix}1 ")),
                "{label} first marker"
            );
            assert!(
                lines[2047].starts_with(&format!("{prefix}2048 ")),
                "{label} last marker"
            );
            for (index, line) in lines.iter().enumerate() {
                assert!(
                    line.starts_with(&format!("{prefix}{} ", index + 1)),
                    "{label} line {} out of order or damaged",
                    index + 1
                );
            }
        }
    }

    #[tokio::test]
    async fn attach_forwards_stdin_and_delivers_end_of_input() {
        let run = attach(
            Script::EchoStdin,
            vec![b"hello ".to_vec(), b"world".to_vec()],
            true,
        )
        .await;
        assert_eq!(run.status.unwrap(), 0);
        assert_eq!(String::from_utf8(run.stdout).unwrap(), "hello world");
    }

    #[tokio::test]
    async fn attach_returns_when_the_remote_exits_even_if_stdin_is_never_closed() {
        let run = attach(emit(&["done\n"], &[], Some(3)), vec![], false).await;
        assert_eq!(run.status.unwrap(), 3);
        assert_eq!(String::from_utf8(run.stdout).unwrap(), "done\n");
    }

    #[tokio::test]
    async fn attach_reports_a_failed_handshake_as_a_transport_failure_on_stderr() {
        // The peer goes away before the SSH handshake: the caller must see a message and 255,
        // never a hang and never a success status.
        let (client_stream, server_stream) = tokio::io::duplex(1024);
        drop(server_stream);
        let (_stdin, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let status = tokio::time::timeout(
            Duration::from_secs(30),
            attach_over(client_stream, rx, &mut stdout, &mut stderr),
        )
        .await
        .expect("a failed handshake must not hang")
        .unwrap();
        assert_eq!(status, 255);
        assert!(stdout.is_empty());
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .starts_with("openshell: cannot attach to the sandbox: "),
            "stderr names the failure"
        );
    }

    #[tokio::test]
    async fn attach_returns_the_exit_status_when_the_remote_closes_while_stdin_is_still_flowing() {
        // 8 MiB of input is far more than the SSH window: once the remote has closed and stopped
        // taking input, a write that waits for window credit never completes.
        let attached = attach_streaming(
            Script::ExitOnFirstData(3),
            512,
            16 * 1024,
            Duration::from_secs(10),
        )
        .await
        .expect("attach did not return: a closed remote left the client stuck sending stdin");
        assert_eq!(attached.status.unwrap(), 3);
    }

    #[tokio::test]
    async fn attach_returns_the_exit_status_when_the_remote_closes_after_taking_a_window_of_stdin()
    {
        // The remote takes about 3 MiB (more than the 2 MiB SSH window) and then closes while the
        // client still has 5 MiB to send, like a supervisor whose stdin queue overflowed.
        let attached = attach_streaming(
            Script::ExitAfterBytes {
                status: 4,
                limit: 3 * 1024 * 1024,
            },
            512,
            16 * 1024,
            Duration::from_secs(10),
        )
        .await
        .expect("attach did not return: a closed remote left the client stuck sending stdin");
        assert_eq!(attached.status.unwrap(), 4);
    }
}
