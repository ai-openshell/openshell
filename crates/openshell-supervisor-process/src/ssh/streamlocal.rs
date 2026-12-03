// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Duration};

use openshell_isolation_interface::contract::ExecSpec;
use openshell_sandbox_backend::BoundaryExec;
use russh::{
    Channel, ChannelOpenFailure,
    server::{ChannelOpenHandle, Msg},
};
use tokio::io::AsyncReadExt;

pub(super) fn is_workspace_socket(path: &str) -> bool {
    path.len() <= 107
        && !path.chars().any(char::is_control)
        && path.strip_prefix("/sandbox/").is_some_and(|relative| {
            relative
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".."))
        })
}

pub(super) async fn forward(
    boundary: Arc<BoundaryExec>,
    path: String,
    channel: Channel<Msg>,
    reply: ChannelOpenHandle,
) {
    // The ordinary exec path applies the sandbox identity, Landlock and seccomp
    // before the relay opens a socket. The supervisor never resolves the path.
    let spec = ExecSpec {
        program: "python3".into(),
        args: vec![
            "-I".into(),
            "-S".into(),
            "-c".into(),
            include_str!("streamlocal.py").into(),
            path,
        ],
        shell: None,
        runtime_helper: None,
        env: Vec::new(),
        workdir: None,
        pty: false,
    };
    let Ok(mut exec) = boundary.exec(spec).await else {
        reply.reject(ChannelOpenFailure::ConnectFailed).await;
        return;
    };
    let process = exec.process;
    let diagnostics = exec.stderr.take().map(|mut stderr| {
        tokio::spawn(async move { tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await })
    });
    let mut marker = [0];
    let connected =
        tokio::time::timeout(Duration::from_secs(5), exec.stdout.read_exact(&mut marker))
            .await
            .is_ok_and(|result| result.is_ok())
            && marker == [1];
    match exec.stdin.take() {
        Some(stdin) if connected => {
            reply.accept().await;
            let mut workload = tokio::io::join(exec.stdout, stdin);
            let mut client = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut workload).await;
            drop(workload);
        }
        _ => reply.reject(ChannelOpenFailure::ConnectFailed).await,
    }
    if let Some(diagnostics) = diagnostics {
        diagnostics.abort();
    }
    let _ = process.terminate().await;
}

#[cfg(test)]
mod tests {
    use super::is_workspace_socket;
    use crate::ssh::tests::test_client;
    use openshell_isolation_interface::contract::{
        BackendError, BoundaryExitStatus, BoundarySignal, ExecSpec,
    };
    use openshell_sandbox_backend::test_support as rpc_test;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct RelayProcess;

    #[async_trait::async_trait]
    impl rpc_test::BoundaryProcess for RelayProcess {
        async fn wait(&self) -> Result<BoundaryExitStatus, BackendError> {
            std::future::pending().await
        }

        async fn signal(&self, _: BoundarySignal) -> Result<(), BackendError> {
            Ok(())
        }

        async fn terminate(&self) -> Result<(), BackendError> {
            Ok(())
        }
    }

    struct EchoExec;

    #[async_trait::async_trait]
    impl rpc_test::BoundaryExec for EchoExec {
        async fn exec(&self, spec: ExecSpec) -> Result<rpc_test::ExecSession, BackendError> {
            assert_eq!(spec.program, "python3");
            assert_eq!(spec.args.last().unwrap(), "/sandbox/echo.sock");
            assert!(spec.runtime_helper.is_none());
            let (workload, session) = tokio::io::duplex(64);
            let (mut input, mut output) = tokio::io::split(workload);
            tokio::spawn(async move {
                output.write_all(&[1]).await.unwrap();
                tokio::io::copy(&mut input, &mut output).await.unwrap();
            });
            let (stdout, stdin) = tokio::io::split(session);
            Ok(rpc_test::ExecSession {
                process: Arc::new(RelayProcess),
                stdin: Some(Box::new(stdin)),
                stdout: Box::new(stdout),
                stderr: None,
                terminal: None,
                output_status: None,
            })
        }
    }

    #[tokio::test]
    async fn forwards_channel_bytes_after_the_workload_connects() {
        let client = test_client(
            None,
            rpc_test::exec(Arc::new(EchoExec)),
            russh::client::Config::default(),
        )
        .await;
        let mut channel = client
            .channel_open_direct_streamlocal("/sandbox/echo.sock")
            .await
            .unwrap()
            .into_stream();
        channel.write_all(b"ping").await.unwrap();
        let mut reply = [0; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            channel.read_exact(&mut reply),
        )
        .await
        .expect("echo timed out")
        .unwrap();
        assert_eq!(&reply, b"ping");
    }

    #[test]
    fn streamlocal_paths_must_name_a_socket_under_the_workspace() {
        assert!(is_workspace_socket("/sandbox/.rex.example/server.sock"));
        for path in [
            "",
            "/sandbox",
            "/sandbox/",
            "/sandbox-other/server.sock",
            "/sandbox/../run/docker.sock",
            "/sandbox/./server.sock",
            "/sandbox//server.sock",
            "/sandbox/line\nbreak",
            "@abstract",
        ] {
            assert!(!is_workspace_socket(path), "{path:?}");
        }
        assert!(!is_workspace_socket(&format!(
            "/sandbox/{}",
            "s".repeat(100)
        )));
    }
}
