// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::grpc::{
    OpenShellService,
    test_support::{authed_request, test_server_state},
};
use openshell_core::proto::{
    Sandbox, SandboxLogLine, datamodel::v1::ObjectMeta, gateway_message,
    open_shell_server::OpenShell,
};
use openshell_supervisor_process::log_store::runtime::LogRuntime;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt as _;

async fn seed(state: &ServerState) {
    state
        .store
        .put_message(&Sandbox {
            metadata: Some(ObjectMeta {
                id: "sb-a".into(),
                name: "demo".into(),
                workspace: "default".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
}

fn history_request() -> GetSandboxLogsRequest {
    GetSandboxLogsRequest {
        sandbox: "demo".into(),
        workspace_scope: Some(openshell_core::proto::workspace_selector("default")),
        ..Default::default()
    }
}

struct Owner {
    relay: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
    sink: openshell_supervisor_process::log_capture::LogSink,
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.relay.abort();
        self.writer.abort();
    }
}

fn owner(state: &Arc<ServerState>, root: &std::path::Path) -> Owner {
    let (sink, worker) = LogRuntime::prepare(root, "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let writer = tokio::spawn(worker.run());
    let (tx, mut rx) = mpsc::channel(16);
    state.supervisor_sessions.register(
        "sb-a".into(),
        "log-session".into(),
        tx,
        oneshot::channel().0,
    );
    state
        .supervisor_sessions
        .set_log_retrieval("sb-a", "log-session", true);
    let registry = state.supervisor_sessions.clone();
    let relay = tokio::spawn(async move {
        let mut readers = tokio::task::JoinSet::new();
        while let Some(message) = rx.recv().await {
            if let Some(gateway_message::Payload::ForwardedRecord(event)) = message.payload.as_ref()
            {
                assert!(runtime.forward_record(event.clone()));
                continue;
            }
            if let Some(gateway_message::Payload::RelayOpen(open)) = message.payload {
                let Some(relay_open::Target::Logs(request)) = open.target else {
                    panic!("expected log relay")
                };
                let stream = registry.claim_relay(&open.channel_id, None).unwrap().stream;
                let runtime = runtime.clone();
                readers.spawn(async move {
                    runtime.serve(request, stream).await;
                });
            }
        }
    });
    Owner {
        relay,
        writer,
        sink,
    }
}

#[tokio::test]
async fn public_history_and_follow_read_from_the_supervisor() {
    let state = test_server_state().await;
    seed(&state).await;
    let root = tempfile::tempdir().unwrap();
    let owner = owner(&state, root.path());
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        source: "sandbox".into(),
        level: "INFO".into(),
        message: "stored at supervisor".into(),
        ..Default::default()
    });
    let service = OpenShellService::new(state.clone());
    let response = service
        .get_sandbox_logs(authed_request(history_request()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.logs.len(), 1);
    assert_eq!(response.logs[0].message, "stored at supervisor");

    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            sandbox: "demo".into(),
            workspace_scope: history_request().workspace_scope,
            follow_logs: true,
            log_tail_lines: 1,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    // Public watches retain their initial status snapshot, followed by logs.
    assert!(matches!(
        stream.next().await.unwrap().unwrap().payload,
        Some(Payload::Sandbox(_))
    ));
    let first = stream.next().await.unwrap().unwrap();
    assert!(matches!(first.payload, Some(Payload::Log(_))));
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        source: "sandbox".into(),
        level: "INFO".into(),
        message: "live from supervisor".into(),
        ..Default::default()
    });
    let next = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(next.cursor > first.cursor);
    drop(stream);

    // A new gateway service has no history to rebuild. It reads the same owner.
    let restarted_service = OpenShellService::new(state);
    assert_eq!(
        restarted_service
            .get_sandbox_logs(authed_request(history_request()))
            .await
            .unwrap()
            .into_inner()
            .logs
            .len(),
        2
    );
}

#[tokio::test]
async fn history_follow_and_append_cross_a_real_gateway_peer_relay() {
    let mut source = test_server_state().await;
    Arc::get_mut(&mut source).unwrap().replica_id = "log-requester".into();
    seed(&source).await;
    let mut destination = test_server_state().await;
    Arc::get_mut(&mut destination).unwrap().replica_id = "log-owner".into();
    let root = tempfile::tempdir().unwrap();
    let owner = owner(&destination, root.path());
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        source: "sandbox".into(),
        level: "INFO".into(),
        message: "peer history".into(),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let peer_server = tokio::spawn(
        tonic::transport::Server::builder()
            .tcp_nodelay(true)
            .add_service(
                openshell_core::proto::open_shell_server::OpenShellServer::with_interceptor(
                    OpenShellService::new(destination.clone()),
                    |mut request: tonic::Request<()>| {
                        request
                            .extensions_mut()
                            .insert(crate::auth::principal::Principal::Peer(
                                crate::auth::principal::PeerPrincipal {
                                    replica_id: "log-requester".into(),
                                    pod_uid: "test-pod".into(),
                                },
                            ));
                        Ok(request)
                    },
                ),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    source.peer_routes.seed_peer_auth_for_test();
    crate::supervisor_owner::SupervisorOwnerIndex::new(
        source.store.clone(),
        Duration::from_secs(30),
    )
    .publish(
        "sb-a",
        "log-session",
        "owner-instance",
        1,
        &destination.replica_id,
        &endpoint,
    )
    .await
    .unwrap();
    let service = OpenShellService::new(source.clone());
    let response = service
        .get_sandbox_logs(authed_request(history_request()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.logs[0].message, "peer history");
    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            sandbox: "demo".into(),
            workspace_scope: history_request().workspace_scope,
            follow_logs: true,
            log_tail_lines: 1,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    let _snapshot = stream.next().await.unwrap().unwrap();
    let replay = stream.next().await.unwrap().unwrap();
    crate::record_forwarder::forward_record(
        &source,
        "sb-a",
        SandboxStreamEvent {
            cursor: String::new(),
            payload: Some(Payload::Log(SandboxLogLine {
                sandbox_id: "sb-a".into(),
                source: "gateway".into(),
                level: "WARN".into(),
                message: "peer append".into(),
                ..Default::default()
            })),
        },
    )
    .await
    .unwrap();
    let live = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(live.cursor > replay.cursor);
    let Some(Payload::Log(appended)) = live.payload else {
        panic!("expected appended log");
    };
    assert_eq!(appended.message, "peer append");
    assert_eq!(appended.source, "gateway");
    drop(stream);
    peer_server.abort();
}

#[tokio::test]
async fn missing_and_incompatible_owners_never_fall_back_to_gateway_history() {
    let state = test_server_state().await;
    seed(&state).await;
    let service = OpenShellService::new(state.clone());
    assert_eq!(
        service
            .get_sandbox_logs(authed_request(history_request()))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    let (tx, _rx) = mpsc::channel(1);
    state
        .supervisor_sessions
        .register("sb-a".into(), "old-owner".into(), tx, oneshot::channel().0);
    assert_eq!(
        service
            .get_sandbox_logs(authed_request(history_request()))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unimplemented
    );
}

#[tokio::test]
async fn status_observation_continues_without_a_log_owner() {
    let state = test_server_state().await;
    seed(&state).await;
    let service = OpenShellService::new(state.clone());
    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            sandbox: "demo".into(),
            workspace_scope: history_request().workspace_scope,
            follow_status: true,
            follow_logs: true,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        stream.next().await.unwrap().unwrap().payload,
        Some(Payload::Sandbox(_))
    ));
    assert!(matches!(
        stream.next().await.unwrap().unwrap().payload,
        Some(Payload::Warning(_))
    ));
    state.sandbox_watch_bus.notify("sb-a");
    let update = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(update.payload, Some(Payload::Sandbox(_))));
}
