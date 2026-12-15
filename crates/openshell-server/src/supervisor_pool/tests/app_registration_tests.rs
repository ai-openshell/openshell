// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::auth::principal::{Principal, SupervisorPrincipal};
use crate::grpc::service_advertisement::{accept, test_support::installed_fixture};
use crate::grpc::service_discovery::get_snapshot;
use crate::grpc::supervisor_host::SupervisorHostService;
use crate::grpc::test_support::authed_request;
use openshell_core::proto::GetServiceRouteSnapshotRequest;
use openshell_supervisor_control::proto::{
    HostGatewayMessage, HostHeartbeat, HostHello, HostMessage, PoolMember, host_gateway_message,
    host_message, supervisor_host_client::SupervisorHostClient,
    supervisor_host_server::SupervisorHostServer,
};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Request, Response, Status};

async fn snapshot(state: &Arc<crate::ServerState>) -> openshell_core::proto::ServiceRouteSnapshot {
    get_snapshot(
        state,
        authed_request(GetServiceRouteSnapshotRequest {
            workspace_scope: Some(openshell_core::proto::workspace_selector("default")),
        }),
    )
    .await
    .unwrap()
    .into_inner()
    .snapshot
    .unwrap()
}

async fn connect_host(
    client: &mut SupervisorHostClient<tonic::transport::Channel>,
    epoch: u64,
    address: &str,
) -> (
    tokio::sync::mpsc::Sender<HostMessage>,
    Result<tonic::Streaming<HostGatewayMessage>, Status>,
) {
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(HostMessage {
        payload: Some(host_message::Payload::Hello(HostHello {
            instance_id: "host-process".into(),
            app_listener_port: 9443,
            connection_epoch: epoch,
            member: Some(PoolMember {
                member_id: "host".into(),
                runtime_address: address.into(),
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    (
        tx,
        client
            .attach(ReceiverStream::new(rx))
            .await
            .map(Response::into_inner),
    )
}

#[tokio::test]
async fn gateway_registers_application_endpoint_without_a_compute_driver_extension() {
    let (mut state, owner, report) = installed_fixture().await;
    let controller = SupervisorHostController::new();
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.compute = inner
        .compute
        .clone()
        .with_supervisor_host(Some(controller.clone()));
    state
        .store
        .delete(MEMBER_OBJECT_TYPE, &member_object_id("host"))
        .await
        .unwrap();
    // Keep the fixture's durable assignment/attachment evidence, but let the
    // real membership task publish this new host's listener registration.
    let pool = SupervisorPool::new(
        state.store.clone(),
        controller.clone(),
        Fixture::new().await.authority,
        state.credentials.clone(),
        state.replica_id.clone(),
        Arc::default(),
        Some(9443),
    );
    let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
    pool.start_membership_heartbeat(shutdown_rx);
    let route = "pool-route:sandbox";
    controller.update_pool(
        PoolView {
            owners: BTreeMap::from([(
                route.into(),
                InstanceOwner {
                    member_id: "host".into(),
                    process_id: "host-process".into(),
                    auth_epoch: owner.auth_epoch.unwrap().get(),
                    supervisor_instance_id: None,
                    takeover: None,
                    pinned_node: None,
                },
            )]),
            desired: BTreeSet::from([route.into()]),
            assignments: BTreeMap::from([(
                route.into(),
                SandboxInstanceAssignment {
                    route: route.into(),
                    sandbox_id: "sandbox".into(),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
        tokio::time::Instant::now(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // Authentication is injected at the transport boundary; the production
    // gateway handler, controller and membership writer run unchanged.
    let service = SupervisorHostServer::with_interceptor(
        SupervisorHostService::new(state.clone()),
        |mut request: Request<()>| {
            request
                .extensions_mut()
                .insert(Principal::Supervisor(SupervisorPrincipal {
                    identity: openshell_supervisor_control::HostIdentity {
                        subject: "test-host".into(),
                        token_id: "test-token".into(),
                        expires_at: i64::MAX,
                        node: None,
                    },
                }));
            Ok(request)
        },
    );
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    let mut client = SupervisorHostClient::connect(format!("http://{address}"))
        .await
        .unwrap();
    let (tx, stream) = connect_host(&mut client, 1, "10.0.0.7:5500").await;
    let mut stream = stream.unwrap();
    let Some(host_gateway_message::Payload::Accepted(accepted)) =
        stream.message().await.unwrap().unwrap().payload
    else {
        panic!("host must attach without a driver extension");
    };
    let heartbeat_tx = tx.clone();
    let heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            if heartbeat_tx
                .send(HostMessage {
                    payload: Some(host_message::Payload::Heartbeat(HostHeartbeat::default())),
                })
                .await
                .is_err()
            {
                return;
            }
        }
    });
    let revision = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(host_gateway_message::Payload::Assignments(assignments)) =
                stream.message().await.unwrap().unwrap().payload
            {
                assert_eq!(assignments.instances.len(), 1);
                assert_eq!(assignments.instances[0].route, route);
                break assignments.revision;
            }
        }
    })
    .await
    .expect("listener registration must not prevent assignment delivery");
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let record = state
                .store
                .get(MEMBER_OBJECT_TYPE, &member_object_id("host"))
                .await
                .unwrap();
            if let Some(record) = record {
                let member: MemberPayload = serde_json::from_slice(&record.payload).unwrap();
                if member.app_endpoint.is_some() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("host membership must persist its advertised listener");
    accept(&state, &owner, &report).await.unwrap();
    let published = snapshot(&state).await;
    assert_eq!(published.routes.len(), 1);
    let endpoint = published.routes[0].endpoint.as_ref().unwrap();
    assert_eq!(endpoint.host, "10.0.0.7");
    assert_eq!(endpoint.port, 9443);
    let before = controller.connected_members();
    let (_, conflict) = connect_host(&mut client, 2, "10.0.9.10:5500").await;
    assert_eq!(
        conflict.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(controller.connected_members(), before);
    pool.refresh_members().await;
    let stored = state
        .store
        .get(MEMBER_OBJECT_TYPE, &member_object_id("host"))
        .await
        .unwrap()
        .unwrap();
    let stored: MemberPayload = serde_json::from_slice(&stored.payload).unwrap();
    assert_eq!(stored.runtime_address, "10.0.0.7:5500");
    assert_eq!(stored.app_endpoint.unwrap().host, "10.0.0.7");
    assert_eq!(snapshot(&state).await.routes.len(), 1);
    let members = controller.connected_members();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].process_id, "host-process");
    // The same inbound stream remains usable; no second hello/attach is sent.
    assert!(!accepted.session_id.is_empty());
    tx.send(HostMessage {
        payload: Some(host_message::Payload::Status(
            openshell_supervisor_control::proto::HostStatus {
                applied_revision: revision,
                instances: vec![SandboxInstanceStatus {
                    route: route.into(),
                    sandbox_id: "sandbox".into(),
                    phase: SandboxInstancePhase::Supervising as i32,
                    ready: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
        )),
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while controller.member_reports().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the original host stream must still process status reports");
    // A consistent reconnect reuses the process binding without a driver extension.
    let (_reconnect_tx, reconnect) = connect_host(&mut client, 2, "10.0.0.7:5500").await;
    let mut reconnect = reconnect.unwrap();
    let Some(host_gateway_message::Payload::Accepted(reconnected)) =
        reconnect.message().await.unwrap().unwrap().payload
    else {
        panic!("consistent reconnect must succeed");
    };
    assert_ne!(accepted.session_id, reconnected.session_id);
    pool.refresh_members().await;
    assert_eq!(snapshot(&state).await.routes.len(), 1);
    shutdown.send(true).unwrap();
    heartbeat.abort();
    server.abort();
}

#[tokio::test]
async fn port_change_withholds_discovery_until_the_host_confirms_the_listener() {
    let (mut state, owner, report) = installed_fixture().await;
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .supervisor_app_listener
        .port = 9444;
    let mut hello = HostHello {
        instance_id: "host-process".into(),
        connection_epoch: 2,
        app_listener_port: 9443,
        member: Some(PoolMember {
            member_id: "host".into(),
            runtime_address: "10.0.0.7:5500".into(),
        }),
        ..Default::default()
    };
    assert!(
        app_registration::cached(&state, &hello)
            .await
            .unwrap()
            .is_none()
    );
    let endpoint = app_registration::register(&state, &hello).await.unwrap();
    assert!(endpoint.is_none());
    let pool = SupervisorPool::new(
        state.store.clone(),
        SupervisorHostController::new(),
        Fixture::new().await.authority,
        state.credentials.clone(),
        state.replica_id.clone(),
        Arc::default(),
        Some(9444),
    );
    pool.write_member(&ConnectedMember {
        member_id: "host".into(),
        process_id: hello.instance_id.clone(),
        runtime_address: "10.0.0.7:5500".into(),
        app_endpoint: endpoint,
        app_listener_port: hello.app_listener_port,
        leaving: false,
        connected_at_ms: now_ms(),
        node: None,
    })
    .await
    .unwrap();
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    assert!(snapshot(&state).await.routes.is_empty());
    hello.instance_id = "replacement-process".into();
    hello.app_listener_port = 9444;
    assert_eq!(
        app_registration::register(&state, &hello)
            .await
            .unwrap()
            .unwrap()
            .port,
        9444
    );
}

#[tokio::test]
async fn unconfirmed_listener_cannot_reuse_a_matching_cached_endpoint() {
    let (state, _owner, _report) = installed_fixture().await;
    for port in [0, 9444] {
        let hello = HostHello {
            instance_id: "host-process".into(),
            connection_epoch: 2,
            app_listener_port: port,
            member: Some(PoolMember {
                member_id: "host".into(),
                runtime_address: "10.0.0.7:5500".into(),
            }),
            ..Default::default()
        };
        assert!(
            app_registration::cached(&state, &hello)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            app_registration::register(&state, &hello)
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn unsafe_cached_application_addresses_are_not_reused() {
    let (state, _owner, _report) = installed_fixture().await;
    let id = member_object_id("host");
    let row = state
        .store
        .get(MEMBER_OBJECT_TYPE, &id)
        .await
        .unwrap()
        .unwrap();
    let original: serde_json::Value = serde_json::from_slice(&row.payload).unwrap();
    for address in [
        "127.0.0.1:5500",
        "[::1]:5500",
        "169.254.169.254:5500",
        "[fe80::1]:5500",
        "[::ffff:127.0.0.1]:5500",
    ] {
        let mut member = original.clone();
        member["runtime_address"] = address.into();
        member["app_endpoint"]["host"] = address
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .ip()
            .to_string()
            .into();
        crate::grpc::service_advertisement::test_support::put_authority(
            &state,
            MEMBER_OBJECT_TYPE,
            &id,
            "host",
            member,
        )
        .await;
        let hello = HostHello {
            instance_id: "host-process".into(),
            connection_epoch: 2,
            app_listener_port: 9443,
            member: Some(PoolMember {
                member_id: "host".into(),
                runtime_address: address.into(),
            }),
            ..Default::default()
        };
        assert!(
            app_registration::cached(&state, &hello)
                .await
                .unwrap()
                .is_none(),
            "{address}"
        );
        assert_eq!(
            app_registration::register(&state, &hello)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition,
            "{address}"
        );
    }
}
