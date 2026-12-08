// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::grpc::service_advertisement::{accept, test_support::installed_fixture};
use crate::supervisor_owner::{OWNER_TTL, OwnerGuard, SupervisorOwnerIndex};
use openshell_core::proto::SupervisorServiceAdvertisement;
use openshell_core::proto::compute::v1::{
    ResolveSupervisorAppEndpointRequest, ResolveSupervisorAppEndpointResponse,
    SupervisorAppEndpoint, compute_driver_app_endpoints_server::ComputeDriverAppEndpoints,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Default)]
struct EndpointProbe {
    unavailable: AtomicBool,
    calls: AtomicUsize,
    host_calls: AtomicUsize,
}

#[tonic::async_trait]
impl ComputeDriverAppEndpoints for EndpointProbe {
    async fn resolve_supervisor_host_app_endpoint(
        &self,
        request: Request<
            openshell_core::proto::compute::v1::ResolveSupervisorHostAppEndpointRequest,
        >,
    ) -> Result<
        Response<openshell_core::proto::compute::v1::ResolveSupervisorHostAppEndpointResponse>,
        Status,
    > {
        self.host_calls.fetch_add(1, Ordering::SeqCst);
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(Status::unavailable("injected host registration outage"));
        }
        let request = request.into_inner();
        Ok(Response::new(
            openshell_core::proto::compute::v1::ResolveSupervisorHostAppEndpointResponse {
                member_id: request.member_id,
                runtime_address: request.runtime_address,
                endpoint: Some(
                    openshell_core::proto::compute::v1::SupervisorHostAppEndpoint {
                        host: "10.0.0.7".into(),
                        port: 9443,
                    },
                ),
            },
        ))
    }

    async fn resolve_supervisor_app_endpoint(
        &self,
        request: Request<ResolveSupervisorAppEndpointRequest>,
    ) -> Result<Response<ResolveSupervisorAppEndpointResponse>, Status> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(Status::unavailable("injected endpoint validation outage"));
        }
        Ok(Response::new(ResolveSupervisorAppEndpointResponse {
            sandbox_id: request.into_inner().sandbox_id,
            supervisor_app_endpoint: Some(SupervisorAppEndpoint {
                host: "10.0.0.7".into(),
                port: 9443,
                runtime_identity: "runtime-a".into(),
                ..Default::default()
            }),
        }))
    }
}

async fn fixture() -> (
    Arc<ServerState>,
    OwnerGuard,
    SupervisorServiceAdvertisement,
    Arc<EndpointProbe>,
) {
    let (mut state, owner, report) = installed_fixture().await;
    let probe = Arc::new(EndpointProbe::default());
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.compute = inner
        .compute
        .clone()
        .with_app_endpoint_resolver(Some(probe.clone()));
    (state, owner, report, probe)
}

async fn put_authority(
    state: &ServerState,
    kind: &str,
    id: &str,
    name: &str,
    value: serde_json::Value,
) {
    state
        .store
        .put(
            kind,
            id,
            name,
            "",
            &serde_json::to_vec(&value).unwrap(),
            None,
        )
        .await
        .unwrap();
}

fn host_hello() -> openshell_supervisor_control::proto::HostHello {
    openshell_supervisor_control::proto::HostHello {
        instance_id: "host-process".into(),
        connection_epoch: 1,
        member: Some(openshell_supervisor_control::proto::PoolMember {
            member_id: "host".into(),
            runtime_address: "10.0.9.9:5500".into(),
        }),
        ..Default::default()
    }
}

async fn register_host(state: &ServerState) {
    let endpoint = crate::supervisor_pool::app_registration::register(state, &host_hello())
        .await
        .unwrap()
        .unwrap();
    put_authority(state, "supervisor_pool_member", "supervisor-pool-member:host", "host", serde_json::json!({
        "member_id": "host", "process_id": "host-process", "runtime_address": "10.0.9.9:5500", "gateway_replica": "replica", "app_endpoint": endpoint
    })).await;
}

async fn shared_fixture() -> (
    Arc<ServerState>,
    OwnerGuard,
    SupervisorServiceAdvertisement,
    Arc<EndpointProbe>,
) {
    let (state, owner, mut report, probe) = fixture().await;
    let mut sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    let identity = crate::auth::sandbox_session::PersistedSandboxIdentity::new().unwrap();
    identity.write(&mut sandbox.metadata.as_mut().unwrap().annotations);
    state.store.put_message(&sandbox).await.unwrap();
    let owners = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL);
    owners.release_if_current(&owner).await.unwrap();
    let owner = owners
        .publish_term(
            "sandbox",
            "session",
            "instance",
            1,
            Some(identity.auth_epoch),
            "replica",
            "local://replica",
        )
        .await
        .unwrap();
    put_authority(&state, "supervisor_instance_assignment", "assignment", "pool-route", serde_json::json!({
        "route": "pool-route", "sandbox_id": "sandbox", "generation": identity.runtime_generation.as_str(),
        "workspace": "default", "phase": "published", "writer": "writer", "material_handle": []
    })).await;
    put_authority(&state, "supervisor_instance_owner", "supervisor-instance-owner:pool-route", "pool-route", serde_json::json!({
        "route": "pool-route", "sandbox_id": "sandbox", "generation": identity.runtime_generation.as_str(),
        "member_id": "host", "process_id": "host-process", "auth_epoch": 1, "phase": "granted"
    })).await;
    put_authority(&state, "supervisor_instance_report", "supervisor-instance-report:pool-route:1", "pool-route:1", serde_json::json!({
        "route": "pool-route", "sandbox_id": "sandbox", "member_id": "host", "process_id": "host-process", "auth_epoch": 1,
        "phase": openshell_supervisor_control::proto::SandboxInstancePhase::Supervising as i32, "ready": true, "exit_code": 0
    })).await;
    let config = crate::grpc::policy::build_sandbox_config_snapshot(&state, &sandbox)
        .await
        .unwrap();
    report.configuration_instance_id = config.configuration_instance_id;
    report.config_revision = config.config_revision;
    report.routes = config.service_routes;
    report.pool_route = "pool-route".into();
    (state, owner, report, probe)
}

#[tokio::test]
async fn registered_host_publishes_and_changes_routes_during_a_driver_outage() {
    let (state, owner, mut report, probe) = shared_fixture().await;
    register_host(&state).await;
    probe.unavailable.store(true, Ordering::SeqCst);
    accept(&state, &owner, &report).await.unwrap();
    let initial = index::Index::default()
        .refresh(&state, "default")
        .await
        .unwrap();
    assert_eq!(initial.routes.len(), 1);
    let mut service = state
        .store
        .get_message::<openshell_core::proto::ServiceEndpoint>("endpoint")
        .await
        .unwrap()
        .unwrap();
    service.target_port = 9090;
    state.store.put_message(&service).await.unwrap();
    let sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    let config = crate::grpc::policy::build_sandbox_config_snapshot(&state, &sandbox)
        .await
        .unwrap();
    report.configuration_instance_id = config.configuration_instance_id;
    report.config_revision = config.config_revision;
    report.routes = config.service_routes;
    report.lease_sequence += 1;
    accept(&state, &owner, &report).await.unwrap();
    let rebuilt = index::Index::default()
        .refresh(&state, "default")
        .await
        .unwrap();
    assert_eq!(rebuilt.routes.len(), 1);
    assert_eq!(report.routes[0].target_port, 9090);
    assert_ne!(
        initial.routes[0].installation_version,
        rebuilt.routes[0].installation_version
    );
    assert_eq!(probe.host_calls.load(Ordering::SeqCst), 1);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn same_host_process_reconnect_reuses_registration_but_replacement_revalidates() {
    let (state, owner, report, probe) = shared_fixture().await;
    register_host(&state).await;
    accept(&state, &owner, &report).await.unwrap();
    probe.unavailable.store(true, Ordering::SeqCst);
    let mut hello = host_hello();
    hello.connection_epoch = 2;
    crate::supervisor_pool::app_registration::register(&state, &hello)
        .await
        .unwrap();
    let owners = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL);
    owners.release_if_current(&owner).await.unwrap();
    let reconnect = owners
        .publish_term(
            "sandbox",
            "reconnected",
            "instance",
            2,
            owner.auth_epoch,
            "replica",
            "local://replica",
        )
        .await
        .unwrap();
    accept(&state, &reconnect, &report).await.unwrap();
    assert_eq!(
        index::Index::default()
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    assert_eq!(probe.host_calls.load(Ordering::SeqCst), 1);
    hello.member.as_mut().unwrap().runtime_address = "10.0.9.10:5500".into();
    assert_eq!(
        crate::supervisor_pool::app_registration::register(&state, &hello)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    hello.member.as_mut().unwrap().runtime_address = "10.0.9.9:5500".into();
    hello.instance_id = "replacement-process".into();
    assert_eq!(
        crate::supervisor_pool::app_registration::register(&state, &hello)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    assert_eq!(probe.host_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn shared_reports_require_registration_and_reject_unknown_assignments() {
    let (state, owner, mut report, probe) = shared_fixture().await;
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    register_host(&state).await;
    report.pool_route = "unassigned-route".into();
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_disabled_app_listener_does_not_register_host_endpoints() {
    let (mut state, _, _, probe) = fixture().await;
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .supervisor_app_listener
        .enabled = false;
    assert!(
        crate::supervisor_pool::app_registration::register(&state, &host_hello())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(probe.host_calls.load(Ordering::SeqCst), 0);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn removing_an_assignment_withdraws_its_registered_route() {
    let (state, owner, report, _) = shared_fixture().await;
    register_host(&state).await;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        index::Index::default()
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    state
        .store
        .delete("supervisor_instance_assignment", "assignment")
        .await
        .unwrap();
    assert!(
        index::Index::default()
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
}

#[tokio::test]
async fn an_endpoint_outage_blocks_first_publication_without_invalidating_the_report() {
    let (state, owner, report, probe) = fixture().await;
    probe.unavailable.store(true, Ordering::SeqCst);
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
    assert!(snapshot(&state, "default").await.unwrap().routes.is_empty());
    probe.unavailable.store(false, Ordering::SeqCst);
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(snapshot(&state, "default").await.unwrap().routes.len(), 1);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_endpoint_outage_preserves_an_existing_attachment_but_blocks_reacceptance() {
    let (state, owner, report, probe) = fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let initial = snapshot(&state, "default").await.unwrap();
    assert_eq!(initial.routes.len(), 1);
    probe.unavailable.store(true, Ordering::SeqCst);

    let owners = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL);
    owners.release_if_current(&owner).await.unwrap();
    let reconnected = owners
        .publish(
            "sandbox",
            "reconnected",
            "instance",
            2,
            "other",
            "local://other",
        )
        .await
        .unwrap();
    let retained = snapshot(&state, "default").await.unwrap();
    assert_eq!(retained.routes.len(), 1);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        retained.routes[0].installation_version,
        initial.routes[0].installation_version
    );
    assert_eq!(
        accept(&state, &reconnected, &report)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    assert_eq!(snapshot(&state, "default").await.unwrap().routes.len(), 1);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn changing_a_service_during_an_endpoint_outage_leaves_it_undiscoverable_until_revalidation()
{
    let (state, owner, mut report, probe) = fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let initial = snapshot(&state, "default").await.unwrap();
    assert_eq!(initial.routes.len(), 1);
    let mut endpoint = state
        .store
        .get_message::<openshell_core::proto::ServiceEndpoint>("endpoint")
        .await
        .unwrap()
        .unwrap();
    endpoint.target_port = 9090;
    state.store.put_message(&endpoint).await.unwrap();
    let sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    let configuration = crate::grpc::policy::build_sandbox_config_snapshot(&state, &sandbox)
        .await
        .unwrap();
    report.lease_sequence += 1;
    report.configuration_instance_id = configuration.configuration_instance_id;
    report.config_revision = configuration.config_revision;
    report.routes = configuration.service_routes;
    assert_eq!(report.routes[0].target_port, 9090);

    probe.unavailable.store(true, Ordering::SeqCst);
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
    assert!(snapshot(&state, "default").await.unwrap().routes.is_empty());
    probe.unavailable.store(false, Ordering::SeqCst);
    accept(&state, &owner, &report).await.unwrap();
    let restored = snapshot(&state, "default").await.unwrap();
    assert_eq!(restored.routes.len(), 1);
    assert_ne!(
        restored.routes[0].installation_version,
        initial.routes[0].installation_version
    );
    assert_eq!(probe.calls.load(Ordering::SeqCst), 3);
}
