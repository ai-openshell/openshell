// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The private `openshell.supervisor.host.v1` service: the gateway end of the
//! supervisor assignment streams. Shared hosts attach with gateway-issued host
//! tokens; dedicated warm supervisors register with driver-authenticated physical
//! identities and wait for their own durable claim. Neither bootstrap identity
//! is accepted on the ordinary sandbox APIs.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use futures::StreamExt as _;
use openshell_core::proto::supervisor_host::v1::supervisor_host_server::SupervisorHost;
use openshell_core::proto::supervisor_host::v1::{
    HostGatewayMessage, HostMessage, RegisterSupervisorRequest, RegisterSupervisorResponse,
    host_gateway_message::Payload,
};
use openshell_supervisor_control::controller::redirect;
use openshell_supervisor_control::pool_timing::{HEARTBEAT_INTERVAL, MEMBER_TTL};
use tonic::{Request, Response, Status, Streaming};

use crate::ServerState;
use crate::auth::principal::Principal;

/// gRPC path prefix of the supervisor host service.
pub const SUPERVISOR_HOST_PATH_PREFIX: &str = "/openshell.supervisor.host.v1.SupervisorHost/";

#[derive(Clone)]
pub struct SupervisorHostService {
    state: Arc<ServerState>,
}

impl SupervisorHostService {
    #[must_use]
    pub fn new(state: Arc<ServerState>) -> Self {
        Self { state }
    }
}

#[tonic::async_trait]
impl SupervisorHost for SupervisorHostService {
    type RegisterSupervisorStream = Pin<
        Box<
            dyn tokio_stream::Stream<Item = Result<RegisterSupervisorResponse, Status>>
                + Send
                + 'static,
        >,
    >;

    async fn register_supervisor(
        &self,
        request: Request<RegisterSupervisorRequest>,
    ) -> Result<Response<Self::RegisterSupervisorStream>, Status> {
        let expected = match request.extensions().get::<Principal>() {
            Some(Principal::SupervisorRegistration(identity)) => identity.clone(),
            _ => {
                return Err(Status::permission_denied(
                    "registration requires physical supervisor authentication",
                ));
            }
        };
        let credential = crate::auth::authenticator::bearer_credential(request.metadata().as_ref())
            .ok_or_else(|| Status::unauthenticated("missing bootstrap credential"))?
            .to_string();
        let pool = self
            .state
            .dedicated_warm_pool
            .clone()
            .ok_or_else(|| Status::failed_precondition("dedicated warm pooling is disabled"))?;
        let state = self.state.clone();
        // Subscribe before reading: a concurrent claim must be seen either by
        // validation or by this subscription. Reconnects replace the old stream.
        let mut registration = pool.registrations.subscribe(&expected.route)?;
        let cancelled = registration.cancelled();
        tracing::info!(route = %expected.route, "dedicated supervisor registration pending");
        let mut shutdown = state.supervisor_sessions.subscribe_shutdown();
        let wait = async move {
            loop {
                let (stamp, material) = pool.check_dedicated_registration(&expected).await?;
                registration.baseline(stamp);
                if material.is_some() {
                    // The original Pod/CR binding must still exist at delivery.
                    // Re-reading also fences replaced Pods and namespace retirement.
                    let observed = state
                        .compute
                        .authenticate_compute_credential(&credential, true)
                        .await?;
                    if observed.supervisor_registration.as_ref() != Some(&expected)
                        || !observed.sandbox_id.is_empty()
                    {
                        return Err(Status::permission_denied(
                            "physical supervisor binding changed",
                        ));
                    }
                    // Recheck durable identity/epoch after the external identity read.
                    let launch_material = pool
                        .dedicated_registration(&expected)
                        .await?
                        .ok_or_else(|| Status::permission_denied("claim was withdrawn"))?;
                    tracing::info!(route = %expected.route, "dedicated supervisor claim delivered");
                    return Ok(RegisterSupervisorResponse { launch_material });
                }
                registration.changed().await?;
            }
        };
        let outbound = futures::stream::once(async move {
            tokio::select! {
                biased;
                () = cancelled => Err(Status::unavailable("supervisor registration replaced or gateway is shutting down")),
                _ = shutdown.wait_for(|stopping| *stopping) => Err(Status::unavailable("gateway is shutting down")),
                result = wait => result,
            }
        });
        Ok(Response::new(Box::pin(outbound)))
    }

    type AttachStream = Pin<
        Box<dyn tokio_stream::Stream<Item = Result<HostGatewayMessage, Status>> + Send + 'static>,
    >;

    async fn attach(
        &self,
        request: Request<Streaming<HostMessage>>,
    ) -> Result<Response<Self::AttachStream>, Status> {
        let (identity, pod_uid) = match request.extensions().get::<Principal>() {
            Some(Principal::Supervisor(supervisor)) => {
                (supervisor.identity.clone(), supervisor.pod_uid.clone())
            }
            _ => {
                return Err(Status::permission_denied(
                    "the supervisor assignment stream requires a supervisor token",
                ));
            }
        };
        let controller = self
            .state
            .compute
            .supervisor_host()
            .ok_or_else(|| {
                Status::failed_precondition("this gateway does not host a shared supervisor")
            })?
            .clone();
        // A stopping replica sheds its hosts so they reattach to a live one
        // before their sandbox sessions follow them there.
        let mut shutdown = self.state.supervisor_sessions.subscribe_shutdown();
        if *shutdown.borrow() {
            return Err(Status::unavailable("gateway is shutting down"));
        }
        let state = self.state.clone();
        let registration_state = state.clone();
        let workspace = identity.workspace.clone();
        let binding = if let Some(workspace) = &workspace {
            let (Some(auth), Some(name), Some(uid)) = (
                state.supervisor_authenticator.clone(),
                identity.pod_name.clone(),
                pod_uid,
            ) else {
                return Err(Status::permission_denied(
                    "missing workspace supervisor Pod binding",
                ));
            };
            Some((auth, workspace.clone(), name, uid))
        } else {
            None
        };
        let registration_workspace = workspace.clone();
        let (member_id, outbound) = controller
            .attach_with_app_endpoint(
                identity,
                request.into_inner(),
                |member_id, accepts_redirect| host_home(&state, member_id, accepts_redirect),
                |hello| {
                    let state = &state;
                    async move {
                        crate::supervisor_pool::app_registration::cached(
                            state,
                            &hello,
                            workspace.as_deref(),
                        )
                        .await
                    }
                },
                move |hello| {
                    let state = registration_state.clone();
                    let workspace = registration_workspace.clone();
                    async move {
                        crate::supervisor_pool::app_registration::register(
                            &state,
                            &hello,
                            workspace.as_deref(),
                        )
                        .await
                    }
                },
            )
            .await?;
        let outbound = async_stream::stream! {
            let mut outbound = outbound;
            let mut tick = tokio::time::interval(state.supervisor_session_config.interval());
            let mut last_check = tokio::time::Instant::now();
            loop {
                tokio::select! {
                    () = async { let _ = shutdown.wait_for(|shutdown| *shutdown).await; } => {
                        if let Some(endpoint) = host_home(&state, &member_id, true) {
                            yield Ok(redirect(endpoint));
                        }
                        break;
                    }
                    _ = tick.tick(), if state.supervisor_session_config.rebalance_enabled => {
                        if let Some(endpoint) = rebalance_host(&state, &member_id) {
                            tracing::info!(member_id, peer_endpoint = %endpoint, "handing off idle supervisor host");
                            yield Ok(redirect(endpoint));
                            break;
                        }
                    }
                    message = outbound.next() => match message {
                        Some(Ok(message)) => {
                            // Membership is shared across replicas. A workspace
                            // name can be reused while an old stream is open.
                            if let Some((auth, workspace, name, uid)) = &binding
                                && (matches!(&message.payload, Some(Payload::Assignments(_) | Payload::RouteOwner(_)))
                                    || last_check.elapsed() >= MEMBER_TTL)
                            {
                                // Leave room for heartbeats within the host's silence timeout.
                                let result = tokio::time::timeout(
                                    HEARTBEAT_INTERVAL,
                                    auth.check_workspace_pod(workspace, name, uid),
                                ).await.unwrap_or_else(|_| {
                                    Err(Status::unavailable("workspace supervisor Pod check timed out"))
                                });
                                if let Err(error) = result {
                                    yield Err(error);
                                    break;
                                }
                                last_check = tokio::time::Instant::now();
                            }
                            yield Ok(message);
                        }
                        Some(Err(error)) => {
                            yield Err(error);
                            break;
                        }
                        None => break,
                    }
                }
            }
        };
        Ok(Response::new(Box::pin(outbound)))
    }
}

fn rebalance_host(state: &ServerState, member_id: &str) -> Option<String> {
    if state.store.is_single_replica() || state.gateway_shutting_down.load(Ordering::Acquire) {
        return None;
    }
    let sandbox_ids = state
        .compute
        .supervisor_host()?
        .member_sandboxes(member_id)?;
    let ring = state.gateway_ring.read().ok()?.clone();
    let peers = state.gateway_peers.read().ok()?;
    let mut endpoint = None;
    state.supervisor_spread.rebalance(
        &ring,
        &state.replica_id,
        member_id,
        state.supervisor_session_config.interval(),
        |target| {
            let Some(peer_endpoint) = peers.get(target).filter(|endpoint| !endpoint.is_empty())
            else {
                return false;
            };
            if !state.supervisor_sessions.handoff_idle(
                &sandbox_ids,
                openshell_core::proto::SessionRedirect {
                    peer_endpoint: peer_endpoint.clone(),
                    owner_replica_id: target.to_string(),
                },
                state.supervisor_session_config.interval(),
            ) {
                return false;
            }
            endpoint = Some(peer_endpoint.clone());
            true
        },
    )?;
    endpoint
}

/// Peer endpoint of the replica that should serve the shared supervisor
/// `member_id` when that is not this replica. A stopping replica leaves
/// itself out.
fn host_home(state: &ServerState, member_id: &str, accepts_redirect: bool) -> Option<String> {
    if state.store.is_single_replica() {
        return None;
    }
    let ring = state.gateway_ring.read().ok()?;
    let ring = if state.gateway_shutting_down.load(Ordering::Acquire) {
        ring.without(&state.replica_id)
    } else {
        ring.clone()
    };
    let home =
        state
            .supervisor_spread
            .route(&ring, &state.replica_id, member_id, accepts_redirect)?;
    state
        .gateway_peers
        .read()
        .ok()?
        .get(&home)
        .filter(|endpoint| !endpoint.is_empty())
        .cloned()
}
