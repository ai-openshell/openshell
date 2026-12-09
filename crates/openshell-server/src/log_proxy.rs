// SPDX-License-Identifier: Apache-2.0

//! Authorized handlers use this stateless reverse-relay client after resolution.

use std::sync::Arc;
use std::time::Duration;

use openshell_core::proto::{
    GetSandboxLogsRequest, GetSandboxLogsResponse, SandboxStreamEvent, SupervisorLogRequest,
    WatchSandboxRequest, relay_open, sandbox_stream_event::Payload,
    supervisor_log_request::Operation,
};
use openshell_core::supervisor_logs::read_reply;
use tokio::io::DuplexStream;
use tonic::Status;

use crate::ServerState;

#[cfg(test)]
mod tests;

#[derive(Debug)]
pub struct ForwardError {
    pub stage: &'static str,
    pub status: Status,
}

async fn open(
    state: &Arc<ServerState>,
    sandbox_id: &str,
    operation: Operation,
) -> Result<DuplexStream, Status> {
    open_classified(state, sandbox_id, operation)
        .await
        .map_err(|error| error.status)
}

async fn open_classified(
    state: &Arc<ServerState>,
    sandbox_id: &str,
    operation: Operation,
) -> Result<DuplexStream, ForwardError> {
    if !state.supervisor_sessions.has_session(sandbox_id)
        && crate::supervisor_session::remote_supervisor_owner(state, sandbox_id)
            .await
            .map_err(|status| ForwardError {
                stage: "owner_lookup",
                status,
            })?
            .is_none()
    {
        return Err(ForwardError {
            stage: "no_owner",
            status: Status::unavailable("sandbox has no live supervisor session"),
        });
    }
    let (channel_id, receiver) = crate::supervisor_session::open_routed_relay_with_target(
        state,
        sandbox_id,
        relay_open::Target::Logs(SupervisorLogRequest {
            operation: Some(operation),
        }),
        String::new(),
        Duration::from_secs(5),
    )
    .await
    .map_err(|status| ForwardError {
        stage: "relay_open",
        status,
    })?;
    if let Ok(Ok(result)) = tokio::time::timeout(Duration::from_secs(5), receiver).await {
        result.map_err(|status| ForwardError {
            stage: "relay_wait",
            status,
        })
    } else {
        state
            .supervisor_sessions
            .fail_pending_relay(&channel_id, "supervisor log relay unavailable".into());
        Err(ForwardError {
            stage: "relay_wait",
            status: Status::unavailable("supervisor log relay unavailable"),
        })
    }
}

pub async fn history(
    state: &Arc<ServerState>,
    sandbox_id: &str,
    request: GetSandboxLogsRequest,
) -> Result<GetSandboxLogsResponse, Status> {
    let mut stream = open(state, sandbox_id, Operation::History(request)).await?;
    let mut response = GetSandboxLogsResponse::default();
    let mut bytes = 0;
    loop {
        let frame = read_reply(&mut stream).await?;
        response.buffer_total = response.buffer_total.max(frame.buffer_total);
        if let Some(SandboxStreamEvent {
            payload: Some(Payload::Log(line)),
            ..
        }) = frame.event
        {
            use prost::Message as _;
            bytes += line.encoded_len();
            if response.logs.len() >= 2000 || bytes > 1024 * 1024 {
                return Err(Status::resource_exhausted(
                    "supervisor log response exceeds limit",
                ));
            }
            response.logs.push(line);
        }
        if frame.end {
            return Ok(response);
        }
    }
}

pub async fn watch(
    state: &Arc<ServerState>,
    sandbox_id: &str,
    request: WatchSandboxRequest,
) -> Result<DuplexStream, Status> {
    open(state, sandbox_id, Operation::Watch(request)).await
}

pub async fn append(
    state: &Arc<ServerState>,
    sandbox_id: &str,
    event: SandboxStreamEvent,
) -> Result<(), ForwardError> {
    let mut stream = open_classified(state, sandbox_id, Operation::Append(event)).await?;
    loop {
        if read_reply(&mut stream)
            .await
            .map_err(|status| ForwardError {
                stage: "reply",
                status,
            })?
            .end
        {
            return Ok(());
        }
    }
}
