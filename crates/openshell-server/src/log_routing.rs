// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Keeps each sandbox's log lines and platform events on one gateway replica,
//! its log home (see [`crate::supervisor_session::log_home_peer`]), so every
//! replica serves the same history.
//!
//! Every replica sends what it publishes to the home and proxies log reads and
//! log or event watches there. History does not follow a move: the old home
//! drops its buffers, which ends the watches it serves.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use openshell_core::proto::{
    PeerPublishSandboxEventsRequest, PeerSandboxEvent, SandboxStreamEvent,
};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::ServerState;
use crate::persistence::{PersistenceResult, Store, WriteCondition};
use crate::supervisor_session::{forward_sandbox_events_to_peer, log_home_peer};

const HOME_OBJECT_TYPE: &str = "sandbox_log_home";
/// Events waiting for the router; more are dropped.
const ROUTER_QUEUE: usize = 16 * 1024;
/// Events waiting to be sent to one peer; more are dropped.
const PEER_QUEUE: usize = 8 * 1024;
/// Most events per forwarded batch.
const MAX_BATCH: usize = 512;
/// How long the router reuses resolved homes.
const HOME_CACHE_TTL: Duration = Duration::from_secs(2);
/// How long a peer's sender lingers without events.
const PEER_IDLE: Duration = Duration::from_mins(1);
/// How often a replica drops the buffers of sandboxes whose home moved away.
const HOME_CHECK_INTERVAL: Duration = Duration::from_secs(5);

fn home_object_id(sandbox_id: &str) -> String {
    format!("sandbox-log-home:{sandbox_id}")
}

/// The replica that last held `sandbox_id`'s supervisor session.
pub async fn last_home(state: &ServerState, sandbox_id: &str) -> Option<String> {
    let record = state
        .store
        .get(HOME_OBJECT_TYPE, &home_object_id(sandbox_id))
        .await
        .ok()??;
    String::from_utf8(record.payload).ok()
}

/// Record this replica as the last to hold `sandbox_id`'s supervisor session.
pub fn record_home(state: &Arc<ServerState>, sandbox_id: &str) {
    if state.store.is_single_replica() {
        return;
    }
    let state = state.clone();
    let sandbox_id = sandbox_id.to_string();
    tokio::spawn(async move {
        if last_home(&state, &sandbox_id).await.as_deref() == Some(state.replica_id.as_str()) {
            return;
        }
        if let Err(error) = state
            .store
            .put_if(
                HOME_OBJECT_TYPE,
                &home_object_id(&sandbox_id),
                &sandbox_id,
                "",
                state.replica_id.as_bytes(),
                None,
                WriteCondition::Unconditional,
            )
            .await
        {
            warn!(sandbox_id, error = %error, "failed to record the sandbox log home");
        }
    });
}

pub async fn delete_home(store: &Store, sandbox_id: &str) -> PersistenceResult<bool> {
    store
        .delete(HOME_OBJECT_TYPE, &home_object_id(sandbox_id))
        .await
}

/// Route every sandbox event this replica publishes to its log home. Only
/// multi-replica deployments need it.
pub fn spawn(state: Arc<ServerState>, shutdown_rx: watch::Receiver<bool>) {
    let (events_tx, events_rx) = mpsc::channel(ROUTER_QUEUE);
    state.tracing_log_bus.route_to(events_tx);
    tokio::spawn(route_events(state.clone(), events_rx));
    tokio::spawn(drop_moved_buffers(state, shutdown_rx));
}

/// One task keeps each sandbox's events in publish order. It must not log
/// with a `sandbox_id` field, which would route the line back to itself.
async fn route_events(
    state: Arc<ServerState>,
    mut events: mpsc::Receiver<(String, SandboxStreamEvent)>,
) {
    let mut homes = HashMap::<String, Option<String>>::new();
    let mut homes_since = Instant::now();
    let mut peers = HashMap::<String, mpsc::Sender<PeerSandboxEvent>>::new();
    while let Some((sandbox_id, event)) = events.recv().await {
        if homes_since.elapsed() >= HOME_CACHE_TTL {
            homes.clear();
            homes_since = Instant::now();
        }
        let home = if let Some(home) = homes.get(&sandbox_id) {
            home.clone()
        } else {
            let home = log_home_peer(&state, &sandbox_id).await;
            homes.insert(sandbox_id.clone(), home.clone());
            home
        };
        let Some(endpoint) = home else {
            state.tracing_log_bus.publish_here(&sandbox_id, event);
            continue;
        };
        let event = PeerSandboxEvent {
            sandbox_id,
            event: Some(event),
        };
        let sender = peers
            .entry(endpoint.clone())
            .or_insert_with(|| spawn_peer_sender(&state, endpoint.clone()));
        if let Err(TrySendError::Closed(event)) = sender.try_send(event) {
            *sender = spawn_peer_sender(&state, endpoint);
            let _ = sender.try_send(event);
        }
    }
}

/// Batch events to `endpoint` in order. Exits once idle; the router replaces
/// it on the next event.
fn spawn_peer_sender(state: &Arc<ServerState>, endpoint: String) -> mpsc::Sender<PeerSandboxEvent> {
    let (events_tx, mut events_rx) = mpsc::channel(PEER_QUEUE);
    let state = state.clone();
    tokio::spawn(async move {
        let mut batch = Vec::with_capacity(MAX_BATCH);
        while let Ok(received) =
            tokio::time::timeout(PEER_IDLE, events_rx.recv_many(&mut batch, MAX_BATCH)).await
        {
            if received == 0 {
                return;
            }
            let request = PeerPublishSandboxEventsRequest {
                events: std::mem::take(&mut batch),
            };
            if let Err(status) = forward_sandbox_events_to_peer(&state, &endpoint, request).await {
                debug!(endpoint, error = %status, "dropped sandbox events for an unreachable log home");
            }
        }
    });
    events_tx
}

/// Drop the buffers of sandboxes whose log home moved to another replica,
/// ending the watches served from them.
async fn drop_moved_buffers(state: Arc<ServerState>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut timer = tokio::time::interval(HOME_CHECK_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            _ = timer.tick() => {
                for sandbox_id in state.tracing_log_bus.idle_sandbox_ids(Duration::ZERO) {
                    if log_home_peer(&state, &sandbox_id).await.is_some() {
                        state.tracing_log_bus.remove(&sandbox_id);
                        debug!(sandbox_id, "dropped sandbox log buffers; its log home moved");
                    }
                }
            }
        }
    }
}
