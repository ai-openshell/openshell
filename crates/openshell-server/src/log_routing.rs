// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Keeps each sandbox's log lines and platform events on one gateway replica,
//! its log home (see [`crate::supervisor_session::log_home_peer`]), so every
//! replica serves the same history.
//!
//! Every replica sends what it publishes to the home and proxies log reads and
//! log or event watches there. History does not follow a move: once another
//! replica records taking the session, the old home drops its buffers, which
//! ends the watches it serves.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use openshell_core::proto::{
    PeerPublishSandboxEventsRequest, PeerSandboxEvent, SandboxStreamEvent,
};
use prost::Message;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::ServerState;
use crate::gateway_metrics::{LogEventDrop, record_log_events_dropped};
use crate::persistence::{PersistenceResult, Store, WriteCondition};
use crate::supervisor_session::{forward_sandbox_events_to_peer, log_home_peer};

const HOME_OBJECT_TYPE: &str = "sandbox_log_home";
const HOME_ID_PREFIX: &str = "sandbox-log-home:";
/// Events waiting for the router; more are dropped.
const ROUTER_QUEUE: usize = 16 * 1024;
/// Events waiting to be sent to one peer, or for one sandbox's home to
/// resolve; more are dropped.
const PEER_QUEUE: usize = 8 * 1024;
/// Most events per forwarded batch.
const MAX_BATCH: usize = 512;
/// Encoded size budget per forwarded batch, well below the 1 MiB a peer
/// decodes.
const MAX_BATCH_BYTES: usize = 256 * 1024;
/// How long the router reuses resolved homes.
const HOME_CACHE_TTL: Duration = Duration::from_secs(2);
/// How long a peer's sender lingers without events.
const PEER_IDLE: Duration = Duration::from_mins(1);
/// How often a replica drops the buffers of sandboxes whose home moved away.
const MOVE_CHECK_INTERVAL: Duration = crate::bus_sweeper::SWEEP_INTERVAL;
/// Buffers active more recently than this are not checked. It outlasts
/// [`HOME_CACHE_TTL`], so events routed here before a move have stopped.
const MOVE_MIN_IDLE: Duration = Duration::from_secs(10);

fn home_object_id(sandbox_id: &str) -> String {
    format!("{HOME_ID_PREFIX}{sandbox_id}")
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
        let id = home_object_id(&sandbox_id);
        let condition = match state.store.get(HOME_OBJECT_TYPE, &id).await {
            Ok(Some(record)) if record.payload == state.replica_id.as_bytes() => return,
            Ok(Some(record)) => WriteCondition::MatchResourceVersion(record.resource_version),
            Ok(None) => WriteCondition::MustCreate,
            Err(error) => {
                warn!(sandbox_id, error = %error, "failed to read the sandbox log home");
                return;
            }
        };
        // Another replica may have taken the session since; it records itself.
        if !state.supervisor_sessions.has_session(&sandbox_id) {
            return;
        }
        let written = state
            .store
            .put_if(
                HOME_OBJECT_TYPE,
                &id,
                &sandbox_id,
                "",
                state.replica_id.as_bytes(),
                None,
                condition,
            )
            .await;
        // A conflict means another replica recorded itself in between.
        if let Err(error) = written
            && !error.is_expected()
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

enum Home {
    /// Events published while the home is being resolved, in publish order.
    Resolving(Vec<SandboxStreamEvent>),
    Known {
        peer: Option<String>,
        at: Instant,
    },
}

/// Keeps each sandbox's events in publish order. Homes resolve in background
/// tasks, so a slow store read holds back only that sandbox. Nothing here may
/// log with a `sandbox_id` field, which would route the line back to itself.
struct Router {
    state: Arc<ServerState>,
    homes: HashMap<String, Home>,
    peers: HashMap<String, mpsc::Sender<PeerSandboxEvent>>,
    resolved: mpsc::UnboundedSender<(String, Option<String>)>,
}

async fn route_events(
    state: Arc<ServerState>,
    mut events: mpsc::Receiver<(String, SandboxStreamEvent)>,
) {
    let (resolved, mut resolved_rx) = mpsc::unbounded_channel();
    let mut router = Router {
        state,
        homes: HashMap::new(),
        peers: HashMap::new(),
        resolved,
    };
    let mut expire = tokio::time::interval(HOME_CACHE_TTL);
    loop {
        tokio::select! {
            event = events.recv() => {
                let Some((sandbox_id, event)) = event else {
                    return;
                };
                router.route(sandbox_id, event);
            }
            Some((sandbox_id, peer)) = resolved_rx.recv() => router.resolved(&sandbox_id, peer),
            _ = expire.tick() => router.homes.retain(|_, home| {
                !matches!(home, Home::Known { at, .. } if at.elapsed() >= HOME_CACHE_TTL)
            }),
        }
    }
}

impl Router {
    fn route(&mut self, sandbox_id: String, event: SandboxStreamEvent) {
        match self.homes.get_mut(&sandbox_id) {
            Some(Home::Resolving(pending)) => {
                if pending.len() < PEER_QUEUE {
                    pending.push(event);
                } else {
                    record_log_events_dropped(LogEventDrop::QueueFull, 1);
                }
            }
            Some(Home::Known { peer, at }) if at.elapsed() < HOME_CACHE_TTL => {
                let peer = peer.clone();
                self.deliver(sandbox_id, peer, event);
            }
            _ if self.state.supervisor_sessions.has_session(&sandbox_id) => {
                self.state.tracing_log_bus.publish_here(&sandbox_id, event);
            }
            _ => {
                self.homes
                    .insert(sandbox_id.clone(), Home::Resolving(vec![event]));
                let state = self.state.clone();
                let resolved = self.resolved.clone();
                tokio::spawn(async move {
                    let peer = log_home_peer(&state, &sandbox_id).await;
                    let _ = resolved.send((sandbox_id, peer));
                });
            }
        }
    }

    fn resolved(&mut self, sandbox_id: &str, peer: Option<String>) {
        let known = Home::Known {
            peer: peer.clone(),
            at: Instant::now(),
        };
        let Some(Home::Resolving(pending)) = self.homes.insert(sandbox_id.to_string(), known)
        else {
            return;
        };
        for event in pending {
            self.deliver(sandbox_id.to_string(), peer.clone(), event);
        }
    }

    fn deliver(&mut self, sandbox_id: String, peer: Option<String>, event: SandboxStreamEvent) {
        let Some(endpoint) =
            peer.filter(|_| !self.state.supervisor_sessions.has_session(&sandbox_id))
        else {
            self.state.tracing_log_bus.publish_here(&sandbox_id, event);
            return;
        };
        let event = PeerSandboxEvent {
            sandbox_id,
            event: Some(event),
        };
        let sender = self
            .peers
            .entry(endpoint.clone())
            .or_insert_with(|| spawn_peer_sender(&self.state, endpoint.clone()));
        let event = match sender.try_send(event) {
            Err(TrySendError::Closed(event)) => {
                *sender = spawn_peer_sender(&self.state, endpoint);
                sender.try_send(event)
            }
            sent => sent,
        };
        if event.is_err() {
            record_log_events_dropped(LogEventDrop::QueueFull, 1);
        }
    }
}

/// Batch events to `endpoint` in order. Exits once idle; the router replaces
/// it on the next event.
fn spawn_peer_sender(state: &Arc<ServerState>, endpoint: String) -> mpsc::Sender<PeerSandboxEvent> {
    let (events_tx, mut events_rx) = mpsc::channel(PEER_QUEUE);
    let state = state.clone();
    tokio::spawn(async move {
        let mut received = Vec::with_capacity(MAX_BATCH);
        while let Ok(count) =
            tokio::time::timeout(PEER_IDLE, events_rx.recv_many(&mut received, MAX_BATCH)).await
        {
            if count == 0 {
                return;
            }
            for events in byte_batches(std::mem::take(&mut received)) {
                let count = events.len();
                let request = PeerPublishSandboxEventsRequest { events };
                if let Err(status) =
                    forward_sandbox_events_to_peer(&state, &endpoint, request).await
                {
                    record_log_events_dropped(LogEventDrop::ForwardFailed, count);
                    debug!(endpoint, error = %status, "dropped sandbox events for an unreachable log home");
                }
            }
        }
    });
    events_tx
}

/// Split `events` into batches of at most [`MAX_BATCH_BYTES`] encoded. An
/// event larger than that goes alone.
fn byte_batches(events: Vec<PeerSandboxEvent>) -> Vec<Vec<PeerSandboxEvent>> {
    let mut batches = Vec::new();
    let mut batch = Vec::new();
    let mut bytes = 0;
    for event in events {
        let len = event.encoded_len();
        let size = 1 + prost::length_delimiter_len(len) + len;
        if !batch.is_empty() && bytes + size > MAX_BATCH_BYTES {
            batches.push(std::mem::take(&mut batch));
            bytes = 0;
        }
        bytes += size;
        batch.push(event);
    }
    if !batch.is_empty() {
        batches.push(batch);
    }
    batches
}

/// Drop the buffers of sandboxes whose log home moved to another replica,
/// ending the watches served from them.
async fn drop_moved_buffers(state: Arc<ServerState>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut timer = tokio::time::interval(MOVE_CHECK_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            _ = timer.tick() => match drop_moved_once(&state, MOVE_MIN_IDLE).await {
                Ok(0) => {}
                Ok(dropped) => info!(dropped, "dropped log buffers of sandboxes whose log home moved"),
                Err(error) => warn!(error = %error, "failed to check sandbox log homes"),
            },
        }
    }
}

/// Drop idle buffers whose sandbox another live replica recorded as its log
/// home, and return how many were dropped. One batched read covers them all.
async fn drop_moved_once(state: &ServerState, min_idle: Duration) -> PersistenceResult<usize> {
    let ids: Vec<String> = state
        .tracing_log_bus
        .idle_sandbox_ids(min_idle)
        .iter()
        .filter(|id| !state.supervisor_sessions.has_session(id))
        .map(|id| home_object_id(id))
        .collect();
    if ids.is_empty() {
        return Ok(0);
    }
    let records = state.store.get_many(HOME_OBJECT_TYPE, &ids).await?;
    let Ok(peers) = state.gateway_peers.read() else {
        return Ok(0);
    };
    let mut dropped = 0;
    for record in records {
        let moved = record.payload != state.replica_id.as_bytes()
            && std::str::from_utf8(&record.payload).is_ok_and(|home| peers.contains_key(home));
        if let Some(sandbox_id) = record.id.strip_prefix(HOME_ID_PREFIX)
            && moved
        {
            state.tracing_log_bus.remove(sandbox_id);
            dropped += 1;
        }
    }
    Ok(dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(bytes: usize) -> PeerSandboxEvent {
        PeerSandboxEvent {
            sandbox_id: "x".repeat(bytes),
            event: None,
        }
    }

    #[test]
    fn forwarded_batches_stay_within_the_byte_budget() {
        let events = vec![
            event(100 * 1024),
            event(100 * 1024),
            event(100 * 1024),
            event(10),
        ];

        let batches = byte_batches(events);

        assert_eq!(batches.iter().map(Vec::len).collect::<Vec<_>>(), [2, 2]);
        for batch in &batches {
            let request = PeerPublishSandboxEventsRequest {
                events: batch.clone(),
            };
            assert!(request.encoded_len() <= MAX_BATCH_BYTES);
        }
    }

    #[tokio::test]
    async fn only_buffers_whose_home_moved_to_a_live_replica_are_dropped() {
        let state = crate::grpc::test_support::test_server_state().await;
        state
            .gateway_peers
            .write()
            .unwrap()
            .insert("replica-b".to_string(), "http://replica-b".to_string());
        for (sandbox_id, home) in [
            ("sb-moved", "replica-b"),
            ("sb-dead-home", "replica-gone"),
            ("sb-here", state.replica_id.as_str()),
        ] {
            state
                .store
                .put(
                    HOME_OBJECT_TYPE,
                    &home_object_id(sandbox_id),
                    sandbox_id,
                    "",
                    home.as_bytes(),
                    None,
                )
                .await
                .unwrap();
        }
        for sandbox_id in ["sb-moved", "sb-dead-home", "sb-here", "sb-no-record"] {
            state
                .tracing_log_bus
                .publish_external(openshell_core::proto::SandboxLogLine {
                    sandbox_id: sandbox_id.to_string(),
                    message: "line".to_string(),
                    ..Default::default()
                });
        }

        assert_eq!(drop_moved_once(&state, Duration::ZERO).await.unwrap(), 1);
        assert!(state.tracing_log_bus.tail("sb-moved", 10).is_empty());
        for kept in ["sb-dead-home", "sb-here", "sb-no-record"] {
            assert_eq!(state.tracing_log_bus.tail(kept, 10).len(), 1, "{kept}");
        }
    }

    #[test]
    fn an_oversized_event_goes_alone() {
        let batches = byte_batches(vec![event(10), event(MAX_BATCH_BYTES), event(10)]);

        assert_eq!(batches.iter().map(Vec::len).collect::<Vec<_>>(), [1, 1, 1]);
    }
}
