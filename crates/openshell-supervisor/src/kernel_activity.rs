// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OCSF for the in-guest kernel monitor of a VM sandbox (the guest runtime's
//! BPF LSM): seal violations, filesystem denials, optional exec and exit, and
//! findings when the monitor's events were lost or it stopped reporting.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openshell_isolation_interface::contract::BackendError;
use openshell_ocsf::{
    ActionId, ActivityId, ConfidenceId, DetectionFindingBuilder, DispositionId, FindingInfo,
    OcsfEvent, Process, ProcessActivityBuilder, SeverityId, StatusId, ocsf_emit,
};
use openshell_sandbox_backend::boundary_protocol::{KernelEventKindWire, KernelEventWire};
use openshell_sandbox_backend::{KernelEventBatch, KernelEventSource};

const RETRY_DELAY: Duration = Duration::from_secs(1);
/// Bound on the final read when the relay finishes.
pub const FINISH_TIMEOUT: Duration = Duration::from_secs(2);
/// Shortest interval between two lost-event findings; losses in between are
/// added to the next one.
const LOSS_REPORT_INTERVAL: Duration = Duration::from_mins(1);

/// Reads kernel monitor events from `source` and emits them until finished
/// or dropped.
pub struct KernelActivityRelay {
    task: tokio::task::JoinHandle<()>,
    source: KernelEventSource,
    relay: Arc<Mutex<Relay>>,
    process_lifecycle: bool,
}

impl Drop for KernelActivityRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl KernelActivityRelay {
    /// Stop reading, then emit the events already recorded and any loss not
    /// yet reported, waiting at most `timeout` for them.
    pub async fn finish(mut self, timeout: Duration) {
        self.task.abort();
        let _ = (&mut self.task).await;
        let after = lock(&self.relay).after;
        let read = self.source.read(after, false, self.process_lifecycle);
        let mut emitted = match tokio::time::timeout(timeout, read).await {
            Ok(Ok(batch)) => lock(&self.relay).accept(batch, Instant::now()),
            Ok(Err(error)) => {
                tracing::debug!(%error, "final read of sandbox kernel events failed");
                Vec::new()
            }
            Err(_) => {
                tracing::debug!("final read of sandbox kernel events timed out");
                Vec::new()
            }
        };
        emitted.extend(lock(&self.relay).flush_loss());
        for event in emitted {
            ocsf_emit!(event);
        }
    }
}

/// Start relaying. With `process_lifecycle`, the runtime also records and the
/// relay exports exec and exit events, one per workload process.
pub fn start(source: KernelEventSource, process_lifecycle: bool) -> KernelActivityRelay {
    let relay = Arc::new(Mutex::new(Relay::default()));
    let task = tokio::spawn({
        let source = source.clone();
        let relay = relay.clone();
        async move {
            let mut failing = false;
            // The first read returns at once, so a runtime without a monitor
            // is recognized without waiting.
            let mut wait = false;
            loop {
                let after = lock(&relay).after;
                match source.read(after, wait, process_lifecycle).await {
                    Ok(batch) => {
                        failing = false;
                        if !batch.monitor_present {
                            tracing::debug!("sandbox runtime has no kernel monitor");
                            return;
                        }
                        wait = true;
                        let emitted = lock(&relay).accept(batch, Instant::now());
                        for event in emitted {
                            ocsf_emit!(event);
                        }
                    }
                    Err(BackendError::Terminated(_)) => return,
                    Err(BackendError::Unavailable(error)) => {
                        tracing::warn!(%error, "sandbox kernel events unavailable; no longer reading them");
                        return;
                    }
                    Err(error) => {
                        if failing {
                            tracing::debug!(%error, "reading sandbox kernel events failed; retrying");
                        } else {
                            tracing::warn!(%error, "reading sandbox kernel events failed; retrying");
                        }
                        failing = true;
                        tokio::time::sleep(RETRY_DELAY).await;
                    }
                }
            }
        }
    });
    KernelActivityRelay {
        task,
        source,
        relay,
        process_lifecycle,
    }
}

fn lock(relay: &Mutex<Relay>) -> std::sync::MutexGuard<'_, Relay> {
    relay
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sequence cursor over the runtime's kernel events, plus losses not yet
/// reported. The cursor is unset until the first event, so a replacement
/// supervisor resumes after the events its predecessor read.
#[derive(Default)]
struct Relay {
    after: Option<u64>,
    /// Events the runtime evicted before they were read.
    pending_evicted: u64,
    /// Events the kernel could not queue for the runtime.
    pending_dropped: u64,
    last_loss_report: Option<Instant>,
}

impl Relay {
    fn accept(&mut self, batch: KernelEventBatch, now: Instant) -> Vec<OcsfEvent> {
        self.pending_evicted = self.pending_evicted.saturating_add(batch.lost);
        let mut emitted = Vec::new();
        for event in batch.events {
            self.after = Some(
                self.after
                    .map_or(event.sequence, |after| after.max(event.sequence)),
            );
            match event.kind {
                KernelEventKindWire::Dropped => {
                    self.pending_dropped = self.pending_dropped.saturating_add(event.dropped);
                }
                _ => emitted.push(kernel_event(&event)),
            }
        }
        let due = self
            .last_loss_report
            .is_none_or(|last| now.saturating_duration_since(last) >= LOSS_REPORT_INTERVAL);
        if due && let Some(finding) = self.flush_loss() {
            self.last_loss_report = Some(now);
            emitted.push(finding);
        }
        emitted
    }

    /// One finding for the losses not yet reported, if any.
    fn flush_loss(&mut self) -> Option<OcsfEvent> {
        if self.pending_evicted == 0 && self.pending_dropped == 0 {
            return None;
        }
        let (dropped, evicted) = (self.pending_dropped, self.pending_evicted);
        self.pending_dropped = 0;
        self.pending_evicted = 0;
        tracing::warn!(
            dropped,
            evicted,
            "sandbox kernel monitor events were lost before they were exported"
        );
        Some(
            DetectionFindingBuilder::new(openshell_ocsf::ctx::ctx())
                .activity(ActivityId::Open)
                .severity(SeverityId::Medium)
                .confidence(ConfidenceId::High)
                .is_alert(false)
                .finding_info(FindingInfo::new(
                    "sandbox-bpf-lsm-events-lost",
                    "BPF LSM events lost",
                ))
                .evidence_pairs(&[
                    ("ringbuf_dropped", &dropped.to_string()),
                    ("evicted", &evicted.to_string()),
                ])
                .message(format!(
                    "bpf-lsm events lost ringbuf_dropped={dropped} evicted={evicted}"
                ))
                .build(),
        )
    }
}

fn kernel_event(event: &KernelEventWire) -> OcsfEvent {
    let comm = if event.comm.is_empty() {
        "-"
    } else {
        event.comm.as_str()
    };
    let parent = || Process::new("-", i64::from(event.ppid));
    let mut process = Process::new(comm, i64::from(event.tgid)).with_parent(parent());
    if event.euid != u32::MAX && event.egid != u32::MAX {
        process.user = Some(openshell_ocsf::User::workload(event.euid, event.egid, []));
    }
    let ctx = openshell_ocsf::ctx::ctx();
    // The runtime's sequence and read time identify the event, so a
    // replacement supervisor that reads it again reports the same uid.
    let uid = format!(
        "{}/bpf-lsm/{}/{}",
        ctx.sandbox_id, event.time_ms, event.sequence
    );
    let (tgid, ppid, uid_value) = (event.tgid, event.ppid, event.uid);
    match event.kind {
        KernelEventKindWire::Exec | KernelEventKindWire::Exit => {
            let exec = event.kind == KernelEventKindWire::Exec;
            ProcessActivityBuilder::new(ctx)
                .activity(if exec {
                    ActivityId::Open
                } else {
                    ActivityId::Close
                })
                .action(ActionId::Allowed)
                .disposition(DispositionId::Allowed)
                .severity(SeverityId::Informational)
                .status(StatusId::Success)
                .process(process)
                .actor_process(parent())
                .time(event.time_ms)
                .uid(uid)
                .message(if exec {
                    format!(
                        "bpf-lsm exec pid={tgid} ppid={ppid} uid={uid_value} comm={comm} ino={}",
                        event.ino
                    )
                } else {
                    format!("bpf-lsm exit pid={tgid} ppid={ppid} uid={uid_value} comm={comm}")
                })
                .build()
        }
        KernelEventKindWire::FilesystemDenied => ProcessActivityBuilder::new(ctx)
            .activity(ActivityId::Open)
            .action(ActionId::Denied)
            .disposition(DispositionId::Blocked)
            .severity(SeverityId::Medium)
            .status(StatusId::Failure)
            .process(process.clone())
            .actor_process(process)
            .time(event.time_ms)
            .uid(uid)
            .message(format!(
                "bpf-lsm filesystem policy denied rule={} pid={tgid} uid={uid_value} comm={comm} dev={} ino={}",
                event.reason, event.dev, event.ino
            ))
            .build(),
        KernelEventKindWire::SealDenied => DetectionFindingBuilder::new(ctx)
            .activity(ActivityId::Open)
            .action(ActionId::Denied)
            .disposition(DispositionId::Blocked)
            .severity(SeverityId::High)
            .confidence(ConfidenceId::High)
            .is_alert(true)
            .finding_info(FindingInfo::new(
                "sandbox-bpf-lsm-seal-denied",
                "BPF LSM shim seal violation",
            ))
            .evidence_pairs(&[
                ("reason", &event.reason.to_string()),
                ("pid", &tgid.to_string()),
                ("ppid", &ppid.to_string()),
                ("uid", &uid_value.to_string()),
                ("comm", comm),
            ])
            .message(format!(
                "bpf-lsm seal denied reason={} pid={tgid} uid={uid_value} comm={comm} dev={} ino={}",
                event.reason, event.dev, event.ino
            ))
            .build(),
        // `Relay::accept` folds drop counts into the loss finding.
        KernelEventKindWire::MonitorStopped | KernelEventKindWire::Dropped => {
            DetectionFindingBuilder::new(ctx)
                .activity(ActivityId::Open)
                .severity(SeverityId::High)
                .confidence(ConfidenceId::High)
                .is_alert(true)
                .finding_info(FindingInfo::new(
                    "sandbox-bpf-lsm-monitor-stopped",
                    "BPF LSM monitor stopped reporting",
                ))
                .message(
                    "bpf-lsm monitor stopped reporting; later in-guest denials are not exported"
                        .to_string(),
                )
                .build()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(sequence: u64, kind: KernelEventKindWire) -> KernelEventWire {
        KernelEventWire {
            sequence,
            kind,
            reason: 4,
            pid: 41,
            tgid: 40,
            ppid: 2,
            uid: 0,
            euid: 0,
            egid: 0,
            dev: (8 << 20) | 1,
            ino: 99,
            comm: "bpftool".to_string(),
            dropped: 0,
            time_ms: 1_793_750_400_200 + i64::try_from(sequence).unwrap(),
        }
    }

    fn batch(events: Vec<KernelEventWire>, lost: u64) -> KernelEventBatch {
        KernelEventBatch {
            events,
            lost,
            monitor_present: true,
        }
    }

    /// The event as JSON, checked against the OCSF schema.
    fn json(event: &OcsfEvent) -> serde_json::Value {
        let json = serde_json::to_value(event).unwrap();
        openshell_ocsf_validate::validate_event(&json).unwrap_or_else(|e| panic!("{e}"));
        json
    }

    #[test]
    fn a_seal_violation_becomes_a_high_severity_alert() {
        let mut relay = Relay::default();
        let emitted = relay.accept(
            batch(vec![event(1, KernelEventKindWire::SealDenied)], 0),
            Instant::now(),
        );
        assert_eq!(relay.after, Some(1));
        assert_eq!(emitted.len(), 1);
        let finding = json(&emitted[0]);
        assert_eq!(finding["class_uid"], 2004);
        assert_eq!(
            finding["finding_info"]["uid"],
            "sandbox-bpf-lsm-seal-denied"
        );
        assert_eq!(finding["severity_id"], 4);
        assert_eq!(finding["is_alert"], true);
        assert_eq!(finding["disposition_id"], 2);
        assert_eq!(
            finding["message"],
            format!(
                "bpf-lsm seal denied reason=4 pid=40 uid=0 comm=bpftool dev={} ino=99",
                (8 << 20) | 1
            )
        );
    }

    #[test]
    fn denials_and_lifecycle_become_process_activity() {
        let mut relay = Relay::default();
        let emitted = relay.accept(
            batch(
                vec![
                    event(1, KernelEventKindWire::FilesystemDenied),
                    event(2, KernelEventKindWire::Exec),
                    event(3, KernelEventKindWire::Exit),
                ],
                0,
            ),
            Instant::now(),
        );
        let denied = json(&emitted[0]);
        assert_eq!(denied["class_name"], "Process Activity");
        assert_eq!(denied["action_id"], 2);
        assert_eq!(denied["status"], "Failure");
        assert_eq!(denied["process"]["pid"], 40);
        assert_eq!(denied["process"]["name"], "bpftool");
        assert_eq!(denied["time"], 1_793_750_400_201_i64);

        let exec = json(&emitted[1]);
        assert_eq!(exec["activity_name"], "Launch");
        assert_eq!(exec["process"]["parent_process"]["pid"], 2);
        assert_eq!(exec["actor"]["process"]["pid"], 2);
        let exit = json(&emitted[2]);
        assert_eq!(exit["activity_name"], "Terminate");
    }

    #[test]
    fn a_replayed_event_keeps_its_time_and_uid() {
        let denied = event(5, KernelEventKindWire::FilesystemDenied);
        let first = json(&kernel_event(&denied));
        let replayed = json(&kernel_event(&denied));
        assert_eq!(replayed["metadata"]["uid"], first["metadata"]["uid"]);
        assert_eq!(replayed["time"], first["time"]);
        let other = json(&kernel_event(&event(
            6,
            KernelEventKindWire::FilesystemDenied,
        )));
        assert_ne!(other["metadata"]["uid"], first["metadata"]["uid"]);
    }

    #[test]
    fn a_stopped_monitor_raises_one_alert() {
        let mut relay = Relay::default();
        let emitted = relay.accept(
            batch(vec![event(1, KernelEventKindWire::MonitorStopped)], 0),
            Instant::now(),
        );
        assert_eq!(emitted.len(), 1);
        let finding = json(&emitted[0]);
        assert_eq!(
            finding["finding_info"]["uid"],
            "sandbox-bpf-lsm-monitor-stopped"
        );
        assert_eq!(finding["is_alert"], true);
        assert_eq!(finding["severity_id"], 4);
    }

    #[test]
    fn losses_are_reported_in_one_finding_per_interval() {
        let mut relay = Relay::default();
        let start = Instant::now();
        let mut dropped = event(1, KernelEventKindWire::Dropped);
        dropped.dropped = 10;
        let emitted = relay.accept(batch(vec![dropped.clone()], 3), start);
        assert_eq!(emitted.len(), 1);
        let finding = json(&emitted[0]);
        assert_eq!(
            finding["finding_info"]["uid"],
            "sandbox-bpf-lsm-events-lost"
        );
        assert_eq!(finding["is_alert"], false);
        assert_eq!(
            finding["message"],
            "bpf-lsm events lost ringbuf_dropped=10 evicted=3"
        );

        // Within the interval, losses accumulate instead of raising more
        // findings, and ordinary events still flow.
        dropped.sequence = 2;
        dropped.dropped = 5;
        let emitted = relay.accept(
            batch(vec![dropped, event(3, KernelEventKindWire::SealDenied)], 2),
            start + Duration::from_secs(1),
        );
        assert_eq!(emitted.len(), 1);
        assert_eq!(
            json(&emitted[0])["finding_info"]["uid"],
            "sandbox-bpf-lsm-seal-denied"
        );

        let emitted = relay.accept(batch(Vec::new(), 0), start + LOSS_REPORT_INTERVAL);
        assert_eq!(emitted.len(), 1);
        assert_eq!(
            json(&emitted[0])["message"],
            "bpf-lsm events lost ringbuf_dropped=5 evicted=2"
        );
        assert!(relay.flush_loss().is_none());
        assert_eq!(relay.after, Some(3));
    }

    #[test]
    fn finishing_flushes_a_pending_loss() {
        let mut relay = Relay::default();
        let start = Instant::now();
        relay.accept(batch(Vec::new(), 1), start);
        relay.accept(batch(Vec::new(), 4), start);
        let finding = relay.flush_loss().expect("pending loss");
        assert_eq!(
            json(&finding)["message"],
            "bpf-lsm events lost ringbuf_dropped=0 evicted=4"
        );
    }

    #[test]
    fn the_cursor_advances_only_past_events_it_reads() {
        let mut relay = Relay::default();
        assert!(
            relay
                .accept(batch(Vec::new(), 0), Instant::now())
                .is_empty()
        );
        assert_eq!(relay.after, None);
        relay.accept(
            batch(vec![event(7, KernelEventKindWire::FilesystemDenied)], 0),
            Instant::now(),
        );
        assert_eq!(relay.after, Some(7));
    }
}
