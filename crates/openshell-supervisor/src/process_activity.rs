// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OCSF Process Activity for the processes the sandbox runtime starts
//! directly, the entrypoint and exec sessions, and for each exec in the
//! workload in sandboxes created with `ocsf_process_exec_enabled` on.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use openshell_isolation_interface::contract::BackendError;
use openshell_ocsf::{
    ActionId, ActivityId, DispositionId, LaunchTypeId, OcsfEvent, Process, ProcessActivityBuilder,
    SeverityId, StatusId, ocsf_emit,
};
use openshell_sandbox_backend::ProcessEventSource;
use openshell_sandbox_backend::boundary_protocol::{
    ExitStatusWire, ProcessEventKindWire, ProcessEventWire,
};

const RETRY_DELAY: Duration = Duration::from_secs(1);
/// Bound on draining remaining events when the relay finishes.
pub const FINISH_TIMEOUT: Duration = Duration::from_secs(2);

/// Reads process events from `source` and emits them until finished or
/// dropped.
pub struct ProcessActivityRelay {
    task: tokio::task::JoinHandle<()>,
    source: ProcessEventSource,
    cursor: Arc<Mutex<Cursor>>,
}

impl Drop for ProcessActivityRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ProcessActivityRelay {
    /// Stop reading, then drain and emit the events already recorded, waiting
    /// at most `timeout` in total.
    pub async fn finish(mut self, timeout: Duration) {
        self.task.abort();
        let _ = (&mut self.task).await;
        drain_events(
            &self.cursor,
            timeout,
            |after| self.source.read(after, false),
            |event| ocsf_emit!(event),
        )
        .await;
    }
}

async fn drain_events<F, Fut>(
    cursor: &Mutex<Cursor>,
    timeout: Duration,
    mut read: F,
    mut emit: impl FnMut(OcsfEvent),
) where
    F: FnMut(Option<u64>) -> Fut,
    Fut: Future<Output = Result<(Vec<ProcessEventWire>, u64), BackendError>>,
{
    let started = tokio::time::Instant::now();
    loop {
        let Some(remaining) = timeout.checked_sub(started.elapsed()) else {
            tracing::debug!("final read of sandbox process events timed out");
            return;
        };
        let after = lock(cursor).after;
        match tokio::time::timeout(remaining, read(after)).await {
            Ok(Ok((events, lost))) => {
                let empty = events.is_empty();
                let (emitted, next_after) = {
                    let mut cursor = lock(cursor);
                    let emitted = cursor.accept(events, lost);
                    (emitted, cursor.after)
                };
                for event in emitted {
                    emit(event);
                }
                if empty || next_after == after {
                    return;
                }
                if timeout
                    .checked_sub(started.elapsed())
                    .is_none_or(|remaining| remaining.is_zero())
                {
                    tracing::debug!("final read of sandbox process events timed out");
                    return;
                }
            }
            Ok(Err(error)) => {
                tracing::debug!(%error, "final read of sandbox process events failed");
                return;
            }
            Err(_) => {
                tracing::debug!("final read of sandbox process events timed out");
                return;
            }
        }
    }
}

pub fn start(source: ProcessEventSource) -> ProcessActivityRelay {
    let cursor = Arc::new(Mutex::new(Cursor::default()));
    let task = tokio::spawn({
        let source = source.clone();
        let cursor = cursor.clone();
        async move {
            let mut failing = false;
            loop {
                let after = lock(&cursor).after;
                match source.read(after, true).await {
                    Ok((events, lost)) => {
                        failing = false;
                        let emitted = lock(&cursor).accept(events, lost);
                        for event in emitted {
                            ocsf_emit!(event);
                        }
                    }
                    Err(BackendError::Terminated(_)) => return,
                    Err(BackendError::Unavailable(error)) => {
                        tracing::warn!(%error, "sandbox process events unavailable; no longer reading them");
                        return;
                    }
                    Err(error) => {
                        if failing {
                            tracing::debug!(%error, "reading sandbox process events failed; retrying");
                        } else {
                            tracing::warn!(%error, "reading sandbox process events failed; retrying");
                        }
                        failing = true;
                        tokio::time::sleep(RETRY_DELAY).await;
                    }
                }
            }
        }
    });
    ProcessActivityRelay {
        task,
        source,
        cursor,
    }
}

fn lock(cursor: &Mutex<Cursor>) -> std::sync::MutexGuard<'_, Cursor> {
    cursor
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sequence cursor over the runtime's process events. Unset until the first
/// event, so a replacement supervisor resumes after the events its
/// predecessor read.
#[derive(Default)]
struct Cursor {
    after: Option<u64>,
}

impl Cursor {
    fn accept(&mut self, events: Vec<ProcessEventWire>, lost: u64) -> Vec<OcsfEvent> {
        let lost = (lost > 0).then(|| lost_events(lost));
        lost.into_iter()
            .chain(events.into_iter().map(|event| {
                self.after = Some(
                    self.after
                        .map_or(event.sequence, |after| after.max(event.sequence)),
                );
                process_activity(&event)
            }))
            .collect()
    }
}

/// Events the runtime evicted before this supervisor read them.
fn lost_events(lost: u64) -> OcsfEvent {
    let executable = std::env::current_exe().map_or_else(
        |_| "openshell-supervisor".to_string(),
        |path| path.display().to_string(),
    );
    let supervisor = Process::new(&executable, i64::from(std::process::id()));
    ProcessActivityBuilder::new(openshell_ocsf::ctx::ctx())
        .activity(ActivityId::Other)
        .severity(SeverityId::Low)
        .status(StatusId::Failure)
        .count(lost)
        .process(supervisor.clone())
        .actor_process(supervisor)
        .message(format!(
            "Process events lost: lost={lost} evicted before they were read"
        ))
        .build()
}

fn named(executable: &str) -> &str {
    if executable.is_empty() {
        "-"
    } else {
        executable
    }
}

fn process_activity(event: &ProcessEventWire) -> OcsfEvent {
    let instance = event.process;
    let process = |parent: Process| {
        Process::new(named(&event.executable), i64::from(instance.pid))
            .with_parent(parent)
            .with_instance(instance.parent_pid, instance.start_time_ms)
    };
    let launcher = || Process::new("openshell-sandbox", i64::from(instance.parent_pid));
    match &event.kind {
        ProcessEventKindWire::Launched => process_change(event, "launch", launcher())
            .process(process(launcher()))
            .activity(ActivityId::Open)
            .launch_type(LaunchTypeId::Spawn)
            .message(format!("Process started: pid={}", instance.pid))
            .build(),
        ProcessEventKindWire::Executed {
            previous_executable,
            parent_executable,
        } => {
            let before = Process::new(named(previous_executable), i64::from(instance.pid))
                .with_instance(instance.parent_pid, instance.start_time_ms);
            let parent = Process::new(named(parent_executable), i64::from(instance.parent_pid));
            // A process can exec more than once; the runtime's sequence tells
            // those apart.
            process_change(event, &format!("exec/{}", event.sequence), before)
                // Recorded before the kernel runs the exec, which can still fail.
                .action(ActionId::Unknown)
                .disposition(DispositionId::Unknown)
                .status(StatusId::Unknown)
                .process(process(parent))
                .activity(ActivityId::Open)
                .launch_type(LaunchTypeId::Exec)
                .message(format!("Process executed: pid={}", instance.pid))
                .build()
        }
        ProcessEventKindWire::Exited(status) => {
            let (code, detail) = exit_code(*status);
            process_change(event, "exit", launcher())
                .process(process(launcher()))
                .activity(ActivityId::Close)
                .status(exit_status(code))
                .exit_code(code)
                .message(format!("Process exited: pid={} {detail}", instance.pid))
                .build()
        }
        ProcessEventKindWire::Suppressed { count } => {
            let runtime = Process::new(named(&event.executable), i64::from(instance.pid))
                .with_instance(instance.parent_pid, instance.start_time_ms);
            let ctx = openshell_ocsf::ctx::ctx();
            let uid = format!(
                "{}/{}/{}/suppressed/{}",
                ctx.sandbox_id, instance.pid, instance.start_time_ms, event.sequence
            );
            ProcessActivityBuilder::new(ctx)
                .uid(uid)
                .activity(ActivityId::Other)
                .severity(SeverityId::Low)
                .status(StatusId::Failure)
                .count(*count)
                .time(event.time_ms)
                .process(runtime.clone())
                .actor_process(runtime)
                .message(format!(
                    "Process events suppressed: suppressed={count} not recorded"
                ))
                .build()
        }
    }
}

/// The OCSF exit code for `status`, with signals as 128 plus the signal, and
/// the status for a message.
fn exit_code(status: ExitStatusWire) -> (i32, String) {
    match status {
        ExitStatusWire::Exited(code) => (code, format!("exit={code}")),
        ExitStatusWire::Signaled(signal) => {
            (128_i32.saturating_add(signal), format!("signal={signal}"))
        }
    }
}

fn exit_status(code: i32) -> StatusId {
    if code == 0 {
        StatusId::Success
    } else {
        StatusId::Failure
    }
}

/// A launch, exec, or exit the workload made, reported once per `transition`
/// of the process instance: a replacement supervisor that reads it again
/// reports the same uid.
fn process_change<'a>(
    event: &ProcessEventWire,
    transition: &str,
    actor: Process,
) -> ProcessActivityBuilder<'a, openshell_ocsf::builders::HasActor> {
    let instance = event.process;
    let ctx = openshell_ocsf::ctx::ctx();
    let uid = format!(
        "{}/{}/{}/{transition}",
        ctx.sandbox_id, instance.pid, instance.start_time_ms
    );
    ProcessActivityBuilder::new(ctx)
        .action(ActionId::Allowed)
        .disposition(DispositionId::Allowed)
        .severity(SeverityId::Informational)
        .status(StatusId::Success)
        .time(event.time_ms)
        .uid(uid)
        .actor_process(actor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_isolation_interface::contract::ProcessInstance;
    use openshell_sandbox_backend::boundary_protocol::{ExitStatusWire, ProcessEventKindWire};

    fn event(sequence: u64, kind: ProcessEventKindWire) -> ProcessEventWire {
        ProcessEventWire {
            sequence,
            process: ProcessInstance {
                pid: 57,
                parent_pid: 1,
                start_time_ms: 1_793_750_400_123,
            },
            executable: "/usr/bin/sh".to_string(),
            kind,
            time_ms: 1_793_750_400_200 + i64::try_from(sequence).unwrap(),
        }
    }

    #[test]
    fn launch_and_exit_become_process_activity() {
        let mut cursor = Cursor::default();
        let emitted = cursor.accept(
            vec![
                event(1, ProcessEventKindWire::Launched),
                event(2, ProcessEventKindWire::Exited(ExitStatusWire::Exited(3))),
                event(3, ProcessEventKindWire::Exited(ExitStatusWire::Signaled(9))),
            ],
            0,
        );
        assert_eq!(cursor.after, Some(3));

        let launch = serde_json::to_value(&emitted[0]).unwrap();
        assert_eq!(launch["class_name"], "Process Activity");
        assert_eq!(launch["activity_name"], "Launch");
        assert_eq!(launch["process"]["name"], "/usr/bin/sh");
        assert_eq!(launch["process"]["pid"], 57);
        assert_eq!(launch["process"]["created_time"], 1_793_750_400_123_i64);
        assert_eq!(launch["process"]["parent_process"]["pid"], 1);
        assert_eq!(launch["actor"]["process"]["name"], "openshell-sandbox");
        assert_eq!(launch["actor"]["process"]["pid"], 1);

        let exit = serde_json::to_value(&emitted[1]).unwrap();
        assert_eq!(exit["activity_name"], "Terminate");
        assert_eq!(exit["exit_code"], 3);
        assert_eq!(exit["status"], "Failure");
        assert_eq!(exit["process"]["created_time"], 1_793_750_400_123_i64);
        assert!(
            emitted[1]
                .format_shorthand()
                .contains("PROC:TERMINATE [INFO] /usr/bin/sh(57) [exit:3]")
        );

        let killed = serde_json::to_value(&emitted[2]).unwrap();
        assert_eq!(killed["exit_code"], 137);
        assert_eq!(killed["status"], "Failure");

        let clean = event(4, ProcessEventKindWire::Exited(ExitStatusWire::Exited(0)));
        let clean = serde_json::to_value(process_activity(&clean)).unwrap();
        assert_eq!(clean["exit_code"], 0);
        assert_eq!(clean["status"], "Success");
    }

    #[test]
    fn a_replayed_event_keeps_its_time_and_uid() {
        let launch = event(1, ProcessEventKindWire::Launched);
        let first = serde_json::to_value(process_activity(&launch)).unwrap();
        let replayed = serde_json::to_value(process_activity(&launch)).unwrap();
        assert_eq!(first["time"], 1_793_750_400_201_i64);
        assert_eq!(replayed["time"], first["time"]);
        assert_eq!(replayed["metadata"]["uid"], first["metadata"]["uid"]);

        let exit = event(2, ProcessEventKindWire::Exited(ExitStatusWire::Exited(0)));
        let exit = serde_json::to_value(process_activity(&exit)).unwrap();
        assert_ne!(exit["metadata"]["uid"], first["metadata"]["uid"]);
    }

    #[test]
    fn an_exec_becomes_a_launch_of_the_new_executable_under_the_same_pid() {
        let exec = ProcessEventWire {
            sequence: 9,
            process: ProcessInstance {
                pid: 58,
                parent_pid: 57,
                start_time_ms: 1_793_750_400_300,
            },
            executable: "/usr/bin/true".to_string(),
            kind: ProcessEventKindWire::Executed {
                previous_executable: "/usr/bin/dash".to_string(),
                parent_executable: "/usr/bin/bash".to_string(),
            },
            time_ms: 1_793_750_400_310,
        };
        let emitted = process_activity(&exec);
        let json = serde_json::to_value(&emitted).unwrap();
        assert_eq!(json["activity_name"], "Launch");
        assert_eq!(json["launch_type"], "Exec");
        assert_eq!(json["process"]["name"], "/usr/bin/true");
        assert_eq!(json["process"]["pid"], 58);
        assert_eq!(json["process"]["created_time"], 1_793_750_400_300_i64);
        assert_eq!(json["process"]["parent_process"]["name"], "/usr/bin/bash");
        assert_eq!(json["process"]["parent_process"]["pid"], 57);
        assert_eq!(json["actor"]["process"]["name"], "/usr/bin/dash");
        assert_eq!(json["actor"]["process"]["pid"], 58);
        assert_eq!(json["time"], 1_793_750_400_310_i64);
        // The exec is recorded before the kernel runs it, so it claims no outcome.
        assert_eq!(json["action_id"], 0);
        assert_eq!(json["disposition_id"], 0);
        assert_eq!(json["status_id"], 0);
        assert!(
            json["metadata"]["uid"]
                .as_str()
                .unwrap()
                .ends_with("/58/1793750400300/exec/9")
        );
        assert!(
            emitted
                .format_shorthand()
                .contains("PROC:LAUNCH [INFO] /usr/bin/true(58)")
        );
    }

    #[test]
    fn an_unreadable_exec_uses_placeholder_names_and_validates_ocsf() {
        let exec = ProcessEventWire {
            sequence: 10,
            process: ProcessInstance {
                pid: 59,
                parent_pid: 57,
                start_time_ms: 1_793_750_400_320,
            },
            executable: String::new(),
            kind: ProcessEventKindWire::Executed {
                previous_executable: String::new(),
                parent_executable: "/usr/bin/python3".to_string(),
            },
            time_ms: 1_793_750_400_330,
        };
        let emitted = process_activity(&exec);
        let json = serde_json::to_value(&emitted).unwrap();
        assert_eq!(json["activity_name"], "Launch");
        assert_eq!(json["launch_type"], "Exec");
        assert_eq!(json["process"]["name"], "-");
        assert_eq!(json["process"]["pid"], 59);
        assert_eq!(
            json["process"]["parent_process"]["name"],
            "/usr/bin/python3"
        );
        assert_eq!(json["actor"]["process"]["name"], "-");
        assert!(
            emitted
                .format_shorthand()
                .contains("PROC:LAUNCH [INFO] -(59)")
        );
        let raw_json = emitted.to_json().unwrap();
        openshell_ocsf_validate::validate_event(&raw_json).unwrap_or_else(|e| panic!("{e}"));
    }

    #[test]
    fn suppressed_and_lost_events_become_counted_drop_records() {
        let suppressed = ProcessEventWire {
            sequence: 10,
            process: ProcessInstance {
                pid: 1,
                parent_pid: 0,
                start_time_ms: 1_793_750_000_000,
            },
            executable: "/opt/openshell/bin/openshell-sandbox".to_string(),
            kind: ProcessEventKindWire::Suppressed { count: 12 },
            time_ms: 1_793_750_400_400,
        };
        let mut cursor = Cursor { after: Some(6) };
        let emitted = cursor.accept(vec![suppressed], 3);
        assert_eq!(cursor.after, Some(10));
        assert_eq!(emitted.len(), 2);

        let lost = serde_json::to_value(&emitted[0]).unwrap();
        assert_eq!(lost["class_name"], "Process Activity");
        assert_eq!(lost["activity_name"], "Other");
        assert_eq!(lost["status"], "Failure");
        assert_eq!(lost["count"], 3);
        assert!(lost["message"].as_str().unwrap().contains("lost=3"));

        let suppressed = serde_json::to_value(&emitted[1]).unwrap();
        assert_eq!(suppressed["activity_name"], "Other");
        assert_eq!(suppressed["count"], 12);
        assert_eq!(suppressed["actor"]["process"]["pid"], 1);
        assert_eq!(
            suppressed["actor"]["process"]["name"],
            "/opt/openshell/bin/openshell-sandbox"
        );
        assert!(
            suppressed["message"]
                .as_str()
                .unwrap()
                .contains("suppressed=12")
        );
        assert!(
            suppressed["metadata"]["uid"]
                .as_str()
                .unwrap()
                .ends_with("/1/1793750000000/suppressed/10")
        );
    }

    /// A new or replacement supervisor reports what the runtime evicted
    /// before any supervisor read it.
    #[test]
    fn a_first_read_reports_lost_events() {
        let mut cursor = Cursor::default();
        let emitted = cursor.accept(vec![event(5, ProcessEventKindWire::Launched)], 4);
        let names: Vec<_> = emitted
            .iter()
            .map(|event| serde_json::to_value(event).unwrap()["activity_name"].clone())
            .collect();
        assert_eq!(names, ["Other", "Launch"]);
        assert_eq!(serde_json::to_value(&emitted[0]).unwrap()["count"], 4);
        assert_eq!(cursor.after, Some(5));
    }

    #[test]
    fn process_activity_validates_against_the_ocsf_schema() {
        let mut cursor = Cursor::default();
        let events = cursor.accept(
            vec![
                event(4, ProcessEventKindWire::Launched),
                event(
                    5,
                    ProcessEventKindWire::Executed {
                        previous_executable: "/usr/bin/sh".to_string(),
                        parent_executable: "/usr/bin/bash".to_string(),
                    },
                ),
                event(6, ProcessEventKindWire::Exited(ExitStatusWire::Signaled(9))),
                event(7, ProcessEventKindWire::Suppressed { count: 12 }),
            ],
            3,
        );
        let events: Vec<_> = events
            .into_iter()
            .chain(Cursor { after: Some(7) }.accept(Vec::new(), 2))
            .collect();
        assert_eq!(events.len(), 6);
        for event in events {
            let json = event.to_json().unwrap();
            openshell_ocsf_validate::validate_event(&json).unwrap_or_else(|e| panic!("{e}"));
        }
    }

    #[test]
    fn the_cursor_advances_past_events_it_reads() {
        let mut cursor = Cursor::default();
        assert_eq!(cursor.after, None);
        assert!(cursor.accept(Vec::new(), 0).is_empty());
        assert_eq!(cursor.after, None);
        cursor.accept(vec![event(7, ProcessEventKindWire::Launched)], 6);
        assert_eq!(cursor.after, Some(7));
        assert!(cursor.accept(Vec::new(), 0).is_empty());
        assert_eq!(cursor.after, Some(7));
    }

    #[tokio::test]
    async fn finish_drains_multiple_batches_and_flushed_suppressions() {
        const MAX_READ: usize = 256;
        let mut queue: Vec<ProcessEventWire> = (1..=300)
            .map(|sequence| {
                event(
                    sequence,
                    ProcessEventKindWire::Executed {
                        previous_executable: "/usr/bin/sh".to_string(),
                        parent_executable: "/usr/bin/sh".to_string(),
                    },
                )
            })
            .collect();
        let mut pending_suppressed: u64 = 12;
        let mut read_calls = 0usize;

        let cursor = Mutex::new(Cursor::default());
        let mut emitted = Vec::new();
        drain_events(
            &cursor,
            FINISH_TIMEOUT,
            |after| {
                read_calls += 1;
                if pending_suppressed > 0 {
                    let count = std::mem::take(&mut pending_suppressed);
                    let next_seq = queue.last().map_or(1, |event| event.sequence + 1);
                    queue.push(event(next_seq, ProcessEventKindWire::Suppressed { count }));
                }
                let after = after.unwrap_or(0);
                let batch: Vec<_> = queue
                    .iter()
                    .filter(|event| event.sequence > after)
                    .take(MAX_READ)
                    .cloned()
                    .collect();
                async move { Ok((batch, 0)) }
            },
            |event| emitted.push(event),
        )
        .await;

        assert_eq!(emitted.len(), 301);
        assert_eq!(lock(&cursor).after, Some(301));
        assert_eq!(read_calls, 3);
        let last = serde_json::to_value(emitted.last().unwrap()).unwrap();
        assert_eq!(last["activity_name"], "Other");
        assert_eq!(last["count"], 12);
    }

    #[tokio::test]
    async fn finish_drains_partial_byte_budget_batches_until_empty() {
        let queue: Vec<ProcessEventWire> = (1..=250)
            .map(|sequence| event(sequence, ProcessEventKindWire::Launched))
            .collect();
        let cursor = Mutex::new(Cursor::default());
        let mut emitted = Vec::new();
        let mut read_calls = 0usize;

        drain_events(
            &cursor,
            FINISH_TIMEOUT,
            |after| {
                read_calls += 1;
                let after = after.unwrap_or(0);
                // Smaller than MAX_READ (256), simulating the 512 KiB byte cap.
                let batch: Vec<_> = queue
                    .iter()
                    .filter(|event| event.sequence > after)
                    .take(100)
                    .cloned()
                    .collect();
                async move { Ok((batch, 0)) }
            },
            |event| emitted.push(event),
        )
        .await;

        assert_eq!(emitted.len(), 250);
        assert_eq!(lock(&cursor).after, Some(250));
        assert_eq!(read_calls, 4);
    }

    #[tokio::test]
    async fn finish_stops_on_rpc_error_after_emitting_prior_batches() {
        let cursor = Mutex::new(Cursor::default());
        let mut emitted = Vec::new();
        let mut read_calls = 0usize;

        drain_events(
            &cursor,
            FINISH_TIMEOUT,
            |after| {
                read_calls += 1;
                async move {
                    if after.is_none() {
                        let batch = (1..=256)
                            .map(|sequence| event(sequence, ProcessEventKindWire::Launched))
                            .collect();
                        Ok((batch, 0))
                    } else {
                        Err(BackendError::Terminated("boundary exited".to_string()))
                    }
                }
            },
            |event| emitted.push(event),
        )
        .await;

        assert_eq!(emitted.len(), 256);
        assert_eq!(lock(&cursor).after, Some(256));
        assert_eq!(read_calls, 2);
    }

    #[tokio::test]
    async fn finish_bounds_continuous_reads_by_timeout() {
        let cursor = Mutex::new(Cursor::default());
        let mut emitted = Vec::new();
        let mut next_seq = 1_u64;
        let started = tokio::time::Instant::now();

        drain_events(
            &cursor,
            Duration::from_millis(60),
            |_after| {
                let seq = next_seq;
                next_seq += 1;
                async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok((vec![event(seq, ProcessEventKindWire::Launched)], 0))
                }
            },
            |event| emitted.push(event),
        )
        .await;

        assert!(
            emitted.len() >= 2,
            "expected multiple batches before timeout, got {}",
            emitted.len()
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "drain exceeded timeout bound: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn finish_stops_if_cursor_does_not_advance() {
        let cursor = Mutex::new(Cursor { after: Some(5) });
        let mut emitted = Vec::new();
        let mut read_calls = 0usize;

        drain_events(
            &cursor,
            FINISH_TIMEOUT,
            |_after| {
                read_calls += 1;
                async move { Ok((vec![event(5, ProcessEventKindWire::Launched)], 0)) }
            },
            |event| emitted.push(event),
        )
        .await;

        assert_eq!(read_calls, 1);
        assert_eq!(emitted.len(), 1);
        assert_eq!(lock(&cursor).after, Some(5));
    }

    #[tokio::test]
    async fn finish_emits_lost_count_on_empty_batch() {
        let cursor = Mutex::new(Cursor::default());
        let mut emitted = Vec::new();
        let mut read_calls = 0usize;

        drain_events(
            &cursor,
            FINISH_TIMEOUT,
            |_after| {
                read_calls += 1;
                async move { Ok((Vec::new(), 7)) }
            },
            |event| emitted.push(event),
        )
        .await;

        assert_eq!(read_calls, 1);
        assert_eq!(emitted.len(), 1);
        let lost = serde_json::to_value(&emitted[0]).unwrap();
        assert_eq!(lost["activity_name"], "Other");
        assert_eq!(lost["count"], 7);
    }
}
