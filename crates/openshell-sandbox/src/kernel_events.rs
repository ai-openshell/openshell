// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Bounded log of the in-guest kernel monitor's events (the VM guest
//! runtime's BPF LSM), read by the supervisor with a sequence cursor so they reach its
//! OCSF export instead of only the guest console.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use openshell_sandbox_backend::boundary_protocol::{KernelEventKindWire, KernelEventWire};

use crate::event_log::{EventLog, LoggedEvent};

const CAPACITY: usize = 4096;

static LOG: LazyLock<KernelEventLog> = LazyLock::new(|| KernelEventLog::new(CAPACITY));

/// The runtime's kernel monitor event log.
pub fn log() -> &'static KernelEventLog {
    &LOG
}

pub struct KernelEventLog {
    events: EventLog<KernelEventWire>,
    /// Set once the runtime starts a kernel monitor.
    monitor_present: AtomicBool,
    /// Set by a reader that wants exec and exit events.
    process_lifecycle: AtomicBool,
}

impl LoggedEvent for KernelEventWire {
    fn sequence(&self) -> u64 {
        self.sequence
    }

    fn set_sequence(&mut self, sequence: u64) {
        self.sequence = sequence;
    }

    fn encoded_size(&self) -> usize {
        self.comm.len() + 128
    }
}

impl KernelEventLog {
    fn new(capacity: usize) -> Self {
        Self {
            events: EventLog::new(capacity),
            monitor_present: AtomicBool::new(false),
            process_lifecycle: AtomicBool::new(false),
        }
    }

    /// Mark that this runtime runs a kernel monitor, so readers keep reading.
    pub fn mark_monitor_present(&self) {
        self.monitor_present.store(true, Ordering::Release);
    }

    pub fn monitor_present(&self) -> bool {
        self.monitor_present.load(Ordering::Acquire)
    }

    /// Record exec and exit events from now on only when `enabled`.
    pub fn set_process_lifecycle(&self, enabled: bool) {
        self.process_lifecycle.store(enabled, Ordering::Release);
    }

    /// Record `event`, stamping it with the current time. Exec and exit
    /// events are skipped unless a reader asked for them, so they cannot
    /// evict denials from the log.
    pub fn record(&self, mut event: KernelEventWire) {
        if matches!(
            event.kind,
            KernelEventKindWire::Exec | KernelEventKindWire::Exit
        ) && !self.process_lifecycle.load(Ordering::Acquire)
        {
            return;
        }
        event.time_ms = now_ms();
        self.events.push(event);
    }

    /// Record that the kernel could not queue `dropped` events.
    pub fn record_dropped(&self, dropped: u64) {
        if dropped > 0 {
            self.record(KernelEventWire {
                dropped,
                ..empty(KernelEventKindWire::Dropped)
            });
        }
    }

    /// Record that the runtime stopped reading the kernel monitor, unless
    /// the runtime is already shutting down and closed the log.
    pub fn record_monitor_stopped(&self) {
        if !self.events.is_closed() {
            self.record(empty(KernelEventKindWire::MonitorStopped));
        }
    }

    /// See [`EventLog::read`].
    pub fn read(
        &self,
        after: Option<u64>,
        max: usize,
        wait: std::time::Duration,
    ) -> (Vec<KernelEventWire>, u64) {
        self.events.read(after, max, wait)
    }

    /// Wake pending reads and stop later ones from waiting.
    pub fn close(&self) {
        self.events.close();
    }
}

/// An event of `kind` with no process detail.
#[must_use]
pub fn empty(kind: KernelEventKindWire) -> KernelEventWire {
    KernelEventWire {
        sequence: 0,
        kind,
        reason: 0,
        pid: 0,
        tgid: 0,
        ppid: 0,
        uid: 0,
        euid: u32::MAX,
        egid: u32::MAX,
        dev: 0,
        ino: 0,
        comm: String::new(),
        dropped: 0,
        time_ms: 0,
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn kinds(events: &[KernelEventWire]) -> Vec<KernelEventKindWire> {
        events.iter().map(|event| event.kind).collect()
    }

    #[test]
    fn lifecycle_events_are_recorded_only_when_a_reader_asks_for_them() {
        let log = KernelEventLog::new(8);
        log.record(empty(KernelEventKindWire::Exec));
        log.record(empty(KernelEventKindWire::SealDenied));
        log.set_process_lifecycle(true);
        log.record(empty(KernelEventKindWire::Exec));
        log.record(empty(KernelEventKindWire::Exit));
        log.set_process_lifecycle(false);
        log.record(empty(KernelEventKindWire::Exit));
        log.record(empty(KernelEventKindWire::FilesystemDenied));

        let (events, lost) = log.read(Some(0), 16, Duration::ZERO);
        assert_eq!(lost, 0);
        assert_eq!(
            kinds(&events),
            [
                KernelEventKindWire::SealDenied,
                KernelEventKindWire::Exec,
                KernelEventKindWire::Exit,
                KernelEventKindWire::FilesystemDenied,
            ]
        );
        assert_eq!(
            events
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
    }

    #[test]
    fn drops_and_monitor_stop_are_recorded_as_events() {
        let log = KernelEventLog::new(8);
        assert!(!log.monitor_present());
        log.mark_monitor_present();
        assert!(log.monitor_present());
        log.record_dropped(0);
        log.record_dropped(12);
        log.record_monitor_stopped();

        let (events, _) = log.read(Some(0), 16, Duration::ZERO);
        assert_eq!(
            kinds(&events),
            [
                KernelEventKindWire::Dropped,
                KernelEventKindWire::MonitorStopped
            ]
        );
        assert_eq!(events[0].dropped, 12);
        assert!(events.iter().all(|event| event.time_ms > 0));

        // Stopping during shutdown is not a monitor failure.
        log.close();
        log.record_monitor_stopped();
        let (events, _) = log.read(Some(0), 16, Duration::ZERO);
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn evicted_events_are_reported_as_lost() {
        let log = KernelEventLog::new(2);
        for _ in 0..5 {
            log.record(empty(KernelEventKindWire::SealDenied));
        }
        let (events, lost) = log.read(Some(0), 16, Duration::ZERO);
        assert_eq!(lost, 3);
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn a_read_without_a_cursor_resumes_after_the_acknowledged_sequence() {
        let log = KernelEventLog::new(8);
        for _ in 0..3 {
            log.record(empty(KernelEventKindWire::FilesystemDenied));
        }
        let _ = log.read(Some(2), 16, Duration::ZERO);
        let (events, lost) = log.read(None, 16, Duration::ZERO);
        assert_eq!(lost, 0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].sequence, 3);
    }
}
