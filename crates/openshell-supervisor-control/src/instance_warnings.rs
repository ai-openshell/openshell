// SPDX-License-Identifier: Apache-2.0

//! Bounded diagnostics for instance conditions retried by reconciliation.

use std::collections::{HashMap, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const SUMMARY_INTERVAL: Duration = Duration::from_mins(1);
const STALE_AFTER: Duration = Duration::from_mins(2);
const MAX_ENTRIES: usize = crate::MAX_POOL_INSTANCES_CEILING;

/// Independently counted conditions, without instance IDs in metric labels.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum InstanceWarning {
    LaunchMaterialLoad,
    LaunchMaterialRead,
    NoConnectedHost,
}

impl InstanceWarning {
    const ALL: [Self; 3] = [
        Self::LaunchMaterialLoad,
        Self::LaunchMaterialRead,
        Self::NoConnectedHost,
    ];

    const fn index(self) -> usize {
        match self {
            Self::LaunchMaterialLoad => 0,
            Self::LaunchMaterialRead => 1,
            Self::NoConnectedHost => 2,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::LaunchMaterialLoad => "launch_material_load",
            Self::LaunchMaterialRead => "launch_material_read",
            Self::NoConnectedHost => "no_connected_host",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::LaunchMaterialLoad => {
                "could not load a supervisor pool instance's launch material; retrying"
            }
            Self::LaunchMaterialRead => "could not read shared sandbox instance launch material",
            Self::NoConnectedHost => {
                "no shared supervisor host is connected; sandbox instance availability is unknown"
            }
        }
    }
}

#[derive(Debug)]
struct Entry {
    error: u64,
    last_seen: Instant,
}

#[derive(Debug)]
struct State {
    entries: HashMap<(InstanceWarning, String), Entry>,
    last_summary: Instant,
    suppressed: [u64; 3],
    untracked: [u64; 3],
}

#[derive(Debug, PartialEq, Eq)]
struct Summary {
    condition: InstanceWarning,
    tracked_instances: usize,
    suppressed: u64,
    untracked: u64,
}

impl State {
    fn new(now: Instant) -> Self {
        Self {
            entries: HashMap::new(),
            last_summary: now,
            suppressed: [0; 3],
            untracked: [0; 3],
        }
    }

    fn observe(
        &mut self,
        condition: InstanceWarning,
        route: &str,
        error: u64,
        now: Instant,
    ) -> (bool, Vec<Summary>) {
        let summaries = self.summarize(now);
        let index = condition.index();
        let emit = if let Some(entry) = self.entries.get_mut(&(condition, route.to_owned())) {
            let changed = entry.error != error;
            entry.error = error;
            entry.last_seen = now;
            changed
        } else if self.entries.len() < MAX_ENTRIES {
            self.entries.insert(
                (condition, route.to_owned()),
                Entry {
                    error,
                    last_seen: now,
                },
            );
            true
        } else {
            // Eviction of active entries would restart the warning flood.
            self.untracked[index] = self.untracked[index].saturating_add(1);
            false
        };
        if !emit {
            self.suppressed[index] = self.suppressed[index].saturating_add(1);
        }
        (emit, summaries)
    }

    fn summarize(&mut self, now: Instant) -> Vec<Summary> {
        if now.duration_since(self.last_summary) < SUMMARY_INTERVAL {
            return Vec::new();
        }
        self.entries
            .retain(|_, entry| now.duration_since(entry.last_seen) < STALE_AFTER);
        self.last_summary = now;
        let mut counts = [0; 3];
        for (condition, _) in self.entries.keys() {
            counts[condition.index()] += 1;
        }
        InstanceWarning::ALL
            .into_iter()
            .filter_map(|condition| {
                let index = condition.index();
                let summary = Summary {
                    condition,
                    tracked_instances: counts[index],
                    suppressed: std::mem::take(&mut self.suppressed[index]),
                    untracked: std::mem::take(&mut self.untracked[index]),
                };
                (summary.tracked_instances > 0 || summary.suppressed > 0).then_some(summary)
            })
            .collect()
    }
}

/// Shared by coordinator clones, or owned by one gateway pool.
///
/// Log the first occurrence and changed errors, then summarize repetitions at
/// most once a minute. Tracking is capped at the pool ceiling; inactive entries
/// expire during subsequent observations. Counts describe this process's recent
/// observations, rather than a cluster-wide inventory.
#[derive(Debug)]
pub struct InstanceWarnings {
    state: Mutex<State>,
}

impl Default for InstanceWarnings {
    fn default() -> Self {
        Self {
            state: Mutex::new(State::new(Instant::now())),
        }
    }
}

impl InstanceWarnings {
    /// Preserve a diagnostic when its condition or error changes.
    pub fn warn(
        &self,
        condition: InstanceWarning,
        route: &str,
        sandbox_id: &str,
        error: &impl std::fmt::Display,
    ) {
        // Diagnostic equality only; this hash has no security role. A
        // fingerprint bounds memory even when an upstream error is large.
        let mut hash = DefaultHasher::new();
        error.to_string().hash(&mut hash);
        let (emit, summaries) = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .observe(condition, route, hash.finish(), Instant::now());
        if emit {
            tracing::warn!(warning_state = condition.name(), route, sandbox_id, %error, "{}", condition.message());
        }
        for summary in summaries {
            tracing::warn!(
                warning_state = summary.condition.name(),
                tracked_instances = summary.tracked_instances,
                suppressed_warnings = summary.suppressed,
                untracked_occurrences = summary.untracked,
                "shared supervisor instance warning summary"
            );
        }
    }

    /// A successful observation lets a subsequent failure log immediately.
    pub fn clear(&self, condition: InstanceWarning, route: &str) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .remove(&(condition, route.to_owned()));
    }

    /// Forget generations omitted by an authoritative inventory.
    pub fn retain(&self, condition: InstanceWarning, mut keep: impl FnMut(&str) -> bool) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .retain(|(kind, route), _| *kind != condition || keep(route));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Capture real emitted messages without adding a logging dependency.
    #[derive(Clone, Default)]
    pub struct Capture(pub std::sync::Arc<Mutex<Vec<String>>>);

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Message<'a>(&'a mut Vec<String>);
            impl tracing::field::Visit for Message<'_> {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0.push(format!("{value:?}"));
                    }
                }
            }
            event.record(&mut Message(&mut self.0.lock().unwrap()));
        }
    }

    #[test]
    fn unchanged_failures_are_suppressed_but_changed_errors_and_recovery_log() {
        let now = Instant::now();
        let mut state = State::new(now);
        let kind = InstanceWarning::LaunchMaterialRead;
        assert!(state.observe(kind, "route", 1, now).0);
        for _ in 0..100 {
            assert!(!state.observe(kind, "route", 1, now).0);
        }
        assert!(state.observe(kind, "route", 2, now).0);
        assert!(
            state
                .observe(InstanceWarning::LaunchMaterialLoad, "route", 2, now)
                .0
        );
        let warnings = InstanceWarnings {
            state: Mutex::new(state),
        };
        warnings.clear(kind, "route");
        assert!(
            warnings
                .state
                .lock()
                .unwrap()
                .observe(kind, "route", 2, now)
                .0
        );
    }

    #[test]
    fn summaries_count_a_large_fleet_once_per_interval() {
        let now = Instant::now();
        let mut state = State::new(now);
        let kind = InstanceWarning::NoConnectedHost;
        for pass in 0..3 {
            for instance in 0..10_000 {
                let (emit, summary) = state.observe(
                    kind,
                    &instance.to_string(),
                    1,
                    now + Duration::from_secs(pass * 20),
                );
                assert_eq!(emit, pass == 0);
                assert!(summary.is_empty());
            }
        }
        let (emit, summary) = state.observe(kind, "0", 1, now + SUMMARY_INTERVAL);
        assert!(!emit);
        assert_eq!(
            summary,
            vec![Summary {
                condition: kind,
                tracked_instances: 10_000,
                suppressed: 20_000,
                untracked: 0
            }]
        );
        assert!(
            state
                .observe(kind, "1", 1, now + SUMMARY_INTERVAL)
                .1
                .is_empty()
        );
    }

    #[test]
    fn capacity_overflow_is_summarized_without_eviction_or_log_churn() {
        let now = Instant::now();
        let mut state = State::new(now);
        let kind = InstanceWarning::LaunchMaterialLoad;
        for instance in 0..MAX_ENTRIES {
            assert!(state.observe(kind, &instance.to_string(), 1, now).0);
        }
        assert!(!state.observe(kind, "overflow", 1, now).0);
        assert!(!state.observe(kind, "0", 1, now).0);
        assert_eq!(state.entries.len(), MAX_ENTRIES);
        let summary = state.summarize(now + SUMMARY_INTERVAL);
        assert_eq!(summary[0].untracked, 1);
        assert_eq!(summary[0].suppressed, 2);
        state.summarize(now + STALE_AFTER);
        assert!(state.entries.is_empty());
        assert!(state.observe(kind, "overflow", 1, now + STALE_AFTER).0);
    }

    #[test]
    fn inventory_cleanup_is_scoped_to_its_condition() {
        let warnings = InstanceWarnings::default();
        let now = Instant::now();
        {
            let mut state = warnings.state.lock().unwrap();
            state.observe(InstanceWarning::LaunchMaterialLoad, "gone", 1, now);
            state.observe(InstanceWarning::LaunchMaterialLoad, "live", 1, now);
            state.observe(InstanceWarning::NoConnectedHost, "gone", 1, now);
        }
        warnings.retain(InstanceWarning::LaunchMaterialLoad, |route| route == "live");
        assert_eq!(warnings.state.lock().unwrap().entries.len(), 2);
    }
}
