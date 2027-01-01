// SPDX-License-Identifier: Apache-2.0

//! Turn the fence's cumulative per-TAP drop counters into rate-limited,
//! attributed OCSF events.
//!
//! Each verify pass hands [`FenceDropReporter::observe`] the counters read
//! back from the kernel and the instance behind each TAP. The reporter:
//!
//! - computes each counter's increase since the previous pass. A counter
//!   that went backwards restarted (table reinstalled, TAP re-attached, or
//!   idle element expired), so its whole value is new. A counter missing
//!   from a read (detached, or read mid-detach) is forgotten, never treated
//!   as drift;
//! - accumulates increases per instance and drop class until they are
//!   reported, so rate limiting delays counts but never loses them;
//! - reports an instance's pending drops only with a token from that
//!   instance's bucket (a burst, then one report per refill period). One
//!   token reports every pending class of the instance, so no class starves
//!   another. A withheld report raises `suppressed_count` on the next one;
//! - caps the events of one pass node-wide. Reports over the ceiling stay
//!   pending, and one node-level summary event says how many were deferred.
//!
//! The first pass after start only records a baseline: counts already in the
//! kernel may have been reported before a restart.

use std::collections::{BTreeMap, BTreeSet};

use openshell_ocsf::OcsfEvent;

use crate::fence_events::{
    DropWindow, FenceFacts, FindingReason, InstanceFacts, ceiling_summary, drop_activity,
    drop_finding,
};
use crate::network::{DropClass, DropCount};

/// Rate limits for fence drop events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DropReportLimits {
    /// Reports an instance may make back to back.
    pub burst: u32,
    /// Time to earn one more report, in milliseconds.
    pub refill_ms: i64,
    /// An instance raises at most one egress-bypass finding per this many
    /// milliseconds.
    pub finding_window_ms: i64,
    /// Events one pass may emit across the node, excluding the summary.
    pub node_ceiling: usize,
}

impl Default for DropReportLimits {
    fn default() -> Self {
        let millis = |seconds: u64| i64::try_from(seconds * 1000).unwrap_or(i64::MAX);
        Self {
            burst: crate::config::DEFAULT_DROP_BURST,
            refill_ms: millis(crate::config::DEFAULT_DROP_REFILL_SECONDS),
            finding_window_ms: millis(crate::config::DEFAULT_DROP_FINDING_WINDOW_SECONDS),
            node_ceiling: crate::config::DEFAULT_DROP_NODE_CEILING,
        }
    }
}

#[derive(Clone, Debug)]
struct Pending {
    count: DropCount,
    start_ms: i64,
    suppressed: u64,
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: u32,
    refilled_at_ms: i64,
}

impl Bucket {
    fn full(limits: &DropReportLimits, now_ms: i64) -> Self {
        Self {
            tokens: limits.burst,
            refilled_at_ms: now_ms,
        }
    }

    fn take(&mut self, limits: &DropReportLimits, now_ms: i64) -> bool {
        let refill_ms = limits.refill_ms.max(1);
        let earned = (now_ms - self.refilled_at_ms).max(0) / refill_ms;
        if earned > 0 {
            let earned = u32::try_from(earned).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(earned).min(limits.burst);
            self.refilled_at_ms = if self.tokens == limits.burst {
                now_ms
            } else {
                self.refilled_at_ms + i64::from(earned) * refill_ms
            };
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// Per-instance state kept between passes.
#[derive(Clone, Debug)]
struct InstanceState {
    facts: InstanceFacts,
    pending: BTreeMap<DropClass, Pending>,
    bucket: Bucket,
    last_egress_finding_ms: Option<i64>,
}

/// Stateful reporter fed once per fence verify pass.
#[derive(Debug)]
pub struct FenceDropReporter {
    limits: DropReportLimits,
    /// Last cumulative value per class and TAP.
    seen: BTreeMap<(DropClass, String), DropCount>,
    instances: BTreeMap<String, InstanceState>,
    last_pass_ms: Option<i64>,
}

impl FenceDropReporter {
    #[must_use]
    pub fn new(limits: DropReportLimits) -> Self {
        Self {
            limits,
            seen: BTreeMap::new(),
            instances: BTreeMap::new(),
            last_pass_ms: None,
        }
    }

    /// Fold one read of the fence's counters into the pending reports and
    /// return the events to emit now. `instances` maps each attached TAP to
    /// its instance; drops on a TAP with no instance are not attributable and
    /// are skipped.
    pub fn observe(
        &mut self,
        fence: &FenceFacts,
        counters: &BTreeMap<(DropClass, String), DropCount>,
        instances: &BTreeMap<String, InstanceFacts>,
        now_ms: i64,
    ) -> Vec<OcsfEvent> {
        let Some(window_start_ms) = self.last_pass_ms.replace(now_ms) else {
            self.seen.clone_from(counters);
            return Vec::new();
        };
        for (key, current) in counters {
            let increase = match self.seen.get(key) {
                Some(previous)
                    if current.packets >= previous.packets && current.bytes >= previous.bytes =>
                {
                    DropCount {
                        packets: current.packets - previous.packets,
                        bytes: current.bytes - previous.bytes,
                    }
                }
                _ => *current,
            };
            if increase.packets == 0 {
                continue;
            }
            let (class, tap) = key;
            let Some(facts) = instances.get(tap) else {
                tracing::debug!(tap, class = class.as_str(), "unattributed fence drops");
                continue;
            };
            let limits = self.limits;
            let state = self
                .instances
                .entry(facts.instance_id.clone())
                .or_insert_with(|| InstanceState {
                    facts: facts.clone(),
                    pending: BTreeMap::new(),
                    bucket: Bucket::full(&limits, now_ms),
                    last_egress_finding_ms: None,
                });
            state.facts = facts.clone();
            let pending = state.pending.entry(*class).or_insert_with(|| Pending {
                count: DropCount::default(),
                start_ms: window_start_ms,
                suppressed: 0,
            });
            pending.count.packets = pending.count.packets.saturating_add(increase.packets);
            pending.count.bytes = pending.count.bytes.saturating_add(increase.bytes);
        }
        self.seen.clone_from(counters);

        let events = self.report(fence, now_ms);
        // Forget instances that are gone and owe nothing.
        let attached = instances
            .values()
            .map(|instance| instance.instance_id.as_str())
            .collect::<BTreeSet<_>>();
        self.instances.retain(|instance_id, state| {
            attached.contains(instance_id.as_str()) || !state.pending.is_empty()
        });
        events
    }

    fn report(&mut self, fence: &FenceFacts, now_ms: i64) -> Vec<OcsfEvent> {
        let limits = self.limits;
        let mut events = Vec::new();
        let mut deferred_windows = 0_u64;
        let mut deferred_instances = 0_u64;
        let mut deferred_since = now_ms;
        for state in self.instances.values_mut() {
            if state.pending.is_empty() {
                continue;
            }
            let egress_finding_due = state.pending.contains_key(&DropClass::Egress)
                && state
                    .last_egress_finding_ms
                    .is_none_or(|last| now_ms - last >= limits.finding_window_ms);
            let needed = state.pending.len()
                + usize::from(state.pending.contains_key(&DropClass::Spoofed))
                + usize::from(egress_finding_due);
            if events.len() + needed > limits.node_ceiling {
                deferred_instances += 1;
                for pending in state.pending.values_mut() {
                    pending.suppressed += 1;
                    deferred_windows += 1;
                    deferred_since = deferred_since.min(pending.start_ms);
                }
                continue;
            }
            if !state.bucket.take(&limits, now_ms) {
                for pending in state.pending.values_mut() {
                    pending.suppressed += 1;
                }
                continue;
            }
            for (class, pending) in std::mem::take(&mut state.pending) {
                let window = DropWindow {
                    class,
                    count: pending.count,
                    start_ms: pending.start_ms,
                    end_ms: now_ms,
                    suppressed: pending.suppressed,
                };
                let reason = match class {
                    DropClass::Spoofed => Some(FindingReason::Spoofed),
                    DropClass::Egress if egress_finding_due => {
                        state.last_egress_finding_ms = Some(now_ms);
                        Some(FindingReason::FirstEgressBypass)
                    }
                    DropClass::Egress | DropClass::Ingress => None,
                };
                let correlation_uid = reason.map(|_| uuid::Uuid::new_v4().to_string());
                events.push(drop_activity(
                    fence,
                    &state.facts,
                    &window,
                    correlation_uid.as_deref(),
                ));
                if let (Some(reason), Some(uid)) = (reason, correlation_uid) {
                    events.push(drop_finding(fence, &state.facts, &window, reason, &uid));
                }
            }
        }
        if deferred_windows > 0 {
            events.push(ceiling_summary(
                fence,
                deferred_windows,
                deferred_instances,
                deferred_since,
                now_ms,
            ));
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fence_events::tests::{assert_valid, instance as sample_instance};

    const SECOND: i64 = 1_000;
    const T0: i64 = 1_765_000_000_000;

    fn fence() -> FenceFacts {
        FenceFacts {
            node_name: "node-a".into(),
            nft_table: "openshell_sandboxd".into(),
            ruleset_digest: "a".repeat(64),
        }
    }

    fn instance(instance_id: &str, slot: u32) -> InstanceFacts {
        let mut instance = sample_instance();
        instance.instance_id = instance_id.into();
        instance.sandbox_id = format!("sandbox-{instance_id}");
        instance.link = openshell_sandboxd_common::network::GuestPool::parse("10.239.0.0/20")
            .unwrap()
            .link(slot, instance_id)
            .unwrap();
        instance
    }

    fn attached(instances: &[&InstanceFacts]) -> BTreeMap<String, InstanceFacts> {
        instances
            .iter()
            .map(|instance| (instance.link.tap_device.clone(), (*instance).clone()))
            .collect()
    }

    fn counters(
        entries: &[(DropClass, &InstanceFacts, u64)],
    ) -> BTreeMap<(DropClass, String), DropCount> {
        entries
            .iter()
            .map(|(class, instance, packets)| {
                (
                    (*class, instance.link.tap_device.clone()),
                    DropCount {
                        packets: *packets,
                        bytes: packets * 100,
                    },
                )
            })
            .collect()
    }

    fn json(events: &[OcsfEvent]) -> Vec<serde_json::Value> {
        events
            .iter()
            .map(|event| event.to_json().unwrap())
            .collect()
    }

    fn activities(events: &[OcsfEvent]) -> Vec<serde_json::Value> {
        json(events)
            .into_iter()
            .filter(|event| {
                event["class_uid"] == 4001 && event["unmapped"].get("fence_drop").is_some()
            })
            .collect()
    }

    fn findings(events: &[OcsfEvent]) -> Vec<serde_json::Value> {
        json(events)
            .into_iter()
            .filter(|event| event["class_uid"] == 2004)
            .collect()
    }

    #[test]
    fn first_pass_is_a_baseline_and_later_passes_report_increases() {
        let a = instance("1111111111", 0);
        let instances = attached(&[&a]);
        let mut reporter = FenceDropReporter::new(DropReportLimits::default());
        assert!(
            reporter
                .observe(
                    &fence(),
                    &counters(&[(DropClass::Ingress, &a, 50)]),
                    &instances,
                    T0
                )
                .is_empty()
        );
        let events = reporter.observe(
            &fence(),
            &counters(&[(DropClass::Ingress, &a, 53)]),
            &instances,
            T0 + 5 * SECOND,
        );
        let activity_events = activities(&events);
        assert_eq!(activity_events.len(), 1);
        assert!(findings(&events).is_empty());
        let details = &activity_events[0]["unmapped"]["fence_drop"];
        assert_eq!(details["packets"], 3);
        assert_eq!(details["bytes"], 300);
        assert_eq!(details["window_start_ms"], T0);
        assert_eq!(details["window_end_ms"], T0 + 5 * SECOND);
        assert_eq!(details["suppressed_count"], 0);
        assert_eq!(activity_events[0]["device"]["uid"], "1111111111");
        for event in &events {
            assert_valid(event);
        }
        // Nothing new: nothing reported.
        assert!(
            reporter
                .observe(
                    &fence(),
                    &counters(&[(DropClass::Ingress, &a, 53)]),
                    &instances,
                    T0 + 10 * SECOND
                )
                .is_empty()
        );
    }

    #[test]
    fn restarted_and_missing_counters_never_look_like_drops_or_lose_counts() {
        let a = instance("1111111111", 0);
        let instances = attached(&[&a]);
        let mut reporter = FenceDropReporter::new(DropReportLimits::default());
        reporter.observe(
            &fence(),
            &counters(&[(DropClass::Egress, &a, 40)]),
            &instances,
            T0,
        );
        // Read mid-detach: the element is gone. No event, no error.
        assert!(
            reporter
                .observe(&fence(), &BTreeMap::new(), &instances, T0 + 5 * SECOND)
                .is_empty()
        );
        // Re-created element: its whole count is new.
        let events = reporter.observe(
            &fence(),
            &counters(&[(DropClass::Egress, &a, 2)]),
            &instances,
            T0 + 10 * SECOND,
        );
        assert_eq!(
            activities(&events)[0]["unmapped"]["fence_drop"]["packets"],
            2
        );
        // Table reinstalled: counter restarted below the last value.
        let events = reporter.observe(
            &fence(),
            &counters(&[(DropClass::Egress, &a, 1)]),
            &instances,
            T0 + 15 * SECOND,
        );
        assert_eq!(
            activities(&events)[0]["unmapped"]["fence_drop"]["packets"],
            1
        );
    }

    #[test]
    fn unattributed_taps_are_skipped() {
        let a = instance("1111111111", 0);
        let stray = instance("2222222222", 1);
        let instances = attached(&[&a]);
        let mut reporter = FenceDropReporter::new(DropReportLimits::default());
        reporter.observe(&fence(), &BTreeMap::new(), &instances, T0);
        let events = reporter.observe(
            &fence(),
            &counters(&[(DropClass::Egress, &stray, 9)]),
            &instances,
            T0 + 5 * SECOND,
        );
        assert!(events.is_empty());
    }

    #[test]
    fn spoofed_drops_always_raise_findings_and_egress_once_per_window() {
        let a = instance("1111111111", 0);
        let instances = attached(&[&a]);
        let limits = DropReportLimits {
            burst: 100,
            ..DropReportLimits::default()
        };
        let mut reporter = FenceDropReporter::new(limits);
        reporter.observe(&fence(), &BTreeMap::new(), &instances, T0);
        let mut egress_findings = 0;
        let mut spoofed_findings = 0;
        for pass in 1..=4_i64 {
            let events = reporter.observe(
                &fence(),
                &counters(&[
                    (DropClass::Spoofed, &a, u64::try_from(pass).unwrap()),
                    (DropClass::Egress, &a, u64::try_from(pass).unwrap()),
                ]),
                &instances,
                T0 + pass * 5 * SECOND,
            );
            for event in &events {
                assert_valid(event);
            }
            for finding in findings(&events) {
                let kind = &finding["unmapped"]["fence_drop"]["drop_class"];
                if kind == "egress" {
                    egress_findings += 1;
                } else {
                    spoofed_findings += 1;
                }
                // Each finding shares its activity's correlation id.
                let correlated = json(&events).into_iter().any(|event| {
                    event["class_uid"] == 4001
                        && event["metadata"]["correlation_uid"]
                            == finding["metadata"]["correlation_uid"]
                });
                assert!(correlated);
            }
        }
        assert_eq!(spoofed_findings, 4);
        assert_eq!(egress_findings, 1);
        // After the finding window, egress raises a finding again.
        let events = reporter.observe(
            &fence(),
            &counters(&[(DropClass::Egress, &a, 10)]),
            &instances,
            T0 + 20 * SECOND + limits.finding_window_ms,
        );
        assert_eq!(findings(&events).len(), 1);
    }

    #[test]
    fn a_noisy_instance_is_limited_without_losing_counts() {
        let a = instance("1111111111", 0);
        let instances = attached(&[&a]);
        let limits = DropReportLimits::default();
        let mut reporter = FenceDropReporter::new(limits);
        reporter.observe(&fence(), &BTreeMap::new(), &instances, T0);
        let mut total = 0_u64;
        let mut report_count = 0_usize;
        let mut now = T0;
        // One drop per pass every 5 seconds for 50 seconds: the burst of
        // five reports, then silence until a token is earned.
        for pass in 1..=10_u64 {
            now = T0 + i64::try_from(pass).unwrap() * 5 * SECOND;
            let events = reporter.observe(
                &fence(),
                &counters(&[(DropClass::Ingress, &a, pass)]),
                &instances,
                now,
            );
            for activity in activities(&events) {
                report_count += 1;
                total += activity["unmapped"]["fence_drop"]["packets"]
                    .as_u64()
                    .unwrap();
            }
        }
        assert_eq!(report_count, 5);
        assert_eq!(total, 5);
        // A token is earned a minute after the bucket was full: the next
        // report carries every withheld drop and how many reports were
        // withheld.
        let events = reporter.observe(
            &fence(),
            &counters(&[(DropClass::Ingress, &a, 13)]),
            &instances,
            T0 + 5 * SECOND + limits.refill_ms,
        );
        let activity = &activities(&events)[0];
        assert_eq!(activity["unmapped"]["fence_drop"]["packets"], 8);
        assert_eq!(activity["unmapped"]["fence_drop"]["suppressed_count"], 5);
        assert_eq!(
            activity["unmapped"]["fence_drop"]["window_start_ms"],
            T0 + 25 * SECOND
        );
        assert!(now < T0 + 5 * SECOND + limits.refill_ms);
    }

    #[test]
    fn one_token_reports_every_pending_class_of_an_instance() {
        let a = instance("1111111111", 0);
        let instances = attached(&[&a]);
        let limits = DropReportLimits {
            burst: 1,
            ..DropReportLimits::default()
        };
        let mut reporter = FenceDropReporter::new(limits);
        reporter.observe(&fence(), &BTreeMap::new(), &instances, T0);
        let events = reporter.observe(
            &fence(),
            &counters(&[
                (DropClass::Spoofed, &a, 1),
                (DropClass::Egress, &a, 1),
                (DropClass::Ingress, &a, 1),
            ]),
            &instances,
            T0 + 5 * SECOND,
        );
        assert_eq!(activities(&events).len(), 3);
    }

    #[test]
    fn the_node_ceiling_defers_reports_behind_one_summary() {
        let a = instance("1111111111", 0);
        let b = instance("2222222222", 1);
        let c = instance("3333333333", 2);
        let instances = attached(&[&a, &b, &c]);
        let limits = DropReportLimits {
            node_ceiling: 2,
            ..DropReportLimits::default()
        };
        let mut reporter = FenceDropReporter::new(limits);
        reporter.observe(&fence(), &BTreeMap::new(), &instances, T0);
        let drops = counters(&[
            (DropClass::Ingress, &a, 1),
            (DropClass::Ingress, &b, 1),
            (DropClass::Ingress, &c, 1),
        ]);
        let events = reporter.observe(&fence(), &drops, &instances, T0 + 5 * SECOND);
        for event in &events {
            assert_valid(event);
        }
        assert_eq!(activities(&events).len(), 2);
        let summaries = json(&events)
            .into_iter()
            .filter(|event| event["unmapped"].get("fence_drop_summary").is_some())
            .collect::<Vec<_>>();
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0]["unmapped"]["fence_drop_summary"]["deferred_instances"],
            1
        );
        // The deferred instance is reported on the next pass.
        let events = reporter.observe(&fence(), &drops, &instances, T0 + 10 * SECOND);
        let activity_events = activities(&events);
        assert_eq!(activity_events.len(), 1);
        assert_eq!(activity_events[0]["device"]["uid"], "3333333333");
        assert_eq!(
            activity_events[0]["unmapped"]["fence_drop"]["suppressed_count"],
            1
        );
    }

    #[test]
    fn a_detached_instance_still_reports_what_it_owes_then_is_forgotten() {
        let a = instance("1111111111", 0);
        let instances = attached(&[&a]);
        let limits = DropReportLimits {
            burst: 1,
            ..DropReportLimits::default()
        };
        let mut reporter = FenceDropReporter::new(limits);
        reporter.observe(&fence(), &BTreeMap::new(), &instances, T0);
        reporter.observe(
            &fence(),
            &counters(&[(DropClass::Egress, &a, 1)]),
            &instances,
            T0 + 5 * SECOND,
        );
        // Out of tokens: these drops wait.
        reporter.observe(
            &fence(),
            &counters(&[(DropClass::Egress, &a, 4)]),
            &instances,
            T0 + 10 * SECOND,
        );
        assert_eq!(reporter.instances.len(), 1);
        // The instance detaches; its debt is still reported once a token is earned.
        let none = BTreeMap::new();
        let events = reporter.observe(
            &fence(),
            &BTreeMap::new(),
            &none,
            T0 + 5 * SECOND + limits.refill_ms,
        );
        assert_eq!(
            activities(&events)[0]["unmapped"]["fence_drop"]["packets"],
            3
        );
        assert!(reporter.instances.is_empty());
    }
}
