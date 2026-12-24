// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared helpers, types, and parsing utilities used across CLI command groups.

use crate::color::Colorize;
use dialoguer::{Confirm, theme::ColorfulTheme};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use jiff::Timestamp;
use miette::{IntoDiagnostic, Result};
use openshell_core::driver_utils::{
    CONDITION_POD_SCHEDULED, CONDITION_REASON_READY_POD_READ_FAILED, CONDITION_REASON_UNSCHEDULABLE,
};
use openshell_core::progress::{
    PROGRESS_ACTIVE_DETAIL_KEY, PROGRESS_ACTIVE_STEP_KEY, PROGRESS_COMPLETE_LABEL_KEY,
    PROGRESS_COMPLETE_STEP_KEY, PROGRESS_STEP_PULLING_IMAGE, PROGRESS_STEP_REQUESTING_SANDBOX,
    PROGRESS_STEP_STARTING_SANDBOX, PROGRESS_STEP_WAITING_TO_SCHEDULE,
    is_kubernetes_autoscaler_event, is_waiting_to_schedule_event,
};
use openshell_core::proto::{
    PlatformEvent, Sandbox, SandboxCondition, SandboxPhase, SandboxPolicy, SandboxStatus,
    SettingValue, setting_value,
};
use openshell_core::settings::{self, SettingValueKind};
use std::collections::HashMap;
use std::io::IsTerminal;
use std::process::Command;
use std::time::{Duration, Instant};

const DOCS_PROVIDERS_URL: &str =
    "https://docs.nvidia.com/openshell/latest/how-it-works/providers/overview";

// ---------------------------------------------------------------------------
// View types
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyGetView {
    Metadata,
    Base,
    Full,
}

impl PolicyGetView {
    pub fn from_flags(base: bool, full: bool) -> Self {
        match (base, full) {
            (true, _) => Self::Base,
            (false, true) => Self::Full,
            (false, false) => Self::Metadata,
        }
    }

    pub(crate) fn includes_policy(self) -> bool {
        matches!(self, Self::Base | Self::Full)
    }
}

// ---------------------------------------------------------------------------
// Formatting / display helpers
// ---------------------------------------------------------------------------

/// Convert a sandbox phase integer to a human-readable string.
pub fn phase_name(phase: i32) -> &'static str {
    match SandboxPhase::try_from(phase) {
        Ok(SandboxPhase::Unspecified) => "Unspecified",
        Ok(SandboxPhase::Provisioning) => "Provisioning",
        Ok(SandboxPhase::Ready) => "Ready",
        Ok(SandboxPhase::Error) => "Error",
        Ok(SandboxPhase::Deleting) => "Deleting",
        Ok(SandboxPhase::Stopping) => "Stopping",
        Ok(SandboxPhase::Stopped) => "Stopped",
        Ok(SandboxPhase::Starting) => "Starting",
        Ok(SandboxPhase::Completed) => "Completed",
        Ok(SandboxPhase::Suspending) => "Suspending",
        Ok(SandboxPhase::Suspended) => "Suspended",
        Ok(SandboxPhase::Unknown) | Err(_) => "Unknown",
    }
}

/// Format milliseconds since Unix epoch as a `YYYY-MM-DD HH:MM:SS` UTC string.
pub fn format_epoch_ms(ms: i64) -> String {
    use std::time::UNIX_EPOCH;

    let Ok(ms_u64) = u64::try_from(ms) else {
        return "-".to_string();
    };
    let Ok(time) = UNIX_EPOCH
        .checked_add(Duration::from_millis(ms_u64))
        .ok_or(())
    else {
        return "-".to_string();
    };
    let Ok(dur) = time.duration_since(UNIX_EPOCH) else {
        return "-".to_string();
    };

    let secs = dur.as_secs();
    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {hours:02}:{minutes:02}:{seconds:02}")
}

/// Convert days since 1970-01-01 to (year, month, day).
/// Algorithm from Howard Hinnant's `chrono`-compatible date library.
fn civil_from_days(days: u64) -> (i64, u64, u64) {
    let z = days.cast_signed() + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097).cast_unsigned();
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

pub fn format_optional_epoch_ms(ms: i64) -> String {
    if ms > 0 {
        format_epoch_ms(ms)
    } else {
        "-".to_string()
    }
}

/// Format a duration as a compact elapsed time string, e.g. `(3s)` or `(1m 12s)`.
pub fn format_elapsed(d: Duration) -> String {
    let secs = d.as_secs();
    if secs < 60 {
        format!("({secs}s)")
    } else {
        let mins = secs / 60;
        let rem = secs % 60;
        format!("({mins}m {rem}s)")
    }
}

/// Format a total elapsed time for non-interactive mode timestamps.
pub fn format_timestamp(d: Duration) -> String {
    let secs = d.as_secs_f64();
    format!("[{secs:.1}s]")
}

pub fn truncate_status_field(value: &str, max_chars: usize) -> String {
    if value.is_empty() {
        return "-".to_string();
    }
    let mut chars = value.chars();
    let truncated = chars.by_ref().take(max_chars).collect::<String>();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

pub fn truncate_display(value: &str, max_width: usize) -> String {
    if value.chars().count() <= max_width {
        return value.to_string();
    }

    let keep = max_width.saturating_sub(3);
    let mut truncated = value.chars().take(keep).collect::<String>();
    truncated.push_str("...");
    truncated
}

pub fn short_hash(hash: &str) -> &str {
    if hash.len() >= 12 { &hash[..12] } else { hash }
}

pub fn non_empty_or<'a>(value: &'a str, fallback: &'a str) -> &'a str {
    if value.is_empty() { fallback } else { value }
}

pub fn format_setting_value(value: Option<&SettingValue>) -> String {
    let Some(value) = value.and_then(|v| v.value.as_ref()) else {
        return "<unset>".to_string();
    };
    match value {
        setting_value::Value::StringValue(v) => v.clone(),
        setting_value::Value::BoolValue(v) => v.to_string(),
        setting_value::Value::IntValue(v) => v.to_string(),
        setting_value::Value::BytesValue(v) => format!("<bytes:{}>", v.len()),
    }
}

// ---------------------------------------------------------------------------
// YAML / policy display
// ---------------------------------------------------------------------------

pub fn print_yaml_line(line: &str) {
    let trimmed = line.trim_start();
    let indent = &line[..line.len() - trimmed.len()];

    if let Some(rest) = trimmed.strip_prefix("- ") {
        print!("{indent}");
        print!("{}", "- ".dimmed());
        print!("{rest}");
        println!();
        return;
    }

    if let Some(colon_pos) = trimmed.find(':') {
        let key = &trimmed[..colon_pos];
        let after_colon = &trimmed[colon_pos + 1..];

        print!("{indent}");
        print!("{}", key.dimmed());
        print!("{}", ":".dimmed());

        if after_colon.is_empty() {
            // Key with nested content (no value on this line)
        } else if let Some(value) = after_colon.strip_prefix(' ') {
            print!(" {value}");
        } else {
            print!("{after_colon}");
        }
        println!();
        return;
    }

    println!("{line}");
}

/// Print sandbox policy as YAML with dimmed keys.
pub fn print_sandbox_policy(policy: &SandboxPolicy) {
    println!("{}", "Policy:".cyan().bold());
    println!();
    if let Ok(yaml_str) = openshell_policy::serialize_sandbox_policy(policy) {
        for line in yaml_str.lines() {
            if line == "---" {
                continue;
            }
            print!("  ");
            print_yaml_line(line);
        }
    }
}

pub fn print_policy_merge_warnings(warnings: &[openshell_policy::PolicyMergeWarning]) {
    for warning in warnings {
        eprintln!("{} {}", "!".yellow().bold(), warning);
    }
}

// ---------------------------------------------------------------------------
// Provisioning display
// ---------------------------------------------------------------------------

/// Known provisioning steps derived from Kubernetes events and sandbox lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProvisioningStep {
    /// Sandbox CRD created, waiting for pod to be scheduled.
    RequestingSandbox,
    /// Pod could not be scheduled yet and is waiting for cluster capacity or a compatible node.
    WaitingToSchedule,
    /// Pulling the sandbox container image.
    PullingSandboxImage,
    /// Container is starting up.
    StartingSandbox,
}

impl ProvisioningStep {
    /// Human-readable label for a completed step.
    pub fn completed_label(self) -> &'static str {
        match self {
            Self::RequestingSandbox => "Sandbox allocated",
            Self::WaitingToSchedule => "Sandbox scheduled",
            Self::PullingSandboxImage => "Image pulled",
            Self::StartingSandbox => "Sandbox ready",
        }
    }

    /// Human-readable label for an in-progress step (shown on the spinner).
    pub fn active_label(self) -> &'static str {
        match self {
            Self::RequestingSandbox => "Requesting sandbox...",
            Self::WaitingToSchedule => "Waiting to be scheduled...",
            Self::PullingSandboxImage => "Pulling image...",
            Self::StartingSandbox => "Starting sandbox...",
        }
    }
}

/// Live-updating display showing a provisioning step checklist with spinner.
///
/// Completed steps are printed as static `✓ Step` lines.  The current
/// in-progress step is shown on a spinner with elapsed time.
pub struct ProvisioningDisplay {
    mp: MultiProgress,
    spinner: ProgressBar,
    /// Blank line below the spinner so progress doesn't sit flush against
    /// the bottom of the terminal.
    spacer: ProgressBar,
    /// Steps that have been completed, in order.
    completed_steps: Vec<ProvisioningStep>,
    /// Progress bars for completed steps (so they can be cleared).
    completed_bars: Vec<ProgressBar>,
    /// The currently active step label (shown on the spinner).
    active_label: String,
    /// Detail text shown next to the active step (e.g. image name).
    active_detail: String,
    /// A live scheduling condition can refer to a different pod than the workload.
    scheduling_notice: Option<String>,
    /// When the current active step started (for elapsed time).
    step_start: Instant,
}

impl ProvisioningDisplay {
    pub fn new() -> Self {
        let mp = MultiProgress::new();

        let spinner = mp.add(ProgressBar::new_spinner());
        spinner.set_style(
            ProgressStyle::with_template("{spinner:.cyan} {msg} ({elapsed})")
                .unwrap_or_else(|_| ProgressStyle::default_spinner()),
        );
        spinner.enable_steady_tick(Duration::from_millis(120));

        let spacer = mp.add(ProgressBar::new(0));
        spacer.set_style(
            ProgressStyle::with_template("{msg}").unwrap_or_else(|_| ProgressStyle::default_bar()),
        );
        spacer.set_message("");

        let now = Instant::now();
        Self {
            mp,
            spinner,
            spacer,
            completed_steps: Vec::new(),
            completed_bars: Vec::new(),
            active_label: ProvisioningStep::RequestingSandbox
                .active_label()
                .to_string(),
            active_detail: String::new(),
            scheduling_notice: None,
            step_start: now,
        }
    }

    /// Record a completed provisioning step with a custom label.
    pub fn complete_step_with_label(&mut self, step: ProvisioningStep, label: &str) {
        if self.completed_steps.contains(&step) {
            return;
        }
        self.completed_steps.push(step);

        let elapsed = self.step_start.elapsed();
        let elapsed_str = format_elapsed(elapsed);

        let bar = self.mp.insert_before(&self.spinner, ProgressBar::new(0));
        bar.set_style(
            ProgressStyle::with_template("{msg}").unwrap_or_else(|_| ProgressStyle::default_bar()),
        );
        bar.set_message(format!(
            "{} {} {}",
            "\u{2713}".green().bold(),
            label,
            elapsed_str.dimmed()
        ));
        bar.finish();
        self.completed_bars.push(bar);

        self.step_start = Instant::now();
        self.spinner.reset_elapsed();
        self.active_detail.clear();
    }

    /// Set the active (in-progress) step shown on the spinner.
    pub fn set_active(&mut self, label: &str) {
        if self.active_label == label && label == ProvisioningStep::WaitingToSchedule.active_label()
        {
            self.set_active_detail("");
            return;
        }
        self.active_label = label.to_string();
        self.active_detail.clear();
        self.spinner.reset_elapsed();
        self.step_start = Instant::now();
        self.update_spinner();
    }

    /// Return the currently active step label shown on the spinner.
    pub fn active_label(&self) -> &str {
        if self.scheduling_notice.is_some() {
            ProvisioningStep::WaitingToSchedule.active_label()
        } else {
            &self.active_label
        }
    }

    /// A dedicated supervisor can still be pending after the workload starts pulling.
    /// Keep recording workload progress so clearing the condition restores that step.
    pub fn set_scheduling_notice(&mut self, notice: Option<&str>) {
        if notice.is_none()
            && self.active_label == ProvisioningStep::WaitingToSchedule.active_label()
        {
            self.scheduling_notice = None;
            self.set_active_step(ProvisioningStep::RequestingSandbox);
        } else if self.scheduling_notice.as_deref() != notice {
            self.scheduling_notice = notice.map(str::to_owned);
            self.update_spinner();
        }
    }

    /// Set the active step from a known provisioning step enum.
    pub fn set_active_step(&mut self, step: ProvisioningStep) {
        self.set_active(step.active_label());
    }

    /// Set detail text shown alongside the active step (e.g. image name).
    pub fn set_active_detail(&mut self, detail: &str) {
        self.active_detail = detail.to_string();
        self.update_spinner();
    }

    fn update_spinner(&self) {
        let detail = self
            .scheduling_notice
            .as_deref()
            .unwrap_or(&self.active_detail);
        let msg = if detail.is_empty() {
            self.active_label().to_owned()
        } else {
            format!("{} {}", self.active_label(), detail.dimmed())
        };
        self.spinner.set_message(msg);
    }

    /// Finish with an error message shown on the last step line.
    pub fn finish_error(&self, msg: &str) {
        let _ = self
            .mp
            .println(format!("{} {}", "\u{2717}".red().bold(), msg.red()));
        self.spinner.finish_and_clear();
    }

    /// Print a line above the progress bars (for static header content).
    pub fn println(&self, msg: &str) {
        let _ = self.mp.println(msg);
    }

    /// Clear all progress output (spinner, spacer, and completed step lines).
    pub fn clear(&self) {
        self.spacer.finish_and_clear();
        self.spinner.finish_and_clear();
        for bar in &self.completed_bars {
            bar.finish_and_clear();
        }
    }
}

// ---------------------------------------------------------------------------
// Provisioning progress event handling
// ---------------------------------------------------------------------------

pub fn progress_step_from_metadata(value: &str) -> Option<ProvisioningStep> {
    match value {
        PROGRESS_STEP_REQUESTING_SANDBOX => Some(ProvisioningStep::RequestingSandbox),
        PROGRESS_STEP_WAITING_TO_SCHEDULE => Some(ProvisioningStep::WaitingToSchedule),
        PROGRESS_STEP_PULLING_IMAGE => Some(ProvisioningStep::PullingSandboxImage),
        PROGRESS_STEP_STARTING_SANDBOX => Some(ProvisioningStep::StartingSandbox),
        _ => None,
    }
}

pub fn noninteractive_active_label(step: ProvisioningStep) -> String {
    step.active_label().trim_end_matches('.').to_string()
}

pub fn print_plain_step(provision_start: Instant, step: ProvisioningStep, detail: Option<&str>) {
    let ts = format_timestamp(provision_start.elapsed());
    let label = noninteractive_active_label(step);
    match detail.filter(|detail| !detail.is_empty()) {
        Some(detail) => println!("{} {} {}", ts.dimmed(), label, detail),
        None => println!("{} {}", ts.dimmed(), label),
    }
}

/// The workload event stream can replay old failures after the pod binds.
/// Current snapshots may still report an unschedulable dedicated supervisor.
#[derive(Default)]
pub struct SchedulingProgress {
    // Once a snapshot reports a wait or binding, prefer later snapshots over replayed events.
    snapshot_only: bool,
    last_notice: Option<String>,
    bound_pod: String,
    bound_at: Option<(i64, i32)>,
    resolved_wait: Option<SandboxCondition>,
}

impl SchedulingProgress {
    // A failed pod read can repeat the last condition. A delayed snapshot may
    // also be the first time we see a wait that preceded the binding event.
    fn repeats_resolved_wait(&self, sandbox: &Sandbox) -> bool {
        let Some(wait) = unscheduled_pod_condition(sandbox) else {
            return false;
        };
        wait.reason == CONDITION_REASON_UNSCHEDULABLE
            && sandbox
                .status
                .as_ref()
                .is_some_and(|status| status.agent_pod == self.bound_pod)
            && (self.resolved_wait.as_ref() == Some(wait)
                || matches!((&wait.transition_time, self.bound_at),
                    (Some(time), Some(bound)) if (time.seconds, time.nanos) < bound))
    }

    pub fn blocker_message(&self, sandbox: &Sandbox) -> Option<String> {
        if self.repeats_resolved_wait(sandbox) {
            return false_conditions(sandbox.status.as_ref()?, "Ready").find_map(condition_summary);
        }
        provisioning_blocker_message(sandbox.status.as_ref())
    }

    /// Both the create response and the first watch snapshot can precede replayed events.
    pub fn update_snapshot(&mut self, sandbox: &Sandbox) -> (Option<&str>, bool) {
        if self.repeats_resolved_wait(sandbox) {
            return (None, self.update_notice(None));
        }
        if sandbox
            .status
            .as_ref()
            .is_some_and(|status| status.agent_pod != self.bound_pod)
        {
            self.bound_at = None;
            self.resolved_wait = None;
        }
        let notice = unscheduled_pod_condition(sandbox).map(|condition| {
            let message = condition.message.trim();
            if message.is_empty() {
                condition.reason.trim()
            } else {
                message
            }
        });
        let bound = sandbox.status.as_ref().is_some_and(|status| {
            // A connected runtime can clear the wait before the next pod read.
            // Configuration admission can then replace the Ready condition.
            status.main_process_started_time.is_some()
                || status.conditions.iter().any(|condition| {
                    // The gateway can keep a ready backend in Provisioning while
                    // it waits for the supervisor session, after the pod has bound.
                    (condition.r#type == CONDITION_POD_SCHEDULED
                        && (condition.status.eq_ignore_ascii_case("true")
                            || (condition.status.eq_ignore_ascii_case("unknown")
                                && condition.reason == CONDITION_REASON_READY_POD_READ_FAILED)))
                        || (condition.r#type == "Ready"
                            && condition.status.eq_ignore_ascii_case("false")
                            && condition.reason == "SupervisorNotConnected")
                })
        });
        self.snapshot_only |= notice.is_some() || bound;
        let changed = self.update_notice(notice);
        (self.last_notice.as_deref(), changed)
    }

    fn update_notice(&mut self, notice: Option<&str>) -> bool {
        if self.last_notice.as_deref() == notice {
            return false;
        }
        if notice.is_none() {
            self.snapshot_only = true;
        }
        self.last_notice = notice.map(str::to_owned);
        true
    }

    pub fn skip_event(&mut self, event: &PlatformEvent, plain: bool) -> bool {
        // Autoscaler notices can replay after binding. Keep their messages
        // out of the spinner's fallback detail as well as the step display.
        if event.source == "kubernetes" && is_kubernetes_autoscaler_event(&event.reason) {
            return true;
        }
        if !self.snapshot_only
            && event.source == "kubernetes"
            && matches!(event.reason.as_str(), "Scheduled" | "Pulling" | "Pulled")
        {
            self.snapshot_only = true;
            self.last_notice = None;
        }
        if !is_waiting_to_schedule_event(event) {
            return false;
        }
        if self.snapshot_only && event.source == "kubernetes" {
            return true;
        }
        let notice = event
            .metadata
            .get(PROGRESS_ACTIVE_DETAIL_KEY)
            .filter(|detail| !detail.is_empty())
            .map_or_else(|| event.message.trim(), |detail| detail.trim());
        let changed = self.update_notice(Some(notice));
        plain && !changed
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum WorkloadMilestone {
    Unrelated,
    Stale,
    Resolved,
}

/// A workload milestone cannot settle a dedicated supervisor's scheduling wait.
pub fn clear_bound_workload_wait(
    progress: &mut SchedulingProgress,
    event: &PlatformEvent,
    snapshot: &Sandbox,
    blocker: &mut Option<String>,
) -> WorkloadMilestone {
    if event.source != "kubernetes"
        || !matches!(event.reason.as_str(), "Scheduled" | "Pulling" | "Pulled")
    {
        return WorkloadMilestone::Unrelated;
    }
    let Some(status) = snapshot.status.as_ref() else {
        return WorkloadMilestone::Unrelated;
    };
    let wait = unscheduled_pod_condition(snapshot)
        .filter(|wait| wait.reason == CONDITION_REASON_UNSCHEDULABLE);
    let observed = event
        .event_time
        .as_ref()
        .map(|time| (time.seconds, time.nanos));
    if let (Some(event), Some(wait)) = (observed, wait.and_then(|w| w.transition_time.as_ref()))
        && event < (wait.seconds, wait.nanos)
    {
        return WorkloadMilestone::Stale;
    }
    progress.bound_pod.clone_from(&status.agent_pod);
    progress.bound_at = progress.bound_at.max(observed);
    if wait.is_none() || !progress.update_notice(None) {
        return WorkloadMilestone::Unrelated;
    }
    progress.resolved_wait = wait.cloned();
    *blocker = progress.blocker_message(snapshot);
    WorkloadMilestone::Resolved
}

pub fn handle_platform_progress_event(
    event: &PlatformEvent,
    mut display: Option<&mut ProvisioningDisplay>,
    provision_start: Instant,
) -> bool {
    let completed_step = event
        .metadata
        .get(PROGRESS_COMPLETE_STEP_KEY)
        .and_then(|step| progress_step_from_metadata(step));
    let active_step = event
        .metadata
        .get(PROGRESS_ACTIVE_STEP_KEY)
        .and_then(|step| progress_step_from_metadata(step));
    let active_detail = event
        .metadata
        .get(PROGRESS_ACTIVE_DETAIL_KEY)
        .filter(|detail| !detail.is_empty());

    let handled = completed_step.is_some() || active_step.is_some() || active_detail.is_some();
    if !handled {
        return false;
    }

    if let Some(step) = completed_step {
        let label = event
            .metadata
            .get(PROGRESS_COMPLETE_LABEL_KEY)
            .map_or_else(|| step.completed_label(), String::as_str);
        if let Some(d) = display.as_deref_mut() {
            d.complete_step_with_label(step, label);
        } else {
            let ts = format_timestamp(provision_start.elapsed());
            println!("{} {}", ts.dimmed(), label);
        }
    }

    if let Some(step) = active_step
        && let Some(d) = display.as_deref_mut()
    {
        d.set_active_step(step);
    }

    if let Some(detail) = active_detail {
        if let Some(d) = display {
            d.set_active_detail(detail);
        } else if let Some(step) = active_step {
            print_plain_step(provision_start, step, Some(detail));
        } else {
            let ts = format_timestamp(provision_start.elapsed());
            println!("{} {}", ts.dimmed(), detail);
        }
    } else if display.is_none()
        && let Some(step @ ProvisioningStep::WaitingToSchedule) = active_step
    {
        print_plain_step(provision_start, step, None);
    }

    true
}

pub fn is_provisioning_progress_event(event: &PlatformEvent) -> bool {
    // Waiting for pod scheduling is diagnostic feedback rather than forward
    // provisioning progress, so repeated FailedScheduling events must not keep
    // extending the provisioning idle timeout indefinitely.
    if is_waiting_to_schedule_event(event) {
        return false;
    }

    if event.metadata.contains_key(PROGRESS_COMPLETE_STEP_KEY)
        || event.metadata.contains_key(PROGRESS_ACTIVE_STEP_KEY)
        || event.metadata.contains_key(PROGRESS_ACTIVE_DETAIL_KEY)
    {
        return true;
    }

    event.source == "vm"
        && matches!(
            event.reason.as_str(),
            "PullingLayer"
                | "ResolvingImage"
                | "AuthenticatingRegistry"
                | "FetchingManifest"
                | "CacheHit"
                | "CacheMiss"
                | "WaitingForImageCacheLock"
                | "ExportingRootfs"
                | "PreparingRootfs"
                | "CreatingRootDisk"
                | "PreparingOverlay"
                | "Started"
        )
}

// ---------------------------------------------------------------------------
// Sandbox header
// ---------------------------------------------------------------------------

pub fn print_sandbox_header(sandbox: &Sandbox, display: Option<&ProvisioningDisplay>) {
    use openshell_core::ObjectName;

    let lines = [
        String::new(),
        format!(
            "{} {}",
            "Created sandbox:".cyan().bold(),
            sandbox.object_name().bold()
        ),
        String::new(),
    ];
    match display {
        Some(d) => {
            for line in lines {
                d.println(&line);
            }
        }
        None => {
            for line in lines {
                println!("{line}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Sandbox provisioning helpers
// ---------------------------------------------------------------------------

/// Summarize why a sandbox is not ready yet.
///
/// A failing `PodScheduled` condition (for example `Unschedulable` with the
/// scheduler's "0/N nodes are available" message) is preferred because the
/// `Ready` condition may be replaced by a less specific reason such as
/// `ConfigurationPending` while the pod cannot be placed.
pub fn provisioning_blocker_message(status: Option<&SandboxStatus>) -> Option<String> {
    let status = status?;
    [CONDITION_POD_SCHEDULED, "Ready"]
        .into_iter()
        .find_map(|kind| false_conditions(status, kind).find_map(condition_summary))
}

fn false_conditions<'a>(
    status: &'a SandboxStatus,
    kind: &'a str,
) -> impl Iterator<Item = &'a SandboxCondition> {
    status.conditions.iter().filter(move |condition| {
        condition.r#type == kind && condition.status.eq_ignore_ascii_case("false")
    })
}

pub fn unscheduled_pod_condition(sandbox: &Sandbox) -> Option<&SandboxCondition> {
    if sandbox.phase() != SandboxPhase::Provisioning as i32 {
        return None;
    }
    false_conditions(sandbox.status.as_ref()?, CONDITION_POD_SCHEDULED).next()
}

/// Single-line summary of why a `Provisioning` sandbox is waiting to be scheduled.
pub fn unscheduled_condition_summary(sandbox: &Sandbox) -> Option<String> {
    let condition = unscheduled_pod_condition(sandbox)?;
    let summary = condition_summary(condition)?;
    Some(summary.replace(['\r', '\n'], " "))
}

fn condition_summary(condition: &SandboxCondition) -> Option<String> {
    if condition.message.is_empty() {
        if condition.reason.is_empty() {
            None
        } else {
            Some(condition.reason.clone())
        }
    } else if condition.reason.is_empty() {
        Some(condition.message.clone())
    } else {
        Some(format!("{}: {}", condition.reason, condition.message))
    }
}

pub fn provisioning_timeout_message(
    timeout_secs: u64,
    resource_requirements: Option<&openshell_core::proto::ResourceRequirements>,
    condition_message: Option<&str>,
) -> String {
    let mut message = format!("sandbox provisioning timed out after {timeout_secs}s");

    if let Some(condition_message) = condition_message.filter(|msg| !msg.is_empty()) {
        message.push_str(". Last reported status: ");
        message.push_str(condition_message);
    }

    if resource_requirements.is_some_and(|requirements| requirements.gpu.is_some()) {
        message.push_str(
            ". Hint: this may be because the available GPU is already in use by another sandbox.",
        );
    }

    message
}

// ---------------------------------------------------------------------------
// Settings helpers
// ---------------------------------------------------------------------------

pub fn parse_cli_setting_value(key: &str, raw_value: &str) -> Result<SettingValue> {
    let setting = settings::setting_for_key(key).ok_or_else(|| {
        miette::miette!(
            "unknown setting key '{}'. Allowed keys: {}",
            key,
            settings::registered_keys_csv()
        )
    })?;

    let value = match setting.kind {
        SettingValueKind::String => {
            // Reject typos client-side so `openshell settings set ...
            // proposal_approval_mode autom` errors immediately instead of
            // round-tripping through the server. The server enforces the
            // same check independently for non-CLI callers.
            setting
                .validate_string_value(raw_value)
                .map_err(|allowed| {
                    miette::miette!(
                        "invalid value '{}' for key '{}'; expected one of: {}",
                        raw_value,
                        key,
                        allowed.join(", ")
                    )
                })?;
            setting_value::Value::StringValue(raw_value.to_string())
        }
        SettingValueKind::Int => {
            let parsed = raw_value.trim().parse::<i64>().map_err(|_| {
                miette::miette!(
                    "invalid int value '{}' for key '{}'; expected base-10 integer",
                    raw_value,
                    key
                )
            })?;
            setting_value::Value::IntValue(parsed)
        }
        SettingValueKind::Bool => {
            let parsed = settings::parse_bool_like(raw_value).ok_or_else(|| {
                miette::miette!(
                    "invalid bool value '{}' for key '{}'; expected one of: true,false,yes,no,1,0",
                    raw_value,
                    key
                )
            })?;
            setting_value::Value::BoolValue(parsed)
        }
    };

    Ok(SettingValue { value: Some(value) })
}

pub fn confirm_global_setting_takeover(key: &str, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }

    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(miette::miette!(
            "global setting updates require confirmation; pass --yes in non-interactive mode"
        ));
    }

    let proceed = Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(format!(
            "Setting '{key}' globally will disable sandbox-level management for this key. Continue?"
        ))
        .default(false)
        .interact()
        .into_diagnostic()?;

    if !proceed {
        return Err(miette::miette!("aborted by user"));
    }

    Ok(())
}

pub fn confirm_global_setting_delete(key: &str, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }

    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(miette::miette!(
            "global setting deletes require confirmation; pass --yes in non-interactive mode"
        ));
    }

    let proceed = Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(format!(
            "Deleting global setting '{key}' re-enables sandbox-level management for this key. Continue?"
        ))
        .default(false)
        .interact()
        .into_diagnostic()?;

    if !proceed {
        return Err(miette::miette!("aborted by user"));
    }

    Ok(())
}

/// Parse a duration string like "5m", "1h", "30s" into milliseconds.
pub fn parse_duration_to_ms(s: &str) -> Result<i64> {
    let s = s.trim();
    if s.is_empty() {
        return Err(miette::miette!("empty duration string"));
    }
    // Split off the last character by its UTF-8 length: indexing by byte
    // length would panic on multi-byte units (e.g. "5\u{20ac}").
    let last_len = s.chars().last().map_or(0, char::len_utf8);
    let (num_str, unit) = s.split_at(s.len() - last_len);
    let num: i64 = num_str
        .parse()
        .map_err(|_| miette::miette!("invalid duration: {s} (expected e.g. 5m, 1h, 30s)"))?;
    let multiplier = match unit {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => {
            return Err(miette::miette!(
                "unknown duration unit: {unit} (use s, m, or h)"
            ));
        }
    };
    num.checked_mul(multiplier).ok_or_else(|| {
        miette::miette!("duration out of range: {s} (must fit in milliseconds as a 64-bit integer)")
    })
}

// ---------------------------------------------------------------------------
// Parsing utilities
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSuggestion {
    pub provider_type: String,
    pub credential: String,
    credential_key: String,
    display_name: String,
    refresh: Option<openshell_providers::CredentialRefreshProfile>,
}

fn credential_env_matches(
    env: &HashMap<String, String>,
    profiles: &[openshell_providers::ProviderTypeProfile],
) -> Vec<(String, Vec<ProfileSuggestion>)> {
    const KEYWORDS: [&str; 7_usize] = [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "CREDENTIAL",
        "ACCESS_KEY",
        "SECRET_KEY",
        "API_KEY",
    ];
    let looks_like_credential = |key: &str| -> bool {
        let upper = key.to_ascii_uppercase();
        let segs = upper.split('_').collect::<Vec<&str>>();
        KEYWORDS.iter().any(|kw| {
            let words = kw.split('_').collect::<Vec<&str>>();
            segs.windows(words.len()).any(|w| w == words.as_slice())
        })
    };

    // Suggestions come from the connected gateway's catalog, so they only ever
    // name a profile the user can actually create a provider from.
    let profile_suggestions = |key: &str| -> Vec<ProfileSuggestion> {
        let mut suggestions = Vec::new();
        for profile in profiles {
            for cred in &profile.credentials {
                if let Some(credential_key) =
                    cred.env_vars.iter().find(|v| v.eq_ignore_ascii_case(key))
                {
                    let refresh = cred.refresh.as_ref().filter(|r| r.is_gateway_mintable());
                    // Do not offer a static shortcut for runtime credentials.
                    // Mixed profiles and token grants need their full setup guide.
                    if cred.is_runtime_resolvable()
                        && (refresh.is_none() || !profile.allows_runtime_provider_credentials())
                    {
                        continue;
                    }
                    suggestions.push(ProfileSuggestion {
                        provider_type: profile.id.clone(),
                        credential: cred.name.clone(),
                        credential_key: credential_key.clone(),
                        display_name: profile.display_name.clone(),
                        refresh: refresh.cloned(),
                    });
                }
            }
        }
        suggestions
    };

    let mut matches = Vec::new();

    for key in env.keys() {
        let sug = profile_suggestions(key);
        let known_credential = profiles.iter().any(|profile| {
            profile
                .credentials
                .iter()
                .any(|cred| cred.env_vars.iter().any(|v| v.eq_ignore_ascii_case(key)))
        });
        if known_credential || looks_like_credential(key) {
            matches.push((key.clone(), sug));
        }
    }

    matches.sort_by(|a, b| a.0.cmp(&b.0));
    matches
}

/// Warn about credentials passed as plain `--env` values.
///
/// `profiles` is the connected gateway's catalog. Pass an empty slice when it
/// could not be fetched: the warning still fires, it just cannot name a profile
/// to use instead.
#[allow(clippy::implicit_hasher)]
pub fn warn_credential_env_vars(
    env: &HashMap<String, String>,
    profiles: &[openshell_providers::ProviderTypeProfile],
    suppress: bool,
) {
    if suppress {
        return;
    }

    for warning in credential_env_warnings(env, profiles) {
        eprintln!("{warning}");
    }
}

fn credential_env_warnings(
    env: &HashMap<String, String>,
    profiles: &[openshell_providers::ProviderTypeProfile],
) -> Vec<String> {
    let mut warnings = Vec::new();
    for (key, suggestions) in credential_env_matches(env, profiles) {
        let mut lines = vec![
            format!(
                "{} {key} looks like a credential passed as a plain environment variable.",
                "⚠".yellow()
            ),
            "  The agent inside the sandbox can read this value directly.".to_owned(),
            String::new(),
        ];

        if suggestions.is_empty() {
            lines.push("  To hide it from the agent, use a provider instead of --env.".to_owned());
        } else {
            lines.push("  To hide it from the agent, choose a provider setup that matches your authentication:".to_owned());
            for s in &suggestions {
                if let Some(refresh) = &s.refresh {
                    let strategy =
                        super::provider::provider_refresh_strategy_name(refresh.strategy)
                            .replace('_', "-");
                    lines.push(format!(
                        "  {} ({strategy}, gateway-managed refresh):",
                        s.display_name
                    ));
                    lines.push(format!(
                        "    openshell provider create --name my-{ty} --type {ty} --runtime-credentials",
                        ty = s.provider_type
                    ));
                    lines.push(format!(
                        "    Then run openshell provider refresh configure my-{} --credential-key {} --strategy {strategy}",
                        s.provider_type, s.credential_key
                    ));
                    let material = refresh
                        .material
                        .iter()
                        .filter(|m| m.required)
                        .map(|m| m.name.as_str())
                        .collect::<Vec<_>>();
                    if !material.is_empty() {
                        lines.push(format!(
                            "    Supply required refresh material: {}. Use --secret-material-env for secrets.",
                            material.join(", ")
                        ));
                    }
                    lines.push("    Follow the refresh setup guide before attaching this provider to a sandbox.".to_owned());
                } else {
                    lines.push(format!(
                        "  {} (existing token or credential):",
                        s.display_name
                    ));
                    lines.push(format!(
                        "    openshell provider create --name my-{ty} --type {ty} --credential {key}",
                        ty = s.provider_type
                    ));
                }
            }
            lines.push("    openshell sandbox create --provider my-<name> ...".to_owned());
        }
        lines.push(format!("  See: {DOCS_PROVIDERS_URL}"));
        lines.push(String::new());
        warnings.push(lines.join("\n"));
    }
    warnings
}

pub fn parse_key_value_pairs(items: &[String], flag: &str) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();

    for item in items {
        let Some((key, value)) = item.split_once('=') else {
            return Err(miette::miette!("{flag} expects KEY=VALUE, got '{item}'"));
        };

        let key = key.trim();
        if key.is_empty() {
            return Err(miette::miette!("{flag} key cannot be empty"));
        }

        map.insert(key.to_string(), value.to_string());
    }

    Ok(map)
}

pub fn parse_env_pairs(items: &[String]) -> Result<HashMap<String, String>> {
    let map = parse_key_value_pairs(items, "--env")?;
    for key in map.keys() {
        if !is_valid_env_name(key) {
            return Err(miette::miette!(
                "--env key must match [A-Za-z_][A-Za-z0-9_]*; got '{key}'"
            ));
        }
        if key.starts_with("OPENSHELL_") {
            return Err(miette::miette!(
                "--env keys starting with OPENSHELL_ are reserved; got '{key}'"
            ));
        }
    }
    Ok(map)
}

/// Resolve `--env-from KEY[=ENVVAR]` values from the CLI process environment.
///
/// This keeps environment values out of process arguments while preserving the
/// same sandbox environment validation as `--env KEY=VALUE`.
pub fn parse_env_from_pairs(items: &[String]) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();

    for item in items {
        let (key, env_name) = match item.split_once('=') {
            Some((key, env_name)) => (key.trim(), env_name.trim()),
            None => (item.trim(), item.trim()),
        };
        if !is_valid_env_name(key) {
            return Err(miette::miette!(
                "--env-from key must match [A-Za-z_][A-Za-z0-9_]*; got '{key}'"
            ));
        }
        if key.starts_with("OPENSHELL_") {
            return Err(miette::miette!(
                "--env-from keys starting with OPENSHELL_ are reserved; got '{key}'"
            ));
        }
        if !is_valid_env_name(env_name) {
            return Err(miette::miette!(
                "--env-from source must match [A-Za-z_][A-Za-z0-9_]*; got '{env_name}'"
            ));
        }
        if map.contains_key(key) {
            return Err(miette::miette!("duplicate --env-from sandbox key '{key}'"));
        }
        let value = std::env::var(env_name).map_err(|_| {
            miette::miette!(
                "--env-from source environment variable '{env_name}' is not set or is not valid Unicode"
            )
        })?;
        map.insert(key.to_string(), value);
    }

    Ok(map)
}

/// Resolve `--secret-material-env KEY[=ENVVAR]` values from the CLI process
/// environment (`ENVVAR` defaults to `KEY`) so secrets never transit argv.
pub fn parse_secret_material_env_pairs(items: &[String]) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();

    for item in items {
        let (key, env_name) = match item.split_once('=') {
            Some((key, env_name)) => (key.trim(), env_name.trim()),
            None => (item.trim(), item.trim()),
        };
        if key.is_empty() {
            return Err(miette::miette!("--secret-material-env key cannot be empty"));
        }
        if env_name.is_empty() {
            return Err(miette::miette!(
                "--secret-material-env {key} names an empty environment variable"
            ));
        }

        let value = std::env::var(env_name).map_err(|_| {
            miette::miette!(
                "--secret-material-env {key} requires local env var '{env_name}' to be set to a non-empty value"
            )
        })?;
        if value.trim().is_empty() {
            return Err(miette::miette!(
                "--secret-material-env {key} requires local env var '{env_name}' to be set to a non-empty value"
            ));
        }

        if map.contains_key(key) {
            return Err(miette::miette!(
                "--secret-material-env key '{key}' supplied more than once"
            ));
        }
        map.insert(key.to_string(), value);
    }

    Ok(map)
}

pub fn is_valid_env_name(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first == b'_' || first.is_ascii_alphabetic()) {
        return false;
    }
    bytes.all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

pub fn parse_credential_pairs(items: &[String]) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();

    for item in items {
        if let Some((key, value)) = item.split_once('=') {
            let key = key.trim();
            if key.is_empty() {
                return Err(miette::miette!("--credential key cannot be empty"));
            }
            map.insert(key.to_string(), value.to_string());
            continue;
        }

        let key = item.trim();
        if key.is_empty() {
            return Err(miette::miette!("--credential key cannot be empty"));
        }

        let value = std::env::var(key).map_err(|_| {
            miette::miette!(
                "--credential {key} requires local env var '{key}' to be set to a non-empty value"
            )
        })?;

        if value.trim().is_empty() {
            return Err(miette::miette!(
                "--credential {key} requires local env var '{key}' to be set to a non-empty value"
            ));
        }

        map.insert(key.to_string(), value);
    }

    Ok(map)
}

pub fn parse_credential_expiry_cli_value(value: &str) -> std::result::Result<i64, String> {
    parse_credential_expiry_value(value, None).map_err(|err| err.to_string())
}

fn credential_expiry_value_error(key: Option<&str>, detail: &str) -> miette::Report {
    key.map_or_else(
        || miette::miette!("--credential-expires-at value {detail}"),
        |key| miette::miette!("--credential-expires-at value for '{key}' {detail}"),
    )
}

pub fn parse_credential_expiry_value(value: &str, key: Option<&str>) -> Result<i64> {
    let value = value.trim();
    if value.is_empty() {
        return Err(credential_expiry_value_error(key, "cannot be empty"));
    }

    if let Ok(value_ms) = value.parse::<i64>() {
        if value_ms < 0 {
            return Err(credential_expiry_value_error(
                key,
                "must be greater than or equal to 0",
            ));
        }
        return Ok(value_ms);
    }

    let parsed = value.parse::<Timestamp>().map_err(|_| {
        credential_expiry_value_error(
            key,
            "must be a Unix epoch millisecond timestamp, RFC3339 timestamp, or ISO 8601 timestamp with a UTC offset",
        )
    })?;
    // Preserve flooring before the epoch and rolling RFC3339 leap seconds forward.
    let value_ms = parsed.as_second() * 1_000
        + i64::from(parsed.subsec_nanosecond()).div_euclid(1_000_000)
        + i64::from(value.get(16..19) == Some(":60")) * 1_000;
    if value_ms < 0 {
        return Err(credential_expiry_value_error(
            key,
            "must be greater than or equal to 0",
        ));
    }

    Ok(value_ms)
}

pub fn parse_credential_expiry_pairs(items: &[String]) -> Result<HashMap<String, i64>> {
    let mut map = HashMap::new();

    for item in items {
        let Some((key, value)) = item.split_once('=') else {
            return Err(miette::miette!(
                "--credential-expires-at expects KEY=TIMESTAMP, got '{item}'"
            ));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(miette::miette!(
                "--credential-expires-at key cannot be empty"
            ));
        }
        let value = parse_credential_expiry_value(value, Some(key))?;
        map.insert(key.to_string(), value);
    }

    Ok(map)
}

// ---------------------------------------------------------------------------
// Git environment helpers
// ---------------------------------------------------------------------------

pub fn scrub_git_env(command: &mut Command) -> &mut Command {
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_PREFIX",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ] {
        command.env_remove(key);
    }
    command
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub fn pending_sandbox(message: &str) -> Sandbox {
    Sandbox {
        status: Some(SandboxStatus {
            phase: SandboxPhase::Provisioning as i32,
            conditions: vec![SandboxCondition {
                r#type: CONDITION_POD_SCHEDULED.into(),
                status: "False".into(),
                reason: "Unschedulable".into(),
                message: message.into(),
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_key_value_pairs_keeps_slashes_spaces_and_equals() {
        let items = vec!["source=/home/you/my policy.yaml?a=b".to_string()];
        let map = parse_key_value_pairs(&items, "--annotation").expect("annotation should parse");
        assert_eq!(
            map.get("source").map(String::as_str),
            Some("/home/you/my policy.yaml?a=b")
        );
    }

    #[test]
    fn parse_key_value_pairs_rejects_malformed_and_empty_keys() {
        let err =
            parse_key_value_pairs(&["nokey".to_string()], "--annotation").expect_err("missing '='");
        assert!(err.to_string().contains("--annotation expects KEY=VALUE"));

        let err =
            parse_key_value_pairs(&["=value".to_string()], "--annotation").expect_err("empty key");
        assert!(err.to_string().contains("--annotation key cannot be empty"));
    }

    #[test]
    fn format_optional_epoch_ms_shows_date_or_dash() {
        assert_eq!(
            format_optional_epoch_ms(1_794_000_000_000),
            "2026-11-06 21:20:00"
        );
        assert_eq!(format_optional_epoch_ms(0), "-");
    }

    #[test]
    fn parse_duration_to_ms_parses_supported_units() {
        assert_eq!(parse_duration_to_ms("30s").expect("parse"), 30_000);
        assert_eq!(parse_duration_to_ms("5m").expect("parse"), 300_000);
        assert_eq!(parse_duration_to_ms("1h").expect("parse"), 3_600_000);
    }

    #[test]
    fn parse_duration_to_ms_rejects_multi_byte_unit_without_panicking() {
        let err = parse_duration_to_ms("5\u{20ac}").expect_err("multi-byte unit should error");
        assert!(err.to_string().contains("unknown duration unit"));

        let err = parse_duration_to_ms("\u{20ac}").expect_err("missing number should error");
        assert!(err.to_string().contains("invalid duration"));
    }

    #[test]
    fn parse_duration_to_ms_rejects_out_of_range_values_without_overflowing() {
        let err = parse_duration_to_ms("9223372036854775807h").expect_err("overflow should error");
        assert!(err.to_string().contains("duration out of range"));

        let err = parse_duration_to_ms("-9223372036854775808h").expect_err("overflow should error");
        assert!(err.to_string().contains("duration out of range"));
    }

    #[test]
    fn parse_duration_to_ms_accepts_the_largest_representable_duration() {
        let max_hours = i64::MAX / 3_600_000;
        assert_eq!(
            parse_duration_to_ms(&format!("{max_hours}h")).expect("parse"),
            max_hours * 3_600_000
        );
    }

    #[test]
    fn requesting_sandbox_renders_the_initial_spinner_label() {
        let mut display = ProvisioningDisplay::new();
        display.set_active_step(ProvisioningStep::RequestingSandbox);
        assert_eq!(
            display.spinner.message(),
            ProvisioningStep::RequestingSandbox.active_label()
        );
        display.clear();
    }

    #[test]
    fn platform_progress_events_update_borrowed_display_without_duplicate_steps() {
        let event = PlatformEvent {
            metadata: HashMap::from([
                (
                    PROGRESS_COMPLETE_STEP_KEY.to_string(),
                    PROGRESS_STEP_REQUESTING_SANDBOX.to_string(),
                ),
                (
                    PROGRESS_ACTIVE_STEP_KEY.to_string(),
                    PROGRESS_STEP_STARTING_SANDBOX.to_string(),
                ),
            ]),
            ..PlatformEvent::default()
        };
        let mut display = ProvisioningDisplay::new();

        assert!(handle_platform_progress_event(
            &event,
            Some(&mut display),
            Instant::now(),
        ));
        assert!(handle_platform_progress_event(
            &event,
            Some(&mut display),
            Instant::now(),
        ));

        assert_eq!(
            display.completed_steps,
            vec![ProvisioningStep::RequestingSandbox]
        );
        assert_eq!(display.completed_bars.len(), 1);
        assert_eq!(
            display.active_label,
            ProvisioningStep::StartingSandbox.active_label()
        );
        display.clear();
    }

    fn platform_event(reason: &str, detail: &str) -> PlatformEvent {
        let step = match reason {
            "FailedScheduling" => PROGRESS_STEP_WAITING_TO_SCHEDULE,
            "Scheduled" | "Pulling" => PROGRESS_STEP_PULLING_IMAGE,
            "Pulled" => PROGRESS_STEP_STARTING_SANDBOX,
            _ => panic!("unsupported test event {reason}"),
        };
        let mut event = PlatformEvent {
            source: "kubernetes".into(),
            reason: reason.into(),
            message: detail.into(),
            ..Default::default()
        };
        openshell_core::progress::mark_progress_active(&mut event.metadata, step);
        if !detail.is_empty() {
            openshell_core::progress::mark_progress_detail(&mut event.metadata, detail);
        }
        event
    }

    #[test]
    fn waiting_to_schedule_updates_display_without_resetting_elapsed_and_clears_on_scheduled() {
        let mut display = ProvisioningDisplay::new();
        let mut wait_started = None;
        for detail in [
            "0/3 nodes are available: 3 Insufficient memory.",
            "0/3 nodes are available: 3 Insufficient cpu.",
            "",
        ] {
            assert!(handle_platform_progress_event(
                &platform_event("FailedScheduling", detail),
                Some(&mut display),
                Instant::now()
            ));
            assert_eq!(
                display.active_label(),
                ProvisioningStep::WaitingToSchedule.active_label()
            );
            assert_eq!(display.active_detail, detail);
            assert_eq!(
                display.step_start,
                *wait_started.get_or_insert(display.step_start)
            );
        }

        let mut scheduled = platform_event("Scheduled", "");
        openshell_core::progress::mark_progress_complete(
            &mut scheduled.metadata,
            PROGRESS_STEP_REQUESTING_SANDBOX,
            "Sandbox allocated",
        );
        assert!(handle_platform_progress_event(
            &scheduled,
            Some(&mut display),
            Instant::now()
        ));
        assert_eq!(
            display.completed_steps,
            vec![ProvisioningStep::RequestingSandbox]
        );
        assert_eq!(
            display.active_label(),
            ProvisioningStep::PullingSandboxImage.active_label()
        );
        assert_eq!(display.active_detail, "");
        display.clear();
    }

    #[test]
    fn scheduling_ignores_a_delayed_workload_wait_after_binding() {
        let mut sandbox = pending_sandbox("Insufficient cpu");
        let status = sandbox.status.as_mut().unwrap();
        status.agent_pod = "alpha".into();
        let mut wait = status.conditions.pop().unwrap();
        wait.transition_time = Some(openshell_core::time::timestamp_from_millis(20).unwrap());
        let mut progress = SchedulingProgress::default();
        assert_eq!(progress.update_snapshot(&sandbox), (None, false));
        let mut event = platform_event("Scheduled", "");
        event.event_time = Some(openshell_core::time::timestamp_from_millis(30).unwrap());
        let mut blocker = None;
        clear_bound_workload_wait(&mut progress, &event, &sandbox, &mut blocker);
        assert!(!progress.skip_event(&event, false));

        sandbox.status.as_mut().unwrap().conditions.push(wait);
        assert_eq!(progress.blocker_message(&sandbox), None);
        assert_eq!(progress.update_snapshot(&sandbox), (None, false));
        sandbox.status.as_mut().unwrap().conditions[0].reason = "SupervisorUnschedulable".into();
        assert_eq!(
            progress.update_snapshot(&sandbox),
            (Some("Insufficient cpu"), true)
        );
        sandbox.status.as_mut().unwrap().conditions[0].reason = "Unschedulable".into();
        assert_eq!(progress.update_snapshot(&sandbox).0, None);
        sandbox.status.as_mut().unwrap().agent_pod = "beta".into();
        assert_eq!(
            progress.update_snapshot(&sandbox),
            (Some("Insufficient cpu"), true)
        );
    }

    #[test]
    fn scheduling_milestones_clear_only_current_workload_waits_and_timeouts() {
        for reason in ["Scheduled", "Pulling", "Pulled"] {
            for supervisor in [false, true] {
                let mut snapshot = pending_sandbox("Insufficient memory");
                let wait = &mut snapshot.status.as_mut().unwrap().conditions[0];
                if supervisor {
                    wait.reason = "SupervisorUnschedulable".into();
                }
                wait.transition_time =
                    Some(openshell_core::time::timestamp_from_millis(20).unwrap());
                let mut progress = SchedulingProgress::default();
                let mut blocker = provisioning_blocker_message(snapshot.status.as_ref());
                let mut display = ProvisioningDisplay::new();
                display.set_scheduling_notice(progress.update_snapshot(&snapshot).0);
                let mut ev = platform_event(reason, "");
                ev.event_time = Some(openshell_core::time::timestamp_from_millis(10).unwrap());
                assert_eq!(
                    clear_bound_workload_wait(&mut progress, &ev, &snapshot, &mut blocker),
                    if supervisor {
                        WorkloadMilestone::Unrelated
                    } else {
                        WorkloadMilestone::Stale
                    }
                );
                assert!(blocker.is_some());
                ev.event_time = Some(openshell_core::time::timestamp_from_millis(30).unwrap());
                if clear_bound_workload_wait(&mut progress, &ev, &snapshot, &mut blocker)
                    == WorkloadMilestone::Resolved
                {
                    display.set_scheduling_notice(None);
                }
                handle_platform_progress_event(&ev, Some(&mut display), Instant::now());
                assert_eq!(
                    display.spinner.message().contains("Insufficient memory"),
                    supervisor
                );
                assert_eq!(blocker.is_some(), supervisor);
                assert_eq!(progress.blocker_message(&snapshot), blocker);
                assert_eq!(progress.update_snapshot(&snapshot).0.is_some(), supervisor);
                if !supervisor {
                    let status = snapshot.status.as_mut().unwrap();
                    status.conditions[0].transition_time =
                        Some(openshell_core::time::timestamp_from_millis(40).unwrap());
                    assert_eq!(
                        progress.update_snapshot(&snapshot),
                        (Some("Insufficient memory"), true)
                    );
                }
                assert!(progress.skip_event(&platform_event("FailedScheduling", "old"), true));
                display.clear();
            }
        }
    }

    #[test]
    fn pending_supervisor_overrides_workload_progress_until_snapshot_clears() {
        for snapshot_first in [false, true] {
            let mut d = ProvisioningDisplay::new();
            let scheduled = platform_event("Scheduled", "");
            let notice = "0/4 nodes are available: 4 Insufficient cpu.";
            if snapshot_first {
                d.set_scheduling_notice(Some(notice));
            }
            handle_platform_progress_event(&scheduled, Some(&mut d), Instant::now());
            if !snapshot_first {
                d.set_scheduling_notice(Some(notice));
            }
            assert_eq!(
                d.active_label(),
                ProvisioningStep::WaitingToSchedule.active_label()
            );
            assert!(d.spinner.message().contains(notice));
            let pulled = platform_event("Pulled", "");
            handle_platform_progress_event(&pulled, Some(&mut d), Instant::now());
            assert!(d.spinner.message().contains(notice));
            d.set_scheduling_notice(None);
            assert_eq!(
                d.active_label(),
                ProvisioningStep::StartingSandbox.active_label()
            );
            assert!(!d.spinner.message().contains(notice));
            d.clear();
        }
    }

    #[test]
    fn replay_after_cleared_snapshot_without_scheduled_event() {
        for plain in [false, true] {
            let mut progress = SchedulingProgress::default();
            let failure = platform_event("FailedScheduling", "insufficient memory");
            // An initial snapshot without a wait does not rule out a live failure.
            assert!(!progress.update_notice(None));
            assert!(!progress.skip_event(&failure, plain));
            assert!(!progress.update_notice(Some("insufficient memory")));
            assert!(progress.update_notice(None));
            assert!(progress.skip_event(&failure, plain));
            // A fresh snapshot can still report a supervisor wait.
            assert!(progress.update_notice(Some("Insufficient cpu")));
        }
    }

    #[test]
    fn pending_supervisor_replay() {
        let stale = platform_event("FailedScheduling", "Insufficient memory");
        for plain in [true, false] {
            for reason in ["SupervisorUnschedulable", "Unschedulable"] {
                let mut progress = SchedulingProgress::default();
                let mut current = pending_sandbox("Insufficient cpu");
                current.status.as_mut().unwrap().conditions[0].reason = reason.into();
                let notice = Some("Insufficient cpu");
                assert_eq!(progress.update_snapshot(&current), (notice, true));
                assert!(progress.skip_event(&stale, plain));
                assert_eq!(progress.update_snapshot(&current), (notice, false));

                current.status.as_mut().unwrap().conditions[0].message =
                    "Insufficient nvidia.com/gpu".into();
                assert_eq!(
                    progress.update_snapshot(&current),
                    (Some("Insufficient nvidia.com/gpu"), true)
                );
                current.status.as_mut().unwrap().conditions.clear();
                assert_eq!(progress.update_snapshot(&current), (None, true));
                assert!(progress.skip_event(&stale, plain));
            }
        }
    }

    #[test]
    fn configuration_pending_is_not_itself_a_binding() {
        let failure = platform_event("FailedScheduling", "Insufficient memory");
        let mut current = pending_sandbox("");
        current.status.as_mut().unwrap().conditions[0] = SandboxCondition {
            r#type: "Ready".into(),
            status: "False".into(),
            reason: "ConfigurationPending".into(),
            ..Default::default()
        };
        for (bound, started) in [(false, false), (true, false), (false, true)] {
            let mut snapshot = current.clone();
            if started {
                snapshot.status.as_mut().unwrap().main_process_started_time =
                    Some(openshell_core::time::timestamp_from_millis(1).unwrap());
            }
            if bound {
                snapshot
                    .status
                    .as_mut()
                    .unwrap()
                    .conditions
                    .push(SandboxCondition {
                        r#type: CONDITION_POD_SCHEDULED.into(),
                        status: "True".into(),
                        ..Default::default()
                    });
            }
            for plain in [false, true] {
                let mut progress = SchedulingProgress::default();
                assert_eq!(progress.update_snapshot(&snapshot), (None, false));
                assert_eq!(progress.skip_event(&failure, plain), bound || started);
            }
        }
    }

    #[test]
    fn bound_with_pending_config_distinguishes_ready_and_ordinary_read_failures() {
        let failure = platform_event("FailedScheduling", "Insufficient memory");
        for (reason, skip) in [
            (CONDITION_REASON_READY_POD_READ_FAILED, true),
            ("PodReadFailed", false),
        ] {
            let mut sandbox = pending_sandbox("");
            let conditions = &mut sandbox.status.as_mut().unwrap().conditions;
            conditions[0].status = "Unknown".into();
            conditions[0].reason = reason.into();
            conditions.push(SandboxCondition {
                r#type: "Ready".into(),
                status: "False".into(),
                reason: "ConfigurationPending".into(),
                ..Default::default()
            });
            for plain in [true, false] {
                let mut progress = SchedulingProgress::default();
                assert_eq!(progress.update_snapshot(&sandbox), (None, false));
                assert_eq!(progress.skip_event(&failure, plain), skip);
            }
        }
    }

    #[test]
    fn scheduling_snapshots_prevent_replay_from_restoring_a_cleared_wait() {
        let wait = pending_sandbox("Insufficient memory");
        let mut cleared = wait.clone();
        cleared.status.as_mut().unwrap().conditions.clear();
        let mut bound = wait.clone();
        bound.status.as_mut().unwrap().conditions[0] = SandboxCondition {
            r#type: CONDITION_POD_SCHEDULED.into(),
            status: "True".into(),
            ..Default::default()
        };
        let failure = platform_event("FailedScheduling", "Insufficient memory");
        for plain in [false, true] {
            // An empty first snapshot is inconclusive. A verified binding is not.
            let mut unknown = SchedulingProgress::default();
            assert_eq!(unknown.update_snapshot(&cleared), (None, false));
            assert!(!unknown.skip_event(&failure, plain));

            let mut progress = SchedulingProgress::default();
            assert_eq!(progress.update_snapshot(&bound), (None, false));
            assert!(progress.skip_event(&failure, plain));

            let mut progress = SchedulingProgress::default();
            let notice = Some("Insufficient memory");
            assert_eq!(progress.update_snapshot(&wait), (notice, true));
            assert_eq!(progress.update_snapshot(&wait), (notice, false));
            assert_eq!(progress.update_snapshot(&cleared), (None, true));
            assert!(progress.skip_event(&failure, plain));
            let supervisor = pending_sandbox("Insufficient cpu");
            assert_eq!(
                progress.update_snapshot(&supervisor),
                (Some("Insufficient cpu"), true)
            );
        }
    }

    #[test]
    fn scheduling_ignores_replayed_failure_while_waiting_for_supervisor_session() {
        let mut backend_ready = pending_sandbox("");
        backend_ready.status.as_mut().unwrap().conditions[0] = SandboxCondition {
            r#type: "Ready".into(),
            status: "False".into(),
            reason: "SupervisorNotConnected".into(),
            message: "Backend ready; waiting for supervisor session".into(),
            ..Default::default()
        };
        let failure = platform_event("FailedScheduling", "Insufficient memory");
        for plain in [false, true] {
            let mut progress = SchedulingProgress::default();
            assert_eq!(progress.update_snapshot(&backend_ready), (None, false));
            assert!(progress.skip_event(&failure, plain));
            let wait = pending_sandbox("Insufficient cpu");
            assert_eq!(
                progress.update_snapshot(&wait),
                (Some("Insufficient cpu"), true)
            );
        }
    }

    #[test]
    fn scheduling_ignores_autoscaler_replays_before_and_after_binding() {
        let mut bound = pending_sandbox("");
        bound.status.as_mut().unwrap().conditions[0].status = "True".into();
        for plain in [false, true] {
            for reason in [
                "NotTriggerScaleUp",
                "TriggeredScaleUp",
                "FailedToScaleUp",
                "Nominated",
            ] {
                let mut progress = SchedulingProgress::default();
                let mut notice = PlatformEvent {
                    source: "kubernetes".into(),
                    reason: reason.into(),
                    message: openshell_core::driver_utils::WAITING_FOR_CAPACITY_MESSAGE.into(),
                    ..Default::default()
                };
                assert!(progress.skip_event(&notice, plain));
                let failure = platform_event("FailedScheduling", "Insufficient cpu");
                assert!(!progress.skip_event(&failure, plain));
                assert_eq!(progress.update_snapshot(&bound), (None, true));
                assert!(progress.skip_event(&notice, plain));
                assert!(progress.skip_event(&failure, plain));
                notice.source = "custom".into();
                assert!(!progress.skip_event(&notice, plain));
            }
        }
    }

    #[test]
    fn replayed_scheduling_failure_cannot_undo_workload_binding() {
        for plain in [false, true] {
            for reason in ["Scheduled", "Pulling", "Pulled"] {
                let mut progress = SchedulingProgress::default();
                let failure = platform_event("FailedScheduling", "insufficient memory");
                assert!(!progress.skip_event(&failure, plain));
                assert_eq!(progress.skip_event(&failure, plain), plain);
                assert!(!progress.skip_event(&platform_event(reason, ""), plain));
                assert!(progress.skip_event(&failure, plain));
                assert!(progress.update_notice(Some("Insufficient cpu")));
            }
        }
    }

    #[test]
    fn custom_driver_scheduling_waits_require_an_explicit_step() {
        let mut event = platform_event("FailedScheduling", "waiting for host lock");
        event.source = "custom".into();
        assert!(!is_provisioning_progress_event(&event));
        openshell_core::progress::mark_progress_active(
            &mut event.metadata,
            PROGRESS_STEP_PULLING_IMAGE,
        );
        assert!(is_provisioning_progress_event(&event));
        let mut progress = SchedulingProgress::default();
        assert!(!progress.skip_event(&event, true));
        assert!(!progress.skip_event(&event, true));
    }

    #[test]
    fn waiting_to_schedule_events_do_not_extend_provisioning_idle_timeout() {
        let mut failure = platform_event(
            "FailedScheduling",
            "Waiting for cluster capacity or a compatible node",
        );
        assert!(!is_provisioning_progress_event(&failure));
        failure.metadata.clear();
        failure.message.clear();
        assert!(!is_provisioning_progress_event(&failure));
        assert!(is_provisioning_progress_event(&platform_event(
            "Pulling", ""
        )));
    }

    #[test]
    fn unscheduled_condition_summary_only_applies_to_provisioning_sandboxes() {
        let mut sandbox = pending_sandbox("0/3 nodes are available:\n3 Insufficient memory.");
        assert_eq!(
            unscheduled_condition_summary(&sandbox).as_deref(),
            Some("Unschedulable: 0/3 nodes are available: 3 Insufficient memory.")
        );

        sandbox.status.as_mut().unwrap().phase = SandboxPhase::Ready as i32;
        assert!(unscheduled_condition_summary(&sandbox).is_none());

        sandbox.status.as_mut().unwrap().phase = SandboxPhase::Provisioning as i32;
        sandbox.status.as_mut().unwrap().conditions[0].status = "True".to_string();
        assert!(unscheduled_condition_summary(&sandbox).is_none());
    }

    // helper for building input
    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// Stands in for the catalog a connected gateway would publish.
    fn catalog() -> &'static [openshell_providers::ProviderTypeProfile] {
        static CATALOG: std::sync::OnceLock<Vec<openshell_providers::ProviderTypeProfile>> =
            std::sync::OnceLock::new();
        CATALOG
            .get_or_init(openshell_providers::example_profiles::load_all)
            .as_slice()
    }

    #[test]
    fn suffix_match_no_profile() {
        let env = env(&[("FOO_TOKEN", "x")]);
        let prof = credential_env_matches(&env, catalog());
        assert_eq!(prof.len(), 1_usize);
        assert_eq!(&prof[0].0, "FOO_TOKEN");
        assert!(prof[0].1.is_empty());
    }

    #[test]
    fn exact_profile_match() {
        let env = env(&[("GITHUB_TOKEN", "x")]);

        let prof = credential_env_matches(&env, catalog());
        assert_eq!(prof.len(), 1_usize);
        assert_eq!(prof[0].0, "GITHUB_TOKEN");

        let sug = &prof[0].1;
        assert_eq!(sug.len(), 3_usize);

        assert_eq!(sug[0].provider_type, "copilot");
        assert_eq!(sug[0].credential, "api_token");

        assert_eq!(sug[1].provider_type, "github");
        assert_eq!(sug[1].credential, "api_token");
        assert_eq!(sug[2].provider_type, "github-app");
        assert_eq!(sug[2].credential, "api_token");
    }

    #[test]
    fn case_insensitive() {
        let env = env(&[("gh_token", "x")]);

        let prof = credential_env_matches(&env, catalog());
        assert_eq!(prof.len(), 1_usize);
        assert_eq!(prof[0].0, "gh_token");

        let sug = &prof[0].1;
        assert_eq!(sug.len(), 3_usize);

        assert_eq!(sug[0].provider_type, "copilot");
        assert_eq!(sug[0].credential, "api_token");

        assert_eq!(sug[1].provider_type, "github");
        assert_eq!(sug[1].credential, "api_token");
        assert_eq!(sug[2].provider_type, "github-app");
        assert_eq!(sug[2].credential, "api_token");
    }

    #[test]
    fn credential_warning_distinguishes_existing_github_tokens_from_app_refresh() {
        for key in ["GITHUB_TOKEN", "GH_TOKEN", "gh_token"] {
            let warnings = credential_env_warnings(&env(&[(key, "secretVALUE42")]), catalog());
            let warning = &warnings[0];
            assert!(warning.contains(&format!(
                "openshell provider create --name my-github --type github --credential {key}"
            )));
            assert!(warning.contains("GitHub (existing token or credential)"));
            assert!(
                warning.contains("GitHub App (github-app-installation, gateway-managed refresh)")
            );
            assert!(warning.contains(
                "openshell provider create --name my-github-app --type github-app --runtime-credentials"
            ));
            assert!(warning.contains(&format!(
                "openshell provider refresh configure my-github-app --credential-key {} --strategy github-app-installation",
                key.to_ascii_uppercase()
            )));
            assert!(
                warning.contains(
                    "client_id, installation_id, private_key, repository_ids, permissions"
                )
            );
            assert!(warning.contains("--secret-material-env"));
            assert!(warning.contains(DOCS_PROVIDERS_URL));
            assert!(!warning.contains("--type github-app --credential"));
            assert!(!warning.contains("secretVALUE42"));
        }
    }

    #[test]
    fn credential_warning_uses_profile_capabilities_not_its_name() {
        let mut profile = catalog()
            .iter()
            .find(|p| p.id == "github-app")
            .unwrap()
            .clone();
        profile.id = "enterprise-repos".to_owned();
        let env = env(&[("GITHUB_TOKEN", "secretVALUE42")]);
        let warning = credential_env_warnings(&env, &[profile.clone()]).join("\n");
        assert!(warning.contains("--type enterprise-repos --runtime-credentials"));
        assert!(warning.contains("--strategy github-app-installation"));

        // A refresh declaration alone does not imply gateway minting.
        for strategy in [
            openshell_core::proto::ProviderCredentialRefreshStrategy::Static,
            openshell_core::proto::ProviderCredentialRefreshStrategy::External,
        ] {
            profile.credentials[0].refresh.as_mut().unwrap().strategy = strategy;
            let warning = credential_env_warnings(&env, &[profile.clone()]).join("\n");
            assert!(warning.contains("--type enterprise-repos --credential GITHUB_TOKEN"));
            assert!(!warning.contains("--runtime-credentials"));
            assert!(!warning.contains("refresh configure"));
        }
    }

    #[test]
    fn credential_warning_does_not_offer_invalid_runtime_creation_for_mixed_profile() {
        let mut profile = catalog()
            .iter()
            .find(|p| p.id == "github-app")
            .unwrap()
            .clone();
        let mut static_credential = profile.credentials[0].clone();
        static_credential.name = "other_secret".to_owned();
        static_credential.env_vars = vec!["OTHER_SECRET".to_owned()];
        static_credential.refresh = None;
        profile.credentials.push(static_credential);
        // A known alias must still warn even without a credential keyword.
        profile.credentials[0].env_vars = vec!["CUSTOM_AUTH".to_owned()];
        let warning = credential_env_warnings(&env(&[("CUSTOM_AUTH", "x")]), &[profile]).join("\n");
        assert!(warning.contains("CUSTOM_AUTH looks like a credential"));
        assert!(warning.contains("use a provider instead of --env"));
        assert!(!warning.contains("provider create"));
    }

    #[test]
    fn credential_warning_without_catalog_is_generic_and_does_not_leak_values() {
        let warnings = credential_env_warnings(&env(&[("APP_SECRET", "secretVALUE42")]), &[]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("APP_SECRET looks like a credential"));
        assert!(warnings[0].contains("use a provider instead of --env"));
        assert!(!warnings[0].contains("provider create"));
        assert!(!warnings[0].contains("secretVALUE42"));
        assert!(credential_env_warnings(&env(&[("PATH", "/usr/bin")]), &[]).is_empty());
    }

    #[test]
    fn non_credential_skipped() {
        let env = env(&[("PATH", "x"), ("HOME", "y")]);

        let prof = credential_env_matches(&env, catalog());
        assert!(prof.is_empty());
    }

    #[test]
    fn no_value_leak() {
        let env = env(&[("APP_SECRET", "secretVALUE42")]);

        let prof = credential_env_matches(&env, catalog());
        assert_eq!(prof.len(), 1_usize);

        let dumped = format!("{prof:?}");
        assert!(!dumped.contains("secretVALUE42"), "value leaked: {dumped}");
    }

    #[test]
    fn deterministic_order() {
        let env = env(&[
            ("ZED_TOKEN", "a"),
            ("ABC_SECRET", "b"),
            ("MID_PASSWORD", "c"),
        ]);

        let prof = credential_env_matches(&env, catalog());
        let keys: Vec<&str> = prof.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["ABC_SECRET", "MID_PASSWORD", "ZED_TOKEN"]);
    }

    #[test]
    fn nonsecrets() {
        let env = env(&[
            ("TOKENIZERS_PARALLELISM", "x"),
            ("PASSWORDLESS_LOGIN", "y"),
            ("SECRETARY_EMAIL", "z"),
        ]);

        let prof = credential_env_matches(&env, catalog());
        assert!(prof.is_empty());
    }

    #[test]
    fn segment_matches() {
        let env = env(&[
            ("DB_TOKEN", "a"),
            ("MY_ACCESS_KEY", "b"),
            ("PRIMARY_KEY", "c"),
        ]);

        let prof = credential_env_matches(&env, catalog());
        assert_eq!(prof.len(), 2_usize);

        let keys = prof.iter().map(|(k, _)| k.as_str()).collect::<Vec<&str>>();
        assert!(keys.contains(&"DB_TOKEN"));
        assert!(keys.contains(&"MY_ACCESS_KEY"));
        assert!(!keys.contains(&"PRIMARY_KEY"));
    }
}
