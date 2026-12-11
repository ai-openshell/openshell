// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Curated public types for the high-level SDK surface.
//!
//! These types intentionally diverge from the raw protobuf shapes so future
//! language bindings (TypeScript via napi, Python via `PyO3`) can render them
//! idiomatically. In particular, enum-valued fields use Rust enums that map
//! to string literals in TypeScript rather than numeric proto enums; nested
//! `Option<...>` chains from proto are flattened where one of the wrappers
//! is structurally meaningless.
//!
//! The raw proto clients are still accessible via [`crate::raw`] as an
//! escape hatch for callers who need fields not exposed here.

use openshell_core::proto;
use std::collections::HashMap;
use std::time::Duration;

/// Missing targets are errors unless explicitly allowed.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeleteOptions {
    pub allow_missing: bool,
}

/// Options for resuming a suspended sandbox.
#[derive(Clone, Copy, Debug, Default)]
pub struct ResumeOptions {
    /// Boot the workload cleanly when the retained memory state cannot be
    /// restored. When false, resume fails instead.
    pub restart_if_restore_fails: bool,
}

/// Options for the retrying sandbox create entry points.
///
/// The retrying creates wait out a gateway mutation-lock timeout and an
/// `AlreadyExists` holder that is still being deleted. They are opt-in:
/// library callers own their retry policy, so the plain create methods never
/// retry.
#[derive(Clone, Copy, Debug)]
pub struct CreateRetryOptions {
    /// Wall-clock budget covering retry delays and `AlreadyExists` cleanup
    /// waits. The first attempt always runs, even with a zero budget.
    pub budget: Duration,
}

impl Default for CreateRetryOptions {
    fn default() -> Self {
        Self {
            budget: Duration::from_mins(1),
        }
    }
}

/// A deletion acknowledgement is not necessarily completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DeletionOutcome {
    Unspecified,
    Completed,
    Accepted,
    AlreadyAbsent,
    Unknown(i32),
}

impl From<i32> for DeletionOutcome {
    fn from(value: i32) -> Self {
        match proto::DeletionOutcome::try_from(value) {
            Ok(proto::DeletionOutcome::Unspecified) => Self::Unspecified,
            Ok(proto::DeletionOutcome::Completed) => Self::Completed,
            Ok(proto::DeletionOutcome::Accepted) => Self::Accepted,
            Ok(proto::DeletionOutcome::AlreadyAbsent) => Self::AlreadyAbsent,
            Err(_) => Self::Unknown(value),
        }
    }
}

#[test]
fn deletion_outcomes_preserve_unknown_values() {
    assert_eq!(DeletionOutcome::from(0), DeletionOutcome::Unspecified);
    assert_eq!(DeletionOutcome::from(1), DeletionOutcome::Completed);
    assert_eq!(DeletionOutcome::from(2), DeletionOutcome::Accepted);
    assert_eq!(DeletionOutcome::from(3), DeletionOutcome::AlreadyAbsent);
    assert_eq!(DeletionOutcome::from(99), DeletionOutcome::Unknown(99));
}

#[test]
fn create_retry_defaults_to_a_one_minute_budget() {
    assert_eq!(CreateRetryOptions::default().budget, Duration::from_mins(1));
}

/// Result for the original target, never a same-name replacement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeletionResult {
    pub outcome: DeletionOutcome,
    /// Present for sandbox deletions that found a target.
    pub sandbox_id: Option<String>,
}

/// Gateway health snapshot.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Health {
    pub status: ServiceStatus,
    pub version: String,
}

/// Coarse gateway service status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ServiceStatus {
    Unspecified,
    Healthy,
    Degraded,
    Unhealthy,
}

/// One item from a reusable sandbox stream.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum WatchEvent {
    /// A server/supervisor log line. Carries an opaque resume cursor.
    Log { line: LogLine, cursor: String },
    /// A platform event. Carries an opaque resume cursor.
    Event {
        event: PlatformEvent,
        cursor: String,
    },
    /// Recoverable loss — the stream continues. No cursor (empty).
    Warning { message: String },
}

/// Options for [`crate::client::OpenShellClient::watch_logs`].
#[derive(Debug, Clone, Default)]
pub struct WatchOptions {
    pub follow_logs: bool,
    pub follow_events: bool,
    pub log_sources: Vec<String>,
    pub log_min_level: Option<String>,
    /// Opaque cursor to resume after. Empty starts from the tail.
    ///
    /// Use a cursor taken from a [`WatchEvent`] of a previous watch on the same
    /// sandbox. Do not construct or parse one: the encoding is not part of the
    /// gateway's contract.
    pub resume_after_cursor: String,
    pub log_tail_lines: u32,
    pub event_tail: u32,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LogLine {
    pub sandbox_id: String,
    pub timestamp_ms: i64,
    pub level: String,
    pub target: String,
    pub message: String,
    pub source: String,
    pub fields: HashMap<String, String>,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PlatformEvent {
    pub timestamp_ms: i64,
    pub source: String,
    pub r#type: String,
    pub reason: String,
    pub message: String,
    pub metadata: HashMap<String, String>,
}

impl From<proto::ServiceStatus> for ServiceStatus {
    fn from(value: proto::ServiceStatus) -> Self {
        match value {
            proto::ServiceStatus::Healthy => Self::Healthy,
            proto::ServiceStatus::Degraded => Self::Degraded,
            proto::ServiceStatus::Unhealthy => Self::Unhealthy,
            proto::ServiceStatus::Unspecified => Self::Unspecified,
        }
    }
}

impl From<proto::SandboxLogLine> for LogLine {
    fn from(value: proto::SandboxLogLine) -> Self {
        // The wire contract treats an empty source as "gateway" for backward
        // compatibility with pre-`source` producers. Normalize here so callers
        // never have to special-case the empty string.
        let source = if value.source.is_empty() {
            "gateway".to_string()
        } else {
            value.source
        };
        Self {
            sandbox_id: value.sandbox_id,
            // The wire contract carries `google.protobuf.Timestamp`; these
            // curated types stay dependency-light and expose milliseconds, the
            // same reduction the CLI applies at its own presentation edge. An
            // absent or unrepresentable timestamp reads as 0, which is what
            // this field meant before the wire types gained presence.
            timestamp_ms: value
                .event_time
                .as_ref()
                .and_then(|time| openshell_core::time::timestamp_to_millis(time).ok())
                .unwrap_or(0),
            level: value.level,
            target: value.target,
            message: value.message,
            source,
            fields: value.fields,
        }
    }
}

impl From<proto::PlatformEvent> for PlatformEvent {
    fn from(value: proto::PlatformEvent) -> Self {
        Self {
            timestamp_ms: value
                .event_time
                .as_ref()
                .and_then(|time| openshell_core::time::timestamp_to_millis(time).ok())
                .unwrap_or(0),
            source: value.source,
            r#type: value.r#type,
            reason: value.reason,
            message: value.message,
            metadata: value.metadata,
        }
    }
}

impl From<i32> for ServiceStatus {
    fn from(value: i32) -> Self {
        proto::ServiceStatus::try_from(value).map_or(Self::Unspecified, Self::from)
    }
}

/// High-level sandbox lifecycle phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SandboxPhase {
    Unspecified,
    Provisioning,
    Ready,
    Error,
    Deleting,
    Unknown,
    Stopping,
    Stopped,
    Starting,
    Completed,
    Suspending,
    Suspended,
}

impl From<proto::SandboxPhase> for SandboxPhase {
    fn from(value: proto::SandboxPhase) -> Self {
        match value {
            proto::SandboxPhase::Unspecified => Self::Unspecified,
            proto::SandboxPhase::Provisioning => Self::Provisioning,
            proto::SandboxPhase::Ready => Self::Ready,
            proto::SandboxPhase::Error => Self::Error,
            proto::SandboxPhase::Deleting => Self::Deleting,
            proto::SandboxPhase::Unknown => Self::Unknown,
            proto::SandboxPhase::Stopping => Self::Stopping,
            proto::SandboxPhase::Stopped => Self::Stopped,
            proto::SandboxPhase::Starting => Self::Starting,
            proto::SandboxPhase::Completed => Self::Completed,
            proto::SandboxPhase::Suspending => Self::Suspending,
            proto::SandboxPhase::Suspended => Self::Suspended,
        }
    }
}

impl From<i32> for SandboxPhase {
    fn from(value: i32) -> Self {
        proto::SandboxPhase::try_from(value).map_or(Self::Unspecified, Self::from)
    }
}

/// Gateway policy for replacing the canonical main process after it exits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SandboxRestartPolicy {
    #[default]
    Never,
    OnFailure,
    Always,
}

impl From<SandboxRestartPolicy> for proto::SandboxRestartPolicy {
    fn from(value: SandboxRestartPolicy) -> Self {
        match value {
            SandboxRestartPolicy::Never => Self::Never,
            SandboxRestartPolicy::OnFailure => Self::OnFailure,
            SandboxRestartPolicy::Always => Self::Always,
        }
    }
}

/// Caller intent for a new sandbox.
///
/// Only the most commonly used fields are exposed. Callers that need the
/// full proto surface (volume claim templates, runtime classes, struct
/// resources, etc.) should drop down to [`crate::raw`].
#[derive(Clone, Debug, Default)]
pub struct SandboxSpec {
    /// Optional user-supplied sandbox name. When empty the server generates one.
    pub name: Option<String>,
    /// Container image reference (e.g. `registry.example.com/agents/python:latest`).
    pub image: Option<String>,
    /// Labels attached to the sandbox.
    pub labels: HashMap<String, String>,
    /// Environment variables injected into the sandbox runtime.
    pub environment: HashMap<String, String>,
    /// Provider names to attach.
    pub providers: Vec<String>,
    /// Request a GPU. Driver-specific device selection is configured via
    /// driver config on the raw proto surface (see [`crate::raw`]).
    pub gpu: bool,
    /// Exact canonical command. Empty selects the gateway's scratch login shell.
    pub command: Vec<String>,
    /// Allocate a retained pseudo-terminal for the canonical command.
    pub tty: bool,
    /// Loopback HTTP services to expose when the sandbox is created.
    pub service_exposures: Vec<ServiceExposure>,
    /// Restart behavior after the canonical main process exits.
    pub restart_policy: SandboxRestartPolicy,
}

/// A loopback HTTP service to expose during sandbox creation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceExposure {
    /// Service name. Empty selects the sandbox's unnamed endpoint.
    pub service: String,
    /// Loopback TCP port inside the sandbox.
    pub target_port: u16,
    /// Whether the gateway strips or forwards an application bearer credential.
    pub authorization_mode: ServiceAuthorizationMode,
}

/// Handling for an incoming application `Authorization` header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServiceAuthorizationMode {
    /// Remove the header before proxying to the sandbox service.
    #[default]
    Strip,
    /// Forward one syntactically valid bearer credential unchanged.
    BearerPassthrough,
}

impl From<ServiceAuthorizationMode> for proto::ServiceAuthorizationMode {
    fn from(value: ServiceAuthorizationMode) -> Self {
        match value {
            ServiceAuthorizationMode::Strip => Self::Strip,
            ServiceAuthorizationMode::BearerPassthrough => Self::BearerPassthrough,
        }
    }
}

/// Caller intent for creating a sandbox from a named workload template.
#[derive(Clone, Debug, Default)]
pub struct SandboxTemplateCreateSpec {
    /// Optional user-supplied sandbox name. When empty the server generates one.
    pub name: Option<String>,
    /// Workspace-scoped template name to resolve at creation time.
    pub template_name: String,
    /// Labels attached to the sandbox.
    pub labels: HashMap<String, String>,
    /// Provider names to attach.
    pub providers: Vec<String>,
    /// Exact canonical command. Empty selects the gateway's scratch login shell.
    pub command: Vec<String>,
    /// Allocate a retained pseudo-terminal for the canonical command.
    pub tty: bool,
    /// Loopback HTTP services to expose when the sandbox is created.
    pub service_exposures: Vec<ServiceExposure>,
    /// Create-time sandbox policy. The named workload template supplies runtime
    /// workload fields; policy remains part of the sandbox's governance spec.
    pub policy: Option<proto::SandboxPolicy>,
}

/// Reusable sandbox workload template resource.
///
/// This is a raw proto alias because template specs intentionally expose the
/// full portable workload shape plus driver-owned config.
pub type SandboxWorkloadTemplate = proto::SandboxWorkloadTemplate;

/// Desired reusable workload shape for a [`SandboxWorkloadTemplate`].
pub type SandboxWorkloadTemplateSpec = proto::SandboxWorkloadTemplateSpec;

/// Portable sandbox workload configuration for template-backed sandboxes.
pub type SandboxWorkloadConfig = proto::SandboxWorkloadConfig;

/// Portable resource requirements for template-backed sandboxes.
pub type SandboxResources = proto::SandboxResources;

/// Desired service level for sandboxes created from a template.
pub type SandboxServiceLevel = proto::SandboxServiceLevel;

/// Startup service-level settings for template-backed sandboxes.
pub type SandboxStartup = proto::SandboxStartup;

/// Options for listing reusable sandbox templates.
#[derive(Clone, Debug, Default)]
pub struct SandboxTemplateListOptions {
    /// Maximum templates requested per page. `0` uses the server default.
    pub page_size: i32,
    /// Opaque token from a previous page. Empty starts at the beginning.
    pub page_token: String,
    /// Optional label selector in `key=value,key2=value2` form.
    pub label_selector: String,
}

/// Reference to a sandbox owned by the gateway.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SandboxRef {
    pub id: String,
    pub name: String,
    pub workspace: String,
    pub phase: SandboxPhase,
    pub labels: HashMap<String, String>,
    pub resource_version: u64,
    pub exit_code: Option<i32>,
    /// Latest user-facing conditions reported by the gateway or its compute driver.
    pub conditions: Vec<SandboxCondition>,
    /// Provisioning attempt details, when reported by the gateway.
    pub provisioning: Option<SandboxProvisioning>,
    /// Public OpenSSH SHA256 host identity; absent on older gateways.
    pub host_key_fingerprint: Option<String>,
    pub created_from_workload_template: Option<SandboxWorkloadTemplateProvenance>,
    /// Service URLs returned by sandbox creation, keyed by service name. The
    /// empty key identifies the unnamed service. Non-create reads leave this empty.
    pub service_urls: HashMap<String, String>,
    /// Configured application origins; these do not establish installation readiness.
    pub application_service_urls: HashMap<String, String>,
    /// Gateway-routed alternatives.
    pub gateway_service_urls: HashMap<String, String>,
    pub restart_count: u32,
    pub next_restart_at_ms: Option<i64>,
    pub main_process_started_at_ms: Option<i64>,
}

/// A user-facing readiness or lifecycle observation.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SandboxCondition {
    /// Condition class, as reported by the gateway or platform.
    pub kind: String,
    /// Reported state, such as `True`, `False`, or `Unknown`.
    pub status: String,
    /// Short machine-readable reason, when supplied.
    pub reason: String,
    /// Human-readable context, when supplied.
    pub message: String,
    /// Unix time in milliseconds of the last transition, when reported.
    pub transition_at_ms: Option<i64>,
}

impl From<proto::SandboxCondition> for SandboxCondition {
    fn from(condition: proto::SandboxCondition) -> Self {
        Self {
            kind: condition.r#type,
            status: condition.status,
            reason: condition.reason,
            message: condition.message,
            transition_at_ms: condition
                .transition_time
                .as_ref()
                .and_then(|time| openshell_core::time::timestamp_to_millis(time).ok()),
        }
    }
}

/// Gateway-reported timing and outcome for the current provisioning attempt.
///
/// Timestamps are Unix milliseconds. A missing value means the gateway has
/// not reported that milestone.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SandboxProvisioning {
    pub attempt_id: String,
    /// Absolute deadline for initial image preparation and supervisor startup.
    pub preparation_deadline_ms: Option<i64>,
    /// First authenticated supervisor configuration report for this attempt.
    pub admission_started_at_ms: Option<i64>,
    /// Current preparation or admission-repair deadline.
    pub deadline_ms: Option<i64>,
    /// Time the gateway declared the attempt timed out.
    pub timed_out_at_ms: Option<i64>,
    /// Time the gateway finished reclaiming the failed attempt's compute.
    pub cleanup_completed_at_ms: Option<i64>,
    /// Safe gateway-authored cleanup diagnostic, when available.
    pub cleanup_error: Option<String>,
}

impl From<proto::SandboxProvisioning> for SandboxProvisioning {
    fn from(provisioning: proto::SandboxProvisioning) -> Self {
        let millis = |time: Option<_>| {
            time.as_ref()
                .and_then(|time| openshell_core::time::timestamp_to_millis(time).ok())
        };
        Self {
            attempt_id: provisioning.attempt_id,
            preparation_deadline_ms: millis(provisioning.preparation_deadline),
            admission_started_at_ms: millis(provisioning.admission_start_time),
            deadline_ms: millis(provisioning.deadline),
            timed_out_at_ms: millis(provisioning.timeout_time),
            cleanup_completed_at_ms: millis(provisioning.cleanup_completed_time),
            cleanup_error: (!provisioning.cleanup_error.is_empty())
                .then_some(provisioning.cleanup_error),
        }
    }
}

/// Reusable workload template revision used to create a sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SandboxWorkloadTemplateProvenance {
    pub name: String,
    pub resource_version: String,
}

impl SandboxRef {
    pub(crate) fn from_proto(sandbox: proto::Sandbox) -> Self {
        let phase = sandbox.phase().into();
        let created_from_workload_template =
            sandbox
                .created_from_workload_template
                .map(|p| SandboxWorkloadTemplateProvenance {
                    name: p.name,
                    resource_version: p.resource_version,
                });
        let status = sandbox.status.unwrap_or_default();
        let meta = sandbox.metadata.unwrap_or_default();
        Self {
            id: meta.id,
            name: meta.name,
            workspace: meta.workspace,
            phase,
            labels: meta.labels,
            resource_version: meta.resource_version,
            exit_code: status.exit_code,
            conditions: status.conditions.into_iter().map(Into::into).collect(),
            provisioning: status.provisioning.map(Into::into),
            host_key_fingerprint: (!sandbox.host_key_fingerprint.is_empty())
                .then_some(sandbox.host_key_fingerprint),
            created_from_workload_template,
            service_urls: HashMap::new(),
            application_service_urls: HashMap::new(),
            gateway_service_urls: HashMap::new(),
            restart_count: status.restart_count,
            next_restart_at_ms: status
                .next_restart_time
                .as_ref()
                .and_then(|time| openshell_core::time::timestamp_to_millis(time).ok()),
            main_process_started_at_ms: status
                .main_process_started_time
                .as_ref()
                .and_then(|time| openshell_core::time::timestamp_to_millis(time).ok()),
        }
    }
}

/// Reference to a workspace on the gateway.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WorkspaceRef {
    pub name: String,
    pub phase: String,
    pub labels: HashMap<String, String>,
}

impl WorkspaceRef {
    pub(crate) fn from_proto(workspace: proto::Workspace) -> Self {
        let meta = workspace.metadata.unwrap_or_default();
        let phase = workspace
            .status
            .and_then(|s| proto::datamodel::v1::WorkspacePhase::try_from(s.phase).ok())
            .map_or("Unknown", |p| match p {
                proto::datamodel::v1::WorkspacePhase::Unspecified => "Unspecified",
                proto::datamodel::v1::WorkspacePhase::Active => "Active",
                proto::datamodel::v1::WorkspacePhase::Terminating => "Terminating",
            });
        Self {
            name: meta.name,
            phase: phase.to_string(),
            labels: meta.labels,
        }
    }
}

/// Options for listing sandboxes.
#[derive(Clone, Debug, Default)]
pub struct ListOptions {
    /// Maximum resources requested per page. `0` uses the server default.
    pub page_size: i32,
    /// Opaque token from a previous page. Empty starts at the beginning.
    pub page_token: String,
    /// Optional Kubernetes-style label selector (e.g. `env=prod,team=core`).
    pub label_selector: Option<String>,
}

/// Options for [`crate::client::OpenShellClient::exec`].
#[derive(Clone, Debug, Default)]
pub struct ExecOptions {
    /// Working directory inside the sandbox.
    pub workdir: Option<String>,
    /// Environment overrides for the exec.
    pub environment: HashMap<String, String>,
    /// Optional command timeout. `None` lets the gateway choose.
    pub timeout: Option<Duration>,
    /// Optional stdin payload.
    pub stdin: Option<Vec<u8>>,
    /// Skip sourcing shell login/profile startup files before the command.
    /// Default (`false`) preserves login-shell behavior.
    pub no_login_shell: bool,
}

/// Result of a non-streaming exec call.
///
/// `stdout` and `stderr` are buffered to the end of the command. Use the
/// raw streaming RPC ([`crate::raw`]) for long-running output.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
