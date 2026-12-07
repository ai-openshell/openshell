<!-- SPDX-License-Identifier: Apache-2.0 -->

# Plan: Move Sandbox Logging to the Supervisor (Data Plane)

Dec 4, 2026 · @Drew Newberry

Local implementation plan for [Move Sandbox Logging to the Supervisor (Data Plane), #5948](https://github.com/ai-openshell/openshell/issues/5948). This supplied plan replaces the earlier locally drafted plan. It is an unnumbered planning note, not an accepted RFC.

Branch: `feat/5948-supervisor-log-storage/TaylorMutch`, based on [PR #6183](https://github.com/ai-openshell/openshell/pull/6183) at `2c7309a08f59463434bf170a405fbecdd6eda09b`. The pre-rebase implementation is retained in recovery stash `60f1c4e50c6cc090615167a2131bf6210751fec6`.

## Local implementation status

The local cutover is implemented across supervisor capture/storage, reverse-relay log reads, gateway history/watch proxying, gateway record forwarding, and CLI/TUI consumers. Supervisor stores use bounded recent memory, rotated NDJSON files, persisted cursor recovery, and a common log/event sequence. Dedicated and shared instances use the same directory setting. Native OCSF data is retained in the history envelope alongside interactive shorthand.

Gateway per-sandbox log/event history, broadcast channels, the cursor allocator and its sweeper, and PushSandboxLogs are removed. Gateway-originated records use bounded best-effort forwarding to the supervisor. There is no compatibility ingestion path or rollout flag. Log-only requests without an owner fail explicitly; provisioning watches continue status observation while logging is unavailable. Pre-owner platform events remain available through native platform diagnostics rather than gateway replay. Operator files/collectors provide post-mortem access when no supervisor remains.

Before rebasing, validation passed: 797 core tests, 324 supervisor tests, 153 process-supervisor tests, 97 TUI tests, 77 SDK mock tests, one CLI gRPC integration test, and two rebuilt Docker conformance tests that retrieve supervisor logs. The gateway run passed 2,968 tests with 52 ignored; its public schema inventory was updated for the protocol cutover and passed a focused recheck. Durable-storage fingerprints are unchanged. Affected-package Clippy, Rust formatting, Markdown/Mermaid validation, and lockfile checks passed.

After rebasing onto PR #6183, 3,028 gateway tests passed with 56 ignored; the combined public schema fingerprint passed a focused recheck and durable fingerprints remain unchanged. All 326 supervisor tests and all 153 process-supervisor tests passed. One SSH test stalled in the parallel process-suite run, passed in isolation, and the complete process suite passed serially. Rust formatting, Markdown lint, and lockfile validation/alignment passed. Rebuilt matching gateway, supervisor, and sandbox artifacts passed both Docker logging conformance cases: credential endpoint mismatch and fail-closed middleware denial. Performance harness integration remains deferred.

Performance-suite integration, the sandbox mirror, and object storage are not included in this phase. Coordinate logging metric names, bounded labels, storage/queue/drop measurements, and reader outcomes with [#6211](https://github.com/ai-openshell/openshell/issues/6211).

## Remaining work against the supplied plan

The core phase 1 cutover is implemented. Remaining hardening and later phases are:

- Phase 1 hardening: emit a retention event when rotation removes history; expose operator-configurable sizing/rotation limits; settle persistent-directory provisioning and cleanup on sandbox deletion, including shared-supervisor storage budgets. Add log-specific multi-replica, actual gateway-process restart, and ownership-transition integration coverage. Existing tests cover local storage reopen, service reconstruction, generic peer relays, and the direct log path.
- Phase 2: mirror recent history into the sandbox, distribute and rotate integrity secrets, verify chains during bounded defensive recovery, preserve cursor continuity where possible, and add recovered/verified provenance to storage, APIs, and clients. Decide whether and where to anchor the newest checkpoint to detect tail truncation.
- Phase 3: add the storage backend trait, explicit filesystem/object-storage configuration, segment shipping and retrieval across supervisor ownership changes, destination credentials, retention, and shipping backpressure. Local directory storage and reopening surviving files already work; automatic durable storage integration does not.
- Observability: export supervisor ingestion, queue, drop, storage, retention, and reader metrics under #6211. Gateway forwarding-drop metrics and supervisor in-stream loss warnings exist, but do not provide complete supervisor metrics.
- Performance qualification: bring in the performance harness later and compare gateway scaling against the pinned PR #6183 revision, including supervisor resource costs and log loss.

Pre-supervisor events currently rely on native platform diagnostics. Post-mortem API reads require a live supervisor; otherwise operators need surviving files or external collection. Automatic continuity after loss of a supervisor's storage remains later work. Mixed-version gateway ingestion fallback is intentionally excluded by the direct-cutover decision.

## Summary

The supervisor becomes the source of truth for sandbox logs and events, and the gateway stops buffering either. Logs live on the data plane; the gateway only routes requests to the right supervisor and streams the answer back.

Principles:

- No log state in the gateway. Remove the per-sandbox tail buffers and broadcast channels the gateway holds today.
- Supervisor owns the record. It keeps an in-memory buffer for fast reads and writes every line to disk, where log shippers can pull from it.
- Reads route through the gateway to the supervisor. WatchSandbox and GetSandboxLogs become proxied requests instead of local lookups.
- Handoff is a read-through cache. When a sandbox moves to a new supervisor, the new supervisor pulls the previous buffer from the sandbox.
- Assume the sandbox is compromised. Anything stored inside the sandbox can be altered, so it is never the authoritative copy.
- Full telemetry is the operator's job. Operators who need complete, durable logs run their own shipper or enable our persistent storage option.

## Goals and non-goals

### Goals

- The gateway holds zero log or event buffers and no per-sandbox log cursor state.
- Log and event reads work the same for the CLI, TUI and SDKs, with the gateway as a pass-through.
- Supervisor logs survive a supervisor restart and are readable by an external shipper without gateway involvement.
- A sandbox moving to a new supervisor keeps its recent history on a best-effort basis.
- A compromised sandbox cannot forge, erase or reorder the supervisor's authoritative record.

### Non-goals

- Guaranteed lossless, tamper-proof log retention. That is the job of an operator's own shipper or the persistent storage option.
- A new query language or search index. Reads stay tail, follow and cursor-based resume.
- Changing what gets logged. OCSF event classes and the OCSF versus plain tracing rules stay as they are.

## State before this implementation

The gateway buffers logs and events in memory today, and the supervisor pushes lines to it.

- Push path. The supervisor's LogPushLayer (`crates/openshell-supervisor-process/src/log_push.rs`) batches tracing and OCSF events and streams them to the gateway over the PushSandboxLogs client-streaming RPC. It drops lines when its channel is full.
- Gateway buffers. TracingLogBus (`crates/openshell-server/src/tracing_bus.rs`) keeps a per-sandbox tail of 2000 log lines and a PlatformEventBus tail of 50 events, plus a broadcast channel per sandbox.
- Cursors. A shared per-sandbox sequence allocator stamps events with an epoch and sequence number so WatchSandbox can resume. Resume gaps are judged by what the gateway trimmed.
- Read path. GetSandboxLogs (`crates/openshell-server/src/grpc/policy.rs`) and WatchSandbox (`crates/openshell-server/src/grpc/sandbox.rs`) read from those buses. Platform events also come from the compute drivers, which publish into the gateway's bus.
- Routing primitive. The supervisor already holds a persistent ConnectSupervisor stream to the gateway and opens RelayStream calls for byte relays, so there is a channel to route requests down.

Consequences: log history is lost when the gateway restarts, every gateway replica needs the same sandbox's logs to answer a read, and log volume scales with sandbox count on the control plane.

## Threat model

We assume the workload inside the sandbox can be fully compromised, including everything stored in sandbox memory or on its filesystem. Any log data that has been inside the sandbox is therefore untrusted when it comes back out.

| Component | Trust for log integrity | Notes |
| --- | --- | --- |
| Supervisor | Trusted | Writes the authoritative record, on disk and in memory, outside the workload's reach. |
| Gateway | Trusted, but stateless for logs | Routes requests and enforces auth. Holds no log data. |
| Sandbox buffer | Untrusted | A convenience copy for handoff. The workload can read, edit, truncate or fill it. |
| Log shipper and storage | Operator-controlled | Trusted as far as the operator trusts their own pipeline. |

What this implies:

- The sandbox copy is never authoritative. While a supervisor is alive, reads come from its own buffer and disk, never from the sandbox.
- Recovered entries are labeled. Lines a new supervisor pulls from the sandbox are marked as recovered and unverified in every API response and in shipped output.
- The supervisor parses recovered data defensively. It enforces size and count limits, rejects malformed entries, and strips or escapes control characters so a forged line cannot attack a terminal or a downstream parser.
- Tampering must be detectable where possible. Each supervisor-written line carries a sequence number and a chain value keyed with a secret the workload never sees. Detection covers edits, reordering and mid-stream deletion. Truncating the newest entries cannot be detected by this alone; see open questions.
- Log content is data, not instructions. A compromised workload can emit log text that looks like an OCSF event. Consumers must not treat sandbox-influenced fields as trusted.

## Proposed architecture

The supervisor writes each log line and event to its memory buffers and to disk, and serves reads from them. The gateway authorizes a client request, forwards it to that sandbox's supervisor over the existing ConnectSupervisor stream, and relays the answer. The sandbox holds only a mirror copy for handoff, and shippers read the disk files directly.

```mermaid
flowchart TB
    User["CLI, TUI, SDK"] <-->|"Authorized reads and opaque cursors"| Gateway["Gateway: route and proxy"]
    Gateway <-->|"ConnectSupervisor request and response relay"| Read
    subgraph Supervisor["Owning supervisor: trusted log owner"]
        Records["Log lines and platform events"] --> Memory["Recent memory buffer"]
        Records --> Disk["Per-sandbox NDJSON files"]
        Memory --> Read["History, follow and resume"]
        Disk --> Read
        Memory --> Mirror["Sequence and keyed integrity chain"]
    end
    Mirror --> Cache["Sandbox: untrusted handoff mirror"]
    Cache -.->|"Bounded recovery and chain verification"| Replacement["Replacement supervisor"]
    Disk --> Shipper["Operator-managed shipper"]
    Disk -.->|"Optional segment shipping"| Durable["Persistent storage backend"]
```

## Supervisor handoff

The sandbox behaves as a read-through cache for the supervisor's recent buffer. It lets a replacement supervisor recover history it never saw.

1. Mirror. While running, the supervisor periodically writes its recent tail into a buffer held by the sandbox, as sequence-numbered entries with the chain value described in the threat model.
2. Rebalance. The sandbox is reattached to a new supervisor, for example after a node failure or a reschedule.
3. Establish identity. The new supervisor connects to the gateway and receives the per-sandbox integrity secret over its authenticated session. The workload never has this secret.
4. Pull. The new supervisor reads the sandbox buffer, applies size and count limits, and verifies each entry against the chain.
5. Merge. Verified entries are imported and labeled recovered. Entries that fail verification are dropped and counted, and the supervisor records one event stating how many were rejected and why.
6. Resume. The new supervisor appends its own lines after the recovered tail, writes everything to its own disk, and continues the cursor space so watchers can resume.

The handoff is best-effort. If the sandbox buffer is missing, empty or corrupt, the new supervisor starts with an empty history and logs that fact. Operators who need continuity across a lost supervisor must ship logs off the supervisor, since its local disk may go with it.

## Persistence and shipping

The supervisor writes every log line to disk, and shippers pull from there. We do not build a full telemetry pipeline into OpenShell.

- On-disk format. Newline-delimited JSON, one file set per sandbox, rotated by size and age with a bounded total footprint. The existing OCSF JSONL output is the starting point, extended with the sequence number, chain value and recovered flag.
- Pull model. Operators run a standard shipper (a sidecar or node agent) against the log directory. The supervisor never needs credentials for the destination in this mode.
- Built-in persistent storage. An optional backend where the supervisor ships rotated segments to object or other durable storage. It is off by default and configured per gateway or per sandbox policy. Backends are pluggable behind one narrow trait.
- Retention. Local disk is a bounded window, not an archive. Rotation drops the oldest segments, and the supervisor emits an event when it does.
- Backpressure. Logging never blocks the workload. When disk or shipping falls behind, the supervisor drops with a counter and surfaces the drop count in the stream, as it does for the push channel today.
- Full telemetry. If an operator wants complete history, they run their own shipper or enable the persistent storage option. The in-memory buffer and local disk are not a compliance record.

### Storage configuration requirement from this discussion

Provide explicit support for a local filesystem directory and optional object storage. A persistent directory enables history retention for single-host deployments; object storage enables shipping and retention across supervisor ownership changes. Select storage through configuration and capabilities, not Kubernetes versus non-Kubernetes behavior. Either backend can be used wherever the selected storage is accessible. Exact configuration fields and scope remain to be settled below.

## API and proto changes

Client-facing calls keep their shape. The change is behind the gateway.

| Surface | Change |
| --- | --- |
| GetSandboxLogs, WatchSandbox | Same request and response. The gateway authorizes, finds the sandbox's supervisor session, forwards the request over ConnectSupervisor, and streams results back. |
| ConnectSupervisor messages | New gateway-to-supervisor request and supervisor-to-gateway response messages for log and event reads, including tail, follow and resume. |
| PushSandboxLogs | Remove with the supervisor read-path cutover; do not retain gateway ingestion as a fallback. |
| Cursors | The supervisor issues the epoch and sequence. The gateway passes cursors through opaquely and no longer allocates them. |
| New field on log lines and events | A provenance marker (live or recovered), so clients can tell verified lines from entries pulled out of a sandbox. |
| Errors | A sandbox with no live supervisor session returns UNAVAILABLE with a message naming that state, instead of serving stale buffered data. |

Gateway replicas already track which replica owns a supervisor session (`supervisor_owner.rs`). A read that lands on another replica is forwarded to the owner, so no replica needs a local log copy.

CLI, TUI and the Rust, Go and TypeScript SDKs only need to render the provenance marker and handle the new UNAVAILABLE case. Public protobuf changes follow `proto/README.md`.

## Migration and rollout

Each phase ships on its own and leaves the system working.

### Phase 1: Move log and event buffers down to the supervisor

Both logs and events are held in the supervisor, and the gateway holds neither.

- Add in-memory buffers and on-disk NDJSON files in the supervisor for log lines and for events, with rotation and a supervisor-issued cursor space.
- Add the ConnectSupervisor log and event messages and route GetSandboxLogs and WatchSandbox to the supervisor, including follow and resume.
- Delete the TracingLogBus buffering, the platform event tail and PushSandboxLogs in the same cutover that connects supervisor ingestion and proxied history/follow reads. Do not add a compatibility ingestion path, dual-write mode, or rollout flag.
- Update the gateway configuration docs, the logging docs and the debug-openshell-cluster skill in the same branch.

### Phase 2: Add a sandbox buffer and read-through cache

The supervisor mirrors its recent tail of logs and events into a buffer held by the sandbox. A replacement supervisor pulls it, verifies it against the integrity chain, and labels entries recovered.

### Phase 3: Add persistent storage from the supervisor

Ship rotated segments to NFS, object storage and similar backends behind one narrow trait. Off by default, and the first backend ships once the trait settles.

Phase 1 is a coordinated gateway/supervisor protocol change. Local implementation and tests use matching builds; mixed-version logging compatibility is outside this change. An absent supervisor returns UNAVAILABLE, and an incompatible supervisor reports an explicit unsupported-protocol error rather than falling back to gateway history. Status observation remains independent of log availability. Steps 2 and 3 are independent of each other and both build on step 1.

### Direct-cutover completion checks

- Supervisor tracing and received platform events reach the local store through bounded nonblocking ingestion.
- GetSandboxLogs and WatchSandbox retrieve logs/events from the owning supervisor, including source/level/time filters, history/live handoff, cursor resume, cancellation, and cross-replica routing.
- Gateway-originated correlated records have an explicit supervisor delivery path; pre-supervisor and post-mortem event behavior is resolved before removing the existing event bus.
- No per-sandbox log/event history, broadcast channels, or cursor allocator remain in the gateway. Only bounded transport for active requests and forwarding is permitted.
- No supervisor-to-gateway log push task, reconnect loop, ingestion RPC implementation, or legacy-path tests remain. Remove obsolete protobuf fields/messages according to proto/README.md.
- Local integration tests exercise the direct path, supervisor/gateway restart, unavailable owners, reader lag, and status-only watches before performance-suite integration.

## Open questions

- [ ] Pre-supervisor and driver events. Compute drivers publish platform events (scheduling, image pull) into the gateway today, often before a supervisor exists. With no gateway buffer, do these come from the driver's native source on demand, from sandbox status conditions, or from a small supervisor-adjacent store?
- [ ] Gateway's own correlated logs. follow_logs also streams gateway process logs about a sandbox. Do we drop that, or fetch it from the gateway's normal log output?
- [ ] Post-mortem reads. Logs of a crashed or stopped sandbox are the main debugging case. Where do they live once the supervisor is gone, if the operator has no shipper?
- [ ] Tail truncation. A chain detects edits and deletions in the middle, not removal of the newest entries. Do we anchor a checkpoint somewhere the workload cannot reach, such as the gateway holding only a counter and head hash?
- [ ] Integrity secret. Is a per-sandbox secret delivered over the supervisor session the right mechanism, and how is it rotated across handoffs?
- [ ] Disk location per driver. Where does the supervisor's log directory live for Kubernetes, Docker, Podman, VM and MXC, and who cleans it up on sandbox delete?
- [ ] Sizing defaults. Memory buffer size, on-disk cap and rotation policy per sandbox, and whether operators can tune them.
- [ ] Persistent storage scope. Which backend ships first, and is it configured per gateway, per sandbox, or in policy?
