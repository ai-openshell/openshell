# OpenShell process supervisor

This crate manages workload processes and SSH sessions through the admitted
isolation backend.

## Supervisor-owned log storage development

`log_store::LocalLogStore` implements supervisor-owned local storage for [#5948](https://github.com/ai-openshell/openshell/issues/5948). It stores supervisor log lines and platform events in a common, versioned NDJSON sequence under `<directory>/<sandbox-id>/segment-<sequence>.jsonl`. Native OCSF JSON can accompany a log line. The root must be an operator-owned absolute directory outside the workload boundary.

The store bounds encoded record bytes, disk-read page bytes, segment size/age, retained disk bytes, and segment count. History reads, initial watch tails, cursor replay, and mirror snapshots read the journal. No resident history cache is retained. A reverse journal scan selects tail cursors; bounded forward pages replay records through an atomic subscription and sequence watermark. Foreign or evicted resume positions fail explicitly, and slow subscribers receive broadcast lag errors. Reopening retained storage recovers the sequence and cursor space, repairs an incomplete final line, and rejects malformed complete records. One writer holds an exclusive lock for each sandbox directory. On Unix, newly created directories and files use modes `0700` and `0600`.

The blocking store runs behind `log_store::runtime::LogRuntime`. A bounded capture queue accepts tracing records without waiting for disk; a batching task performs storage work on Tokio's blocking pool. A complete write precedes live publication; `sync()` provides an explicit local file/directory sync boundary on Unix. A surviving backing filesystem is required. An I/O failure stops writes until recovery rather than allowing a partial line to corrupt later records. Encoded-byte budgets do not include total allocator overhead; live channels have a separate bounded slot capacity.

Dedicated and shared supervisors install `log_capture::LogLayer` and serve history/follow operations through a `SupervisorLogRequest` reverse relay. Read results use separate RelayStream HTTP/2 streams. Gateway-origin records arrive as one-way control-stream messages and share the bounded native capture/storage queue; no reverse relay or per-record acknowledgment is needed. Readers are capped per instance, framed responses are bounded, cancellation releases readers, and capture loss/reader lag produce warnings. Gateway-originated logs and platform events are appended by the authenticated owner; the gateway retains no history or cursor state for these supervisor-owned logs. Missing owners fail explicitly. Provisioning watches keep status observation independent of log availability. Deprecated `PushSandboxLogs` remains available for legacy supervisors; its gateway memory buffers are separate from supervisor-owned storage.

Supervisor startup selects an absolute root with `--log-directory` or `OPENSHELL_SUPERVISOR_LOG_DIRECTORY` (default `/var/log/openshell-history`); both instance modes use the same setting. Drivers can supply a driver-state directory or persistent mount; desktop driver support is maintained in `ai-openshell/desktop`. Persistent backing mounts and cleanup determine file lifetime independently of the storage engine. Authenticated sandbox mirrors support best-effort recovery; object shipping remains separate work.

Run the storage tests locally:

```shell
cargo test -p openshell-supervisor-process log_store::tests --lib
```

The example exercises persistence across independent process invocations, without starting a gateway or sandbox. Choose an absolute directory on persistent local storage:

```shell
cargo run -p openshell-supervisor-process --example local_log_store -- /tmp/openshell-log-demo sb-demo append-log "supervisor started"
cargo run -p openshell-supervisor-process --example local_log_store -- /tmp/openshell-log-demo sb-demo append-event Started "sandbox started"
cargo run -p openshell-supervisor-process --example local_log_store -- /tmp/openshell-log-demo sb-demo tail 10
```

The `/tmp` path above is disposable test storage. Choose production backing storage and a cleanup policy independently of this example.

## Bounded streaming uploads

The CLI's built-in uploads use the `openshell-upload-v1` SSH subsystem. Russh
returns SSH receive credit before the supervisor consumes channel data, so this
subsystem returns its own credit and uses SSH for everything else. The gateway
relays the channel without interpreting it.

The client sends one JSON plan line with the destination, then the raw tar
stream, then SSH EOF. When the plan arrives, the supervisor starts the
extractor through the ordinary `BoundaryExec` path, with the same workload
identity, environment, working directory and filesystem policy as other SSH
children. Startup runs inline, like an exec request.

Stdout carries only big-endian `u64` totals of archive bytes that `InputTask`
has written through `BoundaryInput::write_all`. The first total, zero, means
extraction started. Extractor stdout and stderr are both sent as SSH stderr,
so extractor output cannot forge credit. The client keeps at most 1 MiB beyond
the last total outstanding; the supervisor rejects input beyond that window.
The existing 4 MiB pending-input guard remains active.

After the extractor exits successfully and stdin has drained, the supervisor
sends the final total, then the exit status. The client succeeds only when the
status is zero and the final total equals the bytes it sent. A malformed plan,
credit violation, extended data or EOF before the plan fails the upload with
exit status 74. A rejection wins until the supervisor reports the exit result,
even after the extractor exits. Rejection, channel close or disconnect terminates the
extractor. Extraction writes directly to the destination, so failures can
leave partially extracted files; there is no rollback or atomic replacement.

The CLI requires supervisor support for this subsystem before sending archive
data. It does not fall back to the previous unpaced exec-stdin upload path.
Ordinary exec stdin and SFTP retain their existing input-budget behavior.

## Sandbox mirror and storage controls

The sandbox protocol holds a bounded, authenticated recent-history mirror. Recovery verifies HMAC record chains and a snapshot manifest using a key derived from the supervisor-only private sandbox SSH identity. It sanitizes imported text and transactionally imports it into a fresh cursor epoch before serving readers. The former epoch returns `OUT_OF_RANGE`, because replay of an older authentic snapshot cannot be detected without an independent checkpoint. Recovered records remain `RecoveredUnverified`. Surviving local history takes precedence and preserves its epoch. No durable shipping backend is implemented.

`OPENSHELL_SUPERVISOR_LOG_SETTINGS` configures per-sandbox limits, a process-root disk budget (default 1 GiB), inactive retention (24 hours), and mirror size/interval (128 KiB/five seconds). A process-wide semaphore bounds blocking storage operations to 32. Recognized stores have ownership markers; collection runs on the supervisor process runtime, holds each store's writer lock, and preserves unexpected files. Reduced write limits apply to new records and segments; retained records are streamed under the format's fixed 64 KiB safety bound. If history cannot be opened, supervision continues without structured history, preserves the files, and reports `openshell_supervisor_log_startup_failures_total` and a stderr diagnostic. The supervisor's `--metrics-bind-address` optionally exposes Prometheus counters without sandbox labels.

## Kubernetes functional validation

The opt-in `kubernetes_logging` E2E target checks mTLS history, follow/resume, gateway Pod replacement, same-Pod supervisor container restart, and authenticated mirror recovery after supervisor Pod replacement. It verifies recovered provenance, the recovery event, and continuity of the workload process. It requires an isolated local k3d fixture; it does not run a scale test.

Build the local workload fixture, then run. On ARM64 hosts, also export `DOCKER_PLATFORM=linux/arm64` for the image builds:

```shell
CONTAINER_ENGINE=docker mise run e2e:python-image:build
OPENSHELL_E2E_KUBE_CONTEXT='' \
HELM_K3S_PRELOAD_SANDBOX_IMAGE=openshell/e2e-python:dev \
OPENSHELL_E2E_KUBE_CONFORMANCE=0 \
OPENSHELL_E2E_KUBE_TLS=1 \
OPENSHELL_E2E_KUBE_TEST=kubernetes_logging \
OPENSHELL_E2E_KUBERNETES_FEATURES=e2e-kubernetes-logging,e2e-host-gateway \
OPENSHELL_E2E_KUBE_EXTRA_VALUES=deploy/helm/openshell/ci/values-supervisor.yaml:deploy/helm/openshell/ci/values-tls-port-forward.yaml \
e2e/rust/e2e-kubernetes.sh
```

Selecting this target enables `OPENSHELL_E2E_KUBE_RESTART_PORT_FORWARD` in the harness so the client endpoint reconnects after gateway replacement. The wrapper removes its Helm release and any cluster it created.
