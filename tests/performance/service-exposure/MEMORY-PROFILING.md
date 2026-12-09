# Gateway and supervisor memory comparison

Compare the current stack parent (gateway buffers) against the logging branch
(supervisor storage). Start with 50 sandboxes and two gateways/two supervisors.
Repeat at 100 before increasing fleet size. Each pair uses fresh processes and
equivalent fresh fleets, identical resources, sandbox/workload images, clients,
log readers, load profile, warm-up, and observation duration. Use the same source
pair at every scale. Record at least three repetitions, alternating build order.
Do not compare the new build to the historical scaling reports as an architecture
baseline: those reports measured only the earlier candidate.

## Combined discovery and logging stack

Use this dependency order: main, Envoy consumer (#6184), supervisor endpoint
registration (#6364), then supervisor-owned logging. Pin every source revision
and image digest. The completed December 8 memory pair predates #6364 and does
not measure its effect.

Keep the same Envoy consumer and activity driver for three build configurations:

| Build | Included changes | Comparison |
| --- | --- | --- |
| B | Main + #6184 | Per-sandbox endpoint-lookup baseline |
| C | B + #6364 | B versus C isolates endpoint registration |
| D | C + logging | C versus D isolates logging ownership |

Begin with 50 sandboxes, then 100, 500, 1,000 and 2,000. Hold gateway/supervisor
replica counts and resources fixed within each comparison. Record admission,
steady traffic, service exposure/withdrawal, and reconnects separately. Increase
scale only after the application and logging gates pass; preserve failed cells.
Capture gateway and supervisor CPU/RSS, managed-sandbox counts, discovery
convergence, application errors/latency, and logging volume/drop/read metrics.
Exercise log history, follow, resume, filtering and cross-gateway reads at each
scale through the existing client APIs.

Measure Kubernetes requests attributable to application endpoint discovery,
separately from sandbox creation, deletion and normal lifecycle watches. Use
resource/name/verb-scoped API audit evidence or client instrumentation with a
recorded collection method; absent metrics do not prove zero lookups. #6364
still validates the supervisor Pod and Service at registration. Check that
discovery lookup counts follow host registrations/replacements and retries,
rather than sandbox count or service updates. Existing-host reconnects and
service exposure/withdrawal should not require fresh endpoint lookups. Retain
the raw request counts and registration counts alongside resource results.

## Freeze source and builds

```shell
mise run perf:memory -- prepare \
  --baseline-ref origin/feat/6211-supervisor-metrics/TaylorMutch \
  --output /tmp/openshell-memory-sources
```

This saves `before.tar.gz`, `after.tar.gz`, `harness.tar.gz`, and `sources.json`.
The candidate includes tracked working-tree edits and new product Rust/protobuf
sources, plus the history-directory marker. Untracked credential caches, private
profiles, and results are excluded. Build from extracted archives, not the live
checkout. Save image digests alongside the archive SHA256 values. Use the same
toolchain, features, target architecture, and release settings for both builds.
Keep the sandbox image constant. The observer/profiler images must match the
cluster architecture.

Normal footprint runs use unmodified release binaries. Distroless images lack
`cat`; add the same passive tools layer to each gateway and supervisor image:

```shell
mise run perf:memory:tools-image -- \
  --build-arg RUNTIME_IMAGE=REGISTRY/gateway@sha256:DIGEST \
  --build-arg TOOLS_IMAGE=busybox@sha256:DIGEST \
  --tag REGISTRY/gateway-memory:RUN --push
```

Use a musl/static BusyBox image for `TOOLS_IMAGE`. Record its immutable digest.
This layer preserves the original user, entrypoint, binary, and allocator.
Deploy using the existing explicit cluster profile and Helm overlays. Save rendered
configuration and observed digests. No tools are added to the production images.

## Collect the normal footprint

Run the existing service-exposure activity driver, resource collector, and API
probe together. The baseline probe uses `--legacy-provenance`; the candidate
must omit it. This accepts only the baseline's absent field and retains identity,
OCSF marker, history, follow, resume, filter, and authorization checks. Explicitly
recovered records never qualify as live markers.

Measure idle, filled buffers, steady activity, cooldown with sandboxes retained,
and removal separately. Allow enough identical log input to fill each build's
retention window. Capture every replica, not just a representative process:

```shell
export EXPOSURE_CONFIG=/absolute/path/to/private-profile.json
mise run perf:memory -- capture --phase idle --output RUN/memory-idle.json
mise run perf:memory -- capture --phase filled --output RUN/memory-filled.json
mise run perf:memory -- capture --phase steady --output RUN/memory-steady.json
mise run perf:memory -- capture --phase cooldown --output RUN/memory-cooldown.json
```

Take process snapshots immediately outside the steady measurement window because
`kubectl exec` briefly adds a process. The collector reads only `/proc/1/status`
and `/proc/1/smaps_rollup`; it captures RSS, PSS, anonymous/file-backed memory,
private/shared pages, process identity, image digest, and resource allocations.
It requires PID 1 to be OpenShell and permission to read its mappings. It fails
on missing targets or unreadable mappings. Heaptrack images have a wrapper PID 1
and are intentionally excluded from this capture path.

The normal telemetry collector supplies continuous cgroup RSS, working set, cache,
CPU, and logging metrics. Kernel process snapshots complement these gauges;
working set is not heap size and filesystem cache is not a memory leak.

## Compare a pair

Each run directory contains `resource-series.jsonl`, `logging-summary.json`,
`qualification-checks.json`, `memory-steady.json`, and `memory-run.json`.
Generate the logging summary and qualification evidence using the normal campaign
checks; do not mark qualification successful based only on memory results.
The run contract records controls from the actual experiment configuration:

```json
{
  "sandboxes": 50,
  "clients_per_sandbox": 10,
  "log_readers": 5,
  "log_rate_per_sandbox": null,
  "log_payload_bytes": null,
  "warmup_seconds": 120,
  "steady_seconds": 600,
  "workload_image": "REGISTRY/workload@sha256:DIGEST",
  "load_image": "REGISTRY/load@sha256:DIGEST",
  "build_profile": "release",
  "instrumentation": "none",
  "load_profile": "mixed",
  "source_archive_sha256": "64_HEX_CHARACTERS_FROM_sources.json",
  "gateway_image_digest": "sha256:64_HEX_CHARACTERS",
  "supervisor_image_digest": "sha256:64_HEX_CHARACTERS"
}
```

Service-exposure traffic alone is an exploratory input: identical client counts
can produce different log volumes when throughput changes. Keep rate/size null
in that case. For a qualified memory comparison, supply a paced, fixed-size log
input, verify its achieved input rate in each run, and record those controls.
These declarations supplement the observed metrics; the comparison tool does not
independently verify the log input. `mise run perf:logging:pace -- --sandboxes 50
--rate 20 --seconds 1200 --output RUN/paced-input.jsonl` sends synchronized,
fixed-length DNS attempts through existing sandbox exec APIs. Each sandbox reports
its achieved attempt count, elapsed time, and scheduling misses; any misses fail
the input gate. `log_payload_bytes` records the DNS marker label length (55 by
default), not the size of its resulting OCSF record. This controls additional
input while service-exposure activity can still emit other logs. Compare measured
output volume and verify retention has filled before interpreting memory deltas.

```shell
mise run perf:memory -- compare BEFORE AFTER --output comparison.json
```

The comparison rejects mismatched controls, replica counts/resources, images that
do not match declared digests, profiler-instrumented runs, restarts/replacements,
missing memory samples, and measurement errors. It saves results but exits
unsuccessfully if application/logging qualification failed or log input was not
controlled. Per-replica and component memory distributions come from the raw
series; combined gateway-plus-supervisor percentiles sum each sample first.
Individual component p95 values are never added together.

For each scale, report gateway, supervisor, and combined memory changes; memory
per managed sandbox; CPU; measured log records/bytes; API latency; and every
failed gate. Preserve the process snapshots to explain RSS versus PSS and
anonymous versus file-backed changes. Repeat with fixed sandbox count and varying
supervisor count to distinguish per-sandbox state from supervisor-session costs.

## Attribute allocations separately

Build both source snapshots again with `CARGO_PROFILE_RELEASE_DEBUG=1` and
`CARGO_PROFILE_RELEASE_STRIP=false`, using the existing `mise run
build:docker:gateway` and `build:docker:supervisor` tasks. Confirm the staged
executables retain symbols. Then wrap each symbolized runtime:

```shell
mise run perf:memory:heaptrack-image -- \
  --target gateway --build-arg RUNTIME_IMAGE=REGISTRY/gateway-symbols@sha256:DIGEST \
  --tag REGISTRY/gateway-heaptrack:RUN --push
```

Use `--target supervisor` for supervisors. Diagnostic images use Debian 13 and
install Heaptrack; record the final image digest and package versions. Gateways
need a writable `/profiles` mount, which also backs `/tmp`. Supervisors write
profiles to their existing writable `/var/log` mount and use `/run/openshell`
for temporary files. Allow sufficient space and the appropriate Pod group
ownership. Keep the normal deployment arguments, user overrides, and runtime
mounts. Never run a mixed profiled/unprofiled component comparison.

Heaptrack starts with the process, avoiding ptrace attachment. End the diagnostic
run by signaling the OpenShell child process, preserve each replica's closed
gzip profile before deleting its Pod, and
analyze it with `heaptrack_print` or the Heaptrack GUI. Compare retained/peak
allocation stacks, allocation churn, and buffer/channel owners across both builds.
Profile parsing and symbol resolution must succeed before interpreting a diff.
These runs attribute malloc-family allocations; they do not account for every
kernel, mmap, or cache allocation. Their RSS and CPU are excluded from the normal
footprint acceptance gate.

Use identical diagnostic input and reader counts on both builds. Reader count
can be zero when the normal runs separately validate the API. Record phase
timestamps and export Massif snapshots to distinguish admission peaks, steady
activity, and retained heap after sandbox removal. Keep failed attempts separate
from retries; diagnostic timing failures do not qualify the normal footprint run.
