# Service-exposure performance suite

Exercise OpenShell service exposure with shared supervisors and distributed
Locust workers in Kubernetes. Imported from `codex/service-exposure-performance`
at `80069d0e15da18d3e94175f638989fcd23f84596`; historical reports and evidence
remain on that branch.

## Layout

| File | Purpose |
| --- | --- |
| `app.py`, `workloads.py` | Two deterministic services per sandbox: JSON, artifacts, upload, SSE and WebSocket |
| `campaign.py` | Separate operator/discovery credentials, provisioning, publication observations and route manifests |
| `locustfile.py` | One user class; master assigns exactly N client slots to each sandbox |
| `load.py` | Helm lifecycle, TLS/identity preflight, worker health, results and resource collection |
| `monitor.py` | Paginated fleet reads, route ownership/installation hashes and Pod restart observations |
| `route_churn.py` | Expose, withdraw and re-expose a disposable canary |
| `analyze.py`, `qualification.py` | Operation latency, failures, population validity and resource deltas |
| `chart/` | Test PostgreSQL, Gateway API TLSRoute, Envoy discovery proxy, credentials, HPA and network policies |
| `chart-load/` | Locust master and workers, route manifest and exact generator source |
| `profiles/` | Editable connection profile and Helm overlays |
| `selftest.py` | Local distributed verified-TLS smoke and measurement checks |

## Validate the harness locally

From the repository root, with `uv`, `openssl` and Helm installed:

```shell
mise run perf:exposure:check
```

This renders the two fixture charts and runs two loopback Locust workers against
the workload with a temporary CA. It checks protocol preflight, certificate
rejection, balanced allocation and successful requests. It also checks that
population dips and gaps invalidate a measurement. It does not contact a cluster.

## Prepare a deployment

Use an isolated cluster with Gateway API TLSRoute support, Envoy Gateway,
cert-manager, the Agent Sandbox controller, admitted RuntimeClasses, working
wildcard DNS, and an application certificate covering that wildcard. The
application certificate Secret must be readable by the supervisor driver.
Provision CPU, memory, Pod/IP capacity, storage and network policies before load.
Manage GKE pool sizing, access allowlists and DNS through Terraform in the infra
repository. Deploy OpenShell with `deploy/helm/openshell`.

Copy `profiles/example.json` outside the checkout, edit it, and select it:

```shell
export EXPOSURE_CONFIG=/absolute/path/to/exposure-profile.json
```

The profile explicitly selects kubeconfig, context, namespaces, gateway service,
workspaces, application domain, sandbox prefix, credentials/results directories
and generator placement. Match its workspaces/namespaces to the fixture values.
The optional `load_master_resources` profile field overrides Locust master
requests and limits; record any overrides with the test results.

Use a distinct sandbox prefix and results directory for each campaign. All test
sandboxes share that prefix. The example GKE selector pins clients to the
`load-generators` pool; change the selector and tolerations for another cluster.

Build workload and Locust images from the repository root:

```shell
export IMAGE_REGISTRY=REGISTRY/TEST_REPOSITORY
export IMAGE_TAG=QUALIFICATION_TAG
mise run perf:exposure:images -- workload locust
```

Build matching gateway, sandbox and supervisor images using the repository's
image tasks. Build/stage the Linux Envoy module using the
[Envoy example instructions](../../../examples/envoy-sandbox-proxy/README.md),
then package/push it with `mise run perf:exposure:images -- envoy-proxy`.
Record immutable digests; image tags alone are insufficient for comparisons.

Create a fixture values file selecting `applicationDomain`, `gatewayEndpoint`,
`gatewayIssuer`, `proxyImage`, workspaces, node placement and
`loadBalancerSourceRanges`. Include the generator Pod/node egress CIDRs so
in-cluster workers can reach the public VIP. The fixture default permits only
loopback. Keep PostgreSQL's zonal PVC and eligible node zones aligned.

The following order resolves the certificate/grant bootstrap:

1. Install the test fixture, without `--wait`, so PostgreSQL, the application
   Gateway and pending operator/discovery Certificates exist. Use
   `--set-file proxyEnvoyConfig=.../envoy-proxy.yaml`.
2. Install OpenShell using `profiles/core.yaml` plus reviewed image, scheduling,
   authentication and certificate overrides. This creates the CA issuer that
   signs the fixture's client Certificates. Wait for those Certificates to be
   Ready before extracting credentials. Configure the app-listener base URL and
   its wildcard TLS Secret for your domain.
3. Run `campaign.py credentials`; put its printed discovery fingerprint into
   the fixture's `discoveryFingerprint` and upgrade the fixture. The generated
   grants file authorizes only the configured workspaces. Provisioning uses the
   separate operator certificate.
4. Wait for the application Gateway and wildcard TLSRoute to be accepted and
   programmed, and verify wildcard DNS points to the application VIP.
5. Start the idle generator master before provisioning; first-success probes
   execute in that Pod. Workers remain at zero until load preflight succeeds.

For example, with edited values files and matching namespaces/context:

```shell
export SUITE=tests/performance/service-exposure
helm --kubeconfig "$KUBECONFIG" --kube-context "$TEST_CONTEXT" upgrade --install \
  ingress-perf "$SUITE/chart" -n openshell --create-namespace \
  -f /absolute/path/to/fixture-values.yaml \
  --set-file proxyEnvoyConfig="$SUITE/envoy-proxy.yaml"
helm --kubeconfig "$KUBECONFIG" --kube-context "$TEST_CONTEXT" upgrade --install \
  openshell deploy/helm/openshell -n openshell \
  -f "$SUITE/profiles/core.yaml" -f /absolute/path/to/core-values.yaml
uv run --no-project "$SUITE/campaign.py" credentials
# Upgrade the fixture with the printed discoveryFingerprint and wait for readiness.
helm --kubeconfig "$KUBECONFIG" --kube-context "$TEST_CONTEXT" upgrade --install \
  ingress-perf-load "$SUITE/chart-load" -n ingress-perf --create-namespace \
  --set workerReplicas=0 --set-string image=REGISTRY/locust@sha256:DIGEST \
  --set-file locustfileSource="$SUITE/locustfile.py" \
  --set-json 'nodeSelector={"cloud.google.com/gke-nodepool":"load-generators"}' \
  --set-json 'tolerations=[{"key":"workload","operator":"Equal","value":"load-generator","effect":"NoSchedule"}]'
```

The connection profile's kubeconfig/context must match these Helm commands.
The fixture uses fixed release/resource names; run separate campaigns in separate
namespaces and keep one load run active per load release.

## Provision, observe and load

Start with fresh sandboxes for a new image qualification. Delete the previous
campaign through the OpenShell lifecycle API, wait for workload removal and
discovery withdrawal, then provision the replacement fleet. Reusing fixtures is
useful for controlled scale comparisons; record that choice explicitly.

```shell
uv run --no-project "$SUITE/campaign.py" provision \
  --sandboxes 20 --provision-workers 4 \
  --workload-image REGISTRY/workload@sha256:DIGEST
uv run --no-project "$SUITE/monitor.py" \
  --output results/service-exposure/monitor.jsonl --seconds 900 --interval 30
```

Run the monitor in another terminal while load executes. Its profile can use a
different `local_gateway_port` if provisioning already owns a port-forward.
The monitor records errors as evidence; inspect them before qualifying a run.
It records renewal annotation changes, but does not infer fleet-wide renewal
success automatically. Check every sandbox's refresh marker against baseline.

```shell
uv run --no-project "$SUITE/load.py" --mode proxy --profile mixed \
  --sandboxes 20 --clients 10 --workers 2 --worker-processes 1 \
  --spawn-rate 20 --steady-seconds 600 --stream-seconds 15 \
  --worker-heartbeat-seconds 10 --image REGISTRY/locust@sha256:DIGEST
uv run --no-project "$SUITE/analyze.py" results/service-exposure/RUN_ID
```

Provisioning writes a discovery-derived route manifest and `registration.jsonl`.
Exposure observations begin just before `ExposeService`; they exclude Pod cold
start. Discovery is polled at most once per second across provisioning workers.
First public success includes `kubectl exec` dispatch and verified HTTPS from
the master. These are convergence upper bounds, not isolated attachment times.

Each Locust user stays assigned to one sandbox, alternating its services.
Baseline performs identity GETs. Mixed task weights are JSON API 53%, 64 KiB
download 15%, 1 MiB download 5%, upload 10%, SSE 10%, WebSocket 5%, slow reader
1% and intentional SSE cancellation 1%. Clients wait 0.5–1.5 seconds between
tasks. Five percent of HTTP tasks use a fresh connection. Stream duration is
configurable; WebSocket elapsed time also includes every message round trip.

The historical 2,000-sandbox setup used `scale-2000-core.yaml` and
`scale-2000-fixture.yaml` equivalents: two 4 GiB gateways, eight supervisors,
four proxy Pods and eight public Envoys. Its load used 78 worker Pods with three
processes each, 20,000 clients, 100 users/s ramp, 3,900 steady seconds, 15-second
streams and normal 3,600-second JWTs. Size Terraform capacity before selecting
these counts. Overlay files describe component settings, not an automatic
infrastructure scaler.

## Other exposure use cases

`--manifest FILE` accepts an existing list of sandbox/service URLs instead of
provisioning. For example:

```json
[
  {
    "workspace": "team-a",
    "sandbox": "demo",
    "routes": [
      {"service": "web", "url": "https://HASH.services.example.com/"},
      {"service": "api", "url": "https://OTHERHASH.services.example.com/"}
    ]
  }
]
```

Targets must implement the fixture's response contract. Use baseline for simple
identity responses and mixed for the complete workload. The runner accepts any
number of services per sandbox; the supplied workload/provisioner creates two.
Set the profile's `application_domain` to `null` for a different URL convention.
TLS verification remains enabled. `--mode` labels results; it does not deploy or
switch a consumer. Configure another discovery consumer with Helm first, then
run the same manifest/client profile to compare it.

`--direct-proxy` maps the original service hostnames to the proxy Service IP.
`--direct-supervisors` maps them to discovery endpoints. Both preserve TLS SNI
and verification. These controls respectively bypass the public Gateway/DNS or
both the Gateway and proxy. They do not isolate a single hop's latency, and the
supervisor mapping is fixed for the run. Keep ownership stable during controls.

For separate disruption cells, `--fault discovery-isolation` blocks the proxy's
discovery egress for 90 seconds; `--fault proxy-rollout` changes its Pod-template
annotation. Both require at least 180 steady seconds and the supplied fixture.
Verify that no other NetworkPolicy permits discovery egress. Use
`route_churn.py --image IMAGE --cycles 3` alongside a separate run to measure
withdrawal/re-exposure without mutating the measured fleet. The optional
`hpa-fixture.yaml` demonstrates CPU scale-up; scale-down remains disabled.

## Results, validity and cleanup

Results go to the selected directory under a unique run ID. They include the
manifest hash, source commit/dirty status, exact mounted Locust source via the
chart, image IDs, Pod resources, placement, restart observations, CSV/HTML,
workload timing histograms, logs, HPA history and kubelet counters. Copy reviewed
Helm values, image/build provenance and Terraform plan summaries into the run
directory separately; strip Secret data before archiving. A source commit plus
`dirty=true` is not a complete description of an image built with local patches.

Counters include ramp, preserving all errors. Full-population time is validated
separately, with a configurable 90-second ramp allowance. A master allocation
marker verifies the requested clients per sandbox. Missing workers stop a run;
population dips/gaps or a short steady interval invalidate it. CPU warnings are
reported for both master and workers. Preserve failed preflights and interrupted
attempts separately rather than replacing their results with a successful retry.

Every operation checks identity and, for mixed workloads, request correlation,
revision, payload integrity and stream sequence. Count a complete SSE/WebSocket
session as one operation. Report API latency, first-event time, WebSocket connect
and message RTT separately from full-stream latency. Successful timing
histograms include ramp and may omit the last worker reporting interval.

`analyze.py` retains raw failure totals, separates DNS from other failures and
reports strict application success. Review monitor errors, fleet identity,
ownership, renewals and control-plane restarts separately. A 15-second SSE p95
is expected pacing; an aggregate p95 mixing those streams with JSON is not API
latency. Late-recovered telemetry must set `telemetry_recovered_late=true` in
parameters so idle-window resource deltas are excluded.

The runner scales workers to zero in `finally` and retains the master for evidence
until the next run. Retrieve its `/results` before replacing it after an
interruption. A lost operator process may require a manual Helm upgrade setting
`workerReplicas=0`. Provisioning credentials stay in a mode-0700 directory outside
the checkout. After collecting results, delete only this campaign's sandboxes
through the API, verify discovery withdrawal, and uninstall the fixture/load
releases. Review PVC deletion and Terraform downsizing separately. The suite
does not automatically delete persistent cluster resources.

## Supervisor logging validation

For matched before/after gateway and supervisor memory measurements, source
snapshots, process snapshots, and separate allocation profiles, follow
[Memory profiling](MEMORY-PROFILING.md).

Use the same explicit `EXPOSURE_CONFIG` as the load campaign. Enable the existing
supervisor Prometheus listener (`supervisor.metrics.enabled`) before collecting.
The Kubernetes identity needs read access to node cAdvisor and permission to
port-forward gateway and supervisor metrics. Use distinct local ports for provisioning and fleet monitoring.

```shell
mise run perf:logging:check
mise run perf:logging:probe -- --sandboxes 50 --seconds 900 --output results/logging/api.jsonl
mise run perf:logging:telemetry -- --seconds 1200 --output results/logging/resources.jsonl
```

The API probe reads history for every campaign sandbox through both gateways,
then follows five sampled sandboxes and resumes each cursor through the other
gateway. It uses existing ExecSandbox calls to provoke uniquely named `.invalid`
network attempts and requires the resulting supervisor records to appear. It
also checks source/time/level filters, sandbox identity and discovery-role denial.
It makes no protocol changes. Run it alongside service-exposure load. Any probe
failure invalidates logging qualification; this probe alone does not qualify
restart recovery, stale-cursor eviction or adversarial slow-reader behavior.

For larger fleets, run the all-sandbox history sweep before measurement. During
load, add `--history-samples 5` to check initial history on five spread-out
sandboxes while keeping the same five concurrent follow/resume probes. Without
this option, initial history checks still cover the full fleet. Record the
sample size with the results.
Use repeated `--follow-sandbox WORKSPACE/NAME` options to pin exactly `--samples`
followers across scale stages; record their supervisor placement with the results.
For an all-fleet preflight, `--history-workers 8` checks history in bounded
parallel groups. The default remains one request at a time; record preflight
concurrency separately from under-load follower concurrency.

Telemetry records raw CPU, RSS, working set, cache, throttling, and gateway and
supervisor logging metrics every ten seconds. It discovers each container's named
`metrics` port and preserves Prometheus type metadata. Metrics forwards use local
ports starting at 29140. Failed samples remain in the evidence and make the
collector exit unsuccessfully. Source snapshots and image digests must identify
the complete dirty source tree if hardening changes have not been committed.

Reports include counter deltas and rates, summed gauges (including managed
sandboxes), and histogram bucket/count/sum deltas across replicas. Calculate
percentiles from combined buckets; do not average per-replica percentiles. Summary
quantiles are omitted. Counter resets invalidate the measurement. Aggregates are
reported for both the complete collection window and the balanced full-population
window used for resource measurements. Historical captures retain their original
coverage; they do not gain gateway metrics retrospectively.

API timings include local grpcurl startup, command dispatch and port-forward
overhead; they are end-to-end probe timings, not isolated server RPC latency.

History retains supervisor append order. Gateway-origin records can arrive after
newer supervisor timestamps; the probe records those event-time regressions and
requires strict, duplicate-free cursor ordering for follow and resume.

Compare completed resource summaries with the same component replicas and
allocations:

```shell
uv run --no-project tests/performance/service-exposure/compare_logging.py \
  results/logging/50-sandboxes-20261207-rerun/logging-summary.json \
  results/logging/100-sandboxes-20261207-rerun/logging-summary.json \
  --output results/logging/100-sandboxes-20261207-rerun/comparison.json
```

The comparison uses per-sample component totals; it does not sum per-replica
percentiles. Record process reuse, workload-node changes, generator process
counts, and log-reader concurrency alongside the result.
