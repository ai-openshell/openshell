# OpenShell Sandboxd (`openshell-sandboxd`)

> **Experimental**: This component is experimental and under active development.
> Configuration, deployment manifests, and operational behavior may change.

`openshell-sandboxd` is a Linux host daemon intended to run on Kubernetes as a
privileged `DaemonSet`. It runs OpenShell sandboxes directly on worker nodes in
Firecracker microVMs for the gateway's in-process node scheduler
(`scheduler = "sandboxd"`). Because sandboxes are scheduled directly onto
`openshell-sandboxd` daemons with no per-sandbox Kubernetes Pods or API writes,
it lets you scale sandboxed workloads past Kubernetes Pod density and API limits
for workloads like RL rollouts or agent swarms.

![OpenShell Sandboxd architecture overview](docs/openshell-sandboxd-overview.svg)

## Development

Requires a Linux host with `/dev/kvm`, `/dev/net/tun`, Docker, and `kind`
(along with standard Kubernetes/build tools: `kubectl`, `helm`, `mise`, and a C
kernel build toolchain for the first run).

Create the `kind` cluster (builds/caches the pinned guest kernel under
`.work/guest-kernel/`):

```shell
mise run sandboxd:dev:up
```

Build local `gateway`, `supervisor`, and `sandboxd` images, load them into
`kind`, and install `deploy/helm/openshell-sandboxd` (Firecracker `direct`
mode):

```shell
mise run sandboxd:dev:deploy
```

Check rollout status, then port-forward the gateway (defaults to
`127.0.0.1:8080`):

```shell
mise run sandboxd:dev:smoke
mise run sandboxd:dev:proxy
```

In another terminal, register the dev gateway and launch a sandbox:

```shell
openshell gateway add http://127.0.0.1:8080 --name node-dev --local
openshell sandbox create --gateway node-dev --name smoke-vm
openshell sandbox list --gateway node-dev
openshell sandbox delete smoke-vm --gateway node-dev
```

Tear down the cluster when done:

```shell
mise run sandboxd:dev:down
```

## Deploy to Kubernetes

Use the opt-in umbrella chart
[`deploy/helm/openshell-sandboxd`](../../deploy/helm/openshell-sandboxd) (see its
README for the full values reference).

### 1. Prepare worker nodes and the guest kernel

Worker nodes need `/dev/kvm`, `/dev/net/tun`, `nftables`, cgroup v2, and an
unused UID/GID block for Firecracker `jailer` (defaults: `200000` with `4096`
IDs). Label dedicated VM worker nodes:

```shell
kubectl label node <node-name> openshell.ai/node-runtime=firecracker
```

Build the pinned uncompressed guest kernel (`vmlinux` / `Image`):

```shell
crates/openshell-sandboxd-backend-firecracker/guest/kernel/build-kernel.sh
```

Place the kernel at `/opt/openshell-sandboxd/guest/vmlinux` on each worker node
(`node.hostKernelPath`) or bake it into a derived node image.

### 2. Build and push images

```shell
IMAGE_REGISTRY=ghcr.io/<org>/openshell IMAGE_TAG=<tag> DOCKER_PUSH=1 mise run docker:build:gateway
IMAGE_REGISTRY=ghcr.io/<org>/openshell IMAGE_TAG=<tag> DOCKER_PUSH=1 mise run docker:build:supervisor
IMAGE_REGISTRY=ghcr.io/<org>/openshell IMAGE_TAG=<tag> DOCKER_PUSH=1 mise run docker:build:sandboxd
```

### 3. Install the Helm chart

Create `values-remote.yaml` pointing at your pushed images:

```yaml
node:
  image:
    registry: "ghcr.io"
    repository: "<org>/openshell/sandboxd"
    tag: "<tag>"
  hostKernelPath: "/opt/openshell-sandboxd/guest/vmlinux"
  nodeSelector:
    openshell.ai/node-runtime: "firecracker"
  firecracker:
    processMode: "jailer"

openshell:
  server:
    image:
      registry: "ghcr.io"
      repository: "<org>/openshell/gateway"
      tag: "<tag>"
  supervisor:
    replicas: 2
    image:
      registry: "ghcr.io"
      repository: "<org>/openshell/supervisor"
      tag: "<tag>"
```

```shell
helm dependency build deploy/helm/openshell-sandboxd
helm upgrade --install openshell deploy/helm/openshell-sandboxd \
  --namespace openshell \
  --create-namespace \
  -f values-remote.yaml \
  --wait --timeout 5m
```

## Configure the gateway

To enable the node scheduler directly in `gateway.toml` (or via Helm
`openshell.gatewayConfig`), set `scheduler = "sandboxd"` under the Kubernetes
driver and configure named `sandboxd` runtimes under `runtimes.<name>`:

```toml
[openshell.drivers.kubernetes]
supervisor_topology = "gateway"
scheduler = "sandboxd"
default_runtime = "firecracker"

[openshell.drivers.kubernetes.sandboxd]
token_secret_name = "openshell-sandboxd-token"
service_account_name = "openshell-sandboxd"

[openshell.drivers.kubernetes.runtimes.firecracker]
type = "firecracker"
```

- Requires `supervisor_topology = "gateway"` and a configured
  `shared_supervisor`. Incompatible with `warm_pool.enabled = true` and
  `type = "pod"` runtimes.
- `openshell-sandboxd` authenticates to the gateway over an outbound
  bidirectional stream using the gateway-minted token Secret and its projected
  Kubernetes ServiceAccount JWT (matching `shared_supervisor`), and the gateway
  resolves the supervisor endpoint automatically.
- See [`docs/how-it-works/gateways/configuration.mdx`](../../docs/how-it-works/gateways/configuration.mdx)
  for the full gateway configuration reference.

## Scheduling

Placement runs in memory over the scheduler's live node view
(`openshell-sandboxd-scheduler`) before making any RPC:

1. **Filter** to connected, non-draining nodes with a supported runtime backend
   and enough free instance slots, vCPUs, CPU millis, memory (plus 32 MiB host
   overhead), and disk.
2. **Rank** candidates in order:
   1. **Image cache hit** — nodes that already have the workload image digest
      cached.
   2. **Workspace fair share** — nodes where the workspace holds fewer than
      `ceil(max_instances / active_workspaces)` slots.
   3. **Tightest fit** — least remaining free memory, then least remaining free
      CPU millis (bin-packing).
   4. **Node name** — deterministic tie-breaker.
3. **Reserve** — the scheduler tries ranked nodes in order. Each
   `openshell-sandboxd` daemon atomically reserves capacity and remains
   authoritative; if a node refuses, placement falls through to the next ranked
   candidate.

## Runtime fault findings

A VMM that a guest drives into a forbidden system call, a crash, or a panic
dies at once. The daemon would otherwise see only that the instance exited. To
keep that signal, the Firecracker backend configures the VMM's own telemetry
for every instance. In jailer mode both files sit in the instance's chroot.

- `metrics.fifo`: a named pipe that gets Firecracker's metrics, one JSON
  object per line, every 60 s and once more as the VMM exits on a fatal
  signal. Firecracker opens it non-blocking, so a slow or absent reader costs
  lines and never stalls the VMM.
- `firecracker.log`: Firecracker's log at `Warning` level. For a seccomp
  violation it names the offending syscall.

The daemon opens each pipe when the instance boots and drains it every second,
and once more when it observes the exit. It watches `seccomp.num_faults`,
`signals.sigsegv`, `signals.sigbus`, `signals.sigill`, `vmm.panic_count`
(fatal) and `vcpu.failures` (repeatable). When one is non-zero it writes an
OCSF Detection Finding (`class_uid` 2004) as one JSON line on standard output.
Plain logs stay on standard error. The finding is set up as follows:

- `device.uid` is the instance id (the id passed to Firecracker as `--id`), and
  `device.container` is the sandbox.
- Severity is Critical for a fatal counter and High for vCPU failures.
- The counters and the last five log lines go under
  `unmapped.runtime_telemetry`.
- Each fatal counter is reported once per instance. vCPU failures are reported
  at most once per 10 minutes per instance, and the increases withheld in
  between are added to the next report.

Both files are written by the VMM process, so the daemon reads only known
counters, drops partial and oversized lines, and bounds the log tail and strips
control characters from it. A fault in the moment between the VMM starting and
the daemon opening its pipe can be missed, as can lines written while the
daemon is down if the VMM also exits in that time.

## TODO

- [x] **Local OCI image cache**: digest-addressed read-only ext4 disks shared
  across instances, with cache-aware placement.
- [ ] **Control plane & auth**: switch `openshell-sandboxd` to an outbound
  bidirectional control stream using gateway-minted token Secrets and projected
  Kubernetes ServiceAccount JWTs (matching `shared_supervisor`), and resolve
  supervisor endpoints dynamically from the gateway instead of pinning a static
  `ClusterIP`.
- [ ] **Pause, resume, and fork**: VM snapshot/restore and copy-on-write
  memory/disk cloning for fast resume and branching rollouts.
- [ ] **Lazy image streaming**: support
  [OverlayBD](https://github.com/containerd/overlaybd) for on-demand
  block-level image loading without full layer download and ext4
  materialization on cold starts, plus image cache eviction/pre-warming.
- [ ] **Additional backends**: implement `NodeBackend` adapters for **Cloud
  Hypervisor**, **QEMU**, and **gVisor**, and wire per-sandbox runtime backend
  filtering in `openshell-sandboxd-scheduler`.
- [ ] **GPU / VFIO passthrough**: PCIe device assignment for GPU workloads
  (alongside Cloud Hypervisor / QEMU).
- [ ] **Node draining & multi-replica gateway HA**: graceful drain during
  DaemonSet rollouts and multi-replica scheduler coordination.
