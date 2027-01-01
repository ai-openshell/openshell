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

## Fence drop events

Traffic the host network fence drops bypassed the supervisor path, so
`openshell-sandboxd` reports it as OCSF events attributed to the instance.
Every drop rule also counts the packet per TAP in one of three nftables sets
(`fence_drops_spoofed`, `fence_drops_egress`, `fence_drops_ingress`). Each
fence verification reads those counters and emits events for the drops since
the previous one:

- Network Activity [4001] (Refuse, Denied, Blocked) per instance and drop
  class, with `device.uid` set to the instance id and `device.container`
  naming the sandbox. The node, TAP, nft table, generation, ruleset digest,
  drop class, packet and byte counts, window, and `suppressed_count` are under
  `unmapped.fence_drop`.
- Detection Finding [2004], correlated through `metadata.correlation_uid`,
  for every spoofed-source report and for an instance's first egress drop in
  each finding window.

Events are written as JSON lines to standard output, with nothing else on it;
plain logs stay on standard error. A cluster log collector can ship standard
output as it would the supervisor's OCSF JSONL file.

A noisy guest cannot flood the stream. Each instance reports with a token
from its own bucket; withheld counts carry into its next report, and
`suppressed_count` says how many reports were withheld, so no drop is lost.
Each verification also has a node-wide event ceiling; reports over it are
deferred behind one summary event. The first verification after a restart
only records a baseline. Drops in the last verification interval before an
instance's TAP is detached are not reported, because detach removes the TAP's
counters.

Settings, under `[network.drop_events]` in the `openshell-sandboxd`
configuration:

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Emit fence drop events |
| `burst` | `5` | Reports one instance may make back to back |
| `refill_seconds` | `60` | Time for an instance to earn one more report |
| `finding_window_seconds` | `600` | At most one egress-bypass finding per instance per window |
| `node_ceiling` | `256` | Events one verification may emit across the node |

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
