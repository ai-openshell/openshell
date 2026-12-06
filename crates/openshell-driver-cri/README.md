# openshell-driver-cri

Compute driver that runs OpenShell sandboxes directly on containerd or CRI-O
through the Kubernetes Container Runtime Interface (CRI v1 gRPC), with no
Kubernetes control plane and no Docker or Podman daemon.

## Why use it

- No API server, scheduler, controller, or kubelet sits between the gateway
  and the runtime, so a sandbox starts with a handful of local gRPC calls.
- It uses the runtime stack Kubernetes nodes already run. There is no second
  container engine to install or patch.
- `runtime_handler` selects a CRI RuntimeClass handler, such as `runc` or
  `crun`, for both pods of every sandbox.
- The security model matches the Docker and Podman drivers: a capability-free
  workload with no network access, and a separate trusted supervisor that owns
  the gateway session, policy, credentials, and approved egress.

## Tradeoffs

The driver manages one node: it does no scheduling, quotas, volumes, or
secrets, and keeps its own host directories instead. It needs the CRI socket,
which normally means running as root. The operator must install an isolated
CNI network. GPU devices, caller-supplied mounts, and image updates are not
supported.

## Prerequisites

- containerd 2.1+ or CRI-O 1.31+ (CRI image volumes), cgroup v2, and root.
- A CNI configuration directory that holds only an isolated network. CRI has
  no "none" network mode, and a `loopback`-only network fails pod creation.
  This network gives each workload pod a dummy `eth0` with a connected route
  and no default route:

  ```json
  {"cniVersion":"1.0.0","name":"openshell-isolated","plugins":[{"type":"dummy","ipam":{"type":"host-local","ranges":[[{"subnet":"198.18.0.0/16"}]]}}]}
  ```

At startup the driver checks the CRI `Version` (API `v1`) and `Status`
(`RuntimeReady` and `NetworkReady`) and fails with an actionable message.
When `socket_path` is unset it tries `/run/containerd/containerd.sock`, then
`/var/run/crio/crio.sock`.

## Runtime notes

- Tested runtimes are containerd 2.4 and CRI-O 1.37, each with the `runc` and
  `crun` handlers. Select one with `runtime_handler`, for example
  `runtime_handler = "crun"`.
- On hosts with SELinux enforcing, the driver sets a per-sandbox MCS level and
  relabels its host mounts. containerd applies the level only when its CRI
  plugin has `enable_selinux = true`. CRI-O labels the workload container but
  does not apply the label to host-network pods, so the host-network
  supervisor runs without the sandbox label on CRI-O.
- The gVisor (`runsc`) and Kata Containers handlers are not supported. gVisor
  does not support SELinux labels, and in testing the sandbox exits before the
  supervisor is ready. Kata does not accept the `dummy` interface that the
  isolated CNI network uses.

## Runtime model

Each sandbox has two pod sandboxes, because CRI network namespaces are per pod:

- The workload pod has its own network namespace on the isolated network. Its
  container runs `openshell-sandbox` as PID 1 with the resolved non-root
  UID/GID, no capabilities, no-new-privileges, the runtime default seccomp
  profile, and the strict supplementary-group policy. The runtime binary comes
  from `sandbox_runtime_image` as a read-only CRI image volume.
- The supervisor pod uses the host network. Its container runs
  `openshell-supervisor` from `supervisor_image` as `65534:65534` with a
  read-only root filesystem, no capabilities, and no-new-privileges.

The workload dials the supervisor's socket in `control/`. CRI-O runs
host-network pods without SELinux confinement by default
(`hostnetwork_disable_selinux`), and a confined workload cannot connect to an
unconfined process, so when the runtime reports that setting the supervisor
dials a socket the workload creates in `channel/sandbox/` instead. Both
directions use the same mutually authenticated channel.

Before the workload container starts, the driver reads the routes of the
workload pod's network namespace and rejects a default route or a route
through a gateway. The verified pod and container IDs are bound into the
provisioning evidence of both protocol peers.

Every pod and container carries the sandbox id, name, workspace, and
`sandbox_label` labels. List, watch, and orphan cleanup select on them.

## Host state

CRI has no volumes or secrets. The driver owns
`state_dir/<sandbox_label>/<sandbox id>` (mode `0700`):

| Directory | Mounted at | Workload | Supervisor |
|---|---|---|---|
| `channel/` | `/.openshell/channel` | read-write | read-only |
| `control/` | `/.openshell/channel/control` | read-only | read-write |
| `supervisor/` | `/.openshell/supervisor` | not mounted | read-only |
| `workload-ca/` | `/run/openshell-supervisor-ca/material` | read-write | not mounted |
| `workspace/` | `/sandbox` | read-write | not mounted |
| `supervisor-run/`, `-tmp/`, `-log/` | `/run`, `/tmp`, `/var/log` | not mounted | read-write |
| `driver/` | not mounted | | |

The supervisor JWT and gateway client credentials are written `0400`, owned
by the supervisor identity, only under `supervisor/`. Bootstrap material for
the workload is written `0400`, owned by the workload identity. Host mounts
use `selinux_relabel`, and the driver requests one MCS level for both pods of
a sandbox so each can read the relabelled shared directories (see
[Runtime notes](#runtime-notes)). Delete and failed creates remove the tree;
startup removes trees without a workload pod.

## Lifecycle

Create returns after reserving the sandbox and provisions in the background,
like the Docker driver. Any failure removes both pods and the state tree.
Stop removes the supervisor pod and stops the workload container. CRI
containers cannot restart, so start replaces the exited workload container in
the same pod, or in a new pod when the old one lost its sandbox, and rebinds
the boundary to it. The default `/sandbox` workspace survives stop and start;
other writable-layer changes do not. Delete stops the workload with its grace
period, then removes both pods and the state tree.

`WatchSandboxes` reconciles `ListPodSandbox` and `ListContainers` every two
seconds and also reconciles on CRI `GetContainerEvents`. CRI-O streams events
only with `enable_pod_events = true`; without it the periodic reconcile alone
observes changes.

Workload identity comes from the policy selectors or the image `USER`. CRI
does not expose image account databases, so selectors must be numeric or
`sandbox` (UID and GID 1000); an image with no `USER` also gets 1000:1000.

## Launched mode

```text
openshell-driver-cri serve --bind-socket <path> --expected-peer-pid <pid> --log-level <level>   < table.toml
openshell-driver-cri preflight                                                                  < table.toml
```

The gateway passes the `[openshell.drivers.cri]` table on stdin and gateway
metadata in a `Configure` call. `settings_from_table` in `src/launch.rs` is
the only place the table is parsed. `serve` exits 69 when no ready CRI
runtime answers within 20 seconds and 78 when the table is invalid. Until
`Configure` succeeds, both gRPC services return `UNAVAILABLE` and the driver
creates nothing. The table rejects unknown keys and the gateway-owned
`allow_driver_config`, `resource_admission`, and `guest_tls_ca`.

The CRI client uses the vendored `proto/api.proto`; see
[proto/README.md](proto/README.md).

## Tests

Unit tests run against an in-process fake CRI runtime
(`tests/support/fake_cri.rs`). The live test needs a real runtime and root:

```shell
cargo test -p openshell-driver-cri --test live_cri --no-run
sudo env OPENSHELL_CRI_TEST_SOCKET=unix:///run/containerd/containerd.sock \
  target/debug/deps/live_cri-<hash> --ignored
```

`e2e/with-cri-gateway.sh` starts a gateway with this driver against
`OPENSHELL_E2E_CRI_SOCKET` and runs the given command, such as the
conformance suite.
