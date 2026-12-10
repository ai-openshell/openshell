# OpenShell Sandboxd (`openshell-sandboxd`)

> **Experimental**: This component is experimental and under active development.
> Configuration, deployment manifests, and operational behavior may change.

`openshell-sandboxd` is a Linux host daemon intended to run on Kubernetes as a
privileged `DaemonSet`. It runs OpenShell sandboxes directly on worker nodes in
Firecracker microVMs for the gateway's in-process node scheduler
(`scheduler = "sandboxd"`). Because sandboxes are scheduled over mTLS to
`openshell-sandboxd` peers discovered via `EndpointSlice` objects with no
per-sandbox Kubernetes Pods or API writes, it lets you scale sandboxed workloads
past Kubernetes Pod density and API limits for workloads like RL rollouts or
agent swarms.

## Development

Requires a Linux host with `/dev/kvm`, `/dev/net/tun`, Docker, and `kind`
(along with standard Kubernetes/build tools: `kubectl`, `helm`, `mise`, and a C
kernel build toolchain for the first run).

Create the `kind` cluster (builds/caches the pinned guest kernel under
`.work/guest-kernel/` and creates ephemeral node-control mTLS Secrets):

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

### 3. Provision node-control mTLS Secrets

Create two Secrets from a dedicated node-control CA in your release namespace:

- `openshell-sandboxd-server-tls` (`tls.crt`, `tls.key`, `ca.crt`, SAN `DNS:openshell-sandboxd`)
- `openshell-sandboxd-client-tls` (`tls.crt`, `tls.key`, `ca.crt`, SAN `DNS:openshell-gateway`)

```shell
NAMESPACE=openshell
mkdir -p .work/node-tls

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout .work/node-tls/ca.key -out .work/node-tls/ca.crt -days 365 \
  -subj "/CN=openshell-sandboxd-ca"

openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout .work/node-tls/server.key -out .work/node-tls/server.csr \
  -subj "/CN=openshell-sandboxd"
openssl x509 -req -in .work/node-tls/server.csr \
  -CA .work/node-tls/ca.crt -CAkey .work/node-tls/ca.key -CAcreateserial \
  -out .work/node-tls/server.crt -days 365 \
  -extfile <(printf "subjectAltName=DNS:openshell-sandboxd\nextendedKeyUsage=serverAuth\n")

openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout .work/node-tls/client.key -out .work/node-tls/client.csr \
  -subj "/CN=openshell-gateway"
openssl x509 -req -in .work/node-tls/client.csr \
  -CA .work/node-tls/ca.crt -CAkey .work/node-tls/ca.key -CAcreateserial \
  -out .work/node-tls/client.crt -days 365 \
  -extfile <(printf "subjectAltName=DNS:openshell-gateway\nextendedKeyUsage=clientAuth\n")

kubectl create namespace "${NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "${NAMESPACE}" create secret generic openshell-sandboxd-server-tls \
  --from-file=tls.crt=.work/node-tls/server.crt \
  --from-file=tls.key=.work/node-tls/server.key \
  --from-file=ca.crt=.work/node-tls/ca.crt
kubectl -n "${NAMESPACE}" create secret generic openshell-sandboxd-client-tls \
  --from-file=tls.crt=.work/node-tls/client.crt \
  --from-file=tls.key=.work/node-tls/client.key \
  --from-file=ca.crt=.work/node-tls/ca.crt
```

### 4. Install the Helm chart

Pick a free IPv4 address in your cluster Service CIDR for
`supervisor.clusterIP` and set it identically across `values-remote.yaml`:

```yaml
supervisor:
  clusterIP: "10.96.239.10"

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
    service:
      clusterIP: "10.96.239.10"
  gatewayConfig:
    openshell.drivers.kubernetes:
      sandboxd:
        supervisor_endpoints:
          - "10.96.239.10:5500"
```

```shell
helm dependency build deploy/helm/openshell-sandboxd
helm upgrade --install openshell deploy/helm/openshell-sandboxd \
  --namespace openshell \
  --create-namespace \
  -f values-remote.yaml \
  --wait --timeout 5m
```

Verify the DaemonSet and guest network fence:

```shell
kubectl -n openshell rollout status daemonset/openshell-sandboxd
kubectl -n openshell exec daemonset/openshell-sandboxd -- \
  openshell-sandboxd check-config --config /etc/openshell-sandboxd/sandboxd.toml
kubectl -n openshell exec daemonset/openshell-sandboxd -- \
  openshell-sandboxd fence-selftest --config /etc/openshell-sandboxd/sandboxd.toml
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
service_name = "openshell-sandboxd"
port = 7700
supervisor_endpoints = ["10.96.239.10:5500"]

[openshell.drivers.kubernetes.sandboxd.tls]
certificate = "/etc/openshell/sandboxd-client-tls/tls.crt"
private_key = "/etc/openshell/sandboxd-client-tls/tls.key"
ca = "/etc/openshell/sandboxd-client-tls/ca.crt"
server_name = "openshell-sandboxd"

[openshell.drivers.kubernetes.runtimes.firecracker]
type = "firecracker"
```

- Requires `supervisor_topology = "gateway"`, a configured `shared_supervisor`,
  and a fixed IPv4 `supervisor.service.clusterIP` matching
  `sandboxd.supervisor_endpoints`. Incompatible with `warm_pool.enabled = true`
  and `type = "pod"` runtimes.
- Set `service_name` (watches Kubernetes `EndpointSlice` objects in
  `service_namespace`, defaulting to the driver namespace), `dns`, or
  `static_nodes` for node discovery.
- See [`docs/how-it-works/gateways/configuration.mdx`](../../docs/how-it-works/gateways/configuration.mdx)
  for the full gateway configuration reference.
