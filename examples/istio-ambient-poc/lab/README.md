<!-- SPDX-License-Identifier: Apache-2.0 -->

# Ambient test environment

Prepare this isolated environment before following the
[interceptor/controller setup](../README.md#build-and-install). The example
requires dedicated supervisors, one node, the default workspace, and the
`openshell` namespace. It does not share the sidecar evaluation cluster.

Install the repository's mise tools, start Docker, and put the verified official
Istio 1.32.1 `istioctl` binary on your PATH. The controller inspects the ztunnel
configuration format from that release. The smoke test also requires `grpcurl`.
Run these commands from the repository root.

## Create the cluster

Precreate a compatible Kubernetes cluster, then let the Helm development task
install Agent Sandbox and observability. Use an explicit kubeconfig throughout:

```shell
mise exec -- k3d cluster create openshell-istio-ambient \
  --image rancher/k3s:v1.35.0-k3s1 --agents 0 --wait \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false \
  --port 28083:80@loadbalancer --k3s-arg --disable=traefik@server:0

HELM_K3S_CLUSTER_NAME=openshell-istio-ambient \
HELM_K3S_LB_HOST_PORT=28083 \
HELM_K3S_KUBECONFIG=/tmp/openshell-istio-ambient-kubeconfig \
HELM_K3S_PRELOAD_SANDBOX_IMAGE='' mise run helm:k3s:create
```

## Install ambient transport

The CNI paths below match the specified k3s image:

```shell
KUBECONFIG=/tmp/openshell-istio-ambient-kubeconfig istioctl install \
  --set profile=ambient \
  --set values.cni.cniBinDir=/var/lib/rancher/k3s/data/cni \
  --set values.cni.cniConfDir=/var/lib/rancher/k3s/agent/etc/cni/net.d \
  --set values.cni.ambient.dnsCapture=true --skip-confirmation

mesh_kubectl() {
  mise exec -- kubectl \
    --kubeconfig=/tmp/openshell-istio-ambient-kubeconfig "$@"
}
mesh_kubectl create namespace openshell
mesh_kubectl label namespace openshell istio.io/dataplane-mode=ambient
mesh_kubectl apply -f examples/istio-ambient-poc/lab/ambient-supervisors.yaml
```

These guards require mesh mTLS and deny unexpected identities and supervisor
application ports. Do not add namespace-wide HBONE allowances. The controller
will verify the effective guards before creating allowances for individual pairs.

Build and import matching OpenShell gateway, supervisor, and sandbox images using
the [Helm development workflow](../../../.agents/skills/helm-dev-environment/SKILL.md).
Deploy the local chart with your image overrides and layer
`examples/istio-ambient-poc/lab/ambient-values.yaml` last. It enables native gateway
TLS and client-certificate authentication. Preserve the driver-owned NetworkPolicies
and the default workload token restrictions. Do not set `supervisor_topology`.

The gateway, dedicated supervisors, and workloads are all ambient-enrolled.
Build the matching host CLI for the smoke test:

```shell
mise exec -- cargo build --locked -p openshell-cli --bin openshell
```

## Create the receiver

```shell
mesh_kubectl create namespace mesh-target
mesh_kubectl label namespace mesh-target istio.io/dataplane-mode=ambient
mesh_kubectl -n mesh-target run target --image=python:3.12-alpine \
  --labels=app=target --command -- python3 -u -m http.server 8080
mesh_kubectl -n mesh-target expose pod target --port=8080
mesh_kubectl apply -f examples/istio-ambient-poc/lab/ambient-receiver.yaml
```

The receiver requires mesh mTLS and permits only the expected sandbox
ServiceAccount identity on application port 8080. OpenShell's workload fence
must still prevent direct workload access.

## Prepare client access

Keep the client private key outside the checkout. This temporary configuration
does not replace your regular gateway profile:

```shell
umask 077
export XDG_CONFIG_HOME=$(mktemp -d /tmp/openshell-istio-client.XXXXXX)
MESH_MTLS_DIR="$XDG_CONFIG_HOME/openshell/gateways/openshell/mtls"
mkdir -p "$MESH_MTLS_DIR"
for key in ca.crt tls.crt tls.key; do
  mesh_kubectl -n openshell get secret openshell-client-tls \
    -o "jsonpath={.data.${key/./\\.}}" | base64 -d > "$MESH_MTLS_DIR/$key"
done
```

Continue with the [example README](../README.md#build-and-install) to build and
install the interceptor, its admission protection, and its gateway registration.
Then use that README's smoke command with this kubeconfig and private client
configuration. The smoke test disrupts its controller and admission protection;
run it only in this isolated environment.
