<!-- SPDX-License-Identifier: Apache-2.0 -->

# Istio CNI with sidecars example

This example uses Istio CNI sidecars with dedicated or gateway-topology shared
supervisors. Gateway, supervisor, and workload Pods join the mesh; certificate
hook Jobs opt out. OpenShell retains native authentication, workload network
policy, and private proxy credentials. For an existing installation, follow the
[Istio guide](../../docs/kubernetes/istio.mdx).

Run commands from the checkout root. Contributor regression tests require an
isolated development cluster and a private CLI profile. Use matching OpenShell
versions for the gateway, supervisor, and sandbox runtime.

| File | Purpose |
| --- | --- |
| `values.yaml` | Common sidecar contract, gateway injection, native TLS, and opaque TCP Service protocol |
| `values-shared.yaml` | Optional topology overlay enabling two shared supervisors with Pod-bound identity |
| `deployment.yaml` | Namespace, workload bootstrap egress to Istiod, and namespace-wide STRICT mesh mTLS |
| `verification.yaml` | HTTP receiver, Service, mTLS policy, and injected test client |
| `verification-policy.yaml` | Workload policy for CLI verification |
| `api-client.yaml` | Injected client for checking native gateway TLS through the mesh |
| `api-ingress.yaml` | Test ingress route preserving native client authentication with TLS passthrough |
| `run-test.sh` | Runs the opt-in testkit suite against a prepared gateway |

## Prepare the environment

Follow the [Helm development workflow](../../.agents/skills/helm-dev-environment/SKILL.md).
Use Kubernetes supported by your Istio release and install Istio base, Istiod,
and Istio CNI with the correct CNI paths for your distribution. Match the proxy
image in `values.yaml` to the injector and replace its Istiod hostname alias
with the real Istiod Service IPv4 address before deploying.

```shell
kubectl apply -f examples/istio-sidecar/deployment.yaml
kubectl apply -f examples/istio-sidecar/verification.yaml
```

Both topologies use `values.yaml`, which requests injection on the gateway and
through the sidecar contract on supervisors and workloads. It sets
`service.appProtocol: tcp` on gateway, peer, and per-replica Services so Istio
preserves native gateway TLS. Keep native OpenShell authentication and
driver-owned NetworkPolicies enabled.

For dedicated supervisors, layer `values.yaml` over your test release's existing
values, preserving image pins. Leave `supervisor_topology` unset. For shared
supervisors, also layer `values-shared.yaml` last, or use the
`istio-shared-supervisor` Skaffold profile. Shared hosts require Pod-bound identity
and admission against the configured sidecar contract. Node topology is unsupported.

Check admitted Pods, including restartable init sidecars, for injection and the
absence of `istio-init`. For shared supervisors, confirm each member logs
`gateway accepted the supervisor host`; Pod readiness alone is insufficient.

To build the example images for an ARM64 cluster:

```shell
CONTAINER_ENGINE=docker IMAGE_REGISTRY=quay.io/ai-openshell \
IMAGE_TAG=istio-sidecar-example DOCKER_PLATFORM=linux/arm64 mise run build:docker:gateway
CONTAINER_ENGINE=docker IMAGE_REGISTRY=quay.io/ai-openshell \
IMAGE_TAG=istio-sidecar-example DOCKER_PLATFORM=linux/arm64 mise run build:docker:supervisor
CONTAINER_ENGINE=docker IMAGE_REGISTRY=quay.io/ai-openshell \
IMAGE_TAG=istio-sidecar-example DOCKER_PLATFORM=linux/arm64 mise run build:docker:sandbox
```

Import the images into your cluster or publish them to a registry it can reach.
Set `global.image.tag` to `istio-sidecar-example` and align component-specific
pins. Use `DOCKER_PLATFORM=linux/amd64` for AMD64 nodes; `PREBUILT_ARCH` alone
does not select the container platform.

## API access through the mesh

After certificate hooks create `openshell-client-tls`, apply `api-client.yaml`.
The injected client mounts the native certificate only in its `client` container.
Use it to verify native OpenShell TLS through the gateway Service.

For host CLI access under STRICT mTLS, install an Istio ingress gateway with
label `istio: istio-test-ingress` and a Service exposing port 443, then apply
`api-ingress.yaml`. TLS passthrough preserves native client authentication while
the ingress-to-gateway hop uses mesh mTLS. The wildcard host is for this isolated
fixture; use explicit API hostnames in an installation. Forward the ingress
Service's TLS port and register that endpoint in your private CLI profile with
the native certificate issued by the chart.

## Run the regression suite

Confirm the injected `outside` client can reach `upstream`, which requires mesh
mTLS. Supply the [testkit prerequisites](../../tests/testkit/README.md) and run:

```shell
export OPENSHELL_TEST_KUBECONFIG=/path/to/disposable-kubeconfig
export OPENSHELL_GATEWAY=your-existing-test-profile
export OPENSHELL_GATEWAY_ENDPOINT=https://your-test-gateway.example.com
export OPENSHELL_TEST_DISPOSABLE_GATEWAY=1
export OPENSHELL_TEST_ISTIO_GATEWAY_MESH=1
bash examples/istio-sidecar/run-test.sh
```

For a shared-supervisor release, also set `OPENSHELL_TEST_ISTIO_SHARED=1`.
See the [suite README](../../tests/suites/drivers/kubernetes/istio-sidecar/README.md)
for all environment variables and evidence output.

The suite checks allowed HTTP, denied direct egress, proxy forwarding and
management denial, inaccessible tokens and sockets, and blocked direct application
ingress. Independent probes confirm management listeners remain healthy. It
repeats after stop/start; shared mode also verifies a second sandbox retains a
different policy, its Pod UID, and its state. Testkit removes its sandboxes; the
release and verification Pods remain. The suite is opt-in and is not in the CI matrix.

Run supervisor replacement checks separately with exclusive cluster access.
Keep a workload counting in memory, replace its owning supervisor, and verify
another member resumes supervision without changing the workload Pod UID,
generation, PID, or process start time. Check the counter advances and supervised
HTTP recovers.

Both dedicated and shared modes passed with gateways in the mesh. Shared mode
also passed with two policies on one host, plus separate manual graceful
replacement and SIGKILL/removal checks preserving the workload process.
Full node loss, Istiod outages, and certificate renewal remain unqualified.
Ambient mode is a [separate example](../istio-ambient/README.md).
