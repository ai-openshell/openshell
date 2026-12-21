<!-- SPDX-License-Identifier: Apache-2.0 -->

# Shared supervisors with Istio CNI

This contributor fixture runs Istio CNI with sidecars on gateway, shared
supervisor, and workload Pods. Certificate hook Jobs opt out of injection.
For an existing installation, use the [Istio guide](../../../docs/kubernetes/istio.mdx).
Use an isolated development cluster and a private CLI profile. Supervisor
replacement tests need exclusive access to this cluster.

## Prepare the environment

Follow the [Helm development workflow](../../../.agents/skills/helm-dev-environment/SKILL.md).
Use Kubernetes supported by the selected Istio release and install Istio base,
Istiod, and Istio CNI with the correct CNI paths for your distribution.
The proxy image must match the contract in `../values.yaml`.

Label the `openshell` namespace for injection before deploying OpenShell:

```shell
kubectl label namespace openshell istio-injection=enabled --overwrite
kubectl apply -f examples/istio-sidecar/deployment.yaml
kubectl apply -f examples/istio-sidecar/verification.yaml
kubectl apply -f examples/istio-sidecar/shared/policies.yaml
```

Use the `istio-shared-supervisor` Skaffold profile for source-built gateway,
supervisor, and sandbox images with native TLS. Set the Istiod hostname alias
in `../values.yaml` to the real Istiod Service IPv4 address before deploying.
For an existing test release, layer `../values.yaml` followed by
`shared/values.yaml` over its values while preserving source image pins.

The overlay enables two shared supervisors and gateway injection. It sets
`service.appProtocol: tcp` on gateway, peer, and per-replica Services. All three
must treat native gateway TLS as opaque TCP; conflicting declarations can break
TLS even when every Pod is ready.

Keep native OpenShell authentication and driver-owned NetworkPolicies enabled.
Shared host admission uses the existing `trusted_sidecar` contract. The gateway
requires Pod-bound supervisor identity and validates the live Pod and its
ReplicaSet/Deployment ownership before accepting the host. Gateway topology is
supported; node topology is not supported.

Check admitted Pods, including restartable init sidecars, for injection and the
absence of `istio-init`. Confirm both supervisors have logged
`gateway accepted the supervisor host`; readiness alone is insufficient.

## API access through the mesh

After certificate hooks create `openshell-client-tls`, apply `api-client.yaml`.
This injected test client mounts the native client certificate only in its
`client` container. Use it to verify native OpenShell TLS through the Service.

For host CLI access under namespace-wide STRICT mTLS, install an Istio ingress
gateway with label `istio: shared-test-ingress` and a Service exposing port 443,
then apply `api-ingress.yaml`. TLS passthrough preserves native client
authentication while the ingress-to-gateway hop uses mesh mTLS. The wildcard
host is for this isolated fixture; use explicit API hostnames in an installation.
Forward the ingress Service's TLS port and register that endpoint in your private
CLI profile. Use the native certificate issued by the chart.

## Run the regression suite

Confirm the injected `outside` client can reach `upstream`, which requires mesh
mTLS. Supply the standard testkit gateway/profile, CLI, kubeconfig, namespace,
and disposable-gateway settings, then run:

```shell
export OPENSHELL_TEST_ISTIO_SHARED=1
bash examples/istio-sidecar/run-test.sh
```

The suite checks allowed HTTP, denied direct egress, proxy forwarding and
management denial, inaccessible proxy tokens and sockets, and blocked direct
application ingress. Independent probes confirm management listeners are healthy.
It repeats after stop/start and verifies a second sandbox retains a different
policy, its Pod UID, and its state. See the
[suite README](../../../tests/suites/drivers/kubernetes/istio-sidecar/README.md)
for environment variables and evidence output.

Run supervisor replacement separately. Keep a workload counting in memory,
replace its owning supervisor, and verify another member resumes supervision
without changing the workload Pod UID, generation, PID, or process start time.
Check that the counter increases and policy-mediated HTTP still works.

## Local validation

The ARM64 development cluster used Kubernetes 1.35 and the proxy release pinned
by this example. Gateway, two shared supervisors, and workloads had native Istio
sidecars. Namespace-wide STRICT mesh mTLS and native gateway mTLS were enabled.

The shared-mode regression suite passed, including both workload generations,
per-sandbox policy isolation, management listener positive controls, and direct
ingress denial. Ambient mode remains a separate example and is not enabled here.

The suite also passed with the pool reduced to one member, placing both sandbox
policies on the same host. Graceful replacement and SIGKILL followed by removal
of the owning supervisor Pod passed in separate manual checks: another member
took ownership while the workload retained its Pod UID, generation, PID, and
process start time. Its in-memory counter advanced and supervised HTTP recovered.
These checks do not qualify full node loss, Istiod outages, or certificate renewal.

The dedicated-supervisor suite also passed against the same gateway enrolled in
the mesh, including stop/start and all mediation and credential-isolation probes.
That run explicitly required gateway injection with
`OPENSHELL_TEST_ISTIO_GATEWAY_MESH=1`.
