<!-- SPDX-License-Identifier: Apache-2.0 -->

# Istio ambient integration

A standalone gateway interceptor and Kubernetes controller for the
[Istio investigation](https://github.com/ai-openshell/openshell/issues/6611).
No gateway, driver, or sandbox runtime changes are required.

The example supports the `openshell` namespace, default workspace, Kubernetes driver,
dedicated supervisors, and exactly one ztunnel/node. It targets Istio 1.32.1 and
Kubernetes 1.35. Use the isolated
[ambient lab](lab/README.md); its strict-mTLS
`target.mesh-target.svc.cluster.local:8080` receiver is used by the smoke test.

## Responsibilities

The binary runs an authenticated gRPC interceptor and a reconciliation loop:

- `CreateSandbox` gets compute-Pod annotations disabling Istio DNS capture and
  marking the sandbox for management. Existing command, policy, image, and
  annotation fields are preserved. Normal inline CLI creates work without
  manual annotations.
- Create/start/resume and stopped updates fail closed when controller state is
  stale or prerequisites fail. Existing unmarked sandboxes and named reusable
  templates are not adopted. Stop/suspend/delete use observational, fail-open
  post-commit bindings so an outage cannot prevent cleanup.
- The controller checks the exact Kubernetes admission policy and binding,
  including Fail/Deny semantics and observed generation. It maintains strict
  supervisor mesh guards and reads ztunnel's actual configuration through an
  authenticated Kubernetes port-forward.
- Transport is granted only after both peers are HBONE-enrolled and the exact
  compiled guard rules and strict-mTLS policy are attached to the supervisor.
  Names alone are insufficient. Pods must belong to the same native Sandbox CR,
  use the expected ServiceAccount, and match their observed IPs and node.
- Each TCP 15008 allowance selects the exact pair and role. It is owned by the
  concrete workload Pod and removed when the pair stops or disappears. Missing
  allowances are repaired; controller restart reconstructs state from Kubernetes.
- Admission reserves Istio policy writes in `openshell` for this controller and
  protects its NetworkPolicies. Trusted garbage collectors may delete Pod-owned
  allowances. This protection stays active while the controller is down.

The original OpenShell policies, native admission checks, gateway authentication,
and runtime identity checks remain enabled. The integration is external and is
not incorporated into OpenShell's isolation evidence.

## Build and install

Run commands from the repository root. The image task builds for the host's
Linux architecture using cargo-zigbuild and Docker:

```shell
mise run e2e:kubernetes:istio:ambient:build
```

The tested lab is ARM64. Import its image without the image-index attestations:

```shell
docker save --platform linux/arm64 -o /tmp/istio-ambient.tar openshell/istio-ambient:dev
mise exec -- k3d image import /tmp/istio-ambient.tar --cluster openshell-istio-ambient

ambient_kubectl() {
  mise exec -- kubectl --kubeconfig=/tmp/openshell-istio-ambient-kubeconfig "$@"
}
```

Generate a private local TLS key through `openshell-crypto`. The gateway verifies
its certificate and DNS name; the interceptor verifies the gateway's signed,
typed extension JWT on every RPC, including Describe. No insecure transport
option is used.

```shell
umask 077
MESH_AMBIENT_DIR=$(mktemp -d /tmp/openshell-istio-ambient.XXXXXX)
mkdir -p "$MESH_AMBIENT_DIR/tls"
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$MESH_AMBIENT_DIR/tls:/out" openshell/istio-ambient:dev --generate-tls-dir=/out

ambient_kubectl -n openshell get secret openshell-jwt-keys \
  -o jsonpath='{.data.public\.pem}' | base64 -d > "$MESH_AMBIENT_DIR/public.pem"
ambient_kubectl -n openshell create configmap istio-ambient-gateway-public \
  --from-file="public.pem=$MESH_AMBIENT_DIR/public.pem"
ambient_kubectl -n openshell create configmap istio-ambient-ca \
  --from-file="tls.crt=$MESH_AMBIENT_DIR/tls/tls.crt"
ambient_kubectl -n openshell create secret tls istio-ambient-tls \
  --cert="$MESH_AMBIENT_DIR/tls/tls.crt" --key="$MESH_AMBIENT_DIR/tls/tls.key"

ambient_kubectl apply -f examples/istio-ambient/deploy/controller.yaml
ambient_kubectl apply -f examples/istio-ambient/deploy/protection.yaml
ambient_kubectl -n openshell logs deployment/istio-ambient
```

Wait for `ambient controller ready`. The TLS listener alone does not indicate
controller readiness; activation RPCs also check a fresh successful reconcile.
The controller deliberately starts unready until admission protection is present.

Register the interceptor by layering its values last over the TLS-enabled
ambient Helm values and matching local image overrides:

```shell
mise exec -- helm --kubeconfig=/tmp/openshell-istio-ambient-kubeconfig \
  upgrade openshell deploy/helm/openshell -n openshell \
  -f deploy/helm/openshell/ci/values-skaffold.yaml \
  -f <local-image-values.yaml> \
  -f examples/istio-ambient/lab/ambient-values.yaml \
  -f examples/istio-ambient/deploy/values.yaml --wait
```

Review `server.extraVolumes` and `extraVolumeMounts` when layering onto a release
with existing custom mounts: Helm replaces these lists. The supplied bindings
use exact RPC/phase registration and keep native gateway TLS/authentication on.

Retire earlier manual fixture sandboxes and allowances if you want this example to be
the sole manager. Unmarked sandboxes are intentionally ignored and cannot be
started through the example. Install mesh resources before the protection binding;
once bound, ordinary namespace policy writers cannot change them. Use Deployment
rollouts for subsequent example binary changes.

## Validate

Forward the gateway and use a private client config with the standard Helm
client certificate, as described by the ambient lab:

```shell
ambient_kubectl -n openshell port-forward svc/openshell 18090:8080
```

In another terminal:

```shell
CARGO_TARGET_DIR="$PWD/target" mise exec -- cargo test \
  --manifest-path examples/istio-ambient/Cargo.toml

uv run --no-project examples/istio-ambient/smoke.py \
  --kubeconfig /tmp/openshell-istio-ambient-kubeconfig \
  --config-home <private-client-config-directory> \
  --output results/istio/ambient/smoke
```

The smoke test needs lab administrator access. It creates randomly named
sandboxes, deletes one allowance using the controller identity to test repair,
removes/restores the protection binding, and scales the example Deployment to zero
and back. It restores protection and replicas on failure and deletes its
sandboxes. Run it only in this isolated lab.

It checks automatic create, strict-mTLS receiver access, OpenShell policy denial,
raw receiver/Service/external/cross-pair/proxy denials, guard enforcement,
admission protection, missing-policy repair, protection loss, controller outage
and recovery, stopped updates, stop/start, and delete cleanup. Each subprocess
result and a final `summary.json` are retained in the output directory. No client
private keys or bearer tokens are written there.

## Limits and trust

- Single replica with Recreate strategy; no leader election, HA, or durable
  notification queue. Kubernetes reconciliation, not post-commit delivery,
  drives cleanup and recovery.
- The ztunnel dump schema and strict-policy compilation are pinned to Istio
  1.32.1. A mismatch closes transport instead of guessing compatibility.
- Inspection requires `pods/portforward` in `istio-system`, which is broader
  than reading mesh policy objects. Review this control-plane permission before
  designing a production integration.
- Admission protects against ordinary namespace writers, not a cluster
  administrator who changes the admission system itself or a compromised
  controller. Detection and revocation are asynchronous; this is not a proof
  of zero-window behavior across Kubernetes and Istio failures.
- Other NetworkPolicy writers remain trusted: Kubernetes policies are additive.
  Protecting this example's resources does not make it safe to grant untrusted callers
  permission to create separate, broader workload policies.
- Gateway JWT public keys and the example TLS certificate are loaded at startup.
  Rotation needs a planned restart; overlapping key rotation is not implemented.
- Managed/operator workspaces, shared supervisors, multiple nodes, mesh upgrades,
  and optional supervisor app/metrics ports remain unqualified.

JWT signature verification and certificate/key generation use
`openshell-crypto`. Direct `jsonwebtoken` imports are protocol/parsing and
validation types; Tonic and Kubernetes TLS use the facade-selected provider and
its transport feature adapters. No crypto-policy exception was added.

For teardown, stop test sandboxes, remove the gateway interceptor registration,
then remove the admission binding before deleting example mesh resources. Keep guards
in place until all corresponding transport allowances have been removed.
