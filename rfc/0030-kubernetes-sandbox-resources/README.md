---
authors:
  - "@JimBugwadia"
state: review
links:
  - https://github.com/ai-openshell/openshell/issues/6073
  - https://github.com/ai-openshell/openshell/issues/5062
  - https://github.com/ai-openshell/openshell/issues/1719
  - https://github.com/ai-openshell/openshell/issues/5847
  - https://github.com/ai-openshell/openshell/issues/3362
  - https://github.com/ai-openshell/openshell/pull/5518
  - https://github.com/ai-openshell/openshell/pull/6149
  - https://github.com/ai-openshell/openshell/issues/6528
  - https://github.com/ai-openshell/openshell/pull/4873
---

# RFC 0030 - Kubernetes Sandbox Resources

<!--
See rfc/README.md for the full RFC process and state definitions. Do not
create an RFC until a GitHub issue exists and maintainers have assigned the
RFC number from that issue.
-->

## Summary

This RFC adds an optional Kubernetes controller and four custom resources in
the API group `sandbox.openshell.ai/v1alpha1`:

- `OpenShellSandbox`
- `OpenShellSandboxTemplate`
- `OpenShellProvider`
- `OpenShellWorkspaceConfig`, which is optional and cluster-scoped, and sets a
  workspace's managers and break glass

You declare long-lived agents in Git, deploy them with Argo CD or Flux,
control them with Kubernetes RBAC and admission policy, and wait for them with
`kubectl wait`. The controller calls the gateway's public gRPC API, the same
API that the CLI and SDKs use. It doesn't create pods or other compute
resources.

Each namespace that opts in maps to one gateway workspace. The controller
reports drift: gateway changes that differ from what it applied. An optional
gateway interceptor, the sandbox guard, prevents those changes. With the guard,
only an object's owner can change it, and everyone else can still read objects
and run commands in sandboxes.

The controller needs no new gateway settings or storage, so it works with
released gateways and has its own release cycle. The only core change lets
interceptors see template, workspace, and membership writes, and the current
metadata of the objects a write changes.

## Motivation

Teams that run agents on Kubernetes deploy everything else from Git. Argo CD
and Flux can install the OpenShell gateway with its Helm chart, but not the
agents that run in OpenShell sandboxes. You can create sandboxes, templates,
and providers only through the gateway, with the CLI, an SDK, or gRPC, so
teams write CI scripts that call the CLI.

Those scripts miss what Kubernetes provides for other workloads:

- **Access control.** Permissions live in the gateway, not in namespace RBAC,
  so platform teams manage two access models.
- **Drift detection.** A CLI call runs once. Nothing notices when the gateway
  no longer matches Git.
- **Health.** `kubectl wait` and GitOps health checks can't see a sandbox.
- **Policy and audit.** Admission policy engines such as Kyverno, Gatekeeper,
  and ValidatingAdmissionPolicy don't run, and Kubernetes audit logs don't
  record changes.

<https://github.com/ai-openshell/openshell/issues/5062> proposed serving
sandboxes from an aggregated API server in the gateway. Reviewers preferred
custom resources and a controller that calls the gateway API; see
[Alternatives](#alternatives).

## Non-goals

- **Installing or upgrading the gateway.**
  <https://github.com/ai-openshell/openshell/issues/5847> proposes an operator
  for that. The controller works with a gateway installed by the Helm chart,
  the operator, or any other way.
- **Sandboxes created on demand or through the gateway API.** Sandboxes
  created per user, session, or conversation, and sandboxes in other
  workspaces, never become Kubernetes resources, so etcd grows with the number
  of declared agents, not with traffic.
- **Creating or adopting workspaces.** A platform administrator creates each
  workspace; adopting one that people already use can come later.
- **Gateway-side ownership or apply.** Gateway-native workspace managers and an
  `openshell apply -f` command can come later; see
  [Alternatives](#alternatives).
- **Rollout strategies.** No canaries, session migration, or zero-downtime
  replacement. Delivery tools handle those.
- **A policy resource, templates shared across namespaces, sandbox sets, and
  more than one workspace per namespace.** These can be added later without
  changing the fields defined here.

## Proposal

### Architecture

The controller watches the three namespaced resources in each namespace that
opts in and applies them to that namespace's gateway workspace. Kubernetes
stores the declared spec and the controller's progress. The gateway database
stores each object's configuration and state.

```mermaid
graph LR
    Git --> GitOps[Argo CD or Flux]
    GitOps --> API[Kubernetes API server]
    API -->|watch| Ctrl[OpenShell controller]
    Ctrl -->|status| API
    Ctrl -->|gRPC, own identity| GW[Gateway]
    CLI[CLI and SDKs] -->|gRPC| GW
    GW -->|validate writes, optional| Guard[Sandbox guard]
    Guard -->|watch| API
    GW --> DB[(Gateway database)]
    GW --> Drivers[Compute drivers]
```

- **The controller is optional.** The gateway doesn't depend on it, and a
  gateway outside Kubernetes works unchanged.
- **It uses only the public API.** It calls the same gRPC methods as the CLI
  and has no access to the gateway database or the compute driver.
- **It has its own identity.** It authenticates to the gateway with its own mTLS
  client certificate, `CN=openshell-sandbox-controller`, and uses its Kubernetes
  ServiceAccount only for the Kubernetes API.
- **It runs separately from the gateway.** It's a Go Deployment with Lease-based
  leader election, built with controller-runtime and the published [Go
  SDK](https://github.com/ai-openshell/sdk-go), and installed from its own Helm
  chart in the `ai-openshell/kubernetes-controllers` repository. It can run in
  the gateway's cluster or another one.

### Resources

The three main resources are namespaced, in API group `sandbox.openshell.ai`,
version `v1alpha1`. A fourth, optional, cluster-scoped resource,
`OpenShellWorkspaceConfig`, configures ownership; see [Ownership and
enforcement](#ownership-and-enforcement). Kubernetes labels, annotations, and
finalizers use the `openshell.ai/` prefix, and labels on gateway objects use
`kubernetes.openshell.ai/`.

| Resource | Short name | Gateway object |
|---|---|---|
| `OpenShellSandbox` | `ossbx` | A sandbox. |
| `OpenShellSandboxTemplate` | `ossbxt` | A template. Each spec change publishes a new revision. |
| `OpenShellProvider` | `osprov` | A provider. Credentials come from Kubernetes Secrets in the same namespace. |
| `OpenShellWorkspaceConfig` | `oswc` | None. Cluster-scoped; sets the managers and break glass for one workspace. |

```yaml
apiVersion: sandbox.openshell.ai/v1alpha1
kind: OpenShellSandboxTemplate
metadata:
  name: support-agent
  namespace: agents
spec:
  image: registry.example.com/support-agent@sha256:9f2c...
  resources:
    cpu: "2"
    memory: 4Gi
---
apiVersion: sandbox.openshell.ai/v1alpha1
kind: OpenShellProvider
metadata:
  name: nvidia
  namespace: agents
spec:
  type: nvidia
  credentials:
    - name: NVIDIA_API_KEY
      secretKeyRef:
        name: nvidia-credentials
        key: api-key
---
apiVersion: sandbox.openshell.ai/v1alpha1
kind: OpenShellSandbox
metadata:
  name: support-agent
  namespace: agents
spec:
  templateRef:
    name: support-agent
  providers: [nvidia]
  command: ["/app/agent", "--serve"]
  restartPolicy: Always
  stopped: false
```

**`OpenShellSandbox`** has the same inputs as a gateway sandbox: a
`templateRef` or an inline `workload`, but not both; `providers`; `command`;
`restartPolicy`; `serviceExposures`; and an inline `policy`. It adds
`stopped` and `minReadySeconds`.

- You can change `providers`, `policy`, `stopped`, and `minReadySeconds`, and
  the sandbox keeps its ID. The controller attaches and detaches only the
  providers in `spec.providers`, and leaves alone those that another manager
  attached.
- You can't change `templateRef`, `workload`, `command`, `restartPolicy`, or
  `serviceExposures`, because they apply only when the sandbox starts. A CEL
  rule in the CRD rejects changes to them, so `kubectl apply` fails instead of
  being ignored.
- A sandbox keeps the template revision it started with, which
  `status.templateRevision` shows. To run a different workload or revision,
  create a new resource.

**`OpenShellSandboxTemplate`** holds the image and workload settings, so Git
has the reviewed workload, not only its name. Gateway templates can't be
changed, so the controller publishes each spec change as a new revision,
`<name>-r<N>`. New sandboxes use the latest revision, and running sandboxes
keep theirs. `status.currentRevision` shows the latest. A `templateRef` can
also name a gateway template that has no resource.

Templates don't support warm pools in `v1alpha1`. A gateway warm pool
(<https://github.com/ai-openshell/openshell/pull/5518>) serves only one
template, so a later `spec.startup` field would keep startup settings only on
the latest revision, which drains the previous revision's pool, and would delete
revisions that no sandbox uses.

**`OpenShellProvider`** declares a provider whose credentials and refresh
material come from Kubernetes Secrets. The resource never holds a value, and
its `type` can't change.

### Namespaces and workspaces

A namespace opts in with a label whose value is its gateway workspace:

```shell
kubectl label namespace agents openshell.ai/workspace=agents
```

- **One controller serves every labeled namespace.** It watches namespaces, so
  a new label takes effect within seconds. An optional label selector lets
  several controllers, one per gateway, share a cluster.
- **Each workspace has one namespace.** If two namespaces use the same
  workspace, the one created first keeps it, and resources in the other
  report `WorkspaceConflict`. Resource names are unique only within a
  namespace, so two namespaces in one workspace could overwrite each other's
  objects.
- **Each namespace has one workspace.** Kubernetes RBAC on the namespace is then
  the workspace's access control. A Role can't tell workspaces apart within a
  namespace, and their providers would share its Secrets. An optional, immutable
  `spec.workspace` could add more workspaces later without changing existing
  resources.
- **The workspace must exist.** A platform administrator creates it and adds the
  controller's identity as a member with the admin role, which templates and
  providers need, for example from a Job that Argo CD or Flux runs. Until then,
  resources report `WorkspaceNotFound` or `WorkspaceForbidden`. The controller
  never creates or deletes workspaces.
- **An admission policy enforces opt-in.** The chart includes a
  ValidatingAdmissionPolicy that rejects OpenShell resources in namespaces
  without a valid label.
- **A namespace keeps its workspace.** Once the label names a valid workspace,
  a second admission policy rejects changing or removing it. To move a
  namespace to another workspace, or opt it out, delete the namespace and
  recreate it. Each sandbox, template, and provider also records its
  workspace in status before its first gateway call, and deletes use that
  workspace. If the label changes anyway, for example with the policies
  turned off, the resource reports `WorkspaceChanged` and makes no gateway
  calls until the label is restored.
- **Labeling a namespace is privileged.** The label decides which workspace a
  namespace's resources reach. If tenants can label their own namespaces,
  restrict who can set `openshell.ai/workspace`.

### Ownership and enforcement

Two writers changing the same gateway object cause split-brain: each undoes
the other's change, or one deletes what the other declared. The design
prevents that with one ownership rule:

> Each manager owns the objects it creates. The controller is one manager;
> other managers own only the kinds you grant them. Everyone else can read
> objects and run commands in sandboxes.

An immutable owner label records ownership on each object, so the sandbox
guard needs no storage of its own:

- **Every create carries its creator's label.** A manager sets
  `kubernetes.openshell.ai/manager` to its own name on each sandbox, template,
  and provider it creates. The controller's name is `sandbox-controller`.
- **The label never changes.** The gateway can't update a provider's or
  template's labels, and the guard rejects a sandbox update that changes or
  removes the label. So each object has exactly one owner for its lifetime.
- **Only the owner changes an object.** Everyone else, including other
  managers, can only read it, except for break-glass operations. An object
  without the label has no owner, so only break glass can change it. Service
  exposures and policy draft approvals count as changes to their sandbox.
  Connecting to sandboxes, provider profiles, and gateway-wide settings
  aren't governed, and neither are calls from sandboxes and supervisors, such
  as policy analysis submissions.
- **Only the controller removes it.** In a managed workspace, only the
  controller and break glass can delete the workspace or remove the
  controller's membership. Other membership changes are allowed.

If someone else creates a name before the controller does, the controller's
create fails, and the controller reports the conflict instead of taking the
object over.

A workspace is managed when a namespace that the controller serves maps to it.
Workspaces that no labeled namespace uses aren't affected.

#### Other managers

Without configuration, the controller is the only manager. To let another
service, such as one that creates a provider for each user session, write in the
workspace, create an `OpenShellWorkspaceConfig` with the workspace's name. It's
cluster-scoped, so tenants with access only to their namespace can't grant
themselves access:

```yaml
apiVersion: sandbox.openshell.ai/v1alpha1
kind: OpenShellWorkspaceConfig
metadata:
  name: agents                  # the gateway workspace
spec:
  managers:
  - name: session-broker        # the value of its objects' owner label
    provider: mtls
    subject: session-api
    scopes: [providers]
  breakGlass:
    roles: [openshell-admin]
    operations: [StopSandbox, DeleteSandbox]
status:
  namespace: agents
  enforcement:
    mode: Guard                 # DetectOnly, Guard, or Unknown
```

- **`name`** is the value the manager sets in the
  `kubernetes.openshell.ai/manager` label of each object it creates. Names
  are unique in a workspace, and `sandbox-controller` is reserved.
- **`provider` and `subject`** identify the caller as the gateway authenticates
  it, such as the client certificate CN for `mtls` or the token's `sub` claim
  for `oidc`.
- **`scopes`** lists the kinds the manager may write: `sandboxes`,
  `templates`, or `providers`. `providers` also lets the manager attach and
  detach the providers it owns on any sandbox in the workspace, including the
  controller's.
- Each identity can be only one manager.

#### Break glass

Operators sometimes need to stop or delete a sandbox they don't own in an
emergency. `spec.breakGlass` lists the gateway roles and identities that may do
so, and the operations they may run on objects they don't own. Identities, as
`provider:subject`, cover gateways that assign no roles, such as an mTLS
certificate without an organizational unit. The chart value
`guard.breakGlass` sets the default for workspaces whose
`OpenShellWorkspaceConfig` doesn't set `spec.breakGlass`, or that have none:
role `openshell-admin`, operations `StopSandbox` and `DeleteSandbox`. Set
`operations: []` to turn break glass off. The controller reports what happened
instead of undoing it; see [Drift detection](#drift-detection).

#### The sandbox guard

The sandbox guard enforces ownership as a gateway interceptor in the `validate`
phase. It doesn't change requests.

- **Where it runs.** It's a separate Deployment, `<release>-guard`, with two
  replicas, a PodDisruptionBudget, and a NetworkPolicy that admits only the
  gateway. It decides from an informer cache and serves on every replica, so a
  controller restart doesn't block gateway writes.
- **How it's called.** The gateway registers it with
  `[[openshell.gateway.interceptors]]` and `failure_policy = "fail_closed"`, and
  the chart prints that TOML. Registration is static, so adding the guard
  restarts the gateway.
- **How it authenticates the gateway.** It serves HTTPS with a cert-manager
  certificate, and checks each call's gateway-signed token against the gateway's
  published keys, issuer, and audience,
  `urn:openshell:extension:interceptor:sandbox-guard`. `Describe` needs no
  token, because the gateway calls it before publishing its keys.
- **How it knows the caller.** The gateway passes the authenticated principal.
  The guard matches its provider and subject against the controller and the
  managers, and its roles and identity against break glass.
- **How it knows the owner.** For a create, from the owner label in the request.
  For a manager's other writes, from `current_state`, or from the gateway with
  `GetSandbox`, `GetProvider`, or `GetSandboxTemplate`. A failed lookup fails
  closed. Callers that aren't managers are rejected without a lookup.
- **What it sees.** Today interceptors see sandbox, provider, and policy writes,
  but not template, workspace, or membership writes, and get no current state.
  <https://github.com/ai-openshell/openshell/issues/6528> adds
  `CreateSandboxTemplate`, `DeleteSandboxTemplate`, `DeleteWorkspace`,
  `AddWorkspaceMember`, and `RemoveWorkspaceMember`, and sends each object's
  metadata as `current_state`, plus the provider's for `AttachSandboxProvider`
  and `DetachSandboxProvider`. Until it ships, the guard doesn't protect
  templates or membership, and the controller reports template drift.

Every few minutes the controller deletes a reserved sandbox name that never
exists, `openshell-guard-probe-<random>`. The guard rejects it with a message
that echoes the random value; a gateway without the guard reports `NotFound`.
The result sets `status.enforcement` and the `openshell_controller_enforcement`
metric.

#### Without the guard

Without the guard, the gateway accepts any authorized write, and the controller
reports changes made outside it but can't prevent them. That suits a single team
or an evaluation. Install the guard where other people or services can write to
the gateway.

Approving a policy advisor draft for a declared sandbox is such a change: the
guard rejects it, or the controller reports drift. Add the rule to the sandbox's
policy in Git instead.

### Status and drift

#### Reconciliation, status, and deletion

The controller records its progress in each resource's status, so a crash,
restart, or leader change doesn't duplicate or lose work.

```mermaid
sequenceDiagram
    participant K as Kubernetes
    participant C as Controller
    participant G as Gateway
    C->>K: Add finalizer
    C->>K: Record create attempt and request ID in status.journal
    C->>G: CreateSandbox (request ID)
    G-->>C: Sandbox ID
    C->>K: Record sandbox ID, Ready=True
    Note over K,C: Resource deleted
    C->>G: DeleteSandbox (expected sandbox ID)
    G-->>C: Accepted
    C->>G: Confirm the sandbox is gone
    C->>K: Remove finalizer
```

- **Finalizers.** The controller adds its finalizer before calling the
  gateway, and removes it only after the gateway object is gone. This also
  applies when you delete the namespace.
- **Retries.** The controller records each request in `status.journal` before
  sending it, and retries with the same request ID after a lost response or a
  restart, so the gateway doesn't create a second object.
- **Safe deletes.** Before it deletes a sandbox, the controller checks that
  the sandbox with its name still has the recorded `sandboxId`. If another
  sandbox replaced it, the controller reports `IdentityMismatch` and leaves
  it. With the guard, a replacement created by another manager has a
  different owner label, so the guard rejects the delete.
- **The `Ready` condition.** Each resource has a `Ready` condition,
  `observedGeneration`, `phase`, and `reason`. A sandbox also reports
  `sandboxId`, `templateRevision`, and `gatewayPhase`. `Ready` means the
  gateway accepted the spec. It stays `True` while the sandbox is stopped,
  suspended, or completed, so stopping a sandbox doesn't change GitOps health.
  Error and unknown phases set it to `False`. Whether the agent is running is
  a separate condition; see [Sandbox availability](#sandbox-availability).
- **Errors.** Resources report reasons such as `TemplateNotFound`,
  `PolicyInvalid`, `SecretNotFound`, `SecretsForbidden`, `WorkspaceConflict`,
  `WorkspaceNotFound`, `WorkspaceForbidden`, `WorkspaceChanged`,
  `NamespaceNotEnabled`, and `CreateRejected`. The controller's `/readyz` endpoint reports problems an
  administrator must fix.
- **Load.** While a sandbox starts or stops, the controller follows the
  gateway's `WatchSandbox` stream, so `gatewayPhase` updates within seconds.
  It polls other sandboxes every minute, writes status only when it
  changes, and reconciles at most 16 resources at a time. A flag turns off
  `gatewayPhase`, so stopping and starting sandboxes causes no status writes.

#### Sandbox availability

`Ready` doesn't show that the agent is running: a process can crash and restart,
or run without its policy. Each `OpenShellSandbox` has a second condition,
`Available`, like a Deployment's, for GitOps health checks.

The controller sets `Available` from the `WatchSandbox` stream it already
follows, so it adds no gateway calls. `Available` is `True` when:

- The sandbox phase is `READY`.
- `current_policy_version` is at least the policy version the controller
  applied.
- Every endpoint in `endpoint_statuses` last succeeded. The gateway checks
  these passively for tool servers, such as MCP over HTTP.
- `restart_count` hasn't increased for `spec.minReadySeconds`, 30 seconds by
  default.

Otherwise it's `False`, with a reason such as `Starting`, `CrashLooping`,
`PolicyNotLoaded`, `EndpointUnreachable`, or `GatewayNotReady`. A stopped,
suspended, or completed sandbox reports `True` with reason `Stopped`,
`Suspended`, or `Completed`.

`OpenShellSandboxTemplate` status reports how many sandboxes run the latest
revision and how many of them are `Available`, so a GitOps tool can wait for
a template change to roll out.

Health checks should read `Available` only when `observedGeneration` matches the
resource's generation, with a Lua check in Argo CD or `healthCheckExprs` in Flux
2.5 and later. To test the agent with a real request, run an Argo CD PostSync
Job or a Flux post-deployment test that calls `openshell sandbox exec`.

#### Drift detection

Drift detection is always on. The controller compares the gateway's state
with what it last applied, which `status.applied` records, not with the spec.
So a provider that another manager attached is never treated as drift, and a
spec change that the controller hasn't applied yet isn't reported.

| Resource | Check | Reason |
|---|---|---|
| `OpenShellSandbox` | The policy version differs from the one the controller applied. | `PolicyChangedOutOfBand` |
| `OpenShellSandbox` | A provider that the controller attached is detached. | `ProviderDetachedOutOfBand` |
| `OpenShellSandbox` | The sandbox is stopped or running against `status.applied.stopped`. | `StoppedOutOfBand` |
| `OpenShellSandbox` | The sandbox is gone, or another sandbox has its name. | `SandboxMissing`, `IdentityMismatch` |
| `OpenShellProvider` | The provider is gone, or its type, configuration, or credential keys differ. | `ProviderChangedOutOfBand` |
| `OpenShellSandboxTemplate` | The current revision is gone. | `RevisionMissing` |

The controller can't compare credential values, because the gateway never
returns them. It polls each settled sandbox, template, and provider every
minute by default. It follows a sandbox's `WatchSandbox` stream only while
the sandbox changes state, so it sees a change made outside it to a settled
sandbox at the next poll. A watch for every settled sandbox would hold one
stream per sandbox.

- **Reporting.** Each resource has an `InSync` condition with the reason, the
  controller emits a `DriftDetected` Warning event, and the
  `openshell_controller_drift_total` metric counts each reason. When
  `InSync` returns to `True`, a `DriftResolved` Normal event names the
  resolved reason.
- **No automatic repair.** The controller doesn't undo drift. Without the
  guard, repairing it would start a loop with the other writer, which is the
  split-brain this design avoids. To restore the declared state, fix the
  cause and annotate the resource with `openshell.ai/reapply`; the controller
  applies the spec once and removes the annotation. The controller never
  recreates a deleted sandbox, so an emergency delete sticks.
- **With the guard,** drift comes only from break glass, from writes the
  guard can't see yet, or from the gateway itself, so it should be rare.

### Secrets and packaging

#### Secrets

Kubernetes Secrets hold credential values, often synced from a secret manager
by the External Secrets Operator.

1. You store or rotate a value in a Secret in the team's namespace.
2. The controller reads it for each `OpenShellProvider` that references it.
3. The controller sends it to the gateway when it creates or updates the
   provider. The gateway stores it with its configured credential driver: the
   database, Kubernetes Secrets, or Vault.
4. The sandbox gets a placeholder. The sandbox proxy adds the real value only
   to requests that its policy allows, so the agent never sees it.

- **Access is granted per namespace.** The chart includes a ClusterRole for
  reading Secrets, with no ClusterRoleBinding. An administrator grants it in
  each namespace with a RoleBinding, through the chart's `secretsNamespaces`
  value or other tooling. A label alone never grants Secret access, and a
  namespace whose providers reference no Secrets needs no RoleBinding.
- **Rotation takes seconds.** The controller watches Secret metadata in
  namespaces whose providers reference Secrets, and updates only the providers
  that use a changed Secret. Provider status records each Secret's resource
  version, never its value.
- **Values stay private.** Status, events, and errors never include values,
  and the controller never calls `RevealSecret`.
- **Access to OpenShell resources is cluster-wide.** Deleting a namespace
  removes its RoleBindings in no particular order, so namespaced access could
  disappear before the controller removes its finalizers. The cluster-wide grant
  covers only `sandbox.openshell.ai` resources and namespaces.

Refresh material that many providers share, such as one OAuth client secret,
belongs in workspace secrets from
[RFC 0024](../0024-workspace-secrets/README.md). A resource for them can
follow once that RFC lands.

#### Packaging and operations

The controller ships as a container image and a Helm chart from the
`ai-openshell/kubernetes-controllers` repository. The chart installs
the CRDs, which it keeps on uninstall, the controller's RBAC, optional
ClusterRoles for platform engineers and developers, the admission policy, and
a Deployment with leader election and a readiness probe. The controller
reloads rotated gateway credentials without a restart. With `guard.enabled`,
the chart also installs the sandbox guard and its Certificate, and its notes
print the gateway configuration that registers the guard.

```shell
helm install openshell-controller sandbox-controller/chart \
  --namespace openshell-controller --create-namespace \
  --set gateway.url=https://openshell.openshell.svc:8080 \
  --set gateway.tls.secretName=openshell-controller-tls \
  --set "secretsNamespaces={agents}" \
  --set guard.enabled=true
openshell workspace create --name agents
openshell workspace member add --workspace agents \
  --subject openshell-sandbox-controller --role admin
kubectl label namespace agents openshell.ai/workspace=agents
kubectl apply -f support-agent.yaml
kubectl wait ossbx/support-agent -n agents --for=condition=Available
```

## Implementation plan

The controller and the guard are opt-in, so they can land in steps without
changing behavior for existing users. Working implementations, with tests and
docs, exist in the `ai-openshell/kubernetes-controllers` repository, and the
controller passes its end-to-end checks against a released gateway.

1. **Repository.** Create `ai-openshell/kubernetes-controllers` with one Go
   module for each component: the sandbox controller and, later, the gateway
   operator proposed in <https://github.com/ai-openshell/openshell/issues/5847>,
   which releases with the gateway's chart. Each component has its own release
   tag, image, and chart, components never import each other, and CI checks each
   component that a change touches. Go fits because controller-runtime is the
   usual toolchain and the Go SDK is published; a Rust controller in the core
   repository, as an earlier prototype was, would release with the gateway.
2. **Controller.** Add the three namespaced resources, the request journal,
   namespace opt-in, Secret handling, status streams, the `Available` condition,
   template rollout status, leader election, and credential reload. Test
   reconciliation against a fake gateway, including lost responses, restarts,
   rejected changes, and deletion.
3. **Drift detection.** Record the applied policy version and provider
   configuration in `status.applied`, add the `InSync` condition, the
   `DriftDetected` and `DriftResolved` events, the metric, and the
   `openshell.ai/reapply` annotation.
4. **Sandbox guard.** Add `OpenShellWorkspaceConfig`, the guard Deployment, and
   the enforcement probe. Test that only owners can write in a managed
   workspace, that break glass works, that unmanaged workspaces are unaffected,
   and that the controller reports `DetectOnly` without the guard.
5. **Packaging.** Add the controller image and the
   `openshell-sandbox-controller` chart. CI checks that the chart's CRDs and
   RBAC match the code. A Helm test in kind covers install, leader failover,
   credential rotation, namespace opt-in, the guard, and readiness.
6. **Core.** Implement <https://github.com/ai-openshell/openshell/issues/6528>.
   Add a Kubernetes sandbox resources page to the core docs that links to the
   controller's docs, and rows in the `debug-openshell-cluster` skill.
7. **End-to-end tests.** Run the full stack in a kind cluster with a network
   plugin that enforces NetworkPolicy, such as Cilium. Check that the
   sandbox's workload pod can't connect out directly, that deleting a
   namespace removes its gateway objects, and that drift is reported. Once the
   gateway operator exists, it installs the gateway for these tests.

Possible follow-ups after the first release:

- **Warm pools.** Template startup settings, with the revision rules in
  [Resources](#resources).
- **Gateway-native managers.** Ownership recorded and enforced in the
  gateway, with the same `managers` fields as `OpenShellWorkspaceConfig`; see
  [Workspace managers in the gateway](#workspace-managers-in-the-gateway).
- **A workspace watch.** A gateway RPC that streams status changes for every
  sandbox in a workspace, so the controller sees drift on settled sandboxes
  at once instead of at its next check.
- **Adopting a workspace.** Taking over a workspace that people already use,
  with its existing objects.
- **Policy validation.** A gateway RPC that validates a sandbox policy without
  applying it. Until then, the controller checks policies with the CLI's rules.
- **Template updates.** A `templateUpdatePolicy` field: `Never`, the default;
  `InPlace`, which updates a stopped sandbox with `UpdateSandbox`
  (<https://github.com/ai-openshell/openshell/pull/4873>) and keeps its ID and
  storage; and `Recreate`, for changes that `UpdateSandbox` can't apply.
- **A read-only runtime view.** A `SandboxRuntime` resource served by an
  aggregated API server that reads live state from the gateway, like
  metrics-server serves `PodMetrics`, including sandboxes that the controller
  doesn't manage. It's deferred because an aggregated server is in the cluster's
  discovery path: while it's down, discovery and namespace deletion fail.
  `Available` and `gatewayPhase` cover status for now.

The API starts at `v1alpha1`, so fields can change before `v1beta1` without
conversion webhooks. Moving to `v1beta1` needs a load test that confirms the
numbers in [Risks](#risks).

## Risks

- **Two copies of the spec.** Kubernetes stores the declared spec, and the
  gateway stores what it applied. With the guard, only owners write, and break
  glass still makes them differ. Without the guard, anyone with access can.
  Either way, the controller reports the difference instead of undoing it.
  Errors that only the gateway detects, such as an invalid policy, appear as
  conditions after `kubectl apply` succeeds; the CRD schema and CEL rules
  catch structural errors at admission.
- **The guard is in the write path.** The guard fails closed, so while it's
  unavailable the gateway rejects every write that it's bound to, in every
  workspace, not only managed ones, and the gateway doesn't start. Two
  replicas, a PodDisruptionBudget, and a short timeout reduce this, and the
  guard's docs describe how to remove its registration in an emergency. It
  also sees only what the framework passes: until the core change ships,
  template and membership writes aren't guarded, and a sandbox replaced
  between the guard's label check and the gateway's commit isn't caught.
- **Deletion depends on the controller.** Finalizers block deletion until the
  controller removes the gateway object, so a controller outage blocks
  namespace deletion. A create that the gateway rejected or never received
  releases its finalizer without a gateway call, and the controller README
  documents manual recovery. Removing a finalizer by hand leaves the gateway
  object behind.
- **The namespace label grants a workspace.** Anyone who can label namespaces
  chooses which workspace their resources reach, and with the guard, makes
  that workspace read-only for everyone except its managers. The
  one-namespace-per-workspace rule, the label selector, and admission control
  on namespace labels limit this. Secret access needs a separate RoleBinding.
- **etcd and gateway load.** The implementation stores about 2.8 KB per
  sandbox resource and makes 7 Kubernetes writes from creation to `Ready`,
  then none. 10,000 declared sandboxes would use about 28 MB of etcd and about
  83 gateway checks a second. Each sandbox on the Kubernetes driver already
  has a Pod and an `agents.x-k8s.io/Sandbox` object, so this adds little.
  On-demand sandboxes stay out of Kubernetes. A load test must confirm these
  numbers.
- **More to maintain.** The project takes on a controller, a chart, a second
  repository in Go, and a Kubernetes API with compatibility commitments once
  it leaves alpha. The controller uses only the published Go SDK, so a gateway
  API change reaches it through an SDK release.

## Alternatives

### Doing nothing, or declarative apply in the gateway

Teams can keep calling the CLI from pipelines. This needs no new code, but
gives no drift detection, self-heal, health, or admission policy, and keeps
access control in the gateway instead of namespace RBAC.

`openshell apply -f`, with the gateway handling retries, would also serve
users outside Kubernetes. It needs the gateway database to store declared
specs and revisions. Current demand is Kubernetes GitOps, so this RFC keeps
that work in the controller. If the gateway adds declarative apply later, it
can take over retries from the controller without changing the resources.

### Serving gateway objects in Kubernetes

An aggregated API server in the gateway, proposed in
<https://github.com/ai-openshell/openshell/issues/5062>, stores nothing in etcd
and has one source of truth. But a cluster can register only one server per
API group and version, so it can't serve several gateways. If the gateway is
down, discovery and namespace deletion stop, and watch, server-side apply, and
admission need custom work. An aggregated server suits a read-only runtime
view, not the declared spec; see the follow-ups in
[Implementation plan](#implementation-plan).

The Kubernetes driver's `agents.x-k8s.io/Sandbox` objects already exist, but
they describe pods, the driver owns them, and they exist only on the
Kubernetes driver. They can't hold policy, providers, or templates, and
editing them would bypass the gateway.

### Workspace managers in the gateway

Gateway settings such as `workspace_managers` could list who may change each
workspace, and the gateway would enforce them on every write. The check would
run inside the gateway's transaction, so it can't race, and every client would
see ownership. But:

- **Version coupling.** The controller would work only with gateways that have
  the settings, and every ownership change would need a core release.
- **Core surface.** About 1,800 lines of authorization, storage, and
  configuration in the gateway, and new public fields, for a feature only
  Kubernetes users need.
- **Configuration in two places.** Managers would live in gateway TOML, which
  needs a gateway restart and isn't in Git with the namespace.

Gateway-native managers remain a follow-up, with the same fields as
`OpenShellWorkspaceConfig`, if users outside Kubernetes need them.

### Other enforcement designs

A required `namePrefix` for each manager would decide ownership from names
alone, with no lookups. But it makes names an access-control mechanism that
every manager must follow and administrators must keep from overlapping, and
nothing records the owner on the object. Owner labels do.

Kyverno, Gatekeeper, and ValidatingAdmissionPolicy check Kubernetes requests,
not gateway API calls, so they can't stop a CLI write. A general policy engine
running as a gateway interceptor could replace the guard, but it would need
the workspace's managers and break glass from Kubernetes, and owner labels
from the gateway. The guard supplies both, and a generic CEL interceptor can
follow if other uses appear.

## Prior art

- **Kubernetes operators**, such as cert-manager and Crossplane providers,
  declare external resources as custom resources and reconcile them through
  the external system's API, with finalizers that guard cleanup. This RFC
  follows the same pattern and uses status conditions that GitOps tools read.
- **metrics-server** serves `PodMetrics` through API aggregation alongside the
  Pods that etcd stores. It's the model for the runtime view follow-up, which
  keeps live state separate from the declared spec.
- **Argo CD and Flux health checks** read conditions and
  `observedGeneration`, so sync, health, self-heal, and prune need only a
  short health check.
- **Deployments** separate a rollout in progress from `Available` Pods that
  stayed ready for `minReadySeconds`. `Available` on a sandbox works the same
  way.
- **[RFC 0024](../0024-workspace-secrets/README.md)** adds workspace secrets
  for shared refresh material. This RFC leaves shared refresh material to it.

## Open questions

- Should the controller authenticate with its Kubernetes ServiceAccount
  instead of a client certificate? The gateway would verify the token with the
  TokenReview API and accept identities such as
  `k8s:system:serviceaccount:openshell-controller:openshell-sandbox-controller`
  as members and managers. This works only when the gateway runs in the same
  cluster.
- Which scopes do scoped managers need beyond `providers`, `sandboxes`, and
  `templates`?
- Should the guard bind only to the workspaces it manages, so that its outage
  doesn't block writes elsewhere? That needs the interceptor framework to
  select requests by workspace.
- When should policy get its own resource, and should teams share policies
  across namespaces?
- Should templates be shareable across namespaces, so platform teams can
  publish them from a namespace they control? Only templates from listed
  namespaces would be allowed to set placement.
- Do agents need a readiness probe that the supervisor runs inside the
  sandbox? It would test the agent itself, but needs a template field,
  supervisor support, and a gateway condition.
- Should a sandbox set with a replica count be added for identical workers?
  It would update its members when their template changes, so it would need
  rollout controls, such as how many members to update at a time.
