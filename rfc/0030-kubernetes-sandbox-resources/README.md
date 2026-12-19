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
---

# RFC 0030 - Kubernetes Resources for Sandboxes, Templates, and Providers

<!--
See rfc/README.md for the full RFC process and state definitions. Do not
create an RFC until a GitHub issue exists and maintainers have assigned the
RFC number from that issue.
-->

## Summary

This RFC adds an optional Kubernetes controller and three custom resources in
the API group `sandbox.openshell.ai/v1alpha1`:

- `OpenShellSandbox`
- `OpenShellSandboxTemplate`
- `OpenShellProvider`

You declare long-lived agents in Git, deploy them with Argo CD or Flux,
control them with Kubernetes RBAC and admission policy, and wait for them with
`kubectl wait`. The controller calls the gateway's public gRPC API, the same
API that the CLI and SDKs use. It doesn't create pods or other compute
resources.

Each namespace that opts in maps to one gateway workspace. The controller
always detects and reports drift: changes made in the gateway that differ from
what it applied. An optional gateway interceptor, the sandbox guard, ships with
the controller and prevents those changes. With the guard, only the controller
can change the objects that a namespace declares, and other services that you
list can change only objects of the kinds you grant them. Everyone else can
still read the objects, connect to sandboxes, and run commands in them.

The design is layered outside the gateway. It needs no new gateway settings
and no gateway storage, so it works with released gateways and follows its own
release cycle. The only core change is a small one: letting interceptors see
template, workspace, and membership writes.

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

The Kubernetes compute driver creates `agents.x-k8s.io/Sandbox` objects, but
those describe pods and the driver owns them. They don't include policy,
providers, or templates.

<https://github.com/ai-openshell/openshell/issues/5062> proposed serving
sandboxes from an aggregated API server in the gateway. Reviewers preferred
custom resources and a controller that calls the gateway API. A controller
supports more than one gateway per cluster, needs no change to gateway
storage, and works with `kubectl wait`, admission policy, and GitOps health
checks. This RFC describes that design. It adds a public Kubernetes API and
components that operators install and run, built on the gateway's existing
public API and interceptor framework.

## Non-goals

- **Installing or upgrading the gateway.**
  <https://github.com/ai-openshell/openshell/issues/5847> proposes an operator
  for that. The controller works with a gateway installed by the Helm chart,
  the operator, or any other way.
- **Sandboxes created on demand.** Sandboxes created per user, session, or
  conversation stay on the gateway API and never become Kubernetes resources,
  so etcd grows with the number of declared agents, not with traffic.
- **Mirroring gateway objects into Kubernetes.** Sandboxes created through the
  gateway API in other workspaces don't get resources.
- **Creating workspaces.** A platform administrator creates each workspace and
  grants the controller access to it, for example from a Job that Argo CD or
  Flux runs. The controller doesn't need the platform admin role.
- **Taking over a workspace in use.** Labeling a namespace hands the objects
  it declares to the controller. A way to adopt a workspace that people
  already use, with its existing objects, can come later.
- **Ownership in the gateway.** Gateway-native workspace managers can come
  later; see
  [Workspace managers in the gateway](#workspace-managers-in-the-gateway).
- **Declarative apply in the CLI and SDKs.** An `openshell apply -f` command is
  possible later work.
- **Rollout strategies.** No canaries, session migration, or zero-downtime
  replacement. Delivery tools handle those.
- **A policy resource, templates shared across namespaces, sandbox sets, and
  more than one workspace per namespace.** These can be added later without
  changing the fields defined here.

## Proposal

### Architecture

The controller watches the three resources in each namespace that opts in and
applies them to that namespace's gateway workspace. Kubernetes stores the
declared spec and the controller's progress. The gateway database stores each
object's configuration and state.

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
- **It has its own identity.** It authenticates to the gateway with its own
  mTLS client certificate, `CN=openshell-sandbox-controller`. Its Kubernetes
  ServiceAccount is used only for the Kubernetes API.
- **It runs separately from the gateway.** It's a Deployment with
  Lease-based leader election, in its own Helm chart. It can run in the
  gateway's cluster or another one, and you upgrade it separately.
- **It lives in its own repository.** The controller is named
  `openshell-sandbox-controller` and is written in Go with controller-runtime
  and the published [Go SDK](https://github.com/ai-openshell/sdk-go), in a new
  `ai-openshell/kubernetes-controllers` repository. A gateway operator,
  proposed in <https://github.com/ai-openshell/openshell/issues/5847>, can
  later share that repository as a separate Go module. The compute driver
  and the gateway's Helm chart stay in the core repository.
- **Enforcement is optional and separate.** The sandbox guard is a gateway
  interceptor in the same repository and chart. Without it, the controller
  reports drift; with it, the gateway rejects conflicting writes. See
  [Ownership and enforcement](#ownership-and-enforcement).

### Resources

The three main resources are namespaced, in API group `sandbox.openshell.ai`,
version `v1alpha1`. A fourth, optional, cluster-scoped resource,
`OpenShellWorkspace`, configures ownership; see
[Ownership and enforcement](#ownership-and-enforcement). Labels, annotations, and finalizers keep the
`openshell.ai/` prefix. The gateway operator's resources use their own group,
`operator.openshell.ai`, so each component's chart owns all the CRDs in one
group.

| Resource | Short name | Gateway object |
|---|---|---|
| `OpenShellSandbox` | `ossbx` | A sandbox. |
| `OpenShellSandboxTemplate` | `ossbxt` | A template. Each spec change publishes a new revision. |
| `OpenShellProvider` | `osprov` | A provider. Credentials come from Kubernetes Secrets in the same namespace. |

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
  templateUpdatePolicy: InPlace
  providers: [nvidia]
  command: ["/app/agent", "--serve"]
  restartPolicy: Always
  stopped: false
```

**`OpenShellSandbox`** has the same inputs as a gateway sandbox: a
`templateRef` or an inline `workload`, but not both; `providers`; `command`;
`restartPolicy`; `serviceExposures`; and an inline `policy`. It adds
`stopped` and `templateUpdatePolicy`.

- You can change `providers`, `policy`, `stopped`, and
  `templateUpdatePolicy`. The controller attaches or detaches providers,
  applies the policy, and stops or starts the sandbox. The sandbox keeps its
  ID.
- The controller attaches and detaches only the providers in `spec.providers`.
  It leaves alone providers that another manager attached; see
  [Ownership and enforcement](#ownership-and-enforcement).
- You can't change `templateRef`, `workload`, `command`, `restartPolicy`, or
  `serviceExposures`, because they apply only when the sandbox starts. A CEL
  rule in the CRD rejects changes to them, so `kubectl apply` fails instead of
  being ignored. To run a different workload, create a new resource.

`templateUpdatePolicy` decides what happens to an existing sandbox when its
template publishes a new revision:

- **`Never`**, the default. The sandbox keeps the revision it started with.
- **`InPlace`**. The controller stops the sandbox, updates its image,
  command, and environment to the new revision's with the gateway's
  `UpdateSandbox` RPC (<https://github.com/ai-openshell/openshell/pull/4873>),
  and starts it again if it was running. The sandbox keeps its ID and
  persistent storage, and `status.templateRevision` shows the revision it
  runs. If the new revision changes a setting that `UpdateSandbox` can't
  apply, such as resources, or the compute driver doesn't support updates,
  the sandbox stays on its revision and reports `TemplateUpdateUnsupported`.

A sandbox with an inline `workload` has no template, so it ignores the field.
A later `Recreate` value could delete and recreate the sandbox for changes
that `InPlace` can't apply.

**`OpenShellSandboxTemplate`** holds the image and workload settings, so Git
has the reviewed workload, not only its name. Gateway templates can't be
changed, so the controller publishes each spec change as a new revision,
`<name>-r<N>`. New sandboxes use the latest revision, and running sandboxes
keep theirs. `status.currentRevision` shows the latest. A `templateRef` can
also name a gateway template that has no resource.

Templates don't support warm pools in `v1alpha1`. The gateway creates a warm
pool from a template's startup settings, `ready_within` and `max_burst`
(<https://github.com/ai-openshell/openshell/pull/5518>), and a pool serves
only its own template. Templates without these settings have no pool, so old
revisions cost nothing. If a later `spec.startup` field adds them:

- Only the latest revision has startup settings. When the controller
  publishes a revision, it removes the settings from the previous one, and the
  gateway drains that pool. Running sandboxes aren't affected.
- The controller deletes old revisions that no sandbox uses.
- A new revision starts with an empty pool, so frequent template changes
  reduce the benefit of warm pools.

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
- **Each namespace has one workspace.** Kubernetes RBAC on the namespace is
  then the workspace's access control. A Role can't tell workspaces apart
  within a namespace, so mapping several workspaces to one namespace would
  give everyone who can write to it access to all of them, and their
  providers would share its Secrets. This is deferred until a use case needs
  it, such as one team with several workspaces. It can be added without
  changing existing resources: an optional, immutable `spec.workspace` that
  defaults to the label's workspace, and a namespace annotation that lists
  the other workspaces the namespace may use. Each workspace would still
  have one namespace, so gateway names and cleanup stay the same.
- **The workspace must exist.** A platform administrator creates it and adds
  the controller's identity as a workspace member with the admin role, which
  templates and providers need. Both steps can run from Git, for example as a
  Job that Argo CD or Flux applies with the namespace. Until then, resources
  report `WorkspaceNotFound` or `WorkspaceForbidden`. The controller never
  creates or deletes workspaces, so it doesn't need the platform admin role.
- **An admission policy enforces opt-in.** The chart includes a
  ValidatingAdmissionPolicy that rejects OpenShell resources in namespaces
  without a valid label.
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
  aren't governed.

If someone else creates a name before the controller does, the controller's
create fails, and the controller reports the conflict instead of taking the
object over.

A workspace is managed when a namespace that the controller serves maps to it.
Workspaces that no labeled namespace uses aren't affected.

#### Other managers

Without configuration, the controller is the only manager. To let another
service, such as one that creates a provider for each user session, write in
the workspace, create an `OpenShellWorkspace` with the workspace's name. It's
cluster-scoped, so tenants with access only to their namespace can't grant
themselves access:

```yaml
apiVersion: sandbox.openshell.ai/v1alpha1
kind: OpenShellWorkspace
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
- **`provider` and `subject`** identify the caller the way the gateway's
  authentication does: the client certificate CN for `mtls`, and the token's
  `sub` claim for `oidc`.
- **`scopes`** lists the kinds the manager may write: `sandboxes`,
  `templates`, or `providers`. `providers` also lets the manager attach and
  detach the providers it owns on any sandbox in the workspace, including the
  controller's. The controller leaves providers it didn't attach alone.
- Each identity can be only one manager.

#### Break glass

Operators sometimes need to stop or delete a sandbox they don't own in an
emergency. `spec.breakGlass` lists the gateway roles that may do so, and the
operations they may run on objects they don't own. The chart value
`guard.breakGlass` sets the default for workspaces without an
`OpenShellWorkspace`: role `openshell-admin`, operations `StopSandbox` and
`DeleteSandbox`. Set `operations: []` to turn break glass off. The controller
reports what happened instead of undoing it; see
[Drift detection](#drift-detection).

#### The sandbox guard

The sandbox guard enforces ownership as a gateway interceptor in the
`validate` phase, through the gateway's existing interceptor framework. It
doesn't change requests.

- **Where it runs.** It's a separate Deployment, `openshell-sandbox-guard`,
  from the controller's image and chart, with two replicas, a
  PodDisruptionBudget, and a NetworkPolicy that admits only the gateway. It
  watches the same resources as the controller, so it decides from its cache.
  It's separate from the controller so that it serves on every replica, not
  only the leader, and a controller restart doesn't block gateway writes.
- **How it's called.** The gateway registers it with
  `[[openshell.gateway.interceptors]]`, `failure_policy = "fail_closed"`, and
  a binding for each write method. The chart prints the TOML to add to the
  gateway configuration. Registration is static, so adding the guard restarts
  the gateway.
- **How it authenticates the gateway.** It serves HTTPS with a certificate
  from cert-manager, and the gateway trusts it with `tls_ca_cert_path`. Each
  call carries a short-lived token that the gateway signs. The guard checks
  its signature with the gateway's published keys, its issuer, and its
  audience, which defaults to the gateway's derived value,
  `urn:openshell:extension:interceptor:sandbox-guard`. It answers `Describe`
  without a token, because the manifest isn't secret and the gateway calls it
  before its keys are published.
- **How it knows the caller.** The gateway passes the authenticated
  principal. The guard matches its provider and subject against the
  controller's identity and the managers, and its roles against break glass.
- **How it knows the owner.** For a create, it checks the owner label in the
  request. For other writes by a manager, it reads the label from
  `current_state` when the gateway sends it, and otherwise from the gateway
  with `GetSandbox`, `GetProvider`, or `GetSandboxTemplate`, using the
  controller's credentials. A failed lookup fails closed. Callers that
  aren't managers are rejected without a lookup.
  https://github.com/ai-openshell/openshell/issues/6528 asks the gateway to
  send the current metadata, not the full object, of each object a write
  touches, including the provider of an attach or detach, so the guard
  needn't look anything up.
- **What it sees.** Today the framework lets interceptors see sandbox,
  provider, and policy writes, but not template, workspace, or membership
  writes, and it doesn't pass an object's current state. A small core change
  adds `CreateSandboxTemplate`, `DeleteSandboxTemplate`, `DeleteWorkspace`,
  `AddWorkspaceMember`, and `RemoveWorkspaceMember` to the allowed methods,
  and fills in `current_state` for updates and deletes. Until it ships, the
  guard doesn't protect templates or workspace membership, and the controller
  detects template drift.

The controller checks that the guard is active instead of trusting the chart.
Every few minutes it deletes a reserved sandbox name that never exists,
`openshell-guard-probe-<random>`, after checking that it doesn't exist. The
guard rejects the request with a
message that echoes the random value; a gateway without the guard reports
`NotFound`. The result sets `status.enforcement` on each
`OpenShellWorkspace` and the `openshell_controller_enforcement` metric.

#### Without the guard

The guard is optional. Without it, the gateway accepts any authorized write,
and the controller detects and reports changes made outside it but can't
prevent them. That suits a single team, or a first evaluation. Install the
guard where other people or services can write to the gateway.

Roles still apply either way. The controller needs the workspace admin role
to manage templates and providers.

#### Policy advisor drafts

Approving a policy advisor draft changes a running sandbox's policy. With the
guard, it's rejected for the controller's sandboxes. Without the guard, it's
reported as drift. To allow a rule for a declared sandbox, add it to the
sandbox's policy in Git.

### Drift detection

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
returns them. It checks providers and templates every few minutes, and
sandboxes from the `WatchSandbox` stream it already follows.

- **Reporting.** Each resource has an `InSync` condition with the reason, the
  controller emits a `DriftDetected` event, and the
  `openshell_controller_drift_total` metric counts each reason.
- **No automatic repair.** The controller doesn't undo drift. Without the
  guard, repairing it would start a loop with the other writer, which is the
  split-brain this design avoids. To restore the declared state, fix the
  cause and annotate the resource with `openshell.ai/reapply`; the controller
  applies the spec once and removes the annotation. A deleted sandbox is never
  recreated, so an emergency delete sticks.
- **With the guard,** drift comes only from break glass, from writes the
  guard can't see yet, or from the gateway itself, so it should be rare.

### Reconciliation, status, and deletion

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
  it. With the guard and the core change that passes `current_state`, the
  guard also rejects the delete if the ID changes between the check and the
  delete.
- **The `Ready` condition.** Each resource has a `Ready` condition,
  `observedGeneration`, `phase`, and `reason`. A sandbox also reports
  `sandboxId`, `templateRevision`, and `gatewayPhase`. `Ready` means the
  gateway accepted the spec. It stays `True` while the sandbox is stopped,
  suspended, or completed, so stopping a sandbox doesn't change GitOps health.
  Error and unknown phases set it to `False`. Whether the agent is running is
  a separate condition; see [Sandbox availability](#sandbox-availability).
- **Errors.** Resources report reasons such as `TemplateNotFound`,
  `PolicyInvalid`, `SecretNotFound`, `SecretsForbidden`, `WorkspaceConflict`,
  `WorkspaceNotFound`, `WorkspaceForbidden`, `NamespaceNotEnabled`, and
  `CreateRejected`. The
  controller's `/readyz` endpoint reports problems an administrator must fix.
- **Load.** While a sandbox starts or stops, the controller follows the
  gateway's `WatchSandbox` stream, so `gatewayPhase` updates within seconds.
  It checks other sandboxes every 2 minutes, writes status only when it
  changes, and reconciles at most 16 resources at a time. A flag turns off
  `gatewayPhase`, so stopping and starting sandboxes causes no status writes.

### Sandbox availability

`Ready` doesn't show that the agent is running: a process can crash and
restart, or run without the policy or credentials it needs. Each
`OpenShellSandbox` has a second condition, `Available`, like a Deployment's.
GitOps health checks read `Available` instead of `Ready`.

The controller sets `Available` from the `WatchSandbox` stream it already
follows, so it adds no gateway calls. `Available` is `True` when:

- The sandbox phase is `READY`.
- `current_policy_version` matches the policy the controller applied.
- Every attached provider is ready.
- Every endpoint in `endpoint_statuses` last succeeded. The gateway checks
  these passively for tool servers, such as MCP over HTTP.
- `restart_count` hasn't increased for `spec.minReadySeconds`, 30 seconds by
  default.

Otherwise it's `False`, with a reason such as `CrashLooping`,
`PolicyNotLoaded`, `ProviderNotReady`, or `EndpointUnreachable`. A stopped,
suspended, or completed sandbox reports `True` with reason `Stopped`,
`Suspended`, or `Completed`, so stopping a sandbox doesn't change application
health.

`OpenShellSandboxTemplate` status reports how many sandboxes run the latest
revision and how many of them are `Available`, so a GitOps tool can wait for
a template change to roll out.

Health checks should read `Available` only when `observedGeneration` matches
the resource's generation: a Lua health check in Argo CD, or a CEL expression
in `healthCheckExprs` in Flux 2.5 and later. To test the agent with a real
request, such as a test prompt, run a hook once per application, for example
an Argo CD PostSync Job or a Flux post-deployment test that calls
`openshell sandbox exec`.

### Secrets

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
  deletes its RoleBindings in no particular order. If the controller's access
  to its own resources were namespaced, it could lose it before removing its
  finalizers, and the namespace would never finish deleting. The cluster-wide
  grant covers only `sandbox.openshell.ai` resources and namespaces. Deleting
  resources doesn't need Secrets.

Refresh material that many providers share, such as one OAuth client secret,
belongs in workspace secrets from
[RFC 0024](../0024-workspace-secrets/README.md). A resource for them can
follow once that RFC lands.

### Packaging and operations

The controller ships as a container image and a Helm chart from the
`ai-openshell/kubernetes-controllers` repository. The chart installs
the CRDs, which it keeps on uninstall, the controller's RBAC, optional
ClusterRoles for platform engineers and developers, the admission policy, and
a Deployment with leader election and a readiness probe. The controller
reloads rotated gateway credentials without a restart. With `guard.enabled`,
the chart also installs the sandbox guard and its Certificate, and its notes
print the gateway configuration that registers the guard.

```shell
helm install openshell-controller charts/openshell-sandbox-controller \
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
   operator proposed in <https://github.com/ai-openshell/openshell/issues/5847>.
   The operator installs the gateway's Helm chart, so it releases whenever
   that chart changes, which is more often than the sandbox controller:

   ```text
   kubernetes-controllers/
   ├── go.work                     joins the modules for local development
   ├── Makefile                    runs a target in every component
   ├── sandbox-controller/         module …/kubernetes-controllers/sandbox-controller
   │   ├── api/v1alpha1/           sandbox.openshell.ai
   │   ├── cmd/  internal/  config/
   │   ├── chart/                  openshell-sandbox-controller
   │   └── Dockerfile
   ├── gateway-operator/           module …/kubernetes-controllers/gateway-operator
   │   ├── api/v1alpha1/           operator.openshell.ai
   │   └── chart/                  pins the gateway chart version it installs
   ├── tools/                      module that pins controller-gen for every component
   ├── test/e2e/                   a suite for each component, and one for both together
   ├── examples/
   └── hack/                       scripts that every component uses
   ```

   - **Releases.** A tag such as `sandbox-controller/v0.1.0` publishes that
     component's image and chart, and it's also the Go module version tag.
   - **Reuse.** Components never import each other: CI builds each module
     with `GOWORK=off`, and a lint rule blocks such imports in the workspace.
     Code that isn't specific to Kubernetes, such as dialing the gateway and
     reloading rotated credentials, moves to the Go SDK. A shared module
     holds Kubernetes helpers only once a second component needs them.
     Components use each other through published images and charts.
   - **CI.** One reusable workflow checks a component: build, tests, lint,
     generated files, the chart, and the image. CI runs it for each component
     that a change touches, or for all of them when shared files such as
     `hack/` or `tools/` change. A single job reports the result, for branch
     protection.
   - **End-to-end tests.** They share the kind, cert-manager, and gateway
     setup, and run against a released gateway.
2. **Controller.** Add the three resources, the request journal, namespace
   opt-in, Secret handling, status streams, the `Available` condition,
   template rollout status, `templateUpdatePolicy`, leader election, and
   credential reload, with controller-runtime. Test reconciliation against
   a fake gateway, including lost responses, restarts, rejected changes, and
   deletion.
3. **Drift detection.** Record the applied policy version and provider
   configuration in `status.applied`, add the `InSync` condition, the
   `DriftDetected` event, the metric, and the `openshell.ai/reapply`
   annotation.
4. **Sandbox guard.** Add `OpenShellWorkspace`, the guard Deployment, and the
   enforcement probe. Test that only owners can write in a managed workspace,
   that break glass works, that unmanaged workspaces are unaffected, and that
   the controller reports `DetectOnly` without the guard.
5. **Packaging.** Add the controller image and the
   `openshell-sandbox-controller` chart. CI checks that the chart's CRDs and
   RBAC match the code. A Helm test in kind covers install, leader failover,
   credential rotation, namespace opt-in, the guard, and readiness.
6. **Core.** In the core repository, let interceptors see
   `CreateSandboxTemplate`, `DeleteSandboxTemplate`, `DeleteWorkspace`,
   `AddWorkspaceMember`, and `RemoveWorkspaceMember`, and fill in
   `current_state` for updates and deletes. Add a Kubernetes sandbox
   resources page to the core docs that links to the controller's docs, and
   rows in the `debug-openshell-cluster` skill. Nothing else in the gateway
   changes.
7. **End-to-end tests.** Run the full stack in a kind cluster with a network
   plugin that enforces NetworkPolicy, such as Cilium. Check that the
   sandbox's workload pod can't connect out directly, that deleting a
   namespace removes its gateway objects, that drift is reported, and that
   Argo CD reports sync, health, self-heal, and prune correctly. Once the
   gateway operator exists, it installs the gateway for these tests.

Possible follow-ups after the first release:

- **Warm pools.** Template startup settings, with the revision rules in
  [Resources](#resources).
- **Gateway-native managers.** Ownership recorded and enforced in the
  gateway, with the same `managers` fields as `OpenShellWorkspace`; see
  [Workspace managers in the gateway](#workspace-managers-in-the-gateway).
- **Adopting a workspace.** Taking over a workspace that people already use,
  with its existing objects.
- **Policy validation.** A gateway RPC that validates a sandbox policy
  without applying it. Until then, the controller checks policies with the
  same rules as the CLI's policy parser.
- **`Recreate`.** A `templateUpdatePolicy` value for template changes that
  `UpdateSandbox` can't apply.
- **A read-only runtime view.** A `SandboxRuntime` resource in its own API
  group, such as `runtime.openshell.ai`, served by an aggregated API server
  that reads live state from the gateway, like metrics-server serves
  `PodMetrics`. It would show phase, restarts, endpoints, and sandboxes that
  the controller doesn't manage, such as session sandboxes, without etcd
  writes. It would replace `gatewayPhase`.

  It's deferred because an aggregated API server is in the cluster's
  discovery path. While it's down, discovery for its API group fails, clients
  that list all API groups report errors, and namespace deletion stops with
  `NamespaceDeletionDiscoveryFailure`. CRDs don't have this problem, because
  kube-apiserver serves them. The server would need:

  - At least two replicas, a PodDisruptionBudget, and anti-affinity.
  - To keep serving when the gateway is down, returning stale or empty data
    with a condition instead of an error.
  - Read-only access, which avoids admission and writes.
  - Delegated authentication, SubjectAccessReview authorization, and an
    exclusion for its API group in GitOps tools.

  The first release doesn't need it: `Available` and `gatewayPhase` cover
  status.

The API starts at `v1alpha1`, so fields can change before `v1beta1` without
conversion webhooks. Moving to `v1beta1` needs a load test that confirms the
numbers in [Risks](#risks).

## Risks

- **Two copies of the spec.** Kubernetes stores the declared spec, and the
  gateway stores what it applied. With the guard, only owners write, and break
  glass still makes them differ. Without the guard, anyone with access can.
  Either way, the controller reports the difference instead of undoing it.
- **The guard is in the write path.** The guard fails closed, so while it's
  unavailable the gateway rejects every write that it's bound to, in every
  workspace, not only managed ones, and the gateway doesn't start. Two
  replicas, a PodDisruptionBudget, and a short timeout reduce this. The
  guard's docs describe how to remove its registration in an emergency.
- **The guard sees only what the framework passes.** Until the core change
  ships, template and membership writes aren't guarded, and a sandbox replaced
  between the controller's ID check and its delete isn't caught.
- **Deletion depends on the controller.** Finalizers block deletion until the
  controller removes the gateway object, so a controller outage blocks
  namespace deletion. A create that the gateway rejected or never received
  releases its finalizer without a gateway call, and the controller README
  documents manual recovery. Removing a finalizer by hand leaves the gateway
  object behind.
- **The namespace label grants a workspace.** Anyone who can label namespaces
  chooses which workspace their resources reach, and with the guard, locks
  other writers out of the names those resources declare. The one-namespace-per-
  workspace rule, the label selector, and admission control on namespace
  labels limit this. Secret access needs a separate RoleBinding.
- **etcd and gateway load.** The implementation stores about 2.8 KB per
  sandbox resource and makes 7 Kubernetes writes from creation to `Ready`,
  then none. 10,000 declared sandboxes would use about 28 MB of etcd and about
  83 gateway checks a second. Each sandbox on the Kubernetes driver already
  has a Pod and an `agents.x-k8s.io/Sandbox` object, so this adds little.
  On-demand sandboxes stay out of Kubernetes. A load test must confirm these
  numbers.
- **Some errors appear after apply.** Errors that only the gateway detects,
  such as an invalid policy, appear as conditions rather than `kubectl apply`
  failures. The CRD schema and CEL rules catch structural errors at
  admission.
- **More to maintain.** The project takes on a controller, a chart, a second
  repository in Go, and a Kubernetes API with compatibility commitments once
  it leaves alpha. The controller uses only the published Go SDK, so a gateway
  API change reaches it through an SDK release.

## Alternatives

### An aggregated API server in the gateway

Proposed in <https://github.com/ai-openshell/openshell/issues/5062>. It stores
nothing in etcd and has one source of truth. But a cluster can register only
one server per API group and version, so it can't serve several gateways. If
the gateway is down, discovery and namespace deletion stop, and watch,
server-side apply, and admission need custom work. An aggregated server suits
a read-only runtime view, not the declared spec; see the follow-ups in
[Implementation plan](#implementation-plan).

### The driver's `agents.x-k8s.io/Sandbox` objects

The Kubernetes driver already creates these objects, but they describe pods,
the driver owns them, and they exist only on the Kubernetes driver. They can't
hold policy, providers, or templates, and editing them would bypass the
gateway.

### The controller in Rust, in the core repository

An earlier prototype took this approach. Building the controller with the gateway
catches API changes in one CI run and reuses the gateway's policy parser. But
the controller and a gateway operator should release separately from the
gateway, and the Rust crates aren't published, so a separate Rust repository
would pin git dependencies on the core repository. The Go SDK is published
and versioned, and Go with controller-runtime is the usual toolchain for
Kubernetes controllers and operators.

### One Go module for every component

One module is simpler: one `go.mod`, one CI job, and shared packages under
`internal/`. But the gateway operator follows the gateway's Helm chart and
releases more often than the sandbox controller. In one module, a Go module
version would cover both, their dependency upgrades would move together, and
anyone importing the sandbox API would also pull in the operator's
dependencies.

### Running the CLI from CI, or doing nothing

Teams can keep calling the CLI from pipelines. This needs no new code, but
gives no drift detection, self-heal, health, or admission policy, and keeps
access control in the gateway instead of namespace RBAC.

### Declarative apply in the gateway first

`openshell apply -f`, with the gateway handling retries, would also serve
users outside Kubernetes. It needs the gateway database to store declared
specs and revisions. Current demand is Kubernetes GitOps, so this RFC keeps
that work in the controller. If the gateway adds declarative apply later, it
can take over retries from the controller without changing the resources.

### Workspace managers in the gateway

An earlier version of this RFC put ownership in the gateway. Two gateway
settings, `workspace_managers` and `workspace_provisioners`, listed the
identities allowed to change each workspace. The gateway enforced them on
every write, recorded each object's creator for scoped managers, showed the
managers in `openshell workspace get`, and let the controller create
workspaces. A new `expected_sandbox_id` field made deletes safe.

That design made sense while the controller was part of the core repository
and released with the gateway: the gateway and the controller changed
together, and one release shipped both. It also has real strengths. The
check runs inside the gateway's transaction, so it sees each object's current
state and can't race, and ownership is visible to every client.

Once the controller moved to its own repository, it cost more than it gave:

- **Version coupling.** The controller would work only with gateways that have
  the settings, so its first release would wait on a core release, and every
  change to ownership would need both.
- **Core surface.** About 1,800 lines of authorization, storage, and
  configuration in the gateway, and new public fields, for a feature only
  Kubernetes users need.
- **Configuration in two places.** Managers lived in gateway TOML, which
  needs a gateway restart and isn't in Git with the namespace.

The layered design keeps the core unchanged except for the interceptor
change, works with released gateways, keeps ownership in Kubernetes
resources next to what they govern, and makes enforcement a choice instead of
a requirement. Its costs are the guard in the write path and the race that
the interceptor change closes. Gateway-native managers remain a follow-up,
with the same fields as `OpenShellWorkspace`, if users outside Kubernetes
need them.

### Name prefixes for scoped managers

An earlier draft gave each scoped manager a required `namePrefix` and decided
ownership from the name alone. That needed no gateway lookups and worked with
released gateways. It turned names into an access-control mechanism: every
manager had to follow a naming rule, administrators had to keep prefixes from
overlapping, and nothing recorded the owner on the object. A later draft
judged the controller's objects by the names its resources declare and other
managers' objects by label, which was two rules for one question. Gateway
objects already carry labels, and tools that manage OpenShell from Git
already record ownership in them, so every object now carries an immutable
owner label.

### A policy engine instead of the guard

Kyverno, Gatekeeper, and ValidatingAdmissionPolicy check Kubernetes requests,
not gateway API calls, so they can't stop a CLI write. Cedar in OpenShell
evaluates sandbox policy, not gateway authorization. A general policy engine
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
  It would apply `templateUpdatePolicy` to its members, so it would need
  rollout controls, such as how many members to update at a time.
