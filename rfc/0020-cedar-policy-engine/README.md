---
authors:
  - "@vishwa-raman"
state: review
links:
  - https://github.com/ai-openshell/openshell/issues/4411
  - https://github.com/ai-openshell/openshell/issues/4474
  - https://github.com/ai-openshell/openshell/issues/4610
  - https://github.com/ai-openshell/openshell/issues/6088
  - https://github.com/ai-openshell/openshell/pull/4564
---

# RFC 0020 - Cedar as an Alternate Sandbox Policy Language

## Summary

A sandbox policy can be written in [Cedar](https://www.cedarpolicy.com/)
instead of YAML. You choose the format once per sandbox: a `.cedar` file
makes it a Cedar sandbox; anything else stays YAML, unchanged and still
evaluated by Rego. A Cedar sandbox is decided by Cedar alone: which outbound
connections a process may open, which requests it may make on an inspected
connection, and which filesystem paths it may read or write. OpenShell
accepts only Cedar policies it can enforce exactly as written and rejects the
rest when they are submitted. Settings that configure inspection rather than
grant access, such as middleware and MCP revisions, are separate fields of
the policy message, outside the Cedar text.

The gateway composes each Cedar sandbox's effective policy from layers: a
gateway-wide Cedar policy, the sandbox's own policy, permits granted to it
incrementally, and endpoints denied to it incrementally. It analyzes Cedar
policies symbolically, for every request the schema admits, and approves a
proposed grant on its own when the grant falls inside the ceilings an
operator set for the gateway and the sandbox's workspace. Cedar is available
in development builds only. One gap remains in mixed deployments: a gateway
released before Cedar support ignores a Cedar policy and accepts the request
as an empty YAML policy, under which attached providers open their
endpoints (see [Open questions](#open-questions)).

The reason is expressiveness that stays analyzable: authors can write
conditions the YAML structure never anticipated, and every policy remains
open to the kind of decidable analysis the policy prover gives YAML (see
[Motivation](#motivation)). [Implementation plan](#implementation-plan) lists
what is implemented and what is planned.

## Motivation

A YAML sandbox policy is a document with a fixed structure: filesystem
paths, process identity, and network rules that pair binaries with endpoints
and attach request rules to each endpoint. The Rego evaluator
(`sandbox-policy.rego`) gives that structure its meaning, and the
[policy prover](https://github.com/ai-openshell/openshell/blob/main/docs/how-it-works/policies/prover.mdx)
gives it analysis: an SMT encoding of the YAML model that answers "does this
candidate stay within this boundary" and "does this proposal add only safe
access", with a counterexample request when either answer is no. That capability is
real, it gates auto-approval of agent-authored proposals, and it stays.

The limit is the structure itself. Every policy has to be one of the shapes
the schema anticipates. Policies that depend on conditions outside those
shapes cannot be written at all: authorization conditions that combine
attributes of the caller, the resource, and the request in ways no single
field encodes, or temporal conditions such as access that is valid only after
an approval or only within a window. Each time such a need appears, the only
way to meet it inside YAML is a new field, new Rego to evaluate it, and a new
prover model to analyze it, and the three have to be kept in agreement by
hand. The prover models filesystem, process, Landlock, L4 connections,
and REST rules, and reports `unsupported` for GraphQL, MCP, JSON-RPC,
WebSocket, query parameters, and audit endpoints: the model trails the
evaluator feature by feature.

The direct way to add expressiveness is to let authors write Rego. That gives
arbitrary conditions at the cost of analysis. Rego is a general-purpose
language, OpenShell cannot control what authors write, and there is no
decidable procedure that answers inclusion or reachability questions about an
arbitrary Rego program. The prover's guarantees would end where user-written
Rego begins.

Cedar sits between the two. A Cedar policy is a condition over a principal,
an action, a resource, and a request context, validated against a schema, so
authors can express conditions the YAML structure never anticipated. The
language is decidable by construction: no loops, recursion, or user-defined
functions; every evaluation terminates; and its symbolic compiler reduces any
policy set to SMT with an encoding proved sound and complete in Lean.
The proof stops at a few operators the Lean development maps to SMT through
a trusted code-generation pass instead. `like`, including the delimited form
every host and path glob here uses, is one of them, so an analysis's glob
matching is trusted rather than proved. Analysis therefore applies to whatever an author writes, not only to the
shapes a hand-built model covers, and it applies to the policy that is
enforced, because the compiler and the evaluator share one specified
semantics. That is also why a Cedar sandbox enforces the Cedar text itself:
a policy derived from YAML by translation would move the question to the
translator.

Cedar is also the base for temporal policies.
[Dogwood](https://github.com/dogwood-policy/dogwood) extends Cedar with
`when temporal { ... }` conditions over the history of events the authorizer
has seen ("permit this call only if the same principal was approved within
the last hour", "deny after a logout until the next login") and with
information providers, values computed on demand that a condition may
consult. It lowers to Cedar and evaluates with the Cedar engine. Adopting
Cedar as a sandbox policy language is the step that makes those policies
reachable later without another change of language.

This RFC does not restate Cedar; see:

- The language guide and reference: [docs.cedarpolicy.com](https://docs.cedarpolicy.com/),
  in particular [policy syntax](https://docs.cedarpolicy.com/policies/syntax-policy.html)
  and [operators](https://docs.cedarpolicy.com/policies/syntax-operators.html),
  which covers `like`, `in`, `contains`, `containsAll`, and `containsAny`.
- The design paper, "Cedar: A New Language for Expressive, Fast, Safe, and
  Analyzable Authorization" ([doi:10.1145/3649835](https://doi.org/10.1145/3649835)).
- The implementation, [cedar-policy/cedar](https://github.com/cedar-policy/cedar),
  and its Lean model, [cedar-policy/cedar-spec](https://github.com/cedar-policy/cedar-spec).

## Non-goals

- Changing the YAML path. It remains the default and behaves as before.
- Translating YAML to Cedar automatically, or running both engines on one
  sandbox.
- Letting providers grant access on Cedar sandboxes. They supply credentials
  only; this can be revisited.
- SQL policy. OpenShell does not inspect SQL traffic for either format.
- Syscall policy. Seccomp filtering is a fixed runtime control for both
  formats, not authored policy.
- Changes to upstream Cedar. The language features OpenShell needs are
  developed with the Cedar team in `ai-openshell/cedar`, OpenShell's Cedar in
  its CNCF workspace, and proposed upstream separately.
- Temporal or history-dependent policies. This RFC adopts Cedar; a
  Dogwood-based proposal for temporal policies would build on it later.
- Changing the policy prover's YAML model. Cedar policies are analyzed with
  Cedar's symbolic compiler at the gateway instead (see
  [Composing Cedar policies at the gateway](#composing-cedar-policies-at-the-gateway)).

## Proposal

### What changes for a policy author

| | YAML | Cedar |
|---|---|---|
| Policy file | `.yaml`, `.yml`, or any other extension | `.cedar` (any case) |
| Create | `openshell sandbox create --policy p.yaml` | `openshell sandbox create --policy p.cedar` |
| Replace on a live sandbox | `openshell policy set` | `openshell policy set` with a `.cedar` file replaces the Cedar text and keeps the fields set through the API (below) |
| Incremental edits | `openshell policy update`, policy advisor proposals | Grant permits with the `AddCedarPermits` operation and deny endpoints with `DenyNetworkRequests`, through the API; each change writes a policy revision, as YAML's incremental edits do (see [Composing Cedar policies at the gateway](#composing-cedar-policies-at-the-gateway)) |
| Middleware | `network_middlewares:` in the policy | The `network_middlewares` field beside the Cedar text, set through the API; the CLI does not set it yet |
| Inspection settings (`tls: skip`, MCP revisions, body limits, persisted queries) | Fields on the endpoint | The `endpoint_settings` field, set through the API |
| `process:` section | Set in the policy | The `process` field, set through the API, same schema and validation |
| `landlock:` section | Set in the policy | The `landlock` field (`compatibility`), set through the API and kept by `openshell policy set`; filesystem paths come from `ReadFile` and `WriteFile` permits |
| Attached providers | Grant access to their endpoints and supply credentials | Supply credentials only; your policy must allow the endpoints |
| Gateway-wide policy (`openshell policy set --global`) | A YAML policy that replaces every YAML sandbox's policy | A Cedar policy composed with every Cedar sandbox's own policy; the gateway-wide YAML policy never applies to a Cedar sandbox (see [Composing Cedar policies at the gateway](#composing-cedar-policies-at-the-gateway)) |
| Policy templates | Supported | Not supported |
| Format of a sandbox | — | Fixed for the sandbox's lifetime; recreate to switch |
| Gateway and runtime versions | Any | Development builds of both; a gateway without Cedar support rejects a Cedar policy, the gateway withholds a Cedar policy from a runtime that does not advertise support, and a gateway released before Cedar may ignore it (see [Open questions](#open-questions)) |
| View the policy | `openshell policy get <name> --base` | `openshell policy get <name> --base` prints the Cedar text; `--full --output json` adds middleware, endpoint settings, `process`, and provider credential rules |

Validation happens twice with the same checks: at the gateway when the policy
is submitted, and in the supervisor when it is loaded. The CLI and SDKs do not
link the Cedar engine; they read the `.cedar` file, send its text as is, and
show the gateway's error when it rejects the policy. Load-time warnings are
logged by the supervisor as OCSF configuration events but not returned to
clients (see [Open questions](#open-questions)). A policy OpenShell cannot
enforce exactly is rejected with the reason, never loaded with part of its
meaning dropped. Rejected revisions on a live sandbox follow the gateway's
`policy_validation_failure_mode`, as for YAML.

A policy replacement is the whole policy message, and a `.cedar` file carries
only the Cedar text. `openshell policy set` with a `.cedar` file therefore
reads the sandbox's current revision and keeps its `landlock`, `process`,
`network_middlewares`, and `endpoint_settings`, replacing only the Cedar text.
An API client keeps those fields the same way: it reads the typed stored
policy from `GetSandboxPolicyStatus` (`revision.policy`), changes only
`cedar_policy.source`, and sends that `SandboxPolicy` through the
`UpdateConfig` RPC with `expected_resource_version` set to the sandbox's
resource version it read, so a change made in between fails the update
instead of being overwritten. The CLI does not send it yet
([#6598](https://github.com/ai-openshell/openshell/issues/6598)). The CLI's JSON view is not a substitute: it omits
`landlock`. Grants and denials are kept apart from the stored policy, so a
replacement leaves them in place.

### Composing Cedar policies at the gateway

The gateway mediates every policy change. Supervisors, their extensions, and
agents inside a sandbox propose changes, directly, through the CLI, or
through an MCP server that exposes the gateway's capabilities, and only the
gateway applies them. Supervisors hold no policy state of their own.

**Layers.** A Cedar sandbox's effective policy is the union of four policy
sets, composed in this order:

1. the gateway-wide Cedar policy;
2. the sandbox's own Cedar policy, the one `openshell policy set` replaces;
3. the sandbox's grants, permits added to it incrementally;
4. the sandbox's denials, compiled into `forbid` policies.

Cedar evaluates a policy set without regard to order, and a `forbid` in any
layer overrides a `permit` in any layer, so the union needs no merge rules
and policies need no ids: the gateway concatenates the layers. It composes
them when it delivers a sandbox's configuration, as it composes provider
rules. A change to the sandbox's own policy, its grants, or its denials
writes a sandbox policy revision, as YAML's incremental edits do, and a
change to the gateway-wide policy writes a gateway-wide revision. The
supervisor receives an ordinary Cedar policy. `openshell policy get
<name> --base` shows the sandbox's own layer, and `--full` shows the
composed text.

**Gateway-wide Cedar policies.** The gateway holds one gateway-wide policy,
YAML or Cedar, in the slot `openshell policy set --global` writes, and the
get, delete, and history commands work for both. Replacing it with a policy
of the other format is rejected until the current one is deleted, because
it would silently remove the gateway-wide policy from every sandbox of the
current format. A gateway-wide Cedar policy carries Cedar text only: middleware,
endpoint settings, `process`, and Landlock settings stay with each sandbox.
Its permits give every Cedar sandbox a baseline, and its forbids are
fleet-wide guardrails no sandbox can remove: the gateway marks each enforced
`forbid` `@guardrail` when it composes the layer, and a request a guardrail
denies is blocked on every path, including a path the sandbox's own policy
puts in audit mode, where other denials are logged and forwarded. That holds
when the guardrail matches only one combination of a request's repeated
query values or one of its GraphQL operations, after another policy denied
an earlier one. Each format's gateway-wide
policy applies only to sandboxes of that format, so a Cedar sandbox never
receives the gateway-wide YAML policy, on first launch, on restart, or while
it runs, and a sandbox's format holds for its lifetime. Unlike a
gateway-wide YAML policy, which replaces each YAML sandbox's policy and
refuses its incremental edits and approvals while it is set, a gateway-wide
Cedar policy leaves each sandbox's own layers editable. Before accepting a
change, the gateway checks every Cedar sandbox's composed policy, and
rejects the change, naming the sandboxes, if any would be invalid or would
lose a filesystem grant. It also rejects a change that would make an
endpoint inspected for a sandbox that can connect to it but has no
`HttpRequest` permit for it, because every request there would then be
denied. A gateway-wide `forbid` on `HttpRequest` is such a change wherever
it names an endpoint that was not inspected, since naming an endpoint in a
deciding `HttpRequest` policy makes it inspected. A guardrail on requests
therefore comes with permits for the requests that remain allowed, such as
`GET` beside a `forbid` on `POST`, in the gateway-wide policy or in each
sandbox's. A denial avoids this by forbidding only the connection.

**Grants and denials.** `UpdateConfig.merge_operations`, which carries
incremental edits for YAML sandboxes, carries two operations for Cedar
sandboxes. While Cedar is development-only they are available through the
API and SDKs, not as CLI flags, following the rule that experimental
configuration gets no CLI flags. A Cedar sandbox rejects the YAML merge
operations.

- `AddCedarPermits { source }` grants access. `source` holds one or more
  `permit` policies; a `forbid` is rejected, since narrowing is what denials
  are for. Each permit is validated with the checks a submitted policy gets,
  including that it composes with the other layers into a policy OpenShell
  can enforce exactly. A granted permit may carry `@id`,
  `@transport("tcp")`, and `@enforcement("staged")`. `@path`, `@protocol`,
  and `@enforcement("audit")` are rejected, because they change how an
  endpoint's existing traffic is inspected or enforced, which only the
  sandbox's own and gateway-wide policies declare; the ceiling check reads
  permits, not inspection. A granted `HttpRequest` permit takes the protocol
  its path already declares, so a tool or field grant works on an endpoint
  an operator declared MCP or GraphQL. An enforced grant on an audit-only
  path makes that path enforced.
- `DenyNetworkRequests { host, port, binary_path? }` denies an endpoint. It
  compiles to one `forbid` on the connection, `NetworkConnect`, and
  overrides every grant that would allow it: the sandbox's own, a grant, a
  host glob, and the gateway-wide policy's. Open connections to
  the endpoint close when the denial takes effect, as they do for any Cedar
  policy change. A denial never names the endpoint in an `HttpRequest`
  policy, because naming an endpoint there makes it inspected: a denial must
  not change how an endpoint's traffic is handled, and a native TCP endpoint
  cannot be inspected at all. With a binary, it denies that binary and every
  process it launches, matched the way permits match a binary: by path, as
  an ancestor, through a symlink alias, or by glob. Matching by path makes a
  binary denial a way to quiet one tool, not a revocation: a workload can
  copy the binary to another path when another grant allows the endpoint.
  Revoking access means denying the endpoint without a binary. Hosts must be literal
  names or addresses, so the generated text cannot match more than was
  named.

The gateway stores each grant and each denial as its own record with an id
the gateway assigns, scoped to the sandbox's id and apart from its policy
revisions. Grants and denials are listed and removed by those ids. Each
change writes a revision of the sandbox's policy whose own text is
unchanged and whose provenance records the request, so the sandbox's
history, its load status, and waiting for a change to load work as they do
for YAML. `openshell policy set` keeps grants and denials, deleting the
sandbox or its workspace deletes them, and a sandbox created later under
the same name has a new id and starts without them. A sandbox
holds at most 256 denials and a bounded number of grants, so the composed
policy stays within the source limits. The records a change adds are
created in the same transaction as the revision that records it, so neither
commits without the other.

Whenever any layer changes, whether a grant, a denial, the sandbox's own
policy, or the gateway-wide policy, the gateway composes the whole policy it
would deliver to each affected sandbox and checks it as it checks a
submitted policy. A change the supervisor could not load is refused, naming
the sandboxes for a gateway-wide change, instead of being delivered.

A denial differs on purpose from YAML's remove operations, which take out
only the grant they name, so other grants of the same endpoint keep working.
A `forbid` cannot remove one clause of a permit, only deny a shape, and
editing the sandbox's own text would give that layer two authors. Denying is
what an operator revoking access means, it covers grants the sandbox does
not own, such as gateway-wide ones, and it can only narrow access. Landlock
cannot revoke filesystem access from a running process, so denials cover
the network only. One rule holds for every layer: a change that would
remove a filesystem path from a running sandbox's composed policy is
rejected, as a live YAML update that removes one is, so removing a grant
that holds a filesystem permit is refused while the sandbox runs. Accepting
such a removal, keeping the running sandbox's Landlock paths, and reporting
the revision as pending restart is a possible enhancement for both formats.

**Symbolic analysis.** The gateway answers questions about Cedar policies
for every request the schema admits, not for samples, with Cedar's symbolic
compiler (`cedar-policy-symcc`) and the cvc5 SMT solver. The first question
is inclusion: does everything one policy set allows, another allow too? An
answer is either proved or comes with a concrete counterexample request.
Analysis never sits on the enforcement path. Supervisors decide requests
with the Cedar engine; the solver runs only when a policy change is
proposed or checked. Checks are bounded: a fixed number run at once, each
waits a bounded time for its turn, and the solver is stopped at a time
limit. Parsing and symbolic compilation run inside the same slot and time
limit, after the policy text passes the engine's source bounds, with the
stack the engine gives text of that shape. A gateway without the solver reports analysis unavailable and
enforces policy as before.

cvc5 runs as a separate program the gateway starts per check, never as a
linked library. The gateway image ships it at `/usr/libexec/openshell/cvc5`,
built from source in the non-GPL configuration: cvc5 (BSD) with CaDiCaL
(MIT) and SymFPU (BSD) compiled in, without LibPoly or editline, and GMP
(LGPL-3.0) linked dynamically and shipped unmodified beside it, as glibc
is. The build fails if the solver links anything else. The project's
prebuilt static binaries link GMP, glibc, LibPoly, and libedit statically,
and Debian's package is built with GPL options, so neither is used.

**Ceilings and automatic approval.** A ceiling is a Cedar policy set read as
an upper bound: its permits mark what may be granted, its forbids carve out
exceptions, and it grants nothing itself. Automatic approval uses the
switch YAML uses, `proposal_approval_mode`, where the gateway's setting
overrides a sandbox's and only `auto` enables it. With `auto`, a grant that
falls inside every ceiling that applies to the sandbox is approved
automatically: containment in the ceilings plays the role the prover's "no
new findings" plays for YAML. Without `auto`, or without a ceiling,
an operator approves. Ceilings exist at two levels, the gateway and the workspace, the
tenant boundary every sandbox belongs to. Each is stored as one record keyed
by scope, and only operators write them. A sandbox's ceiling is the
intersection of the ceilings above it, checked one at a time, so it is
never computed. Supervisors are not a level: they are placement and
high-availability units, and a sandbox can move between pool members.

A check reads the policy that is enforced: the composed layers without staged
policies (`@enforcement("staged")`), which the runtime leaves out of
authorization. Checking text that includes them could approve a grant
against a policy that does not run.

The check scales with proposals, not with sandboxes or traffic. If a
sandbox's policy lies inside its ceilings and a new permit does too, the new
policy does, because a permit adds only the requests it matches. So the
gateway checks only the proposed permits against each ceiling, at a cost set
by the proposal's size rather than the policy's. Containment alone is not
enough where a ceiling limits requests: a `NetworkConnect`-only grant fits
inside a ceiling that permits the connection and only `GET` requests, yet
on an endpoint nothing inspects it gives an uninspected connection. So
where a ceiling's `HttpRequest` policies name an endpoint, a grant falls
inside the ceiling only if, once the grant is added, the endpoint stays
inspected and enforced on every path the grant reaches. Inspection alone is
not enough: an audit path forwards the requests it denies, so a
`NetworkConnect` grant on an endpoint whose only `HttpRequest` permit is in
audit mode would let through a `POST` the ceiling does not permit. The
gateway compiles each ceiling
once per version, caches answers by ceiling and permit, and decides common
shapes, such as an exact endpoint a ceiling names, without the solver. A
check that is busy, times out, or has no solver sends the proposal to a
human; it never blocks delivery or enforcement.

An automatic approval is bound to the inputs it checked: the version of each
ceiling, the schema, the permit, and the solver for containment, and, for
the inspection condition, which reads the composed policy, the sandbox's
policy revision and the gateway-wide revision, since a gateway-wide change
writes only the latter. It records them, and cached containment answers are
keyed by the first four. The grant commits only if those ceiling versions
and both revisions are still current, in the same transaction as the revision it
writes; otherwise the gateway checks again or sends the proposal to a
human.

Lowering a ceiling can leave existing grants outside it. By default the
gateway flags them for review; a ceiling can instead ask for them to be
removed automatically. Automatic removal follows the removal rules below and
flags each grant it cannot remove: one whose removal counts as widening, and
one holding a filesystem permit while the sandbox runs. A denial cannot stand in for them: it forbids a
whole connection, so it would also cut access the ceiling still allows,
such as `GET` on an endpoint whose `POST` the ceiling dropped, and it has
no filesystem form.

**Proposals.** Agents in a Cedar sandbox propose access through the policy
advisor's draft flow, as on a YAML sandbox. A proposal for a Cedar sandbox
carries Cedar permit text, which the supervisor writes, rather than a YAML
rule, in a new field of `PolicyChunk` and of the draft edit request (see
[Architectural decisions](#architectural-decisions)), and
goes through the same lifecycle (pending, approved, rejected,
edited, undone) and the same approval commands. Approving it adds a grant,
and undoing it removes the grant.

**Who can change what.**

- A sandbox identity can propose changes only to its own sandbox, and never
  to the gateway-wide policy or a ceiling.
- A change that only narrows access can be approved automatically: a
  denial, or the removal of a grant that leaves every endpoint the sandbox
  can still connect to inspected and enforced as before.
- Removing a grant that holds the last deciding `HttpRequest` policy on an
  endpoint a `NetworkConnect` permit still allows turns off inspection
  there, so the endpoint's requests are no longer decided. Removing the
  enforced grant that made an audit-only path enforced puts the path back
  in audit mode, so its denied requests are forwarded. Both count as
  widening.
- A grant is approved automatically when `proposal_approval_mode` is
  `auto` and it falls inside every ceiling that applies, and otherwise by an
  operator.
- A removal that counts as widening, and the removal of a denial, always
  need an operator. The ceiling check tests the permits a change proposes,
  and a removal proposes none; a denial also records an operator's decision
  to revoke access. Whether a grant removal narrows is decided against the
  sandbox's policy revision when it commits.
- Every change records its origin (an operator, an MCP caller, or a sandbox
  acting for an agent) in its provenance and in the OCSF configuration
  event.

### How a YAML policy maps to Cedar

A YAML `network_policies` rule bundles three decisions into one object: the
binaries that may connect, the endpoints they may connect to, and the request
rules applied once a connection is inspected. Cedar separates them into
statements on two of its four actions, all in the `Sandbox` namespace with
a `Sandbox::Process` principal:

| YAML | Cedar action | Resource | Decided |
|---|---|---|---|
| `filesystem_policy.read_only` | `ReadFile` | `Sandbox::FilesystemPath` | Once, at sandbox start, as Landlock grants |
| `filesystem_policy.read_write` | `ReadFile` and `WriteFile` | `Sandbox::FilesystemPath` | Once, at sandbox start |
| `binaries` × `endpoints` (`host`, `port`, `allowed_ips`, `protocol: tcp`) | `NetworkConnect` | `Sandbox::NetworkEndpoint::"host:port"` | Per connection, before any request is read |
| `rules`, `deny_rules`, `access`, `protocol`, `enforcement`, `path` | `HttpRequest` | `Sandbox::NetworkEndpoint::"host:port"` | Per request on an inspected connection |

The YAML endpoint fields that select *how* a request is parsed become
annotations on `HttpRequest` policies rather than conditions: `@protocol`
(`rest`, `json-rpc`, `mcp`, `graphql`, `websocket`, `websocket-graphql`),
`@path` (a per-path protocol and enforcement for one host and port),
`@enforcement("audit")`, and, on `NetworkConnect`, `@transport("tcp")`. Field
by field:

| YAML | Cedar |
|---|---|
| `host: api.github.com`, `port: 443` | `resource == Sandbox::NetworkEndpoint::"api.github.com:443"` |
| `host: "*.example.com"` | `resource is Sandbox::NetworkEndpoint` with `resource.host like("*.example.com", ".") && resource.port == 443` |
| `binaries: [{path: /usr/bin/curl}]` | `context.binary_path == "/usr/bin/curl" \|\| context.ancestors.contains("/usr/bin/curl") \|\| context.binary_aliases.contains("/usr/bin/curl")` |
| `binaries: [{path: "/usr/lib/node_modules/@openai/**"}]` | `context.binary_globs.contains("/usr/lib/node_modules/@openai/**")` (the globs that match the calling binary or an ancestor, computed per request) |
| `allowed_ips: [10.0.0.0/8]` | `context has destination_ip && context.destination_ip.isInRange(ip("10.0.0.0/8"))` |
| `protocol: tcp` | `@transport("tcp")` on the `NetworkConnect` permit |
| `access: read-only` | `["GET", "HEAD", "OPTIONS"].contains(context.method)` on `HttpRequest` |
| `rules: [{allow: {method: GET, path: /repos/**}}]` | `permit` on `HttpRequest` with `context.method == "GET" && context.path like("/repos/**", "/")` |
| `deny_rules: [{method: "*", path: "/repos/*/*/rulesets"}]` | `forbid` on `HttpRequest` with `context.path like("/repos/*/*/rulesets", "/")` |
| `query: {platform: {any: ["linux-*"]}}` | `context.query.hasTag("platform") && context.query.getTag("platform") like("linux-*", ".")` |
| `protocol: mcp`, `tool: {any: [search_web]}` | `@protocol("mcp")`, `context.jsonrpc_method == "tools/call" && context.mcp_tool == "search_web"` |
| `protocol: graphql`, `operation_type: mutation`, `fields: [createIssue]` | `@protocol("graphql")`, `context.graphql_operation_type == "mutation" && context.graphql_fields.containsAny(["createIssue"]) && ["createIssue"].containsAll(context.graphql_fields)`; the `containsAny` test rules out an empty field set |
| `enforcement: audit` (or no `enforcement`, which YAML defaults to audit) | `@enforcement("audit")` on each `HttpRequest` policy for the endpoint |
| `protocol: rest`, `enforcement: enforce` | The defaults; naming the endpoint in any `HttpRequest` policy makes it inspected |
| `include_workdir: true` | No form; list the workdir (for example `/sandbox`) explicitly |
| `process:` | The `process` field beside the Cedar text, set through the API |
| `version: 1` | No form |
| `landlock:` | The `landlock` field beside the Cedar text, set through the API |

Two rules of thumb carry most translations:

1. **Every endpoint needs a `NetworkConnect` permit, and every endpoint you
   want inspected needs at least one `HttpRequest` policy that names it, exactly
   or with a host glob.** A
   `NetworkConnect` permit on its own gives an uninspected connection, like a
   YAML endpoint with no `rules` and no `access`.
2. **Cedar denies by default and `forbid` always wins.** A YAML allow rule
   becomes a `permit`; a YAML deny rule becomes a `forbid`. Each YAML allow
   rule should be its own `permit`, because two rules joined with `||` in one
   permit can together allow a request neither allows alone (this matters for
   repeated query parameters).

Globs use Cedar's delimited `like`: `expr like("pattern", "delimiter")`. With
a delimiter, `*` matches within one segment and `**` across segments, the
same rules as YAML. Use `"."` for hosts, `"/"` for paths, and `"."` for query
values and MCP tool names. Without a delimiter, Cedar's own `like` lets `*`
cross segments, so `context.path like "/repos/*"` would also match
`/repos/a/b/c`.

### Tutorial: translating a YAML policy

This walks through the quickstart policy, which lets `curl` read the GitHub
REST API, then adds the rule forms the other examples in the repository use.
On `main`, the `e2e/cedar` suite runs Cedar policies end to end; Cedar
versions of the other examples are remaining work (see
[Implementation plan](#implementation-plan)).

#### Step 1: filesystem

```yaml
filesystem_policy:
  include_workdir: true
  read_only: [/bin, /usr, /lib, /proc, /dev/urandom, /app, /etc, /var/log]
  read_write: [/sandbox, /tmp, /dev/null]
landlock:
  compatibility: best_effort
```

```cedar
@id("filesystem/read_write")
permit (
    principal is Sandbox::Process,
    action in [Sandbox::Action::"ReadFile", Sandbox::Action::"WriteFile"],
    resource is Sandbox::FilesystemPath
)
when {
    resource in Sandbox::FilesystemPath::"/sandbox"
    || resource in Sandbox::FilesystemPath::"/tmp"
    || resource in Sandbox::FilesystemPath::"/dev/null"
};

@id("filesystem/read_only")
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"ReadFile",
    resource is Sandbox::FilesystemPath
)
when {
    resource in Sandbox::FilesystemPath::"/bin"
    || resource in Sandbox::FilesystemPath::"/usr"
    || resource in Sandbox::FilesystemPath::"/lib"
    || resource in Sandbox::FilesystemPath::"/proc"
    || resource in Sandbox::FilesystemPath::"/dev/urandom"
    || resource in Sandbox::FilesystemPath::"/app"
    || resource in Sandbox::FilesystemPath::"/etc"
    || resource in Sandbox::FilesystemPath::"/var/log"
};
```

`principal is Sandbox::Process` can be shortened to `principal`: a sandbox
has one principal type, so the line is the same on every policy. `resource in`
grants the subtree, as Landlock does; `resource ==` is rejected. There is no `include_workdir`, so the workdir is listed. `landlock`
`compatibility` is set in the `landlock` field through the API. As in YAML, the supervisor adds its
baseline runtime paths when the policy can permit a network connection, and a
live update can add paths but not remove them. File policies must be plain
subtree permits: a file `forbid`, a condition other than `||`-joined
`resource in` tests, or a principal constraint is rejected, because Landlock
cannot express it, and a permit that lists only `WriteFile` is rejected, since
a Landlock write grant includes read; list both actions.

#### Step 2: the connection

```yaml
network_policies:
  github_api:
    name: github-api-readonly
    endpoints:
      - host: api.github.com
        port: 443
    binaries:
      - { path: /usr/bin/curl }
```

```cedar
@id("github_api/connect")
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
)
when {
    context.binary_path == "/usr/bin/curl"
    || context.ancestors.contains("/usr/bin/curl")
    || context.binary_aliases.contains("/usr/bin/curl")
};
```

`@id` is an optional label. Logs, deny reasons, and the parity suite name a
policy by its `@id` when it has one, and by Cedar's positional id
(`policy0`, `policy1`, ...) otherwise. The `rule/purpose` form used here,
`github_api/connect`, is a convention that records which YAML rule a
statement came from; it is not syntax.

A YAML binary path matches the binary itself, any ancestor process, and a
symlink to it, so the Cedar condition tests all three. `context.binary_path`
is the kernel-resolved executable (`/usr/bin/python3.12`, not
`/usr/bin/python3`); `context.binary_aliases` holds the literal paths your
policies name that resolve to the calling binary or an ancestor, filled in
once the entrypoint process is known and again on each reload. A YAML binary
glob is matched against the binary and its ancestors by the supervisor, not by
Cedar: `context.binary_globs` holds the glob patterns your policies name that
match the calling binary or an ancestor, so
`context.binary_globs.contains("/usr/lib/node_modules/@openai/**")` means what
the YAML glob means while Cedar still sees literal set membership.

Naming the endpoint in the scope also makes `api.github.com` resolvable
through policy DNS, as listing it in YAML does. A host that only appears in a
`when` condition is eligible when the condition requires both `resource.host`
(exact or delimited glob) and `resource.port`, or names the endpoint with
`resource.host_port == "host:port"`; any other form fails closed.

#### Step 3: per-request rules

```yaml
      - host: api.github.com
        port: 443
        protocol: rest
        enforcement: enforce
        access: read-only
```

```cedar
@id("github_api/read-only")
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
)
when {
    (context.binary_path == "/usr/bin/curl"
     || context.ancestors.contains("/usr/bin/curl")
     || context.binary_aliases.contains("/usr/bin/curl"))
    && ["GET", "HEAD", "OPTIONS"].contains(context.method)
};
```

The one YAML rule has become two permits because it makes two decisions at
two different moments: Step 2 decides the connection before any request is
read, and this step decides each request inside it. They cannot share one
permit with `action in [NetworkConnect, HttpRequest]`: the `NetworkConnect`
context has no `method`, `path`, or `command`, so strict validation rejects
such a policy when it is submitted, and it has to be split into one policy
per action.

`protocol: rest` and `enforcement: enforce` are the defaults, so no
annotation is needed. The `read-only` preset is spelled out: Cedar has no
presets, and a `GET` condition does not also match `HEAD` as it does in
YAML. That holds for a `forbid` too: a YAML deny rule on `GET` also denies
`HEAD`, so its `forbid` must list `HEAD` as well.
`context.method` is always uppercase. The binary condition is repeated
because YAML applies the rule's binaries to its request rules too.

Adding this policy is what makes the proxy inspect connections to
`api.github.com:443`. Without it, Step 2 alone would relay them without
per-request checks.

#### Wildcard hosts

```yaml
endpoints:
  - host: "*.example.com"
    port: 443
```

```cedar
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"NetworkConnect",
    resource is Sandbox::NetworkEndpoint
)
when {
    resource.host like("*.example.com", ".")
    && resource.port == 443
    && context.binary_path == "/usr/bin/curl"
};
```

The host moves from the scope into the condition because a scope literal
names one entity and Cedar compares entity ids literally; a `*` in a scope
literal is rejected. The glob follows the YAML wildcard host rules, so policy
DNS resolves the same hosts. Request rules work on wildcard hosts too: an
`HttpRequest` policy with the same `resource.host like(...) && resource.port
== 443` conditions inspects every matching host, as a YAML wildcard endpoint
with rules does. Exact and glob entries that select one host combine their
paths, and conflicting inspection on an equally specific path is rejected at
load, as YAML rejects overlapping endpoints. A host selector, exact or glob,
is limited to 253 bytes, the length of a DNS name; a longer one is rejected
at load.

#### Path rules and deny rules

```yaml
rules:
  - allow:
      method: GET
      path: /repos/**
  - allow:
      method: GET
      path: /api/v1/download
      query:
        platform:
          any: ["linux-*", "darwin-*"]
deny_rules:
  - method: "*"
    path: "/repos/*/*/rulesets"
```

```cedar
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
)
when { context.method == "GET" && context.path like("/repos/**", "/") };

permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
)
when {
    context.method == "GET" && context.path == "/api/v1/download"
    && context.query.hasTag("platform")
    && (context.query.getTag("platform") like("linux-*", ".")
        || context.query.getTag("platform") like("darwin-*", "."))
};

forbid (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
)
when { context.path like("/repos/*/*/rulesets", "/") };
```

`context.query` holds the decoded query parameters as tags; test presence with
`hasTag` before `getTag`. When a key repeats (`?tag=a&tag=b`), OpenShell
evaluates the request once per combination of values and allows it only if no
evaluation is denied and one `permit` allows every evaluation, which is what
YAML's allow and deny matchers do. Each combination evaluates the deciding
policies that can apply to `HttpRequest`, so a request may have at most
4,096 combinations of the values of the keys those policies read, and at
most 16,384 divided by the number of those policies: 81 with 201 of them.
`NetworkConnect` and filesystem policies, denials included, are not
evaluated and do not count. A request over the bound is a hard rejection,
blocked in both enforcement modes as a malformed request is; keys that only
staged policies read do not count (see [Audit mode](#audit-mode)).

#### MCP

```yaml
endpoints:
  - host: mcp.example.com
    port: 443
    protocol: mcp
    enforcement: enforce
    mcp:
      versions: ["2025-11-25"]
      allow_all_known_mcp_methods: true
    rules:
      - allow:
          tool:
            any: [search_web, read_document]
```

```cedar
@protocol("mcp")
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"mcp.example.com:443"
)
when {
    context.mcp_method_class == "available"
    && !context.jsonrpc_response
    && (context.jsonrpc_method != "tools/call"
        || ["search_web", "read_document"].contains(context.mcp_tool))
};

@protocol("mcp")
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"mcp.example.com:443"
)
when {
    (context.method == "GET" && context.jsonrpc_receive_stream)
    || context.jsonrpc_response
};
```

```yaml
# endpoint_settings field of the policy message, set through the API
endpoint_settings:
  - host: mcp.example.com
    port: 443
    mcp:
      versions: ["2025-11-25"]
```

Each JSON-RPC call is evaluated on its own (batches are split), with
`jsonrpc_method`, `mcp_tool`, and `mcp_method_class` (`available` for a core
method of the selected revision, `extension` otherwise). Two things YAML does
implicitly are explicit here: the server-to-client receive stream and client
response frames need their own permit, and the accepted MCP revisions are an
endpoint setting rather than part of the policy. Calls not sent with `POST`
are denied before evaluation, as in YAML. A Cedar MCP endpoint reports
endpoint status (`openshell sandbox get`) as a YAML one does, under the
identity of its configured selector: the host or host glob, port, and path of
the `@protocol("mcp")` policy, or of the provider or `endpoint_settings` entry
that selects it, never the host a request happened to use.

#### GraphQL

```yaml
endpoints:
  - host: api.github.com
    port: 443
    path: /graphql
    protocol: graphql
    enforcement: enforce
    rules:
      - allow:
          operation_type: query
      - allow:
          operation_type: mutation
          fields: [createIssue]
    deny_rules:
      - operation_type: mutation
        fields: [deleteRepository]
```

```cedar
@path("/graphql")
@protocol("graphql")
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
)
when {
    context.path == "/graphql"
    && context.graphql_operation_type == "query"
};

@path("/graphql")
@protocol("graphql")
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
)
when {
    context.path == "/graphql"
    && context.graphql_operation_type == "mutation"
    && context.graphql_fields.containsAny(["createIssue"])
    && ["createIssue"].containsAll(context.graphql_fields)
};

@path("/graphql")
@protocol("graphql")
forbid (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
)
when {
    context.path == "/graphql"
    && context.graphql_operation_type == "mutation"
    && context.graphql_fields.contains("deleteRepository")
};
```

Each YAML allow rule becomes its own permit, following rule of thumb 2. A
YAML allow rule requires every top-level field to match, so the mutation
permit uses `containsAll` over the request's fields (and `containsAny` to reject an empty
set); a deny rule fires on one matching field, so the forbid uses `contains`.
Each operation in a request is evaluated separately and one denial denies the
request. Field globs (`fields: ["create*"]`) have no Cedar form; exact names
do.

The path appears twice on purpose. `@path("/graphql")` is metadata for the
relay: it gives that path its own protocol, as a YAML endpoint with `path`
does for one host and port, and it does not limit which policies apply. Every
policy for the endpoint is evaluated for every request on it, so the
condition repeats the path to scope the permit, as a YAML rule is scoped by
its endpoint's `path`. A GraphQL path is
authoritative for the requests it parses, as a YAML GraphQL endpoint is: a
permit of another path that neither reads a GraphQL field nor tests
`resource.protocol` does not allow operations parsed on this path.

#### Native TCP and address ranges

```yaml
network_policies:
  redis:
    endpoints:
      - host: redis.openshell.demo
        port: 6379
        protocol: tcp
        allowed_ips: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
    binaries:
      - { path: "/**" }
```

```cedar
@id("redis/connect")
@transport("tcp")
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"redis.openshell.demo:6379"
)
when {
    context.binary_path like("/**", "/")
    && context has destination_ip
    && (context.destination_ip.isInRange(ip("10.0.0.0/8"))
        || context.destination_ip.isInRange(ip("172.16.0.0/12"))
        || context.destination_ip.isInRange(ip("192.168.0.0/16")))
};
```

`@transport("tcp")` is `protocol: tcp`: plain L4 traffic through policy DNS,
never inspected. A host and port must be native TCP for every policy or for
none, so beside a native TCP permit, a `NetworkConnect` permit whose host
cannot be derived (a port-only condition, an undelimited glob, a TLD glob)
is rejected, since it could cover the same endpoint. `context.destination_ip` is `allowed_ips`. It is optional
because it is absent until the host resolves, which is why the condition
tests `context has destination_ip` first. A connection is decided before the
host resolves, with the address condition assumed to hold, and again for each
resolved address, all of which must pass. Write the
address condition as top-level `when` conjuncts (`context has destination_ip`
and an `||` of `isInRange` tests) so OpenShell can read the ranges exactly;
other forms are rejected. A `forbid` may read the address in any form: it is
evaluated before resolution with the address absent, so its other conditions
still apply, and again for each resolved address. Loopback, link-local, and unspecified addresses
stay blocked regardless of policy, and a host matched by a glob may not
resolve to a private address unless a permit names it exactly or restricts
its addresses, as in YAML.

#### Audit mode

```yaml
endpoints:
  - host: httpbin.org
    port: 443
    protocol: rest
    rules:
      - allow: { method: POST, path: /anything }
```

```cedar
@enforcement("audit")
permit (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"httpbin.org:443"
)
when { context.method == "POST" && context.path == "/anything" };
```

A YAML endpoint with no `enforcement` is in audit mode: denied requests are
logged and forwarded. Cedar's default is enforce, so each `HttpRequest`
policy for such an endpoint carries `@enforcement("audit")`. An audit policy
has YAML's audit-endpoint semantics: it decides requests on every path of its
endpoint, and a path whose deciding policies are all audit runs in audit mode,
where the routed path's mode decides whether a denial blocks even when the
denying policy is an enforced one on another path. Because one audit policy
with a new `@path` is enough to put that path in audit mode, the supervisor
logs a warning when an audit-only path sits beside enforced policies on the
same host and port.

A *staged* policy is different: `@enforcement("staged")` marks a policy that
never takes part in a decision and never changes a path's mode. OpenShell
compares the decision with and without it and logs each request whose
decision it would change, so a new `forbid` can be observed before it is
enforced. The comparison cannot alter the enforced decision: the query keys a
staged policy reads do not count toward the combination bound of the
deciding policies, the comparison has its own budget, and an evaluation error
or an exceeded budget in the comparison skips it and keeps the enforced
result. In the deciding policies, an exceeded budget, like a request field
over the length cap, is a hard rejection: the engine reports it as one, and
networking blocks the request in both enforcement modes, as it blocks a
malformed request, rather than forwarding it on an audit path. A staged policy
looks like this:

```cedar
@enforcement("staged")
@id("no-webhook-changes")
forbid (
    principal is Sandbox::Process,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
)
when { context.path like("/repos/*/*/hooks/**", "/") };
```

#### Middleware

```yaml
# policy.yaml
network_middlewares:
  regex-redactor:
    name: Redact API tokens
    middleware: openshell/regex
    order: 10
    config: { mode: redact }
    on_error: fail_closed
    endpoints:
      include: ["api.github.com"]
```

On a Cedar sandbox the section keeps its format but is the
`network_middlewares` field of the policy message, beside the Cedar text,
and is set through the gateway API or an SDK. The CLI sends Cedar text only,
so it cannot yet set middleware, endpoint settings, or `process` for a Cedar
sandbox; CLI configuration for them is planned separately.

The `endpoint_settings` field carries `tls: skip`,
`allow_encoded_slash`, the JSON-RPC and GraphQL body limits
(`json_rpc_max_body_bytes`, `graphql_max_body_bytes`), `mcp.versions` and
`mcp.strict_tool_names`, and the GraphQL persisted-query registry. Each entry
selects endpoints with the YAML fields (`host`, `port` or `ports`, optional
`path`) and may set only configuration fields; access fields (`rules`,
`access`, `protocol`, `allowed_ips`, `binaries`, ...) and credential fields
are rejected. Settings apply only on connections the Cedar policy allows.

#### Providers

Attached providers still inject credentials and token grants, but on a Cedar
sandbox they grant no access. Write a `NetworkConnect` permit and an
`HttpRequest` policy for each credentialed endpoint; a credentialed endpoint
that is not inspected is refused, as in YAML. A provider's `allowed_ips` only
narrow the addresses its connections may reach. A token grant applies to a
request only when your policy allows it and the provider's own rules admit
it, which OpenShell checks by compiling the provider rules to Cedar; provider
rules can withhold a token, never grant a request.

### What does not carry over

Each of these is reported when the policy is submitted or denied at request
time, never silently relaxed:

- GraphQL field globs. Exact names work (binary globs over ancestors are
  covered by `context.binary_globs`).
- `**` touching other characters in a glob, which YAML reads as `*`; write
  `*`, or `**` as a whole segment.
- `GET` implying `HEAD`, in allow rules and in deny rules; list `HEAD`.
- `tls: skip` on an endpoint the policy inspects; Cedar rejects the setting when the policy is submitted.
- Implicit MCP receive streams and response frames; permit them.
- A generic `WEBSOCKET_TEXT` permit on a GraphQL-over-WebSocket path; YAML
  rejects the rule and Cedar rejects the permit.
- Conditional or `forbid` filesystem rules; Landlock is a flat allow-list.
- The `landlock:` section in the policy text; set the `landlock` field through the API.
- `openshell policy update` and its flags, and policy advisor proposals in
  YAML form. Grants and denials go through the API.
- Policy templates.
- `protocol: sql`; neither format inspects SQL.

### Parity with YAML

The parity suite, `tests/policy-conformance`, pairs each YAML test policy
with a Cedar policy written to mean the same thing and runs both through
their engines with the calls the proxy makes, comparing decisions, selected
inspection, policy DNS eligibility and records, admitted token-grant owners,
endpoint settings, address admission, and whole relay exchanges. It is a
test-only workspace member: workspace test runs include it, and no product
crate depends on it.

The suite ports the YAML policy-decision unit tests from supervisor
networking under their original names. Of 260 such tests, 258 have a Cedar
equivalent. Of the remaining two, one matches a binary glob against
ancestors, which `context.binary_globs` now expresses but the suite has not
ported, and the other needs test data the YAML loader rejects.
`src/conformance/expected.json` records 1,276 expected outcomes across 225
scenarios: one outcome where both formats must agree, or a YAML and a Cedar
outcome for a recorded difference. Each engine is checked against its own
expectation, so both engines returning the same wrong answer still fails,
and expectations change only with the behavior they describe; the suite
never regenerates them. An evaluation error on either side fails a case
unless the case allows it, and where Cedar rejects a policy shape at load the
suite asserts the rejection.

The seven recorded differences are deliberate, and Cedar is the stricter
side in each. `HEAD` goes the other way in a deny rule: a YAML deny rule on
`GET` also denies `HEAD`, and a `forbid` on `GET` does not, so a translated
`forbid` must list `HEAD`; the suite has no case for that direction yet
([#6599](https://github.com/ai-openshell/openshell/issues/6599)). The seven
are: `HEAD` under a `GET` rule (list `HEAD`); MCP revisions carried
in endpoint settings rather than the policy; more than 4,096 query value
combinations; two private-address cases that YAML admits through
first-matching-endpoint order or through provider rules granting access,
which the design rejects; and two cases of `tls: skip` on an inspected
endpoint, which Cedar rejects at submission, so the parity policies leave the
setting out and the endpoint is inspected. Constructs whose literal
translation would allow more than YAML are either expressed exactly
(`context.binary_globs`, wildcard-host inspection, audit semantics, GraphQL
path authority) or rejected at load (`**` touching other characters, a generic message permit on
a GraphQL-over-WebSocket path).

### Why two network actions, and only two

YAML's one `endpoints` list hides two decisions the proxy makes at two
moments, and Cedar names them. `NetworkConnect` is decided when a process
opens a connection, when only the destination, the calling binary and its
ancestors, and, after DNS, the resolved address are known. `HttpRequest` is
decided per message inside a connection the proxy has allowed and chosen to
inspect, once a method, path, or body exists. One action for both would
either decide the connection on request fields that cannot be filled yet or
re-decide the connection on every request. (In the Rust crate,
`NetworkConnectRequest` and `HttpRequestInput` are the inputs to these two
actions.)

`HttpRequest` is one action rather than one per protocol because everything
the relay inspects arrives over HTTP: REST calls, JSON-RPC and MCP calls in
`POST` bodies, and GraphQL operations in bodies, query strings, or WebSocket
frames. Its context is the union of the protocols' fields, with the ones that
do not apply left empty, so an author writes one kind of request rule, one
`forbid` on an endpoint covers every protocol on it, and a new protocol adds
context fields and an `@protocol` value rather than a new action. `@protocol`
tells the relay how to parse; `resource.protocol` lets a policy pin itself to
one parsing when an endpoint has several paths, and a GraphQL path is
authoritative for the requests it parses, as in YAML.

### Architectural decisions

These are the choices that shaped the implementation and the reasons for
them.

**Cedar is the enforced policy, not a model of one.** There is no
translation from YAML and no second engine checking Cedar's answers, so the
policy the analysis tools read is the policy that runs.
`SandboxPolicy.cedar_policy`, a `CedarPolicy` message, carries the text. The
message being present, even with empty text, is what makes a sandbox a Cedar
sandbox, so an empty Cedar policy cannot be read as an empty YAML one.
One evaluation rule differs from Cedar's: when any policy raises an
evaluation error, Cedar skips that policy, while OpenShell fails the
request, so an error can never drop a `forbid`. Authors used to Cedar's
behavior should expect a denial instead.

**One engine per sandbox, chosen once.** Supervisor networking depends only
on the contracts in `openshell-policy-runtime-interface`. Every network
decision point (CONNECT, forward proxy, transparent connections, policy DNS,
the credential guard, relay setup, middleware selection) receives a
`PolicyEngine` handle and the authorizers it issues, without knowing which
engine implements them. The supervisor's composition module is the one place
that constructs a backend: OPA for YAML, or `openshell-policy-cedar-runtime`
for Cedar, which it builds only with the `experimental` feature. A Cedar
sandbox never constructs an OPA engine and evaluates no Rego. This keeps the
decision path singular, makes "which engine decided" a fact the OCSF events
can record, and means a Rego change cannot affect a Cedar sandbox or the
reverse. The data both engines hand to the proxy (endpoint configs, policy
DNS records, middleware configs) is typed Rust defined in the interface
crate; the Rego engine converts its output into those types at one boundary,
and nothing from the Rego library appears on the Cedar path. A format switch
on a live sandbox is rejected because the engine is fixed at startup.
Networking enforces baseline destination restrictions before it consults
either engine, so neither engine can widen them. Limits that belong to the
sandbox rather than to an engine, such as the WebSocket message-assembly
budget, are shared by every tunnel of either engine and survive reloads.

**Accept only what can be enforced exactly.** Cedar decides `NetworkConnect`
and `HttpRequest` at request time, but Landlock grants, which endpoints the
proxy inspects and how, policy DNS eligibility, and address ranges are
applied by other components that read the policy once. `CedarEngine` derives
those artifacts by analyzing the policy text at load, and rejects any policy
whose meaning the artifacts could not reproduce: a conditional file permit, a
`destination_ip` test in a form whose ranges cannot be read, an `HttpRequest`
policy that names no endpoint, in its scope or with a host glob in its
condition. The alternative, loading the policy and
enforcing an approximation, would make the analyzed policy and the enforced
behavior differ, which is the problem this RFC exists to remove. The analysis
itself is bounded by its input: host selectors are limited to a DNS name's
length, literal hosts are compared directly, and host-glob overlap is checked
in space linear in the pattern length, so the largest policy the gateway
accepts cannot exhaust its memory at validation.

**Policy and configuration are separate fields.** Middleware and endpoint
settings do not grant or deny anything; they configure how allowed traffic is
handled. Keeping them out of the Cedar text keeps it pure access control,
which is what the analysis tools reason about, and lets the same
`network_middlewares` format serve both policy languages. The cost is that
they travel beside the Cedar text rather than in it, and until the CLI can
set them, only API and SDK clients can. `endpoint_settings` reuses the YAML
`NetworkEndpoint` message, and its validation classifies every field of that
message explicitly, so a field added to `NetworkEndpoint` later fails the build
until it is classified rather than being accepted as a setting.

**Providers supply credentials, never access.** On YAML sandboxes the gateway
composes attached providers' rules into `network_policies`, so attaching a
provider opens its endpoints. Doing the same on a Cedar sandbox would make a
YAML rule set a co-decider, reintroducing a translated policy into the
decision path. Instead the gateway delivers provider rules in a separate,
gateway-managed field, Cedar alone decides access, and provider rules are
compiled to Cedar only to select token-grant owners, where they can withhold
a token but never admit a request Cedar denied.

**Inspection mode is metadata, so it is an annotation.** YAML's `protocol`,
`enforcement`, `path`, and `protocol: tcp` fields describe how the relay
should treat traffic, not whether to allow it. Cedar annotations
(`@protocol`, `@path`, `@enforcement`, `@transport`) carry that metadata
without adding conditions, so `permit`/`forbid` semantics stay exactly
Cedar's and the analysis tools see nothing they do not understand.

**Segment-aware globs are a Cedar language change, not a workaround.** YAML
hosts and paths use `*` within a segment and `**` across. OpenShell could have
matched globs itself and passed booleans into Cedar, but then those
conditions would be opaque to Cedar's analysis. Delimited `like` was instead
added to Cedar by the Cedar team, with parser, validator, evaluator,
symbolic-compiler, and Lean specification support, in `ai-openshell/cedar`,
and is proposed upstream as cedar-policy/rfcs#115. OpenShell depends on its
own Cedar by design, so this is not a schedule dependency on upstream.

**Additive storage.** The three new `SandboxPolicy` fields
(`cedar_policy`, `provider_credential_rules`, `endpoint_settings`) are
additive, so gateway storage, revision history, and policy hashing are
unchanged and stored YAML policies decode exactly as before. Composition
adds no `SandboxPolicy` fields: the gateway-wide Cedar policy uses the
existing gateway-wide slot, and grants and denials are two
`PolicyMergeOperation` variants whose records the gateway stores apart from
policy revisions.

**The gateway composes; everything else proposes.** Composing a sandbox's
effective policy anywhere but the gateway would split the policy the gateway
records, hashes, and shows from the policy the supervisor enforces, and a
grant or denial held only by a supervisor would disappear when it restarts.
So supervisors and their extensions hold no policy state of their own: they
propose changes, and the gateway authorizes, validates, stores, and composes
each one into the policy it delivers (see
[Composing Cedar policies at the gateway](#composing-cedar-policies-at-the-gateway)).
The policy that analysis reads remains the policy that runs, and the
supervisor protocol changes in two places. A sandbox config keeps
`POLICY_SOURCE_SANDBOX` for a composed Cedar policy and sets
`global_policy_version` to the gateway-wide revision it includes, which
before was set only with `POLICY_SOURCE_GLOBAL`; clients must not read a
sandbox source as independent of the gateway-wide policy. And because
`PolicyChunk.proposed_rule` and the draft edit request carry a YAML
`NetworkPolicyRule`, Cedar proposals add a field carrying Cedar permit
text beside it.

**Analysis beside enforcement, never on it.** Symbolic analysis answers
questions about policies before they change; the Cedar engine decides
requests. Keeping the solver off the request path means its cost scales
with proposals rather than traffic, its failures send a proposal to a human
rather than blocking a request, and a gateway without the solver still
enforces every policy.

**The gateway decides Cedar support; the runtime negotiates it.** Additive
fields cut both ways: a gateway that does not know the `cedar_policy` field
would decode a Cedar policy as an empty YAML policy, accept it, and let
attached providers open their endpoints, whatever the Cedar text forbids.
Every gateway built with the field knows a Cedar policy when it sees one: a
gateway built without Cedar support rejects it on sandbox create and policy
update. Clients do not check support first; the CLI and SDKs send the policy
and show the gateway's rejection, so there is one source of truth for what a
gateway accepts. Toward the runtime,
`GetSandboxConfigRequest.supported_capabilities` lists versioned policy
capabilities, and only a supervisor built with Cedar includes
`openshell.policy.cedar.v1`. A Cedar configuration requested without it is
answered with `Unimplemented` rather than an empty policy, so an older
runtime cannot start a Cedar sandbox open. Gateways released before the
`cedar_policy` field remain an open case (see
[Open questions](#open-questions)).

**Decisions before and after DNS.** A connection is authorized before the
destination resolves, so address conditions are evaluated twice: once with
`destination_ip` absent, treating address conjuncts as satisfied, and again
per resolved address against the full policy. Policy DNS filters answers the
same way, so a workload never learns an address the policy would reject.

**Reloads commit atomically or not at all.** On reload the supervisor stages
the Cedar policy and validates it with the checks YAML gets, including
middleware and endpoint settings. Only then does it advance the middleware
generation, activate the policy (closing every tunnel pinned to the old
generation: inspected, raw CONNECT, and native TCP), install provider
credentials, and publish the middleware. A
rejected revision leaves all four on the previous revision. A change to the
authored middleware advances Cedar's generation and closes pinned tunnels
even when the Cedar text is unchanged, as one Rego generation does for YAML,
so no tunnel runs the old middleware again. Reconciling the middleware
registry while the authored middleware is unchanged keeps the generation and
the tunnels.

## Implementation plan

Cedar is implemented in development builds. Work is tracked in
[#4474](https://github.com/ai-openshell/openshell/issues/4474) and, for composition,
[#6088](https://github.com/ai-openshell/openshell/issues/6088).

| Capability | Status |
|---|---|
| Cedar policies on sandboxes: schema, engine, runtime contracts, gateway and supervisor integration, `endpoint_settings`, credentials-only providers, the parity suite, and `e2e/cedar` | Implemented |
| `openshell policy set` keeping the fields set through the API | Implemented |
| Gateway-wide Cedar policies, with their forbids enforced as guardrails on every path | In progress |
| Rejecting a gateway-wide change that newly inspects an endpoint a sandbox connects to without an `HttpRequest` permit for it | Planned |
| Denials (`DenyNetworkRequests`) | In progress |
| Symbolic analysis and the cvc5 build in the gateway image | In progress |
| Grants (`AddCedarPermits`) | Planned |
| Listing and removing grants and denials | Planned |
| Gateway and workspace ceilings with automatic approval | Planned |
| Proposals from sandboxes and the MCP server | Planned |
| Inclusion checks from the CLI and the MCP server | Planned |
| Removing a filesystem grant from a running sandbox, applied at restart (both formats) | Possible enhancement |
| A hard rejection, in both enforcement modes, of requests over the query-combination budget or the request-field length cap | In progress |
| Cedar versions of the examples | In progress |
| Cedar guidance in the public `openshell-cli` and `generate-sandbox-policy` skills | Planned |
| CLI support for middleware, endpoint settings, and `process` | Planned |
| `e2e/cedar` coverage of endpoint settings, `@path`, WebSocket, query parameters, native TCP, `destination_ip`, and `binary_aliases`, which unit and parity tests cover | Planned |

The open questions below that affect the schema are decided before the RFC
is accepted, since schema changes after release are breaking for Cedar
authors.

### Rollout

Cedar ships as an opt-in, development-only feature:

- One `experimental` feature bundle gates Cedar; there is no Cedar-specific
  feature. `openshell-gateway`, `openshell-server`, `openshell-supervisor`,
  `openshell-supervisor-network`, and `openshell-policy` declare the bundle
  and forward it. The CLI, TUI, SDKs, compute drivers, providers, and the
  workload launcher (`openshell-sandbox`) never link the engine, in any build.
- Release Dev and branch end-to-end builds set the binary build's
  `experimental` input, which enables the bundle for the gateway and
  supervisor. Pre-release and stable builds do not. Branch checks lint and
  test with the bundle enabled. Stable binary graphs exclude `cedar-policy`;
  whether CI should assert that is an [open question](#open-questions).
- Only a supervisor built with the bundle advertises
  `openshell.policy.cedar.v1`, so a stable supervisor never claims support
  it lacks. A gateway without the bundle rejects Cedar on sandbox create and
  policy update; over state that already holds Cedar sandboxes it refuses to
  start them, deliver their configuration, change their policy or providers,
  or show their policy until they are deleted or the gateway returns to a
  development build. Over a stored gateway-wide Cedar policy, it keeps
  serving YAML sandboxes, to which that policy never applies, warns once,
  and lets an operator delete the policy or replace it with a YAML one.
- The cvc5 solver is built and shipped only with gateways built with the
  bundle; a stable image never carries it.
- The Cedar documentation page states that Cedar policies are available only
  in development builds.

Promotion into pre-release and stable builds follows acceptance of this RFC
and the schema-affecting open questions below being decided, because schema
changes after a stable release are breaking for Cedar authors. Whether the
exclusion is for the next stable release only or until acceptance is for the
maintainers to confirm.

## Risks

- **OpenShell's own Cedar.** `ai-openshell/cedar` is a fork OpenShell
  maintains and iterates on with the Cedar team, so features such as
  delimited `like` can change shape as they are refined (upstream proposal:
  [cedar-policy/rfcs#115](https://github.com/cedar-policy/rfcs/pull/115)),
  and the git pin is a standing supply-chain exception the project owns
  rather than a temporary one.
- **Policies that read differently.** The Cedar forms of YAML's implicit
  behaviors (`HEAD` under `GET`, MCP streams, audit versus staged, binary
  globs through `context.binary_globs`) are explicit in the policy text, and
  a reviewer who assumes YAML semantics can miss them; shapes that would mean
  more than their YAML reading are rejected at load.
- **Expressiveness.** Filesystem rules are unconditional subtree grants;
  every `HttpRequest` policy names its endpoint or its host glob; GraphQL
  field globs cannot be written; MCP streams need explicit permits; address
  conditions must be top-level conjuncts; host selectors are limited to 253
  bytes; query evaluation is capped at 4,096 combinations, fewer for sets
  of more than four `HttpRequest` policies. Each fails closed and is
  reported.
- **Mixed versions.** Cedar needs a development build of both the gateway
  and the supervisor. A gateway built without Cedar support rejects
  Cedar policies, and a gateway with support refuses a supervisor that does
  not advertise it, so a development gateway with a stable or older
  supervisor, or
  a gateway switched from a development build to a stable one over existing
  Cedar sandboxes, fails as a refused command or a sandbox that does not
  start. The remaining case is a gateway released before the `cedar_policy`
  field: it ignores the field and would accept the request as an empty YAML
  policy, under which attached providers open their endpoints. Clients do
  not check gateway support before sending, so they do not refuse that case
  (see [Open questions](#open-questions)).
- **Denials are stronger than YAML removals.** A denial overrides every
  grant, and a binary denial covers the processes that binary launches, so
  it can deny more than an author who expects YAML's remove semantics
  intends. Symbolic analysis can report the requests a denial removes. In the
  other direction, a binary denial matches by path, so it is not a
  revocation boundary: copying the binary gets around it when another grant
  allows the endpoint. Revoking access means denying the whole endpoint.
- **Mixed fleets and one gateway-wide slot.** The gateway holds one
  gateway-wide policy, which applies only to sandboxes of its format, so a
  fleet with both formats can have a gateway-wide policy for one of them.
  Replacing it across formats is rejected rather than silently dropping it
  from the other format's sandboxes. Cedar is meant to replace YAML, so this
  limit ends when YAML does.
- **A solver in the gateway image.** cvc5 is a native program the gateway
  image carries and the project builds from source. A missing or failing
  solver disables analysis and automatic approval, not enforcement.
- **Providers do not open access.** Authors used to attaching a provider and
  getting its endpoints must now write the permits. Forgetting the
  `HttpRequest` policy for a credentialed endpoint refuses the connection.
- **Two-phase address checks.** An upstream proxy that connects by hostname
  (`proxy_connect_by_hostname`) re-resolves the host, so address conditions
  do not bind the address it uses. YAML `allowed_ips` has the same limit.
- **Fixed identity.** `process` is set through the API rather than in the
  Cedar text, and policies cannot make useful identity checks yet: every
  request carries the same placeholder user and group, so a policy that
  reads `principal.user` or `principal.group` is rejected at load, and the
  compute driver selects the runtime identity.
- **Build effects.** `cedar-policy` enables `serde_json`'s `preserve_order`
  in every binary that links it, so code assuming sorted JSON keys must sort
  explicitly; the boundary digest already does. Linking Cedar also grew
  `SandboxPolicy` enough that some gateway futures needed boxing. The
  `ai-openshell/cedar` git source is in `Cargo.lock` for every build,
  including builds that do not compile Cedar, so offline packaging must map
  that source to vendored crates.

## Alternatives

- **Keep YAML only.** Expressiveness stays bounded by the schema, and every
  new field needs matching Rego and a matching prover model, as the
  Motivation describes.
- **Expose Rego to policy authors.** Arbitrary conditions, but no decidable
  analysis of what authors write.
- **Translate YAML to Cedar.** Gaps between the languages would silently
  narrow or widen access for policies that hit them, and the translator
  would need verifying.
- **Run both engines and require agreement.** The same policy written twice,
  double evaluation, and the enforced decision still partly Rego.
- **Evaluate globs outside Cedar.** Keeps a released Cedar, but the glob
  conditions become opaque to Cedar's analysis, which defeats the purpose.
- **Cedar in supervisor middleware or gateway interceptors.** Middleware
  runs after the network decision and interceptors transform gRPC at the
  gateway; neither can own CONNECT authorization or Landlock grants, so
  either would be a second layer on top of YAML rather than a replacement.

## Prior art

- The policy prover established that OpenShell wants policy analysis with
  counterexamples, and that auto-approval can be gated on it.
- The YAML `protocol`, `enforcement`, `path`, and `tcp` endpoint fields are
  the precedent for `@protocol`, `@enforcement`, `@path`, and `@transport`:
  inspection mode as authored metadata, not allow or deny logic.
- YAML wildcard hosts and path globs set the segment rules that delimited
  `like` reproduces, with the host matcher policy DNS already uses.

## Open questions

- A gateway-wide Cedar update is rejected if any Cedar sandbox's composed
  policy fails validation. On a large fleet, should it instead apply to the
  sandboxes it validates for and follow `policy_validation_failure_mode` for
  the rest, as a gateway-wide YAML update does?
- Should `@protocol` become an attribute of `NetworkEndpoint` instead of an
  annotation?
- Can Cedar add a narrow "any member matches" form over sets? It would cover
  GraphQL field globs, and would let `context.binary_globs` (a set the
  supervisor computes) become a plain condition. The Cedar team tracks this as
  cedar-policy/cedar#2512 and considers it a large change, since Cedar has no
  loops and the SMT side depends on an experimental cvc5 feature. They
  suggest a faster route: evaluate such bounded conditions outside Cedar and
  tell the analyzer how the resulting booleans relate
  ([cedar-policy/cedar#2511](https://github.com/cedar-policy/cedar/issues/2511)).
  That trades some analyzability for coverage, and needs a decision.
- Should Cedar MCP endpoints allow receive streams and response frames
  without explicit permits, as YAML does?
- Should policy load reject undelimited `like` on `resource.host` and
  `context.path`, to prevent accidental cross-segment globs?
- Should the sandbox's `process` identity be passed into Cedar requests?
- Provider rules are already compiled into Cedar to select token-grant
  owners. Should those generated policies be able to grant access, and should
  `policy get --full` show them so authors can analyze them?
- Which analyses beyond inclusion should the gateway offer, and should the
  prover CLI run the same checks locally against a file?
- Should ceilings extend to agents, with a sandbox's effective policy as the
  ceiling for the sub-agents it spawns, and how should that parent and child
  relation be recorded?
- Which temporal policies do sandboxes need first (approval-gated calls,
  rate limits, session windows), and how would Dogwood's event history be fed
  from supervisor decisions and OCSF events?
- Clients do not check whether a gateway supports Cedar before sending a
  policy, and the gateway health response does not report it. A gateway
  released before the `cedar_policy` field ignores it and accepts an empty
  YAML policy, under which attached providers grant access. Should a gateway
  capability that clients check close that case again, or is documenting it
  enough while Cedar is development-only?
- Load-time analysis warnings, such as an audit-only path beside enforced
  rules on the same endpoint, are logged by the supervisor but not returned
  to clients. Should an additive response field return them?
- Should CI assert that stable binaries exclude `cedar-policy`, for example
  with a `cargo tree -i cedar-policy` check that must fail?
- What would make Cedar the default rather than an opt-in?

## References

1. Cedar language documentation: [docs.cedarpolicy.com](https://docs.cedarpolicy.com/);
   project site [cedarpolicy.com](https://www.cedarpolicy.com/); language
   change proposals [github.com/cedar-policy/rfcs](https://github.com/cedar-policy/rfcs).
2. J. W. Cutler et al. "Cedar: A New Language for Expressive, Fast, Safe,
   and Analyzable Authorization." *Proc. ACM Program. Lang.* 8, OOPSLA1
   (2024). [doi:10.1145/3649835](https://doi.org/10.1145/3649835).
3. C. Disselkoen et al. "How We Built Cedar: A Verification-Guided
   Approach." *FSE 2024 Companion*.
   [doi:10.1145/3663529.3663854](https://doi.org/10.1145/3663529.3663854).
4. E. Torlak. "SymCert: Verifying SMT-Based Policy Analyses." *FMCAD 2026*.
   [Paper](https://www.amazon.science/publications/symcert-verifying-smt-based-policy-analyses).
5. Cedar implementation, including `cedar symcc`:
   [github.com/cedar-policy/cedar](https://github.com/cedar-policy/cedar).
   Lean formalization and differential testing:
   [github.com/cedar-policy/cedar-spec](https://github.com/cedar-policy/cedar-spec).
6. Delimited `like` used by this proposal:
   [ai-openshell/cedar](https://github.com/ai-openshell/cedar) and its Lean
   specification [ai-openshell/cedar-spec](https://github.com/ai-openshell/cedar-spec).
   The Cedar team's RFC for the feature:
   [cedar-policy/rfcs#115](https://github.com/cedar-policy/rfcs/pull/115);
   the set-quantifier request:
   [cedar-policy/cedar#2512](https://github.com/cedar-policy/cedar/issues/2512).
7. OpenShell user documentation for this feature:
   `docs/how-it-works/policies/cedar.mdx`; implementation overview:
   `crates/openshell-policy-cedar/README.md`.
8. OpenShell policy prover: `docs/how-it-works/policies/prover.mdx` and
   `crates/openshell-prover`.
9. Dogwood, temporal policies and information providers on Cedar:
   [github.com/dogwood-policy/dogwood](https://github.com/dogwood-policy/dogwood).
