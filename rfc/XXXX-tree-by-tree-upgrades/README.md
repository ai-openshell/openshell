---
authors:
  - "@FrostGod"
  - "@pimlock"
state: draft
links:
  - https://github.com/ai-openshell/openshell/issues/6385
  - https://github.com/ai-openshell/openshell/issues/6339
  - https://github.com/ai-openshell/openshell/issues/6340
  - https://github.com/ai-openshell/openshell/issues/6307
---

# RFC XXXX - Tree-by-Tree Upgrades for Gateways and Supervisors

## Summary

This RFC proposes upgrading OpenShell on Kubernetes one **tree** at a time. A tree is a small set of gateway replicas plus the shared supervisors attached to them, always on one version. Sandboxes are placed on trees through one consistent-hash ring keyed by stable **slot** IDs. To upgrade a slot, a new tree generation starts next to the old one. It takes over the slot's new sandboxes and moves the existing ones over, and then the old generation is removed. Slots are replaced one by one in a chosen order, with health gates between them.

Gateways and supervisors in a tree never run different versions, so their private protocol needs no version-skew handling. The ring does not change during an upgrade, so only the slot being replaced is disturbed. Users can move forward across several releases in one rollout, within a defined compatibility window, and can pause or roll back at any slot until the final contract migration.

## Motivation

OpenShell targets 100K sandboxes on Kubernetes soon, and more later. Today, gateways and shared supervisors upgrade with Kubernetes rolling updates: first the gateway replicas, then the supervisor Deployment. During and between these steps, gateways and supervisors of different versions talk to each other. The protocol carries this through capability flags: `SupervisorHello` alone has nine `supports_*` fields. Every release must stay compatible with older and newer peers in both directions.

At 100K sandboxes, that is several hundred supervisors at the default 128 sandboxes each. The supervisor PodDisruptionBudget lets one member go at a time, so a rollout is slow. Every member hands off its sandboxes to members that will themselves roll later, so many sandboxes move more than once. When the rollout completes there is no old fleet left to fall back to. RFC 0014 promises upgrade qualification, and rollback where it is part of the contract, but no rollback contract exists today.

RFC 0018 notes that in the per-gateway supervisor model, "gateway rollouts and scale-in also move the group". This RFC turns that property into the upgrade mechanism: replace a gateway and its supervisors as one unit, and move the group's sandboxes once.

## Non-goals

- **Cells.** Separate databases per group of sandboxes are deferred until scale requires them.
- **Live connections.** Open TCP, SSH, exec, and forwarding sessions still reconnect after a move, as in RFC 0018.
- **Downgrade after contract migrations.** Once destructive schema changes run, going back requires a database restore.
- **Single-host drivers.** Docker, Podman, and VM deployments keep today's upgrade flow.
- **Dedicated supervisors.** The one-supervisor-per-sandbox topology has no takeover; its upgrade path is a later decision.
- **A Kubernetes operator or rollout tool.** Upgrades use plain Helm commands. The gateway drains its own predecessor, and `helm test` checks the health gates.
- **Public API rules.** RFC 0014 compatibility rules for the public API, CLI, and SDK are unchanged.

## Proposal

### 1. Trees, slots, and generations

- **Tree.** One or more gateway replicas plus the shared supervisors attached to them, all on one version. A supervisor attaches only to gateways of its own tree.
- **Slot.** A stable ID, such as `slot-07`, that owns a fixed share of the ring. Slot IDs do not change across upgrades.
- **Generation.** One deployed tree behind a slot. A slot has one generation normally, and two while it is being replaced: an `active` one and a `draining` one.

```mermaid
flowchart TB
  CLI["CLI / SDK"]:::client --> SVC["Gateway Service"]:::shared
  RING(("Ring over slot IDs<br/>unchanged during upgrades")):::ring
  SVC --> RING

  subgraph S1["slot-01"]
    direction TB
    G1["Gateway v1"]:::old --- P1["Supervisors v1"]:::old
  end
  subgraph S2["slot-02 (being replaced)"]
    direction TB
    G2o["Gateway v1<br/>draining"]:::old --- P2o["Supervisors v1"]:::old
    G2n["Gateway v2<br/>active"]:::new --- P2n["Supervisors v2"]:::new
  end
  subgraph S3["slot-03 (already replaced)"]
    direction TB
    G3["Gateway v2"]:::new --- P3["Supervisors v2"]:::new
  end

  RING --> S1 & S2 & S3
  P1 --> W1["Sandboxes"]:::sandbox
  P2o -. "move" .-> P2n
  P2n --> W2["Sandboxes"]:::sandbox
  P3 --> W3["Sandboxes"]:::sandbox

  DB[("PostgreSQL<br/>shared state")]:::shared
  S1 & S2 & S3 --- DB

  classDef client fill:#f5f3ff,stroke:#6d28d9,color:#2e1065
  classDef ring fill:#ede9fe,stroke:#6d28d9,color:#2e1065
  classDef old fill:#dbeafe,stroke:#1d4ed8,color:#1e3a8a
  classDef new fill:#dcfce7,stroke:#15803d,color:#14532d
  classDef shared fill:#fef3c7,stroke:#b45309,color:#78350f
  classDef sandbox fill:#f3f4f6,stroke:#4b5563,color:#111827
  style S1 fill:#eff6ff,stroke:#1d4ed8
  style S2 fill:#ffffff,stroke:#6d28d9,stroke-dasharray: 6 4
  style S3 fill:#f0fdf4,stroke:#15803d
```

Placement takes two steps:

1. The ring maps a sandbox to a slot, using today's consistent-hash ring keyed by slot IDs instead of replica IDs. When the slot is full, placement continues clockwise to the next slot below capacity, as `first_below` does today.
2. Inside the slot, the active generation places the sandbox on its least-loaded supervisor.

Because the ring is keyed by slots and not by gateway Pods, replacing a slot's generation never moves sandboxes of other slots.

A durable slot record holds the slot's generations, versions, and states. Gateways change it with compare-and-swap. The following invariants hold:

- A slot has at most two generations, and exactly one is `active`.
- New sandboxes go only to the active generation.
- A supervisor serves only sandboxes of its own generation.
- Background work for a slot (reconciliation, deadlines, restarts, warm pools, credential refresh) runs on the slot's active generation ([#6340](https://github.com/ai-openshell/openshell/issues/6340)).

### 2. Replacing one tree

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Provisioning: helm install new generation
  Provisioning --> Active: ready, slot record CAS
  Active --> Draining: newer generation becomes active
  Draining --> Retired: no sandboxes left
  Retired --> [*]: helm uninstall
  Provisioning --> Retired: failed health checks
  Draining --> Active: rollback before contract
```

1. `helm install` creates a new generation for one slot. It starts with no sandboxes.
2. When it passes its readiness checks, it updates the slot record with compare-and-swap. It becomes `active`, and the previous generation becomes `draining`.
3. The active generation's mover pulls the slot's sandboxes from the draining generation at a configured rate.
4. When the draining generation hosts no sandboxes, it reports `retired`, and `helm uninstall` removes its release.

Each slot is self-driving: the new generation drains its own predecessor. No orchestrator decides which sandboxes move. Uninstalling a draining generation early is safe: its supervisors announce that they are leaving, and the active generation adopts their sandboxes through the same takeover path.

### 3. Moving a sandbox

The move reuses the fenced takeover that shared supervisor pools already perform when a member fails. The new parts are a planned release of one sandbox and a takeover across generations.

```mermaid
sequenceDiagram
  autonumber
  participant M as Mover (active gen)
  participant OS as Supervisor (draining gen)
  participant RT as Sandbox runtime
  participant DB as PostgreSQL
  participant NS as Supervisor (active gen)

  rect rgb(219, 234, 254)
    M->>OS: Release sandbox
    OS-->>RT: Close channel
    Note over RT: Freeze agent, block new egress
  end
  rect rgb(220, 252, 231)
    M->>DB: CAS owner to NS, epoch e+1, new token
    M-->>NS: Assignment with takeover term
    NS->>RT: Present grant for epoch e+1
    RT-->>NS: Accept, reject epoch e
    NS->>M: Fetch policy and credentials
    NS->>RT: Confirm, unfreeze agent
  end
  rect rgb(254, 243, 199)
    Note over RT: Processes and memory survive.<br/>Open sessions reconnect.
  end
```

- A move should take seconds. It is bounded by the pool recovery timeout, which is 60 s by default and configurable from 30 s to 300 s.
- If the sandbox runtime is not compatible with the new supervisor, the mover stops the sandbox and starts it on the new generation. Persistent files survive; process memory does not.
- The new supervisor never trusts saved state. It fetches the current policy and credentials from its own gateway, as RFC 0018 requires.

### 4. Rollout order and health gates

Slots are replaced one at a time by default, or at most `k` at a time for large fleets. The default order is:

1. **Canary slot.** A designated low-risk slot, for example one serving internal workspaces, followed by a soak period.
2. **One failure domain at a time.** Never replace two slots in the same zone at once.
3. **Least loaded first** within a zone. Small slots finish quickly and surface problems early.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#dcfce7", "primaryBorderColor": "#15803d", "primaryTextColor": "#14532d", "doneTaskBkgColor": "#bbf7d0", "doneTaskBorderColor": "#15803d", "activeTaskBkgColor": "#bfdbfe", "activeTaskBorderColor": "#1d4ed8", "critBkgColor": "#fde68a", "critBorderColor": "#b45309", "taskTextColor": "#111827", "sectionBkgColor": "#ffffff", "altSectionBkgColor": "#f9fafb"}}}%%
gantt
  title Replacing slots one by one
  dateFormat HH:mm
  axisFormat %H:%M
  todayMarker off
  section Canary
    slot-01 replace       :done, c1, 00:00, 30m
    soak and health gate  :crit, g1, after c1, 60m
  section Zone A
    slot-02 replace       :done, a1, after g1, 30m
    slot-03 replace       :done, a2, after a1, 30m
    health gate           :crit, g2, after a2, 15m
  section Zone B
    slot-04 replace       :active, b1, after g2, 30m
    slot-05 replace       :b2, after b1, 30m
  section Finish
    contract migration    :crit, f1, after b2, 15m
```

Health gates check move failures, the time agents spend frozen, error rates, and capacity headroom. Within a slot, the mover pauses itself when a gate is breached. Between slots, the new generation's `helm test` hook passes only after its predecessor is retired and the gates hold, so a failing test stops the sequence before the next slot. A paused fleet with mixed slots is a supported steady state, so a rollout can stop for as long as the compatibility window allows.

Rollback works per slot before the contract migration: reinstall the previous generation if it was already removed, make it active, and move the sandboxes back.

### 5. Failures during a rollout

```mermaid
flowchart TB
  F["A supervisor fails"]:::fail --> Q{"Its generation?"}:::decide
  Q -->|"draining"| D1{"Room in the slot's<br/>active generation?"}:::decide
  D1 -->|"yes"| DA["Adopt in the active generation<br/>(it was moving anyway)"]:::new
  D1 -->|"no"| D2{"Room on another<br/>draining supervisor?"}:::decide
  D2 -->|"yes"| DB2["Adopt in the draining generation"]:::old
  D2 -->|"no"| T
  Q -->|"active"| A1{"Room in the<br/>active generation?"}:::decide
  A1 -->|"yes"| AA["Adopt in the active generation"]:::new
  A1 -->|"no"| T
  T["Frozen for the recovery timeout,<br/>then the workload is terminated"]:::fail
  NEVER["Never back to a draining generation:<br/>the new version may have written state"]:::warn
  AA -.- NEVER

  classDef old fill:#dbeafe,stroke:#1d4ed8,color:#1e3a8a
  classDef new fill:#dcfce7,stroke:#15803d,color:#14532d
  classDef fail fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
  classDef warn fill:#fff7ed,stroke:#c2410c,color:#7c2d12
  classDef decide fill:#f5f3ff,stroke:#6d28d9,color:#2e1065
```

- **Headroom.** The mover keeps one supervisor's worth of free capacity in the active generation and pauses when that headroom is gone.
- **Gateway failure.** A tree with one gateway is a single point of failure for its sandboxes' control path: workloads keep running, but CLI access and policy updates wait until the gateway returns. Production trees should run two gateway replicas.

### 6. Compatibility contracts

Inside a tree there is no version skew. Across trees, a rollout runs slots of the old and new versions side by side for its whole duration, so these contracts must hold for every supported version pair:

| Boundary | Contract |
|---|---|
| Gateway and supervisor in one tree | None: same version |
| Database schema | Expand before the rollout, contract after the last slot. CI runs the old binary on the new schema. |
| Gateway-to-gateway forwarding | Peer relay and forwarding stay compatible across the window. |
| Supervisor and sandbox runtime | The protocol spans the window, or the sandbox restarts on move. |
| Kubernetes CRDs | Versioned with conversion, so every slot reads them. |
| Public API, CLI, SDK | RFC 0014 rules |

The **compatibility window** is the set of version pairs these contracts cover. A rollout can jump several releases at once if the jump stays inside the window. A new generation's gateways check the oldest version among live slots and stay unready outside the window, so `helm install --wait` fails before any sandbox moves.

Shared state stays in one PostgreSQL: sandboxes, policies, providers, credentials, settings, and sessions. All slots share one CA, JWT signing keys, credential encryption key, and database credentials, so tokens minted in one slot verify in all of them.

### 7. Deployment with Helm

```mermaid
flowchart TB
  subgraph BASE["Release: openshell-base (installed once)"]
    direction LR
    CRD["CRDs"]:::shared ~~~ KEYS["CA, JWT keys,<br/>encryption key"]:::shared ~~~ DBS["Database<br/>secret"]:::shared ~~~ RBAC["Cluster<br/>RBAC"]:::shared ~~~ SVC["Gateway<br/>Service"]:::shared
  end
  subgraph R1["Release: slot-02-v1"]
    direction LR
    GW1["Gateway v1"]:::old ~~~ SP1["Supervisors v1"]:::old
  end
  subgraph R2["Release: slot-02-v2"]
    direction LR
    GW2["Gateway v2"]:::new ~~~ SP2["Supervisors v2"]:::new
  end
  BASE --> R1
  BASE --> R2
  R1 -. "helm uninstall once retired" .-> X["Removed"]:::fail

  classDef old fill:#dbeafe,stroke:#1d4ed8,color:#1e3a8a
  classDef new fill:#dcfce7,stroke:#15803d,color:#14532d
  classDef shared fill:#fef3c7,stroke:#b45309,color:#78350f
  classDef fail fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
  style BASE fill:#fffbeb,stroke:#b45309
  style R1 fill:#eff6ff,stroke:#1d4ed8,stroke-dasharray: 6 4
  style R2 fill:#f0fdf4,stroke:#15803d
```

- The chart splits into a base release, installed once, and one release per slot generation. Installing a generation never re-renders another slot's Deployments.
- One release for all slots does not work: each slot must stay on the chart version that matches its binary, and a chart upgrade re-renders every slot with the new templates.
- Replacing one slot takes three Helm commands. Chart and value names are notional:

  ```shell
  helm install slot-02-v2 openshell/openshell-slot --version 0.3.0 --set slot=slot-02 --wait
  helm test slot-02-v2 --timeout 2h
  helm uninstall slot-02-v1
  ```

- A shell script or CI pipeline runs these commands slot by slot in the chosen order, running `k` slots in parallel for concurrency. GitOps tools that order Helm releases, such as Argo CD sync waves or Flux `dependsOn`, can express the same sequence.

## Implementation plan

The work lands incrementally. Each phase is useful on its own, and the slot model stays behind a Kubernetes driver setting until the end-to-end lane passes.

1. **Prerequisites.**
   - Bound the startup data migration ([#6339](https://github.com/ai-openshell/openshell/issues/6339)).
   - Add per-sandbox lifecycle claims ([#6307](https://github.com/ai-openshell/openshell/issues/6307)).
   - Shard background work by ring ownership ([#6340](https://github.com/ai-openshell/openshell/issues/6340)).
2. **Slots and the bridge release.**
   - Add slot records and generations, key the ring by slot ID, and attach supervisors only within their tree.
   - Gateways up to 0.1.9 read every membership record and would mix trees. Ship this phase as a bridge release installed with today's rolling upgrade.
3. **Mover.** Add a planned release of one sandbox, takeover across generations, rate limits, pause and resume, and restart for incompatible runtimes.
4. **Helm split.** Add the base and per-slot charts, and a `helm test` hook that passes once the predecessor is retired and the health gates hold.
5. **Compatibility enforcement.**
   - Add the expand/contract migration rule.
   - Add CI that runs the old binary on the new schema and tests peer forwarding across version pairs.
   - Add the window check at install.
6. **Qualification and docs.** Add an upgrade-by-slot lane to release qualification (RFC 0014, row U06), with rollback, and publish the Helm upgrade procedure.

## Risks

- **Long mixed-version windows.** A rollout over many slots can last hours or days. The database, peer forwarding, and runtime protocol must stay compatible for that whole time. Mitigations are health gates, the install-time window check, and CI over version pairs.
- **Visible moves.** Every moved sandbox freezes briefly and loses open connections. At 100K this is a lot of user-visible churn per rollout. Mitigations are rate limits, per-workspace maintenance windows, and upgrading less often by skipping releases.
- **Control-path failures.** A tree with one gateway loses control access to its sandboxes while that gateway is down. Two gateways per tree avoid this, at the cost of more Pods.
- **Operational load.** Many Helm releases are more to track than one, and someone must run the sequence. A rollout that stops halfway is safe but needs a person or pipeline to resume it.
- **Capacity surge.** Each concurrent replacement adds one tree and its PostgreSQL connections. Concurrency `k` bounds this, and connection limits must be sized for it.
- **Fixed slot count.** Adding or removing slots changes the ring and moves about 1/N of sandboxes. Changing the slot count should stay rare and separate from upgrades.

## Alternatives

### Rolling upgrades (today)

Rolling upgrades need no new machinery, but they keep gateway and supervisor version skew in every release. They move sandboxes several times, roll one supervisor at a time, and leave nothing to roll back to.

### Whole-fleet blue/green

Build a complete second fleet, flip all new placements to it, and move every sandbox. This gives a clean cut and an easy rollback, but it doubles capacity, makes the flip an all-or-nothing event, and puts every sandbox in motion at once. Replacing slots one by one keeps the same version isolation with a surge of one tree.

### One ring per version

Build a separate ring from the new version's gateways and switch to it once enough of them exist. Every sandbox's ring position changes, so all sandboxes move at the switch, and the switch threshold is arbitrary. A ring keyed by stable slots avoids both problems.

### A Kubernetes operator

RFC 0031 ([#5847](https://github.com/ai-openshell/openshell/issues/5847)) proposes a Deployment Operator for installs and upgrades. An operator could sequence slots and watch gates continuously, but it adds a controller to install, upgrade, and secure. Helm is enough because the gateway does the hard part, moving sandboxes. Since every step is a plain Helm command, an operator can run the same steps later if one is accepted.

### Cells

Split the fleet into cells, each with its own database. Cells bound blast radius and remove the shared-database coupling, but they need a directory service and listings that span cells. They solve a scale problem beyond this RFC's 100K target and can adopt tree-by-tree upgrades inside each cell later.

## Prior art

- **Kubernetes rolling updates** with `maxSurge` and `maxUnavailable` replace Pods with a bounded surge. This RFC applies the same idea to a gateway plus its supervisors, and adds a drain step that moves workloads instead of killing them.
- **Consistent hashing with stable tokens.** Dynamo and Cassandra replace a node by handing its token ranges to the replacement. This RFC keys the ring by slot for the same reason: replacing a slot moves only that slot's keys.
- **RFC 0018** defines the fenced takeover, ownership epochs, and the per-gateway supervisor model that this RFC builds on.
- **RFC 0014** defines the release cadence, the compatibility rules, and the upgrade qualification that this RFC makes concrete for Kubernetes.

## Open questions

- **Tree size.** How many gateways and supervisors should a tree have by default: one gateway for density, or two for control-path availability?
- **Order policy.** Should the documented order be canary, then zone, then least loaded, and should we ship a reference script for it?
- **Gate checks in `helm test`.** Is a test hook expressive enough for the health gates, or should gate results also be exposed through the CLI?
- **Compatibility window.** Should the window be the current and previous minor release (N-1), matching RFC 0014 maintenance, or wider?
- **Health gates.** Which metrics and thresholds pause a rollout by default?
- **Slot count.** Is the slot count fixed at install, and how should it change outside an upgrade?
- **Dedicated supervisors.** What upgrade path should the one-supervisor-per-sandbox topology get, where a lost supervisor freezes the agent for 30 s and then restarts it?
