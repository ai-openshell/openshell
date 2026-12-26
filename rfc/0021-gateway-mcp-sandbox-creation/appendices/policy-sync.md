# Appendix: Policy Sync Between Parents and Children

> This is an appendix to the [RFC](../README.md). Please familiarize yourself with the RFC before reading this.

This appendix shows how a parent's policy reaches its children and what happens in each edge case, as built in [#5641](https://github.com/ai-openshell/openshell/pull/5641). In short:

- A child gets a copy of its parent's latest policy revision when it is created.
- Each commit of a new parent revision copies it into every child at once. The copy does not wait for the parent to load the revision.
- The same pass runs at gateway start and every 30 s, so a copy that failed is made again.
- A child's supervisor still writes its startup policy back. The gateway answers OK and stores nothing.
- Children fail closed when they reject their copy, whatever failure mode the gateway uses. When a child cannot prepare its provider environment or middleware, it keeps its previous policy and retries, as any sandbox does ([#6749](https://github.com/ai-openshell/openshell/issues/6749)).
- A provider the parent loses is removed from its children in the same store write. Every configuration build, readiness check and provider token request for a child also treats a provider as attached only while the parent has it.
- A child whose parent record is gone keeps its last policy and loses its providers.
- With `experimental_enable_child_sandboxes` off, the gateway stops copying policy into children, stops the periodic pass and stops removing a detached provider from children's records. Children that already exist still fail closed, still cannot change their policy, and still use a provider only while their parent has it.

## What OpenShell already had

Most of the machinery is the gateway's existing per-sandbox policy handling; the feature adds one sync function and a few refusals on top of it.

- **Per-sandbox policy history** with versions, hashes and a load status per version, reported by each supervisor.
- **Delivery by push and poll**, so a sandbox picks up a new version within seconds or when it reconnects.
- **Failure modes** (`fail_closed`, `retain_last_valid`) for a supervisor that cannot load a version.
- **Mutation locks** per sandbox, which the child create, the sync and parent deletes share.
- **Provider attach and detach** with an attachment epoch, so a supervisor drops a detached credential.

## Normal case: the parent's policy changes

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant GW as Gateway
    participant Lead as Lead supervisor
    participant Child as Child supervisor
    User->>GW: policy set lead
    GW->>GW: validate, commit lead v8 under lead's lock, release it
    GW->>GW: list lead's children in its workspace
    loop each child, one at a time
        GW->>GW: lock lead and child
        GW->>GW: detach providers lead no longer has
        alt child's latest revision has another hash than lead v8
            GW->>GW: write the cleaned copy of v8 as the child's next revision
        else same hash
            GW->>GW: skip
        end
        GW->>GW: unlock
    end
    par
        GW->>Lead: deliver v8 by push or poll
        Lead->>GW: report v8 loaded or failed
    and each child that changed
        GW->>Child: deliver the copy by push or poll
        Child->>GW: fetch configuration, mode always fail_closed
        Child->>Child: apply the copy of v8
        Child->>GW: report loaded or failed
    end
```

The copy is the parent's revision cleaned exactly as a create cleans it, so a child's first revision and its later copies of the same parent revision are identical. The child's revision records no link to the parent's version; the sync compares hashes.

## What the gateway serves a child

```mermaid
flowchart TD
    A["Child configuration is built"] --> P["Keep only the providers<br/>the parent still has;<br/>none when the parent record is gone"]
    P --> E["Serve the child's own latest revision,<br/>a copy of the parent's,<br/>mode fail_closed"]
    E --> F{"Does the child accept the copy?"}
    F -- yes --> G["Child enforces the parent's policy"]
    F -- no --> H["Child fails closed and denies all new egress"]
```

Delivery does not compare the child's copy with the parent's load status. A child is served the revision in its own history, whatever the parent has loaded.

## Who can change a child's policy

```mermaid
flowchart LR
    U["User: policy set or policy update"] --> R1["Refused: change the parent's policy"]
    AP["User: approve or undo"] --> R1
    PR["Child's proposals:<br/>from denials or policy.local"] --> R2["Returned as rejected,<br/>never stored"]
    WB["Child's supervisor:<br/>startup path write-back"] --> R3["Answered OK, nothing stored,<br/>supervisor re-reads the parent's copy"]
    SY["Gateway sync from the parent"] --> OK["Stored as the child's next revision"]
    PA["Proposal on the parent"] --> PV["Prover check, then approve"] --> PC["Parent revision committed"] --> SY
```

A reject on a child finds no proposal, because a child's proposals are never stored.

## A parent rejects a revision its children load

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant GW as Gateway
    participant Lead as Lead supervisor
    participant Child as Child supervisor
    User->>GW: policy set lead v9
    GW->>GW: commit lead v9, copy it into the child
    GW->>Lead: deliver v9
    GW->>Child: deliver the copy of v9
    Lead->>GW: report v9 failed
    Note over Lead: under fail_closed, lead denies all new egress
    Child->>GW: report the copy of v9 loaded
    Note over Child: child enforces v9, which lead does not
    User->>GW: policy set lead v10
    GW->>GW: commit lead v10, copy it into the child
    Lead->>GW: report v10 loaded
    Child->>GW: report the copy of v10 loaded
    Note over Lead,Child: lead and child enforce the same policy again
```

The parent and the child each handle their own load result. A child runs a revision its parent rejected until a later parent revision is committed. If that revision grants more access, the child has that access meanwhile. [#6091](https://github.com/ai-openshell/openshell/issues/6091) tracks this.

## A copy that failed is made again

```mermaid
sequenceDiagram
    autonumber
    participant GW as Gateway
    participant Child as Child supervisor
    GW->>GW: commit lead v8
    GW->>GW: copy into the child fails, for example a lock times out
    Note over GW: the error is logged, the other children are still synced
    Note over Child: child keeps its last copy
    GW->>GW: periodic pass, at most 30 s later, or gateway start
    GW->>GW: child's latest revision has another hash than lead v8, write the copy
    GW->>Child: deliver the copy of v8
    Child->>GW: report loaded
```

## A child's parent is gone

```mermaid
flowchart TD
    A["Child's parent record is missing"] --> B["Sync finds no parent: writes nothing"]
    B --> C["Child keeps its last policy, which no longer changes"]
    A --> D["Configuration build keeps none of the child's providers"]
    A --> E["Gateway start does not start the child again;<br/>a running child keeps running"]
    C --> F["The user deletes the child"]
    D --> F
    E --> F
```

A parent record goes missing when the parent is deleted while the setting is off, when a gateway version without child sandboxes deletes it, or when its container or pod is removed outside OpenShell. A root created later under the same name is not the parent, because the parent is looked up by id.

## A child is created while a sync runs

```mermaid
sequenceDiagram
    autonumber
    participant NewChild as Child create
    participant Sync as Sync for lead v8
    participant Lock as Lead's lock
    NewChild->>Lock: take lead and new child
    NewChild->>NewChild: read lead's latest revision, save child with its copy
    NewChild->>Lock: release
    Sync->>Sync: list lead's children
    Sync->>Lock: take lead and one child
    Sync->>Sync: compare hashes, copy if they differ
    Sync->>Lock: release
    Note over NewChild,Sync: A child created after the list copies lead's latest revision itself,<br/>under lead's lock. A commit of a lead revision waits for a copy in progress or lands before it.
```

## Other edge cases

| Situation | What happens | Why |
|---|---|---|
| Child created while the parent has no policy of its own and no global policy is set | Refused: the parent has no policy of its own | There is no parent revision to copy |
| Child created while a global policy is set and the parent has no policy of its own | Created with no copy; parent and child run the global policy; the sync copies the parent's policy once it has one | A root started under a global policy has no revision of its own |
| Which parent revision a child copies | The parent's latest revision, whether or not the parent has loaded it | Each sandbox handles its own load result |
| Sync runs twice for v8 | The second run writes nothing | The child's latest revision already has that hash |
| One child's copy fails during a sync | Its siblings are still synced; the error is logged and reported at the end; the periodic pass makes the copy again | One stuck child must not hold a change back from the others |
| The parent's latest revision cannot be copied | The sync for each child fails and is logged; providers the parent lost are still detached first; children keep their last copy | Losing a provider is a revocation, so it does not wait for the policy copy |
| A child's delete has started | The sync leaves it alone | A record under its delete is not rewritten |
| Gateway set to `retain_last_valid` | The parent keeps that mode; children always use `fail_closed` | A child that kept its old copy could keep revoked access |
| Child's image needs a system path its parent's image lacks | The path is not added; something in the child may get "permission denied" | A child keeps exactly its parent's policy; its supervisor's write-back is dropped |
| Provider attach on a child | Allowed only if the parent has the provider, checked under the parent's lock | A child's providers are a subset of its parent's |
| Parent loses a provider | Removed from the parent and its children in one store write; a refused detach changes none of them | Attaching it to the parent again must not give it back to the children |
| Parent is deleted while it has children | Refused: "has N child sandboxes; delete them first", also while a child's delete is still running | No orphaned children |
| A child is offline during a parent change | The copy is written to the child's history; the child gets it when it reconnects, as any sandbox gets its latest policy | The sync writes to the store, not to the supervisor |
| The setting is off | No sync runs; children keep their last copy | With the setting off the gateway does not sync children |

## Still open

- **A child can run a revision its parent rejected.** The copy happens at commit, before the parent loads it. Tracked in [#6091](https://github.com/ai-openshell/openshell/issues/6091).
- **Up to 30 s of extra access after a failed copy.** A child keeps its old copy until the periodic pass makes the copy again.
- **No audit event for the gateway's own changes to a child.** Copying a parent's policy into a child, and removing a provider the parent lost, are logged but not recorded as OCSF events on the child.
- **Workspace scans.** The sync finds a parent's children by listing its workspace, and the periodic pass locks each child even when nothing changed. An index by parent is future work.
- **A provider and a child that is being deleted.** A parent's provider detach leaves out a child whose delete has started. If that delete fails, the periodic pass removes any provider the parent no longer has, but a provider detached from the parent and attached again meanwhile stays on that child.
