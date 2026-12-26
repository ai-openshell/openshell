---
authors:
  - "@purp"
state: draft
links:
  - https://github.com/ai-openshell/openshell/issues/6092
---

# RFC 0026 - OpenShell Software Factory

<!--
See rfc/README.md for the full RFC process and state definitions.
-->

## Summary

OpenShell proposes one software factory across its repositories. Independently operated installations can assess issues, implement accepted work and review pull requests under the same project rules. One factory can assess an issue, another can implement it, and a third can review the PR.

This umbrella RFC defines how work moves between them, who may act for the project, and when humans intervene. Every factory agent runs in OpenShell. The project can change orchestration tools without changing the rules contributors rely on.

## Motivation

OpenShell receives roughly 150 to 300 issues and PRs a week. Contributors already use agents to implement and review changes, but people still spend much of their time starting each step, asking for review and tracking what happens next. Work stalls when the person driving it turns to something else.

The factory should increase the rate at which the project ships useful, safe changes. It should catch defects early, keep the codebase healthy and avoid spending maintainer time and inference tokens on work the project will decline. Running the fleet on OpenShell also exposes gaps in our own sandbox runtime under real development workloads.

## Non-goals

- Replacing GitHub as the record of issues, PRs and reviews or prescribing contributors' local tools.
- Choosing a scheduler, message transport or implementation of distributed locking.
- Standardizing image builds, directory layouts, harnesses or the composition of every agent.
- Delegating project direction, design authority or approval of risky merges to agents.

## Proposal

### Factory model

OpenShell maintainers set project policy. A **licensed factory** is an independently operated installation with permission to act on behalf of the project. The license specifies allowed activities and how the operator must perform them. The project grants licenses sparingly and can narrow or revoke them. A maintainer's organization can run its own infrastructure. Experimental installations can operate with narrower grants.

Each licensed factory can participate in any of three stages within its license. Operators schedule independently and coordinate through shared signals. An outside contributor or their automation can submit issues and PRs under the [contribution rules](../../CONTRIBUTING.md#accepted-work). Submission confers no authority to perform official triage or review.

The project will adopt or build open source orchestration. The shared service must run on Kubernetes. Docker and Podman are desirable for local use. Deterministic orchestration can run outside sandboxes. Every model-driven step, including a coordinator that delegates to other agents, runs inside OpenShell.

#### Workflow

A **work item** describes a task, the source material it concerns and its scope. A GitHub issue is one source. A PR, a set of review threads, a manual request or a scheduled check can also initiate work. A **run** is one bounded attempt to perform an assignment. A failed run can leave a valid work item unfinished.

```mermaid
flowchart LR
  issue[Issue] --> assess[Assessment]
  assess -->|accepted and ready| impl[Implementation]
  impl -->|PR or new commits| review[Review]
  pr[Incoming PR] --> review
  review -->|findings to assess| assess
  review -->|required gates pass| ready[Ready to merge]
  assess -->|decision required| person[Human decision]
  review -->|decision required| person
```

Manual and scheduled work enters the appropriate stage. A contributor can start locally and submit a PR directly to Review. A scheduled flaky-test finder can file an issue that follows the ordinary Assessment path. A run that needs a human records the question and ends. A subsequent decision can start a new run.

#### Assessment

Check for duplicates, existing owners, overlapping PRs and missing evidence. Establish whether the project wants the work, then determine the [risk and supervision](#risk-and-supervision) it requires. A low-risk change can still be unwanted. Record why the project declines work or what the author needs to clarify.

```mermaid
flowchart LR
  item[Work item] --> triage{Enough information?}
  triage -->|no| clarify[Request clarification]
  triage -->|yes| assess[Assess value, authority and risk]
  assess --> decision{Disposition}
  decision -->|decline| reason[Record reason]
  decision -->|accepted for autonomous work| agent[ready-for-agent]
  decision -->|human decision or supervision| human[ready-for-human]
```

#### Implementation

Implementers produce a change and open a PR. Work that needs a design gets a spec first that spells out the architectural and implementation choices that guide the build. A human reviews the spec before the build starts or together with the PR; see [Design review](#design-review).

```mermaid
flowchart LR
  task[Eligible assignment] --> design{needs a design?}
  design -->|no| build[implement]
  design -->|yes| spec[write spec] --> early{review before build?}
  early -->|yes| specrev[human reviews spec] --> build
  early -->|no, review with the PR| build
  build --> checks{checks pass?}
  checks -->|no, under the cap| build
  checks -->|no, cap reached| rfh[ready-for-human<br>for human intervention]
  checks -->|yes| pr[open PR]
```

**Work discovered during implementation.** A coder may propose additional work. Its assignment stays within the accepted scope. Search for existing work before filing and record the relationship to the originating item.

| Discovery | Action |
|---|---|
| Independent defect or improvement | File an issue for ordinary Assessment. Another implementer can pick up an eligible low-risk fix without a fresh human decision. |
| Separable follow-on | Link the issue, state whether the follow-on must stack on the current change and whether the current change can ship alone. |
| Prerequisite | Record the [blocking dependency](https://docs.github.com/en/issues/tracking-your-work-with-issues/using-issues/creating-issue-dependencies). Continue against a documented assumption if safe and verify it before landing. Otherwise preserve progress and stop until the prerequisite is delivered. |
| Inseparable expansion | Finish the safe in-scope portion, push a branch and optionally open a draft PR. Explain the blocker on the issue, request `ready-for-human` and end the run. |

Route sensitive discoveries through private disclosure. Reassess if the implementation raises risk even when scope stays fixed. Bound follow-on creation per assignment and escalate when the limit is reached.

#### Review

Start each pass by scoring the current diff. Run cheap deterministic checks before focused reviews and expensive verification. Medium- and high-risk changes require maintainer approval to land. A change must implement accepted work and meet project standards before it can land.

For example, Gator could combine findings from reviewer skills or subagents into one prioritized review with inline comments. It submits a related group of findings for Assessment as a work item referencing the PR, reviewed commit and threads. No extra issue is needed. The factory assesses risk, routes questions to humans and grants a coder a claim for eligible fixes. Gator cannot assign the coder. New commits return to Review.

```mermaid
flowchart LR
  pr[PR revision] --> score[Score diff] --> checks[Fast checks] -->|pass| focused[Focused reviews] -->|pass| deep[Further verification]
  checks -->|fail| fix[Assess remediation]
  focused -->|changes needed| fix
  deep -->|changes needed| fix
  deep -->|pass| tier{Risk tier}
  tier -->|low| ready[Ready to merge]
  tier -->|medium or high| human[Maintainer approval] --> ready
```

The factory steps up its attention to a piece of work at two points. The first is when the work is [accepted](../../CONTRIBUTING.md#accepted-work). The second is when its PR is **merge-ready**: every required review gate has passed, every review comment is addressed, and the intent is to land it. The [agent catalog's Review agents section](agent-catalog.md#review-agents) groups reviewers by when they run.

As an example, the Merge Conflict Resolver acts only on merge-ready PRs. It resolves conflicts with the base as soon as they block landing. Before a PR is merge-ready, conflicts belong to whoever is implementing the change.

### Coordination and signalling

A durable signal tells another factory what work is available, which revision it concerns and what decision or result made it eligible. A receiving factory must be able to discover that work after an outage. Replaying a notification must not duplicate the work or its published effects.

For example, one factory records an accepted issue as `ready-for-agent` and goes offline. Another sees the decision, checks for dependencies, assignees and overlapping PRs from any contributor, and claims Implementation. The first factory has no further role in dispatch. A `ready-for-human` signal instead identifies the decision or supervision needed. Neither label establishes ownership. A prerequisite can block progress without requiring human attention.

1. **Select.** Each factory applies its license, local priorities, capacity and budget. A deterministic precheck verifies repository policy, eligibility, the input revision and any conflicting work before spending inference tokens.
2. **Claim.** Cooperating factories must share an atomic way to grant one claim for conflicting work. Scope it to the work and action across factories. Independent review concerns can proceed concurrently. The factory grants the assignment and manages its expiring lease. Agents receive assignments through the factory and have no direct access to queues, claims or leases.
3. **Execute.** The factory renews the lease while work proceeds. Bound time, spend and iterations. Record a final result and provenance. Recheck authority, claim and revision before publishing so a superseded run cannot publish stale results.
4. **Recover.** After expiry, verify that the old run stopped. Inspect its saved work, published effects and final result before retrying. Escalate uncertain ownership or recovery to a human.

### Agent contract

Each agent declares its purpose, inputs, preconditions, permitted tools and outputs, limits and measurements. Enrollment assigns a qualified agent to particular work and triggers. The factory selects agents. An agent can submit work for Assessment but cannot assign another agent.

Use short-lived reviewers, labelers and most other assessors by default. A pool of long-lived coder identities bounds concurrent implementations. Each identity can take successive assignments in fresh sandboxes with fresh model context. Reuse requires isolation of prior files, processes, caches and credentials. The [agent catalog](agent-catalog.md) illustrates possible roles.

### Security and trust

**Apply the [Rule of Two](https://www.osohq.com/learn/agents-rule-of-two-a-practical-approach-to-ai-agent-security).** An agent may have at most two of three capabilities — processing untrusted input, accessing sensitive systems or private data, and changing state or communicating externally. Issues, PRs, code, comments and agent results are untrusted. A public reviewer that can post comments must have no access to private advisories. Check indirect paths through tools, inference services, persistent state and other agents as well as each agent individually.

**Constrain authority.** Core triage and review require project agents at the required production release, including their constituent skills and subagents. Grant each agent only its required access. A maintainer's authenticated action establishes authority. Quoting an approval in a comment cannot grant it.

**Control communication.** Use ordinary tools such as `gh` where the effective policy constrains their actions sufficiently. Use narrower tools when endpoint restrictions leave the target or payload too broad. Agents can write visible prose and choose from permitted classification labels. Deterministic software validates workflow transitions, applies authoritative labels and supplies constrained metadata. Treat newly filed issues as possible disclosure channels and untrusted inputs to downstream agents.

**Account for actions.** Associate each published result with the factory, agent, release, effective configuration and policy, work item, revision and run. Include a folded summary with a link from GitHub to authorized diagnostics. A prototype can rely on operator reporting. The goal is independently verifiable provenance.

**Allow intervention.** Maintainers must be able to pull an andon cord for a single activity or the entire factory. They can prohibit new starts, allow active runs to finish, or require immediate termination through OpenShell. They must be able to cut off destructive writes and request evidence preservation independently of release changes.

### Risk and supervision

Three supervision modes match three levels of risk.

| Mode | Low risk | Medium risk | High risk |
|---|---|---|---|
| Unsupervised implementation and review | Preferred | Not allowed | Not allowed |
| Unsupervised implementation, human reviewed | Allowed | Preferred | Not allowed |
| Supervised implementation and review | Not needed | Allowed | Required |

Maintainers define standing authorization for work the factory may accept autonomously. Assessment checks project value separately and considers agent authorship, the source of the request and whether it exceeds that authorization. Work outside standing authorization carries additional risk and needs an explicit acceptance decision. Priority never relaxes supervision. The [rubric](risk-scoring-rubric.md) starts in advisory mode.

Decomposition as a way to reduce risk is encouraged. Splitting a high-risk work item into smaller items can make independent changes easier to review. The decision to split a work item requires human review. The agent recommends a split and shows how it scores the risk of each item. Once a human approves, the factory records the split and the assessed risk of each item. Each item resulting from a split is a full vertical slice that stands on its own; a split never ships the docs in one item and the code they describe in another.

The factory records the assessed tier as `risk:*`. Only eligible low- or medium-risk work may proceed unsupervised. Moving from `ready-for-human` back to `ready-for-agent` requires human approval.

#### Design review

Work that needs a design is at least medium risk. Low-risk work needs no design, so the unsupervised lane has no spec other than the issue description. High-risk work is handled by a human paired with an agent, so a human shapes the design and implementation directly.

A human reviews every design spec. When the work item is medium risk, factory agents may write the spec and immediately implement it when any of these are true:

- **The build is cheap.** Implementing and re-implementing costs little time and few tokens, so a rejected design wastes little.
- **A human already made the design decision.** The spec implements an accepted RFC, a maintainer-written design in the issue, or one piece of a parent spec a human approved.
- **The design follows an established pattern.** For example, another provider or driver built on an existing template.
- **The design is internal and reversible.** It changes no public contract or security boundary, and a revert undoes it.

Human spec review is required before implementation when any of these hold:

- **The work is high risk.**
- **The design changes a public contract or a security boundary:** proto, CLI, config, policy schema, crypto, or sandbox policy.
- **The design contains an irreversible change,** such as a data migration.
- **The design adds a dependency or new architecture.**
- **A reviewer agent flags the spec for review.**
- **The spec writer records open questions.**

A spec that fits neither list gets human review before implementation.

### Metrics and telemetry

Measure delivery alongside defects, review load and inference cost. Attribute outcomes to agent releases and models so maintainers can spot regressions. Start with the [metrics catalog](metrics-catalog.md) and correlate OpenShell telemetry with factory records.

### Related proposals

These outlines preview follow-up work. They introduce no additional requirements.

| Outline | Scope |
|---|---|
| [Factory agents](factory-agents.md) | Qualification, enrollment, execution and identity in [RFC 0032](https://github.com/ai-openshell/openshell/pull/6353) |
| [Factory operations](factory-operations.md) | Scheduling, capacity, credentials and intervention |
| [Measurement and evaluation](measurement-and-evaluation.md) | Observability, cost, evaluation and improvement |
| [Security and threat model](security-and-threat-model.md) | End-to-end threats and controls, as a companion or future RFC |

## Implementation plan

1. **Establish a baseline.** Inventory existing agents and their permissions. Keep existing GitHub Actions workflows in service. Record throughput, cost, errors and review load. Compare advisory risk scores with maintainer decisions before enforcing them.
2. **Ship bounded work.** Start with issue Assessment, then implement accepted work and return PRs to Review. Document operator recovery and require human review on every pilot PR. Test on Kubernetes before expanding deployment.
3. **Exercise handoffs.** Have one installation assess an issue and another implement it. Test simultaneous claims, missed events, interrupted runs, stale publication, emergency stops and loss of connectivity.
4. **Expand deliberately.** Compare outcomes with the baseline before increasing autonomy or capacity. Check each repository's contribution and disclosure rules before enabling writes. Retain a path to disable new triggers and return work to maintainers.

## Risks

- **Unsafe autonomy.** An agent merges a harmful change.
  - *Mitigation:* risk tiers, advisory mode before gating, iteration caps, and sandbox policy.
- **Cost growth.** A fleet of agents spends more than it returns.
  - *Mitigation:* prechecks, budget gates, and per-agent value-versus-cost review.
- **Component dependency.** Adopting components the project does not control ties factory progress to other projects' roadmaps.
  - *Mitigation:* a contract that keeps agents portable, and adopting only what is needed.
- **Review load.** A factory that produces changes faster than maintainers review them moves the bottleneck instead of removing it.
  - *Mitigation:* throttled triggers, progressive review before asking a human, and small changes. Prechecks enforce per-repository caps on open PRs awaiting review and per-agent caps on work in flight alongside token budgets.
- **Fragmentation.** Many small agents are harder to reason about than a few large ones.
  - *Mitigation:* evals decide agent scope, and the catalog stays in one place.
- **Scoring error.** A wrong risk score sends work to the wrong lane.
  - *Mitigation:* advisory mode, and a human override in both directions.
- **Public project exposure.** Agents act on input from outside contributors.
  - *Mitigation:* read-only agents by default, with writes limited to narrow, declared outputs.

## Alternatives evaluated

### Keep driving agents from contributors' machines

This is the current path. It needs no new design. The time and focus of the people involved keep capping velocity, review keeps depending on one contributor asking another, and incoming issues and PRs keep outpacing the maintainers.

### Keep adding bespoke GitHub Actions agents

This extends the few agents that already run in CI. Each agent keeps its own trigger, packaging, credentials, and identity, and nothing measures or budgets the fleet. Cost grows with every agent added.

### One large general-purpose agent

A single agent handling an issue from intake to merge is simpler to operate. It is harder to evaluate and harder to bound, and it puts every task at the supervision level of its riskiest step.

### Adopt an open source orchestration platform wholesale

Existing platforms can supply scheduling, execution and workflow management. For example, [Omnigent](https://github.com/omnigent-ai/omnigent/tree/main/deploy/openshell) documents OpenShell execution. The project still needs consistent rules for authority, risk and handoffs across installations. Prototype those interactions before selecting a platform.

### Build the orchestration layer in OpenShell

This gives full control and the strongest dogfooding. It also spends the project's effort on a layer that existing tooling may already provide.

## Prior art

- **[Kelos](https://github.com/kelos-dev/kelos).** An [image contract](https://github.com/kelos-dev/kelos/blob/main/docs/agent-image-interface.md) with a fixed entrypoint and output markers for branch, PR, tokens, and cost. The lesson is a small, checkable agent interface.
- **[GitHub Agentic Workflows](https://github.com/github/gh-aw).** An [architecture](https://github.github.com/gh-aw/introduction/architecture/) built on a read-only agent whose writes go through separate, narrow output jobs with short-lived tokens.
- **Matt Pocock's `software-factory` skill.** A [vocabulary](https://github.com/mattpocock/skills/tree/main/skills/in-progress/software-factory) of tasks, triggers, runs, and runners. The lessons: a run never waits for a human, a cap ends every loop before it asks a human, and triggers arrive one at a time behind checks, automated review, and human review.
- **Superpowers.** A [development methodology](https://github.com/obra/superpowers) delivered as skills for many harnesses, in which a local session works through a plan by dispatching subagents and reviewing their work. This is the shape of the local session entry.
- **Prime Radiant's tooling.** [github-triage](https://github.com/prime-radiant-inc/github-triage) runs a read-only security review of a PR before any checkout and has labeler agents only propose, with a deterministic script checking the proposals. [shepherd-pr](https://github.com/prime-radiant-inc/shepherd-pr) takes a PR through CI and review within a bounded number of observations. [superpowers-evals](https://github.com/prime-radiant-inc/superpowers-evals) grades real agent CLIs on workflow compliance across harnesses.
- **[Stripe's Minions](https://stripe.dev/blog/minions-stripes-one-shot-end-to-end-coding-agents-part-2).** Blueprints that mix deterministic and agent steps, and a hard cap on CI retry rounds.
- **[Prow](https://docs.prow.k8s.io/docs/overview/).** Chat-command plugins and a merge robot. The lesson is event-driven automation that maintainers steer from the PR, as well as enhanced ChatOps via Slack.
- **[OpenAI's harness engineering notes](https://openai.com/index/harness-engineering/).** Scheduled agents that refactor and collect garbage in the codebase.

## Open questions

- **Work item lifecycle.** Which states must installations share? How do they identify work across revisions and recover a disputed claim?
- **Risk and supervision.** How should origin and standing authorization affect the rubric? When can advisory scoring begin to gate work?
- **Human interaction.** Which authenticated actions override a decision or resume work, and how does the next run discover them?
- **Factory boundaries.** Where should claims, emergency signals and stale-write checks live across GitHub, orchestration and OpenShell?
- **Success criteria.** What improvement in delivery justifies the cost, and what defect or intervention rates should halt expansion?
