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

This RFC proposes the OpenShell Software Factory: a structure within which teams of single-purpose agents turn issues and pull requests into acceptable code across the project's repositories. The factory runs as a shared service that assesses incoming work, implements it, and reviews it without a human driving each step. It automates as much of the software development lifecycle as possible and focuses human attention on the decisions that matter.

This is an umbrella RFC. It asks reviewers to agree on four things:

1. the purpose of the factory
2. its structure and the approach to building it
3. the contract for adding and triggering agents
4. the way the project decides how much human supervision a piece of work needs

The details are fleshed out in this RFC's companion documents as well as follow-on RFCs.

## Motivation

OpenShell needs the leverage of a fully agentic software development lifecycle (or agentic SDLC) to speed development velocity, built on OpenShell to take advantage of the safety it brings as well as to help identify improvements needed by using our own runtime in our daily development work.

OpenShell is currently built agent-first, but for the most part its agents are driven by humans directly on their own local hardware. This limits the project's velocity to the current interest, time, and focus the humans involved in the project can marshall at any given time as well as the number of parallel development threads they can properly shepherd from start to finish.

Work in OpenShell is also currently reviewed by human contributors using agentic tools. A review typically is requested by on contributor, both in GitHub as well as in Slack, and another contributor will direct agents to review the PR while sometimes also spending time digging into the architectural and implementation choices made.

Additionally, OpenShell attracts between 150-300 new contributions weekly in the form of both issues and pull requests (PRs). Each of these must be assessed, validated, and a decision of whether to accept or decline the work must be made. This volume has outstripped the maintainer team's ability to clarify and make choices while manually driving a workflow supported by agentic tooling.

Finally, the factory is OpenShell relying on its own primary function of providing safe, sandboxed runtimes for autonomous agents. Running the project's own development fleet in OpenShell sandboxes will exercise the platform under real load and surface the gaps that both developers and OpenShell operators might encounter.

## Proposal

### Purpose and goals

The factory turns issues and PRs into acceptable code. Its goals:

1. Protect the project from bad code.
2. Enable high-velocity software and feature development.
3. Don't spend time or tokens on low-value work.
4. Keep the codebase efficient and healthy.

Humans keep the decisions that matter: whether the project wants the work, how to design it, and whether a risky change lands. A risk score identifies the work that needs them; see [Risk and supervision](#risk-and-supervision).

- **Removing humans from design and acceptance decisions.** The factory routes those decisions to humans faster.

### Invariants and constraints

- Every factory agent runs in an OpenShell sandbox. Any layer above the sandbox handles orchestration only: event intake, scheduling, queueing, and budget.
  - The project adopts an open source orchestration layer or builds its own. It does not buy one.
- The factory serves the project's repositories as a shared service. It is not a single-repository tool.

### Non-goals

This RFC explicitly does not intend any of the following:

- **Agent packaging details.** Directory layout, entrypoint, and image build belong to a follow-on RFC.
- **Agent identity.** How an agent authenticates and posts as itself belongs to a follow-on RFC. Agent identity is distinct from sandbox identity because one agent spans many sandboxes.
- **Enforced developer workflow.** Developers bring their own tooling and workflow for any work they do, and that work easily enters the factory.
- **A complete agent catalog.** This RFC names categories and a starting set.
- **Replacing GitHub as the system of record for issues, PRs, and reviews.**

### Acceptable code

**Acceptable code** is a high-quality change the project is willing to merge. It implements [accepted work](../../CONTRIBUTING.md#accepted-work), passes every required review gate according to the level of risk the change embodies, and meets the project's standards.

### Factory model

The factory has three stages: Assessment, Implementation, and Review. Agents suited to each stage staff it.

#### Principles

- **Decompose into focused agents.** Each agent has one job. We use evals to decide the appropriate boundaries for each agent, judged by quality of work, time taken, and tokens consumed.
- **A run never waits for a human.** An agent that needs a decision records what it needs, sets `ready-for-human`, and ends.
- **Assess, Implement, and Review progressively.** A change receives expensive attention only after it passes the cheaper gates.
- **Shift left.** Deterministic, fast checks move into pre-commit. Adding a check triggers a review of the pre-commit time budget.
- **Agents sit on a spectrum.** Some are highly deterministic, almost like a triggered cron job. Others are model-driven with tool use. The factory serves all of them using the same standards and contract.
- **Agents can be triggered by manually, by events, or on a schedule.** A developer may invoke a labeling or merge conflict resolving agent as part of an interactive coding session. Triage and review agents will be triggered by GitHub Actions. A refactoring agent or a flaky test finder may run on a scheduled basis. Their code changes progress through the factory like any others.

#### Workflow

Work enters at any stage:

- **A new issue** enters at Assessment, where agents assess the value and risk of the proposed item, as well as whether architectural design work or other human intervention is needed.
  - High risk items require human-supervised design and implementation.
  - Medium risk items may be implemented unsupervised, but require human review and approval.
  - Sufficiently low risk items may be implemented unsupervised.
- **A PR** enters at Review. It loops between Implementation and Review, with or without human involvement depending on the level of defect found in review and whether or not it can be rememdied by an agent without significant risk, until it lands.
  - Any PR judged as medium or high risk requires maintainer approval to land.
- **A local coding session** enters at Implementation. A contributor's agent can direct factory agents as subagents in its own session; the resulting PR enters at Review.
- **A schedule** starts an assessor or an implementer.
  - A flaky-test finder is an assessor that files issues to fix broken tests it finds
  - A refactorer is an implementer that opens PRs with more efficient implementations that keep the same functionality

```mermaid
flowchart LR
  issue[new issue] --> assess[Assessment]
  sched[schedule] --> assess
  sched --> impl
  local[local session] --> impl[Implementation]
  pr[new PR] --> review[Review]
  assess --> impl
  impl -->|PR| review
  review -->|changes needed| impl
  review --> merged[acceptable code]
```

#### Assessment

Assessors decide whether work is well formed, how risky it is, and whether the project wants it. Risk is a factor in acceptance.

```mermaid
flowchart LR
  in[issue or schedule] --> triage{triage}
  triage -->|submission defect| author[back to author]
  author -->|author submits changes| triage
  triage -->|well formed| risk[risk score]
  risk --> accept{acceptance}
  accept -->|decline| closed[close with reason]
  accept -->|accept, low or medium risk| rfa[ready-for-agent]
  accept -->|accept, high risk| rfh[ready-for-human]
```

Examples: labeler, triage, acceptance classifier, failed-test analyzer, flaky-test finder.

#### Implementation

Implementers produce a change and open a PR. Work that needs a design gets a spec first. A human reviews the spec before the build starts or together with the PR; see [Design review](#design-review).

```mermaid
flowchart LR
  in[ready-for-agent work,<br> local session, or scheduled run] --> design{needs a design?}
  design -->|no| build[implement]
  design -->|yes| spec[write spec] --> early{review before build?}
  early -->|yes| specrev[human reviews spec] --> build
  early -->|no, review with the PR| build
  build --> checks{checks pass?}
  checks -->|no, under the cap| build
  checks -->|no, cap reached| rfh[ready-for-human<br>for human intervention]
  checks -->|yes| pr[open PR]
```

Examples: spec writer, implementer, rebaser, refactorer, CI optimizer.

#### Review

Reviewers each judge one concern, cheapest first. The risk tier decides whether a human reviews before merge.

```mermaid
flowchart LR
  pr[PR] --> cheap[deterministic checks] --> focused[single-concern reviewers] --> deep[expensive reviewers]
  cheap -->|fail| impl[back to Implementation]
  focused -->|changes needed| impl
  deep -->|changes needed| impl
  deep -->|pass| tier{risk tier}
  tier -->|low| merged[acceptable code]
  tier -->|medium or high| human[human review] --> merged
```

Examples: spec, architecture, code, security, compatibility, end-to-end acceptance, and concision reviewers.

#### Division of labor

All work in the factory is either waiting for a human or an agent to drive the next action to move it forward, and it's marked accordingly as either `ready-for-human` or `ready-for-agent`.

The labels are chosen to follow the triage labels in Matt Pocock's skills as they're both popular and unambiguously named.

### Agents

#### Agent contract

Every agent declares:

| Element | Meaning |
|---|---|
| Purpose | The one job it does |
| Trigger | GitHub event, another agent, schedule, or manual invocation |
| Preconditions | What must hold before it does any work |
| End conditions and limits | When it stops, including iteration caps |
| Outputs | A defined result, plus provenance metadata on anything it writes |
| Metrics | What it emits so maintainers can observe and tune the fleet |

#### Agent workflow

A deterministic precheck wraps every agent and answers three questions:

1. Should this agent run?
2. Does it have what it needs to run?
3. Is another run already doing this work?

A skipped run starts no model session.

```mermaid
flowchart LR
  trig[trigger] --> pre{precheck}
  pre -->|skip| rec[record skip]
  pre -->|run| box[OpenShell sandbox]
  box --> work[agent work, within iteration limits]
  work -.-> out[outputs and provenance]
  work -.-> tel[telemetry]
```

The [labeler agent](../../.agents/agents/labeler/) is a good reference for this.

#### Agent packaging

Gator is the reference for packaging: an `agent.yaml` manifest, a sandbox image, a sandbox policy, declared providers, and a payload baked into the image. The packaging RFC generalizes that shape and defines how it expresses the contract above.

### Triggering and orchestration

Repositories send events to the factory, and agents react to them. This layer does more than GitHub Actions does today: it takes in issue, PR, and comment events, runs schedules, hands work from agent to agent, queues it, and applies budget and priority before spending agent time.

The event delivery RFC decides who provides this layer. GitHub Actions remains one of the factory's triggers whatever that RFC decides. The contract above keeps agents portable across triggers.

### Supporting components

Below the orchestration layer, the factory incorporates open source agent components where it needs them, and chooses another option only where it is superior. Where a component falls short, the project records the gap and raises it with the owning project.

| Layer | Possible Components | Status |
|---|---|---|
| Sandbox | OpenShell | Fixed by this RFC |
| Harness abstraction | NeMo Fabric, Agent Client Protocol (ACP), or a thin adapter over each harness's headless CLI | To evaluate |
| Telemetry | OpenShell OTel and OCSF streams, with NeMo Relay, Langfuse, or Arize Phoenix for harness sessions | To evaluate |
| Evals | NeMo Helix, Inspect AI, or promptfoo | To evaluate |
| Model routing | NeMo Switchyard, LiteLLM, or Envoy AI Gateway | To evaluate |

### Risk and supervision

Three supervision modes match three levels of risk.

| Mode | Low risk | Medium risk | High risk |
|---|---|---|---|
| Unsupervised | Allowed | Not allowed | Not allowed |
| Unsupervised, then reviewed | Not needed | Required | Not allowed |
| Paired with a human, then reviewed | Not needed | Allowed | Required |

An assessor scores risk before Implementation starts and again when a change widens. Inputs to the score:

- Reversibility. Irreversible changes add risk.
- Blast radius, estimated from leading indicators: how likely the change or defect is to affect the target core configuration, and how crippling it is.
- Complexity and dependencies.
- Expanding range of affected functionality. A change that widens triggers deeper review.

The score sets the label. Work in the two unsupervised lanes is `ready-for-agent`. Work that needs pairing is `ready-for-human`, and the contributor who picks it up directs agents, factory or otherwise, from a local session.

Decomposition as a way to reduce risk is encouraged. Splitting a high-risk work item into low and medium risk items increases velocity by allowing more unsupervised agentic work.

<!-- Jim's review marker: I'm reading carefully and have gotten this far -->

#### Design review

Work that needs a design is at least medium risk. Low-risk work needs no design, so the unsupervised lane has no spec other than the issue description. High-risk work is handled by a human paired with an agent, so a human shapes the design and implementation directly.

A human reviews every spec. The question is when: before the build starts, or together with the implementation in the PR.

A human reviews the spec before the build starts when any of these hold:

- The work is high risk.
- The design changes a public contract or a security boundary: proto, CLI, config, policy schema, crypto, or sandbox policy.
- The design is irreversible, such as a data migration.
- The design adds a dependency or new architecture.
- A reviewer agent flags the spec, or the spec writer records open questions.

Otherwise a human reviews the spec and the implementation together in the PR when any of these hold:

- **The build is cheap.** Implementing and re-implementing costs little time and few tokens, so a rejected design wastes little.
- **A human already made the design decision.** The spec implements an accepted RFC, a maintainer-written design in the issue, or one piece of a parent spec a human approved.
- **The design follows an established pattern.** For example, another provider or driver built on an existing template.
- **The design is internal and reversible.** It changes no public contract or security boundary, and a revert undoes it.

A spec that fits neither list gets human review before the build starts.

### Agent lifecycle and evals

An agent joins the factory in steps:

1. Build a skill.
2. Wrap it as an invocable agent that meets the contract.
3. Tune and test it with direct invocation.
4. Build evals that judge its output.
5. Tune model, effort, and prompts against the evals.
6. Measure its value against its cost for as long as it runs.

The same evals decide scope. If a narrower agent scores better per token or per minute, maintainers split the agent. They retire an agent whose cost exceeds its value.

### Candidate agents

Agents the factory could add beyond the starting set. This list is open: propose additions in review.

| Agent | Category | Job |
|---|---|---|
| Upgrade tester | Assessor | Exercise upgrades from released versions to a candidate build and file issues for regressions |
| Red team reviewer | Reviewer | Attack a change's sandbox and policy boundaries before it merges |
| Human notifier | Assessor | Tell the right person when work becomes `ready-for-human` |
| Post-merge refactorer | Implementer | Simplify code a recent merge touched while keeping the same functionality |

### Metrics and telemetry

Metrics influence both human behavior and agent choices.

| Group | Metrics |
|---|---|
| Flow | Time to an accept or decline decision on new issues and PRs, time to first review, time to merge, time to human decision, work in flight, CI speed |
| Safety | Velocity of safe change, days since the last accident |
| Fleet | Per-agent run time, token usage, cost, harness, model, and skip rate |

Agents return a defined result, and measurements move to OpenShell's own observability streams wherever possible. OpenShell does not emit per-agent token, cost, and run-time metrics today. OpenShell issues track that work.

### Follow-on RFCs and companion documents

| Follow-on RFC | Scope |
|---|---|
| Agent packaging and runtime | Directory layout, manifest, entrypoint, image build, multiple harnesses. Gator as reference |
| Agent identity | How an agent authenticates to GitHub and posts as itself across many sandboxes |
| Event delivery and control plane | Event intake, scheduling, budget and prioritization, multi-repository and extension onboarding, installing OpenShell plus the factory |
| Branch ownership | Agent branches in the main repository and maintainer takeover |

Companion documents in this folder cover the risk scoring rubric, the reviewer catalog, and the metrics schema.

## Implementation plan

The project builds the factory incrementally, starting from agents that already run.

1. **Inventory.** Describe the existing agents in the contract's terms: Gator, the labeler, the Issue Triage Gate, the Codex Compatibility Review, and the Codex Security Review. Record where each one departs from the contract.
2. **Packaging.** Land the packaging RFC and migrate Gator to it, building on [#5723](https://github.com/ai-openshell/openshell/issues/5723).
3. **Telemetry.** Define the metrics schema and add the OpenShell emission work it needs. Start collecting flow and fleet metrics for existing agents.
4. **Risk scoring.** Ship the scoring rubric and a risk assessor in advisory mode. Compare its scores with maintainer judgment before it gates anything.
5. **Orchestration.** Land the event delivery RFC and decide who provides the orchestration layer.
6. **Fill the pipeline.** Add reviewers and implementers one at a time through the lifecycle, lowest-risk work first. Each new automated trigger starts throttled, with human review on every PR it produces.
7. **Scheduled upkeep.** Add the flaky-test finder, refactorer, and CI optimizer once the risk gates are in force.
8. **Widen.** Onboard further repositories, then extensions.

## Risks

- **Unsafe autonomy.** An agent merges a harmful change. Mitigation: risk tiers, advisory mode before gating, iteration caps, and sandbox policy.
- **Cost growth.** A fleet of agents spends more than it returns. Mitigation: prechecks, budget gates, and per-agent value-versus-cost review.
- **Component dependency.** Adopting components the project does not control ties factory progress to other projects' roadmaps. Mitigation: a contract that keeps agents portable, and adopting only what is needed.
- **Review load.** A factory that produces changes faster than maintainers review them moves the bottleneck instead of removing it. Mitigation: throttled triggers, progressive review before asking a human, and small changes.
- **Fragmentation.** Many small agents are harder to reason about than a few large ones. Mitigation: evals decide agent scope, and the catalog stays in one place.
- **Scoring error.** A wrong risk score sends work to the wrong lane. Mitigation: advisory mode, and a human override in both directions.
- **Public project exposure.** Agents act on input from outside contributors. Mitigation: read-only agents by default, with writes limited to narrow, declared outputs.

## Alternatives

### Keep driving agents from contributors' machines

This is the current path. It needs no new design. The time and focus of the people involved keep capping velocity, review keeps depending on one contributor asking another, and incoming issues and PRs keep outpacing the maintainers.

### Keep adding bespoke GitHub Actions agents

This extends the few agents that already run in CI. Each agent keeps its own trigger, packaging, and identity, and nothing measures or budgets the fleet. Cost grows with every agent added.

### One large general-purpose agent

A single agent handling an issue from intake to merge is simpler to operate. It is harder to evaluate and harder to bound, and it puts every task at the supervision level of its riskiest step.

### Adopt an open source orchestration platform wholesale

Kelos, GitHub Agentic Workflows, and Fabro each cover part of the problem. None runs agents in OpenShell sandboxes, and none offers risk-tiered supervision that this review found. The project pulls patterns from them.

### Build the orchestration layer in OpenShell

This gives full control and the strongest dogfooding. It also spends the project's effort on a layer that existing tooling may already provide.

## Prior art

- **Kelos.** An image contract with a fixed entrypoint and output markers for branch, PR, tokens, and cost. The lesson is a small, checkable agent interface.
- **GitHub Agentic Workflows.** A read-only agent whose writes go through separate, narrow output jobs with short-lived tokens.
- **Matt Pocock's `software-factory` skill.** A [vocabulary](https://github.com/mattpocock/skills/tree/main/skills/in-progress/software-factory) of tasks, triggers, runs, and runners. The lessons: a run never waits for a human, a cap ends every loop before it asks a human, and triggers arrive one at a time behind checks, automated review, and human review.
- **Superpowers.** A [development methodology](https://github.com/obra/superpowers) delivered as skills for many harnesses, in which a local session works through a plan by dispatching subagents and reviewing their work. This is the shape of the local session entry.
- **Prime Radiant's tooling.** [github-triage](https://github.com/prime-radiant-inc/github-triage) runs a read-only security review of a PR before any checkout and has labeler agents only propose, with a deterministic script checking the proposals. [shepherd-pr](https://github.com/prime-radiant-inc/shepherd-pr) takes a PR through CI and review within a bounded number of observations. [superpowers-evals](https://github.com/prime-radiant-inc/superpowers-evals) grades real agent CLIs on workflow compliance across harnesses.
- **Stripe's Minions.** Blueprints that mix deterministic and agent steps, and a hard cap on CI retry rounds.
- **Prow.** Chat-command plugins and a merge robot. The lesson is event-driven automation that maintainers steer from the PR.
- **OpenAI's harness engineering notes.** Scheduled agents that refactor and collect garbage in the codebase.

## Open questions

- When does work require a human? The matrix allows paired work at medium risk and discourages it. Should the matrix disallow it?
- Which transitions between `ready-for-agent` and `ready-for-human` may an agent make, and which belong to maintainers alone?
- What are the gates, and where do budget and prioritization live?
- The orchestration layer needs GitHub issue, PR, and comment event intake, an access model that works with outside contributors, budget and queueing controls, iteration caps, and approval gates. Which option provides them?
- Which of NeMo Fabric, Relay, Helix, and Switchyard does the factory need, and in what order?
- What work does OpenShell need to emit per-agent tokens, cost, and run time?
- How does the factory run more than one harness?
- How does agent identity on GitHub work when one agent spans many sandboxes?
- Agent branches in the main repository let maintainers take over. Is there another way to get the same takeover?
- When does the rebase agent run?
- How do vendors and extensions engage with the factory, and how do they supply the resources to run it against their extensions?
- Which leading indicators of severity and blast radius can an assessor compute from an issue alone?
