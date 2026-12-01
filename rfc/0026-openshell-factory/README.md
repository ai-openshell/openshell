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

Work in OpenShell is also currently reviewed by human contributors using agentic tools. A review typically is requested by one contributor, both in GitHub as well as in Slack, and another contributor will direct agents to review the PR while sometimes also spending time digging into the architectural and implementation choices made.

Additionally, OpenShell attracts between 150-300 new contributions weekly in the form of both issues and pull requests (PRs). Each of these must be assessed, validated, and a decision of whether to accept or decline the work must be made. This volume has outstripped the maintainer team's ability to clarify and make choices while manually driving a workflow supported by agentic tooling.

Finally, the factory is OpenShell relying on its own primary function of providing safe, sandboxed runtimes for autonomous agents. Running the project's own development fleet in OpenShell sandboxes will exercise the platform under real load and surface the gaps that both developers and OpenShell operators might encounter.

## Proposal

### Purpose and goals

The factory turns issues and PRs into acceptable code. Its goals:

1. Enable high-velocity software and feature development.
2. Protect the project from bad code.
3. Don't spend time or tokens on low-value work.
4. Keep the codebase efficient and healthy.

Humans keep the decisions that matter: whether the project wants the work, how to design it, and whether a risky change lands. A risk score identifies the work that needs them; see [Risk and supervision](#risk-and-supervision).

### Invariants and constraints

- Every factory agent runs in an OpenShell sandbox. Any layer above the sandbox handles orchestration only: event intake, scheduling, queueing, and budget.
  - The project adopts an open source orchestration layer or builds its own. It does not buy one.
- The factory serves the project's repositories as a shared service. It is not a single-repository tool.

### Non-goals

This RFC explicitly does not intend any of the following:

- **Removing humans from design and acceptance decisions.** The factory routes those decisions to humans faster.
- **Agent packaging details.** Directory layout, entrypoint, and image build belong to a follow-on RFC.
- **Agent identity.** How an agent authenticates and posts as itself belongs to a follow-on RFC. Agent identity is distinct from sandbox identity because one agent spans many sandboxes.
- **Enforced developer workflow.** Developers bring their own tooling and workflow for any work they do, and that work easily enters the factory.
- **Telemetry emission in OpenShell.** Emitting per-agent tokens, cost, and run time is OpenShell work, tracked in OpenShell issues.
- **A complete agent catalog.** This RFC names categories and lists agents that could staff each stage.
- **Replacing GitHub as the system of record for issues, PRs, and reviews.**

### Acceptable code

**Acceptable code** is a high-quality change the project is willing to merge. It implements [accepted work](../../CONTRIBUTING.md#accepted-work), passes every required review gate according to the level of risk the change embodies, and meets the project's standards.

### Factory model

The factory has three stages: Assessment, Implementation, and Review. Agents suited to each stage staff it. Each stage below lists agents that could staff it. The lists are open: propose additions in review.

#### Principles

- **Decompose into focused agents.** Each agent has one job. We use evals to decide the appropriate boundaries for each agent, judged by quality of work, time taken, and tokens consumed.
- **A run never waits for a human.** An agent that needs a decision records what it needs, sets `ready-for-human`, and ends.
- **Assess, Implement, and Review progressively.** A change receives expensive attention only after it passes the cheaper gates.
- **Shift left.** Deterministic, fast checks move into pre-commit. Adding a check triggers a review of the pre-commit time budget.
- **Agents sit on a spectrum.** Some are highly deterministic, almost like a triggered cron job. Others are model-driven with tool use. The factory serves all of them using the same standards and contract.
- **Agents can be triggered manually, by events, or on a schedule.** A developer may invoke a labeling or merge conflict resolving agent as part of an interactive coding session. Triage and review agents will be triggered by GitHub Actions. A refactoring agent or a flaky test finder may run on a scheduled basis. Their code changes progress through the factory like any others.

#### Workflow

Work enters at any stage:

- **A new issue** enters at Assessment, where agents assess the value and risk of the proposed item, as well as whether architectural design work or other human intervention is needed.
  - High risk items require human-supervised design and implementation.
  - Medium risk items may be implemented unsupervised, but require human review and approval.
  - Low risk items may be implemented unsupervised.
- **A PR** enters at Review. It loops between Implementation and Review, with or without human involvement depending on the level of defect found in review and whether or not it can be rememdied by an agent without significant risk, until it lands.
  - Any PR judged as medium or high risk requires maintainer approval to land.
- **A local coding session** enters at Implementation. A contributor's agent can direct factory agents as subagents in its own session; the resulting PR enters at Review.
- **A scheduled agent** starts in that agent's stage of work, and its output progresses from there like any other work in the workflow.
  - A flaky-test finder is an assessor that files an issue for each flaky test it finds. The issue is assessed like any other. When it scores low risk it is set `ready-for-agent`, an implementer fixes the test and opens a PR, and the PR enters Review.
  - A refactorer is an implementer that opens PRs with more efficient implementations that keep the same functionality. Its PRs enter Review.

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

Agents that could staff Assessment:

- **Labeler.** Applies area and topic labels to issues and PRs.
- **Triage agent.** Checks that a submission is well formed and asks its author for what is missing.
- **Risk assessor.** Scores the risk of an issue or PR against the [risk scoring rubric](risk-scoring-rubric.md).
- **Acceptance classifier.** Weighs value against risk and recommends whether the project accepts the work.
- **Failed-test analyzer.** Works out whether a failed test run points to broken code, a broken test, or a flaky test.
- **Flaky-test finder.** Finds tests that fail intermittently and files an issue for each.
- **Upgrade tester.** Exercises upgrades from released versions to a candidate build and files issues for regressions.
- **Human notifier.** Tells the right person when work becomes `ready-for-human`.

#### Implementation

Implementers produce a change and open a PR. Work that needs a design gets a spec first. A spec is a design document that spells out the architectural and implementation choices that guide the build, and it is much lighter than an RFC. A spec lives in the issue its PRs implement and not in the repository, so that agents do not pick up stale guidance from old specs. A human reviews the spec before the build starts or together with the PR; see [Design review](#design-review).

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

Agents that could staff Implementation:

- **Spec writer.** Writes the spec for work that needs a design.
- **Implementer.** Builds the change and opens a PR.
- **Rebaser.** Resolves conflicts with the base on merge-ready PRs.
- **Refactorer.** Opens PRs that simplify code while keeping the same functionality.
- **Post-merge refactorer.** Simplifies code a recent merge touched while keeping the same functionality.
- **CI optimizer.** Makes CI faster while keeping the same coverage and risk.

#### Review

An assessor scores risk again when the PR opens, because a low-risk change can be implemented in a risky way. The PR takes the higher of its own tier and the tier of the work it implements. Reviewers each judge one concern, cheapest first. The PR's risk tier decides whether a human reviews before merge. On medium-risk work, agents review the PR and the implementer fixes what they find before a human reviews it, so the human sees a change that has already passed every agent gate.

```mermaid
flowchart LR
  pr[PR] --> score[risk scored again] --> cheap[deterministic checks] --> focused[single-concern reviewers] --> deep[expensive reviewers]
  cheap -->|fail| impl[back to Implementation]
  focused -->|changes needed| impl
  deep -->|changes needed| impl
  deep -->|pass| tier{PR risk tier}
  tier -->|low| merged[acceptable code]
  tier -->|medium or high| human[human review] --> merged
```

Agents that could staff Review. The [reviewer catalog](reviewer-catalog.md) places each in a tier:

- **Spec reviewer.** Checks that the change does what its spec says, and no more.
- **Code reviewer.** Checks that the change is correct and maintainable.
- **Compatibility reviewer.** Checks that public contracts stay compatible.
- **Concision reviewer.** Checks that docs, comments, and code carry no needless words or unrequested additions.
- **Architecture reviewer.** Checks that the change fits crate boundaries and the existing design.
- **Security reviewer.** Checks that the change keeps sandbox, policy, credential, and crypto boundaries intact.
- **End-to-end acceptance reviewer.** Checks that the change does what the issue asks in a running system.
- **Red team reviewer.** Attacks a change's sandbox and policy boundaries before it merges.

The factory steps up its attention to a piece of work at two points. The first is when the work is [accepted](../../CONTRIBUTING.md#accepted-work). The second is when its PR is **merge-ready**: every required review gate has passed, every review comment is addressed, and the intent is to land it.

The rebaser acts only on merge-ready PRs. It resolves conflicts with the base as soon as they block landing. Before a PR is merge-ready, conflicts belong to whoever is implementing the change.

#### Division of labor

All work in the factory is either waiting for a human or an agent to drive the next action to move it forward, and it's marked accordingly as either `ready-for-human` or `ready-for-agent`.

The labels are chosen to follow the triage labels in [Matt Pocock's skills](https://github.com/mattpocock/skills) as they're both popular and unambiguously named.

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

Gator is the reference for packaging: an `agent.yaml` manifest, a sandbox image, a sandbox policy, declared providers, and a payload baked into the image. The packaging RFC will generalize that shape and define how it expresses the contract above.

An agent declares the harness or harnesses it runs on. No agent is required to run on several, and none is prohibited from it.

### Triggering and orchestration

Repositories send events to the factory, and agents react to them. This layer does more than GitHub Actions does today: it takes in issue, PR, and comment events, runs schedules, hands work from agent to agent, queues it, and applies budget and priority before spending agent time.

The agent orchestration RFC will decide who provides this layer. It will evaluate each option against these criteria: GitHub issue, PR, and comment event intake; an access model that works with outside contributors; budget and queueing controls; iteration caps; and approval gates. GitHub Actions remains one of the factory's triggers whatever that RFC decides. The contract above keeps agents portable across triggers.

### Supporting components

Below the orchestration layer, the factory incorporates open source agent components where it needs them, and chooses another option only where it is superior. Where a component falls short, the project records the gap and raises it with the owning project.

| Layer | Possible Components | Status |
|---|---|---|
| Sandbox | OpenShell | Fixed by this RFC |
| Harness abstraction | Agent Client Protocol (ACP), NeMo Fabric, or a thin adapter over each harness's headless CLI | To evaluate |
| Telemetry | OpenShell OTel and OCSF streams, with NeMo Relay, Langfuse, or Arize Phoenix for harness sessions | To evaluate |
| Evals | NeMo Helix, Inspect AI, or promptfoo | To evaluate |
| Model routing | Envoy AI Gateway, NeMo Switchyard, or LiteLLM  | To evaluate |

### Risk and supervision

Three supervision modes match three levels of risk.

| Mode | Low risk | Medium risk | High risk |
|---|---|---|---|
| Unsupervised implementation and review | Preferred | Not allowed | Not allowed |
| Unsupervised implementation, human reviewed | Allowed | Preferred | Not allowed |
| Supervised implementation and review | Not needed | Allowed | Required |

An assessor scores risk before Implementation starts, again when the PR opens, and again when a change widens. Inputs to the score:

- Reversibility. Irreversible changes add risk.
- Blast radius, estimated from leading indicators: how likely the change or defect is to affect the target core configuration, and how crippling it is.
- Complexity and dependencies.
- Expanding range of affected functionality. A change that widens triggers deeper review.

The score sets the label. Work in the two unsupervised lanes is `ready-for-agent`. Work that needs pairing is `ready-for-human`, and the contributor who picks it up directs agents, factory or otherwise, from a local session.

Decomposition as a way to reduce risk is encouraged. Splitting a high-risk work item into low and medium risk items increases velocity by allowing more unsupervised agentic work.

The decision to split a work item requires human review. The agent recommends a split and shows how it scores the risk of each item. Once a human approves, the agent makes the split and labels each item by its risk. Each resulting item is a full vertical slice that stands on its own. A split never ships the docs in one item and the code they describe in another.

The same pattern holds for every label change. An agent sets `ready-for-agent` only on work that scores low or medium risk, and work that shows any sign of more risk is scored at the next level up. An agent never moves work from `ready-for-human` to `ready-for-agent` without a human's approval.

#### Design review

Work that needs a design is at least medium risk. Low-risk work needs no design, so the unsupervised lane has no spec other than the issue description. High-risk work is handled by a human paired with an agent, so a human directly shapes the design and implementation directly.

A human reviews every design spec. When the work item is medium risk, the spec may be reviewed together with the implementation in the PR when any of these are true:

- **The build is cheap.** Implementing and re-implementing costs little time and few tokens, so a rejected design wastes little.
- **A human already made the design decision.** The spec implements an accepted RFC, a maintainer-written design in the issue, or one piece of a parent spec a human approved.
- **The design follows an established pattern.** For example, another provider or driver built on an existing template.
- **The design is internal and reversible.** It changes no public contract or security boundary, and a revert undoes it.

Human spec review gates implementation when any of these hold:

- **The work is high risk.**
- **The design changes a public contract or a security boundary:** proto, CLI, config, policy schema, crypto, or sandbox policy.
- **The design contains an irreversible change,** such as a data migration.
- **The design adds a dependency or new architecture.**
- **A reviewer agent flags the spec for review.**
- **The spec writer records open questions.**

A spec that fits neither list gets human review before implementation.

### Agent lifecycle and evals

An agent joins the factory in steps:

1. Build a skill.
2. Wrap it as an invocable agent that meets the contract.
3. Tune and test it with direct invocation.
4. Build evals that judge its output.
5. Tune model, effort, and prompts against the evals.
6. Measure its value against its cost for as long as it runs.

The same evals decide scope. If a narrower agent scores better per token or per minute, maintainers split the agent. They retire an agent whose cost exceeds its value.

### Metrics and telemetry

Metrics influence both human behavior and agent choices.

| Metric | Group | Measures |
|---|---|---|
| Time to disposition | Flow | From an issue or PR opening to its accept or decline decision |
| Time to first review | Flow | From a PR opening to its first review, by an agent or a human |
| Time to merge | Flow | From a PR opening to its merge |
| Time to human response | Flow | From `ready-for-human` to the human's next action |
| Work in flight | Flow | Open items at each stage, split by routing label |
| Check duration | Flow | Median and 95th percentile time of pre-commit and of required CI checks |
| Safe change rate | Safety | Merged changes per week that are not later reverted, by risk tier |
| Reverts and escaped defects | Safety | Merged changes later reverted, and bugs traced to a merged change, by risk tier and supervision mode |
| Days since the last accident | Safety | Time since a merged change last caused harm |
| Risk score agreement | Safety | How often a maintainer overrides the assessor's risk score, and in which direction |
| Run volume | Fleet | Runs per agent, with skip rate and the rate of runs that reach an iteration cap |
| Run cost | Fleet | Run time, tokens, and cost per run, by agent, harness, and model |
| Output acceptance | Fleet | Share of an agent's output that stands without human correction: PRs merged unedited, findings acted on, labels left in place |

Agents return a defined result, and measurements move to OpenShell's own observability streams wherever possible. OpenShell does not emit per-agent token, cost, and run-time metrics today. That emission work is out of scope for this RFC; instead, it should be tracked in OpenShell issues.

### Companion documents

Companion documents live in this folder.

| Companion document | Scope |
|---|---|
| [Risk scoring rubric](risk-scoring-rubric.md) | Inputs to the score, how they combine, and the thresholds for each risk tier |
| [Reviewer catalog](reviewer-catalog.md) | Each reviewer, the one concern it judges, its place in the review order, and its cost |
| [Metrics catalog](metrics-catalog.md) | Metric names, definitions, dimensions, and the stream that carries each |

## Implementation plan

The project builds the factory incrementally, starting from agents that already run.

1. **Inventory and Conformance.** Describe the existing agents in the contract's terms: Gator, the labeler, the Issue Triage Gate, the Codex Compatibility Review, and the Codex Security Review. Record where each one departs from the contract, then align each in turn.
2. **Risk scoring.** Ship the scoring rubric and a risk assessor in advisory mode. Compare its scores with maintainer judgment before it gates anything.
3. **Packaging.** Land the packaging RFC and migrate Gator to it, building on [#5723](https://github.com/ai-openshell/openshell/issues/5723).
4. **Fill the pipeline.** Add reviewers and implementers one at a time through the lifecycle, lowest-risk work first. Each new automated trigger starts throttled, with human review on every PR it produces.
5. **Scheduled upkeep.** Add the flaky-test finder, refactorer, and CI optimizer once the risk gates are in force.
6. **Orchestration.** Land the agent orchestration RFC and decide who provides the orchestration layer.
7. **Telemetry.** Define the metrics in the catalog and file OpenShell issues for the emission it needs. Start collecting flow metrics for existing agents, and add fleet metrics as OpenShell emits them.
8. **Widen.** Onboard further repositories, then extensions.

## Risks

- **Unsafe autonomy.** An agent merges a harmful change.
  - *Mitigation:* risk tiers, advisory mode before gating, iteration caps, and sandbox policy.
- **Cost growth.** A fleet of agents spends more than it returns.
  - *Mitigation:* prechecks, budget gates, and per-agent value-versus-cost review.
- **Component dependency.** Adopting components the project does not control ties factory progress to other projects' roadmaps.
  - *Mitigation:* a contract that keeps agents portable, and adopting only what is needed.
- **Review load.** A factory that produces changes faster than maintainers review them moves the bottleneck instead of removing it.
  - *Mitigation:* throttled triggers, progressive review before asking a human, and small changes.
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

Kelos, GitHub Agentic Workflows, and Fabro each cover part of the problem. None runs agents in OpenShell sandboxes today, and none ships risk-tiered supervision that this review found. Neither gap rules a platform out. An adapter can run a platform's agents in OpenShell sandboxes, and Fabro appears adaptable to the risk model above. Adopting one unchanged does not meet the factory's needs, so the remaining costs are the adaptation work and a dependency on another project's roadmap. The agent orchestration RFC will weigh each platform on those costs.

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

## Follow-on RFCs

| Follow-on RFC | Scope |
|---|---|
| Agent packaging and runtime | Directory layout, manifest, entrypoint, image build, multiple harnesses. Gator as reference |
| Agent identity | How an agent authenticates to GitHub and posts as itself across many sandboxes |
| Agent orchestration | Event intake, scheduling, budget and prioritization, multi-repository and extension onboarding, installing OpenShell plus the factory |

## Open questions

- What unit does a budget cap: a run, an agent, a work item, or a day? Who sets it? The agent orchestration RFC will answer this.
- Which supporting layers must exist before the first new agent ships? The working answer is telemetry and evals. Harness abstraction and model routing wait until a second harness or model needs them.
- Who pays for factory runs against an extension's repository: the project, or the extension's owner with their own credentials and compute?
