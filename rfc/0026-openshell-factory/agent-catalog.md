# Agent catalog

Companion to [RFC 0026 Factory Model](README.md#factory-model).

The catalog lists the agents that could staff each stage of the factory, and what each one does in the terms of the [agent contract](README.md#agent-contract). The catalog is open. To suggest an agent, or a change to one listed here, comment on the row or the section it belongs in.

Each entry gives:

- **Job:** the one thing the agent does.
- **Trigger:** what starts it.
- **Output:** what it leaves behind.
- **Status:** whether an agent does this job today.

Every trigger and output below is illustrative. The factory controls dispatch, claims and authoritative writes for every role. An agent marked as running today has not yet been checked against the contract; the RFC's implementation plan starts with that inventory.

## Assessment agents

Assessors decide whether work is well formed, how risky it is, and whether the project wants it.

| Agent | Job | Trigger | Output | Status |
|---|---|---|---|---|
| Labeler | Apply area and topic labels to issues and PRs | An issue or PR opens or changes | Labels on GitHub issues and PRs | Runs today as the [labeler agent](../../.agents/agents/labeler/) |
| Triage agent | Check that a submission is well formed and ask its author for what is missing | An issue or PR opens, or its author responds | A comment naming what is missing, or a pass to risk scoring | Runs today in part as the Issue Triage Gate |
| Risk assessor | Score the risk of an issue or PR against the [risk scoring rubric](risk-scoring-rubric.md) | Triage passes, a PR opens, or a change widens | A risk tier with the rating for each input | Proposed |
| Acceptance classifier | Weigh value against risk and recommend whether the project accepts the work | A risk score is recorded | An accept or decline recommendation with reasons, and a routing label on accepted work | Proposed |
| Failed-test analyzer | Work out whether a failed test run points to broken code, a broken test, or a flaky test | A required check fails | A finding on the PR, and an issue for a broken or flaky test | Proposed |
| Flaky-test finder | Find tests that fail intermittently | Scheduled run | An issue for each flaky test | Proposed |
| Install/Upgrade tester | Exercise fresh installs and upgrades from released versions to a candidate build | Scheduled run, or a release candidate is cut | An issue for each regression | Proposed |
| Notifier | Tell the right person when work needs them | Work becomes `ready-for-human` | A notification to the person or group that owns the decision | Proposed |

## Implementation agents

Implementers produce a change and open a PR.

| Agent | Job | Trigger | Output | Status |
|---|---|---|---|---|
| Spec writer | Write the spec for work that needs a design | Accepted work that needs a design becomes `ready-for-agent` | A spec in the issue, with any open questions recorded | Proposed |
| Coder | Build the change | Work becomes `ready-for-agent`, with its spec approved where one is required, or a reviewer returns changes needed | A PR, or `ready-for-human` when the iteration cap is reached | Proposed |
| Merge Conflict Resolver | Resolve conflicts with the base | A merge-ready PR conflicts with its base | An updated branch | Proposed |
| Refactorer | Simplify code while keeping the same functionality | Scheduled run | A PR | Proposed |
| CI optimizer | Find the fastest CI that provides the same protection | Scheduled run, or a change to a CI workflow | A PR | Proposed |
| Agent tuner | Tune a factory agent's model, effort, and prompts against its evals and metrics. Limit tuning to agents maintained in-tree | Scheduled run, or an agent's eval scores or cost drift | A PR that changes the agent's configuration, with eval results before and after | Proposed |

## Review agents

Reviewers each judge one concern. They run in three tiers, cheapest first, and a change reaches a tier only after it passes the one before.

### Tier 1: Deterministic checks

Scripts and tools that give the same answer every time. They run first because they are fast and cost no tokens, so no model reviews a change that fails them.

| Agent | Job | Trigger | Output | Status |
|---|---|---|---|---|
| Format, lint, and tests | Check that the change builds, passes its tests, and meets style rules | A PR opens or changes | Pass or fail on the PR | Runs today in pre-commit and CI |
| Commit checks | Check that commits are signed, signed off, and follow Conventional Commits | A PR opens or changes | Pass or fail on the PR | To be confirmed in the inventory |
| Issue acceptance | Check that the PR is accepted work | A PR opens or changes, or its linked issue changes | Pass or fail on the PR; acceptance label | Runs today as the PR Issue Acceptance check |

### Tier 2: Single-concern reviewers

Model-driven reviewers that read the diff and judge one concern each. They run second because each is cheap, and together they catch most problems before the costly reviews start.

| Agent | Job | Trigger | Output | Status |
|---|---|---|---|---|
| Spec reviewer | Check that the change does what its spec says, and no more | Tier 1 passes | Pass, or findings on the PR | Proposed |
| Code reviewer | Check that the change is correct and maintainable | Tier 1 passes | Pass, or findings on the PR | Runs today in part as Gator, using the [principal engineer reviewer](../../.agents/agents/principal-engineer-reviewer/) prompt |
| Compatibility reviewer | Check that public contracts stay compatible | Tier 1 passes | Pass, or findings on the PR | Runs today as the Codex Compatibility Review |
| Concision reviewer | Check that docs, comments, and code carry no needless words or unrequested additions | Tier 1 passes | Pass, or findings on the PR | Proposed |

### Tier 3: Holistic reviewers

Model-driven reviewers that need the wider codebase or a running system. They run last because each costs the most time and tokens, so they see only changes that have passed everything else.

| Agent | Job | Trigger | Output | Status |
|---|---|---|---|---|
| Architecture reviewer | Check that the change fits crate boundaries and the existing design | Tier 2 passes | Pass, or findings on the PR | Proposed |
| Security reviewer | Check that the change keeps sandbox, policy, credential, and crypto boundaries intact | Tier 2 passes | Pass, or findings on the PR | Runs today as the Codex Security Review |
| End-to-end acceptance reviewer | Check that the change does what the issue asks in a running system | Tier 2 passes | Pass, or findings on the PR | Proposed |
| Red team reviewer | Check that the change's sandbox and policy boundaries hold under attack | Tier 2 passes, or scheduled run | Pass, or findings on the PR | Proposed |

### Results

Failed checks and review findings from a Review tier sends the PR back to Implementation to address those findings. When all findings on a PR have been addressed (either by changes or in comments on the PR), review starts again at tier 1.
