# Risk scoring rubric

Companion to [RFC 0026](README.md#risk-and-supervision). This document is a first draft.

## Inputs

An assessor rates each input as low, medium, or high.

| Input | Low | Medium | High |
|---|---|---|---|
| Reversibility | A revert undoes the change | A revert needs a follow-up step, such as a config or cache change | Irreversible: a data migration, a published release, or a protocol change |
| Criticality of impact | An operator sees wrong or missing information, or a build step breaks visibly | A sandbox or gateway cannot start, stop, or stay connected, or works unreliably. PRs or releases are blocked | Enforcement or isolation fails |
| Complexity | The touched functions are simple and the change adds little | The touched functions branch heavily, or the change adds substantial logic | The change adds new architecture or rewrites complex code |
| Dependents | Little other code depends on the touched code | Several crates or many callers depend on it | Most of the workspace depends on it |
| Widening | The change stays inside the scope the issue states | The change touches adjacent functionality | The change expands the range of affected functionality |
| Contracts and boundaries | No public contract, security boundary, or dependency changes | An additive change to a public contract, or a dependency update | A breaking change to a public contract, any change to a security boundary, or a new dependency |
| Testing | Reliable tests exercise the changed code | Tests exercise part of the changed code, or some of them are flaky or skipped | No tests exercise the changed code |

Public contracts are proto, CLI, config, and policy schema. Security boundaries include crypto and sandbox policy.

The testing input rates how much of the changed code the tests exercise and how reliable those tests are. The project measures neither test coverage nor test reliability today, so the assessor judges both from the change and the test history.

Complexity rates the code being changed, by the cyclomatic complexity of the touched functions and by how much the change adds. Dependents rates how much other code relies on the touched code, counted as dependent crates and callers. The project measures neither today. `cargo metadata` gives dependent crates, and the assessor judges the rest.

### Criticality of impact

Criticality rates what fails if the change is wrong.

| Rating | What fails if the change is wrong | Examples |
|---|---|---|
| High | Enforcement or isolation: a policy decision, the sandbox boundary, credentials | Policy evaluation, L7 enforcement, seccomp mediation, credential injection |
| Medium | A sandbox or gateway cannot start, stop, or stay connected, or works unreliably. Contributors cannot put up a PR, or the project cannot ship a release | Sandbox creation, compute drivers, supervisor session, provisioning, policy DNS lookups, required PR checks, release workflows |
| Low | An operator sees wrong or missing information, or a build or CI step breaks in a way that is easy to see and quick to fix | Listing sandboxes, gateways, and workspaces, TUI display, CLI help, docs, most build and CI changes |

How often the code runs adjusts the rating. Code that runs on every request, connection, lookup, or syscall raises a low rating to medium, because an intermittent failure there is close to a complete one. Frequency never raises a rating to high.

The assessor scores a change as if every option it adds is turned on. Shipping a change off by default does not lower its rating.

## Combining the inputs

The risk tier is the highest rating any input reaches. When a signal is ambiguous, the assessor rates that input at the next level up. Work that needs a design is at least medium risk; see [Design review](README.md#design-review).

## From tier to label

| Tier | Label an agent may set | Path |
|---|---|---|
| Low | `ready-for-agent` | Agents implement, review, and merge |
| Medium | `ready-for-agent` | Agents implement, review, and fix. The PR lands only after a human reviews it |
| High | `ready-for-human` | A human directs the work |

An agent never moves work from `ready-for-human` to `ready-for-agent` without a human's approval.

### Starting point

This rubric is strict by design. Every input must rate low for work to be low risk, ambiguity rounds up, and three inputs rest on judgment. Most work scores medium at first, so a human reviews nearly every agent PR before it lands.

The project loosens the rubric from evidence. The risk score agreement metric shows where humans approve medium-risk work without changes, and those cases justify relaxing a specific input.

Reviewers of this RFC are invited to say whether this starting point is right, and which classes of work should land without human review from the start.

## Leading indicators

An assessor scores an issue before any code exists. It reads these signals from the issue alone:

- The area and topic labels.
- The components, crates, or files the issue names.
- Whether the issue names a public contract or a security boundary.
- Words that signal irreversibility, such as migration, breaking, or removal.
- Whether the issue asks for new behavior or a change to existing behavior.

## Scoring again

An assessor scores a piece of work:

- Before Implementation starts.
- When its PR opens. A low-risk change can be implemented in a risky way, so the assessor scores the diff itself. The PR takes the higher of its own tier and the tier of the work it implements.
- When the change widens: the PR touches paths outside the ones the last score covered.

## Overrides

A maintainer overrides a score in either direction and records the reason. Overrides feed the [risk score agreement](README.md#metrics-and-telemetry) metric.

## Advisory mode

The risk assessor starts in advisory mode. It posts scores, and maintainers compare them with their own judgment before any score gates work.
