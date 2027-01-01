# Risk scoring rubric

Companion to [RFC 0026](README.md#risk-and-supervision).

## Inputs

Record whether an agent generated the request and trace it to its originating work item when known. Check standing authorization and escalate out-of-scope work for explicit acceptance. Both factors inform supervision. Their effect on tier selection remains open during advisory scoring.

An assessor rates each table input as low, medium, or high.

| Input | Low | Medium | High |
|---|---|---|---|
| Reversibility | A revert undoes the change | A revert needs a follow-up step, such as a config or cache change | Irreversible: a data migration, a change to an already published artifact, or a protocol change |
| Criticality of impact | An operator sees wrong or missing information, or a build step breaks visibly. A release is blocked until the change is reverted, or fails and spends a version number | A sandbox or gateway cannot start, stop, or stay connected, or works unreliably. PRs are blocked, so the revert needs a maintainer to bypass a required check | Enforcement or isolation fails |
| Size of change | Up to 200 lines added and up to 10 files touched | More than that, up to 1,000 lines added and 30 files touched | More than 1,000 lines added, or more than 30 files touched |
| Architecture | The change follows existing structure and patterns | The change adds a module or a new pattern inside one crate | The change adds new architecture: a crate, a service or process, a boundary between components, or a pattern that replaces an existing one |
| Coupling | Little other code depends on the touched code | Several crates or many callers depend on it | Most of the workspace depends on it |
| Contracts and boundaries | No public contract or security boundary changes; a compatible dependency update with passing relevant tests | An additive change to a public contract, or a dependency update with compatibility uncertainty | A breaking change to a public contract, any change to a security boundary, or a new dependency |
| Testing | Mature, reliable tests exercise the changed behavior and run on the PR | Coverage relies on new or changed tests, exercises only part of the behavior, or includes flaky or skipped tests | No tests exercise the changed behavior before merge, including when relevant jobs run only on main |

Public contracts are proto, CLI, config, and policy schema. Security boundaries include crypto and sandbox policy.

The testing input rates how much of the changed behavior the tests exercise, how independent the evidence is from tests written or rewritten with the implementation, and whether the relevant checks actually run on the PR. A green PR does not establish coverage when the proving job runs only after merge. The project measures neither test coverage nor test reliability today, so the assessor judges both from the change and the test history.

Size of change counts the lines added and the files touched, leaving out tests, lockfiles, and generated files. A script computes both from the diff. A change rates low only when both counts are within the low limit. Size is rated on a PR only: an issue has no size, so this input never raises an issue's tier. The thresholds are a starting point taken from the sizes of changes merged to main, where about half fall within the low limit and about one in five exceeds the high one.

Coupling rates how much other code relies on the touched code, counted as dependent crates and callers. The project does not measure it today. `cargo metadata` gives dependent crates, and the assessor judges the rest.

### Criticality of impact

Criticality rates what fails if the change is wrong.

| Rating | What fails if the change is wrong | Examples |
|---|---|---|
| High | Enforcement or isolation: a policy decision, the sandbox boundary, credentials | Policy evaluation, L7 enforcement, seccomp mediation, credential injection |
| Medium | A sandbox or gateway cannot start, stop, or stay connected, or works unreliably. Contributors cannot merge a PR, so the revert cannot flow through the normal checks and needs a maintainer to bypass one | Sandbox creation, compute drivers, supervisor session, provisioning, policy DNS lookups, required PR checks |
| Low | An operator sees wrong or missing information, or a build or CI step breaks in a way that is easy to see and quick to fix. The project cannot ship a release until the change is reverted, or a release fails and spends a version number | Listing sandboxes, gateways, and workspaces, TUI display, CLI help, docs, most build and CI changes, release workflows |

How often the code runs adjusts the rating. Code that runs on every request, connection, lookup, or syscall raises a low rating to medium, because an intermittent failure there is close to a complete one. Frequency never raises a rating to high.

The assessor scores a change as if every option it adds is turned on. Shipping a change off by default does not lower its rating.

## Combining the inputs

The risk tier is the highest rating any scored input reaches. When a signal is ambiguous, the assessor rates that input at the next level up. Work that needs a design is at least medium risk; see [Design review](README.md#design-review).

## From tier to label

| Tier | Label an agent may set | Path |
|---|---|---|
| Low | `ready-for-agent` | Agents implement, review, and merge |
| Medium | `ready-for-agent` | Agents implement, review, and fix. The PR lands only after a human reviews it |
| High | `ready-for-human` | A human directs the work |

An agent never moves work from `ready-for-human` to `ready-for-agent` without a human's approval.

### Starting point

This rubric is strict by design. Every input must rate low for work to be low risk, ambiguity rounds up, and three inputs, architecture, coupling, and testing, rest on judgment. Most work scores medium at first, so a human reviews nearly every agent PR before it lands.

The project loosens the rubric from evidence. The risk score agreement metric shows where humans approve medium-risk work without changes, and those cases justify relaxing a specific input.

Reviewers of this RFC are invited to say whether this starting point is right, and which classes of work should land without human review from the start.

## Leading indicators

An assessor scores an issue before any code exists. It reads these signals from the issue alone:

- The area and topic labels.
- The components, crates, or files the issue names.
- Whether the issue names a public contract or a security boundary.
- Words that signal irreversibility, such as migration, breaking, or removal.
- Whether the issue asks for new behavior or a change to existing behavior.

## Re-scoring

An assessor scores a piece of work:

- Before Implementation starts. This score comes from the work item and projects the risk of the work.
- At the start of each pass through Review. The assessor scores the diff itself, because a low-risk change can be implemented in a risky way and a fix made during review can change the risk.

Each Review score replaces the one from the pass before, so a PR that widens rates higher and a PR that shrinks or drops a risky piece rates lower. The PR's tier is the higher of its latest score and the tier of the work it implements.

## Overrides

A maintainer overrides a score in either direction and records the reason. Overrides feed the [risk score agreement](README.md#metrics-and-telemetry) metric.

## Advisory mode

The risk assessor starts in advisory mode. It posts scores, and maintainers compare them with their own judgment before any score gates work.
