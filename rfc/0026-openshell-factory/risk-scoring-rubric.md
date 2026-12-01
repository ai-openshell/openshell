# Risk scoring rubric

Companion to [RFC 0026](README.md#risk-and-supervision). This document is a first draft.

## Inputs

An assessor rates each input as low, medium, or high.

| Input | Low | Medium | High |
|---|---|---|---|
| Reversibility | A revert undoes the change | A revert needs a follow-up step, such as a config or cache change | Irreversible: a data migration, a published release, or a protocol change |
| Blast radius | One component, off the default path | Several components, or the default path | A sandbox boundary, gateway authentication, policy enforcement, or every user |
| Complexity and dependencies | A small change with no dependency changes | A change across crates, or a dependency update | A new dependency or new architecture |
| Widening | The change stays inside the scope the issue states | The change touches adjacent functionality | The change expands the range of affected functionality |
| Contracts and boundaries | No public contract or security boundary changes | An additive change to a public contract | A breaking change to a public contract, or any change to a security boundary |

Public contracts are proto, CLI, config, and policy schema. Security boundaries include crypto and sandbox policy.

## Combining the inputs

The risk tier is the highest rating any input reaches. When a signal is ambiguous, the assessor rates that input at the next level up. Work that needs a design is at least medium risk; see [Design review](README.md#design-review).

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
- When its PR opens.
- When the change widens: the PR touches paths outside the ones the last score covered.

## Overrides

A maintainer overrides a score in either direction and records the reason. Overrides feed the [risk score agreement](README.md#metrics-and-telemetry) metric.

## Advisory mode

The risk assessor starts in advisory mode. It posts scores, and maintainers compare them with their own judgment before any score gates work.
