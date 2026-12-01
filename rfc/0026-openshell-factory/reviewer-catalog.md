# Reviewer catalog

Companion to [RFC 0026](README.md#review). This document is a first draft.

Reviewers run in three tiers, cheapest first. A change reaches a tier only after it passes the one before.

| Tier | Reviewer | Concern | Kind |
|---|---|---|---|
| 1. Deterministic checks | Format, lint, and tests | The change builds, passes its tests, and meets style rules | Deterministic |
| 1. Deterministic checks | Commit checks | Commits are signed, signed off, and follow Conventional Commits | Deterministic |
| 1. Deterministic checks | Issue acceptance | The PR links accepted work | Deterministic |
| 2. Single-concern reviewers | Spec | The change does what its spec says, and no more | Model-driven |
| 2. Single-concern reviewers | Code | The change is correct and maintainable | Model-driven |
| 2. Single-concern reviewers | Compatibility | Public contracts stay compatible | Model-driven |
| 2. Single-concern reviewers | Concision | Docs, comments, and code carry no needless words or unrequested additions | Model-driven |
| 3. Expensive reviewers | Architecture | The change fits crate boundaries and the existing design | Model-driven |
| 3. Expensive reviewers | Security | The change keeps sandbox, policy, credential, and crypto boundaries intact | Model-driven |
| 3. Expensive reviewers | End-to-end acceptance | The change does what the issue asks in a running system | Model-driven |

## Results

Each reviewer returns pass or changes needed. Changes needed sends the PR back to Implementation with the reviewer's findings.

## Cost

Each reviewer's cost in time and tokens comes from the fleet metrics in the [metrics catalog](metrics-catalog.md). Cost decides a reviewer's tier.
