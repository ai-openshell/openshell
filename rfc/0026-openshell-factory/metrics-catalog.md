# Metrics catalog

Companion to [RFC 0026](README.md#metrics-and-telemetry). This document is a first draft.

| Metric | Unit | Dimensions | Source | Available today |
|---|---|---|---|---|
| Time to disposition | Duration | Repository, issue or PR | GitHub events | Yes |
| Time to first review | Duration | Repository, reviewer kind | GitHub events | Yes |
| Time to merge | Duration | Repository, risk tier | GitHub events | Yes, without risk tier |
| Time to human response | Duration | Repository, stage | GitHub label events | No. Needs the routing labels |
| Work in flight | Count | Stage, routing label | GitHub labels | No. Needs the routing labels |
| Check duration | Duration, median and 95th percentile | Check name | GitHub Actions for CI, local reporting for pre-commit | CI only |
| Safe change rate | Changes per week | Risk tier | GitHub events | Yes, without risk tier |
| Reverts and escaped defects | Count | Risk tier, supervision mode | GitHub events, plus a link from a bug to the change that caused it | Reverts only |
| Days since the last accident | Days | Repository | An accident record | No. Needs a definition of an accident |
| Risk score agreement | Share of scores overridden | Direction of the override | Risk assessor results and maintainer overrides | No. Needs the risk assessor |
| Run volume | Count | Agent, result, skipped, cap reached | Agent results | Partly, from workflow runs |
| Run cost | Duration, tokens, cost | Agent, harness, model | OpenShell observability streams | No. Needs OpenShell emission |
| Output acceptance | Share of output unchanged | Agent, output kind | GitHub events | Partly |

## Open definitions

- What counts as an accident. Working definition: a merged change causes harm that reaches users, or blocks the main branch or a release pipeline until it is reverted or fixed. A revert during a period the project declares in advance as unstable, such as a repository migration, is not an accident. Still open: who declares such a period, and who records an accident.
- How a bug links to the change that caused it.
- The fields of an agent's result.
