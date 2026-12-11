# Metrics catalog

Companion to [RFC 0026 Metrics and Telemetry](README.md#metrics-and-telemetry).

| Metric | Measures | Unit | Dimensions | Source | Available today |
|---|---|---|---|---|---|
| Time to disposition | How long it takes to accept or decline an issue or PR after it opens | Duration | Repository, issue or PR | GitHub events | Yes |
| Time to first review | How long a PR waits for its first review, by an agent or a human | Duration | Repository, reviewer kind | GitHub events | Yes |
| Time to merge | How long a PR takes from opening to merge | Duration | Repository, risk tier | GitHub events | Yes, without risk tier |
| Time to human response | How long work waits at `ready-for-human` before the human acts | Duration | Repository, stage | GitHub label events | No. Needs the routing labels |
| Work in flight | How many items are open at each stage, and who advances them | Count | Stage, routing label | GitHub labels | No. Needs the routing labels |
| Check duration | How long pre-commit and the required CI checks take | Duration, median and 95th percentile | Check name | GitHub Actions for CI, local reporting for pre-commit | CI only |
| Safe change rate | How many changes merge each week and are not later reverted | Changes per week | Risk tier | GitHub events | Yes, without risk tier |
| Reverts and escaped defects | How many merged changes are later reverted, and how many bugs trace to a merged change | Count | Risk tier, supervision mode | GitHub events, plus a link from a bug to the change that caused it | Reverts only |
| Days since the last incident | How long since a merged change last caused harm | Days | Repository | An incident record | No. Needs a definition of an incident |
| Risk score agreement | How often a maintainer overrides the assessor's risk score, and in which direction | Share of scores overridden | Direction of the override | Risk assessor results and maintainer overrides | No. Needs the risk assessor |
| Run volume | How often each agent runs, skips, or reaches an iteration cap | Count | Agent, result, skipped, cap reached | Agent results | Partly, from workflow runs |
| Run cost | How much time, how many tokens, and how much money each run takes | Duration, tokens, cost | Agent, harness, model | OpenShell observability streams | No. Needs OpenShell emission |
| Output acceptance | How much of an agent's output stands without human correction: PRs merged unedited, findings acted on, labels left in place | Share of output unchanged | Agent, output kind | GitHub events | Partly |

## Open definitions

- What counts as an incident. Working definition: a merged change causes harm that reaches users, or blocks the main branch or a release pipeline until it is reverted or fixed. A revert during a period the project declares in advance as unstable, such as a repository migration, is not an incident. Still open: who declares such a period, and who records an incident.
- How a bug links to the change that caused it.
- The remaining fields of an agent’s result. Each result must list every required check as passed, failed, or not run, with its command and exit code (absent when not run). Missing tools or a file inspection cannot be reported as a successful compile or test.
