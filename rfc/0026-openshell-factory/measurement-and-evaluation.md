# Measurement and evaluation

Discussion outline for determining whether the [factory](README.md#metrics-and-telemetry) helps OpenShell ship safe changes. The [metrics catalog](metrics-catalog.md) identifies existing sources and gaps.

## Trace an outcome

Assign a run ID before execution. A folded section on a review or issue comment should let an authorized operator find the live or historical run, its OpenShell sandbox, cluster logs, OCSF events, traces exported over OTLP and retained artifacts. Keep internal details behind access checks. Preserve the link after sandbox deletion.

## Compare results

- Compare time to disposition, time to merge, review backlog and safe change rate with the existing workflow. Track corrections, incidents and work created by prior runs.
- Record input, output, cached and reasoning tokens where available. Distinguish estimated from billed cost. Compare cost per accepted result across agents, models and releases.
- Evaluate enrolled agents over time and when models change. Explicitly enable candidate trials. Identify variants by immutable build and configuration rather than assigning each a production version. Keep trial results out of production decisions.
- Use maintainer corrections as regression cases. Flag deteriorating agents for review or suspension. Limit future automated tuning to in-tree agents. External authors maintain their own agents.

## Questions to resolve

Which signals can OpenShell supply directly? Which require inference-provider or factory records? What evidence justifies promotion or withdrawal, and how long should operators retain it?
