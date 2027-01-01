---
name: triage-issue
description: Assess community issues, validate technical claims, request missing evidence, and prepare valid work for human disposition.
metadata:
  internal: true
---

# Triage Issue

Triage establishes whether a reported OpenShell problem is technically valid and sufficiently evidenced. A maintainer decides whether the project accepts valid work and where it belongs on the roadmap. Inspect current GitHub label names and descriptions; the general issue lifecycle uses `state:*` labels, but their exact names may change.

For a read-only sandbox preview, see the [issue triager](../../agents/triager/README.md).

## Scope and authorization

For a specific issue, assess it when requested. For batch triage, first show the issue count and a sample of titles and obtain explicit authorization before posting comments or changing labels on multiple issues. Do not infer that a label alone authorizes bulk changes.

Do not apply an acceptance state, place issues on the roadmap, or make a product investment decision. Do not introduce `agent:*` workflow labels. Follow `SECURITY.md` if the report may disclose a vulnerability; do not copy sensitive details into a public comment.

Follow [Labeling and Notifications](../../../CONTRIBUTING.md#labeling-and-notifications): defer area/topic classification labels until the work is accepted. They drive subscriber notifications, so technical classification alone must not send unaccepted intake to those streams. Continue to record appropriate triage state.

## Assess one issue

1. Read and apply the [issue assessment criteria](references/assessment-criteria.md).
2. Post a concise comment beginning with `> **📋 triage-agent**`. Explain the evidence, any exact missing information, and the next human decision. Keep this assessment judgment and comment in triage.
3. Use [`/label-issue`](../../agents/labeler/skills/label-issue/SKILL.md) to reconcile labels. Pass the assessment outcome and reviewed label subset through its assessment-only path. For accepted work, request classification when needed.

If substantial technical uncertainty remains, recommend `create-spike` with specific questions to answer. A direct user request can separately authorize planning or implementation through `build-from-issue`; it does not change the issue's recorded disposition.
