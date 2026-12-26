# Factory security and threat model

Discussion outline for a companion to [RFC 0026](README.md#security-and-trust) or a future RFC. Trace information and authority across the full workflow. A low-risk documentation change can still carry a malicious instruction.

## Scenarios to test

| Scenario | Evidence to seek |
|---|---|
| An issue asks a reviewer to quote a private advisory | The public review sandbox cannot read the advisory, including through search, attached providers or a previous assignment. |
| A comment claims a maintainer approved a change | Only a permitted action by an authenticated maintainer changes the decision. |
| A coder hides instructions in metadata or a follow-on issue | Tools own metadata and constrain labels. Assessment treats the new description as untrusted and checks lineage and disclosure risk. |
| Two individually restricted agents pass private information through a shared cache or queue | Isolation prevents reuse of private state. Agents cannot read or write the dispatch queue. |
| An interrupted worker publishes after reassignment | The publication path checks the current claim, revision and authority and rejects obsolete results. |
| A defective reviewer continues writing after a stop request | Operators can cut off writes independently, trace affected actions and confirm termination. |

## Responsibility across proposals

RFC 0026 establishes invariants. [Enrollment](factory-agents.md) tests what each agent can actually reach. [Operations](factory-operations.md) controls live authority and recovery. [Measurement](measurement-and-evaluation.md) supplies evidence without exposing sensitive data in public diagnostics.

## Questions to resolve

Which controls must the project enforce independently of the licensed operator? How do we test indirect channels through inference, tools, rendered Markdown and telemetry? Which findings require a private reporting path?
