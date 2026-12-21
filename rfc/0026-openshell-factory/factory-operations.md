# Factory operations

Discussion outline for operating a licensed installation under [RFC 0026](README.md#coordination-and-signalling). Operators decide how to spend their capacity within the project's rules.

## Scheduling and flow

Start with human-set limits and deterministic backpressure. A pool of ten coder identities can bound simultaneous implementations while still producing more PRs than people can review. Measure both active assignments and work waiting downstream.

- Adjust the share of capacity for features, defects, hardening and maintenance. Allow maintainers to expedite an issue or PR without changing its risk tier.
- When human review backs up, favor remediation that helps existing PRs land. Keep independent low-risk work flowing where it requires no human intervention.
- Explore aging, fair share and backfilling. Consider reserving approachable issues for new contributors when urgency permits.

## Operator controls

Document how maintainers grant and revoke licenses, change required releases, and limit inference spend. Rotate or revoke one agent's credentials without disabling unrelated work.

Exercise a human-operated andon cord at several scopes, from one activity to the whole factory. Control new starts, active runs and write authority separately. Confirm enforcement, preserve available evidence and record who authorized recovery.

## Questions to resolve

- How quickly can operators stop destructive writes if a factory loses connectivity? Compare live GitHub controls with a separate signalling service.
- Which limits apply to a work item across retries and follow-ons? Who pays for work on extensions?
- How do operators verify recovery before resuming dispatch?
