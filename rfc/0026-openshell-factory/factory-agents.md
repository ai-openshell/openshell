# Factory agents

Discussion outline for [RFC 0032](https://github.com/ai-openshell/openshell/pull/6353). [RFC 0026](README.md#agent-contract) defines how an agent participates. This proposal will describe how a licensed operator puts one into service.

## From candidate to assignment

1. **Qualify once for the project.** Evaluate a candidate against representative tasks for its role. Identify the image, skills, prompts, harness, model and policy used. Publish the required production release and image digest. A change to a review subagent can require a new Gator release.
2. **Enroll locally.** Check the image in isolation, validate the configuration and policy, start the agent in OpenShell and run required role-specific checks. Verify actual access through providers and tools against the [Rule of Two](README.md#security-and-trust). Record the permitted assignments and event, schedule or manual triggers.
3. **Run within the assignment.** Give the agent a bounded task and the access it needs. Record the effective configuration, policy, sandbox and result against a run ID. Verify that an interrupted or skipped attempt cannot appear successful.
4. **Update or withdraw.** Require the current release for new production runs. If it is unavailable, stop dispatch for that role. During routine updates, short-lived reviewers finish naturally. Emergency directives can stop existing runs independently.

## Questions to resolve

- Does enrollment also deploy the agent? How does an operator demonstrate compliance after a local policy or model change?
- How do we test for retained state between assignments? Can a fresh sandbox and fresh context behind a stable coder identity meet the latency target?
- What evidence will let another factory verify the provenance of a result?
