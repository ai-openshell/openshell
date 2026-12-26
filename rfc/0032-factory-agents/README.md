---
authors:
  - "@purp"
state: draft
links:
  - https://github.com/ai-openshell/openshell/issues/6352
  - https://github.com/ai-openshell/openshell/pull/6093
  - https://github.com/ai-openshell/openshell/pull/6273
---

# RFC 0032 - Factory agents

## Summary

The factory builds Gator from a reviewed OpenShell revision, packages its tools and payload into a sandbox image, publishes the image to Quay, and launches it by digest. This RFC applies that path to an agent maintained in another repository. A factory maintainer approves the external revision and the capabilities it may use. Each run identifies the source, image, and effective policy that produced its result.

## Motivation

Gator already has an agent manifest and a shared launcher. The labeler work in [PR #6273](https://github.com/ai-openshell/openshell/pull/6273) shows how a second agent can use that machinery. The [RFC 0026 discussion](https://github.com/ai-openshell/openshell/pull/6093#discussion_r4842944433) asks how maintainers can include agents developed outside OpenShell. Their source and release cadence differ, but the factory still owns what it builds and runs.

## Non-goals

[RFC 0026](https://github.com/ai-openshell/openshell/pull/6093) owns the factory packaging model, risk rubric, and workflow stages. The future orchestration RFC owns scheduling and queue selection. This proposal uses GitHub Actions as an initial caller.

## Proposal

### Build, package, and run Gator

1. The factory checks out the reviewed OpenShell commit. Gator supplies its [manifest](../../.agents/agents/gator/agent.yaml), Dockerfile, policy, provider profiles, entry point, and referenced resources. The build uses that checkout for both bundle-relative and repository-relative inputs, including Gator's shared reviewer prompt.
2. The shared [launcher](../../scripts/agents/run.sh) stages the declared payload and builds it into the sandbox image under `/etc/openshell/agent-payload`. The build-only publication path delivers the image before any work item is assigned. The factory records the source commit, agent ID and registry digest together.
3. The factory publishes to Quay. The labeler workflow proposed in #6273 illustrates the handoff: it passes `--build-only --publish-image quay.io/ai-openshell/labeler:${GITHUB_SHA}` and reports the resulting digest. Gator follows the same pattern under its own image name. A launch consumes the recorded repository and digest through `--image`. The commit tag lets a maintainer find the build.
4. For a Gator review, the caller supplies the issue or PR, the approved manifest revision, and the digest. The launcher applies the sandbox policy and attaches the approved provider profiles for the selected harness. Credentials enter at run time. The run records its effective configuration alongside the digest so a reviewer can trace a finding back to the package and access it used.

### Admit and run an external agent

Consider a one-shot documentation checker maintained in another repository. It reads a PR and returns broken links. Its maintainers supply the same bundle inputs as Gator.

1. An OpenShell maintainer submits a factory configuration change naming the source repository, full commit ID, bundle directory, and allowed access. Review covers the Dockerfile, entry point, referenced files, egress policy, and requested providers. For this checker the factory can grant read access and collect findings from its result.
2. The factory fetches that revision into an isolated build context. Bundle-relative paths resolve within the bundle and repository-relative paths within the pinned checkout. Paths that escape the checkout fail validation. The factory owns the launcher and publisher. External build steps receive neither host credentials nor registry write credentials.
3. The factory stages, builds, and publishes the package through the Gator path. Its build record also identifies the external repository and the factory configuration revision. A PR event can now select the approved digest and invoke the checker once.
4. To upgrade, a maintainer proposes a new source pin and reviews the changes to code and access. A successful build yields a new digest. Failed builds leave the previous registration usable. Rolling back selects the previously approved source, configuration, and digest together, subject to current access policy.

### Invocation and result

Each agent declares its purpose, triggers, preconditions, outputs, and limits. Manual, event, scheduled, and agent callers use the same contract. Before starting a model session, a deterministic precheck verifies eligibility, repository policy, available budget, and overlapping work. An implementing agent checks existing assignees and PRs and acquires an expiring claim. A skipped invocation records its reason.

A run has a deadline and emits a final result with its target, provenance, outcome, and any work requiring a human. Record checks as passed, failed, or skipped, with the command and exit code when executed. Gator may renew its lease across supervised cycles. The documentation checker returns after one pass. A missing final marker at the deadline signals interruption. Recovery verifies the prior run has stopped and inspects existing outputs before retrying writes.

## Implementation plan

1. Trace a Gator build through publication and digest-based launch. Verify the sandbox uses the recorded payload. Use the labeler work in #6273 to check the same handoff for a one-shot run.
2. Admit a pinned external fixture through the same publisher. Exercise rejection of an escaping input path and an unapproved provider request, then run an approved revision, upgrade it, and roll it back.
3. Validate skip, completion, and interruption results for both run modes. Add maintainer corrections to the agent's evaluation cases and enforce deterministic rules in prechecks.

## Risks

An external manifest may request host commands, file-backed credentials, or broader network access than its stated purpose requires. The factory validates requests against maintainer-owned bindings before evaluating any source-supplied configuration. A registry digest identifies image contents but says nothing about runtime permissions, so the run also records the effective policy and provider identities, excluding secret values.

## Alternatives

Vendoring each external bundle makes repository-relative lookup straightforward but requires synchronizing a copy for every update. Accepting a publisher-supplied image by digest avoids a factory build but requires a separate trust decision about how that image was produced.

## Prior art

Gator's [bundle](../../.agents/agents/gator/) and the [shared runtime work](https://github.com/ai-openshell/openshell/issues/5723) establish the separation between agent-owned inputs and factory execution. [PR #6273](https://github.com/ai-openshell/openshell/pull/6273) applies it to the labeler.

## Open questions

- Where should maintainers review external source registrations and their allowed provider bindings?
- Which existing build record should hold the source-to-digest mapping, and how long should prior digests remain available for rollback?
