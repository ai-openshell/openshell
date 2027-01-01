# Labeler

The labeler prepares one accepted issue or PR, classifies through a tool-free
classifier adapter, expands evidence as needed, and previews labels by default. Explicit `--apply` classifies and writes in one run.
Deterministic code owns eligibility, validation, phased writes and checkpoints.
It never provisions labels or posts comments.

## Run

Use authenticated `gh`, `yq` v4, `uv` and OpenShell on the host. Configure the
credentials required by the [selected classifier adapter](bin/classifier_adapters/README.md).
The launcher imports the profiles in `providers/` and creates the credential
providers in the selected workspace. Credentials stay out of arguments and images.
Provision the canonical taxonomy and approved `meta:labeler-checkpoint` label
before running. Configure trusted actor logins independently of item content.

```shell
export OPENSHELL_WORKSPACE=factory
.agents/agents/labeler/run.sh 5406 --image quay.io/ai-openshell/factory/labeler@sha256:DIGEST -- \
  --trusted-actor "$label_actor" --executor "$label_actor" --dry-run
```

Replace `DIGEST` with the published 64-character digest. `--gateway` overrides
the default `tools` gateway; the workspace defaults to `factory`. Kubernetes
requires `--image` or `--publish-image quay.io/ai-openshell/factory/labeler:TAG`.
Manual callers and agents use this same entry point and the caller's `gh auth token`.
Launcher options precede `--`; runner options follow it. `run.py --help` lists
runner options. `--repo` defaults to `ai-openshell/openshell`.

Preview is the default. Use `--dry-run` after `--` to classify and print the exact phased `gh api` commands,
including stdin JSON, without applying labels. The commands describe the planned
writes; normal application verifies additions before attempting removals. Never
replay dry-run commands. For a human-confirmed plan use the
[saved preview procedure](skills/label-issue/references/result-contract.md).
The helper requires either `--expected-preview` or explicit `--authorize-current`.
Pass `--apply` instead of `--dry-run` only to authorize a fresh plan in this run.
`--force` bypasses unchanged detection only. Budget cents are divided across up
to `--max-rounds` independent calls (default four), with one shared deadline.
The manifest selects the classifier independently of the deterministic runtime:

```yaml
classifier:
  harness: claude-code
  model: claude-sonnet-4-5-20250929
```

Change `classifier.model` in `agent.yaml` to use another model supported by the
selected adapter. The launcher passes these settings into the sandbox at runtime,
including when reusing a compatible image; a model-only change needs no rebuild.
`run.py --model` overrides the manifest model for one run.

The classifier receives trusted instructions, untrusted evidence, a result schema,
a deadline and a cost limit. The runner only consumes a normalized proposal and
execution reference. It never builds harness commands or parses harness output.
Invalid or incomplete output fails without writes; shared validation owns label
semantics. See the [adapter contract](bin/classifier_adapters/README.md) for adding
a harness and its required packaging and provider configuration.

## Images and workflows

Publish the tooling image with the **Publish labeler image** workflow or:

```shell
scripts/agents/run.sh --agent labeler --build-only \
  --publish-image quay.io/ai-openshell/factory/labeler:TAG
```

The shared launcher stages immutable runtime tooling into the image and publishes
it. After verifying the release workflow on main, an administrator records the
approved `sha256:…` in the repository variable `LABELER_IMAGE_DIGEST`.
**Label one item** accepts only that digest in `quay.io/ai-openshell/factory/labeler`
on main. Use a positive decimal item number without leading zeros. The manual
and reusable entry points both invoke `.agents/agents/labeler/run.sh`.
Preview gets a read-only job token. Setting `dry_run=false` **classifies again
and immediately writes the new plan** with issue and pull request write access.
Use the saved preview procedure above if the exact reviewed plan must be applied.

The job uses `github-actions[bot]` as executor. Other workflows share that
identity, so `--force` bypasses prior checkpoint reuse. Fresh eligibility,
event and write verification still apply. The token is scoped to the repository.
GraphQL policy limits mutation fields, but cannot constrain the target ID in
variables. Only trusted operators may supply assignments, which can include
`--apply`. Direct launches inherit the caller's token even in preview.

Review Readiness can add acceptance without dispatching a labeler run.
Use **Label one item** explicitly. Automatic dispatch is tracked in #5276.
Labels written with `GITHUB_TOKEN` can suppress downstream workflow events.

Deployment prerequisites:

- Set `TOOLS_OIDC_ISSUER` and `LABELER_OIDC_CLIENT_ID` for a service application
  accepted by the tools gateway. Configure `OPENSHELL_OIDC_CLIENT_SECRET` and
  confirm the application can access `factory`.
- Set `LABELER_CLI_VERSION` to a release tag and `LABELER_CLI_SHA256` to the
  independently verified SHA-256 of its Linux x86_64 musl archive. Configure the
  classifier credential secrets.
- Grant `ai-openshell+openshell_release` write access to
  `ai-openshell/factory/labeler` on Quay and allow the tools gateway to pull it.
- Allow per-run profile and provider creation and deletion in `factory`.
  The standalone workflow uses its job token. The deployed factory uses DeimoBot.

## Reports and recovery

`run.py` emits the helper report followed by `OPENSHELL_AGENT_RESULT` for the
shared supervisor. Dry runs also print commands. `--human` adds a concise stderr
summary. Direct runs require a fresh `--output` directory, which retains evidence,
proposals, execution status, and applied/preview reports. Keep it private.
The launcher waits up to ten minutes for the report and terminal status.
A blocked run exits 2. A partial write, failure or missing report fails the job.
Profiles and credentials use fresh IDs on every launch. A collision fails closed.
A timeout preserves partial output and requests sandbox deletion before cleanup.
Without `--keep`, a failed launch retries sandbox deletion even after a terminal
report. If deletion fails, the launcher attempts to detach temporary providers
before deleting them. Check labels and confirm cleanup before retrying a failed
or interrupted job.
A hard kill can bypass cleanup. Detach any remaining providers, then remove
the per-run providers and profiles identified in the launch log.
With `--keep`, a confirmed terminal report preserves the sandbox, supervisor
state and `/sandbox/labeler-run-*` artifacts even after a partial write or error.
The launcher detaches and removes the providers. Without a confirmed report,
it requests sandbox deletion before credential cleanup even with `--keep`.

Fresh eligibility, material, labels and label events are checked before writes.
Additions are verified before removals, and final facts independently verify the
checkpoint. Stale inputs need a fresh run. Partial or uncertain writes need fresh
reconciliation; do not replay saved requests. Honor retry timing in reports.
Use one coordinated executor per item: local locks and workflow concurrency do
not serialize different hosts or differently spelled item URLs.

```shell
mise run test:labeling-agent
```

Offline tests cover local CLI completion, credential isolation, orchestration and
shared-helper verification. Live gateway authentication, image pulls, provider
injection, model correctness and authorized label application require the external
prerequisites above.
