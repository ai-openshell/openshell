# Labeler

The labeler prepares one accepted issue or PR, classifies through a tool-free
classifier adapter, expands evidence as needed, and applies labels in the same run.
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
on main. It defaults to preview and supports manual
dispatch and reusable workflow calls. Both launch `.agents/agents/labeler/run.sh`.
The job token needs `issues: write` and `pull-requests: write`; its executor is
`github-actions[bot]`. Labels applied by `GITHUB_TOKEN` do not trigger other
workflows' `labeled` events. Review Readiness explicitly signals factory discovery on acceptance,
including drafts, even if later reviewer routing fails. The factory polls every
ten minutes to recover missed signals and deduplicates by label event ID.

Deployment prerequisites:

- Configure `OPENSHELL_OIDC_CLIENT_SECRET` for the tools app/client ID
  `5f1555c1-3466-4606-9d98-1e69423342ae`, or arrange a separate accepted service
  app. Confirm app-only tokens, without user/email claims, can access `factory`.
- Set repository variables `TOOLS_OIDC_ISSUER` and `LABELER_CLI_VERSION` (a release
  tag with the required launcher APIs). Configure the selected adapter's credential secrets.
- Grant `ai-openshell+openshell_release` write access to
  `ai-openshell/factory/labeler` on Quay and allow the tools gateway to pull it.
- Create the selected classifier provider in `factory` through the launcher. The workspace
  must permit profile imports and provider creation.
- Later, create a dedicated labeler GitHub App and installation, delivered by a
  gateway-managed `github_app_installation` provider. Keep it separate from Gator.

## Reports and recovery

`run.py` emits the helper report followed by `OPENSHELL_AGENT_RESULT` for the
shared supervisor. Dry runs also print commands. `--human` adds a concise stderr
summary. Direct runs require a fresh `--output` directory, which retains evidence,
proposals, execution status, and applied/preview reports. Keep it private.
The launcher waits up to ten minutes for the report and terminal status.
A blocked run exits 2. A partial write, failure or missing report fails the job.
Provider instances are unique to each launch and removed on exit. Shared
profiles remain installed. Check the sandbox before retrying after a timeout.
Sandbox runs retain artifacts under `/sandbox/labeler-run-*`; use `--keep` to
retain the sandbox, artifacts and supervisor state.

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
