# Classifier adapters

`agent.yaml` selects `classifier.harness` and `classifier.model`. The outer
`harness: labeler` runs deterministic orchestration and remains the same when
the classifier changes. Direct checkout runs read the manifest through `yq`;
sandbox runs receive the launcher's configuration through the environment.

Each registered adapter implements:

- `validate_config(config)`: validate model IDs and supported settings.
- `validate_credentials()`: fail before launch if host credentials are missing.
- `classify(request, timeout=...)`: consume the neutral request and return
  `{proposal, session_id}` or raise an error. Keep the supplied execution ID
  available for failures; the runner records it before starting classification.

Requests contain `config` (harness, model, per-round budget), `instructions`,
`evidence`, `schema`, and `session_id`. Adapters own command construction,
authentication, environment filtering, output parsing and process cleanup.
They must enforce all declared required capabilities: no tools, credential
isolation, structured completion, a deadline and a cost limit. A harness lacking
any capability is rejected; a cost cap must never silently become advisory.
Semantic classification validation and all GitHub writes stay in the runner and
shared helper.

To add a harness, implement and register an adapter in `classifier.py`, package
its CLI in the image, and provide its credential/egress profile. Select that
provider with `classifier_harness` in the manifest. Update workflow credential
inputs if needed and rebuild the tooling image, bumping `payload_version` when
its contents change. Changing only the model within an existing adapter needs
no rebuild. Unknown harness names fail; they never fall back to another harness.

## Claude Code

The initial adapter is `claude-code`. It accepts a dated Claude model ID and
requires either `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN` (from
`claude setup-token`). The current Dockerfile installs the CLI, and
`providers/claude-labeler.yaml` defines credential injection and egress.
The launch workflow exposes the same two optional credential secrets.

The adapter disables tools, MCP servers, slash commands, session persistence
and inherited settings. It uses a fresh directory, forwards only classifier
credentials, and checks structured successful completion. `--max-budget-usd`
enforces the per-round budget; a shared deadline bounds all rounds. Process-group
cleanup runs on timeout or interruption while the child is still running. GitHub credentials are never
forwarded to the CLI.
