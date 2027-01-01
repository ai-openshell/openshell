# Issue triager

Run a single open issue through the read-only stages of
[triage-helper](../../skills/triage-helper/SKILL.md). The manual runner
accepts an unlabeled issue so you can preview triage before enabling intake.
It emits TriageBot v1 JSON events on stdout and diagnostics on stderr.
It has no Slack, Pub/Sub or GitHub write step.

## Run a preview

Use a trusted operator configuration outside version control. Each
repository maps to its immutable GitHub ID, workspace, development image,
repository-scoped GitHub App reader and OpenRouter provider. Choose the
relevant files and an optional self-contained Bash test for this investigation.
Never take the configuration, commands or provider names from the issue.

```json
{
  "cluster": "factory",
  "repositories": {
    "OWNER/REPO": {
      "repository_id": 123,
      "workspace": "factory",
      "image": "REGISTRY/IMAGE@sha256:DIGEST",
      "reader": "READER_PROVIDER",
      "inference": "OPENROUTER_PROVIDER",
      "sources": ["scripts/agents/runtime/supervisor.sh", "scripts/agents/runtime/supervisor_test.sh"],
      "test": "scripts/agents/runtime/supervisor_test.sh"
    }
  }
}
```

From the repository root, use an environment with the OpenShell Python SDK
(tested with 0.1.13) and an authenticated gateway.

```shell
uv run --no-project --python "$FACTORY_PYTHON" python .agents/agents/triager/run.py tmp/triage.json OWNER/REPO 5
```

The first sandbox needs Bash, Python 3, gh, jq and /usr/bin/curl 8.3 or newer.
Allow that binary to use the inference provider for the OpenRouter chat
endpoint. The runner shortens oversized bodies, comments and source excerpts, flags
partial evidence and caps the serialized request at 120,000 bytes. Exit 109
means the remaining evidence cannot fit. A test timeout is reported as
incomplete evidence. The exact model and provider response must match the
configured route.
The reader requires GET access to `/repositories/ID` and its subpaths, public user profiles and
issue search. Contribution history comes from the enrolled repository by ID.
Search only nominates related issues. The runner reads each candidate by
repository ID and checks its immutable issue ID before using its title.
The runner uses the skill's submitter script and formats its
output separately from the technical assessment. Contributor profile fields
stay out of the model prompt.

Source files come from one default branch revision. Tests run in a second
temporary sandbox without attached providers. Only the selected files are
present. Include all test dependencies. The assessment sends issue content,
the latest 20 comments (older omissions flagged), label definitions, related search results, selected source
and test evidence through OpenRouter to Azure with fallback disabled.
Use only material approved for that route. The tool-free model receives the
[assessment criteria](../../skills/triage-issue/references/assessment-criteria.md) shared with the triage-issue skill.
Maintainers decide disposition.

Use a separate deployment and delivery destination per organization.
TriageBot v1 and the factory expect `issue:repo#number` without the owner.
The runner rejects mixed-owner configurations to prevent collisions.

After a request event, expect contributor context and a technical report,
or a failure event if a step fails. Preserve the original event ID when
retrying delivery. Each new invocation starts a separate run.
Treat all event text as untrusted. The delivery service must escape markup,
validate links, and suppress mentions and link previews before posting.
Protect captured output like the source issue.

## Tests

```shell
cd .agents/agents/triager
uv run --no-project python -m unittest discover -s tests
```
