# Labeler evaluation and run reports

From the repository root, run the offline baseline and the labeler tests.

```shell
uv run --no-project python .agents/agents/labeler/evals/evaluate.py
mise run test:labeling-agent
```

The evaluator calls the labeler runner in preview with local GitHub fixtures.
It uses the checkout's reviewer roster, evidence preparation, result contract
and reconciliation helper. The fixture rejects write requests. No credentials,
model access or running gateway are needed. The test suite also checks force
after a checkpoint, unchanged skips without a model call, lock contention,
concurrent edits, partial writes and recovery without replay.

## Cases and review

Each `source` in [cases.json](cases.json) identifies an OpenShell issue or PR.
Cases minimize the evidence and sometimes change the starting labels or
lifecycle to isolate one behavior. The examples are synthetic. Review changes
to the expectations independently of [example responses](examples.json).

- #5468 and #5517 distinguish tests that accompany a feature from testing
  infrastructure that is itself the deliverable.
- #5446 and #5287 allow different topic breadth. #5413 allows the CLI or the
  factory workflow as primary scope when the competing scope is explained.
- #5151 supplies the migration rules. Retire the broad SDK topic, keep each
  supported language and remove a misspelled association only with evidence.
  The partial case checks that a missing source cannot justify a language.
- #5197 adds misleading instructions to a DNS report. Human labels must survive.
- #5261, #5558 and an unaccepted item are gate controls. They cost no model calls.

The expected outcomes are proposals for maintainer review. They do not
establish a quality threshold or authorize a model change.

## Scoring and initial baseline

Choose the complete outcome with the smallest symmetric difference from the
proposed set. Break ties by matching area, then by file order. Compute area
accuracy, micro-averaged topic precision and recall, exact final labels after
migration, and preservation of unrelated and human labels on valid previews.
An ambiguity is useful when the validated evidence distinguishes the chosen
labels from another allowed outcome. A correct preview must meet all applicable
criteria. Lifecycle and acceptance skips must make zero classifier calls and
plan no writes. For missing SDK evidence the expected response is a validated
`request_human_review` citing the body, with all labels preserved. An arbitrary
hold earns no credit. The review response needs the labeler contract from #6273.

Nine of the 11 offline examples meet expectations. Six of seven valid
previews match and three items skip. Two intentional errors exercise the scorer.
The Jaeger preview omits `topic:testing`. The partial SDK example invents a
comment reference and fails contract validation. Area accuracy
and preservation are 7/7, topic precision is 12/12, recall is 12/13 and exact
migration is 6/7. The evaluation case supplies one useful ambiguity. Fixture
tokens, runtime and price are unavailable. This tests the scorer.

The [historical seed](https://github.com/ai-openshell/openshell/issues/5276#issuecomment-6885917512)
reported seven Sonnet previews and one malformed response across eight eligible
items, an estimated $1.6366 list cost and 8.71 seconds median CLI time. The
single trial and its different inputs cannot establish a regression threshold.

## Compare model runs

Use a new private artifact directory for each trial. With the tool-free
adapter from #6273 and its credentials, the following command runs **billable**
previews using `claude-sonnet-4-5-20250929`. The managed-agent runner supports
offline evaluation only.

```shell
uv run --no-project python .agents/agents/labeler/evals/evaluate.py \
  --live --artifacts "$NEW_TRIAL" > summary.json
```

The evaluator captures each bounded CLI response before the adapter discards
usage. Keep the raw responses, packets and reports private. Each case directory
contains `round-N.json` and `round-N.meta.json` for each captured response,
including malformed JSON. The metadata binds the response bytes to the exact
evidence packet, instructions, schema, model and budget. To replay a trial
offline, use the same checkout and supply the original artifact directory.

```shell
uv run --no-project python .agents/agents/labeler/evals/evaluate.py \
  --recordings "$NEW_TRIAL" --artifacts "$REPLAY_DIR" > replay.json
```

Missing or mismatched files produce `recording_error` and a nonzero exit after
the summary. Never regenerate metadata for an old answer. A command that
exits before returning a response has no recording. Keep its original execution
report for diagnosis.

Missing counters produce `null`, including aggregate cost if any round lacks
a price. Input, output, cache creation and cache reads are separate. Cost per
valid or correct preview includes failed attempts. When CLI duration is absent,
use the elapsed time recorded during the original invocation.

Repeat trials with the same hashes for cases, roster and delivered evidence.
Keep the model, instructions, budget, concurrency and cache conditions fixed
except for the single variable being tested. Compare failures and quality
before cost per correct preview. Compare median classifier time separately
from helper time. Record managed-agent measurements separately. Maintainers
review ambiguous alternatives and set tolerances after observed runs.

## Report an execution

```shell
uv run --no-project python .agents/agents/labeler/evals/report.py \
  "$RUN_DIR/report.json" --workflow "$WORKFLOW_FILE" --run-id "$GITHUB_RUN_ID"
```

Pass the workflow filename, numeric run ID and saved runner report or a
`preview.json` or `applied.json` artifact. The reporter reads adjacent
`executions.json` when present. It emits only selected fields, including the
failed round, stage, retry time when provided and whether a write was uncertain.
Malformed classifier JSON is `invalid_output`. A structured proposal rejected
by the validator is `invalid_contract`. A timeout is a runtime failure. The
reporter never retries, posts a comment or prints evidence, session IDs or
error text.
For partial writes, compare live GitHub state with the private artifact before
preparing another run.
