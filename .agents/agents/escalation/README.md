# Escalation

A trusted factory operator runs this job separately from the labeler. Only
enable delivery with a labeler that emits validated `review_requested` reports
and a TriageBot subscription that understands `issue.human_review`. Provision
`attention:triage` and the Triage Engineer group first. Keep a single writer per
item and a single reconciler with a persistent database.

## Connect the factory launcher

Use a trusted factory host running the foreground labeler from #6273 with this
change in both the image and launcher. Set `LABELER_IMAGE_DIGEST` to the
approved `sha256:…` and `OPENSHELL_REVIEW_DATABASE` to an absolute path on a
private persistent volume shared with the reconciler. Supply the short-lived
Deimo installation token as `DEIMO_REVIEW_TOKEN` on the host. Keep it out of
the sandbox providers. Use the normal labeler credentials for classification.

```shell
.agents/agents/labeler/run.sh 123 \
  --image "quay.io/ai-openshell/factory/labeler@$LABELER_IMAGE_DIGEST" -- \
  --trusted-actor "$label_actor" --executor "$label_actor" --apply
```

The shared launcher checks the image before launch. On exit 2 it checks the
terminal report against the assigned item and explicit apply mode, runs the
escalation job and preserves the blocked exit status. A review stays blocked
until a person handles it. Dry runs and unrelated holds produce no escalation.
Without `OPENSHELL_REVIEW_DATABASE` the launcher only returns the report.
Use the persistent factory host for delivery. A standalone Actions runner
does not share its filesystem with the reconciler.

## Recover an interrupted handoff

From a trusted checkout, pass the assigned item number and the JSON report of
an authorized labeler apply run. The operator must control both inputs. Never
read a report from a pull request checkout, a model proposal or a preview.
A blocked run can return a review request or a hold with `pending_review`.
Only an application by a trusted executor supplies a new review ID.
Capture the runner's stdout for exit code 2 and pass it to `--report` when
preparation stops before writing `applied.json`. The job checks the final
`OPENSHELL_AGENT_RESULT` line against the preceding report. Ignore other
holds without a pending review.

```shell
uv run --no-project python .agents/agents/escalation/run.py --item 123 --report applied.json \
  --database "$OPENSHELL_REVIEW_DATABASE" --apply
```

Set `GH_TOKEN` to the dedicated `openshell-deimobot[bot]` installation token
with read access to repository contents and permission to comment and add
labels on issues and PRs. Keep it out of classifier sandboxes. Omit `--apply`
for read-only checks. The job compares fresh evidence, lifecycle and acceptance
before writing a comment and adding only the attention label. After an uncertain
write, inspect GitHub and rerun the assignment. A recorded request with no label
event can finish labeling. After an intentional removal the next assignment
adds one explanation and leaves the label off. Removal alone never starts a run.

## Deliver and reconcile

Schedule this command on the same volume, for example every five minutes,
with read-only GitHub access, a tool-free Claude Code
installation, inference credentials, and permission to publish to the ordered
Pub/Sub topic. Keep the database private. It contains summaries and delivery
state. Choose a reminder delay in seconds, defaulting to one day.

```shell
uv run --no-project python .agents/agents/escalation/run.py --reconcile "$OPENSHELL_REVIEW_DATABASE" \
  --topic "$TOPIC" --delay-seconds 86400 --apply
```

The writer records the item and review ID before posting to GitHub. Each
sweep checks the database and all labeled items, including requests whose
delivery failed. Removing a label before the first sweep cannot erase a
recorded request. The reconciler verifies the GitHub comment before delivery.
Retries reuse the same event ID. TriageBot deduplicates by review ID and stage.
The one thread reminder is due only after the configured interval from delivery.
A GitHub follow-up or ✅ does not change that deadline. Never enable the publisher
before deploying the consumer.

## Resolve on GitHub

A listed maintainer writes `/deimo accept <review-id>` on the first line of
a comment, removes `state:accepted` and `attention:triage`, then restores
`state:accepted` to request classification. To decline, write
`/deimo decline <review-id>`, close the item and clear both labels. A Slack
decision uses the same sequence. The latest verified decision after the request wins.
After attention is removed, a changed title, body, PR head or cited discussion
can reopen classification. Unrelated replies and forced runs cannot. Reverting
to a previously disputed version restores its hold without reapplying the label.
