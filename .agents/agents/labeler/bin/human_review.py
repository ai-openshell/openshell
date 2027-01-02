# SPDX-License-Identifier: Apache-2.0
"""Shared, read-only interpretation of Deimo's GitHub review records."""

import hashlib
import json
import re

ACTOR = "openshell-deimobot[bot]"
ATTENTION = "attention:triage"
MARKER = "<!-- openshell-review-v1 "
ID = re.compile(r"[0-9a-f]{32}")


def fingerprint(snapshot, request=None):
    """Track the item and cited evidence, independently of chatter and label churn."""
    index = snapshot["evidence_index"]
    inputs = [
        snapshot["repository"].lower(),
        snapshot["item_id"],
        snapshot["head"],
        index["body"]["semantic_digest"],
    ]
    for ref in sorted(set((request or {}).get("evidence", []))):
        entry = index.get(ref)
        if entry and entry["kind"] in {
            "comment",
            "review",
            "review_comment",
            "linked_issue",
        }:
            inputs.append([ref, entry["semantic_digest"]])
    return hashlib.sha256(json.dumps(inputs).encode()).hexdigest()[:32]


def records(snapshot):
    """Only the dedicated app can introduce an escalation. Ignore copied markers."""
    comments = []
    for entry in snapshot["evidence_index"].values():
        if entry["kind"] != "comment":
            continue
        user = entry["source_user"]
        if user.get("login", "").lower() != ACTOR or user.get("type") != "Bot":
            continue
        if not isinstance(entry["content"], dict):
            raise ValueError("Cannot verify truncated Deimo comment")
        body = entry["content"].get("body") or ""
        line = body.removesuffix("\n</details>").splitlines()[-1] if body else ""
        if not line.startswith(MARKER):
            continue
        record = json.loads(line.removeprefix(MARKER).removesuffix(" -->"))
        if (
            not isinstance(record, dict)
            or record.get("item") != snapshot["item_id"]
            or not ID.fullmatch(str(record.get("id")))
            or record.get("kind") not in {"request", "follow_up"}
        ):
            raise ValueError("Invalid Deimo review record")
        if record["kind"] == "request":
            record["created"] = entry["content"]["created_at"]
            record["comment_id"] = entry["content"]["id"]
        comments.append((entry["content"]["id"], record))
    return [r for _, r in sorted(comments)]


def current_request(snapshot, history):
    """A removed signal still belongs to its original evidence, even after a revert."""
    for record in reversed(history):
        if record["kind"] != "request":
            continue
        if ATTENTION in snapshot["existing_labels"] or record["id"] == fingerprint(
            snapshot, record["request"]
        ):
            return record
    return None


def decision(snapshot, request):
    """Use the latest documented decision following this request on GitHub."""
    latest = request["comment_id"]
    action = None
    for entry in snapshot["evidence_index"].values():
        if entry["kind"] != "comment":
            continue
        user = entry["source_user"]
        content = entry["content"]
        if (
            user.get("type") != "User"
            or user.get("login", "").lower() not in snapshot["trusted_maintainers"]
            or not isinstance(content, dict)
            or content["id"] <= latest
        ):
            continue
        for command in ("accept", "decline"):
            if (content.get("body") or "").splitlines()[:1] == [
                f"/deimo {command} {request['id']}"
            ]:
                latest = content["id"]
                action = command
    return action


def pending(snapshot):
    current = current_request(snapshot, records(snapshot))
    signal = ATTENTION in snapshot["existing_labels"]
    if not current:
        return "unverified" if signal else None
    if (
        not signal
        and "state:accepted" in snapshot["existing_labels"]
        and decision(snapshot, current) == "accept"
    ):
        return None
    return current["id"]
