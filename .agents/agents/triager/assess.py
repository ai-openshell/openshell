# SPDX-License-Identifier: Apache-2.0
"""Tool-free assessment with an explicit inference route."""

import json
import subprocess
import sys

task = json.load(sys.stdin)
model = "anthropic/claude-opus-5.5"


def request(evidence):
    return json.dumps(
        {
            "model": model,
            "provider": {"only": ["azure"], "allow_fallbacks": False},
            "max_tokens": 4096,
            "messages": [
                {"role": "system", "content": task["prompt"]},
                {"role": "user", "content": json.dumps(evidence, ensure_ascii=False)},
            ],
        },
        ensure_ascii=False,
    ).encode()


evidence = task["evidence"]
body = request(evidence)
limit = 32768
while len(body) > 120000:
    if limit < 128:
        sys.exit(109)
    evidence["evidence_truncated"] = True
    evidence["body"] = evidence["body"][:limit]
    evidence["sources"] = {
        path: text[:limit] for path, text in evidence["sources"].items()
    }
    for comment in evidence["comments"]:
        comment["body"] = comment["body"][:limit]
    body = request(evidence)
    limit //= 2

response = subprocess.run(
    [
        "/usr/bin/curl",
        "-q",
        "-sS",
        "--max-time",
        "90",
        "--max-filesize",
        "1048576",
        "--variable",
        "%OPENROUTER_API_KEY",
        "--expand-header",
        "Authorization: Bearer {{OPENROUTER_API_KEY}}",
        "--json",
        "@-",
        "https://openrouter.ai/api/v1/chat/completions",
    ],
    input=body,
    capture_output=True,
    timeout=95,
)
if response.returncode:
    sys.exit(10 + response.returncode)
try:
    data = json.loads(response.stdout)
except ValueError:
    sys.exit(106)
if not isinstance(data, dict):
    sys.exit(106)
if "error" in data:
    error = data["error"]
    code = error.get("code") if isinstance(error, dict) else None
    if not isinstance(code, int):
        sys.exit(106)
    sys.exit({401: 101, 402: 102, 403: 103, 429: 104, 503: 105}.get(code, 106))
if data.get("provider") != "Azure" or data.get("model") != model:
    sys.exit(107)
try:
    choice = data["choices"][0]
    if choice["finish_reason"] != "stop":
        sys.exit(108)
    print(json.dumps(choice["message"]["content"]))
except (IndexError, KeyError, TypeError):
    sys.exit(108)
