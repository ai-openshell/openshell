# SPDX-License-Identifier: Apache-2.0
"""Tool-free assessment with an explicit inference route."""

import json
import subprocess
import sys

task = json.load(sys.stdin)
model = "anthropic/claude-opus-5.5"
body = json.dumps(
    {
        "model": model,
        "provider": {"only": ["azure"], "allow_fallbacks": False},
        "max_tokens": 4096,
        "messages": [
            {"role": "system", "content": task["prompt"]},
            {"role": "user", "content": json.dumps(task["evidence"])},
        ],
    }
)
if len(body) > 120000:
    raise ValueError("Evidence exceeds the manual run budget")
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
    text=True,
    capture_output=True,
    timeout=95,
)
if response.returncode:
    sys.exit(10 + response.returncode)
data = json.loads(response.stdout)
if "error" in data:
    code = data["error"].get("code")
    sys.exit({401: 101, 402: 102, 403: 103, 429: 104, 503: 105}.get(code, 106))
if data.get("provider") != "Azure" or data.get("model") != model:
    sys.exit(107)
if data["choices"][0]["finish_reason"] != "stop":
    sys.exit(108)
print(json.dumps(data["choices"][0]["message"]["content"]))
