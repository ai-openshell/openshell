# SPDX-License-Identifier: Apache-2.0
"""Execute the operator-selected test only in a separate provider-free sandbox."""

import json
import subprocess
import sys
from pathlib import Path

task = json.load(sys.stdin)
root = Path("/sandbox/source")
root.mkdir()
for path, text in task["files"].items():
    dest = root / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text)
test = task["test"]
if test not in task["files"]:
    raise ValueError("Test missing from pinned sources")
try:
    result = subprocess.run(
        ["bash", test],
        cwd=root,
        timeout=75,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    status, output = result.returncode, result.stdout
except subprocess.TimeoutExpired as exc:
    status, output = None, exc.stdout or b""
print(
    json.dumps(
        {
            "command": "bash " + test,
            "exit_code": status,
            "timed_out": status is None,
            "output": output.decode(errors="replace")[-3000:],
        }
    )
)
