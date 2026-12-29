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
result = subprocess.run(
    ["bash", test],
    cwd=root,
    timeout=75,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
)
print(
    json.dumps(
        {
            "command": "bash " + test,
            "exit_code": result.returncode,
            "output": result.stdout.decode(errors="replace")[-3000:],
        }
    )
)
