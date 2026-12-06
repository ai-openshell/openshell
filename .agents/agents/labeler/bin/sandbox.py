# SPDX-License-Identifier: Apache-2.0
"""Translate the launch assignment into deterministic runner arguments."""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run


def main():
    arguments = json.loads(Path(sys.argv[1]).read_text())
    if not isinstance(arguments, list) or not all(
        isinstance(arg, str) for arg in arguments
    ):
        raise ValueError("Assignment must be an argument array")
    directory = tempfile.mkdtemp(prefix="labeler-run-", dir="/sandbox")
    return run.main([*arguments, "--output", directory])


if __name__ == "__main__":
    raise SystemExit(main())
