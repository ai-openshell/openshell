# SPDX-License-Identifier: Apache-2.0
"""Smoke-test the packaged Python payload without the development checkout."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
AGENT = ROOT / ".agents/agents/labeler"


class PackagingTests(unittest.TestCase):
    def test_packaged_runner_imports_without_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory)
            agent = image / "opt/openshell/.agents/agents/labeler"
            agent.mkdir(parents=True)
            shutil.copy(AGENT / "run.py", agent)
            for name in ("bin", "skills", "prompts"):
                shutil.copytree(AGENT / name, agent / name)
            shared = image / "etc/openshell/agent-payload/shared"
            shared.mkdir(parents=True)
            for name in ("check_maintainer_approval.py", "stale_closure.py"):
                shutil.copy(ROOT / "tasks/scripts" / name, shared)
            result = subprocess.run(
                [sys.executable, str(agent / "run.py"), "--help"],
                cwd=image,
                env={"PATH": os.environ["PATH"], "PYTHONPATH": str(shared)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--dry-run", result.stdout)
            self.assertNotIn("--agent-id", result.stdout)
