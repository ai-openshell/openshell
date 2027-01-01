# SPDX-License-Identifier: Apache-2.0
"""Tool-free Claude Code transport, credentials and completion semantics."""

import json
import math
import os
import re
import signal
import subprocess
import tempfile

from classifier import ClassifierError

CAPABILITIES = frozenset(
    {"tool_free", "credential_isolation", "structured_result", "deadline", "cost_limit"}
)


def validate_config(config):
    if not re.fullmatch(r"claude-[a-z0-9-]+-[0-9]{8}", config.model):
        raise ValueError("Use a dated, pinned Claude model ID")


def validate_credentials():
    if not any(
        os.environ.get(key) for key in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")
    ):
        raise ClassifierError("Set ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN")


def prepare(request):
    config = request["config"]
    instructions = request["instructions"]
    evidence = request["evidence"]
    if not instructions.strip() or not isinstance(evidence, dict) or not evidence:
        raise ValueError("Trusted instructions and evidence are required")
    session_id = request["session_id"]
    return {
        "session_id": session_id,
        "command": [
            "claude",
            "-p",
            "--output-format",
            "json",
            "--tools",
            "",
            "--strict-mcp-config",
            "--mcp-config",
            '{"mcpServers":{}}',
            "--disable-slash-commands",
            "--no-session-persistence",
            "--session-id",
            session_id,
            "--setting-sources",
            "",
            "--model",
            config.model,
            "--system-prompt",
            instructions,
            "--json-schema",
            json.dumps(request["schema"]),
            "--max-budget-usd",
            f"{config.budget_cents / 100:.2f}",
        ],
        "input": json.dumps(evidence, sort_keys=True),
    }


def classify(request, *, timeout):
    request = prepare(request)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Timeout must be finite and positive")
    environment = {
        key: os.environ[key]
        for key in (
            "PATH",
            "NODE_EXTRA_CA_CERTS",
            "SSL_CERT_FILE",
            "ANTHROPIC_API_KEY",
            "CLAUDE_CODE_OAUTH_TOKEN",
        )
        if key in os.environ
    }
    validate_credentials()
    with tempfile.TemporaryDirectory(prefix="labeler-classifier-") as directory:
        environment.update(
            HOME=directory,
            CLAUDE_CONFIG_DIR=directory,
            DISABLE_AUTOUPDATER="1",
            CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
        )
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            process = subprocess.Popen(
                request["command"],
                stdin=subprocess.PIPE,
                stdout=output,
                stderr=errors,
                text=True,
                cwd=directory,
                env=environment,
                start_new_session=True,
            )
            try:
                process.communicate(request["input"], timeout=timeout)
                if process.returncode:
                    raise ClassifierError(
                        f"Claude exited with status {process.returncode}"
                    )
                if output.tell() > 2 * 1024 * 1024:
                    raise ClassifierError("Classifier output exceeds size bound")
                output.seek(0)
                response = json.load(output)
            except subprocess.TimeoutExpired:
                raise ClassifierError(
                    "Classifier exceeded the execution deadline"
                ) from None
            except ValueError:
                raise ClassifierError("Classifier returned invalid JSON") from None
            finally:
                try:
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    if process.poll() is None:
                        process.kill()
                process.wait()
    if (
        not isinstance(response, dict)
        or response.get("is_error") is not False
        or response.get("subtype") != "success"
    ):
        raise ClassifierError("Classifier did not complete successfully")
    proposal = response.get("structured_output")
    if not isinstance(proposal, dict) or not proposal:
        raise ClassifierError("Classifier returned no structured proposal")
    return {
        "proposal": proposal,
        "session_id": response.get("session_id") or request["session_id"],
    }
