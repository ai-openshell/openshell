# SPDX-License-Identifier: Apache-2.0
"""Host launcher data handling; yq parses YAML, Python handles validation and I/O."""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path


def yaml_load(path):
    result = subprocess.run(
        ["yq", "-o=json", ".", str(path)], capture_output=True, text=True, check=True
    )
    return json.loads(result.stdout) or {}


def string(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def emit(name, value):
    if isinstance(value, list):
        print(f"{name}=({' '.join(shlex.quote(string(v)) for v in value)})")
    else:
        print(f"{name}={shlex.quote(string(value))}")


def validate_option(name, spec, value):
    values = [string(v) for v in spec.get("values", [])]
    minimum = spec.get("min_integer")
    if "min_integer" in spec and type(minimum) is not int:
        raise ValueError(f"min_integer for option '{name}' must be an integer")
    if "pattern" in spec and re.fullmatch(spec["pattern"], value):
        return
    if value in values or (
        minimum is not None
        and re.fullmatch(r"(?:0|-?[1-9][0-9]*)", value)
        and int(value) >= minimum
    ):
        return
    raise ValueError(f"unsupported value '{value}' for option '{name}'")


def manifest_config(path, override, *options):
    manifest = yaml_load(path)
    harness = override or manifest.get("harness", {}).get("default", "")
    supported = manifest.get("harness", {}).get("supported", {})
    if harness not in supported:
        raise ValueError(f"unsupported harness: {harness}")
    config = supported[harness] or {}
    sandbox = manifest.get("sandbox", {})
    for name, value in {
        "AGENT_ID": manifest["id"],
        "CLASSIFIER_CONFIG_JSON": json.dumps(manifest.get("classifier", {})),
        "AGENT_PAYLOAD_VERSION": manifest.get("payload_version", 1),
        "AGENT_DISPLAY_NAME": manifest.get("display_name", manifest["id"]),
        "HARNESS": harness,
        "HARNESS_MODEL": config.get("model", ""),
        "HARNESS_REASONING": config.get("reasoning", ""),
        "SANDBOX_NAME_PREFIX": sandbox.get("name_prefix") or manifest["id"],
        "SANDBOX_FROM_DEFAULT": sandbox.get("from") or "agent://.",
        "GATEWAY_DEFAULT": sandbox.get("gateway") or "docker-dev",
        "PROMPT_TEMPLATE": manifest["prompt_template"],
        "PROFILE_PATHS": manifest.get("profile_paths", []),
    }.items():
        emit(name, value)
    runtime = manifest.get("runtime", {})
    lifecycle = runtime.get("lifecycle", "detached")
    if lifecycle not in {"foreground", "detached"}:
        raise ValueError("Invalid runtime lifecycle")
    emit("RUNTIME_LIFECYCLE", lifecycle)
    declared = runtime.get("options", {})
    if not isinstance(declared, dict):
        raise ValueError("runtime.options must be a mapping")
    chosen = {}
    for pair in options:
        name, separator, value = pair.partition("=")
        if not separator or not name:
            raise ValueError(f"invalid --option '{pair}': expected NAME=VALUE")
        if name not in declared:
            raise ValueError(f"unknown option '{name}'")
        chosen[name] = value
    resolved = {}
    for name, spec in declared.items():
        if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
            raise ValueError(f"invalid option name '{name}'")
        value = chosen.get(name, string(spec["default"]))
        validate_option(name, spec, value)
        resolved[name] = value
    emit(
        "OPTION_ENV_ARGS",
        [f"OPENSHELL_AGENT_OPTION_{n.upper()}={v}" for n, v in resolved.items()],
    )
    for name, key, default in (
        ("MODE", "mode", "once"),
        ("POLL_INTERVAL_SECONDS", "poll_interval_seconds", 900),
        ("MAX_TRANSIENT_FAILURES", "max_transient_failures", 5),
    ):
        emit(f"RUNTIME_{name}", runtime.get(key, default))
    settings = manifest.get("settings", [])
    emit("SETTING_COUNT", len(settings))
    for index, setting in enumerate(settings):
        emit(f"SETTING_{index}_KEY", setting["key"])
        emit(f"SETTING_{index}_VALUE", setting["value"])
    providers = []
    for provider in manifest.get("providers", []):
        if provider.get("classifier_harness") not in (
            None,
            manifest.get("classifier", {}).get("harness"),
        ):
            continue
        when = provider.get("option", {})
        for name, value in when.items():
            if name not in declared:
                raise ValueError(
                    f"provider {provider['id']} uses undeclared option '{name}'"
                )
            validate_option(name, declared[name], string(value))
        if provider.get("harness") in (None, harness) and all(
            resolved[n] == string(v) for n, v in when.items()
        ):
            providers.append(provider)
    emit("PROVIDER_COUNT", len(providers))
    for index, provider in enumerate(providers):
        prefix = f"PROVIDER_{index}"
        for key in ("id", "name", "profile"):
            emit(f"{prefix}_{key.upper()}", provider[key])
        emit(f"{prefix}_CREDENTIAL_MODE", provider.get("credential_mode", "explicit"))
        credentials = provider.get("credentials", [])
        emit(f"{prefix}_CREDENTIAL_COUNT", len(credentials))
        for number, credential in enumerate(credentials):
            entry = f"{prefix}_CREDENTIAL_{number}"
            emit(f"{entry}_ENV", credential["env"])
            emit(f"{entry}_EXPORT", credential.get("export", True))
            emit(f"{entry}_REQUIRED", credential.get("required", True))
            source_fields(entry, credential.get("source", {}), "value")
        refresh = provider.get("refresh") or {}
        emit(f"{prefix}_REFRESH_ENABLED", bool(refresh))
        emit(f"{prefix}_REFRESH_CREDENTIAL_KEY", refresh.get("credential_key", ""))
        emit(f"{prefix}_REFRESH_STRATEGY", refresh.get("strategy", ""))
        materials = refresh.get("materials", [])
        emit(f"{prefix}_REFRESH_MATERIAL_COUNT", len(materials))
        for number, material in enumerate(materials):
            entry = f"{prefix}_REFRESH_MATERIAL_{number}"
            emit(f"{entry}_NAME", material["name"])
            emit(f"{entry}_SECRET", material.get("secret", False))
            source = dict(material.get("source", {}))
            if "value" in material:
                source["value"] = material["value"]
            source_fields(entry, source, "value" if "value" in material else "")
    uploads = [
        entry
        for kind in ("skills", "subagents", "resources")
        for entry in manifest.get(kind, [])
    ]
    emit("UPLOAD_COUNT", len(uploads))
    for index, upload in enumerate(uploads):
        emit(f"UPLOAD_{index}_SOURCE", upload["source"])
        emit(f"UPLOAD_{index}_DESTINATION", upload["destination"])


def source_fields(prefix, source, default_kind):
    for key in ("kind", "command", "path", "path_env", "query", "value"):
        emit(
            f"{prefix}_{key.upper()}",
            source.get(key, default_kind if key == "kind" else ""),
        )


def resolve(path, root, agent):
    if path.startswith("repo://"):
        return Path(root) / path.removeprefix("repo://")
    return Path(agent) / path.removeprefix("agent://")


def profile_file(manifest_path, root, agent, profile_id):
    selected = None
    for raw in yaml_load(manifest_path).get("profile_paths", []):
        directory = resolve(raw, root, agent)
        if not directory.is_dir():
            continue
        ids = {}
        for path in sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")]):
            identity = yaml_load(path).get("id")
            if not identity:
                continue
            if identity in ids:
                raise ValueError(
                    f"duplicate provider profile id '{identity}' in {directory}: {ids[identity]} and {path}"
                )
            ids[identity] = path
        match = ids.get(profile_id)
        if match:
            if selected:
                print(
                    f"warning: provider profile {profile_id} in {match} is shadowed by {selected}",
                    file=sys.stderr,
                )
            else:
                selected = match
    if selected is None:
        raise ValueError(f"provider profile not found in profile_paths: {profile_id}")
    print(selected)


def render_prompt(template_path, output_path, manifest_path, payload_dir):
    manifest = yaml_load(manifest_path)
    values = {"PAYLOAD_VERSION": string(manifest.get("payload_version", 1))}

    def runtime(key):
        return key in {
            "HARNESS",
            "RUN_MODE",
            "POLL_INTERVAL_SECONDS",
            "USER_PROMPT",
        } or key.startswith("OPTION_")

    for subagent in manifest.get("subagents", []):
        if "expose_as" not in subagent:
            continue
        key = subagent["expose_as"]
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ValueError(f"invalid subagent expose_as '{key}'")
        if key in values or runtime(key):
            raise ValueError(f"prompt variable '{key}' is already defined")
        values[key] = (
            shlex.join(
                ["bash", str(Path(payload_dir) / "runtime/subagent.sh"), subagent["id"]]
            )
            + " < task.md"
        )
    rendered = re.sub(
        r"\{\{([A-Z0-9_]+)\}\}",
        lambda m: m[0] if runtime(m[1]) else values[m[1]],
        Path(template_path).read_text(),
    )
    Path(output_path).write_text(rendered)


def stage_dockerfile(path, payload_dir):
    file = Path(path)
    lines = file.read_text().splitlines()
    final_stage = max(
        (i for i, line in enumerate(lines) if line.strip().startswith("FROM ")),
        default=0,
    )
    user = next(
        (
            line.strip()
            for line in reversed(lines[final_stage:])
            if line.strip().startswith("USER ")
        ),
        None,
    )
    additions = [
        "",
        "USER root",
        f"COPY openshell-agent-payload/ {payload_dir}/",
        f"RUN chmod -R a+rX {payload_dir}",
        f"RUN chmod -R a-w {payload_dir}",
    ]
    if user:
        additions.append(user)
    with file.open("a") as output:
        output.write("\n" + "\n".join(additions) + "\n")


def repository_digest(repository):
    def normalize(value):
        value = re.sub(r"^(?:docker\.io|index\.docker\.io)/", "", value)
        return value if "/" in value else f"library/{value}"

    for digest in json.load(sys.stdin) or []:
        name, _, value = digest.partition("@")
        if normalize(name) == normalize(repository) and re.fullmatch(
            r"sha256:[a-f0-9]{64}", value
        ):
            print(f"{repository}@{value}")
            return
    raise ValueError("push did not produce a matching repository digest")


def wait_foreground(command, terminal_file):
    """Keep credentials alive through the foreground command and require a report."""
    try:
        completed = subprocess.run(
            command, stdout=subprocess.PIPE, timeout=600, check=False
        )
    except subprocess.TimeoutExpired as exc:
        sys.stdout.buffer.write(exc.stdout or b"")
        sys.stdout.buffer.flush()
        print(
            "Foreground run timed out. Check label state before retrying.",
            file=sys.stderr,
        )
        return 124
    sys.stdout.buffer.write(completed.stdout)
    sys.stdout.buffer.flush()
    lines = completed.stdout.splitlines()
    marker = b"OPENSHELL_AGENT_RESULT "
    for i in range(len(lines) - 1, 0, -1):
        if not lines[i].startswith(marker):
            continue
        result = json.loads(lines[i][len(marker) :])
        report = json.loads(lines[i - 1])
        reason = report["status"]
        if not isinstance(reason, str) or not reason or result.get("reason") != reason:
            break
        if result.get("status") not in {"complete", "blocked", "terminal_failure"}:
            break
        # A failed run can still have a complete report worth retaining.
        terminal_file.touch()
        if result["status"] == "blocked":
            return 2
        if result["status"] == "complete" and reason in {
            "preview",
            "applied",
            "unchanged",
            "no-op",
            "skipped",
        }:
            return completed.returncode
        return 1
    raise ValueError("Missing or inconsistent terminal foreground report")


def main():
    command, *args = sys.argv[1:]
    if command == "wait-foreground":
        sys.exit(wait_foreground(args[1:], Path(args[0])))
    if command == "config":
        manifest_config(*args)
    elif command == "profile-file":
        profile_file(*args)
    elif command == "profile-update":
        path, version, destination = args
        profile = yaml_load(path)
        profile["resource_version"] = int(version)
        result = subprocess.run(
            ["yq", "-P", "-p=json", "."],
            input=json.dumps(profile),
            text=True,
            capture_output=True,
            check=True,
        )
        Path(destination).write_text(result.stdout)
    elif command == "json-get":
        path, query = args
        value = json.loads(Path(path).read_text())
        for key in query.split("."):
            value = value[key]
        print(string(value), end="")
    elif command == "metadata":
        print(
            json.dumps(
                {"protocol": 1, "agent_id": args[0], "payload_version": int(args[1])}
            )
        )
    elif command == "prompt":
        render_prompt(*args)
    elif command == "dockerfile":
        stage_dockerfile(*args)
    elif command == "driver":
        drivers = [
            driver["name"].lower()
            for driver in json.load(sys.stdin).get("compute_drivers", [])
        ]
        if len(drivers) != 1:
            raise ValueError("gateway must report exactly one compute driver")
        print(drivers[0])
    elif command == "cluster":
        if not any(
            cluster["name"] == args[0] and cluster.get("serversRunning", 0) > 0
            for cluster in json.load(sys.stdin)
        ):
            raise ValueError("selected local k3d cluster is not running")
    elif command == "digest":
        repository_digest(*args)
    else:
        raise ValueError(f"Unknown launcher operation: {command}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
