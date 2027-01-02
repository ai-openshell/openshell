#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Usage: mise exec -- bash scripts/agents/apt_rebuild_test.sh gator > packages.tsv
# Opt-in networked builds. No gateway, registry writes or provider credentials.
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
agent="${1:?expected agent name}"
case "$agent" in
    gator|labeler) ;;
    *) echo 'expected gator or labeler' >&2; exit 2 ;;
esac
# Test the manifest's own build context and bundled tools even when the
# operator's shell is configured for a local Gator experiment.
unset GATOR_SANDBOX_FROM GATOR_CODEX_LOCAL_BIN GATOR_HARNESS
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Use the launcher's build context, stopping at the local image build boundary.
cat > "$tmp/openshell" <<'SH'
#!/usr/bin/env bash
[[ "$*" == *'gateway info --output json' ]] || exit 1
echo '{"compute_drivers":[{"name":"docker"}]}'
SH
cat > "$tmp/docker" <<'SH'
#!/usr/bin/env bash
set -eu
if [[ "$1" == --version ]]; then echo Docker; exit 0; fi
[[ "$1 $2" == 'buildx build' ]] || exit 1
cp -pR "${!#}" "$CONTEXT"
SH
chmod +x "$tmp/openshell" "$tmp/docker"
PATH="$tmp:$PATH" OPENSHELL_BIN="$tmp/openshell" CONTAINER_ENGINE=docker CONTEXT="$tmp/context" \
    bash "$script_dir/run.sh" --agent "$agent" --gateway test --build-only >&2

# Exercise the actual launch checks, prompt renderer and supervisor offline.
cat > "$tmp/exec.sh" <<'SH'
#!/usr/bin/env bash
grep -q 'apt-launch-test' || exit 1
echo 'OPENSHELL_AGENT_RESULT {"status":"complete","reason":"smoke"}'
SH
chmod 755 "$tmp/exec.sh"
payload=/etc/openshell/agent-payload
for build in first second; do
    docker buildx build --load --no-cache --iidfile "$tmp/$build.id" "$tmp/context" >&2
    image="$(cat "$tmp/$build.id")"
    docker run --rm --network none --entrypoint dpkg-query "$image" \
        -W -f='${binary:Package}\t${Version}\n' | LC_ALL=C sort > "$tmp/$build.tsv"
    docker run --rm --network none --entrypoint bash \
        --mount "type=bind,src=$tmp/exec.sh,dst=$payload/runtime/harnesses/smoke/exec.sh,readonly" \
        -e OPENSHELL_AGENT_ID="$agent" -e OPENSHELL_AGENT_HARNESS=smoke \
        -e OPENSHELL_AGENT_OPTION_GITHUB=user -e OPENSHELL_AGENT_OPTION_REPO=ai-openshell/openshell \
        -e OPENSHELL_AGENT_OPTION_REVIEWER=single -e OPENSHELL_AGENT_OPTION_SPECIALIST_BUDGET=1 \
        -e OPENSHELL_AGENT_TASK=apt-launch-test -e OPENSHELL_AGENT_RUN_MODE=once \
        "$image" -ec '
            test "$(id -un)" = sandbox
            audit="$(dpkg --audit)"
            test -z "$audit"
            node --version
            gh --version
            case "$OPENSHELL_AGENT_ID" in
                gator)
                    codex --version
                    git --version
                    test -x /usr/local/bin/gh-gator
                    ;;
                labeler)
                    claude --version
                    uv --version
                    /usr/bin/python3 /opt/openshell/.agents/agents/labeler/run.py --help >/dev/null
                    ;;
            esac
            cd /etc/openshell/agent-payload
            OPENSHELL_AGENT_PAYLOAD_VERSION="$(jq -r .payload_version tooling.json)"
            export OPENSHELL_AGENT_PAYLOAD_VERSION
            bash runtime/launch.sh
            jq -e ".result.status == \"complete\"" /sandbox/.openshell-agent/status.json
        ' >&2
done
diff -u "$tmp/first.tsv" "$tmp/second.tsv" >&2
cat "$tmp/first.tsv"
