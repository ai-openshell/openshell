#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Exercise the generated publisher and archive commands without a registry.
set -euo pipefail
images=$(nix build --no-link --print-out-paths .#workload-images)/bin/workload-images
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q
export PATH="$tmp:$PATH" GITHUB_ACTIONS=true GITHUB_REF=refs/heads/test
cat >docker <<'EOF'
#!/usr/bin/env bash
echo "$*" >>calls
case "$1" in
  buildx)
    if [[ $3 == inspect ]]; then
      echo 'manifest unknown' >&2
      exit 1
    fi ;;
  --config)
    echo '{"manifests":[{"platform":{"os":"linux","architecture":"amd64"}},{"platform":{"os":"linux","architecture":"arm64"}}]}' ;;
  pull) [[ $4 == */e2e-mcp-conformance:inputs-* ]] ;;
esac
EOF
chmod +x docker

"$images" merge commit
"$images" archive
for name in e2e-mcp-conformance e2e-python; do
  ref=$(awk -v name="/$name:inputs-" '$1 == "pull" && index($4,name) {print $4}' calls)
  grep -Fqx "buildx imagetools create -t $ref ${ref%:*}:commit" calls
  grep -Fqx "save --output artifacts/images/openshell-$name-dev.tar openshell/$name:dev" calls
done
grep -Eq '^tag .*/e2e-mcp-conformance:inputs-.* openshell/e2e-mcp-conformance:dev$' calls
[[ $(grep -c '^build ' calls) == 1 ]]
grep -q '^build .* --tag openshell/e2e-python:dev ' calls
