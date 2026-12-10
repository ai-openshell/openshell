# MCP conformance

The suite runs the upstream
[`modelcontextprotocol/conformance`](https://github.com/modelcontextprotocol/conformance)
client scenarios `initialize`, `tools_call` and
`elicitation-sep1034-client-defaults` under MCP revision `2025-11-25`, with
the reference client in a sandbox, so its traffic crosses the sandbox's MCP
proxy. Each test runs one scenario.

The upstream runner runs in a container on the host network and starts its
MCP test server on a random port. Its client command, `image/runner-shim.mjs`,
posts the server URL to a bridge the test serves on loopback. The test sets
the sandbox's policy to allow that server, runs the reference client in the
sandbox against `host.openshell.internal`, and returns the client's output to
the runner, which checks it. The runner never gets gateway credentials.

## Image

`image/Dockerfile` builds the runner and the reference clients from a pinned
upstream commit, patched by `image/patch-fixtures.mjs` for the fixture drift
in modelcontextprotocol/conformance#345. Remove the patch when the pin
includes those fixes. `nix run .#build-artifacts-test-images` builds it as
`openshell/e2e-mcp-conformance:dev`.

Add a scenario OpenShell can't pass yet to `image/expected-failures.yml`. The
runner allows a listed failure and fails a listed scenario that passes.

To list the scenarios the pinned runner has:

```shell
docker run --rm openshell/e2e-mcp-conformance:dev \
  node dist/index.js list --client --spec-version 2025-11-25
```

## Running

The suite runs in `ubuntu-docker-rootful-mcp-conformance`, whose setup loads
the image into Docker. Build the inputs with `nix run .#build-artifacts`, then
run:

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-docker-rootful-mcp-conformance --installer deb \
  --family features --package mcp-conformance
```

The environment sets `OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE` to the image and
`OPENSHELL_TEST_CONTAINER_ENGINE` to the engine that runs the runner. The
suite fails if either is missing. The engine must share the gateway's image
store, and a container on its host network must be reachable from the
sandbox at `host.openshell.internal`.
