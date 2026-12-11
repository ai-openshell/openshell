<!-- SPDX-License-Identifier: Apache-2.0 -->

# Supervisor Middleware ANS Identity

> [!WARNING]
> Supervisor middleware is a research preview. Its policy and service contracts may change without compatibility guarantees. Use it only to prototype and evaluate middleware integrations.

This example attaches a verifiable agent identity to the HTTP requests a sandbox sends, without giving the sandbox the signing key. An external middleware service, the [ANS identity extension](https://github.com/agentnameservice/ans-openshell), signs each allowed request as a registered [Agent Name Service](https://github.com/agentnameservice/ans) (ANS) agent. A reference receiving service verifies the signature and reports which agent called. The example runs a real gateway, sandbox supervisor, and sandbox on the Docker driver, and it changes no OpenShell runtime code.

The extension serves [HTTP hooks](../../docs/extensibility/supervisor-middleware/operations.mdx). This example is verified against OpenShell v0.1.11.

The extension, its fixtures, and its smoke test live in the extension repository. This directory holds a launcher that runs them at a pinned commit, reference copies of the middleware registration and sandbox policy the test renders, and this walkthrough.

## Trust boundary

The sandboxed workload holds no signing key and no credential. The sandbox supervisor, which runs outside the sandbox, checks network policy and then calls the middleware with the allowed request. The middleware confirms that the operator approved this sandbox for the requested identity, signs the request with the agent's key, and attaches the agent's transparency-log receipt and status token. OpenShell applies those header changes before the request leaves. The receiving service verifies the receipt and the status token against the transparency log's root keys, and the proof against the agent certificate that the status token lists. It learns which agent called without a shared secret and without calling the middleware.

OpenShell overwrites identity headers that the workload sets. The middleware denies a sandbox the operator has not approved, so its request never leaves. If the middleware is unavailable, OpenShell blocks the request instead of sending it unsigned, because middleware that uses HTTP hooks always fails closed.

## Prerequisites

- Linux (x86_64 or arm64) or macOS on Apple silicon.
- Docker, reachable over the Unix socket of the current `docker context`, with access to `quay.io` for the pinned OpenShell runtime images and to `nvcr.io` for the workload base image.
- `git`, Go 1.26 or later, `curl`, `jq`, `ps`, `tar`, and `sha256sum` or `shasum` on the host.
- A non-loopback IPv4 address of this machine that containers can reach. The smoke test detects one. Set `ANS_SMOKE_HOST` to override it. During the run the gateway, the middleware, and the receiving service listen on all interfaces.

The example does not use an installed OpenShell. It downloads the pinned OpenShell CLI, gateway, and Docker driver release assets and verifies their SHA-256 checksums. It ignores every `OPENSHELL_` variable in the calling shell, loads the Docker driver it downloaded, and keeps the gateway's database, TLS bundle, state, and CLI registration in temporary directories that it removes when the run ends. Its gateway uses a `sandbox_label` of its own on the Docker daemon, so it does not touch an existing OpenShell installation that shares the daemon.

## Run the smoke example

Run the launcher from the repository root:

```shell
./examples/supervisor-middleware-ans-identity/smoke.sh
```

The launcher fetches the extension at the pinned commit into a temporary directory and runs its smoke test. The test does the following:

1. Builds the middleware, the receiving service, and a fixture generator from that checkout.
2. Mints a disposable transparency-log root key, one registered identity, the gateway's JWT signing key, and a private CA for the middleware's gRPC listener.
3. Starts the receiving service, the middleware, and an authenticated gateway with the middleware registered. Confirms from `openshell gateway info` that the middleware requires the HTTP hooks capability.
4. Creates a sandbox with the policy below and approves that sandbox's gateway-issued ID for the identity.
5. Runs the checks in this table.

| Check | Expected observation |
| --- | --- |
| Authorized sandbox | A plain `POST /v1/tasks` from the workload reaches the receiving service signed. The service returns the operator-assigned ANS name and agent ID. |
| Forged identity headers | OpenShell overwrites `DPoP`, `X-SCITT-Receipt`, and `X-ANS-Status-Token` headers that the workload sets. The service still verifies the assigned identity. |
| No body | A `POST /v1/tasks` without a body is signed over the empty body. The service verifies the assigned identity and reports zero body bytes. |
| Unsigned direct request | The receiving service rejects a request that bypasses OpenShell with `401` and logs the rejection. The checks below rely on that log. |
| Unapproved sandbox | A second sandbox whose ID is not approved gets `403 middleware_denied` with reason `ans_identity_unauthorized`. The receiving service's log does not grow, so it never saw the request. |
| Middleware unavailable | With the middleware stopped, the request gets `403 middleware_failed` under `on_error: fail_closed`. The receiving service's log does not grow. |
| Encoded body | A request with `Content-Encoding: gzip` gets `403 middleware_denied` with reason `ans_body_encoded`. OpenShell gives an encoded body to no middleware, so the signature could not cover it. The receiving service's log does not grow. |
| Placeholder header | A request whose `DPoP` header carries a credential placeholder gets `403 middleware_failed` with failure code `header_mutation_protected_header`. OpenShell hides that header from the middleware and refuses the overwrite. The receiving service's log does not grow. |

A passing run ends with this line:

```text
ALL PASS 8 checks against OpenShell v0.1.11 (2b03ec2)
```

The test then removes its sandboxes, processes, containers, volumes, and temporary material, including the minted keys. On failure it exits non-zero and keeps the logs, including each sandbox's supervisor container log. The extension repository's own tests cover replay and body tampering at the verifier.

To send requests yourself, leave the stack running after the checks pass:

```shell
./examples/supervisor-middleware-ans-identity/smoke.sh --keep-running
```

The test prints the commands to use the running stack. Press Ctrl-C to clean up.

To print the complete gateway and middleware configuration without starting a gateway or a sandbox, run:

```shell
./examples/supervisor-middleware-ans-identity/smoke.sh --print-config
```

## Configuration

[`gateway.toml`](gateway.toml) shows the middleware registration. The gateway authenticates the service by the CA that issued its serving certificate and calls it with gateway-issued JWTs, which the service verifies against the gateway's JWKS. `binding_policy = "allowlist"` with `bindings = ["http_request_pre_credentials"]` requires the request operation. OpenShell refuses a service that stops advertising it instead of skipping the service. The service's manifest requires the `openshell.supervisor-middleware.http-hooks` capability, so OpenShell calls it over HTTP hooks.

[`policy.yaml`](policy.yaml) attaches the middleware to the receiving service's host and allows `curl` to `POST /v1/tasks` there. The entry uses `order: 100`, so it runs after request middleware with a lower `order`. `on_error: fail_closed` blocks the request when the middleware is unreachable or fails. It is the only value OpenShell accepts for a service that uses HTTP hooks. When the middleware cannot sign, it denies the request. The `config.identity` field names an identity from the middleware's configuration. The operator must also approve the sandbox's gateway-issued ID for that identity in the middleware's `sandbox_identities` map before the middleware signs anything. Sandbox names and labels cannot grant identity access.

## Fixture trust and production trust

The test mints one transparency-log root key per run. It hands that key to the middleware and the receiving service and pins the identity's receipt and status token to files, so the middleware verifies them at startup and contacts no registry. In production you give the middleware the real transparency log's base URL and published root keys. It fetches and refreshes the receipt and status token itself, and the receiving service pins the same published keys. This example does not exercise that fetch path. The proof, the headers, the verifier, and the sandbox authorization path run the same code in both cases.

The gateway's TLS bundle and the CLI's client certificate come from `openshell-gateway generate-certs`. The test replaces only the gateway's JWT signing key, with the one the fixtures minted, so the middleware's JWKS matches.

## Validated versions

| Component | Version | Pinned by |
| --- | --- | --- |
| ANS identity extension | [v0.2.0](https://github.com/agentnameservice/ans-openshell/releases/tag/v0.2.0) | Commit `fe5aff24c6968a60f97e2ae9b5630dc48c3b680a` in [`smoke.sh`](smoke.sh) |
| OpenShell, last verified | v0.1.11 | The extension's `openshell-release.env` at that commit. It pins the CLI, gateway, and Docker driver release assets by SHA-256 and the supervisor and sandbox runtime images by manifest digest. |

The launcher fetches that commit and stops if the fetched commit differs. The tag is named for readers. The extension's CI runs the same test against that OpenShell release on every push to its main branch on `ubuntu-latest`. The test also passes on macOS (Apple silicon) with Rancher Desktop. The extension's README names OpenShell v0.1.9 as its minimum. Only v0.1.11 is verified.

No OpenShell CI job runs this example. The pin moves by pull request to this directory after the extension's test passes against a newer OpenShell release. That pull request changes the commit in `smoke.sh` and every version on this page. To try another extension commit, set `ANS_OPENSHELL_COMMIT` to its full SHA.

## Limitations

- The middleware reads its sandbox approvals at startup. To approve a sandbox you edit the map and restart the service. Matching requests then fail closed with `middleware_failed` for a few seconds, until the supervisor's channel to the service reconnects. The test retries its first request through that window.
- The middleware signs over the whole request body. It denies a request whose body has a content coding (`ans_body_encoded`) and a request that declares a body above `max_payload_bytes` (`ans_body_over_limit`).
- The middleware cannot sign a request whose body or URL path contains an OpenShell credential placeholder. OpenShell resolves placeholders after request middleware runs, which would invalidate the signature, so the middleware denies those requests. OpenShell blocks a request that sets an identity header to a credential placeholder.
- The fixture status token lives one hour. A `--keep-running` stack stops signing when it lapses.
- The pinned OpenShell release has no Intel macOS gateway build, so the example runs on Linux and Apple silicon only.

## Ownership

The launcher in this directory runs the extension's smoke test unchanged. The [extension repository](https://github.com/agentnameservice/ans-openshell) maintains the extension, the test, its OpenShell pin, and its fixtures under its own contribution process. File problems with the extension or the test there. File problems with this launcher or this page in the OpenShell repository.
