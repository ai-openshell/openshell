# Envoy discovery proxy example

A reference discovery consumer that routes application TLS through Envoy directly
to shared supervisors. A Rust dynamic module watches `openshell.v1.ServiceDiscovery`
and maps exact SNI hostnames to advertised supervisor IPs and ports. Envoy's
`tls_inspector`, `ORIGINAL_DST` cluster, and `tcp_proxy` relay the application bytes;
application certificates and private keys remain on the supervisor.

Based on [the Envoy prototype](https://github.com/ai-openshell/openshell/tree/dc8a34a4d8826125a07d3291ff9434ec99ca99d0/crates/openshell-envoy-proxy)
using the Rust SDK and the service discovery API.

## Discovery and route lifetime

Select one `workspace`, a finite `workspaces` array, or `all_workspaces: true`.
The finite array opens one watch per workspace and combines the views. Each
snapshot replaces only its workspace's routes; all-workspaces mode uses one watch.
Use HTTPS with `gateway_ca` and either `discovery_client_cert` /
`discovery_client_key` or `discovery_token_file`. Credential files are reread when
the watch reconnects. The watch begins with a complete snapshot, so initialization
does not perform a separate snapshot RPC.
See the [gateway configuration guide](https://docs.nvidia.com/openshell/latest/how-it-works/gateways/configuration#supervisor-application-listener)
for listener setup and discovery authentication.

Route withdrawal, installation-version changes, and endpoint changes close active
connections. Missing workspaces, authorization failures, and invalid discovery
data clear the affected subscription's view.
Timely lease renewals preserve existing connections. Deadlines use the gateway's
absolute expiry and a monotonic clock anchor; clock rollback cannot extend a lease.

By default, lease expiry also closes active connections. Set
`retain_stale_routes: true` to keep previously accepted installations during
transient discovery outages. Expired data cannot introduce a new installation.
Explicit withdrawals,
owner changes, and authorization failures still revoke routes.

## Configuration

The module receives JSON through `filter_config` in `envoy.yaml`.

| Field | Default | Purpose |
| --- | --- | --- |
| `gateway_endpoint` | required | HTTPS gateway origin |
| `workspace` / `workspaces` / `all_workspaces` | exactly one | Discovery workspace selection |
| `gateway_ca` | system trust | Gateway CA bundle path |
| `discovery_client_cert` / `discovery_client_key` | none | Discovery mTLS identity paths |
| `discovery_token_file` | none | Bearer token path; exclusive with mTLS |
| `retain_stale_routes` | `false` | Retain previously accepted installations during outages |
| `max_connections_per_host` | `64` | Concurrent connections per hostname |
| `max_routes` | `4096` | Combined route limit across configured workspaces |
| `max_lease_secs` | `15` | Local upper bound on an accepted fresh lease |
| `readiness_address` | none | Optional HTTP endpoint reporting first valid view / hard error state |
| `allow_insecure_gateway` | `false` | Credential-free loopback HTTP for the mock harness |

Readiness waits for every subscription to return a valid view or a hard error,
and requires at least one valid view. A workspace with a hard error is withdrawn
while other healthy workspaces keep serving. All failed subscriptions make the
proxy unready. Normal reconnects and transient outages retain readiness after
initialization.
Keep this endpoint private. Envoy's admin listener is loopback-only.

Size the gateway's `openshell.gateway.auth.discovery.max_watches` and
`max_watches_per_principal` budgets for all proxy replicas and workspace watches.

Size Envoy's global downstream resource monitor, network connection limit, and
upstream circuit breaker along with the module's per-host limit. Operators can
mount a custom bootstrap file to configure listeners, limits, and deployment
settings independently of the image.

## Build and validate

The module SDK is pinned to Envoy commit
`9e5580933739775e8bce696a57a2e1bc99368f23`, matching the pinned Envoy v1.40.0
image's v0.2.0 module ABI. Build for a libc compatible with the runtime's glibc
2.35. The example image packages the prebuilt Linux module.

From the repository root:

```shell
cargo test --manifest-path examples/envoy-sandbox-proxy/Cargo.toml --lib
CARGO_TARGET_DIR=target cargo zigbuild \
  --manifest-path examples/envoy-sandbox-proxy/Cargo.toml \
  --target x86_64-unknown-linux-gnu.2.35 --release --lib
mkdir -p deploy/docker/.build/prebuilt-binaries/amd64
cp target/x86_64-unknown-linux-gnu/release/libopenshell_envoy_proxy.so \
  deploy/docker/.build/prebuilt-binaries/amd64/
mise run example:envoy-proxy:image -- REGISTRY/envoy-sandbox-proxy:TAG
```

The manual smoke-test harness runs the real Envoy image against mock discovery and two
backends. Keeping its manifest separate lets it link without Envoy's host symbols.
It runs independently of the Locust performance suite and CI.

```shell
cargo run --manifest-path examples/envoy-sandbox-proxy/e2e/Cargo.toml -- \
  --image REGISTRY/envoy-sandbox-proxy:TAG
```

It checks unknown SNI rejection, verbatim ClientHello passthrough, lease renewal,
owner takeover, and withdrawal.

Mount the bootstrap and a directory containing the gateway CA and discovery
client certificate/key when starting the image. Edit `gateway_endpoint` and
workspace selection in the mounted bootstrap for your installation.

```shell
docker run --rm -p 18443:18443 \
  -v "$PWD/examples/envoy-sandbox-proxy/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$DISCOVERY_CERT_DIR:/etc/openshell/discovery:ro" \
  REGISTRY/envoy-sandbox-proxy:TAG -c /etc/envoy/envoy.yaml
```
