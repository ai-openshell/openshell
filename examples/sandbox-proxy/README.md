# Service discovery reverse proxy example

A reference example for consumers of the OpenShell `ServiceDiscovery` API. It
uses the Rust SDK to implement a simple reverse proxy: discover service routes,
select a route by TLS SNI, and forward application TLS unchanged to the owning
supervisor.

Application traffic travels directly from the proxy to the supervisor, where
application certificates are held. The proxy uses readable and hashed hostnames
exactly as returned by discovery.

```mermaid
flowchart LR
    G[Gateway ServiceDiscovery] -. Snapshot / Watch .-> P[Example proxy]
    C[Application client] -->|Application TLS| P
    P -->|TLS passthrough| S[Supervisor app listener]
    S --> A[Sandbox service]
```

## Run

Run from the OpenShell repository root with its Rust build prerequisites:

```shell
cargo run --manifest-path examples/sandbox-proxy/Cargo.toml -- \
  --gateway-endpoint https://gateway.example.com \
  --workspace default \
  --gateway-ca /run/discovery/ca.crt \
  --client-cert /run/discovery/tls.crt \
  --client-key /run/discovery/tls.key
```

Use a discovery-only client certificate with a workspace grant, or replace the
certificate/key options with `--token-file /run/discovery/token` for an authorized
bearer identity. The gateway connection verifies TLS; use `--gateway-ca` to trust
the gateway's private CA. Credentials are reloaded on reconnect and are used only
for discovery requests.

Repeat `--workspace` to select a finite set, or use `--all-workspaces` to include
all active and future workspaces. The identity must be authorized for the entire
selection.

The listener defaults to `127.0.0.1:8443`. Set `--listen-address 0.0.0.0:8443`
when deploying behind an external TCP load balancer. Provision DNS for the
discovered hostnames pointing at that load balancer, forward application port 443
to the proxy, and allow it to reach the returned supervisor endpoints. Enable the
supervisor app listener and configure a matching application certificate and
`app_listener.base_url` on the gateway.

For local testing, connect to the listener using a returned hostname:

```shell
curl --connect-to SERVICE_HOSTNAME:443:127.0.0.1:8443 https://SERVICE_HOSTNAME/
```

Use `--cacert` if the application certificate uses a private CA. The application
client verifies the supervisor certificate, independently of discovery TLS.
Application authentication belongs to the ingress or application. To disable
gateway-mediated application routing, set
`[openshell.gateway].enable_gateway_service_routing = false`.

## How discovery drives routing

The proxy fetches a snapshot, then watches complete route views and replaces its
hostname map on each update. It takes hostnames and supervisor endpoints directly
from the API. After a watch ends or disconnects, it fetches a fresh snapshot.
Transient failures retain routes only until their absolute expiry; authorization
or invalid-data failures clear the map.

New connections require an exact, unexpired SNI match. Existing streams close on
withdrawal, expiry, or owner replacement; timely renewals preserve them. Clients
reconnect after supervisor takeover. Keep proxy and gateway clocks synchronized.

## Check

```shell
cargo fmt --manifest-path examples/sandbox-proxy/Cargo.toml --all -- --check
cargo test --locked --manifest-path examples/sandbox-proxy/Cargo.toml
```
