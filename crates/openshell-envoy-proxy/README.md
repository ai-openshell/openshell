# `openshell-envoy-proxy` (Prototype)

An Envoy v1.40.0 dynamic module that provides L4 TLS passthrough ingress to OpenShell sandbox
services, driven by `openshell.v1.ServiceDiscovery`.

## Goals

- **Direct-to-supervisor data plane:** Route application TLS directly to the owning supervisor's
  app listener without proxying payloads through the OpenShell gateway.
- **Strict key and credential isolation:** Never terminate application TLS or hold application
  private keys. Keep discovery credentials (mTLS or bearer token) isolated from application streams.
- **No Kubernetes API dependency:** Consume only `openshell.v1.ServiceDiscovery` (`GetServiceRouteSnapshot`
  and `WatchServiceRoutes`). No RBAC, CRDs, or leader election.
- **Fail-closed active revocation:** Immediately sever live TCP connections on route withdrawal,
  lease expiry, authorization loss, or HA takeover (`installation_version` / endpoint change), while
  preserving active streams across timely lease-only renewals.
- **Zero xDS churn:** Avoid pushing per-sandbox `FilterChain` or `Cluster` updates to Envoy on
  every sandbox change or lease heartbeat.

## Why Envoy + `ORIGINAL_DST` + Dynamic Module

A typical Envoy integration pushes one `FilterChain` and `Cluster` per sandbox over xDS (or adds an
`ext_proc` sidecar on every request). That requires a second control-plane process and creates xDS
churn as routes appear, renew, and expire.

This prototype uses the **`ORIGINAL_DST` dynamic-metadata pattern**:

- Envoy loads a **static `envoy.yaml`** once at startup with a single listener, single filter chain,
  and single `ORIGINAL_DST` cluster.
- A **Rust Envoy dynamic module** (`libopenshell_envoy_proxy.so`) runs in-process inside Envoy,
  watches `ServiceDiscovery`, stamps the target supervisor `ip:port` into connection dynamic
  metadata, and drives active revocation via Envoy's worker-thread scheduler.

### Trade-offs vs. a standalone Rust proxy

- **Advantages:** Battle-tested `tls_inspector` and `tcp_proxy` data plane, graceful listener
  draining, Prometheus stats, structured access logs, `PROXY` protocol support, and a path to L7
  features (TLS termination, auth, rate limiting) without re-implementing them in Rust.
- **Costs:** The `.so` must match Envoy's dynamic-modules ABI (`v0.2.0` / Envoy v1.40.0) and base
  glibc (`ubuntu:22.04` / `rust:1.95-bookworm`), panics share Envoy's process boundary, and Envoy
  releases/CVEs must be tracked even when not terminating TLS.

## How It Is Implemented

```text
Client (TLS)
  │
  ▼
Envoy Listener (:18443)
  ├─ Listener filter: envoy.filters.listener.tls_inspector
  │    Peeks ClientHello and extracts SNI without terminating TLS.
  └─ FilterChain (single static chain):
       ├─ Network filter: envoy.filters.network.dynamic_modules (libopenshell_envoy_proxy.so)
       │    1. Reads exact SNI via get_requested_server_name().
       │    2. Looks up unexpired route in RouteRegistry and acquires a per-host semaphore permit.
       │    3. Writes supervisor ip:port to dynamic metadata (openshell.sandbox_proxy / upstream).
       │    4. Registers the connection's EnvoyNetworkFilterScheduler for active revocation.
       │    5. Denies unknown/expired/over-limit connections with StopIteration + close_with_details.
       └─ Network filter: envoy.filters.network.tcp_proxy
            └─ Cluster: supervisor_original_dst (type: ORIGINAL_DST, lb_policy: CLUSTER_PROVIDED)
                 Reads openshell.sandbox_proxy / upstream metadata and relays raw TLS bytes.
```

### Module layout

- `envoy.yaml` — Static Envoy configuration wiring `tls_inspector`, the dynamic module, `tcp_proxy`,
  and the `ORIGINAL_DST` cluster.
- `src/lib.rs` — Dynamic module entry point (`declare_all_init_functions!`).
- `src/config.rs` — JSON `filter_config` parsing and validation (HTTPS required unless
  `allow_insecure_gateway: true` on credential-free loopback).
- `src/cache.rs` — Thread-safe `RouteRegistry` storing exact-SNI routes (`endpoint`,
  `installation_version`, monotonic `deadline` capped at `max_lease_secs`, `lease_epoch`,
  per-host `Semaphore`) alongside an active-connection map holding each connection's
  `EnvoyNetworkFilterScheduler`.
- `src/discovery.rs` — Dedicated background Tokio thread running the `GetServiceRouteSnapshot` +
  `WatchServiceRoutes` loop (re-reading credential files on reconnect) and a 200ms lease-expiry
  sweeper that revokes expired connections even during a discovery outage. Hard errors
  (`PermissionDenied`, `Unauthenticated`, `InvalidArgument`, `FailedPrecondition`, `DataLoss`)
  immediately clear the cache and revoke all active connections.
- `src/filter.rs` — `NetworkFilter` implementation (`on_new_connection`, `on_scheduled`,
  `on_event`, `on_destroy`) and Envoy Prometheus counters/gauges
  (`openshell_proxy.connections_{accepted,rejected,revoked,active}`).
- `src/bin/e2e_harness.rs` — End-to-end harness that runs a mock `ServiceDiscovery` gRPC server,
  two mock supervisor backends, and the real Envoy container.

### Active revocation mechanics

Because Envoy's `tcp_proxy` does not close established connections on metadata changes, each
accepted connection registers its `EnvoyNetworkFilterScheduler` with `(hostname, endpoint,
installation_version, lease_epoch)`. When a snapshot withdraws a route, replaces its owner/endpoint,
or the 200ms sweeper detects a lapsed deadline, `RouteRegistry` calls `scheduler.commit(1)`. Envoy
invokes `on_scheduled` on the owning worker thread, which immediately closes the socket with
`openshell_route_revoked`. Timely lease-only renewals preserve `lease_epoch` and the per-host
connection semaphore, so healthy streams stay open.

### Filter configuration

Configured inline as JSON in `envoy.yaml` under `filter_config`:

| Field | Default | Purpose |
| --- | --- | --- |
| `gateway_endpoint` | required | OpenShell gateway origin (`https://...`, or `http://127.0.0.1:...` with `allow_insecure_gateway`) |
| `workspace` | required | Single active workspace to watch |
| `gateway_ca` | none | Optional CA bundle path for gateway TLS |
| `discovery_client_cert` / `discovery_client_key` | none | Optional mTLS client identity (reloaded on reconnect) |
| `discovery_token_file` | none | Optional bearer token file (exclusive with mTLS) |
| `allow_insecure_gateway` | `false` | Permit credential-free loopback HTTP for local development |
| `max_connections_per_host` | `64` | Per-hostname concurrent connection limit |
| `max_routes` | `4096` | Maximum routes accepted in a snapshot |
| `max_lease_secs` | `15` | Upper bound on local monotonic lease deadlines |

## Build and Verify

Run unit tests (route renewal, owner replacement, and outage lease-expiry revocation):

```shell
cargo test -p openshell-envoy-proxy --lib
```

Build the Envoy v1.40.0 container image with the compiled dynamic module:

```shell
DOCKER_BUILDKIT=1 docker build -f crates/openshell-envoy-proxy/Dockerfile -t openshell-envoy-proxy:prototype .
```

Run the live Envoy E2E harness (verifies unknown SNI rejection, verbatim `ClientHello` passthrough,
lease renewal preservation, HA takeover revocation + rerouting, and route withdrawal revocation):

```shell
cargo run -p openshell-envoy-proxy --bin openshell-envoy-proxy-e2e -- --image openshell-envoy-proxy:prototype
```

## Prototype Limitations

- **Single workspace only:** Matches the current `ServiceDiscovery` proto on `main` (finite
  multi-workspace and all-workspaces selectors are not wired yet).
- **Discovery readiness:** Envoy's `/ready` reflects listener readiness, not `RouteRegistry::is_ready()`.
- **ABI and glibc coupling:** `envoy-proxy-dynamic-modules-rust-sdk` is pinned to the Envoy v1.40.0
  commit and must be built against a glibc compatible with the runtime image (`rust:1.95-bookworm`).
