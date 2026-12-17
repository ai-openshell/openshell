# Test support crates

## Choosing a helper

- [host-server](host-server/) and [sandbox-clients](sandbox-clients/): serve
  requests on the host and probe endpoints from a sandbox.
- [kube](kube/) and [shared-supervisor](shared-supervisor/): inspect Kubernetes
  resources and shared supervisor pools.
- [keycloak](keycloak/), [spiffe](spiffe/) and [spire](spire/): work with
  identity providers and workload identities.
- [corporate-proxy](corporate-proxy/) and [otlp](otlp/): inspect proxy traffic
  and exported traces.
- [container-engine](container-engine/), [podman](podman/) and [vm](vm/):
  interact with driver-specific infrastructure.

Keep test-specific code in its suite. For a reusable fixture, add
`<service>-support` under `tests/support/<service>` and follow
[keycloak](keycloak/src/lib.rs). The workspace discovers it automatically.
Read required variables when the test starts and check service readiness.
Scope observations to the test's own requests; never reset a shared service.

## Environment contract

[tmachine](../tmachine/README.md) publishes `OPENSHELL_TEST_*` variables and
the runner forwards them. For a local deployment, set them yourself. Missing
required variables fail the test; never skip it.

Document service variables and their source in the consuming crate. For gateway
and CLI selection see [testkit](../testkit/README.md#running-against-a-gateway).
The following variables apply across suites or tasks:

| Variable | Set by | Read by | Meaning |
|---|---|---|---|
| `OPENSHELL_TEST_BASE_IMAGE` | Optional; you, for example to use a mirror | `testkit::base_image()` | The default sandbox image. Unset, it is `nvcr.io/nvidia/base/ubuntu:24.04`. |
| `OPENSHELL_TEST_PYTHON_IMAGE` | Optional; you, for a cluster that can't load the default image | `testkit::python_image()` | The workload image for tests that run `python3`, curl, git or openssl. Unset, it is `openshell/e2e-python:dev`, which the tmachine installers load. |
| `OPENSHELL_TEST_UNSUPPORTED` | CI derives it from `tests/suites/unsupported.yaml` with `tasks/scripts/suite-unsupported.sh` | testkit programs | Tests the environment can't pass yet, as `<test>=<issue>` entries. See [Unsupported tests](../testkit/README.md#unsupported-tests). |
| `OPENSHELL_TEST_POSTGRES_URL` | `tasks/scripts/run-postgres-tests.sh` (`mise run test:rust:postgres`), or you | `openshell-server`'s PostgreSQL tests | A disposable PostgreSQL database. Never point it at one a gateway uses. |

### Ports the environment chooses

If a service needs a fixed callback port, publish it as
`OPENSHELL_TEST_<SERVICE>_PORT`. Give concurrent tests distinct ports.
Bind with `HttpRecorder::builder().port(port)` and configure callers with the
test host's IPv4 address; the recorder doesn't listen on IPv6.
