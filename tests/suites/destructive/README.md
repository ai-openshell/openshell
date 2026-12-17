# Destructive tests

A destructive test changes the gateway for every sandbox: it sets global
settings, scales or restarts the gateway or supervisors, upgrades the Helm
release, or reconfigures SPIRE. If the runner applies the change between test
phases instead, the test is a [continuity scenario](../continuity/README.md).

Each test calls `testkit::require_disposable_gateway()` first. It fails unless
`OPENSHELL_TEST_DISPOSABLE_GATEWAY=1`, which every tmachine environment sets, so
a destructive test never runs against a shared gateway. Restore anything the
test changes, even when it fails, with `cx.on_cleanup`. Each package is its own
suite in `tests/suites/ci-matrix.yaml` with `test_threads: 1`, so its tests
never overlap:

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite destructive/kubernetes-ha --environment ubuntu-k3s --installer k3s-ha
```

`destructive/kubernetes-additional-ca` runs on `k3s-additional-ca-shared`. It
removes the gateway's additional CA, restarts the gateway, and stops and starts
the same sandbox to verify that its new generation rejects the retired CA.
