# Adding a driver suite

Use [kubernetes](kubernetes/Cargo.toml) for assertions about Kubernetes objects.
Group tests by the installation they require. Use [kube](../../support/kube/src/lib.rs)
with `OPENSHELL_TEST_KUBECONFIG` and `OPENSHELL_TEST_KUBE_NAMESPACE`, never the
host's `KUBECONFIG`. Docker, Podman and VM suites live with their drivers in
[desktop](https://github.com/ai-openshell/desktop/tree/main/tests/suites/drivers).

For a new driver:

1. Create a self-contained workspace under `tests/suites/drivers/<driver>`
   with its own `Cargo.lock`. Follow [runtime](kubernetes/runtime/Cargo.toml)
   for package layout and the [testkit harness](../../testkit/README.md#unsupported-tests).
2. Add the workspace to `ALIGNED_WORKSPACES` in
   `tasks/scripts/check_cargo_lockfile_alignment.py`. Run
   `uv run tasks/scripts/check_cargo_lockfile_alignment.py --fix` and
   `mise run rust:lockfiles:check`.
3. Include it in `rust:format`, `rust:format:check`, `rust:lint` and
   `branch-checks.yml`. Wire its bundle into `branch-e2e.yml` and `rust-cache.yml`.
4. [Add rows](../../runner/README.md#adding-a-ci-row) for the `drivers/<driver>`
   family and each supported package and installer.
