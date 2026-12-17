# Adding a feature suite

Use an existing package if it has the right prerequisites. Name a new package
for the requirement that keeps it out of conformance, such as `host-gateway`
or `policy-dns-ipv6`. See [host-gateway](host-gateway/Cargo.toml).

1. Add a crate under `tests/suites/features/<name>` that depends on
   `openshell-testkit`. The workspace picks up every directory under
   `tests/suites/features`, so the crate needs no `members` entry.
2. Write the tests in `tests/*.rs` as `#[testkit::test]` functions and use
   [testkit's harness](../../testkit/README.md#unsupported-tests). Declare each
   `[[test]]` with `harness = false` and call `testkit::main()` from `main`.
3. Re-lock the workspace: `cargo metadata --manifest-path
   tests/suites/features/Cargo.toml`, then
   `uv run tasks/scripts/check_cargo_lockfile_alignment.py --fix`. `cargo fmt`
   and `cargo clippy` already cover every package in the workspace.
4. In `tests/suites/ci-matrix.yaml`, add
   `features/<name>: { family: features, package: <name> }` under `suites` and
   a row for each environment it runs in.

Prefer an existing environment and installer. If a service must be running
when the gateway starts, configure it in [tmachine](../../tmachine/README.md)
and read its settings through a [support crate](../../support/README.md).
A test can start a private server on an ephemeral port if it supplies the
address when creating its own resources.
