# Adding a feature suite

Reuse a package with matching prerequisites. Otherwise:

1. Copy [host-gateway](host-gateway/Cargo.toml). Name the package for the
   requirement that excludes it from conformance, e.g. `policy-dns-ipv6`.
   The workspace discovers new directories automatically.
2. Put `#[testkit::test]` functions in `tests/*.rs`. Each `[[test]]` needs
   `harness = false` and a `main` that calls `testkit::main()`.
3. Run `cargo metadata --manifest-path tests/suites/features/Cargo.toml`,
   then `uv run tasks/scripts/check_cargo_lockfile_alignment.py --fix`.
4. [Add CI rows](../../runner/README.md#adding-a-ci-row) for `features/<name>`.

Configure startup dependencies in [tmachine](../../tmachine/README.md) and read
settings through [support crates](../../support/README.md). Tests can start
private servers on ephemeral ports when they supply the address themselves.
