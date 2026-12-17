# Running E2E suites

`openshell-test-runner run` runs a test family inside a tmachine VM, against the
OpenShell that the VM's installer set up. `--family` is the path of the
workspace under `tests/suites/`, such as `conformance` or `features`, and
`--package` narrows it to some of its packages. It must name a workspace. The
`family` input of the `E2E Suites` workflow instead selects every row whose family
is that name or lies under it.

It needs KVM on Linux or the Hypervisor framework on macOS, and tmachine only
boots guests of the host's architecture. The runner points the tests at the
installed CLI and the gateway the installer registered (`--gateway`, default
`openshell`). A run passes if nextest succeeds; nextest fails a run with no
tests. The runner exits with 1 when a test failed and 2 when the run could not
complete, for example because the environment didn't come up. It writes
`junit.xml`, `nextest.log` and, after a failure, the guest's diagnostics to
`artifacts/test-results/` (`--results`), even when the run timed out.

`--filter <filterset>` narrows the tests with a nextest filterset, and
`--keep` leaves the VM running until you press Enter. `--program <path>` runs a
prebuilt testkit program, such as a static `openshell-conformance` for the
guest's architecture, instead of building the family's tests; it can't be
combined with `--package`. With it, `--filter` (repeatable) takes parts of test
names, as the program does, such as `--filter policy_advisor::`, rather than a
nextest filterset. The runner runs the program's `ready` command in the
guest, then uses nextest to run the prebuilt binary. It writes `junit.xml`
and `nextest.log` to the results directory. Branch E2E builds
`openshell-conformance` once and passes it to every conformance row this way.
`--test-threads N` runs up to N tests concurrently in the guest, whether
the runner builds the suite or uses `--bundle` or `--program`. The default
is one. CI rows can opt in with `test_threads`.

The runner terminates a test after two minutes, or after 15 minutes for
`--program`. `--test-timeout <secs>` sets the limit (below the run's 45-minute
limit) for a built or `--bundle` run, and CI suites set it with
`test_timeout`. The limit applies to every test in the row, so a
row runs at its slowest test's limit: put slow tests in rows of their own.
Keep it above the test's own step timeouts, so those report first.

`openshell-test-runner build --family <family> --out <dir>` builds a family's
test bundle for the guest without booting a VM, and `run --bundle <dir>` runs
it instead of building one. `--package` then selects the tests to run from the
bundle, which must hold those packages. Branch E2E builds the `features`
bundle once and passes it to its rows this way. Two runs on one host
need different `TMACHINE_SSH_PORT` values (default 2222). The installer
inputs, such as the binaries and the images, come from `artifacts/`,
built by `nix run .#build-artifacts` or downloaded by CI.

## Adding a CI row

[The matrix](../suites/ci-matrix.yaml) names each suite by the `run` flags it
takes (`family`, `package`, `test_threads` and so on) and lists the rows: a
suite, an environment and an installer. `.github/workflows/e2e-suites.yml`
runs one job per row: `openshell-test-runner matrix` lists them, rejecting
undefined names and flags `run` would refuse, and each job runs
`run --matrix`. The workflow, not the file, picks the
machine. Branch E2E calls it once per family when the `test:e2e` label is set,
and a failure fails the Core E2E result. Release Dev and Release Qualification
run the conformance and feature families. To run a suite in another
environment on CI, add a row.

Reuse a suite if its flags match. Otherwise define it under `suites`. Register
any new installer under `installers`, then add the combination under `rows`.
Check the output of `matrix` for the new row: `run --matrix` reads suite
settings but doesn't require the combination to appear in `rows`.

```shell
nix run .#openshell-test-runner -- matrix --file tests/suites/ci-matrix.yaml
```

See [Validating a new test](../../TESTING.md#validating-a-new-test) for a local run.
