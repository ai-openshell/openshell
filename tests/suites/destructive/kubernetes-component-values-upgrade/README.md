# kubernetes-component-values-upgrade

One sandbox stays usable across a focused old-to-new Helm values upgrade on an
exclusive disposable k3s fixture. The installer deploys the immutable
`50475eec59409e28ce0e0b297e176c930e7827d5` chart with stored legacy values.
The suite upgrades that same release to the candidate chart
(`OPENSHELL_TEST_KUBE_CANDIDATE_CHART`) with `--reuse-values`, then
`--reset-values -f` canonical values (`OPENSHELL_TEST_KUBE_CANONICAL_VALUES`).
`OPENSHELL_TEST_KUBE_CHART` remains the installed baseline package. It is not
a second conformance lane.

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite destructive/kubernetes-component-values-upgrade \
  --environment ubuntu-k3s --installer k3s-component-values-upgrade
```
