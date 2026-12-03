# Kubernetes image mounts

CI runs the suite on k3s with the `k3s-image-mounts` and
`k3s-image-mounts-v1alpha1` installers. Both apply the suite's narrow admission
policy; the second uses the `v1alpha1` Agent Sandbox API. Build the inputs:

```shell
nix run .#build-artifacts
```

Run the suite:

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite drivers/kubernetes/image-mounts --environment ubuntu-k3s \
  --installer k3s-image-mounts
```
