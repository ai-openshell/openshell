# Registered middleware HTTP hooks

The environment starts and registers the content guard.
[Stage the Docker driver](../../../tmachine/README.md#docker-and-podman-environments), then:

```shell
nix run .#build-artifacts
nix run .#openshell-test-runner -- run \
  --environment ubuntu-docker-rootful-middleware-http-hooks --installer binaries \
  --family features --package middleware-http-hooks
```

`OPENSHELL_TEST_CONTENT_GUARD_REGISTRATION` must name the registered guard.
The gateway and supervisor must reach it, and the sandbox must reach the test
server at `host.openshell.internal`.
