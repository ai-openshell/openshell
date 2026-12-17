# Continuity scenarios

A continuity scenario checks that state created before a disruption survives it.
Each scenario is a module with a `seed` test and a `verify` test that share a
run id through `CONTINUITY_RUN_ID` and derive resource names from it
(`scenario::name`). `seed` creates state through the CLI, so testkit's cleanup
leaves it in place. `verify` adopts it and checks it, then does something new.

`openshell-test-runner run --disruption <name>` runs the `seed` tests, applies the
disruption in the guest, waits for the gateway, and runs the `verify` tests.
Scenarios run under every disruption. The installer provides each disruption as an
executable in `/var/lib/openshell-qualification/disruptions/<name>`, because how to
restart OpenShell depends on how it is installed. The runner stops
before seeding if the installer doesn't provide the one you ask for. The k3s
installers provide `gateway-restart` as a rollout restart of the gateway
workload, and the `binaries` installer as a restart of its service:

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-k3s --installer k3s \
  --family continuity --disruption gateway-restart
```
