# Creating an environment

[config.nix](config.nix) defines the machines, environments and installers.
Core CI uses k3s. Choose the smallest change that supplies the missing setup.

## Add a base

For a different machine or cluster setup, copy `ubuntu-k3s` under `bases`.
Select a `machine` (add its image in [images.nix](images.nix) for a new distro),
list setup playbooks in execution order and declare the files they read in
`inputs`. Changes to these inputs invalidate the cached setup disk.

## Extend a base

For extra setup on an existing base, copy [ipv6.nix](features/ipv6.nix).
Name the file `features/<feature>.nix`, select supported `bases` and list
setup playbooks and inputs. This creates `<base>-<feature>` for each base,
for example `ubuntu-k3s-ipv6`. Stage new files with `git add` so Nix sees them.
Services must start again when the cached disk boots.

## Add an installer

A k3s installer is a `k3sInstaller` in `tests/tmachine/config.nix`: fixture
playbooks (`ansible/playbooks/k3s-<fixture>.yaml`) that stage what the gateway
depends on, such as PostgreSQL or OpenBao, then Helm values files applied in
order, mTLS, and variables published to tests. Add a variant there rather than
a new playbook. CI rebuilds installer layers on every run but caches the
`ubuntu-k3s` setup layer, so `ansible/playbooks/k3s.yaml` stages the Agent
Sandbox manifests, the fixture charts and the images they use. An installer
picks a non-baseline Agent Sandbox release with `agentSandbox`. A fixture that
deploys a new image adds its manifest or chart there, so installers need no
network.

Give the variant a unique `k3s-*` name. Check that
[openshell-k3s.yaml](ansible/playbooks/openshell-k3s.yaml) registers the
`openshell` gateway and publishes the variables clients need. For example,
`k3s-otlp` configures trace export and publishes the collector log path.
Write literal `OPENSHELL_TEST_` names and values, one `KEY=VALUE` per line,
in `/etc/openshell-test/env.d/<service>.env`. See the
[environment contract](../support/README.md#environment-contract).

Validate the new combination with the [runner](../runner/README.md#adding-a-ci-row).

## Docker and Podman environments

Core builds no Docker or Podman compute driver. The `binaries` installer
installs the driver for the environment's engine from
`artifacts/drivers/<target>/openshell-driver-docker` or
`openshell-driver-podman` (for example `x86_64-unknown-linux-gnu`) and fails if
it is missing, so to run a suite in a Docker or Podman environment, put a
driver built in `ai-openshell/desktop` there first. Core's own CI rows use only
the k3s environments.

Each `fedora-podman-{rootful,rootless}-userns-<mode>` environment configures
the gateway with one user-namespace mode (`default`, `auto`, `keep-id` or
`private`) and works with every installer; the desktop `drivers/podman` suite
runs against them with `binaries`.

### Gateway overrides

An environment overrides gateway settings with the `gateway_overrides` role,
which takes a name and the tables to change, such as `[openshell.gateway]` or
`[openshell.drivers.podman]`:

```yaml
- name: Push configuration to supervisors
  ansible.builtin.include_role:
    name: gateway_overrides
  vars:
    gateway_overrides_name: config-push
    gateway_overrides_content: |
      [openshell.gateway]
      config_delivery_mode = "push"
```

The role writes each name as its own file in
`/etc/openshell-test/gateway-overrides.d/<name>.toml`, so writers keep each
other's settings, and `gateway_overrides_state: absent` removes a name's file.
The role also writes the `[openshell] version = 2` header the gateway requires,
so callers leave it out. Don't write files directly. Each installer installs
them as drop-in configs `gateway.d/90-test-overrides-<name>.toml` next to the
gateway's own `gateway.toml`, and the gateway merges them over that file in
lexical order (including different keys within the same table). The base file
is never edited:

- `binaries` installs them beside the `/etc/openshell/gateway.toml` it generates.
- `k3s` installers ignore the directory.

A key in the drop-in config replaces the same key in the base file's table, or is
added to it, and a table the base lacks is added. Arrays replace the base
array. A drop-in config can't remove a key.
