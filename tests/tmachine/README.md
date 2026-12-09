# tmachine

`tmachine` runs OpenShell end-to-end tests inside real Ubuntu 24.04 and Fedora 44 QEMU virtual machines on both `x86_64-linux` (KVM) and `aarch64-darwin` (Apple Silicon HVF). Guests boot real distro kernels with `systemd`, `dpkg`/`rpm`, user namespaces, Landlock, seccomp, IPv6, and Fedora SELinux in `Enforcing` mode.

## Architecture

Each test VM is built in three layers:

1. **Setup layer (Nix file-level layers → local `rootfs.ext4`)** — Everything that depends only on the test environment (distro base, container runtime, `cargo-nextest`, `git`, TLS/CA fixtures, CDI specs, systemd units for K3s/Keycloak/OTLP/SPIFFE/corporate-proxy) is built as small, content-addressed `.tar.zst` archives in Nix and cached in Cachix. At runtime, `tmachine` merges the environment's layer stack directly into a local sparse `rootfs.ext4` image.
2. **Install layer (Ansible → qcow2 overlay)** — Per-commit OpenShell artifacts (binaries, `.deb`/`.rpm` packages, container images, and commit-built hooks such as `middleware-http-hooks`) are installed onto a qcow2 overlay backed by the setup `rootfs.ext4`.
3. **Session layer (ephemeral qcow2 overlay)** — Every `Session::up` or `tmachine test` creates a disposable qcow2 overlay backed by the install disk (or setup disk when using the `none` installer) so test runs never mutate cached disks.

### File-level layer assembly (`src/qemu/assemble.rs`)

Instead of booting a setup VM and provisioning it with Ansible or cloud-init, `tmachine` materializes each environment's setup disk directly on the host:

- **Distro base extraction (`images.nix`)**: Once per cloud-image bump, a Nix derivation boots the upstream Ubuntu 24.04 or Fedora 44 Cloud image once in QEMU and extracts `{vmlinuz, initrd, rootfs.tar.zst}` (preserving full PAX xattrs including `security.selinux` and `security.capability`). The extracted archive is cached in Cachix.
- **Nix upper layers (`layers.nix`, `scripts/build-layer.py`)**: A Python PAX tar builder constructs `.tar.zst` layers with exact numeric `uid`/`gid`, file modes, symlinks, FIFOs, OCI whiteouts (`.wh.<name>` and `.wh..wh..opq`), and streamed `.deb`/`.rpm` package payloads—never unpacking onto macOS's case-insensitive APFS.
- **Streaming ext4 assembly (`src/qemu/assemble.rs`)**: `tmachine` merges the ordered layer stack in memory/streaming fashion (resolving OCI whiteouts, canonicalizing upper-layer usrmerge paths `bin/`/`sbin/`/`lib/`/`lib64/` → `usr/...`, and preserving hardlink `(mode, uid, gid)`), streams the merged tar directly into `mkfs.ext4 -I 256 -d -` (no host unpack, no `fakeroot`), and applies xattrs in a single batched `debugfs -w` pass. On SELinux-enabled distros (Fedora), a pure-Rust `SelinuxLabeler` reads `etc/selinux/targeted/contexts/files/{file_contexts,file_contexts.homedirs,file_contexts.subs_dist,file_contexts.local}` directly from the layer stack and labels newly added or modified upper-layer paths offline so guests boot directly into `Enforcing` mode with zero relabeling and zero AVCs.
- **Cache key (`tmachine layer-key <env>`)**: Local `rootfs.ext4` disks under `~/.cache/tmachine/disks/setup/` are keyed solely by the machine kernel/initrd/rootfs paths, ordered layer store paths, optional inputs disk path, disk size, and assembler version.

### Direct kernel boot and readiness

VMs boot directly via QEMU `-kernel` / `-initrd` / `-append "root=/dev/vda rw ..."` without cloud-init or runtime OVMF firmware (OVMF is used only during `aarch64` base image extraction in `images.nix`).

Dynamic environment fixtures (`docker`, `podman`, `k3s`, `k3s-ipv6`, `keycloak`, `otlp`, `spiffe`, `corporate-proxy`) start as systemd services wired into `/etc/systemd/system/tmachine-ready.target.requires/`. After SSH comes up, `tmachine` waits for `tmachine-ready.target` to become active (surfacing `journalctl` diagnostics immediately if any required unit fails) before running Layer 2 playbooks or handing the session to `openshell-test-runner`.

### Separate read-only inputs disks

Large static container tarballs (K3s airgap images, `agent-sandbox`, `postgres`, `openbao`, `keycloak`, `otlp`) are packaged as standalone read-only ext4 images (`inputsDisks.{k3s,keycloak,otlp}` in `layers.nix`) rather than baked into `rootfs.ext4`. When an environment declares `inputs_disk`, QEMU attaches it read-only as `/dev/vdb`, and `tmachine-inputs.service` mounts it at `/mnt/tmachine-inputs` before dependent services start.

## Directory layout

| Path | Purpose |
|---|---|
| `images.nix` | One-time upstream Ubuntu 24.04 / Fedora 44 Cloud extraction into `{vmlinuz, initrd, rootfs.tar.zst}` |
| `guest-inputs.nix` | Pinned guest artifacts (Docker `.deb`s, Fedora `.rpm`s, `k3s`, `helm`, `cargo-nextest`, container tarballs) |
| `layers.nix` | Nix `.tar.zst` layer definitions (`boot*`, `base*`, `feature*`, `userns*`) and `inputsDisks` |
| `config.nix` | Composes machines, base environments, features, installers, testsuites, and the `tmachine` / `openshell-test-runner` wrappers |
| `features/*.nix` | Per-feature environment descriptors (layers, optional `inputsDisk`, optional Layer 2 `install`, supported bases) |
| `scripts/` | `build-layer.py` (PAX tar layer builder) and `build-cdi-spec.py` (CDI spec/fixture generator) |
| `fixtures/` | Static guest helper scripts and specs (`corporate-proxy.py`, `spiffe-workload-api.py`, `cdi-scenarios.yaml`, `operator-client-cert.sh`) |
| `src/` | Rust `tmachine` crate: `assemble.rs`, QEMU lifecycle, `Session` API, and Layer 2/3 Ansible runner |
| `ansible/` | Layer 2 OpenShell installers (`openshell*.yaml`, `gateway.yaml`, `content-guard.yaml`, `upgrade/*`) and Layer 3 testsuites (`shell.yaml`, `drivers/podman/e2e.yaml`) |

## Adding a feature environment

1. Define the feature's `.tar.zst` layer in `tests/tmachine/layers.nix`:
   - Publish `OPENSHELL_TEST_<SERVICE>_*` variables via `testEnvFile "<name>" { ... }` (writes `/etc/openshell-test/env.d/<name>.env`).
   - Place fixed gateway overrides under `/etc/openshell/gateway-overrides.d/`.
   - For runtime daemons or containers, ship a systemd unit and symlink it into `etc/systemd/system/tmachine-ready.target.requires/` so `tmachine` waits for it after boot.
   - If the feature needs a large static container image, add a read-only ext4 disk under `inputsDisks` and mount it via `tmachine-inputs.service`.
2. Add `tests/tmachine/features/<feature>.nix` specifying `bases`, `layers` (or `layersFor`), and optional `inputsDisk` or Layer 2 `install` (only for hooks built from the commit under test). Run `git add` on new files so Nix flakes can see them.
3. Reference `<base>-<feature>` in `tests/suites/ci-matrix.yaml`.

## Common commands

```shell
# Assemble and cache the local rootfs.ext4 setup disk without booting a VM
nix run .#tmachine -- setup ubuntu-docker-rootful

# Print the deterministic setup disk cache key
nix run .#tmachine -- layer-key ubuntu-docker-rootful

# Boot an environment and open an interactive SSH shell (no OpenShell installed)
nix run .#tmachine -- test fedora-podman-rootless none shell

# Run a testkit suite in a tmachine environment
nix run .#openshell-test-runner -- run \
  --environment ubuntu-docker-rootful --installer deb \
  --family conformance --package smoke
```
