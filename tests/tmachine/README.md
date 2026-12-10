# tmachine

`tmachine` runs OpenShell end-to-end tests inside real Ubuntu 24.04 and Fedora 44 QEMU virtual machines on both `x86_64-linux` (KVM) and `aarch64-darwin` (Apple Silicon HVF). Guests boot real distro kernels with `systemd`, `dpkg`/`rpm`, user namespaces, Landlock, seccomp, IPv6, and Fedora SELinux in `Enforcing` mode.

## Architecture

Each test VM is built in three layers:

1. **Setup layer (Nix file-level layers → local `rootfs.ext4`)** — Everything that depends only on the test environment (distro base, container runtime, `cargo-nextest`, `git`, TLS/CA fixtures, CDI specs, systemd units for K3s/Keycloak/OTLP/SPIFFE/corporate-proxy) is built as small, content-addressed `.tar.zst` archives in Nix and cached in Cachix. Each environment's `rootfs.ext4` is a Nix derivation too (`tmachine-envs.<environment>`), built locally from those layers.
2. **Install layer (Ansible → qcow2 overlay)** — Per-commit OpenShell artifacts (binaries, `.deb`/`.rpm` packages, container images, and commit-built hooks such as `middleware-http-hooks`) are installed onto a qcow2 overlay backed by the setup `rootfs.ext4`.
3. **Session layer (ephemeral qcow2 overlay)** — Every `Session::up` or `tmachine test` creates a disposable qcow2 overlay backed by the install disk (or setup disk when using the `none` installer) so test runs never mutate cached disks.

### File-level layer assembly (`src/qemu/assemble.rs`)

Instead of booting a setup VM and provisioning it with Ansible or cloud-init, `tmachine` materializes each environment's setup disk directly on the host:

- **Distro base extraction (`images.nix`)**: This is the only step that boots a VM during the build. Once per cloud-image bump, a Nix derivation (requiring the `kvm` or `apple-virt` builder feature) boots the upstream Ubuntu 24.04 or Fedora 44 Cloud image once in QEMU and extracts `{vmlinuz, initrd, rootfs.tar.zst}` (preserving full PAX xattrs including `security.selinux` and `security.capability`). The extracted archive is cached in Cachix.
- **Nix upper layers (`layers.nix`, `features/*.nix`, `scripts/build-layer.py`)**: A Python PAX tar builder constructs deterministic `.tar.zst` layers with exact numeric `uid`/`gid`, file modes, symlinks, FIFOs, and streamed `.deb`/`dpkg-deb` or `.rpm`/`bsdtar` payloads (canonicalizing usrmerge paths `bin/`/`sbin/`/`lib/`/`lib64/` → `usr/...`)—never unpacking onto macOS's case-insensitive APFS. Because `mkfs.ext4 -d` replaces the mode and owner of a directory a later layer repeats, a layer only emits directories missing below it: `scripts/list-dirs.py` lists the directories and symlinks of each extracted base `rootfs.tar.zst` and of `bootCommon`, and layers shared by both distros fail to build if they would create a directory that exists in only one base (set `mkLayer`'s `distro` for those). Missing parents are root-owned 0755; declare others, such as `layers.homeDirs` for `home/tmachine/...`, in `spec.dirs`. Each layer also emits an `etc/tmpfiles.d/90-tmachine-<name>.conf` with `z` rules so SELinux-enforcing guests (Fedora) restore real policy labels on all upper-layer paths during `systemd-tmpfiles-setup.service` on boot (a no-op on non-SELinux guests). Package payloads are unpacked without `dpkg`/`rpm` so layers stay independent and shareable across environments: package managers rewrite whole shared files (the package database, `/etc/group`), so a layer built by running one would replace the copies from layers below it and could only be reused on the exact stack it was built on. Docker is the only setup-layer package with maintainer scripts that matter; `baseDocker` follows Docker's documented [binary install](https://docs.docker.com/engine/install/binaries/) and [Linux post-install steps](https://docs.docker.com/engine/install/linux-postinstall/) (a `docker` group via `sysusers.d`, `tmachine` in it, enabled units), using the contents of Docker's pinned `.deb`s. The package databases don't list setup-layer packages, so if a package under test ever depends on one, install that dependency with the environment's `install` hook instead (see below).
- **Why the layer builder is custom**: Standard image tooling doesn't fit this case. Docker and buildah build each layer as a diff by running the step on the real parent root filesystem, which ties the layer to that parent. `dockerTools` and nix2container build layers from Nix store paths, not on top of a foreign distro root. So `build-layer.py` writes the tar itself with Python's `tarfile`, which is rootless and deterministic on Linux and macOS. Package payloads come straight from `dpkg-deb --fsys-tarfile` and `bsdtar @pkg.rpm`. The custom parts (skipping existing directories, the usrmerge rewrite, `tmpfiles.d` relabel rules) follow from streaming into `mkfs.ext4 -d` without root or a real filesystem to extract onto. Not running maintainer scripts is the same trade-off Google's distroless images and Chainguard's apko make.
- **Streaming ext4 assembly (`src/qemu/assemble.rs`)**: The environment's derivation runs `tmachine assemble`, which concatenates the ordered layer stack with `bsdtar --format=pax -cf - @layer0 @layer1 ...` and pipes the stream directly into `mkfs.ext4 -I 256 -d -` (applying last-wins overlays and `security.capability` natively with no host unpack or `fakeroot`), while teeing the stream to collect non-capability `SCHILY.xattr.*` attributes with the `tar` crate (such as `security.selinux` from the distro base) and applying them in a single batched `debugfs -w` pass.
- **Building on demand (`config.nix`, `src/qemu/setup.rs`)**: The tmachine config lists only environment names and install hooks. When `tmachine` (or `openshell-test-runner`) starts an environment, it runs `nix build .#tmachine-envs.<environment>`, so a machine fetches only that environment's base image, layers and inputs disk, and Nix keys the result. The output holds `rootfs.ext4` plus links to the kernel, initrd and inputs disk. The disk is a multi-GB sparse file that is quick to assemble and wouldn't stay sparse in a binary cache, so it is built locally (`allowSubstitutes = false`) and kept out of Cachix (the `setup-nix` action's `pushFilter`).

### Direct kernel boot and readiness

VMs boot directly via QEMU `-kernel` / `-initrd` / `-append "root=/dev/vda rw console=..."` without cloud-init or runtime OVMF firmware (OVMF is used only during `aarch64` base image extraction in `images.nix`).

Dynamic environment fixtures (`docker`, `podman`, `k3s`, `k3s-ipv6`, `keycloak`, `otlp`, `spiffe`, `corporate-proxy`) are wired into `tmachine-ready.target` (`Requires=`/`After=` drop-ins or `tmachine-ready.target.requires/`). After SSH comes up, `tmachine` runs `sudo -n systemctl start tmachine-ready.target` (bounded by `JobTimeoutSec=300`, surfacing `journalctl` diagnostics if any dependency fails) before running Layer 2 playbooks or handing the session to `openshell-test-runner`.

### Separate read-only inputs disks

Large static container tarballs (K3s airgap images + `agent-sandbox`/`postgres`/`openbao`, `keycloak`, `otlp`) are packaged as standalone read-only ext4 images (`inputsDisks.k3s` in `layers.nix`, plus per-feature `inputsDisk` in `features/keycloak.nix` and `features/otlp.nix`) rather than baked into `rootfs.ext4`. When an environment has an inputs disk, QEMU attaches it read-only as `/dev/vdb`, and `tmachine-inputs.service` mounts it at `/mnt/tmachine-inputs` (and bind-mounts `k3s-airgap-images/` to `/var/lib/rancher/k3s/agent/images/` so K3s auto-imports them on startup).

## Directory layout

| Path | Purpose |
|---|---|
| `images.nix` | One-time upstream Ubuntu 24.04 / Fedora 44 Cloud extraction into `{vmlinuz, initrd, rootfs.tar.zst}` |
| `guest-inputs.nix` | Pinned guest artifacts (Docker `.deb`s, Fedora `.rpm`s, `k3s`, `helm`, `cargo-nextest`, container tarballs) |
| `layers.nix` | Layer helpers (`mkLayer`, `mkInputsDisk`, `unit`, `gatewayOverrideFile`, `testEnvFile`), `boot*`/`base*` layers, and `inputsDisks.k3s` |
| `config.nix` | Composes base environments, each environment's `tmachine-envs` disk derivation, features, installers, testsuites, and the `tmachine` / `openshell-test-runner` wrappers |
| `features/*.nix` | Self-contained feature modules (each defines `bases`, `layers = base: [...]`, and optional `inputsDisk` or Layer 2 `install`) |
| `scripts/` | `build-layer.py` (PAX tar layer builder) and `list-dirs.py` (directories below a layer) |
| `fixtures/` | Static guest helper scripts and specs (`corporate-proxy.py`, `spiffe-workload-api.py`, `cdi-scenarios.nix`, `operator-client-cert.sh`) |
| `src/` | Rust `tmachine` crate: `assemble.rs`, QEMU lifecycle, `Session` API, and Layer 2/3 Ansible runner |
| `ansible/` | Layer 2 OpenShell installers (`openshell*.yaml`, `gateway.yaml`, `content-guard.yaml`, `upgrade/*`) and Layer 3 testsuites (`shell.yaml`, `drivers/podman/e2e.yaml`) |

## Adding a feature environment

1. Add `tests/tmachine/features/<feature>.nix` returning `{ bases, layers = base: [ ... ]; }` (plus optional `inputsDisk` or Layer 2 `install` for hooks built from the commit under test):
   - Build the `.tar.zst` layer with `layers.mkLayer` and systemd units with `layers.unit`.
   - Publish `OPENSHELL_TEST_<SERVICE>_*` variables via `layers.testEnvFile "<name>" { ... }` (writes `/etc/openshell-test/env.d/<name>.env`).
   - Place fixed gateway overrides via `layers.gatewayOverrideFile "<name>" ...` (writes `/etc/openshell-test/gateway-overrides.d/<name>.toml`).
   - Wire runtime daemons or readiness checks into `tmachine-ready.target` (`requiredBy = [ "tmachine-ready.target" ]`). Make the unit active only once the fixture is usable: `Type=notify` for the repo's own daemons, a `.socket` unit for sockets, `layers.podmanFixture` (Podman Quadlet) for containers on Podman bases, or an `ExecStart=`/`ExecStartPost=` with `curl --retry` for HTTP endpoints.
   - If the feature needs a large static container image, build a read-only ext4 disk with `layers.mkInputsDisk` and return it as `inputsDisk`.
   - Run `git add` on new files so Nix flakes can see them.
2. Reference `<base>-<feature>` in `tests/suites/ci-matrix.yaml`.

## When a layer isn't enough

Setup layers only add files: `.deb`/`.rpm` payloads are unpacked without running maintainer scripts or triggers, and `dpkg`/`rpm` don't list those packages. If a feature needs something to run, use one of:

1. **Boot-time unit in a layer.** Ship the package or script as a file and run it from a oneshot unit with `requiredBy = [ "tmachine-ready.target" ]`. It runs on every boot (session disks are discarded), so keep it fast and idempotent.
2. **Environment `install` hook.** Return `install = { playbooks = [ ... ]; inputs = { ... }; }` from the feature, as `features/middleware-http-hooks.nix` does. The playbooks run in a booted VM during the install step and can use `apt`, `dnf` or anything else. The result is cached in the install disk, which is rebuilt whenever the artifacts under test change. There is no cached equivalent for setup layers: work that must run in a VM is redone for each new build under test.

Packages installed by these steps are registered with `dpkg`/`rpm`; packages unpacked in layers are not. If an installed package depends on one from a layer, install both in the same step.

## Common commands

```shell
# Build an environment's setup disk without booting a VM (prints its store path)
nix run .#tmachine -- setup ubuntu-docker-rootful

# Boot an environment and open an interactive SSH shell (no OpenShell installed)
nix run .#tmachine -- test fedora-podman-rootless none shell

# Run a testkit suite in a tmachine environment
nix run .#openshell-test-runner -- run \
  --environment ubuntu-docker-rootful --installer deb \
  --family conformance --package smoke
```
