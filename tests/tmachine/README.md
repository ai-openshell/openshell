# tmachine

`tmachine` runs OpenShell end-to-end tests inside real Ubuntu 24.04 and Fedora 44 QEMU virtual machines on both `x86_64-linux` (KVM) and `aarch64-darwin` (Apple Silicon HVF). Guests boot real distro kernels with `systemd`, `dpkg`/`rpm`, user namespaces, Landlock, seccomp, IPv6, and Fedora SELinux in `Enforcing` mode.

## How it works

A test VM is a stack of three qcow2 disks, each an overlay on the one below and cached at a different level:

| Disk | What's on it | Built by | Cached where |
|---|---|---|---|
| **Setup** | Distro, container runtime, test fixtures | Nix, without a VM | Pieces in Cachix; the assembled disk in the local Nix store |
| **Install** | OpenShell from the commit under test (binaries, or the Helm chart on k3s) | Ansible in a booted VM | `~/.cache/tmachine/disks/install/` |
| **Session** | Whatever the tests write | The test run | Nowhere: discarded after each run |

### 1. The pieces: Nix-built and shared through Cachix

- **Distro bases (`images.nix`).** A Nix build boots the official Ubuntu 24.04 and Fedora 44 cloud images once in QEMU and saves the kernel, an initrd (regenerated with `dracut` on Fedora) and the root filesystem as `rootfs.tar.zst`, keeping SELinux labels and file capabilities. This is the only VM boot in the build; it reruns only when a pinned cloud image changes.
- **Pinned inputs (`guest-inputs.nix`).** Docker `.deb`s, Fedora RPMs, k3s, Helm, `cargo-nextest` and container images, each pinned by hash.
- **Layers (`layers.nix`, `features/*.nix`).** Small `.tar.zst` archives written by `scripts/build-layer.py`: boot layers (`bootCommon`, `bootUbuntu`, `bootFedora`), one per container runtime (Docker, k3s, rootful or rootless Podman), and one per feature (CDI, Keycloak, OTLP, SPIFFE, corporate proxy, ...). Package contents are unpacked without running `dpkg`/`rpm`; where a package's scripts matter (only Docker's), the layer ships their result as files. Every layer adds a `tmpfiles.d` rule so Fedora relabels its files for SELinux at boot, and each runtime layer writes `/etc/ansible/facts.d/tmachine.fact` naming the container runtime and its socket for the installers.
- **Inputs disks.** Large container images (k3s airgap images, Keycloak, OTLP) ship on small read-only ext4 disks rather than in the root filesystem. QEMU attaches one as `/dev/vdb`, and `tmachine-inputs.service` mounts it at `/mnt/tmachine-inputs` (bind-mounting `k3s-airgap-images/` where k3s imports images at startup).

### 2. One environment, one Nix derivation

An environment is a base plus a list of layers, such as `fedora-podman-rootless-keycloak`. `config.nix` makes each one a derivation, `tmachine-envs.<name>`, which:

1. assembles the disk with standard tools (`assemble.nix`): `bsdtar` joins the base and layers in order, `mkfs.ext4 -d -` writes them into a sparse 16 GB ext4 image, `scripts/collect-xattrs.py` reads the same stream for the extended attributes `mkfs.ext4` drops, and one `debugfs` pass applies them;
2. converts the image to a zstd-compressed `rootfs.qcow2`, which holds only the used blocks (0.4-0.8 GB); VMs only read it, writing to an overlay;
3. links in the kernel, initrd and inputs disk.

The derivation doesn't depend on tmachine itself, so editing tmachine doesn't rebuild disks or invalidate install disks. Building it fetches only that environment's base, layers and inputs disk. The disk itself is quick to assemble (10-30 seconds), so it is built locally (`allowSubstitutes = false`) and never pushed to Cachix (the `setup-nix` action's `pushFilter`): the shared Cachix plan has room for the pieces, not for a finished disk per environment.

### 3. Running an environment

`nix run .#tmachine -- test <environment> <installer> <testsuite>`:

1. **Setup.** tmachine runs `nix build <repository root>#tmachine-envs.<environment>` (a no-op once built). It builds the current checkout's flake, not the one the tmachine binary came from, just as it finds the Ansible config in the checkout.
2. **Install** (skipped with the `none` installer). Create a qcow2 overlay of the setup disk; boot QEMU straight into the extracted kernel (HVF on macOS, KVM on Linux; no firmware or cloud-init); wait for SSH and `tmachine-ready.target`; run the installer's Ansible, which installs the OpenShell binaries (the gateway role reads the runtime fact) or deploys the Helm chart on k3s; power off. The result is cached, keyed by the environment's store path plus the playbooks and their inputs.
3. **Session.** Boot a throwaway overlay of the install disk, wait for `tmachine-ready.target`, then run the testsuite or open a shell.

`openshell-test-runner run` does the same through the `Session` API, then copies in a test bundle and runs it.

### 4. Readiness inside the guest

After SSH comes up, tmachine runs `sudo systemctl start tmachine-ready.target` (bounded by `JobTimeoutSec=300`). The target is active only once every fixture the environment needs is usable; if it fails, tmachine prints the failed units and their journals.

| Fixture | How it reports ready |
|---|---|
| Docker, rootful Podman | Ordered after `docker.service` / `podman.socket` |
| Rootless Podman | After `user@1000.service`, whose user manager starts `podman.socket` first |
| Corporate proxy, SPIFFE | The daemons notify systemd themselves (`Type=notify`) |
| Keycloak, OTLP on Podman | Podman Quadlet `.image` + `.container` units, with `curl --retry` in `ExecStartPost` |
| Keycloak on Docker | A oneshot service: load, run, `curl --retry` |
| CDI | An echo-socket service running as `container_t`; the device node comes from `tmpfiles.d`, then gets the `null_device_t` label |
| k3s | A unit that waits for the node to report Ready |

### 5. CI

A `Build tmachine` job compiles `tmachine` and `openshell-test-runner-prebuilt` (the runner without the Rust toolchains) once and pushes them to Cachix. Each matrix job then runs `nix build .#openshell-test-runner-prebuilt`, `nix build .#tmachine-envs.<environment>` (only that environment's pieces, plus a local assembly) and `openshell-test-runner run --bundle ...`. `setup-nix` pushes everything a job builds to Cachix except the `tmachine-env-` disks. tmachine uses nixpkgs' headless `qemu_test`, about half the download of the default QEMU.

## Design notes

- **Why layers skip `dpkg`/`rpm`.** Package managers rewrite whole shared files (the package database, `/etc/group`), so a layer built by running one would replace the copies from the layers below it and could only be reused on the exact stack it was built on. Docker is the only setup-layer package with maintainer scripts that matter; `baseDocker` follows Docker's documented [binary install](https://docs.docker.com/engine/install/binaries/) and [Linux post-install steps](https://docs.docker.com/engine/install/linux-postinstall/) (a `docker` group via `sysusers.d`, `tmachine` in it, enabled units), using the contents of Docker's pinned `.deb`s. The package databases don't list setup-layer packages, so if a package under test ever depends on one, install that dependency with the environment's `install` hook instead (see [When a layer isn't enough](#when-a-layer-isnt-enough)).
- **Why the layer builder is custom.** Docker and buildah build each layer as a diff by running the step on the real parent root filesystem, which ties the layer to that parent. `dockerTools` and nix2container build layers from Nix store paths, not on top of a foreign distro root. So `build-layer.py` writes each tar with Python's `tarfile`, which is rootless and deterministic on Linux and macOS, and never unpacks onto macOS's case-insensitive filesystem. Package payloads come straight from `dpkg-deb --fsys-tarfile` and `bsdtar @pkg.rpm`. Not running maintainer scripts is the same trade-off Google's distroless images and Chainguard's apko make.
- **Directories below a layer.** `mkfs.ext4 -d` resets the mode and owner of a directory a later layer repeats (Fedora's `usr/bin` is 0555), so a layer emits only directories missing below it. `scripts/list-dirs.py` lists the directories and symlinks of each extracted base and of `bootCommon`; a layer shared by both distros fails to build if it would create a directory that exists in only one base (set `mkLayer`'s `distro` for those). Missing parents are root-owned 0755; declare others, such as `layers.homeDirs` for `home/tmachine/...`, in `spec.dirs`. Layers also rewrite usrmerge paths (`bin/`, `sbin/`, `lib/`, `lib64/` to `usr/...`), since the stream can't follow the base's symlinks.
- **SELinux labels and other xattrs.** `mkfs.ext4 -d` applies `security.capability` but drops other extended attributes, so `scripts/collect-xattrs.py` collects them from the tar stream (later layers win: a repeated directory merges its attributes, any other entry replaces them) and `debugfs` applies them. That covers `security.selinux` and binary values such as POSIX ACLs, which e2fsprogs stores in ext4's on-disk format. The flake check `checks.<system>.tmachine-assemble` assembles a small two-layer stack and verifies contents, owners and attributes. Upper-layer files get labels at boot from each layer's `etc/tmpfiles.d/90-tmachine-<name>.conf` (`z` rules), except paths a layer labels itself, such as `container_file_t` fixture files (`layers.containerFile`).

## Directory layout

| Path | Purpose |
|---|---|
| `images.nix` | One-time upstream Ubuntu 24.04 / Fedora 44 Cloud extraction into `{vmlinuz, initrd, rootfs.tar.zst}` |
| `guest-inputs.nix` | Pinned guest artifacts (Docker `.deb`s, Fedora `.rpm`s, `k3s`, `helm`, `cargo-nextest`, container tarballs) |
| `layers.nix` | Layer helpers (`mkLayer`, `mkInputsDisk`, `unit`, `gatewayOverrideFile`, `testEnvFile`, `homeDirs`, `podmanFixture`, `containerFile`), `boot*`/`base*` layers, and `inputsDisks.k3s` |
| `config.nix` | Composes base environments, each environment's `tmachine-envs` disk derivation, features, installers, testsuites, and the `tmachine` / `openshell-test-runner` wrappers |
| `features/*.nix` | Self-contained feature modules (each defines `bases`, `layers = base: [...]`, and optional `inputsDisk` or Layer 2 `install`) |
| `assemble.nix` | Assembles an environment's layers into its qcow2 setup disk (`mkDisk`), and the `tmachine-assemble` check |
| `scripts/` | `build-layer.py` (PAX tar layer builder), `list-dirs.py` (directories below a layer), `collect-xattrs.py` (xattrs for `debugfs`), `assemble-test-layers.py` (the check's layers) |
| `fixtures/` | Static guest helper scripts and specs (`corporate-proxy.py`, `spiffe-workload-api.py`, `cdi-scenarios.nix`, `operator-client-cert.sh`) |
| `src/` | Rust `tmachine` crate: QEMU lifecycle, `Session` API, and Layer 2/3 Ansible runner |
| `ansible/` | Layer 2 OpenShell installers (`openshell*.yaml`, `gateway.yaml`, `k3s-*.yaml`, `content-guard.yaml`) and the Layer 3 `shell.yaml` testsuite |

## Adding a feature environment

1. Add `tests/tmachine/features/<feature>.nix` returning `{ bases, layers = base: [ ... ]; }` (plus optional `inputsDisk` or Layer 2 `install` for hooks built from the commit under test):
   - Build the `.tar.zst` layer with `layers.mkLayer` and systemd units with `layers.unit`.
   - Publish `OPENSHELL_TEST_<SERVICE>_*` variables via `layers.testEnvFile "<name>" { ... }` (writes `/etc/openshell-test/env.d/<name>.env`).
   - Place fixed gateway overrides via `layers.gatewayOverrideFile "<name>" ...` (writes `/etc/openshell-test/gateway-overrides.d/<name>.toml`).
   - Wire runtime daemons or readiness checks into `tmachine-ready.target` (`requiredBy = [ "tmachine-ready.target" ]`). Make the unit active only once the fixture is usable: `Type=notify` for the repo's own daemons, `layers.podmanFixture` (Podman Quadlet) for containers on Podman bases, or an `ExecStart=`/`ExecStartPost=` with `curl --retry` for HTTP endpoints.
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

# Run a second VM at the same time on another SSH port (default 2222)
TMACHINE_SSH_PORT=2223 nix run .#tmachine -- test ubuntu-k3s none shell

# Run a testkit suite in a tmachine environment
nix run .#openshell-test-runner -- run \
  --environment ubuntu-k3s --installer k3s \
  --family conformance --package smoke
```
