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

- **Distro bases (`images.nix`).** A Nix build boots the official Ubuntu 24.04 and Fedora 44 cloud images once in QEMU and saves the kernel, an initrd (regenerated with `dracut` on Fedora) and the root filesystem as `rootfs.tar.zst`, unchanged, keeping SELinux labels, file capabilities and an accurate package database. It reruns only when a pinned cloud image changes.
- **Pinned inputs.** Everything is pinned by hash. `guest-inputs.nix` holds what core's boot and k3s layers use (`cargo-nextest`, k3s and its images, Helm, the Agent Sandbox, OpenBao and SPIRE fixtures); the Docker debs and Fedora RPMs are in `packages.nix`, and each feature's images are in its own file.
- **File layers (`layers.nix`, `features/*.nix`).** Small `.tar.zst` archives of files written by `scripts/build-layer.py`: boot layers (`bootCommon`, `bootUbuntu`), one per container runtime's configuration (Docker, k3s, rootful or rootless Podman), and one per feature (CDI, Keycloak, OTLP, SPIFFE, corporate proxy, ...). Every file layer adds a `tmpfiles.d` rule so Fedora relabels its files for SELinux at boot, and each runtime layer writes `/etc/ansible/facts.d/tmachine.fact` naming the container runtime and its socket for the installers.
- **Package-manager layers (`mkPackageLayer` in `packages.nix`).** Pinned packages installed by the distro's own package manager, so their scripts run and the package database lists them: `ubuntuDocker` (Docker's debs) and `fedora` (`git-core`, which the tests run, and the SPIFFE feature's Python libraries). A Nix build (`run-in-vm.nix`, shared with base extraction) boots the base and boot layers in QEMU; a oneshot unit (`scripts/package-layer.sh`) chroots into an overlay of the root, runs `dpkg -i` or `rpm -U` offline (with `policy-rc.d` on Ubuntu, so services don't start), and saves the overlay's upper directory, the files the install wrote, as the layer. Package databases don't stack, so an environment has at most one, directly after its boot layers. The build fails if the install deletes a file from below, which layers can't express. It reruns only when the base or the packages change.
- **Inputs disks.** Large container images (k3s airgap images, Keycloak, OTLP) ship on small read-only ext4 disks rather than in the root filesystem. QEMU attaches one as `/dev/vdb`, and `tmachine-inputs.service` mounts it at `/mnt/tmachine-inputs` (bind-mounting `k3s-airgap-images/` where k3s imports images at startup).

### 2. One environment, one Nix derivation

An environment is a base plus a list of layers, such as `fedora-podman-rootless-keycloak`. The plain `ubuntu` and `fedora` environments are the stock distro and the boot layers only, with no runtime or other packages, for testing that installing OpenShell's packages pulls in their dependencies (the stock Fedora image ships Podman). `config.nix` makes each one a derivation, `tmachine-envs.<name>`, which:

1. assembles the disk with standard tools (`assemble.nix`): `bsdtar` joins the base and layers in order, `mkfs.ext4 -d -` writes them into a sparse 16 GB ext4 image, `scripts/collect-xattrs.py` reads the same stream for the extended attributes `mkfs.ext4` drops, and one `debugfs` pass applies them;
2. converts the image to a zstd-compressed `rootfs.qcow2`, which holds only the used blocks (0.4-0.8 GB); VMs only read it, writing to an overlay;
3. links in the kernel, initrd and inputs disk.

The derivation doesn't depend on tmachine itself, so editing tmachine doesn't rebuild disks or invalidate install disks. Building it fetches only that environment's base, layers and inputs disk. The disk itself is quick to assemble (10-30 seconds), so it is built locally (`allowSubstitutes = false`) and never pushed to Cachix (the `setup-nix` action's `pushFilter`): the shared Cachix plan has room for the pieces, not for a finished disk per environment.

### 3. Running an environment

`nix run .#tmachine -- test <environment> <installer> <testsuite>`:

1. **Setup.** tmachine boots the directory given as `--environment-dir`, or else runs the program named by `TMACHINE_RESOLVE_ENVIRONMENT` with the environment's name and uses the directory it prints; the binary makes no git or Nix calls. The `nix run .#tmachine` and `.#openshell-test-runner` wrappers set it to a script that runs `nix build <repository root>#tmachine-envs.<environment>` (a no-op once built). `nix run .#tmachine -- setup <environment>` prints the directory.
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
| SELinux (Fedora) | `tmachine-selinux-check.service` (`bootFedora`) fails unless SELinux is `Enforcing` with no AVC denials since boot |

### 5. CI

A `Build tmachine` job compiles `tmachine` and `openshell-test-runner-prebuilt` (the runner without the Rust toolchains) once and pushes them to Cachix. Each matrix job then runs `nix build .#openshell-test-runner-prebuilt`, `nix build .#tmachine-envs.<environment>` (only that environment's pieces, plus a local assembly) and `openshell-test-runner run --bundle ...`. `setup-nix` pushes everything a job builds to Cachix except the `tmachine-env-` disks and the package-manager layers' builder disks. Boot smoke rows (`tmachine-boot-smoke` in `branch-e2e.yml`) boot each base the k3s rows don't use (`ubuntu`, `fedora`, `ubuntu-docker-rootful`, `fedora-podman-rootful`, `fedora-podman-rootless`) with installer `none` and the `boot` testsuite, which checks readiness and, on Fedora, SELinux again. Building them pushes their distro bases and package-manager layers to Cachix for `ai-openshell/desktop`, which reads the cache without a token. Nothing waits on them. tmachine uses nixpkgs' headless `qemu_test`, about half the download of the default QEMU.

## Design notes

- **Packages go in package-manager layers, everything else in file layers.** Distro packages are always installed by `dpkg`/`rpm`, never unpacked into a file layer, so their scripts run and the package database is accurate. Package managers rewrite whole shared files (the package database, `/etc/group`), so a package-manager layer is valid only on the exact base and boot layers it was built on, and an environment can have only one; a feature that needs a package adds it to its distro's package-manager layer. File layers must not replace those shared files.
- **Two ways to build a layer.** File layers don't depend on what's below them beyond the directory lists, so `build-layer.py` writes each tar with Python's `tarfile`: rootless, deterministic, the same on Linux and macOS, never unpacking onto macOS's case-insensitive filesystem. `dockerTools` and nix2container only package Nix store paths, not files on top of a foreign distro root. Package-manager layers need the real tools and the real parent root, so they are built the way Docker and buildah build a layer: run the step in an overlay on the parent and keep the upper directory, here in a VM inside the Nix build.
- **Directories below a layer.** `mkfs.ext4 -d` resets the mode and owner of a directory a later layer repeats (Fedora's `usr/bin` is 0555), so a layer emits only directories missing below it. `scripts/list-dirs.py` lists the directories and symlinks of each extracted base and of `bootCommon`; a layer shared by both distros fails to build if it would create a directory that exists in only one base (set `mkLayer`'s `distro` for those). Missing parents are root-owned 0755; declare others, such as `layers.homeDirs` for `home/tmachine/...`, in `spec.dirs`. Layers also rewrite usrmerge paths (`bin/`, `sbin/`, `lib/`, `lib64/` to `usr/...`), since the stream can't follow the base's symlinks.
- **SELinux labels and other xattrs.** `mkfs.ext4 -d` applies `security.capability` but drops other extended attributes, so `scripts/collect-xattrs.py` collects them from the tar stream (later layers win: a repeated directory merges its attributes, any other entry replaces them) and `debugfs` applies them. That covers `security.selinux` and binary values such as POSIX ACLs, which e2fsprogs stores in ext4's on-disk format. The flake check `checks.<system>.tmachine-assemble` assembles a small two-layer stack and verifies contents, owners and attributes. Upper-layer files get labels at boot from each layer's `etc/tmpfiles.d/90-tmachine-<name>.conf` (`z` rules), except paths a layer labels itself, such as `container_file_t` fixture files (`layers.containerFile`).

## Directory layout

| Path | Purpose |
|---|---|
| `images.nix` | One-time upstream Ubuntu 24.04 / Fedora 44 Cloud extraction into `{vmlinuz, initrd, rootfs.tar.zst}` |
| `guest-inputs.nix` | Pinned guest artifacts for core's boot and k3s layers (`cargo-nextest`, `k3s`, `helm`, fixture charts and container images) |
| `packages.nix` | `mkPackageLayer`, and the Docker and Fedora package-manager layers with their pinned packages |
| `run-in-vm.nix` | Runs a VM inside a Nix build and collects its output (base extraction, package-manager layers) |
| `layers.nix` | File-layer helpers (`mkLayer`, `mkInputsDisk`, `unit`, `gatewayOverrideFile`, `testEnvFile`, `homeDirs`, `podmanFixture`, `containerFile`), `boot*`/`base*` layers, and `inputsDisks.k3s` |
| `config.nix` | Composes base environments, each environment's `tmachine-envs` disk derivation, features, installers, testsuites, and the `tmachine` / `openshell-test-runner` wrappers |
| `features/*.nix` | Self-contained feature modules (each defines `bases`, `layers = base: [...]`, and optional `inputsDisk` or Layer 2 `install`), built only with `tmachineLib` and carrying their own pinned images |
| `assemble.nix` | Assembles an environment's layers into its qcow2 setup disk (`mkDisk`), and the `tmachine-assemble` check |
| `scripts/` | `build-layer.py` (PAX tar layer builder), `list-dirs.py` (directories below a layer), `collect-xattrs.py` (xattrs for `debugfs`), `assemble-test-layers.py` (the check's layers), `package-layer.sh` and `check-no-deletions.py` (package-manager layers) |
| `fixtures/` | Static guest helper scripts and specs (`corporate-proxy.py`, `spiffe-workload-api.py`, `cdi-scenarios.nix`, `operator-client-cert.sh`) |
| `src/` | Rust `tmachine` crate: QEMU lifecycle, `Session` API, and Layer 2/3 Ansible runner |
| `ansible/` | Layer 2 OpenShell installers (`openshell*.yaml`, `gateway.yaml`, `k3s-*.yaml`, `content-guard.yaml`) and the Layer 3 `shell.yaml` testsuite |

## Adding a feature environment

1. Add `tests/tmachine/features/<feature>.nix`, a function of `{ pkgs, tmachineLib, dockerBases, podmanBases, ... }` returning `{ bases, layers = base: [ ... ]; }` (plus optional `inputsDisk` or Layer 2 `install` for hooks built from the commit under test):
   - Build the `.tar.zst` layer with `tmachineLib.mkLayer` and systemd units with `tmachineLib.unit`.
   - Publish `OPENSHELL_TEST_<SERVICE>_*` variables via `tmachineLib.testEnvFile "<name>" { ... }` (writes `/etc/openshell-test/env.d/<name>.env`).
   - Place fixed gateway overrides via `tmachineLib.gatewayOverrideFile "<name>" ...` (writes `/etc/openshell-test/gateway-overrides.d/<name>.toml`).
   - Wire runtime daemons or readiness checks into `tmachine-ready.target` (`requiredBy = [ "tmachine-ready.target" ]`). Make the unit active only once the fixture is usable: `Type=notify` for the repo's own daemons, `tmachineLib.podmanFixture` (Podman Quadlet) for containers on Podman bases, or an `ExecStart=`/`ExecStartPost=` with `curl --retry` for HTTP endpoints.
   - If the feature needs a large static container image, pin it in the feature file with `tmachineLib.image { name; tag; digest; hash.{aarch64,x86_64}; }`, put it on a read-only ext4 disk with `tmachineLib.mkInputsDisk`, and return that as `inputsDisk`.
   - Use only `tmachineLib` (`mkLayer`, `unit`, `homeDirs`, `testEnvFile`, `gatewayOverrideFile`, `podmanFixture`, `containerFile`, `mkInputsDisk`, `mkPackageLayer`, `image`), so the file can later move to another repository as is.
   - Run `git add` on new files so Nix flakes can see them.
2. Reference `<base>-<feature>` in `tests/suites/ci-matrix.yaml`.

## When a layer isn't enough

Distro packages belong in the distro's package-manager layer (`packages.nix`): add the pinned package and the dependencies the base lacks there. If a feature needs something else to run, use one of:

1. **Boot-time unit in a layer.** Ship the package or script as a file and run it from a oneshot unit with `requiredBy = [ "tmachine-ready.target" ]`. It runs on every boot (session disks are discarded), so keep it fast and idempotent.
2. **Environment `install` hook.** Return `install = { playbooks = [ ... ]; inputs = { ... }; }` from the feature, as `features/middleware-http-hooks.nix` does. The playbooks run in a booted VM during the install step and can use `apt`, `dnf` or anything else. The result is cached in the install disk, which is rebuilt whenever the artifacts under test change. There is no cached equivalent for setup layers: work that must run in a VM is redone for each new build under test.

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
