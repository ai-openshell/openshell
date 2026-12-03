# Native Windows support

The [`windows` branch](https://github.com/NVIDIA/OpenShell/tree/windows) is the
development and release branch for native Windows OpenShell. The Windows
implementation stays on that branch. This guide and other shared documentation
can also appear on `main`; their presence there does not move the Windows
implementation or release source to `main`.

Native Windows uses Microsoft MXC ProcessContainer isolation on x64 and ARM64.
It is separate from running Linux OpenShell inside WSL 2. Docker, Podman,
Kubernetes, and MicroVM are not native Windows compute backends.

## Runtime and current limits

The gateway links the MXC compute driver. It starts a trusted
`openshell-supervisor.exe` on the host and an
`openshell-windows-sandbox.exe` boundary inside each ProcessContainer. The pair
uses the authenticated Sandbox Protocol for process operations and forwarding.
The host supervisor applies network policy and endpoint-bound provider credentials
through an authenticated explicit proxy. Workloads must support that proxy.

MXC maps filesystem and UI policy to native controls. This implementation is
under development and is not a production-qualified security boundary:

- Outer-fence guarantees are temporarily asserted for compatibility testing.
  Exclusive supervisor-mediated egress and live access revocation are unverified.
- The loopback exception can expose unrelated host-local services to workloads.
  Treat the gateway host as trusted.
- A foreground `sandbox create -- <command>` without a terminal streams the
  workload's stdout and stderr to the CLI and returns its exit code. An
  interactive terminal (`--tty`) and ConPTY resize are unavailable; use
  `--no-tty` or `--detach`. The attach does not use `ssh.exe`, so a script or CI
  job can capture the CLI's stdout and stderr through pipes. Set
  `OPENSHELL_ATTACH_SSH_EXE=1` to attach through the `ssh` client instead.
  The CLI's standard input goes to the workload, and when it ends (for example
  `openshell sandbox create -- sort < input.txt`) the workload's stdin is closed so
  it can finish reading. Once closed, the workload's stdin stays closed. Only the
  attachment made by the create does this; a later attach to the same sandbox, for
  example after a dropped connection, does not close the workload's stdin when its
  input ends.
  If the CLI exits before it attaches, the supervisor stops waiting for it after 30
  seconds, so an ephemeral (`--no-keep`) sandbox is still removed once its workload
  has finished.
  A foreground create keeps up to 64 MiB of the workload's output for a client that
  attaches late or reads slowly. Each chunk the workload writes also counts a small
  fixed overhead, so a workload that writes a few bytes at a time keeps less text than
  that. If the output is not read before it no longer fits, the CLI prints that output
  was lost and exits with status 74 instead of reporting success.
- Commands that start `ssh` (for example `forward`) run the `ssh` found on `PATH`.
  Windows' inbox OpenSSH client (Win32-OpenSSH 9.5) does not exit after it writes to
  a pipe when it runs from a service or SSH login session (Session 0), so there
  redirect those commands' output to files rather than pipes, or put Git for
  Windows' `ssh` first on `PATH`. The proxy command is quoted for the command line
  the inbox client launches. Git for Windows' `ssh` runs it through bash, where `$`
  and backticks mean something else, so with Git's `ssh` an install directory whose
  path contains `$` or a backtick cannot start it. The entry that `sandbox ssh-config`
  prints has the same limit.
- Gateway exit ends sandbox workloads, and there is no restart recovery. When
  the gateway process ends (a graceful stop with Ctrl-C, a crash, or a kill), the
  sandbox processes it started end with it, workloads included. After the gateway
  restarts on the same database, each sandbox record is still listed but its
  workload is not restarted, and its phase is not updated to show that the
  workload ended (for example `Provisioning` after a graceful stop, `Ready` after
  a hard kill). Delete the record to reuse its name. The Docker, Podman and VM
  drivers stop sandboxes on a graceful gateway stop and recover them on restart;
  MXC does not provide that recovery. See
  [gateway exit and restart](https://github.com/NVIDIA/OpenShell/blob/windows/crates/openshell-driver-mxc/README.md#gateway-exit-and-restart).
- Sandbox upload and download require POSIX file-transfer helpers and are unavailable.

See the Windows branch's [MXC driver documentation](https://github.com/NVIDIA/OpenShell/blob/windows/crates/openshell-driver-mxc/README.md)
for the current capabilities and enforcement limits, and its
[boundary library documentation](https://github.com/NVIDIA/OpenShell/blob/windows/crates/openshell-mxc-boundary/README.md)
for the runtime architecture. Passing build or E2E checks does not establish
the missing security guarantees.

## Get the Windows source

Use a separate checkout so an existing `main` checkout can remain in place:

```powershell
git clone --branch windows https://github.com/NVIDIA/OpenShell.git OpenShell-windows
Set-Location OpenShell-windows
mise trust
```

Base native Windows implementation changes on `windows` and target that branch
for review. Documentation-only changes can also merge into `main`, while
retaining explicit `windows` branch links for Windows code, tasks, and runtime
instructions. The `main` installer and its dev, prerelease, and stable artifacts
are not the native Windows distribution path.

## Build

Use Windows with rustup, mise, Visual Studio C++ Build Tools, a Windows SDK,
and host-compatible LLVM/libclang. Install the MSVC components for each target
you build, including ARM64 tools and Spectre-mitigated libraries for ARM64.
The [Windows build skill](https://github.com/NVIDIA/OpenShell/blob/windows/.agents/skills/build-openshell-mxc-windows/SKILL.md)
lists the full prerequisites and environment overrides.

Run the build matching your target:

```powershell
# x64
mise run --skip-tools windows:build:x64

# ARM64
mise run --skip-tools windows:build:arm64
```

The tasks produce `openshell.exe`, `openshell-gateway.exe`,
`openshell-supervisor.exe`, and `openshell-windows-sandbox.exe` under
`target/<target-triple>/release/`. Keep these binaries from the same build
together. The target triples are `x86_64-pc-windows-msvc` and
`aarch64-pc-windows-msvc`. `CARGO_TARGET_DIR` can override the output root.

Windows tasks embed the CRT in all four executables and Z3 in the gateway by
default. They reuse the pinned Z3 5.1.0 static `/MT` package from
`ghcr.io/nvidia/openshell/z3`, verify its digests, and cache it locally. Downloads
use HTTPS; Docker and a GHCR login are not required. Z3 builds from source only
when its package is unavailable or source is explicitly requested. These
executables do not need `libz3.dll` or the Visual C++ redistributable.
See [Windows build options](CONTRIBUTING.md#windows-full-build) for overrides.

Compile and test hosts do not need a working MXC runtime; running native
sandboxes does. These tasks do not install an MSI, register a Windows service,
or publish a release.

## Prepare and run MXC

Use MXC 1.0.0 and a host that passes the native ProcessContainer capability
probe. Place `wxc-exec.exe` outside `WindowsApps` or an MSIX package directory
and configure its absolute path.

```powershell
& "C:\mxc\wxc-exec.exe" --probe
```

`probes.baseContainerSupportsIngressHostLoopbackAllow` must be `true`.
A Windows version number alone does not establish runtime compatibility.
Configure `compute_driver = "mxc"` and use the matching
[Windows gateway configuration](https://github.com/NVIDIA/OpenShell/blob/windows/docs/how-it-works/gateways/configuration.mdx#configure-mxc)
and [example gateway TOML](https://github.com/NVIDIA/OpenShell/blob/windows/crates/openshell-driver-mxc/examples/mxc-gateway.toml).
Command-based sandbox creation requires administrator opt-in with
`allow_driver_config = true`, and a workload command and working directory. A
foreground create needs `--no-tty`; `--tty` is rejected. Use a sandbox policy to grant the required filesystem and network
access.

## Run additional commands and restart a sandbox

Run a native executable in a Ready ProcessContainer sandbox with
`openshell sandbox exec <name> --no-tty -- <executable> [args...]`. Arguments
are passed to the executable as supplied. For shell builtins, pass the command
text as one argument to `cmd.exe /d /c`, for example:

```shell
openshell sandbox exec my-sandbox --no-tty -- cmd.exe /d /c "dir C:\Windows"
```

The command's standard output and error, and its exit status (including
nonzero and crash-style codes), are returned. A missing or unlaunchable
executable fails with an `openshell: <reason>` message and exit status 1.
If the reader falls behind and the runtime discards unread output, the CLI
reports an output delivery error and returns exit status 74.
`sandbox exec` needs `--no-tty`; `sandbox connect`, `--tty`, and file
upload/download are unavailable on MXC. Exec is supported for ProcessContainer
sandboxes only; `isolation_session` sandboxes do not support it.

Use `openshell sandbox start <name>` to relaunch a stopped sandbox, one whose
main process completed, or one whose main process failed. The new runtime uses
the original sandbox configuration and retains files in the policy-granted host
workspace. Processes started by `sandbox exec` end when the runtime stops.

## Validate

Follow [native Windows validation](https://github.com/NVIDIA/OpenShell/blob/windows/TESTING.md#native-windows-validation)
for native x64 or ARM64 lint, build, unit tests, and real MXC tests. Cross-building
ARM64 on x64 does not run native ARM64 tests. Real MXC tests and E2E require a
capable host; record probe-gated skips separately from passes.

The [Windows CI guidance](https://github.com/NVIDIA/OpenShell/blob/windows/CI.md#windows-validation)
describes opt-in PR checks and branch builds. A successful compilation or an
advisory CI run is not a Windows release qualification result.
