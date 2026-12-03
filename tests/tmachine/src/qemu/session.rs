// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A running machine that callers act on over SSH.

use std::future::Future;
use std::path::Path;
use std::process::{ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use tempfile::{TempDir, tempdir};
use tokio::process::Command;

use crate::ansible::Target;
use crate::config::{Environment, Installer, Machine, MachineKind};

use super::host;
use super::img::QemuImage;
use super::install::install;
use super::vm::{QemuVm, ssh_port};

// The port is the QEMU forward in `vm.rs`; `ansible.rs` passes the same port
// to Ansible.
const SSH_HOST: &str = "127.0.0.1";
const SSH_USER: &str = "tmachine";
const SSH_PASSWORD: &str = "tmachine";
// Password authentication only: keys from the caller's agent or ~/.ssh would
// otherwise use up the guest's authentication attempts first. The keep-alive
// options make SSH give up on a guest that stopped answering, after about a
// minute, instead of waiting forever.
const SSH_OPTIONS: &[&str] = &[
    "-o",
    "StrictHostKeyChecking=no",
    "-o",
    "UserKnownHostsFile=/dev/null",
    "-o",
    "LogLevel=ERROR",
    "-o",
    "ConnectTimeout=5",
    "-o",
    "ServerAliveInterval=15",
    "-o",
    "ServerAliveCountMax=4",
    "-o",
    "PreferredAuthentications=password",
    "-o",
    "PubkeyAuthentication=no",
    "-o",
    "IdentityAgent=none",
];
const SSH_READY_TIMEOUT: Duration = Duration::from_secs(300);
const SSH_READY_INTERVAL: Duration = Duration::from_secs(2);
/// How long one probe for SSH readiness may take.
const SSH_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest [`Session::exec`] and the file copies wait for a command.
/// Use [`Session::exec_timeout`] for commands that run longer, such as a
/// whole test suite.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// A machine callers act on: a VM booted from a throwaway overlay of the
/// installed disk, or the host.
///
/// The VM stops when the session is dropped, so a caller that fails or
/// panics cannot leak it. Call [`Session::down`] to stop it and wait until
/// QEMU has exited. On the host nothing stops, and nothing is undone.
pub struct Session {
    backend: Backend,
}

enum Backend {
    Vm {
        // Declared before `_dir` so the VM stops before its disk is removed.
        vm: QemuVm,
        _image: QemuImage,
        _dir: TempDir,
    },
    /// Commands run here, as `user`, with no SSH.
    Host { user: String },
}

impl Session {
    /// Set up and install the environment (reusing cached disks), boot a VM
    /// from a throwaway overlay, and wait until it accepts SSH.
    ///
    /// For a `host` machine, run the setup and install playbooks on this
    /// machine instead. That changes it for good and needs
    /// `TMACHINE_ALLOW_HOST=1`, unless there are no playbooks to run.
    pub async fn up(
        machine: &Machine,
        environment: &Environment,
        installer: &Installer,
    ) -> Result<Self> {
        if machine.kind == MachineKind::Host {
            let user = host::provision(environment, installer).await?;
            return Ok(Self {
                backend: Backend::Host { user },
            });
        }
        let install_disk = install(machine, environment, installer).await?;
        let dir = tempdir().context("create session directory")?;
        let image = QemuImage::create(&install_disk, dir.path().join("session.qcow2")).await;
        let vm = QemuVm::start(&image).await?;
        let mut session = Self {
            backend: Backend::Vm {
                vm,
                _image: image,
                _dir: dir,
            },
        };
        session.wait_for_ssh().await?;
        Ok(session)
    }

    /// Whether this is the host rather than a VM.
    pub const fn is_host(&self) -> bool {
        matches!(self.backend, Backend::Host { .. })
    }

    /// Where playbooks for this machine run.
    pub fn target(&self) -> Target {
        match &self.backend {
            Backend::Vm { .. } => Target::Vm,
            Backend::Host { user } => Target::Host { user: user.clone() },
        }
    }

    async fn wait_for_ssh(&mut self) -> Result<()> {
        let started = Instant::now();
        loop {
            if let Backend::Vm { vm, .. } = &mut self.backend
                && let Some(status) = vm.try_wait()
            {
                bail!(
                    "QEMU exited with {status} before SSH was ready; is another tmachine VM using port {}?",
                    ssh_port()
                );
            }
            match self.exec_timeout(&["true"], SSH_PROBE_TIMEOUT).await {
                Ok(output) if output.status.success() => return Ok(()),
                Ok(_) | Err(_) if started.elapsed() < SSH_READY_TIMEOUT => {
                    tokio::time::sleep(SSH_READY_INTERVAL).await;
                }
                Ok(output) => bail!(
                    "SSH was not ready after {SSH_READY_TIMEOUT:?}: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
                Err(error) => {
                    return Err(
                        error.context(format!("SSH was not ready after {SSH_READY_TIMEOUT:?}"))
                    );
                }
            }
        }
    }

    /// Run a command in the machine as the `tmachine` user (on the host, as
    /// the user running tmachine) and capture its output, giving up after [`DEFAULT_TIMEOUT`]. A non-zero exit is
    /// returned in the output, not as an error.
    pub async fn exec(&self, argv: &[&str]) -> Result<Output> {
        self.exec_timeout(argv, DEFAULT_TIMEOUT).await
    }

    /// Like [`Session::exec`], with an explicit timeout. On timeout the local
    /// `sshpass` process is killed and the result is an error. The remote
    /// command is not guaranteed to stop with it (there is no TTY to hang up),
    /// so treat the machine as unusable after a timeout and shut it down.
    pub async fn exec_timeout(&self, argv: &[&str], timeout: Duration) -> Result<Output> {
        ensure!(!argv.is_empty(), "exec needs a command");
        if self.is_host() {
            let mut command = Command::new(argv[0]);
            command
                .args(&argv[1..])
                .stdin(Stdio::null())
                .kill_on_drop(true);
            return output_within(command, timeout)
                .await
                .with_context(|| format!("run {argv:?} on the host"));
        }
        let remote = argv
            .iter()
            .map(|arg| shell_quote(arg))
            .collect::<Vec<_>>()
            .join(" ");
        let mut command = ssh_command("ssh", &["-p", &ssh_port().to_string()]);
        command
            .arg(format!("{SSH_USER}@{SSH_HOST}"))
            .arg("--")
            .arg(remote)
            .stdin(Stdio::null());
        output_within(command, timeout)
            .await
            .with_context(|| format!("run {argv:?} in tmachine VM"))
    }

    /// Copy a local file or directory into the machine.
    pub async fn copy_in(&self, src: &Path, dst: &str) -> Result<()> {
        if self.is_host() {
            return copy_local(&src.to_string_lossy(), dst).await;
        }
        let remote = format!("{SSH_USER}@{SSH_HOST}:{dst}");
        scp(src.as_os_str().to_string_lossy().as_ref(), &remote)
            .await
            .with_context(|| format!("copy {} to {dst} in tmachine VM", src.display()))
    }

    /// Copy a file or directory out of the machine.
    pub async fn copy_out(&self, src: &str, dst: &Path) -> Result<()> {
        if self.is_host() {
            return copy_local(src, &dst.to_string_lossy()).await;
        }
        let remote = format!("{SSH_USER}@{SSH_HOST}:{src}");
        scp(&remote, dst.as_os_str().to_string_lossy().as_ref())
            .await
            .with_context(|| format!("copy {src} from tmachine VM to {}", dst.display()))
    }

    /// Open an interactive SSH shell in the machine.
    pub async fn shell(&self) -> Result<ExitStatus> {
        if self.is_host() {
            let shell = std::env::var("SHELL").unwrap_or_else(|_| "sh".to_string());
            return Command::new(shell)
                .status()
                .await
                .context("open a shell on the host");
        }
        ssh_command("ssh", &["-tt", "-p", &ssh_port().to_string()])
            .arg(format!("{SSH_USER}@{SSH_HOST}"))
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .await
            .context("open SSH shell in tmachine VM")
    }

    /// Stop the machine and wait for QEMU to exit. On the host this does
    /// nothing: what the playbooks installed stays.
    ///
    /// QEMU is killed rather than the guest powered off: the overlay is
    /// thrown away, so a clean shutdown would only cost time. Copy out
    /// anything the guest holds first. This never panics and never fails.
    pub async fn down(self) {
        if let Backend::Vm { mut vm, .. } = self.backend {
            vm.kill().await;
        }
    }
}

fn ssh_command(program: &str, args: &[&str]) -> Command {
    let mut command = Command::new("sshpass");
    command
        .env("SSHPASS", SSH_PASSWORD)
        .arg("-e")
        .arg(program)
        .args(args)
        .args(SSH_OPTIONS);
    // Dropping the future that waits for the process, as a timeout does, stops it.
    command.kill_on_drop(true);
    command
}

/// Run a command to completion and capture its output, or give up after
/// `timeout` and kill it.
async fn output_within(mut command: Command, timeout: Duration) -> Result<Output> {
    bounded(timeout, command.output()).await?.context("run")
}

/// Wait for `work`, or fail after `timeout`.
async fn bounded<T>(timeout: Duration, work: impl Future<Output = T>) -> Result<T> {
    match tokio::time::timeout(timeout, work).await {
        Ok(value) => Ok(value),
        Err(_) => bail!("timed out after {timeout:?}"),
    }
}

/// Copy a file or directory on the host, like `scp -r` does.
async fn copy_local(src: &str, dst: &str) -> Result<()> {
    let mut command = Command::new("cp");
    command.args(["-R", "--", src, dst]).stdin(Stdio::null());
    let output = output_within(command, DEFAULT_TIMEOUT)
        .await
        .context("run cp")?;
    ensure!(
        output.status.success(),
        "copy {src} to {dst}: cp exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

async fn scp(src: &str, dst: &str) -> Result<()> {
    let mut command = ssh_command("scp", &["-r", "-P", &ssh_port().to_string()]);
    command.arg(src).arg(dst).stdin(Stdio::null());
    let output = output_within(command, DEFAULT_TIMEOUT)
        .await
        .context("run scp")?;
    ensure!(
        output.status.success(),
        "scp exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// Quote an argument for the remote POSIX shell that SSH runs commands in.
fn shell_quote(arg: &str) -> String {
    let safe = !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:@,+%".contains(&b));
    if safe {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_plain_arguments_unquoted() {
        assert_eq!(shell_quote("cargo-nextest"), "cargo-nextest");
        assert_eq!(shell_quote("/var/lib/x.tar.zst"), "/var/lib/x.tar.zst");
        assert_eq!(shell_quote("KEY=value"), "KEY=value");
    }

    #[test]
    fn quotes_shell_metacharacters() {
        assert_eq!(
            shell_quote("binary(a) | binary(b)"),
            "'binary(a) | binary(b)'"
        );
        assert_eq!(shell_quote("$HOME"), "'$HOME'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn escapes_single_quotes() {
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
    }

    fn host() -> Session {
        Session {
            backend: Backend::Host {
                user: "tester".to_string(),
            },
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_host_session_runs_commands_locally() {
        let session = host();
        assert!(session.is_host());
        let output = session
            .exec(&["sh", "-c", "echo $0 \"$1\"", "a", "b c"])
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "a b c");
        let output = session.exec(&["sh", "-c", "exit 3"]).await.unwrap();
        assert_eq!(output.status.code(), Some(3));
        let error = session
            .exec_timeout(&["sleep", "60"], Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("timed out"), "{error:#}");
        assert_eq!(
            session.target(),
            Target::Host {
                user: "tester".to_string()
            }
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_host_session_copies_files_and_directories() {
        let session = host();
        let dir = tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("nested")).unwrap();
        std::fs::write(src.join("nested/file"), "contents").unwrap();

        let copy = dir.path().join("copy");
        session.copy_in(&src, copy.to_str().unwrap()).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(copy.join("nested/file")).unwrap(),
            "contents"
        );

        let out = dir.path().join("out");
        let file = copy.join("nested/file");
        session
            .copy_out(file.to_str().unwrap(), &out)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(out).unwrap(), "contents");

        let missing = dir.path().join("missing");
        assert!(
            session
                .copy_out(missing.to_str().unwrap(), &dir.path().join("x"))
                .await
                .is_err()
        );
        session.down().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_command_that_outlives_its_timeout_is_an_error_and_is_killed() {
        let mut command = Command::new("sleep");
        command.arg("60").kill_on_drop(true);
        let started = Instant::now();
        let error = output_within(command, Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("timed out"), "{error:#}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_command_within_its_timeout_returns_its_output() {
        let mut command = Command::new("echo");
        command.arg("hi");
        let output = output_within(command, Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "hi");
    }
}
