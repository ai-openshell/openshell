// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use tokio::process::Command;

pub fn requirements_path() -> PathBuf {
    PathBuf::from(std::env::var("ANSIBLE_CONFIG").unwrap()).with_file_name("requirements.yaml")
}

pub async fn install_roles() -> Result<()> {
    let status = Command::new("ansible-galaxy")
        .arg("role")
        .arg("install")
        .arg("--force-with-deps")
        .arg("--role-file")
        .arg(requirements_path())
        .status()
        .await
        .context("run ansible-galaxy")?;

    ensure!(status.success(), "ansible-galaxy exited with {status}");
    Ok(())
}

/// The machine a playbook runs against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// The booted QEMU VM, which the inventory describes.
    Vm,
    /// The machine tmachine runs on, as `user`.
    Host { user: String },
}

impl Target {
    /// The `ansible-playbook` arguments that select this target.
    fn args(&self) -> Vec<String> {
        let extra = |var: String| ["--extra-vars".to_string(), var];
        match self {
            // The VM's SSH forward may not be the inventory's default port.
            Self::Vm => extra(format!("ansible_port={}", crate::ssh_port())).into(),
            // A single-host inventory and no SSH. The playbooks name the
            // test user `tmachine` unless `tmachine_user` says otherwise, and
            // the apt module needs the system Python.
            Self::Host { user } => [
                "--inventory".to_string(),
                "localhost,".to_string(),
                "--connection".to_string(),
                "local".to_string(),
            ]
            .into_iter()
            .chain(extra(
                "ansible_python_interpreter=/usr/bin/python3".to_string(),
            ))
            .chain(extra(format!("tmachine_user={user}")))
            .collect(),
        }
    }
}

pub async fn run(
    target: &Target,
    playbook: &Path,
    inputs: &BTreeMap<String, PathBuf>,
) -> Result<()> {
    let mut command = Command::new("ansible-playbook");
    // Newer systemd guests (Fedora) print OSC 3008 shell-integration markers
    // on every terminal session: from a profile script for login shells and
    // from pam_systemd for `become`, which Ansible runs over `ssh -tt`.
    // Ansible reports them as "Module invocation had junk after the JSON
    // data". Both emitters skip a dumb terminal, so don't forward the caller's
    // TERM.
    command.env("TERM", "dumb");
    command.args(target.args());
    for (name, path) in inputs {
        let value = match std::fs::canonicalize(path) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => path.clone(),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to resolve input {name:?} from {}", path.display())
                });
            }
        };
        command
            .arg("--extra-vars")
            .arg(format!("{name}={}", value.display()));
    }

    // Stop ansible-playbook if the caller is dropped, for example when the
    // runner is cancelled.
    command.kill_on_drop(true);
    let status = command
        .arg(playbook)
        .status()
        .await
        .context("run ansible-playbook")?;

    ensure!(
        status.success(),
        "ansible-playbook {} exited with {status}",
        playbook.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_target_runs_locally_as_the_given_user() {
        let args = Target::Host {
            user: "runner".to_string(),
        }
        .args();
        assert_eq!(
            args,
            [
                "--inventory",
                "localhost,",
                "--connection",
                "local",
                "--extra-vars",
                "ansible_python_interpreter=/usr/bin/python3",
                "--extra-vars",
                "tmachine_user=runner",
            ]
        );
    }

    #[test]
    fn the_vm_target_passes_the_ssh_port() {
        let args = Target::Vm.args();
        assert_eq!(args[0], "--extra-vars");
        assert!(args[1].starts_with("ansible_port="), "{args:?}");
        assert!(!args.contains(&"--connection".to_string()));
    }
}
