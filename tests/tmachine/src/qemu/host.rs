// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Provisioning the machine tmachine runs on, for a `host` machine.
//!
//! The playbooks change the host for good: they install packages, write
//! `/etc` and start services, and [`Session::down`](super::Session::down)
//! does not undo any of it. This is for disposable CI runners, so it must be
//! asked for. An environment and installer with no playbooks change nothing:
//! they attach to the host as it is, and need no opt-in.

use anyhow::{Context, Result, ensure};
use tokio::process::Command;

use crate::ansible::Target;
use crate::config::{Environment, Installer};

use super::layer::run_playbooks;

/// The environment variable that allows provisioning the host.
pub const ALLOW_HOST_VAR: &str = "TMACHINE_ALLOW_HOST";

/// Refuse to provision the host unless `allow` (the value of
/// [`ALLOW_HOST_VAR`]) is `1`.
pub(super) fn ensure_allowed(allow: Option<&str>) -> Result<()> {
    ensure!(
        allow == Some("1"),
        "this environment provisions the machine tmachine is running on: it installs packages \
         and starts services, and nothing undoes that. Set {ALLOW_HOST_VAR}=1 to allow it on a \
         disposable machine such as a CI runner"
    );
    Ok(())
}

/// Whether provisioning would run a playbook, and so change the host.
fn changes_host(environment: &Environment, installer: &Installer) -> bool {
    !environment.setup.playbooks.is_empty() || !installer.playbooks.is_empty()
}

/// Run the environment's setup playbooks and the installer's against the host,
/// and return the user the tests run as. With no playbooks, nothing changes
/// and the host is used as it is, so none of the safeguards apply.
pub(super) async fn provision(environment: &Environment, installer: &Installer) -> Result<String> {
    let user = current_user().await?;
    if !changes_host(environment, installer) {
        return Ok(user);
    }
    ensure_allowed(std::env::var(ALLOW_HOST_VAR).ok().as_deref())?;
    ensure!(
        cfg!(target_os = "linux"),
        "a host environment runs Ansible playbooks written for Linux, not {}",
        std::env::consts::OS
    );
    // The playbooks put per-user state in `/home/<user>`, so root is not
    // supported.
    ensure!(
        user != "root",
        "run as a non-root user with passwordless sudo; the playbooks use sudo where they need root"
    );
    let target = Target::Host { user: user.clone() };

    if environment.setup.use_galaxy || installer.use_galaxy {
        crate::ansible::install_roles().await?;
    }
    run_playbooks(
        &target,
        &environment.setup.playbooks,
        &environment.setup.inputs,
    )
    .await
    .context("set up the host")?;
    run_playbooks(&target, &installer.playbooks, &installer.inputs)
        .await
        .context("install OpenShell on the host")?;
    Ok(user)
}

/// The user the tests run as.
async fn current_user() -> Result<String> {
    let output = Command::new("id")
        .arg("-un")
        .output()
        .await
        .context("run id")?;
    ensure!(
        output.status.success(),
        "id -un exited with {}",
        output.status
    );
    let user = String::from_utf8(output.stdout)
        .context("user name is not UTF-8")?
        .trim()
        .to_string();
    ensure!(!user.is_empty(), "id -un printed no user name");
    Ok(user)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use crate::config::Setup;

    use super::*;

    #[test]
    fn the_host_is_refused_unless_explicitly_allowed() {
        for value in [None, Some(""), Some("0"), Some("true"), Some("yes")] {
            let error = ensure_allowed(value).unwrap_err();
            assert!(error.to_string().contains(ALLOW_HOST_VAR), "{error:#}");
        }
        ensure_allowed(Some("1")).unwrap();
    }

    fn environment(playbooks: &[&str]) -> Environment {
        Environment {
            name: "e".to_string(),
            machine: "host".to_string(),
            setup: Setup {
                use_galaxy: false,
                playbooks: playbooks.iter().map(PathBuf::from).collect(),
                inputs: BTreeMap::new(),
            },
        }
    }

    fn installer(playbooks: &[&str]) -> Installer {
        Installer {
            name: "i".to_string(),
            use_galaxy: false,
            playbooks: playbooks.iter().map(PathBuf::from).collect(),
            inputs: BTreeMap::new(),
        }
    }

    #[test]
    fn only_playbooks_change_the_host() {
        assert!(!changes_host(&environment(&[]), &installer(&[])));
        assert!(changes_host(&environment(&["a.yaml"]), &installer(&[])));
        assert!(changes_host(&environment(&[]), &installer(&["b.yaml"])));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_environment_without_playbooks_needs_no_opt_in() {
        // Whether or not TMACHINE_ALLOW_HOST is set, and on any OS.
        let user = provision(&environment(&[]), &installer(&[])).await.unwrap();
        assert!(!user.is_empty());
    }
}
