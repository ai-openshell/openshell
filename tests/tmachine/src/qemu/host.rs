// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Provisioning the machine tmachine runs on, for a `host` machine.
//!
//! The playbooks change the host for good: they install packages, write
//! `/etc` and start services, and [`Session::down`](super::Session::down)
//! does not undo any of it. This is for disposable CI runners, so it must be
//! asked for.

use anyhow::{Context, Result, bail, ensure};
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

/// Run the environment's setup playbooks and the installer's against the host,
/// and return the user the tests run as.
pub(super) async fn provision(environment: &Environment, installer: &Installer) -> Result<String> {
    ensure_allowed(std::env::var(ALLOW_HOST_VAR).ok().as_deref())?;
    ensure!(
        cfg!(target_os = "linux"),
        "a host environment runs Ansible playbooks written for Linux, not {}",
        std::env::consts::OS
    );
    let user = current_user().await?;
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

/// The user the tests run as and the playbooks configure. The playbooks put
/// per-user state in `/home/<user>`, so root is not supported.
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
    if user == "root" || user.is_empty() {
        bail!(
            "run as a non-root user with passwordless sudo; the playbooks use sudo where they need root"
        );
    }
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_is_refused_unless_explicitly_allowed() {
        for value in [None, Some(""), Some("0"), Some("true"), Some("yes")] {
            let error = ensure_allowed(value).unwrap_err();
            assert!(error.to_string().contains(ALLOW_HOST_VAR), "{error:#}");
        }
        ensure_allowed(Some("1")).unwrap();
    }
}
