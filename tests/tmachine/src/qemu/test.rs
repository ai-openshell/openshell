// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::config::{Environment, Installer, Testsuite};

use super::session::Session;

pub async fn test(
    environment: &Environment,
    installer: &Installer,
    testsuite: &Testsuite,
) -> Result<()> {
    let session = Session::up(environment, installer).await?;
    for playbook in &testsuite.stage.playbooks {
        run_playbook(playbook, &testsuite.stage.inputs).await?;
    }

    if testsuite.interactive {
        println!("Opening an SSH shell in the tmachine VM.");
        let ssh_status = session.shell().await;
        session.down().await;
        let ssh_status = ssh_status?;
        anyhow::ensure!(ssh_status.success(), "SSH shell exited with {ssh_status}");
        return Ok(());
    }

    session.down().await;
    Ok(())
}

async fn run_playbook(playbook: &Path, inputs: &BTreeMap<String, PathBuf>) -> Result<()> {
    crate::ansible::run(playbook, inputs)
        .await
        .with_context(|| format!("failed to run playbook {}", playbook.display()))
}
