// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! What a scenario's `seed` and `verify` share.

use std::time::Duration;

use testkit::{Context, Result, ResultExt as _};

/// The variable the runner sets to the id shared by one run's `seed` and
/// `verify` tests.
pub const ID_ENV: &str = "CONTINUITY_RUN_ID";

/// How long a sandbox `seed` creates may take to run a command.
const READY_TIMEOUT: Duration = Duration::from_secs(120);

/// The id of this run. Fails when the tests were not started by the runner's
/// `--disruption` mode, because a `seed` without a `verify` proves nothing.
pub fn id() -> Result<String> {
    let id = std::env::var(ID_ENV).unwrap_or_default();
    testkit::ensure!(
        !id.is_empty(),
        "{ID_ENV} is not set: run the continuity family with \
         `openshell-test-runner run --family continuity --disruption <name>`"
    );
    Ok(id)
}

/// The name of a resource a scenario creates in `seed` and reads in
/// `verify`. Sandbox names are at most 19 characters.
pub fn name(suffix: &str) -> Result<String> {
    Ok(format!("cont-{}-{suffix}", id()?))
}

/// Create a long-running sandbox through the CLI, which testkit doesn't
/// track, so it outlives `seed`, and run `script` in it once it runs
/// commands.
pub async fn create_and_run(cx: &Context, sandbox: &str, script: &str) -> Result {
    cx.cli([
        "sandbox", "create", "--name", sandbox, "--detach", "--", "sleep", "infinity",
    ])
    .await?
    .success()
    .context(format!("create sandbox {sandbox}"))?;

    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        let out = cx
            .cli([
                "sandbox", "exec", "--name", sandbox, "--no-tty", "--", "sh", "-c", script,
            ])
            .await?;
        if out.success().is_ok() {
            return Ok(());
        }
        testkit::ensure!(
            tokio::time::Instant::now() < deadline,
            "sandbox {sandbox} did not run a command within {READY_TIMEOUT:?}"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
