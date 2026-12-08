// SPDX-License-Identifier: Apache-2.0

//! A long-running sandbox process that probes a resource with a
//! refresh-managed credential on demand, shared by the provider-refresh tests.
//!
//! The process keeps the environment it started with. It checks that its
//! credential is a stable handle, then runs a probe whenever
//! `/sandbox/probe-trigger` appears and writes what the probe printed, such as
//! `ok` or `failed`, to `/sandbox/probe-result`, by rename so a reader never
//! sees it empty.

use std::time::Duration;

use testkit::{Poll, Result, Sandbox, poll_until};

/// How long a rotation or revocation may take to reach the sandbox. A polling
/// supervisor picks up each change on its next poll, about 10s later.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(45);

/// The main process's command: exit 64 unless `token_env` holds a stable
/// handle, then run `probe`, a shell command that prints its result, on each
/// trigger.
pub fn main_process(token_env: &str, probe: &str) -> String {
    format!(
        r#"case "${token_env}" in
  openshell:resolve:env:s*_{token_env}) ;;
  *) exit 64 ;;
esac
while true; do
  if [ -f /sandbox/probe-trigger ]; then
    rm -f /sandbox/probe-trigger
    ( {probe} ) > /sandbox/probe-result.tmp 2> /sandbox/probe-error
    mv /sandbox/probe-result.tmp /sandbox/probe-result
  fi
  sleep 0.1
done"#
    )
}

/// Ask the main process to run its probe, and return what it printed.
pub async fn trigger_probe(sandbox: &Sandbox) -> Result<String> {
    let output = sandbox
        .exec([
            "sh",
            "-c",
            "rm -f /sandbox/probe-result; touch /sandbox/probe-trigger; \
             for _ in $(seq 450); do \
               if [ -f /sandbox/probe-result ]; then cat /sandbox/probe-result; exit 0; fi; \
               sleep 0.1; \
             done; exit 1",
        ])
        .await?
        .success()?;
    Ok(output.stdout.trim().to_string())
}

/// Trigger the main process's probe until it prints `expected`.
pub async fn wait_for_probe(sandbox: &Sandbox, expected: &str, what: &str) -> Result {
    poll_until(
        what,
        PROBE_TIMEOUT,
        Duration::from_millis(500),
        async || {
            let result = trigger_probe(sandbox).await?;
            Ok(if result == expected {
                Poll::Ready(())
            } else {
                let error = sandbox
                    .exec(["cat", "/sandbox/probe-error"])
                    .await
                    .map(|output| output.stdout)
                    .unwrap_or_default();
                Poll::Pending(format!(
                    "the probe returned {result:?}; its stderr: {}",
                    error.trim()
                ))
            })
        },
    )
    .await
}

/// Run `probe` in a new process, which gets the current credential handle,
/// until it prints `ok`.
pub async fn wait_for_fresh_probe(sandbox: &Sandbox, probe: &str, what: &str) -> Result {
    poll_until(
        what,
        PROBE_TIMEOUT,
        Duration::from_millis(500),
        async || {
            let fresh = sandbox.exec(["sh", "-c", probe]).await?;
            Ok(if fresh.stdout.trim() == "ok" {
                Poll::Ready(())
            } else {
                Poll::Pending(format!(
                    "the probe exited {} with {:?}: {}",
                    fresh.exit_code,
                    fresh.stdout.trim(),
                    fresh.stderr.trim()
                ))
            })
        },
    )
    .await
}
