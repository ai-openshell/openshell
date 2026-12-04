// SPDX-License-Identifier: Apache-2.0

//! A disruption keeps each sandbox's running or stopped intent.
//!
//! Every disruption restarts the gateway, and a gateway that shuts down stops
//! the sandboxes it runs. When it comes back, it starts the running sandbox
//! again, so that sandbox's processes start after `seed`, with the same SSH
//! host key. It leaves the stopped sandbox stopped.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use testkit::sdk::SandboxPhase;
use testkit::{Context, Poll, ResultExt as _};

use crate::probe::Probe;
use crate::scenario::{create_and_run, name};

/// The time `seed` ran, in seconds since the epoch on the sandbox's clock,
/// and the sandbox's SSH host key fingerprint, one per line.
const MARKER: &str = "/sandbox/.continuity-intent";
const STOP_TIMEOUT: Duration = Duration::from_secs(120);

/// Creates a running sandbox that records when `seed` ran and its host key,
/// and a sandbox that is stopped.
#[testkit::test]
async fn seed(cx: &mut Context) -> testkit::Result {
    let (running, stopped) = (name("run")?, name("stop")?);
    create_and_run(cx, &stopped, "true").await?;
    cx.cli(["sandbox", "stop", &stopped])
        .await?
        .success()
        .context("stop the sandbox")?;
    testkit::poll_until(
        &format!("sandbox {stopped} to be Stopped"),
        STOP_TIMEOUT,
        Duration::from_secs(2),
        async || {
            let phase = cx.client().get_sandbox(&stopped).await?.phase;
            Ok(if phase == SandboxPhase::Stopped {
                Poll::Ready(())
            } else {
                Poll::Pending(format!("phase {phase:?}"))
            })
        },
    )
    .await?;

    create_and_run(cx, &running, "true").await?;
    let fingerprint = host_key(cx, &running).await?;
    let record =
        format!("printf '%s\\n%s\\n' \"$(date +%s)\" '{fingerprint}' > '{MARKER}' && sync");
    cx.cli([
        "sandbox", "exec", "--name", &running, "--no-tty", "--", "sh", "-c", &record,
    ])
    .await?
    .success()
    .context("record the seed time and host key")?;
    Ok(())
}

/// The running sandbox's processes started after `seed`, it kept its host
/// key, and the stopped sandbox is still stopped.
#[testkit::test]
async fn verify(cx: &mut Context) -> testkit::Result {
    // Adopting tracks the sandboxes, so cleanup deletes them after this test.
    let running = cx
        .adopt(&name("run")?)
        .await
        .context("find the running sandbox")?;
    let stopped = cx
        .adopt(&name("stop")?)
        .await
        .context("find the stopped sandbox")?;
    running.wait_ready().await?;

    // The marker, the kernel's boot time, the clock tick rate, and the stat
    // line of the sandbox's first process.
    let script = format!(
        "cat '{MARKER}' && grep '^btime ' /proc/stat \
         && (getconf CLK_TCK 2>/dev/null || echo 100) && cat /proc/1/stat"
    );
    let probe = running.exec(["sh", "-c", &script]).await?.success()?;
    let observed =
        Probe::parse(&probe.stdout).context(format!("read the probe output {:?}", probe.stdout))?;
    testkit::ensure!(
        observed.started > observed.seeded,
        "sandbox {} has run since {}, before seed recorded {}: the disruption didn't restart it",
        running.name(),
        observed.started,
        observed.seeded
    );
    let fingerprint = host_key(cx, running.name()).await?;
    testkit::ensure!(
        fingerprint == observed.fingerprint,
        "sandbox {}'s host key changed from {} to {fingerprint}",
        running.name(),
        observed.fingerprint
    );

    // The running sandbox is ready, so the gateway has reconciled both.
    let phase = stopped.get().await?.phase;
    testkit::ensure!(
        phase == SandboxPhase::Stopped,
        "sandbox {} was stopped before the disruption and is {phase:?} after it",
        stopped.name()
    );

    if cx.compute_driver().await? == "vm" {
        let state = vm_support::StateDir::from_env()?;
        let expiry = vm_support::token_expiry(&state.sandbox_token(running.name())?)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|err| testkit::Error::msg(format!("read the clock: {err}")))?
            .as_secs();
        // A token without a lifetime has exp 0.
        testkit::ensure!(
            expiry == 0 || expiry > now,
            "the VM driver relaunched sandbox {} with a token that expired at {expiry}; now is {now}",
            running.name()
        );
    }
    Ok(())
}

/// The sandbox's SSH host key fingerprint.
async fn host_key(cx: &Context, sandbox: &str) -> testkit::Result<String> {
    cx.client()
        .get_sandbox(sandbox)
        .await
        .context(format!("get sandbox {sandbox}"))?
        .host_key_fingerprint
        .ok_or_else(|| {
            testkit::Error::msg(format!("sandbox {sandbox} has no host key fingerprint"))
        })
}
