// SPDX-License-Identifier: Apache-2.0

//! Nested sandboxing with `bubblewrap` inside a `--privileged` sandbox.

use testkit::{Context, ResultExt as _, policy};

const IMAGE_ENV: &str = "OPENSHELL_TEST_BWRAP_IMAGE";

/// `bwrap` isolates a simple workload in nested user, mount, and PID
/// namespaces with a read-only root and writable `/tmp`.
#[testkit::test]
async fn bwrap_secures_simple_workload(cx: &mut Context) -> testkit::Result {
    let test_policy = crate::deny_all_policy()?;

    let sandbox = if let Some(image) = crate::image_override(IMAGE_ENV) {
        crate::create_privileged_sandbox(cx, "bw", &image, &test_policy).await?
    } else {
        let setup_policy = crate::apt_setup_policy()?;
        let sandbox =
            crate::create_privileged_sandbox(cx, "bw", crate::DEFAULT_IMAGE, &setup_policy).await?;
        crate::apt_install(&sandbox, &["bubblewrap"]).await?;
        policy::set(&sandbox, &test_policy).await?;
        sandbox
    };

    let output = sandbox
        .exec([
            "bwrap",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--unshare-all",
            "--",
            "sh",
            "-c",
            "test $$ -eq 1 && ! touch /etc/bwrap-nope 2>/dev/null && touch /tmp/bwrap-ok && echo bwrap-ok",
        ])
        .await?;
    output
        .success()
        .context("run workload under bwrap")?
        .expect_stdout("bwrap-ok")?;

    Ok(())
}
