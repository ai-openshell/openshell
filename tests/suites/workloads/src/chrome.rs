// SPDX-License-Identifier: Apache-2.0

//! Headless Chromium with its own sandbox enabled, enforcing egress policy.

use testkit::{Context, ResultExt as _, policy};

const IMAGE_ENV: &str = "OPENSHELL_TEST_CHROME_IMAGE";

/// Headless Chromium runs with its sandbox enabled (no `--no-sandbox`),
/// reaches `google.com` when allowed by policy, and is blocked from
/// reaching `yahoo.com`.
#[testkit::test]
async fn chrome_egress_policy(cx: &mut Context) -> testkit::Result {
    let mut test_policy = crate::deny_all_policy()?;
    policy::allow(&mut test_policy, "google", "google.com", 443, &["/**"]);
    policy::allow(&mut test_policy, "google", "www.google.com", 443, &["/**"]);

    let sandbox = if let Some(image) = crate::image_override(IMAGE_ENV) {
        crate::create_privileged_sandbox(cx, "ch", &image, &test_policy).await?
    } else {
        let setup_policy = crate::apt_setup_policy()?;
        let sandbox =
            crate::create_privileged_sandbox(cx, "ch", crate::DEFAULT_IMAGE, &setup_policy).await?;
        crate::apt_install(&sandbox, &["chromium", "ca-certificates"]).await?;
        policy::set(&sandbox, &test_policy).await?;
        sandbox
    };

    // Chromium refuses to run with its sandbox enabled as UID 0.
    sandbox
        .exec(["sh", "-c", "id chrome >/dev/null 2>&1 || useradd -m chrome"])
        .await?
        .success()
        .context("ensure non-root chrome user")?;

    let allowed = sandbox
        .exec([
            "su",
            "-",
            "chrome",
            "-c",
            "timeout 45 chromium --headless --disable-gpu --dump-dom https://www.google.com",
        ])
        .await?
        .success()
        .context("chromium fetch google.com")?;
    let allowed_dom = allowed.stdout.to_lowercase();
    testkit::ensure!(
        allowed_dom.contains("google") && !allowed_dom.contains("chrome-error://"),
        "expected Google page content from chromium, got:\nstdout: {}\nstderr: {}",
        allowed.stdout,
        allowed.stderr
    );

    let denied = sandbox
        .exec([
            "su",
            "-",
            "chrome",
            "-c",
            "timeout 45 chromium --headless --disable-gpu --dump-dom https://www.yahoo.com",
        ])
        .await?;
    let denied_dom = denied.stdout.to_lowercase();
    let blocked = denied.exit_code != 0
        || (!denied_dom.contains("yahoo")
            && (denied.stderr.contains("ERR_")
                || denied_dom.contains("chrome-error://")
                || denied.stdout.trim() == "<html><head></head><body></body></html>"));
    testkit::ensure!(
        blocked,
        "expected yahoo.com to be blocked by network policy, got exit {}:\nstdout: {}\nstderr: {}",
        denied.exit_code,
        denied.stdout,
        denied.stderr
    );

    Ok(())
}
