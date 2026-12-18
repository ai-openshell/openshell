// SPDX-License-Identifier: Apache-2.0

//! Requires a gateway configured for privileged VMs and the Ubuntu base image.

use testkit::{Context, policy};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// Guest root can write to the workspace with the driver's original permissions.
#[testkit::test]
async fn guest_root_can_write_to_the_workspace(cx: &mut Context) -> testkit::Result {
    let mut policy = policy::base();
    policy.process = None;
    let output = cx
        .cli_sandbox("ws")
        .image(testkit::base_image())
        .args(["--privileged", "--no-keep"])
        .policy_yaml(policy::to_yaml(&policy)?)
        .command([
            "sh",
            "-ec",
            r#"
                test "$(id -u)" = 0
                stat -c '/sandbox uid=%u gid=%g mode=%a' /sandbox
                file=$(mktemp /sandbox/workspace.XXXXXX)
                echo written > "$file"
                test "$(cat "$file")" = written
                rm "$file"
            "#,
        ])
        .run()
        .await?
        .success()?;
    let metadata = output
        .stdout
        .lines()
        .find(|line| line.starts_with("/sandbox uid="))
        .ok_or_else(|| testkit::Error::msg("missing workspace metadata"))?;
    eprintln!("{metadata}");
    if cx.compute_driver().await? == "kubernetes" {
        testkit::ensure!(
            !metadata.starts_with("/sandbox uid=0 ") && metadata.ends_with("mode=700"),
            "expected a non-root workspace with mode 0700, got {metadata}"
        );
    }
    Ok(())
}

/// The initial shell may start only if policy allows its ELF interpreter,
/// which Linux opens before committing the new credentials.
#[testkit::test]
async fn initial_exec_requires_access_to_the_elf_interpreter(cx: &mut Context) -> testkit::Result {
    let loaders = "
    - /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1
    - /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
    let shell = |name: &str, extra: &str| {
        let policy = format!(
            "version: 1
filesystem_policy:
  include_workdir: true
  read_only:
    - /usr/bin
    - /usr/lib/aarch64-linux-gnu/libc.so.6
    - /usr/lib/x86_64-linux-gnu/libc.so.6{extra}
    - /etc
    - /proc
    - /dev/urandom
  read_write: [/sandbox, /tmp, /dev/null]
landlock:
  compatibility: best_effort"
        );
        cx.cli_sandbox(name)
            .image(testkit::base_image())
            .args(["--privileged", "--no-keep"])
            .policy_yaml(policy)
            .command(["sh", "-c", "echo shell-started"])
    };
    let allowed = shell("allow", loaders).run().await?.success()?;
    testkit::ensure!(
        allowed.stdout.lines().any(|line| line == "shell-started"),
        "shell did not start: {}",
        allowed.output()
    );
    let denied = shell("deny", "").run().await?.failure()?;
    testkit::ensure!(
        denied.stderr.contains("Permission denied (os error 13)")
            && !denied.stdout.contains("shell-started"),
        "expected exec to fail with EACCES before the shell ran: {}",
        denied.output()
    );
    Ok(())
}
