// SPDX-License-Identifier: Apache-2.0

//! Workload suite: real workloads running inside `--privileged` sandboxes.
//!
//! Each module installs its tooling into `DEFAULT_IMAGE` under a temporary
//! setup policy, then hot-reloads the sandbox policy to the strict test policy
//! before running the workload. Set the per-workload `OPENSHELL_TEST_*_IMAGE`
//! environment variable to use a prebuilt image and skip the `apt-get` phase.

mod abseil_cpp;
mod bubblewrap;
mod chrome;

use testkit::sdk::raw::proto;
use testkit::{Context, ResultExt as _, Sandbox, policy};

/// Default base image: pullable from any cluster without Docker Hub rate
/// limits, with multi-arch `chromium`, `bubblewrap`, and C++ build tools.
pub(crate) const DEFAULT_IMAGE: &str = "public.ecr.aws/docker/library/debian:trixie-slim";

/// Return a non-empty image override from `env_var`, if set.
pub(crate) fn image_override(env_var: &str) -> Option<String> {
    std::env::var(env_var)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// A minimal policy for privileged root workloads with no network egress.
pub(crate) fn deny_all_policy() -> testkit::Result<proto::SandboxPolicy> {
    policy::from_yaml("version: 1\nnetwork_policies: {}\n")
}

/// Setup policy allowing Debian apt repositories during package installation.
pub(crate) fn apt_setup_policy() -> testkit::Result<proto::SandboxPolicy> {
    let mut setup = deny_all_policy()?;
    for host in ["deb.debian.org", "security.debian.org"] {
        for port in [80, 443] {
            policy::allow(&mut setup, "debian_apt", host, port, &["/**"]);
        }
    }
    Ok(setup)
}

/// Create a long-running `--privileged` sandbox and wait until it is Ready.
pub(crate) async fn create_privileged_sandbox(
    cx: &mut Context,
    suffix: &str,
    image: &str,
    sandbox_policy: &proto::SandboxPolicy,
) -> testkit::Result<Sandbox> {
    let yaml = policy::to_yaml(sandbox_policy)?;
    cx.cli_sandbox(suffix)
        .args(["--privileged"])
        .image(image)
        .policy_yaml(yaml)
        .command(["sleep", "infinity"])
        .create_ready()
        .await
}

/// Install Debian packages inside a privileged sandbox without interactive prompts.
pub(crate) async fn apt_install(sandbox: &Sandbox, packages: &[&str]) -> testkit::Result {
    let list = packages.join(" ");
    let script = format!(
        "export DEBIAN_FRONTEND=noninteractive; \
         apt-get update && apt-get install -y --no-install-recommends {list}"
    );
    sandbox
        .exec(["sh", "-c", &script])
        .await?
        .success()
        .context(format!("apt-get install {list}"))?;
    Ok(())
}
