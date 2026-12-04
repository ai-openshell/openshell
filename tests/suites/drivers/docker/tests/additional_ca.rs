// SPDX-License-Identifier: Apache-2.0

//! How the Docker driver delivers the gateway's additional destination CA to
//! a sandbox's supervisor.
//!
//! The environment configures the gateway with an additional CA
//! (`openshell.supervisor.network.additional_ca_bundle`). The
//! `features/additional-ca` suite checks that sandbox egress trusts it.
//!
//! Ported from `e2e/rust/tests/additional_ca.rs`.

use container_engine_support::{Engine, flag_values, one_read_only_at};
use testkit::{Context, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// Where the supervisor reads the additional CA.
const ADDITIONAL_CA_PATH: &str = "/etc/openshell/tls/additional/ca-bundle.pem";
/// The read-only supervisor state volume, which holds the gateway's mTLS CA.
const SUPERVISOR_STATE_PATH: &str = "/.openshell/supervisor";
const GATEWAY_CA_ENV: &str = "OPENSHELL_TLS_CA=/.openshell/supervisor/tls/ca.pem";

/// The supervisor gets the additional CA in a read-only mount of its own and
/// is told where it is, and still gets the gateway's mTLS CA from its state
/// volume.
#[testkit::test]
async fn supervisor_gets_additional_ca_beside_gateway_ca(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("docker").await?;
    let engine = Engine::from_env()?;
    let sandbox = cx
        .sandbox("aca")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    let supervisor = engine.supervisor(sandbox.name()).await?;

    let mounts = engine.mounts(&supervisor).await?;
    one_read_only_at(&mounts, ADDITIONAL_CA_PATH)?;
    one_read_only_at(&mounts, SUPERVISOR_STATE_PATH)
        .context("the supervisor's state volume, which holds the gateway's mTLS CA")?;

    let env = engine.env(&supervisor).await?;
    testkit::ensure!(
        env.iter().any(|var| var == GATEWAY_CA_ENV),
        "the supervisor should read the gateway's mTLS CA from its state volume ({GATEWAY_CA_ENV}): \
         {env:?}"
    );

    let command = engine.command(&supervisor).await?;
    testkit::ensure!(
        flag_values(&command, "--additional-ca-bundle") == [ADDITIONAL_CA_PATH],
        "the supervisor command should pass --additional-ca-bundle {ADDITIONAL_CA_PATH} once: \
         {command:?}"
    );
    Ok(())
}
