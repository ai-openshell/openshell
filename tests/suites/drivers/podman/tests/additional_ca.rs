// SPDX-License-Identifier: Apache-2.0

//! How the Podman driver delivers the gateway's additional destination CA to
//! a sandbox's supervisor.
//!
//! The environment configures the gateway with an additional CA
//! (`openshell.supervisor.network.additional_ca_bundle`). The
//! `features/additional-ca` suite checks that sandbox egress trusts it.
//!
//! Ported from `e2e/rust/tests/additional_ca.rs`.

use container_engine_support::{Engine, flag_values, one_read_only_at};
use testkit::Context;

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// Where the supervisor reads the additional CA.
const ADDITIONAL_CA_PATH: &str = "/etc/openshell/tls/additional/ca-bundle.pem";
/// Where the supervisor reads the gateway's mTLS CA when it is bind-mounted.
const GATEWAY_CA_PATH: &str = "/etc/openshell/tls/client/ca.crt";
/// The prefix of the secret that carries the gateway's mTLS CA when user
/// namespaces remap UIDs.
const GATEWAY_CA_SECRET_PREFIX: &str = "openshell-tls-ca-";

/// The supervisor gets the additional CA in a read-only mount of its own and
/// is told where it is, and still gets the gateway's mTLS CA, as a separate
/// mount or a secret depending on the user-namespace mode.
#[testkit::test]
async fn supervisor_gets_additional_ca_beside_gateway_ca(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("podman").await?;
    let engine = Engine::from_env()?;
    let sandbox = cx
        .sandbox("aca")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    let supervisor = engine.supervisor(sandbox.name()).await?;

    let mounts = engine.mounts(&supervisor).await?;
    let additional = one_read_only_at(&mounts, ADDITIONAL_CA_PATH)?;
    match mounts
        .iter()
        .find(|mount| mount.destination == GATEWAY_CA_PATH)
    {
        Some(gateway) => testkit::ensure!(
            gateway.source != additional.source,
            "the gateway's mTLS CA and the additional CA should come from different files: \
             {mounts:#?}"
        ),
        None => {
            let secrets = engine.secret_names(&supervisor).await?;
            testkit::ensure!(
                secrets
                    .iter()
                    .any(|name| name.starts_with(GATEWAY_CA_SECRET_PREFIX)),
                "the supervisor should get the gateway's mTLS CA at {GATEWAY_CA_PATH} or in a \
                 {GATEWAY_CA_SECRET_PREFIX}* secret; mounts: {mounts:#?}; secrets: {secrets:?}"
            );
        }
    }

    let command = engine.command(&supervisor).await?;
    testkit::ensure!(
        flag_values(&command, "--additional-ca-bundle") == [ADDITIONAL_CA_PATH],
        "the supervisor command should pass --additional-ca-bundle {ADDITIONAL_CA_PATH} once: \
         {command:?}"
    );
    Ok(())
}
