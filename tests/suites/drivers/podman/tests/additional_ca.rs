// SPDX-License-Identifier: Apache-2.0

//! How the Podman driver delivers the gateway's additional destination CA to
//! a sandbox's supervisor.
//!
//! The environment configures the gateway with an additional CA
//! (`openshell.supervisor.network.additional_ca_bundle`). The
//! `features/additional-ca` suite checks that sandbox egress trusts it.
//!
//! Ported from `e2e/rust/tests/additional_ca.rs`.

use container_engine_support::{Engine, flag_values};
use serde_json::Value;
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
    let supervisor = engine
        .container_for_role(sandbox.name(), "supervisor")
        .await?;

    let mounts = engine.inspect_json(&supervisor, "{{json .Mounts}}").await?;
    let mounts = mounts.as_array().cloned().unwrap_or_default();
    let additional: Vec<&Value> = mounts
        .iter()
        .filter(|mount| mount["Destination"] == ADDITIONAL_CA_PATH)
        .collect();
    testkit::ensure!(
        matches!(additional.as_slice(), [mount] if mount["RW"] == false),
        "the supervisor should have one read-only mount at {ADDITIONAL_CA_PATH}: {mounts:#?}"
    );

    match mounts
        .iter()
        .find(|mount| mount["Destination"] == GATEWAY_CA_PATH)
    {
        Some(gateway) => testkit::ensure!(
            gateway["Source"] != additional[0]["Source"],
            "the gateway's mTLS CA and the additional CA should come from different files: \
             {mounts:#?}"
        ),
        None => {
            let secrets = engine
                .inspect_json(&supervisor, "{{json .Config.Secrets}}")
                .await?;
            let has_secret = secrets.as_array().is_some_and(|secrets| {
                secrets.iter().any(|secret| {
                    secret["Name"]
                        .as_str()
                        .is_some_and(|name| name.starts_with(GATEWAY_CA_SECRET_PREFIX))
                })
            });
            testkit::ensure!(
                has_secret,
                "the supervisor should get the gateway's mTLS CA at {GATEWAY_CA_PATH} or in a \
                 {GATEWAY_CA_SECRET_PREFIX}* secret; mounts: {mounts:#?}; secrets: {secrets}"
            );
        }
    }

    let command = engine
        .inspect_json(&supervisor, "{{json .Config.Cmd}}")
        .await?;
    testkit::ensure!(
        flag_values(&command, "--additional-ca-bundle")? == [ADDITIONAL_CA_PATH],
        "the supervisor command should pass --additional-ca-bundle {ADDITIONAL_CA_PATH} once: \
         {command}"
    );
    Ok(())
}
