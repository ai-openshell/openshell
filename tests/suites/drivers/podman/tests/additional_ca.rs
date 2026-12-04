// SPDX-License-Identifier: Apache-2.0

//! How the Podman driver delivers the gateway's additional destination CA to
//! a sandbox's supervisor.
//!
//! The environment configures the gateway with an additional CA
//! (`openshell.supervisor.network.additional_ca_bundle`). The
//! `features/additional-ca` suite checks that sandbox egress trusts it.
//!
//! Ported from `e2e/rust/tests/additional_ca.rs`.

use container_engine_support::Engine;
use serde_json::Value;
use testkit::{Context, Error, ResultExt as _};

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

    let mounts = inspect_json(&engine, &supervisor, "{{json .Mounts}}").await?;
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
            let secrets = inspect_json(&engine, &supervisor, "{{json .Config.Secrets}}").await?;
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

    let command = inspect_json(&engine, &supervisor, "{{json .Config.Cmd}}").await?;
    expect_additional_ca_argument(&command)
}

async fn inspect_json(engine: &Engine, container: &str, format: &str) -> testkit::Result<Value> {
    let output = engine.inspect_container(container, format).await?;
    serde_json::from_str(output.trim()).context(format!("parse {format} of {container}"))
}

/// Fail unless `command` passes `--additional-ca-bundle` once, with
/// [`ADDITIONAL_CA_PATH`].
fn expect_additional_ca_argument(command: &Value) -> testkit::Result {
    let args = command
        .as_array()
        .ok_or_else(|| Error::msg(format!("the supervisor command is not a list: {command}")))?;
    let values: Vec<&Value> = args
        .windows(2)
        .filter(|pair| pair[0] == "--additional-ca-bundle")
        .map(|pair| &pair[1])
        .collect();
    testkit::ensure!(
        values == [ADDITIONAL_CA_PATH],
        "the supervisor command should pass --additional-ca-bundle {ADDITIONAL_CA_PATH} once: \
         {command}"
    );
    Ok(())
}
