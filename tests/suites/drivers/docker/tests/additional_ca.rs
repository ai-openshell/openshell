// SPDX-License-Identifier: Apache-2.0

//! How the Docker driver delivers the gateway's additional destination CA to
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
    let supervisor = engine
        .container_for_role(sandbox.name(), "supervisor")
        .await?;

    let mounts = inspect_json(&engine, &supervisor, "{{json .Mounts}}").await?;
    let mounts = mounts.as_array().cloned().unwrap_or_default();
    // Exactly one mount at the path, and it is read-only.
    let one_read_only_at = |path: &str| {
        let at: Vec<_> = mounts
            .iter()
            .filter(|mount| mount["Destination"] == path)
            .collect();
        matches!(at.as_slice(), [mount] if mount["RW"] == false)
    };
    testkit::ensure!(
        one_read_only_at(ADDITIONAL_CA_PATH),
        "the supervisor should have one read-only mount at {ADDITIONAL_CA_PATH}: {mounts:#?}"
    );
    testkit::ensure!(
        one_read_only_at(SUPERVISOR_STATE_PATH),
        "the supervisor should have its state volume read-only at {SUPERVISOR_STATE_PATH}: \
         {mounts:#?}"
    );

    let env = inspect_json(&engine, &supervisor, "{{json .Config.Env}}").await?;
    testkit::ensure!(
        env.as_array()
            .is_some_and(|env| env.iter().any(|var| var == GATEWAY_CA_ENV)),
        "the supervisor should read the gateway's mTLS CA from its state volume ({GATEWAY_CA_ENV}): \
         {env}"
    );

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
