// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Replacing the image of a stopped sandbox, through the public API.
//!
//! This is the part of the image-update feature that doesn't depend on the
//! compute driver: the gateway refuses to update a running sandbox, and once a
//! stopped sandbox's image is replaced, the sandbox keeps its ID, its SSH host
//! identity and its workspace, and runs the new image when it starts. What a
//! driver does with its own resources while it replaces the workload, such as
//! the Docker containers and volumes or the Kubernetes claims, is checked by
//! the driver's own suite.
//!
//! The suite needs a driver that supports the update (the gateway reports the
//! `openshell.compute.update-sandbox-configuration` capability) and keeps the
//! workspace across the update, so an environment that runs it enables the
//! driver's persistent workspace. A gateway without the capability fails the
//! suite instead of skipping it.

use std::sync::LazyLock;
use std::time::Duration;

use testkit::sdk::raw::{AuthedGrpcClient, AuthedSandboxUpdatesClient, proto};
use testkit::{Context, ResultExt as _, Sandbox};

fn main() -> std::process::ExitCode {
    testkit::main()
}

// Multi-platform release manifests, so the update works on any architecture.
const ORIGINAL_IMAGE_DEFAULT: &str = "mirror.gcr.io/library/alpine:3.21@sha256:ce64758a109eb420d874a118f87920e625e12d3634e03b4a5573fd9f6e5d3507";
const UPDATED_IMAGE_DEFAULT: &str = "mirror.gcr.io/library/alpine:3.22@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8";
const SENTINEL_PATH: &str = "/sandbox/.image-update-sentinel";
const CAPABILITY: &str = "openshell.compute.update-sandbox-configuration";

// CI can use a private mirror without changing the tested image versions.
static ORIGINAL_IMAGE: LazyLock<String> = LazyLock::new(|| {
    std::env::var("OPENSHELL_E2E_UPDATE_ORIGINAL_IMAGE")
        .unwrap_or_else(|_| ORIGINAL_IMAGE_DEFAULT.into())
});
static UPDATED_IMAGE: LazyLock<String> = LazyLock::new(|| {
    std::env::var("OPENSHELL_E2E_UPDATE_TARGET_IMAGE")
        .unwrap_or_else(|_| UPDATED_IMAGE_DEFAULT.into())
});

fn request_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn rpc<T>(body: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(body);
    request.set_timeout(Duration::from_secs(70));
    request
}

async fn get_sandbox(
    client: &mut AuthedGrpcClient,
    workspace: &str,
    name: &str,
) -> testkit::Result<proto::Sandbox> {
    client
        .get_sandbox(rpc(proto::GetSandboxRequest {
            workspace_scope: Some(proto::workspace_selector(workspace)),
            name: name.to_owned(),
        }))
        .await
        .context(format!("get sandbox {name}"))?
        .into_inner()
        .sandbox
        .ok_or_else(|| testkit::Error::msg(format!("the response for sandbox {name} has none")))
}

fn sandbox_id(sandbox: &proto::Sandbox) -> testkit::Result<&str> {
    let metadata = sandbox
        .metadata
        .as_ref()
        .ok_or_else(|| testkit::Error::msg("the sandbox has no metadata"))?;
    testkit::ensure!(!metadata.id.is_empty(), "the sandbox has no canonical ID");
    Ok(&metadata.id)
}

/// Stop can still be followed by driver-watch status writes. Refresh the
/// version on a definite conflict, without retrying anything else.
async fn update_stopped_sandbox(
    client: &mut AuthedGrpcClient,
    updates: &mut AuthedSandboxUpdatesClient,
    workspace: &str,
    name: &str,
    id: &str,
    image: &str,
) -> testkit::Result<proto::Sandbox> {
    const ATTEMPTS: u32 = 20;
    for attempt in 1..=ATTEMPTS {
        let current = get_sandbox(client, workspace, name).await?;
        testkit::ensure!(
            sandbox_id(&current)? == id,
            "sandbox {name} is no longer the one that was stopped"
        );
        let phase = current.status.as_ref().map(|status| status.phase);
        testkit::ensure!(
            phase == Some(proto::SandboxPhase::Stopped as i32),
            "sandbox {name} is not stopped: phase {phase:?}"
        );
        let version = current
            .metadata
            .as_ref()
            .map_or(0, |metadata| metadata.resource_version);
        let request = proto::UpdateSandboxRequest {
            workspace_scope: Some(proto::workspace_selector(workspace)),
            name: name.to_owned(),
            image: Some(image.to_owned()),
            expected_resource_version: version,
            request_id: request_id(),
            ..Default::default()
        };
        match updates.update_sandbox(rpc(request)).await {
            Ok(response) => {
                return response.into_inner().sandbox.ok_or_else(|| {
                    testkit::Error::msg("the update response has no sandbox".to_owned())
                });
            }
            Err(error) => {
                let conflict = error.code() == tonic::Code::Aborted
                    && testkit::sdk::SdkError::from_status(error.clone())
                        .error_details()
                        .is_some_and(|details| {
                            details
                                .error_info()
                                .is_some_and(|info| info.reason == "RESOURCE_VERSION_CONFLICT")
                        });
                testkit::ensure!(
                    conflict && attempt < ATTEMPTS,
                    "update the image of sandbox {name}: {error}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    unreachable!("the last attempt returns or fails")
}

async fn expect_base_release(sandbox: &Sandbox, release: &str) -> testkit::Result {
    let output = sandbox.exec(["cat", "/etc/alpine-release"]).await?;
    testkit::ensure!(
        output.stdout.trim().starts_with(release),
        "the base image release is {:?}; expected {release}",
        output.stdout.trim()
    );
    Ok(())
}

/// Replacing the image of a stopped sandbox keeps its identity and workspace,
/// and the next start runs the new image. A running sandbox is refused.
#[testkit::test]
async fn stopped_sandbox_image_update_keeps_identity_and_workspace(
    cx: &mut Context,
) -> testkit::Result {
    let selected = testkit::Gateway::from_env()?;
    let workspace = selected.workspace.as_str();
    let gateway = selected.connect().await?;
    let mut client = gateway.raw_grpc();
    let mut updates = gateway.raw_sandbox_updates();

    let info = client
        .get_gateway_info(rpc(proto::GetGatewayInfoRequest {}))
        .await
        .context("get the gateway's capabilities")?
        .into_inner();
    testkit::ensure!(
        info.extensions.iter().any(|extension| extension
            .supported_capabilities
            .iter()
            .any(|capability| capability == CAPABILITY)),
        "the gateway doesn't report {CAPABILITY}; this environment must enable image updates"
    );

    let sandbox = cx
        // The testkit's unique prefix leaves five characters of the name limit.
        .sandbox("image")
        .image(ORIGINAL_IMAGE.as_str())
        .create_ready()
        .await?;
    let original = get_sandbox(&mut client, workspace, sandbox.name()).await?;
    let id = sandbox_id(&original)?.to_owned();
    testkit::ensure!(
        original.host_key_fingerprint.starts_with("SHA256:"),
        "the sandbox has no gateway-managed SSH identity: {:?}",
        original.host_key_fingerprint
    );
    expect_base_release(&sandbox, "3.21.").await?;
    let sentinel = request_id();
    sandbox
        .exec([
            "sh",
            "-c",
            &format!("printf '%s' '{sentinel}' > '{SENTINEL_PATH}' && sync"),
        ])
        .await?
        .success()
        .context("write the workspace sentinel")?;

    // A running sandbox keeps its image.
    let refused = updates
        .update_sandbox(rpc(proto::UpdateSandboxRequest {
            workspace_scope: Some(proto::workspace_selector(workspace)),
            name: sandbox.name().to_owned(),
            image: Some(UPDATED_IMAGE.clone()),
            expected_resource_version: original
                .metadata
                .as_ref()
                .map_or(0, |metadata| metadata.resource_version),
            ..Default::default()
        }))
        .await
        .err()
        .ok_or_else(|| testkit::Error::msg("updating a running sandbox must be rejected"))?;
    testkit::ensure!(
        refused.code() == tonic::Code::FailedPrecondition,
        "updating a running sandbox failed with {:?}, not FailedPrecondition: {refused}",
        refused.code()
    );
    expect_base_release(&sandbox, "3.21.").await?;

    sandbox.stop().await?;
    let updated = update_stopped_sandbox(
        &mut client,
        &mut updates,
        workspace,
        sandbox.name(),
        &id,
        &UPDATED_IMAGE,
    )
    .await?;
    testkit::ensure!(
        sandbox_id(&updated)? == id
            && updated.host_key_fingerprint == original.host_key_fingerprint,
        "the update changed the sandbox's ID or SSH host identity"
    );
    let image = updated
        .spec
        .as_ref()
        .and_then(|spec| spec.template.as_ref())
        .map(|template| template.image.as_str());
    testkit::ensure!(
        image == Some(UPDATED_IMAGE.as_str()),
        "the updated sandbox's image is {image:?}; expected {}",
        *UPDATED_IMAGE
    );

    sandbox.start().await?;
    expect_base_release(&sandbox, "3.22.").await?;
    sandbox
        .exec(["cat", SENTINEL_PATH])
        .await?
        .expect_stdout(&sentinel)
        .context("the workspace after the update")?;
    // The same through the CLI, which reaches the sandbox over SSH with the
    // identity the gateway kept.
    cx.cli([
        "sandbox",
        "exec",
        sandbox.name(),
        "--",
        "cat",
        SENTINEL_PATH,
    ])
    .await?
    .success()?
    .expect_stdout(&sentinel)
    .context("the workspace after the update, over SSH")?;
    let current = get_sandbox(&mut client, workspace, sandbox.name()).await?;
    testkit::ensure!(
        sandbox_id(&current)? == id
            && current.host_key_fingerprint == original.host_key_fingerprint,
        "starting the updated sandbox changed its ID or SSH host identity"
    );

    sandbox.delete().await?;
    sandbox.expect_absent().await
}
