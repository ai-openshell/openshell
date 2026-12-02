// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Kubernetes image-volume coverage using an immutable Alpine OCI fixture.

use std::time::Duration;

use testkit::sdk::raw::proto;
use testkit::{Context, Gateway};

fn main() -> std::process::ExitCode {
    testkit::main()
}

// Multi-platform registry manifests, mirrored by mirror.gcr.io. The mounted
// Alpine 3.22 filesystem provides BusyBox and a mode-1777 /tmp; the primary
// Alpine 3.21 image provides a distinct /etc/alpine-release and /bin/cat.
const PRIMARY_IMAGE: &str = "mirror.gcr.io/library/alpine:3.21@sha256:ce64758a109eb420d874a118f87920e625e12d3634e03b4a5573fd9f6e5d3507";
const MOUNT_IMAGE: &str = "mirror.gcr.io/library/alpine:3.22@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8";
const MOUNT_TARGET: &str = "/opt/agent-tools";
const IMAGE_MOUNT_CAPABILITY: &str = "openshell.compute.image-mounts";
const ADMISSION_DIGEST: &str =
    "sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8";
const UNAPPROVED_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const MISSING_IMAGE_DIGEST: &str =
    "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const MISSING_IMAGE: &str = "registry.k8s.io/pause:3.10@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

const READ_ONLY_PROOF: &str = r#"
set -eu
test "$(id -u)" != 0
mode="$({target}/bin/busybox stat -c '%a' {target}/tmp)"
test "$mode" = 1777
release="$(/bin/cat /etc/alpine-release)"
case "$release" in
  3.21.*) ;;
  *) echo "primary image tool returned unexpected release: $release" >&2; exit 31 ;;
esac
if {target}/bin/busybox touch {target}/tmp/.openshell-image-mount-write-check 2>/tmp/image-mount-write-error; then
  echo "world-writable fixture accepted a write through the image mount" >&2
  exit 32
fi
if ! /bin/grep -q 'Read-only file system' /tmp/image-mount-write-error; then
  /bin/cat /tmp/image-mount-write-error >&2
  echo "write failed for a reason other than a read-only mount" >&2
  exit 33
fi
printf 'fixture_mode=%s primary_release=%s read_only=verified\n' "$mode" "$release"
"#;

fn rpc<T>(body: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(body);
    request.set_timeout(Duration::from_secs(60));
    request
}

async fn assert_image_mount_support(cx: &Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let selected = Gateway::from_env()?;
    let mut grpc = selected.connect().await?.raw_grpc();
    let info = grpc
        .get_gateway_info(rpc(proto::GetGatewayInfoRequest {}))
        .await?
        .into_inner();
    testkit::ensure!(
        info.extensions.iter().any(|extension| {
            extension
                .supported_capabilities
                .iter()
                .any(|value| value == IMAGE_MOUNT_CAPABILITY)
        }),
        "Kubernetes gateway does not advertise required capability {IMAGE_MOUNT_CAPABILITY}"
    );
    Ok(())
}

async fn kubectl_get(resource: &str) -> testkit::Result<serde_json::Value> {
    kubectl_get_with_args(resource, &[]).await
}

async fn kubectl_get_with_args(
    resource: &str,
    args: &[&str],
) -> testkit::Result<serde_json::Value> {
    let namespace = std::env::var("OPENSHELL_E2E_SANDBOX_NAMESPACE")
        .expect("Kubernetes E2E wrapper must provide the gateway namespace");
    let context = std::env::var("OPENSHELL_E2E_KUBE_CONTEXT_ACTIVE")
        .expect("Kubernetes E2E wrapper must provide its active context");
    let output = tokio::process::Command::new("kubectl")
        .args([
            "--context",
            &context,
            "--namespace",
            &namespace,
            "--request-timeout=30s",
            "get",
            resource,
        ])
        .args(args)
        .args(["--output=json"])
        .kill_on_drop(true)
        .output()
        .await?;
    testkit::ensure!(
        output.status.success(),
        "kubectl get {resource} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

async fn assert_effective_gateway_policy() -> testkit::Result {
    let config_maps = kubectl_get("configmaps").await?;
    let configs: Vec<&str> = config_maps["items"]
        .as_array()
        .expect("ConfigMap items")
        .iter()
        .filter_map(|item| item["data"]["gateway.toml"].as_str())
        .collect();
    testkit::ensure!(
        configs.len() == 1,
        "expected exactly one gateway.toml ConfigMap in the test namespace, got {}",
        configs.len()
    );
    let config: toml::Value = toml::from_str(configs[0])
        .map_err(|error| testkit::Error::msg(format!("parse effective gateway TOML: {error}")))?;
    let kubernetes = &config["openshell"]["drivers"]["kubernetes"];
    testkit::ensure!(
        kubernetes["allow_driver_config"].as_bool() == Some(false),
        "effective Kubernetes config must disable caller driver config: {kubernetes}"
    );
    let admission = &kubernetes["resource_admission"];
    testkit::ensure!(
        admission["enabled"].as_bool() == Some(true),
        "effective Kubernetes image-mount admission must be enabled: {admission}"
    );
    testkit::ensure!(
        config["openshell"]["gateway"]["enable_sandbox_updates"].as_bool() == Some(true),
        "effective gateway config must enable the isolated stopped-sandbox update lane"
    );
    let rules = admission["image_mounts"]
        .as_array()
        .expect("effective image_mounts admission rules");
    testkit::ensure!(
        rules.len() == 2
            && rules.iter().any(|rule| {
                rule["workspace"].as_str() == Some("default")
                    && rule["registry"].as_str() == Some("mirror.gcr.io")
                    && rule["repository"].as_str() == Some("library/alpine")
                    && rule["digest"].as_str() == Some(ADMISSION_DIGEST)
            })
            && rules.iter().any(|rule| {
                rule["workspace"].as_str() == Some("default")
                    && rule["registry"].as_str() == Some("registry.k8s.io")
                    && rule["repository"].as_str() == Some("pause")
                    && rule["digest"].as_str() == Some(MISSING_IMAGE_DIGEST)
            }),
        "effective image-mount admission must approve only the fixture and missing-image test digests: {rules:?}"
    );
    Ok(())
}

async fn log_fixture_and_node_versions() -> testkit::Result {
    let nodes = kubectl_get("nodes").await?;
    let items = nodes["items"].as_array().expect("Kubernetes Node items");
    testkit::ensure!(
        !items.is_empty(),
        "Kubernetes returned no schedulable nodes"
    );
    eprintln!(
        "image-mount fixture: source=mirror.gcr.io/library/alpine:3.22 digest={ADMISSION_DIGEST}"
    );
    for node in items {
        let name = node["metadata"]["name"].as_str().unwrap_or("unknown");
        let info = &node["status"]["nodeInfo"];
        let kubernetes = info["kubeletVersion"].as_str().unwrap_or("unknown");
        let runtime = info["containerRuntimeVersion"]
            .as_str()
            .unwrap_or("unknown");
        eprintln!("image-mount node: name={name} kubernetes={kubernetes} runtime={runtime}");
        testkit::ensure!(
            kubernetes != "unknown" && runtime != "unknown",
            "Kubernetes node {name} did not report kubelet and container runtime versions"
        );
    }
    Ok(())
}

fn alpine_base_policy() -> proto::SandboxPolicy {
    let mut policy = testkit::policy::base();
    let filesystem = policy
        .filesystem
        .get_or_insert_with(proto::FilesystemPolicy::default);
    filesystem.read_only.push("/bin".to_string());
    policy
}

fn writable_mount_policy() -> proto::SandboxPolicy {
    let mut policy = alpine_base_policy();
    let filesystem = policy
        .filesystem
        .get_or_insert_with(proto::FilesystemPolicy::default);
    filesystem.read_write.push(MOUNT_TARGET.to_string());
    policy
}

async fn assert_harness_and_read_only_mount(
    sandbox: &testkit::Sandbox,
    expected_release: &str,
) -> testkit::Result {
    let script = READ_ONLY_PROOF
        .replace("{target}", MOUNT_TARGET)
        .replace("3.21.*", &format!("{expected_release}*"));
    let output = sandbox
        .exec([
            format!("{MOUNT_TARGET}/bin/busybox"),
            "sh".to_string(),
            "-c".to_string(),
            script,
        ])
        .await?;
    testkit::ensure!(
        output.exit_code == 0,
        "mounted harness failed (exit {}): stdout={} stderr={}",
        output.exit_code,
        output.stdout,
        output.stderr
    );
    testkit::ensure!(
        output.stdout.contains("fixture_mode=1777")
            && output
                .stdout
                .contains(&format!("primary_release={expected_release}"))
            && output.stdout.contains("read_only=verified"),
        "mounted harness did not report the expected fixture and primary-image checks: {}",
        output.stdout
    );
    Ok(())
}

async fn assert_cli_mount_rejected(
    cx: &Context,
    suffix: &str,
    image: &str,
    target: &str,
    expected_error: &str,
) -> testkit::Result {
    let mount = format!("image={image},target={target}");
    let builder = cx.cli_sandbox(suffix).image(PRIMARY_IMAGE).args([
        "--image-mount".to_string(),
        mount,
        "--detach".to_string(),
    ]);
    let name = builder.name().to_string();
    let output = builder.run().await?;
    let combined = format!("{}\n{}", output.stdout, output.stderr);
    let normalized = combined
        .replace('│', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    testkit::ensure!(
        output.exit_code != 0 && normalized.contains(expected_error),
        "expected create to fail with {expected_error:?}, got exit={} output={combined}",
        output.exit_code
    );
    testkit::ensure!(
        cx.client().get_sandbox(&name).await.is_err(),
        "rejected image-mount request created sandbox {name}"
    );
    Ok(())
}

async fn get_sandbox(
    client: &mut testkit::sdk::raw::AuthedGrpcClient,
    workspace: &str,
    name: &str,
) -> testkit::Result<proto::Sandbox> {
    Ok(client
        .get_sandbox(rpc(proto::GetSandboxRequest {
            workspace_scope: Some(proto::workspace_selector(workspace)),
            name: name.to_string(),
        }))
        .await?
        .into_inner()
        .sandbox
        .expect("sandbox response"))
}

async fn sandbox_resource(sandbox_id: &str) -> testkit::Result<serde_json::Value> {
    let selector = format!("openshell.ai/sandbox-id={sandbox_id}");
    let list =
        kubectl_get_with_args("sandboxes.agents.x-k8s.io", &["--selector", &selector]).await?;
    let items = list["items"].as_array().expect("Sandbox items");
    testkit::ensure!(
        items.len() == 1,
        "expected one Sandbox CR for {sandbox_id}, got {}",
        items.len()
    );
    Ok(items[0].clone())
}

async fn wait_for_missing_image_pull_event(digest: &str) -> testkit::Result<serde_json::Value> {
    testkit::poll_until(
        "Kubernetes warning event for the unavailable image digest",
        Duration::from_secs(90),
        Duration::from_secs(1),
        async || {
            let events = kubectl_get("events").await?;
            let items = events["items"].as_array().expect("Kubernetes Event items");
            if let Some(event) = items.iter().find(|event| {
                let message = event["message"].as_str().unwrap_or_default();
                let lowercase_message = message.to_ascii_lowercase();
                event["type"] == "Warning"
                    && message.contains(digest)
                    && (lowercase_message.contains("404")
                        || lowercase_message.contains("not found"))
            }) {
                return Ok(testkit::Poll::Ready(event.clone()));
            }
            Ok(testkit::Poll::Pending(format!(
                "no warning event mentions the unavailable image digest {digest}"
            )))
        },
    )
    .await
}

fn assert_attached_image_reference(resource: &serde_json::Value) -> testkit::Result {
    let volumes = resource["spec"]["podTemplate"]["spec"]["volumes"]
        .as_array()
        .expect("workload volumes");
    let (name, digest) = MOUNT_IMAGE
        .split_once('@')
        .expect("digest-pinned mount image");
    let repository = name.rsplit_once(':').expect("tagged mount image").0;
    let expected_reference = format!("{repository}@{digest}");
    testkit::ensure!(
        volumes
            .iter()
            .any(|volume| volume["image"]["reference"].as_str() == Some(&expected_reference)),
        "workload does not retain the expected image-volume digest: {volumes:?}"
    );
    Ok(())
}

async fn update_stopped_primary_image(
    client: &mut testkit::sdk::raw::AuthedGrpcClient,
    updates: &mut testkit::sdk::raw::AuthedSandboxUpdatesClient,
    workspace: &str,
    name: &str,
    image: &str,
) -> testkit::Result<proto::Sandbox> {
    for attempt in 0..20 {
        let current = get_sandbox(client, workspace, name).await?;
        let metadata = current.metadata.as_ref().expect("sandbox metadata");
        let status = current.status.as_ref().expect("sandbox status");
        testkit::ensure!(
            status.phase == proto::SandboxPhase::Stopped as i32,
            "image update requires a stopped sandbox, got phase {}",
            status.phase
        );
        testkit::ensure!(
            status
                .provisioning
                .as_ref()
                .is_none_or(|record| !record.driver_operation_pending),
            "cannot update while a previous driver operation is pending"
        );
        let request = proto::UpdateSandboxRequest {
            workspace_scope: Some(proto::workspace_selector(workspace)),
            name: name.to_string(),
            image: Some(image.to_string()),
            expected_resource_version: metadata.resource_version,
            request_id: uuid::Uuid::new_v4().to_string(),
            ..proto::UpdateSandboxRequest::default()
        };
        match updates.update_sandbox(rpc(request)).await {
            Ok(response) => {
                return Ok(response.into_inner().sandbox.expect("updated sandbox"));
            }
            Err(error) => {
                let conflict = error.code() == tonic::Code::Aborted
                    && testkit::sdk::SdkError::from_status(error.clone())
                        .error_details()
                        .is_some_and(|details| {
                            details.error_info().is_some_and(|info| {
                                info.domain == "openshell.nvidia.com"
                                    && info.reason == "RESOURCE_VERSION_CONFLICT"
                            })
                        });
                if conflict && attempt < 19 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                return Err(testkit::Error::msg(format!(
                    "update stopped sandbox {name} primary image: {error}"
                )));
            }
        }
    }
    Err(testkit::Error::msg(format!(
        "update stopped sandbox {name} primary image exhausted conflict retries"
    )))
}

/// The deployed gateway uses the narrow fixture admission rule and rejects caller driver config.
#[testkit::test]
async fn effective_gateway_policy_is_narrow_and_caller_config_is_disabled(
    cx: &mut Context,
) -> testkit::Result {
    assert_image_mount_support(cx).await?;
    assert_effective_gateway_policy().await?;
    log_fixture_and_node_versions().await
}

/// CLI image mounts execute from the attached image and fail writes with EROFS.
#[testkit::test]
async fn cli_image_mount_runs_fixture_and_proves_read_only(cx: &mut Context) -> testkit::Result {
    assert_image_mount_support(cx).await?;
    let policy = testkit::policy::to_yaml(&writable_mount_policy())?;
    let mount = format!("image={MOUNT_IMAGE},target={MOUNT_TARGET}");
    let sandbox = cx
        .cli_sandbox("cli")
        .image(PRIMARY_IMAGE)
        .policy_yaml(policy)
        .args(["--image-mount".to_string(), mount])
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    assert_harness_and_read_only_mount(&sandbox, "3.21.").await
}

/// The curated Rust SDK creates and executes an admitted image mount.
#[testkit::test]
async fn rust_sdk_image_mount_runs_fixture_and_proves_read_only(
    cx: &mut Context,
) -> testkit::Result {
    assert_image_mount_support(cx).await?;
    let sandbox = cx
        .sandbox("sdk")
        .image(PRIMARY_IMAGE)
        .command(["sleep", "infinity"])
        .policy(writable_mount_policy())
        .spec(|spec| {
            spec.image_mounts.push(testkit::sdk::ImageMount {
                image: MOUNT_IMAGE.to_string(),
                target: MOUNT_TARGET.to_string(),
            });
        })
        .create_ready()
        .await?;
    assert_harness_and_read_only_mount(&sandbox, "3.21.").await
}

/// Admission rejects a different digest, repository, and workspace before creating resources.
#[testkit::test]
async fn image_mount_admission_is_scoped_to_workspace_repository_and_digest(
    cx: &mut Context,
) -> testkit::Result {
    assert_image_mount_support(cx).await?;
    let rejected = "not approved for workspace 'default'";
    let wrong_digest = format!("mirror.gcr.io/library/alpine:3.22@{UNAPPROVED_DIGEST}");
    assert_cli_mount_rejected(cx, "dgst", &wrong_digest, MOUNT_TARGET, rejected).await?;
    let wrong_repository = format!("mirror.gcr.io/library/busybox:1.36@{UNAPPROVED_DIGEST}");
    assert_cli_mount_rejected(cx, "repo", &wrong_repository, MOUNT_TARGET, rejected).await?;

    let gateway = Gateway::from_env()?.connect().await?;
    let workspace = cx.name("other");
    gateway
        .create_workspace(&workspace, std::collections::HashMap::new())
        .await?;
    let cleanup_gateway = gateway.clone();
    let cleanup_workspace = workspace.clone();
    cx.on_cleanup(
        format!("delete image-mount workspace {workspace}"),
        async move || {
            cleanup_gateway
                .delete_workspace(
                    &cleanup_workspace,
                    testkit::sdk::DeleteOptions {
                        allow_missing: true,
                    },
                )
                .await?;
            Ok(())
        },
    );
    let scoped = gateway.workspace(&workspace);
    let sandbox_name = cx.name("wsmt");
    let cleanup_client = scoped.clone();
    let cleanup_name = sandbox_name.clone();
    cx.on_cleanup(
        format!("delete sandbox {sandbox_name} from {workspace}"),
        async move || {
            cleanup_client
                .delete_sandbox(
                    &cleanup_name,
                    testkit::sdk::DeleteOptions {
                        allow_missing: true,
                    },
                )
                .await?;
            cleanup_client
                .wait_deleted(&cleanup_name, testkit::CLEANUP_TIMEOUT, None)
                .await?;
            Ok(())
        },
    );
    let result = scoped
        .create_sandbox(testkit::sdk::SandboxSpec {
            name: Some(sandbox_name.clone()),
            image: Some(PRIMARY_IMAGE.to_string()),
            image_mounts: vec![testkit::sdk::ImageMount {
                image: MOUNT_IMAGE.to_string(),
                target: MOUNT_TARGET.to_string(),
            }],
            ..testkit::sdk::SandboxSpec::default()
        })
        .await;
    let Err(error) = result else {
        return Err(testkit::Error::msg(format!(
            "image mount was admitted in unapproved workspace {workspace}"
        )));
    };
    testkit::ensure!(
        error
            .to_string()
            .contains(&format!("not approved for workspace '{workspace}'")),
        "unexpected workspace admission error: {error}"
    );
    testkit::ensure!(
        scoped.get_sandbox(&sandbox_name).await.is_err(),
        "workspace-denied image mount created sandbox {sandbox_name}"
    );
    Ok(())
}

/// An admitted but unavailable image digest produces a Kubernetes pull failure.
#[testkit::test]
async fn image_mount_missing_digest_reports_pull_failure(cx: &mut Context) -> testkit::Result {
    assert_image_mount_support(cx).await?;
    let sandbox = cx
        .sandbox("miss")
        .image(PRIMARY_IMAGE)
        .command(["sleep", "infinity"])
        .policy(writable_mount_policy())
        .spec(|spec| {
            spec.image_mounts.push(testkit::sdk::ImageMount {
                image: MISSING_IMAGE.to_string(),
                target: MOUNT_TARGET.to_string(),
            });
        })
        .create()
        .await?;
    let resource = sandbox_resource(sandbox.id()).await?;
    let volumes = resource["spec"]["podTemplate"]["spec"]["volumes"]
        .as_array()
        .expect("workload volumes");
    testkit::ensure!(
        volumes.iter().any(|volume| {
            volume["image"]["reference"].as_str()
                == Some("registry.k8s.io/pause@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
        }),
        "unavailable image digest was not persisted in the workload: {volumes:?}"
    );
    let event = wait_for_missing_image_pull_event(MISSING_IMAGE_DIGEST).await?;
    eprintln!(
        "image-mount missing digest pull failure: reason={} message={}",
        event["reason"].as_str().unwrap_or("unknown"),
        event["message"].as_str().unwrap_or("unknown")
    );
    Ok(())
}

/// Runtime path checks reject control paths and the PVC-backed workspace root.
#[testkit::test]
async fn image_mount_rejects_protected_and_workspace_volume_targets(
    cx: &mut Context,
) -> testkit::Result {
    assert_image_mount_support(cx).await?;
    assert_cli_mount_rejected(
        cx,
        "prot",
        MOUNT_IMAGE,
        "/run",
        "conflicts with reserved OpenShell path",
    )
    .await?;
    assert_cli_mount_rejected(
        cx,
        "pvc",
        MOUNT_IMAGE,
        "/sandbox",
        "reserved for the OpenShell workspace",
    )
    .await
}

/// A policy without the target grant cannot read or execute the mounted image.
#[testkit::test]
async fn image_mount_target_remains_inaccessible_without_policy_grant(
    cx: &mut Context,
) -> testkit::Result {
    assert_image_mount_support(cx).await?;
    let sandbox = cx
        .sandbox("ngrt")
        .image(PRIMARY_IMAGE)
        .command(["sleep", "infinity"])
        .policy(alpine_base_policy())
        .spec(|spec| {
            spec.image_mounts.push(testkit::sdk::ImageMount {
                image: MOUNT_IMAGE.to_string(),
                target: MOUNT_TARGET.to_string(),
            });
        })
        .create_ready()
        .await?;
    let read = sandbox
        .exec(["/bin/cat", "/opt/agent-tools/etc/alpine-release"])
        .await?;
    testkit::ensure!(
        read.exit_code != 0
            && read
                .stderr
                .to_ascii_lowercase()
                .contains("permission denied"),
        "mounted image content was readable without filesystem policy for {MOUNT_TARGET}: {read:?}"
    );
    let execute = sandbox
        .exec([format!("{MOUNT_TARGET}/bin/busybox"), "true".to_string()])
        .await;
    match execute {
        Ok(output) => testkit::ensure!(
            output.exit_code != 0
                && output
                    .stderr
                    .to_ascii_lowercase()
                    .contains("permission denied"),
            "mounted executable ran without filesystem policy for {MOUNT_TARGET}: {output:?}"
        ),
        Err(error) => testkit::ensure!(
            error
                .to_string()
                .to_ascii_lowercase()
                .contains("permission denied"),
            "mounted executable failed for an unexpected reason: {error}"
        ),
    }
    Ok(())
}

/// Stop/start and primary-image replacement preserve the mounted digest and workspace data.
#[testkit::test]
async fn image_mount_persists_through_restart_and_primary_image_update(
    cx: &mut Context,
) -> testkit::Result {
    assert_image_mount_support(cx).await?;
    let selected = Gateway::from_env()?;
    let workspace = selected.workspace.as_str();
    let connected = selected.connect().await?;
    let mut grpc = connected.raw_grpc();
    let info = grpc
        .get_gateway_info(rpc(proto::GetGatewayInfoRequest {}))
        .await?
        .into_inner();
    testkit::ensure!(
        info.extensions.iter().any(|extension| {
            extension
                .supported_capabilities
                .iter()
                .any(|value| value == "openshell.compute.update-sandbox-configuration")
        }),
        "Kubernetes gateway does not advertise stopped-sandbox image updates"
    );
    let mut updates = connected.raw_sandbox_updates();
    let sandbox = cx
        .sandbox("life")
        .image(PRIMARY_IMAGE)
        .command(["sleep", "infinity"])
        .policy(writable_mount_policy())
        .spec(|spec| {
            spec.image_mounts.push(testkit::sdk::ImageMount {
                image: MOUNT_IMAGE.to_string(),
                target: MOUNT_TARGET.to_string(),
            });
        })
        .create_ready()
        .await?;
    let initial = get_sandbox(&mut grpc, workspace, sandbox.name()).await?;
    let sandbox_id = &initial.metadata.as_ref().expect("metadata").id;
    let before = sandbox_resource(sandbox_id).await?;
    assert_attached_image_reference(&before)?;
    let sentinel = uuid::Uuid::new_v4().to_string();
    let write_marker = format!("printf '%s' '{sentinel}' > /sandbox/image-mount-lifecycle");
    sandbox.exec(["/bin/sh", "-c", &write_marker]).await?;
    assert_harness_and_read_only_mount(&sandbox, "3.21.").await?;

    sandbox.stop().await?;
    sandbox.start().await?;
    assert_harness_and_read_only_mount(&sandbox, "3.21.").await?;
    testkit::ensure!(
        sandbox
            .exec(["/bin/cat", "/sandbox/image-mount-lifecycle"])
            .await?
            .stdout
            == sentinel,
        "workspace data changed across stop/start"
    );
    let restarted = sandbox_resource(sandbox_id).await?;
    assert_attached_image_reference(&restarted)?;

    sandbox.stop().await?;
    let updated = update_stopped_primary_image(
        &mut grpc,
        &mut updates,
        workspace,
        sandbox.name(),
        MOUNT_IMAGE,
    )
    .await?;
    testkit::ensure!(
        updated
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .is_some_and(|template| template.image == MOUNT_IMAGE),
        "gateway did not persist the replacement primary image"
    );
    sandbox.start().await?;
    assert_harness_and_read_only_mount(&sandbox, "3.22.").await?;
    testkit::ensure!(
        sandbox
            .exec(["/bin/cat", "/sandbox/image-mount-lifecycle"])
            .await?
            .stdout
            == sentinel,
        "workspace data changed across primary-image replacement"
    );
    let after = sandbox_resource(sandbox_id).await?;
    assert_attached_image_reference(&after)?;
    let primary = after["spec"]["podTemplate"]["spec"]["containers"]
        .as_array()
        .expect("workload containers")
        .iter()
        .find(|container| container["name"] == "agent")
        .expect("agent container");
    testkit::ensure!(
        primary["image"].as_str() == Some(MOUNT_IMAGE),
        "workload primary image was not replaced: {primary}"
    );
    Ok(())
}

/// Saved templates retain their image mount when creating an executable sandbox.
#[testkit::test]
async fn saved_template_preserves_and_runs_image_mount(cx: &mut Context) -> testkit::Result {
    assert_image_mount_support(cx).await?;
    let template_name = cx.name("imtpl");
    let cleanup_client = cx.client().clone();
    let cleanup_name = template_name.clone();
    cx.on_cleanup(
        format!("delete sandbox template {template_name}"),
        async move || {
            cleanup_client
                .delete_sandbox_template(
                    &cleanup_name,
                    testkit::sdk::DeleteOptions {
                        allow_missing: true,
                    },
                )
                .await?;
            Ok(())
        },
    );

    let template = proto::SandboxWorkloadTemplate {
        metadata: Some(proto::datamodel::v1::ObjectMeta {
            name: template_name.clone(),
            ..proto::datamodel::v1::ObjectMeta::default()
        }),
        spec: Some(proto::SandboxWorkloadTemplateSpec {
            workload: Some(proto::SandboxWorkloadConfig {
                image: PRIMARY_IMAGE.to_string(),
                image_mounts: vec![proto::datamodel::v1::ImageMount {
                    image: MOUNT_IMAGE.to_string(),
                    target: MOUNT_TARGET.to_string(),
                }],
                ..proto::SandboxWorkloadConfig::default()
            }),
            ..proto::SandboxWorkloadTemplateSpec::default()
        }),
    };
    cx.client().create_sandbox_template(template).await?;
    let stored = cx.client().get_sandbox_template(&template_name).await?;
    let stored_mounts = &stored
        .spec
        .as_ref()
        .expect("saved template spec")
        .workload
        .as_ref()
        .expect("saved template workload")
        .image_mounts;
    testkit::ensure!(
        stored_mounts.len() == 1
            && stored_mounts[0].image == MOUNT_IMAGE
            && stored_mounts[0].target == MOUNT_TARGET,
        "saved template did not retain its image mount: {stored_mounts:?}"
    );

    let sandbox_name = cx.name("from");
    cx.track(&sandbox_name);
    cx.client()
        .create_sandbox_from_template(testkit::sdk::SandboxTemplateCreateSpec {
            name: Some(sandbox_name.clone()),
            template_name,
            command: vec!["sleep".into(), "infinity".into()],
            policy: Some(writable_mount_policy()),
            ..testkit::sdk::SandboxTemplateCreateSpec::default()
        })
        .await?;
    let sandbox = cx.adopt(&sandbox_name).await?;
    sandbox.wait_ready().await?;
    assert_harness_and_read_only_mount(&sandbox, "3.21.").await
}
