// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "e2e-kubernetes-workspace-empty-dir")]

//! Kubernetes `workspace_volume = "empty_dir"` coverage.
//!
//! Runs against a gateway deployed with
//! `deploy/helm/openshell/ci/values-workspace-empty-dir.yaml`. Proves that a
//! sandbox gets a size-capped `emptyDir` workspace with no PVC, that the
//! workspace is usable, and that it is reset by a stop and start.

mod shared_supervisor;

use std::time::Duration;

use openshell_e2e::harness::cli::{run_cli, wait_for_sandbox_phase};
use openshell_e2e::harness::sandbox::SandboxGuard;
use shared_supervisor::{kubectl_json, sandbox_resource};

const WORKSPACE_VOLUME: &str = "workspace";
const WORKSPACE_SIZE: &str = "1Gi";
const MARKER: &str = "/sandbox/empty-dir-e2e-marker";

fn workspace_volume(volumes: &serde_json::Value) -> serde_json::Value {
    volumes
        .as_array()
        .into_iter()
        .flatten()
        .find(|volume| volume["name"] == WORKSPACE_VOLUME)
        .cloned()
        .unwrap_or_else(|| panic!("no workspace volume in {volumes}"))
}

async fn workload_pod(namespace: &str, sandbox_cr: &str) -> serde_json::Value {
    let pods = kubectl_json(&["get", "pods", "-n", namespace, "-o", "json"]).await;
    pods["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|pod| {
            pod["metadata"]["ownerReferences"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|owner| owner["kind"] == "Sandbox" && owner["name"] == sandbox_cr)
        })
        .cloned()
        .unwrap_or_else(|| panic!("no pod owned by Sandbox {sandbox_cr} in {namespace}"))
}

#[tokio::test]
async fn empty_dir_workspace_has_no_pvc_and_resets_on_restart() {
    let sandbox = SandboxGuard::create(&[
        "--",
        "sh",
        "-c",
        &format!("echo kept > {MARKER} && cat {MARKER}"),
    ])
    .await
    .expect("create sandbox with an empty_dir workspace");
    assert!(
        sandbox.create_output.contains("kept"),
        "/sandbox must be writable:\n{}",
        sandbox.create_output
    );

    let resource = sandbox_resource(&sandbox.name).await;
    let namespace = resource["metadata"]["namespace"].as_str().unwrap();
    let cr_name = resource["metadata"]["name"].as_str().unwrap();
    assert!(
        resource["spec"].get("volumeClaimTemplates").is_none(),
        "empty_dir must not declare volumeClaimTemplates: {}",
        resource["spec"]
    );

    let pod = workload_pod(namespace, cr_name).await;
    let volume = workspace_volume(&pod["spec"]["volumes"]);
    assert_eq!(volume["emptyDir"]["sizeLimit"], WORKSPACE_SIZE, "{volume}");
    let agent = pod["spec"]["containers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|container| container["name"] == "agent")
        .expect("agent container");
    assert_eq!(
        agent["resources"]["requests"]["ephemeral-storage"], WORKSPACE_SIZE,
        "opt-in must reserve the workspace size: {}",
        agent["resources"]
    );

    let claims = kubectl_json(&["get", "pvc", "-n", namespace, "-o", "json"]).await;
    let leaked: Vec<&str> = claims["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|claim| claim["metadata"]["name"].as_str())
        .filter(|name| name.contains(cr_name))
        .collect();
    assert!(
        leaked.is_empty(),
        "empty_dir must not create PVCs: {leaked:?}"
    );

    let (output, code) = run_cli(&["sandbox", "stop", &sandbox.name]).await;
    assert_eq!(code, 0, "stop sandbox:\n{output}");
    wait_for_sandbox_phase(&sandbox.name, "Stopped", Duration::from_mins(3))
        .await
        .expect("sandbox stops");
    let (output, code) = run_cli(&["sandbox", "start", &sandbox.name]).await;
    assert_eq!(code, 0, "start sandbox:\n{output}");
    wait_for_sandbox_phase(&sandbox.name, "Ready", Duration::from_mins(3))
        .await
        .expect("sandbox restarts");

    let after = sandbox
        .exec(&[
            "sh",
            "-c",
            &format!("test -e {MARKER} && echo present || echo absent"),
        ])
        .await
        .expect("exec after restart");
    assert!(
        after.contains("absent"),
        "empty_dir workspace must reset on restart:\n{after}"
    );
}
