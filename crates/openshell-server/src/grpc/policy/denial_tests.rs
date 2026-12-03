// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Network denials of Cedar sandboxes: storage, composition at delivery, and
//! rejection everywhere they do not apply.

use super::*;
use crate::auth::identity::{Identity, IdentityProvider};
use crate::auth::principal::{Principal, UserPrincipal};
use crate::grpc::test_support::test_server_state;
use openshell_core::proto::{
    CedarPolicy, DenyNetworkRequests, PolicyMergeOperation, RemoveNetworkEndpoint,
    policy_merge_operation,
};

const SANDBOX_GITHUB: &str = r#"permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
);"#;

const GLOBAL_PYPI: &str = r#"permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"pypi.org:443"
);"#;

fn cedar(source: &str) -> ProtoSandboxPolicy {
    ProtoSandboxPolicy {
        version: 1,
        cedar_policy: Some(CedarPolicy {
            source: source.to_string(),
        }),
        ..Default::default()
    }
}

fn operator<T>(mut request: Request<T>) -> Request<T> {
    request
        .extensions_mut()
        .insert(Principal::User(UserPrincipal {
            identity: Identity {
                subject: "test-operator".to_string(),
                display_name: None,
                roles: vec![],
                scopes: vec![],
                provider: IdentityProvider::Oidc,
            },
        }));
    request
}

async fn add_sandbox(state: &Arc<ServerState>, id: &str, name: &str, policy: ProtoSandboxPolicy) {
    state
        .store
        .put_message(&tests::test_sandbox(id, name, policy, vec![]))
        .await
        .unwrap();
}

fn deny(host: &str, port: u32, binary: Option<&str>) -> PolicyMergeOperation {
    PolicyMergeOperation {
        operation: Some(policy_merge_operation::Operation::DenyRequests(
            DenyNetworkRequests {
                host: host.to_string(),
                port,
                binary_path: binary.map(str::to_string),
            },
        )),
    }
}

async fn update(
    state: &Arc<ServerState>,
    sandbox: &str,
    operations: Vec<PolicyMergeOperation>,
) -> Result<UpdateConfigResponse, Status> {
    handle_update_config(
        state,
        operator(Request::new(UpdateConfigRequest {
            sandbox: sandbox.to_string(),
            workspace_scope: Some(openshell_core::proto::workspace_selector("default")),
            merge_operations: operations,
            ..Default::default()
        })),
    )
    .await
    .map(Response::into_inner)
}

async fn delivered(state: &Arc<ServerState>, id: &str, name: &str) -> GetSandboxConfigResponse {
    handle_get_sandbox_config(
        state,
        tests::with_sandbox(
            Request::new(GetSandboxConfigRequest {
                name: name.to_string(),
                supported_capabilities: vec![
                    openshell_core::extension_protocol::POLICY_CEDAR_V1.to_string(),
                ],
                ..Default::default()
            }),
            id,
        ),
    )
    .await
    .expect("sandbox config")
    .into_inner()
}

fn forbids(source: &str) -> usize {
    source.matches("forbid (").count()
}

#[tokio::test]
async fn a_denial_is_composed_into_the_delivered_policy_without_a_revision() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-1", "dev", cedar(SANDBOX_GITHUB)).await;
    let before = delivered(&state, "sb-1", "dev").await;

    let response = update(
        &state,
        "dev",
        vec![deny("API.GitHub.com", 443, Some("/usr/bin/gh"))],
    )
    .await
    .expect("denial accepted");
    assert_eq!(response.version, before.version);

    let after = delivered(&state, "sb-1", "dev").await;
    let source = after.policy.as_ref().expect("policy").cedar_source();
    assert_eq!(forbids(source), 2, "{source}");
    assert!(source.contains("api.github.com:443"), "{source}");
    assert!(source.contains("/usr/bin/gh"), "{source}");
    assert_eq!(after.version, before.version);
    assert_ne!(after.policy_hash, before.policy_hash);
}

#[tokio::test]
async fn the_same_denial_twice_is_stored_once() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-1", "dev", cedar(SANDBOX_GITHUB)).await;
    update(&state, "dev", vec![deny("api.github.com", 443, None)])
        .await
        .expect("first");
    let first = delivered(&state, "sb-1", "dev").await;
    update(
        &state,
        "dev",
        vec![
            deny("api.github.com", 443, None),
            deny("api.github.com", 443, None),
        ],
    )
    .await
    .expect("again");
    let second = delivered(&state, "sb-1", "dev").await;
    assert_eq!(first.policy_hash, second.policy_hash);
    assert_eq!(
        forbids(second.policy.as_ref().expect("policy").cedar_source()),
        2
    );
}

#[tokio::test]
async fn a_denial_overrides_a_gateway_wide_grant() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-1", "dev", cedar(SANDBOX_GITHUB)).await;
    handle_update_config(
        &state,
        operator(Request::new(UpdateConfigRequest {
            global: true,
            policy: Some(cedar(GLOBAL_PYPI)),
            ..Default::default()
        })),
    )
    .await
    .expect("global Cedar accepted");
    update(&state, "dev", vec![deny("pypi.org", 443, None)])
        .await
        .expect("denial accepted");

    let policy = delivered(&state, "sb-1", "dev")
        .await
        .policy
        .expect("policy");
    let source = policy.cedar_source();
    let permit = source.find("pypi.org:443").expect("global grant composed");
    let forbid = source.find("forbid (").expect("denial composed");
    assert!(permit < forbid, "denials come last: {source}");
}

#[tokio::test]
async fn a_sandbox_recreated_under_the_same_name_has_no_denials() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-old", "dev", cedar(SANDBOX_GITHUB)).await;
    update(&state, "dev", vec![deny("api.github.com", 443, None)])
        .await
        .expect("denial accepted");

    state
        .store
        .delete(Sandbox::object_type(), "sb-old")
        .await
        .expect("delete sandbox");
    add_sandbox(&state, "sb-new", "dev", cedar(SANDBOX_GITHUB)).await;

    let policy = delivered(&state, "sb-new", "dev")
        .await
        .policy
        .expect("policy");
    assert_eq!(
        forbids(policy.cedar_source()),
        0,
        "{}",
        policy.cedar_source()
    );
}

#[tokio::test]
async fn a_yaml_sandbox_rejects_a_denial() {
    let state = test_server_state().await;
    add_sandbox(
        &state,
        "sb-1",
        "dev",
        tests::test_policy_with_rule("base", "api.example.com"),
    )
    .await;
    let error = update(&state, "dev", vec![deny("api.example.com", 443, None)])
        .await
        .expect_err("YAML takes no denials");
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert!(
        error.message().contains("only a Cedar policy"),
        "{}",
        error.message()
    );
}

#[tokio::test]
async fn a_cedar_sandbox_rejects_other_operations() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-1", "dev", cedar(SANDBOX_GITHUB)).await;
    let remove = PolicyMergeOperation {
        operation: Some(policy_merge_operation::Operation::RemoveEndpoint(
            RemoveNetworkEndpoint {
                rule_name: String::new(),
                host: "api.github.com".to_string(),
                port: 443,
            },
        )),
    };
    let error = update(
        &state,
        "dev",
        vec![deny("api.github.com", 443, None), remove],
    )
    .await
    .expect_err("only denials");
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert!(
        error.message().contains("only deny operations"),
        "{}",
        error.message()
    );

    // Nothing was stored from the rejected update.
    let policy = delivered(&state, "sb-1", "dev")
        .await
        .policy
        .expect("policy");
    assert_eq!(forbids(policy.cedar_source()), 0);
}

#[tokio::test]
async fn a_denial_that_cannot_be_stated_exactly_is_refused() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-1", "dev", cedar(SANDBOX_GITHUB)).await;
    for operation in [
        deny("*.github.com", 443, None),
        deny("api.github.com", 0, None),
        deny("api.github.com", 70_000, None),
        deny("api.github.com", 443, Some("gh")),
        deny("api.github.com", 443, Some("")),
    ] {
        let error = update(&state, "dev", vec![operation])
            .await
            .expect_err("refused");
        assert_eq!(
            error.code(),
            Code::InvalidArgument,
            "{}",
            error.message()
        );
        assert!(
            !error.message().contains("workspace"),
            "{}",
            error.message()
        );
    }
}

#[tokio::test]
async fn a_sandbox_holds_a_bounded_number_of_denials() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-1", "dev", cedar(SANDBOX_GITHUB)).await;
    let ports = 1..=u32::try_from(denials::MAX_DENIALS_PER_SANDBOX).unwrap();
    update(
        &state,
        "dev",
        ports
            .map(|port| deny("api.github.com", port, None))
            .collect(),
    )
    .await
    .expect("up to the cap");
    let error = update(&state, "dev", vec![deny("pypi.org", 443, None)])
        .await
        .expect_err("over the cap");
    assert_eq!(error.code(), Code::ResourceExhausted);
    // A denial the sandbox already has is not counted again.
    update(&state, "dev", vec![deny("api.github.com", 1, None)])
        .await
        .expect("already held");
}
