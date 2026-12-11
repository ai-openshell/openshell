// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Gateway-wide Cedar policies: acceptance, composition with Cedar
//! sandboxes, and isolation from YAML sandboxes.

use super::*;
use crate::auth::identity::{Identity, IdentityProvider};
use crate::auth::principal::{Principal, UserPrincipal};
use crate::grpc::test_support::test_server_state;
use openshell_core::proto::CedarPolicy;

const GLOBAL_PYPI: &str = r#"@id("fleet/pypi")
permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"pypi.org:443"
);"#;

const GLOBAL_OPT: &str = r#"@id("fleet/opt")
permit (
    principal,
    action == Sandbox::Action::"ReadFile",
    resource in Sandbox::FilesystemPath::"/opt"
);"#;

const SANDBOX_GITHUB: &str = r#"@id("github/connect")
permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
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

async fn set_global(state: &Arc<ServerState>, policy: ProtoSandboxPolicy) -> Result<(), Status> {
    handle_update_config(
        state,
        operator(Request::new(UpdateConfigRequest {
            global: true,
            policy: Some(policy),
            ..Default::default()
        })),
    )
    .await
    .map(|_| ())
}

async fn delete_global(state: &Arc<ServerState>) -> Result<(), Status> {
    handle_update_config(
        state,
        operator(Request::new(UpdateConfigRequest {
            global: true,
            setting_key: POLICY_SETTING_KEY.to_string(),
            delete_setting: true,
            ..Default::default()
        })),
    )
    .await
    .map(|_| ())
}

async fn add_sandbox(state: &Arc<ServerState>, id: &str, name: &str, policy: ProtoSandboxPolicy) {
    state
        .store
        .put_message(&tests::test_sandbox(id, name, policy, vec![]))
        .await
        .unwrap();
}

async fn delivered(state: &Arc<ServerState>, id: &str, name: &str) -> ProtoSandboxPolicy {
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
    .policy
    .expect("delivered policy")
}

#[tokio::test]
async fn a_global_cedar_policy_is_composed_into_cedar_sandboxes_only() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-cedar", "cedar", cedar(SANDBOX_GITHUB)).await;
    add_sandbox(
        &state,
        "sb-yaml",
        "yaml",
        tests::test_policy_with_rule("base", "api.example.com"),
    )
    .await;

    set_global(&state, cedar(GLOBAL_PYPI))
        .await
        .expect("global Cedar accepted");

    let composed = delivered(&state, "sb-cedar", "cedar").await;
    let source = composed.cedar_source();
    assert!(source.contains("fleet/pypi"), "{source}");
    assert!(source.contains("github/connect"), "{source}");

    let yaml = delivered(&state, "sb-yaml", "yaml").await;
    assert!(!yaml.is_cedar());
    assert!(yaml.network_policies.contains_key("base"));
}

#[tokio::test]
async fn a_cedar_sandbox_never_receives_the_global_yaml_policy() {
    let state = test_server_state().await;
    set_global(
        &state,
        tests::test_policy_with_rule("global", "global.example.com"),
    )
    .await
    .expect("global YAML accepted");
    add_sandbox(&state, "sb-cedar", "cedar", cedar(SANDBOX_GITHUB)).await;

    let policy = delivered(&state, "sb-cedar", "cedar").await;
    assert!(policy.is_cedar());
    assert!(policy.cedar_source().contains("github/connect"));
    assert!(policy.network_policies.is_empty());
}

#[tokio::test]
async fn a_global_cedar_policy_carries_only_cedar_text() {
    let state = test_server_state().await;

    let mut with_process = cedar(GLOBAL_PYPI);
    with_process.process = Some(openshell_core::proto::ProcessPolicy {
        run_as_user: "sandbox".to_string(),
        run_as_group: "sandbox".to_string(),
    });
    let error = set_global(&state, with_process).await.unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert!(error.message().contains("process"), "{}", error.message());

    let unnamed = "permit (principal, action == Sandbox::Action::\"NetworkConnect\", \
                   resource == Sandbox::NetworkEndpoint::\"pypi.org:443\");";
    set_global(&state, cedar(unnamed))
        .await
        .expect("policy ids are optional");
}

/// Inspects api.github.com as REST.
const GLOBAL_GITHUB_REST: &str = r#"@protocol("rest")
permit (
    principal,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
)
when { context.method == "GET" };"#;

/// Inspects api.github.com as GraphQL.
const SANDBOX_GITHUB_GRAPHQL: &str = r#"@protocol("graphql")
permit (
    principal,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
);"#;

#[tokio::test]
async fn a_global_cedar_policy_that_breaks_a_sandbox_composition_is_rejected() {
    let state = test_server_state().await;
    let own = format!("{SANDBOX_GITHUB}\n{SANDBOX_GITHUB_GRAPHQL}");
    add_sandbox(&state, "sb-cedar", "cedar", cedar(&own)).await;

    let error = set_global(&state, cedar(GLOBAL_GITHUB_REST))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert!(
        error.message().contains("default/cedar"),
        "{}",
        error.message()
    );
    assert!(error.message().contains("protocol"), "{}", error.message());
}

#[tokio::test]
async fn a_sandbox_update_is_composed_with_the_global_cedar_policy() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-cedar", "cedar", cedar(SANDBOX_GITHUB)).await;
    set_global(&state, cedar(GLOBAL_GITHUB_REST)).await.unwrap();

    let update = |source: String| {
        handle_update_config(
            &state,
            operator(Request::new(UpdateConfigRequest {
                sandbox: "cedar".to_string(),
                workspace_scope: Some(openshell_core::proto::workspace_selector(
                    "default".to_string(),
                )),
                policy: Some(cedar(&source)),
                ..Default::default()
            })),
        )
    };

    let error = update(format!("{SANDBOX_GITHUB}\n{SANDBOX_GITHUB_GRAPHQL}"))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert!(error.message().contains("protocol"), "{}", error.message());

    let widened = format!(
        "{SANDBOX_GITHUB}\n{}",
        SANDBOX_GITHUB
            .replace("github/connect", "github/uploads")
            .replace("api.github.com", "uploads.github.com")
    );
    update(widened)
        .await
        .expect("a gateway-wide Cedar policy does not block the sandbox's own edits");
    let source = delivered(&state, "sb-cedar", "cedar").await;
    assert!(source.cedar_source().contains("uploads.github.com"));
    assert!(source.cedar_source().contains("@protocol(\"rest\")"));
}

#[tokio::test]
async fn removing_a_global_filesystem_grant_from_existing_sandboxes_is_rejected() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-cedar", "cedar", cedar(SANDBOX_GITHUB)).await;
    set_global(&state, cedar(GLOBAL_OPT))
        .await
        .expect("adding a grant is allowed");

    let error = delete_global(&state).await.unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert!(error.message().contains("/opt"), "{}", error.message());
    assert!(
        delivered(&state, "sb-cedar", "cedar")
            .await
            .cedar_source()
            .contains("fleet/opt"),
        "the rejected delete leaves the global policy in force"
    );
}

#[tokio::test]
async fn replacing_the_global_policy_with_the_other_format_is_rejected() {
    let state = test_server_state().await;
    let yaml = tests::test_policy_with_rule("global", "global.example.com");
    set_global(&state, yaml.clone())
        .await
        .expect("global YAML accepted");

    let error = set_global(&state, cedar(GLOBAL_PYPI))
        .await
        .expect_err("a Cedar policy does not replace a YAML one");
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert!(
        error.message().contains("Delete it first"),
        "{}",
        error.message()
    );

    delete_global(&state).await.expect("deleted");
    set_global(&state, cedar(GLOBAL_PYPI))
        .await
        .expect("accepted once the YAML policy is deleted");

    let error = set_global(&state, yaml)
        .await
        .expect_err("a YAML policy does not replace a Cedar one");
    assert_eq!(error.code(), Code::FailedPrecondition);
    set_global(&state, cedar(GLOBAL_OPT))
        .await
        .expect("a Cedar policy replaces a Cedar one");
}

#[tokio::test]
async fn global_forbids_are_delivered_as_guardrails() {
    let state = test_server_state().await;
    add_sandbox(&state, "sb-cedar", "cedar", cedar(SANDBOX_GITHUB)).await;
    let global = format!(
        r#"{GLOBAL_PYPI}

@id("fleet/no-hooks")
forbid (
    principal,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
) when {{ context.path like("/repos/*/*/hooks/**", "/") }};"#
    );
    set_global(&state, cedar(&global))
        .await
        .expect("global Cedar accepted");

    let source = delivered(&state, "sb-cedar", "cedar")
        .await
        .cedar_source()
        .to_string();
    assert_eq!(source.matches("@guardrail").count(), 1, "{source}");
    assert!(
        source.contains("@guardrail\n@id(\"fleet/no-hooks\")"),
        "{source}"
    );
    assert!(source.contains("github/connect"), "{source}");
}
