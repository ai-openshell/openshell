// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A gateway built without Cedar support over a store where a development
//! gateway set a gateway-wide Cedar policy.

use super::*;
use crate::auth::identity::{Identity, IdentityProvider};
use crate::auth::principal::{Principal, UserPrincipal};
use crate::grpc::test_support::test_server_state;
use openshell_core::proto::CedarPolicy;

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

/// Stores a gateway-wide Cedar policy as a development gateway would.
async fn store_global_cedar(state: &Arc<ServerState>) {
    let policy = ProtoSandboxPolicy {
        version: 1,
        cedar_policy: Some(CedarPolicy {
            source: r#"forbid (principal, action, resource == Sandbox::NetworkEndpoint::"169.254.169.254:80");"#
                .to_string(),
        }),
        ..Default::default()
    };
    let mut settings = load_global_settings(state.store.as_ref()).await.unwrap();
    upsert_setting_value(
        &mut settings.settings,
        POLICY_SETTING_KEY,
        StoredSettingValue::Bytes(hex::encode(policy.encode_to_vec())),
    );
    save_global_settings(state.store.as_ref(), &settings)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_stored_global_cedar_policy_leaves_yaml_sandboxes_served() {
    let state = test_server_state().await;
    state
        .store
        .put_message(&tests::test_sandbox(
            "sb-yaml",
            "yaml",
            tests::test_policy_with_rule("base", "api.example.com"),
            vec![],
        ))
        .await
        .unwrap();
    store_global_cedar(&state).await;

    validate_provider_composition_startup_preflight(&state)
        .await
        .expect("startup preflight passes");

    let config = handle_get_sandbox_config(
        &state,
        tests::with_sandbox(
            Request::new(GetSandboxConfigRequest {
                name: "yaml".to_string(),
                ..Default::default()
            }),
            "sb-yaml",
        ),
    )
    .await
    .expect("a YAML sandbox is served")
    .into_inner();
    let policy = config.policy.expect("policy");
    assert!(!policy.is_cedar());
    assert!(policy.network_policies.contains_key("base"));
}

#[tokio::test]
async fn an_operator_can_replace_or_delete_a_stored_global_cedar_policy() {
    let state = test_server_state().await;
    store_global_cedar(&state).await;
    handle_update_config(
        &state,
        operator(Request::new(UpdateConfigRequest {
            global: true,
            policy: Some(tests::test_policy_with_rule("global", "global.example.com")),
            ..Default::default()
        })),
    )
    .await
    .expect("a YAML policy replaces it");
    let stored = decode_policy_from_global_settings(
        &load_global_settings(state.store.as_ref()).await.unwrap(),
    )
    .unwrap()
    .expect("a gateway-wide policy");
    assert!(!stored.is_cedar());

    store_global_cedar(&state).await;
    handle_update_config(
        &state,
        operator(Request::new(UpdateConfigRequest {
            global: true,
            setting_key: POLICY_SETTING_KEY.to_string(),
            delete_setting: true,
            ..Default::default()
        })),
    )
    .await
    .expect("it can be deleted");
    assert!(
        decode_policy_from_global_settings(
            &load_global_settings(state.store.as_ref()).await.unwrap()
        )
        .unwrap()
        .is_none()
    );
}
