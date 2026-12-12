// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use openshell_core::proto::{SandboxConfigurationAdmission, SandboxStatus};
use prost::Message as _;

use super::*;
use crate::grpc::test_support::test_server_state;
use crate::policy_store::PolicyStoreExt as _;
use crate::provider_profile_sources::ProviderProfileSources;

async fn fixture(include_service_endpoints: bool) -> (Arc<ServerState>, Sandbox) {
    let mut state = test_server_state().await;
    let mutable = Arc::get_mut(&mut state).unwrap();
    mutable.provider_profile_sources = ProviderProfileSources::with_default_sources();
    mutable.config.supervisor_app_listener.enabled = include_service_endpoints;
    let sandbox = Sandbox {
        metadata: Some(ObjectMeta {
            id: "sandbox-id".into(),
            name: "sandbox".into(),
            workspace: "team".into(),
            ..Default::default()
        }),
        spec: Some(SandboxSpec {
            providers: vec!["provider".into()],
            ..Default::default()
        }),
        status: Some(SandboxStatus {
            configuration_admission: Some(SandboxConfigurationAdmission {
                instance_id: "instance".into(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    state.store.put_scoped_message(&sandbox, "").await.unwrap();
    state
        .store
        .put_scoped(
            "provider",
            "provider-id",
            "provider",
            "team",
            "",
            b"provider",
            None,
        )
        .await
        .unwrap();
    let sandbox = state
        .store
        .get_message::<Sandbox>("sandbox-id")
        .await
        .unwrap()
        .unwrap();
    (state, sandbox)
}

async fn baseline(state: &ServerState, sandbox: &Sandbox) -> BuildInputs {
    BuildInputs::new(
        InputVersions::capture(state, sandbox).await.unwrap(),
        sandbox,
        &SandboxConfigSnapshot::default(),
    )
    .unwrap()
}

#[tokio::test]
async fn status_only_updates_refresh_the_header_but_configuration_changes_rebuild() {
    let (state, sandbox) = fixture(false).await;
    let mut inputs = baseline(&state, &sandbox).await;
    assert!(inputs.unchanged(&state).await.unwrap());
    let original = inputs.versions.clone();
    let mut status_update = sandbox.clone();
    status_update.status.as_mut().unwrap().agent_pod = "running-pod".into();
    status_update
        .status
        .as_mut()
        .unwrap()
        .configuration_admission
        .as_mut()
        .unwrap()
        .error = "new status".into();
    state
        .store
        .put_scoped_message(&status_update, "")
        .await
        .unwrap();
    assert!(inputs.unchanged(&state).await.unwrap());
    assert_ne!(inputs.versions, original);
    assert!(inputs.unchanged(&state).await.unwrap());
    for field in ["spec", "name", "workspace", "admission_instance_id"] {
        let (state, sandbox) = fixture(false).await;
        let mut inputs = baseline(&state, &sandbox).await;
        let mut changed = sandbox.clone();
        match field {
            "spec" => changed
                .spec
                .as_mut()
                .unwrap()
                .providers
                .push("other".into()),
            "name" => changed.metadata.as_mut().unwrap().name = "renamed".into(),
            "workspace" => changed.metadata.as_mut().unwrap().workspace = "other".into(),
            "admission_instance_id" => {
                changed
                    .status
                    .as_mut()
                    .unwrap()
                    .configuration_admission
                    .as_mut()
                    .unwrap()
                    .instance_id = "replacement-instance".into();
            }
            _ => unreachable!(),
        }
        // The named-object upsert deliberately does not rename an existing
        // record. Recreate the same id to exercise changed identity fields.
        if matches!(field, "name" | "workspace") {
            state.store.delete("sandbox", "sandbox-id").await.unwrap();
        }
        state.store.put_scoped_message(&changed, "").await.unwrap();
        assert!(!inputs.unchanged(&state).await.unwrap(), "changed {field}");
    }
    state.store.delete("sandbox", "sandbox-id").await.unwrap();
    assert!(!inputs.unchanged(&state).await.unwrap());
}

#[tokio::test]
async fn capture_does_not_bind_a_new_sandbox_header_to_an_old_payload() {
    let (state, sandbox) = fixture(false).await;
    let old_versions = InputVersions::capture(&state, &sandbox).await.unwrap();
    let mut changed = sandbox.clone();
    changed
        .spec
        .as_mut()
        .unwrap()
        .providers
        .push("new-provider".into());
    state.store.put_scoped_message(&changed, "").await.unwrap();
    let new_versions = InputVersions::capture(&state, &sandbox).await.unwrap();
    assert!(BuildInputs::new(new_versions, &sandbox, &SandboxConfigSnapshot::default()).is_none());
    let mut inputs =
        BuildInputs::new(old_versions, &sandbox, &SandboxConfigSnapshot::default()).unwrap();
    assert!(!inputs.unchanged(&state).await.unwrap());
    let new_payload = state
        .store
        .get_message::<Sandbox>("sandbox-id")
        .await
        .unwrap()
        .unwrap();
    let versions = InputVersions::capture(&state, &new_payload).await.unwrap();
    assert!(BuildInputs::new(versions, &new_payload, &SandboxConfigSnapshot::default()).is_some());
}

#[tokio::test]
async fn all_durable_dependency_types_detect_create_update_delete_and_name_replacement() {
    for (kind, name, workspace, scope, labels) in [
        ("gateway_settings", "global", "", "", None),
        ("sandbox_settings", "sandbox", "team", "", None),
        ("provider_profile", "unmounted-profile", "team", "", None),
        ("provider_profile", "global-profile", "", "", None),
        ("provider", "provider", "team", "", None),
        (
            "provider_credential_refresh_state",
            "refresh",
            "team",
            "provider-id",
            None,
        ),
        (
            "service_endpoint",
            "endpoint",
            "team",
            "",
            Some(r#"{"sandbox":"sandbox"}"#),
        ),
    ] {
        let (state, sandbox) = fixture(true).await;
        if kind == "provider" {
            state.store.delete("provider", "provider-id").await.unwrap();
        }
        let mut absent = baseline(&state, &sandbox).await;
        state
            .store
            .put_scoped(kind, "dependency", name, workspace, scope, b"first", labels)
            .await
            .unwrap();
        assert!(!absent.unchanged(&state).await.unwrap(), "created {kind}");
        let mut created = baseline(&state, &sandbox).await;
        assert!(created.unchanged(&state).await.unwrap(), "unchanged {kind}");
        state
            .store
            .put_scoped(
                kind,
                "dependency",
                name,
                workspace,
                scope,
                b"second",
                labels,
            )
            .await
            .unwrap();
        assert!(!created.unchanged(&state).await.unwrap(), "updated {kind}");
        let mut updated = baseline(&state, &sandbox).await;
        state.store.delete(kind, "dependency").await.unwrap();
        assert!(!updated.unchanged(&state).await.unwrap(), "deleted {kind}");
        state
            .store
            .put_scoped(
                kind,
                "replacement",
                name,
                workspace,
                scope,
                b"second",
                labels,
            )
            .await
            .unwrap();
        assert!(
            !updated.unchanged(&state).await.unwrap(),
            "replaced {kind} with same name"
        );
    }
}

#[tokio::test]
async fn service_endpoints_are_excluded_when_the_listener_is_disabled() {
    let (state, sandbox) = fixture(false).await;
    let mut inputs = baseline(&state, &sandbox).await;
    state
        .store
        .put_scoped(
            "service_endpoint",
            "endpoint",
            "endpoint",
            "team",
            "",
            b"first",
            Some(r#"{"sandbox":"sandbox"}"#),
        )
        .await
        .unwrap();
    assert!(inputs.unchanged(&state).await.unwrap());
    state
        .store
        .put_scoped(
            "service_endpoint",
            "endpoint",
            "endpoint",
            "team",
            "",
            b"second",
            Some(r#"{"sandbox":"sandbox"}"#),
        )
        .await
        .unwrap();
    assert!(inputs.unchanged(&state).await.unwrap());
    state
        .store
        .delete("service_endpoint", "endpoint")
        .await
        .unwrap();
    assert!(inputs.unchanged(&state).await.unwrap());
}

#[tokio::test]
async fn policy_status_is_ignored_but_new_latest_revisions_are_detected() {
    let (state, sandbox) = fixture(false).await;
    let policy = openshell_core::proto::SandboxPolicy::default().encode_to_vec();
    for scope in ["sandbox-id", "__global__"] {
        state
            .store
            .put_policy_revision(
                &format!("policy-{scope}"),
                scope,
                "team",
                1,
                &policy,
                "hash",
            )
            .await
            .unwrap();
    }
    let mut inputs = baseline(&state, &sandbox).await;
    for scope in ["sandbox-id", "__global__"] {
        assert!(
            state
                .store
                .update_policy_status(scope, 1, "failed", Some("new status payload"), None)
                .await
                .unwrap()
        );
        assert!(inputs.unchanged(&state).await.unwrap());
    }
    for scope in ["sandbox-id", "__global__"] {
        let mut before = baseline(&state, &sandbox).await;
        state
            .store
            .put_policy_revision(
                &format!("next-{scope}"),
                scope,
                "team",
                2,
                &policy,
                "next-hash",
            )
            .await
            .unwrap();
        assert!(!before.unchanged(&state).await.unwrap());
    }
}

#[tokio::test]
async fn a_dependency_written_after_capture_invalidates_the_build_baseline() {
    let (state, sandbox) = fixture(false).await;
    let versions = InputVersions::capture(&state, &sandbox).await.unwrap();
    state
        .store
        .put_scoped(
            "provider_credential_refresh_state",
            "refresh",
            "refresh",
            "team",
            "provider-id",
            b"new credentials",
            None,
        )
        .await
        .unwrap();
    let mut inputs =
        BuildInputs::new(versions, &sandbox, &SandboxConfigSnapshot::default()).unwrap();
    assert!(!inputs.unchanged(&state).await.unwrap());
}
