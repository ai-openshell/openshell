// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use openshell_core::proto::{
    Provider, ProviderProfile, SandboxConfigurationAdmission, SandboxPolicy, SandboxStatus,
};
use prost::Message as _;

use super::InventoryCheck::{Changed, Unchanged};
use super::*;
use crate::grpc::policy::{build_sandbox_config_snapshot_from_inputs, load_sandbox_config_inputs};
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
    BuildInputs::from_versions(
        InputVersions::capture(state, sandbox)
            .await
            .unwrap()
            .unwrap(),
        sandbox,
        &EffectiveProviderProfileCatalog::empty_for_test(),
        &SandboxConfigSnapshot::default(),
    )
    .unwrap()
}

#[tokio::test]
async fn status_only_updates_refresh_the_header_but_configuration_changes_rebuild() {
    let (state, sandbox) = fixture(false).await;
    let mut inputs = baseline(&state, &sandbox).await;
    assert_eq!(inputs.unchanged(&state).await.unwrap(), Unchanged);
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
    assert_eq!(inputs.unchanged(&state).await.unwrap(), Unchanged);
    assert_ne!(inputs.versions, original);
    assert_eq!(inputs.unchanged(&state).await.unwrap(), Unchanged);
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
        assert_eq!(
            inputs.unchanged(&state).await.unwrap(),
            Changed,
            "changed {field}"
        );
    }
    state.store.delete("sandbox", "sandbox-id").await.unwrap();
    assert_eq!(inputs.unchanged(&state).await.unwrap(), Changed);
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
    let catalog = state
        .provider_profile_sources
        .snapshot_catalog(&state.store, sandbox.object_workspace())
        .await
        .unwrap();
    let new_versions = InputVersions::capture(&state, &sandbox).await.unwrap();
    assert!(
        BuildInputs::from_versions(
            new_versions.unwrap(),
            &sandbox,
            &catalog,
            &SandboxConfigSnapshot::default()
        )
        .is_none()
    );
    let mut inputs = BuildInputs::from_versions(
        old_versions.unwrap(),
        &sandbox,
        &catalog,
        &SandboxConfigSnapshot::default(),
    )
    .unwrap();
    assert_eq!(inputs.unchanged(&state).await.unwrap(), Changed);
    let new_payload = state
        .store
        .get_message::<Sandbox>("sandbox-id")
        .await
        .unwrap()
        .unwrap();
    let versions = InputVersions::capture(&state, &new_payload).await.unwrap();
    assert!(
        BuildInputs::from_versions(
            versions.unwrap(),
            &new_payload,
            &catalog,
            &SandboxConfigSnapshot::default()
        )
        .is_some()
    );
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
        assert_eq!(
            absent.unchanged(&state).await.unwrap(),
            Changed,
            "created {kind}"
        );
        let mut created = baseline(&state, &sandbox).await;
        assert_eq!(
            created.unchanged(&state).await.unwrap(),
            Unchanged,
            "unchanged {kind}"
        );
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
        assert_eq!(
            created.unchanged(&state).await.unwrap(),
            Changed,
            "updated {kind}"
        );
        let mut updated = baseline(&state, &sandbox).await;
        state.store.delete(kind, "dependency").await.unwrap();
        assert_eq!(
            updated.unchanged(&state).await.unwrap(),
            Changed,
            "deleted {kind}"
        );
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
        assert_eq!(
            updated.unchanged(&state).await.unwrap(),
            Changed,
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
    assert_eq!(inputs.unchanged(&state).await.unwrap(), Unchanged);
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
    assert_eq!(inputs.unchanged(&state).await.unwrap(), Unchanged);
    state
        .store
        .delete("service_endpoint", "endpoint")
        .await
        .unwrap();
    assert_eq!(inputs.unchanged(&state).await.unwrap(), Unchanged);
}

#[tokio::test]
async fn policy_status_is_ignored_but_new_latest_revisions_are_detected() {
    let (state, sandbox) = fixture(false).await;
    let policy = SandboxPolicy::default().encode_to_vec();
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
        assert_eq!(inputs.unchanged(&state).await.unwrap(), Unchanged);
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
        assert_eq!(before.unchanged(&state).await.unwrap(), Changed);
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
    let catalog = state
        .provider_profile_sources
        .snapshot_catalog(&state.store, sandbox.object_workspace())
        .await
        .unwrap();
    let mut inputs = BuildInputs::from_versions(
        versions.unwrap(),
        &sandbox,
        &catalog,
        &SandboxConfigSnapshot::default(),
    )
    .unwrap();
    assert_eq!(inputs.unchanged(&state).await.unwrap(), Changed);
}

fn external_profile_with_host(id: &str, host: &str) -> ProviderProfile {
    let mut profile = openshell_providers::example_profiles::load("github");
    profile.id = id.to_string();
    profile.display_name = id.to_string();
    let mut proto = profile.to_proto();
    for endpoint in &mut proto.endpoints {
        endpoint.host = host.to_string();
    }
    proto
}

async fn cached_profile_fixture(
    snapshots: Vec<(String, Vec<ProviderProfile>)>,
) -> (Arc<ServerState>, Sandbox) {
    let mut state = test_server_state().await;
    let mutable = Arc::get_mut(&mut state).unwrap();
    mutable.provider_profile_sources = ProviderProfileSources::from_cached_test_snapshot_sequence(
        snapshots,
        Arc::new(AtomicUsize::new(0)),
        Duration::from_secs(10),
    );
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
        ..Default::default()
    };
    state.store.put_scoped_message(&sandbox, "").await.unwrap();
    state
        .store
        .put_scoped_message(
            &Provider {
                metadata: Some(ObjectMeta {
                    id: "provider-id".into(),
                    name: "provider".into(),
                    workspace: "team".into(),
                    ..Default::default()
                }),
                r#type: "external-github".into(),
                credentials: HashMap::from([("GITHUB_TOKEN".into(), "token".into())]),
                ..Default::default()
            },
            "",
        )
        .await
        .unwrap();
    let policy = SandboxPolicy {
        version: 1,
        ..Default::default()
    };
    state
        .store
        .put_policy_revision(
            "policy-1",
            "sandbox-id",
            "team",
            1,
            &policy.encode_to_vec(),
            &crate::grpc::policy::deterministic_policy_hash(&policy),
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

#[tokio::test]
async fn external_profile_rollback_does_not_suppress_policy_rebuild() {
    let profile_a = external_profile_with_host("external-github", "api-a.example.com");
    let profile_b = external_profile_with_host("external-github", "api-b.example.com");
    let (state, sandbox) = cached_profile_fixture(vec![
        ("rev-a".into(), vec![profile_a.clone()]),
        ("rev-b".into(), vec![profile_b.clone()]),
        ("rev-a".into(), vec![profile_a]),
        ("rev-b".into(), vec![profile_b]),
    ])
    .await;

    // Hydrate cache with revision A (generation 1) and capture pre-build versions.
    assert!(
        state
            .provider_profile_sources
            .refresh_cached(&state.store)
            .await
    );
    let versions = InputVersions::capture(&state, &sandbox).await.unwrap();

    // Refresh to B (generation 2) before loading inputs, so the build uses B.
    assert!(
        state
            .provider_profile_sources
            .refresh_cached(&state.store)
            .await
    );
    let inputs_b = load_sandbox_config_inputs(&state, sandbox.clone())
        .await
        .unwrap();
    let snapshot_b = build_sandbox_config_snapshot_from_inputs(&state, &inputs_b)
        .await
        .unwrap();

    // Roll the external profile source back to A (generation 3, same opaque revision).
    assert!(
        state
            .provider_profile_sources
            .refresh_cached(&state.store)
            .await
    );
    let mut build_inputs = BuildInputs::new(versions, &inputs_b, &snapshot_b).unwrap();

    let fresh_a_inputs = load_sandbox_config_inputs(&state, sandbox.clone())
        .await
        .unwrap();
    let snapshot_a = build_sandbox_config_snapshot_from_inputs(&state, &fresh_a_inputs)
        .await
        .unwrap();
    assert_ne!(
        snapshot_a.policy, snapshot_b.policy,
        "rollback must change the effective network policy"
    );
    assert_eq!(
        build_inputs.unchanged(&state).await.unwrap(),
        Changed,
        "rollback back to A must not be suppressed by pre-build A markers"
    );

    // Even if the source bounces back to rev-b (generation 4), the generation
    // mismatch still invalidates the generation-2 baseline.
    assert!(
        state
            .provider_profile_sources
            .refresh_cached(&state.store)
            .await
    );
    assert_eq!(
        build_inputs.unchanged(&state).await.unwrap(),
        Changed,
        "repeated rev-b after A -> B -> A -> B must not match an older generation"
    );
}

#[tokio::test]
async fn cached_profile_noop_refresh_and_mid_build_advance_and_mismatched_catalog() {
    let profile_a = external_profile_with_host("external-github", "api-a.example.com");
    let profile_b = external_profile_with_host("external-github", "api-b.example.com");
    let profile_c = external_profile_with_host("external-github", "api-c.example.com");
    let (state, sandbox) = cached_profile_fixture(vec![
        ("rev-a".into(), vec![profile_a.clone()]),
        ("rev-a".into(), vec![profile_a]),
        ("rev-b".into(), vec![profile_b.clone()]),
        ("rev-b".into(), vec![profile_b]),
        ("rev-c".into(), vec![profile_c]),
    ])
    .await;

    assert!(
        state
            .provider_profile_sources
            .refresh_cached(&state.store)
            .await
    );
    let steady_versions = InputVersions::capture(&state, &sandbox).await.unwrap();
    let steady_inputs = load_sandbox_config_inputs(&state, sandbox.clone())
        .await
        .unwrap();
    let steady_snapshot = build_sandbox_config_snapshot_from_inputs(&state, &steady_inputs)
        .await
        .unwrap();
    let mut steady = BuildInputs::new(steady_versions, &steady_inputs, &steady_snapshot).unwrap();
    assert!(
        !state
            .provider_profile_sources
            .refresh_cached(&state.store)
            .await
    );
    assert_eq!(
        steady.unchanged(&state).await.unwrap(),
        Unchanged,
        "no-op TTL refresh must keep idle sessions unchanged"
    );

    // Capture A, advance to B before load, and verify BuildInputs binds to B.
    let versions = InputVersions::capture(&state, &sandbox).await.unwrap();
    assert!(
        state
            .provider_profile_sources
            .refresh_cached(&state.store)
            .await
    );
    let inputs_b = load_sandbox_config_inputs(&state, sandbox.clone())
        .await
        .unwrap();
    let snapshot_b = build_sandbox_config_snapshot_from_inputs(&state, &inputs_b)
        .await
        .unwrap();
    let mut bound_b = BuildInputs::new(versions.clone(), &inputs_b, &snapshot_b).unwrap();
    assert_eq!(
        bound_b.unchanged(&state).await.unwrap(),
        Unchanged,
        "bound B baseline matches current cache B"
    );
    assert!(
        !state
            .provider_profile_sources
            .refresh_cached(&state.store)
            .await
    );
    assert_eq!(
        bound_b.unchanged(&state).await.unwrap(),
        Unchanged,
        "no-op TTL refresh of B keeps bound B baseline unchanged"
    );
    assert!(
        state
            .provider_profile_sources
            .refresh_cached(&state.store)
            .await
    );
    assert_eq!(
        bound_b.unchanged(&state).await.unwrap(),
        Changed,
        "advancing cache to C invalidates bound B baseline"
    );

    // A catalog whose cached source set disagrees with captured versions is rejected.
    let empty_catalog = EffectiveProviderProfileCatalog::empty_for_test();
    assert!(
        BuildInputs::from_versions(versions.unwrap(), &sandbox, &empty_catalog, &snapshot_b)
            .is_none()
    );
}
