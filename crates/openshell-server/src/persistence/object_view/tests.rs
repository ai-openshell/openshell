// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::persistence::WriteCondition;
use crate::policy_store::PolicyStoreExt as _;

#[tokio::test]
async fn named_authority_views_scope_batch_and_refresh_records() {
    let store = Store::connect("sqlite::memory:").await.unwrap();
    assert_scoped_authority(&store).await;
}

#[tokio::test]
#[ignore = "requires OPENSHELL_TEST_POSTGRES_URL; mise run test:rust:postgres"]
async fn postgres_named_authority_views_scope_batch_and_refresh_records() {
    let schema = crate::persistence::test_postgres::TestSchema::create("authority_view").await;
    let store = schema.connect_store().await;
    assert_scoped_authority(&store).await;
    store.close().await;
    schema.drop_schema().await;
}

async fn assert_scoped_authority(store: &Store) {
    let count = super::super::EXISTING_IDS_BATCH_SIZE;
    let mut names = Vec::new();
    for n in 0..count {
        let name = format!("sandbox-{n}");
        store
            .put_if(
                "supervisor_session_owner",
                &format!("owner-{n}"),
                &name,
                "",
                b"owner",
                None,
                WriteCondition::MustCreate,
            )
            .await
            .unwrap();
        names.push(("supervisor_session_owner", name));
    }
    for (kind, workspace, id) in [
        ("supervisor_instance_owner", "", "unrelated-type"),
        ("supervisor_session_owner", "team-a", "unrelated-workspace"),
    ] {
        store
            .put_if(
                kind,
                id,
                "sandbox-0",
                workspace,
                b"other",
                None,
                WriteCondition::MustCreate,
            )
            .await
            .unwrap();
    }
    let mut view = ObjectView::default();
    view.synchronize(
        store,
        "empty",
        &["supervisor_session_owner"],
        32 * 1024 * 1024,
    )
    .await
    .unwrap();
    assert!(view.records.is_empty());
    view.synchronize_named(store, &names, 32 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(view.records.len(), count);

    store
        .delete("supervisor_session_owner", "owner-0")
        .await
        .unwrap();
    store
        .put_if(
            "supervisor_session_owner",
            "replacement",
            "sandbox-0",
            "",
            b"new owner",
            None,
            WriteCondition::MustCreate,
        )
        .await
        .unwrap();
    store
        .delete("supervisor_session_owner", "owner-1")
        .await
        .unwrap();
    view.synchronize_named(store, &names, 32 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(view.records.len(), count - 1);
    assert!(!view.records.contains_key("owner-0"));
    assert_eq!(
        view.named_record("supervisor_session_owner", "", "sandbox-0")
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"new owner"
    );
    assert!(
        view.named_record("supervisor_session_owner", "", "sandbox-1")
            .await
            .unwrap()
            .is_none()
    );

    view.synchronize_named(store, &names[..1], 32 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(view.records.len(), 1);
    view.synchronize_named(store, &[], 32 * 1024 * 1024)
        .await
        .unwrap();
    assert!(view.records.is_empty());
    assert!(view.versions.is_empty());
    assert!(
        view.named_record("supervisor_session_owner", "", "sandbox-0")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn bounded_views_reject_oversized_inventory_payloads_and_labels_without_mutating() {
    let store = Store::connect("sqlite::memory:").await.unwrap();
    assert_bounded_views(&store).await;
}

#[tokio::test]
#[ignore = "requires OPENSHELL_TEST_POSTGRES_URL; mise run test:rust:postgres"]
async fn postgres_bounded_views_reject_oversized_inventory_payloads_and_labels_without_mutating() {
    let schema = crate::persistence::test_postgres::TestSchema::create("bounded_view").await;
    let store = schema.connect_store().await;
    assert_bounded_views(&store).await;
    store.close().await;
    schema.drop_schema().await;
}

async fn assert_bounded_views(store: &Store) {
    let mut view = ObjectView::default();
    store
        .put_if(
            "service_endpoint",
            "small",
            "small",
            "team",
            b"small",
            None,
            WriteCondition::MustCreate,
        )
        .await
        .unwrap();
    view.synchronize(store, "team", &["service_endpoint"], 4096)
        .await
        .unwrap();
    let original = view.cache_bytes();
    // Each field of the view, including labels and undeployed declarations,
    // consumes the same budget; a small response alone cannot bound the cache.
    for (payload, labels) in [
        (vec![0; 8192], None),
        (
            b"small".to_vec(),
            Some(format!("{{\"label\":\"{}\"}}", "🦀".repeat(2048))),
        ),
        (
            b"small".to_vec(),
            Some(format!("{{\"label\":\"{}\"}}", "x".repeat(8192))),
        ),
    ] {
        store
            .put_if(
                "service_endpoint",
                "large",
                "large",
                "team",
                &payload,
                labels.as_deref(),
                WriteCondition::MustCreate,
            )
            .await
            .unwrap();
        assert!(matches!(
            view.synchronize(store, "team", &["service_endpoint"], 4096)
                .await,
            Err(super::super::PersistenceError::ViewCapacity)
        ));
        // Also exercise the fetch-side guard: a record can grow after its
        // header was inventoried, so inventory admission alone is insufficient.
        assert!(matches!(
            store.object_records(&["large"], 4096).await,
            Err(super::super::PersistenceError::ViewCapacity)
        ));
        assert_eq!(view.cache_bytes(), original);
        assert_eq!(view.records.len(), 1);
        store.delete("service_endpoint", "large").await.unwrap();
    }
    for n in 0..8 {
        store
            .put_if(
                "service_endpoint",
                &format!("tiny-{n}"),
                &format!("tiny-{n}"),
                "team",
                b"",
                None,
                WriteCondition::MustCreate,
            )
            .await
            .unwrap();
    }
    assert!(matches!(
        view.synchronize(store, "team", &["service_endpoint"], 4096)
            .await,
        Err(super::super::PersistenceError::ViewCapacity)
    ));
    assert_eq!(view.records.len(), 1);
    view.synchronize(store, "team", &["service_endpoint"], 32 * 1024)
        .await
        .unwrap();
    assert_eq!(view.records.len(), 9);
    // Named, globally stored authority uses the same bounded path.
    store
        .put_if(
            "supervisor_session_owner",
            "owner",
            "sandbox",
            "",
            &vec![0; 8192],
            None,
            WriteCondition::MustCreate,
        )
        .await
        .unwrap();
    let mut authority = ObjectView::default();
    assert!(matches!(
        authority
            .synchronize_named(
                store,
                &[("supervisor_session_owner", "sandbox".into())],
                4096
            )
            .await,
        Err(super::super::PersistenceError::ViewCapacity)
    ));
    assert!(authority.records.is_empty());
}

#[tokio::test]
async fn sqlite_config_inventory_uses_covering_index_for_both_latest_policies() {
    let store = Store::connect("sqlite::memory:").await.unwrap();
    let Store::Sqlite(sqlite) = &store else {
        unreachable!()
    };
    let params = ConfigInputInventoryParams {
        sandbox_id: "sandbox-id",
        sandbox_name: "sandbox",
        workspace: "team",
        global_policy_scope: "__global__",
        providers: &[],
        include_service_endpoints: false,
        max_bytes: 64 * 1024,
    };
    for (scope, last) in [(params.sandbox_id, 256), (params.global_policy_scope, 17)] {
        for version in 1..=last {
            store
                .put_policy_revision(
                    &format!("{scope}-{version}"),
                    scope,
                    "team",
                    version,
                    b"",
                    "hash",
                )
                .await
                .unwrap();
        }
    }
    let mut sql = sqlx::QueryBuilder::new("EXPLAIN QUERY PLAN ");
    SqliteStore::push_config_input_versions(&mut sql, &params);
    let plan: Vec<String> = sql
        .build()
        .fetch_all(&sqlite.pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("detail"))
        .collect();
    let lookups: Vec<_> = plan
        .iter()
        .filter(|step| step.contains("SEARCH p "))
        .collect();
    assert_eq!(lookups.len(), 2, "{plan:?}");
    assert!(
        lookups
            .iter()
            .all(|step| step.contains("COVERING INDEX objects_version_uq")),
        "{plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("CORRELATED")),
        "{plan:?}"
    );

    let mut ids: Vec<_> = store
        .config_input_versions(&params)
        .await
        .unwrap()
        .into_iter()
        .map(|object| object.id)
        .collect();
    ids.sort();
    assert_eq!(ids, ["__global__-17", "sandbox-id-256"]);
}

#[tokio::test]
async fn config_inventory_selects_only_configuration_dependencies() {
    let store = Store::connect("sqlite::memory:").await.unwrap();
    assert_config_inventory(&store).await;
}

#[tokio::test]
#[ignore = "requires OPENSHELL_TEST_POSTGRES_URL; mise run test:rust:postgres"]
async fn postgres_config_inventory_selects_only_configuration_dependencies() {
    let schema = crate::persistence::test_postgres::TestSchema::create("config_inventory").await;
    let store = schema.connect_store().await;
    assert_config_inventory(&store).await;
    store.close().await;
    schema.drop_schema().await;
}

async fn assert_config_inventory(store: &Store) {
    for (kind, id, name, workspace, scope, labels) in [
        ("sandbox", "sandbox-id", "sandbox", "team", "", None),
        ("sandbox", "other-sandbox", "other", "team", "", None),
        (
            "gateway_settings",
            "global-settings",
            "global",
            "",
            "",
            None,
        ),
        (
            "gateway_settings",
            "other-global",
            "global",
            "other",
            "",
            None,
        ),
        ("sandbox_settings", "settings", "sandbox", "team", "", None),
        (
            "sandbox_settings",
            "other-settings",
            "other",
            "team",
            "",
            None,
        ),
        (
            "provider_profile",
            "global-profile",
            "global-profile",
            "",
            "",
            None,
        ),
        (
            "provider_profile",
            "team-profile",
            "team-profile",
            "team",
            "",
            None,
        ),
        (
            "provider_profile",
            "other-profile",
            "other-profile",
            "other",
            "",
            None,
        ),
        ("provider", "provider-id", "provider", "team", "", None),
        ("provider", "other-provider", "provider", "other", "", None),
        (
            "provider",
            "unmounted-provider",
            "unmounted",
            "team",
            "",
            None,
        ),
        (
            "provider_credential_refresh_state",
            "refresh",
            "refresh",
            "team",
            "provider-id",
            None,
        ),
        (
            "provider_credential_refresh_state",
            "other-refresh",
            "other-refresh",
            "team",
            "unmounted-provider",
            None,
        ),
        (
            "service_endpoint",
            "endpoint",
            "endpoint",
            "team",
            "",
            Some(r#"{"sandbox":"sandbox"}"#),
        ),
        (
            "service_endpoint",
            "other-endpoint",
            "other-endpoint",
            "team",
            "",
            Some(r#"{"sandbox":"other"}"#),
        ),
        (
            "service_endpoint",
            "other-workspace-endpoint",
            "endpoint",
            "other",
            "",
            Some(r#"{"sandbox":"sandbox"}"#),
        ),
        (
            "service_endpoint",
            "numeric-label",
            "numeric-label",
            "team",
            "",
            Some(r#"{"sandbox":12}"#),
        ),
    ] {
        store
            .put_scoped(kind, id, name, workspace, scope, b"payload", labels)
            .await
            .unwrap();
    }
    for (id, scope, version) in [
        ("old-policy", "sandbox-id", 1),
        ("latest-policy", "sandbox-id", 2),
        ("global-policy", "global-scope", 1),
        ("other-policy", "other-sandbox", 1),
    ] {
        store
            .put_policy_revision(id, scope, "team", version, b"", "hash")
            .await
            .unwrap();
    }
    let providers = vec!["provider".to_string()];
    let mut params = ConfigInputInventoryParams {
        sandbox_id: "sandbox-id",
        sandbox_name: "sandbox",
        workspace: "team",
        global_policy_scope: "global-scope",
        providers: &providers,
        include_service_endpoints: true,
        max_bytes: 64 * 1024,
    };
    let inventory = store.config_input_versions(&params).await.unwrap();
    let mut ids: Vec<_> = inventory.iter().map(|entry| entry.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            "endpoint",
            "global-policy",
            "global-profile",
            "global-settings",
            "latest-policy",
            "provider-id",
            "refresh",
            "sandbox-id",
            "settings",
            "team-profile"
        ]
    );
    params.include_service_endpoints = false;
    let without_endpoints = store.config_input_versions(&params).await.unwrap();
    assert_eq!(without_endpoints.len(), inventory.len() - 1);
    assert!(
        !without_endpoints
            .iter()
            .any(|entry| entry.object_type == "service_endpoint")
    );
    params.providers = &[];
    let without_providers = store.config_input_versions(&params).await.unwrap();
    assert_eq!(without_providers.len(), without_endpoints.len() - 2);
    assert!(
        !without_providers
            .iter()
            .any(|entry| entry.object_type == "provider"
                || entry.object_type == "provider_credential_refresh_state")
    );

    // JSON numbers must not match a sandbox whose name happens to be numeric.
    params.sandbox_name = "12";
    params.include_service_endpoints = true;
    assert!(
        !store
            .config_input_versions(&params)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.object_type == "service_endpoint")
    );
}

#[tokio::test]
async fn config_inventory_bounds_headers_without_charging_payloads() {
    let store = Store::connect("sqlite::memory:").await.unwrap();
    assert_config_inventory_capacity(&store).await;
}

#[tokio::test]
#[ignore = "requires OPENSHELL_TEST_POSTGRES_URL; mise run test:rust:postgres"]
async fn postgres_config_inventory_bounds_headers_without_charging_payloads() {
    let schema = crate::persistence::test_postgres::TestSchema::create("config_capacity").await;
    let store = schema.connect_store().await;
    assert_config_inventory_capacity(&store).await;
    store.close().await;
    schema.drop_schema().await;
}

async fn assert_config_inventory_capacity(store: &Store) {
    let params = ConfigInputInventoryParams {
        sandbox_id: "sandbox-id",
        sandbox_name: "sandbox",
        workspace: "team",
        global_policy_scope: "global-scope",
        providers: &[],
        include_service_endpoints: false,
        max_bytes: 4096,
    };
    store
        .put_scoped(
            "sandbox",
            "sandbox-id",
            "sandbox",
            "team",
            "",
            &vec![0; 128 * 1024],
            None,
        )
        .await
        .unwrap();
    let inventory = store.config_input_versions(&params).await.unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].payload_bytes, 128 * 1024);
    let labels = format!(r#"{{"large":"{}"}}"#, "x".repeat(8192));
    store
        .put_scoped(
            "sandbox",
            "sandbox-id",
            "sandbox",
            "team",
            "",
            b"small",
            Some(&labels),
        )
        .await
        .unwrap();
    assert!(matches!(
        store.config_input_versions(&params).await,
        Err(super::super::PersistenceError::ViewCapacity)
    ));
    store
        .put_scoped(
            "sandbox",
            "sandbox-id",
            "sandbox",
            "team",
            "",
            b"small",
            None,
        )
        .await
        .unwrap();
    for index in 0..4 {
        store
            .put_scoped(
                "provider_profile",
                &format!("profile-{index}"),
                &format!("profile-{index}"),
                "team",
                "",
                b"small",
                None,
            )
            .await
            .unwrap();
    }
    assert!(matches!(
        store.config_input_versions(&params).await,
        Err(super::super::PersistenceError::ViewCapacity)
    ));
    let providers = vec!["provider".to_string(); super::super::EXISTING_IDS_BATCH_SIZE + 1];
    assert!(matches!(
        store
            .config_input_versions(&ConfigInputInventoryParams {
                providers: &providers,
                ..params
            })
            .await,
        Err(super::super::PersistenceError::ViewCapacity)
    ));
}
