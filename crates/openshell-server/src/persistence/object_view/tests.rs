// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::persistence::WriteCondition;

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
    view.synchronize(store, "empty", &["supervisor_session_owner"])
        .await
        .unwrap();
    assert!(view.records.is_empty());
    view.synchronize_named(store, &names).await.unwrap();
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
    view.synchronize_named(store, &names).await.unwrap();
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

    view.synchronize_named(store, &names[..1]).await.unwrap();
    assert_eq!(view.records.len(), 1);
    view.synchronize_named(store, &[]).await.unwrap();
    assert!(view.records.is_empty());
    assert!(view.versions.is_empty());
    assert!(
        view.named_record("supervisor_session_owner", "", "sandbox-0")
            .await
            .unwrap()
            .is_none()
    );
}
