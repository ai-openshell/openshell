// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::grpc::service_advertisement::{accept, test_support::installed_fixture};
use crate::supervisor_owner::{OWNER_TTL, SupervisorOwnerIndex};

#[tokio::test]
async fn workspace_indexes_retain_only_referenced_authority() {
    let (state, owner, mut report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let owners = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL);
    for n in 0..50 {
        owners
            .publish(
                &format!("unrelated-{n}"),
                "session",
                "instance",
                1,
                "replica",
                "local://replica",
            )
            .await
            .unwrap();
    }
    let mut populated = Index::default();
    assert_eq!(
        populated
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    assert_eq!(populated.authority.records.len(), 1);
    assert!(
        populated
            .authority
            .records
            .contains_key("supervisor-owner:sandbox")
    );
    for workspace in ["empty-a", "empty-b"] {
        let mut empty = Index::default();
        assert!(
            empty
                .refresh(&state, workspace)
                .await
                .unwrap()
                .routes
                .is_empty()
        );
        assert!(empty.authority.records.is_empty());
        assert!(empty.authority.versions.is_empty());
    }

    report.routes.clear();
    report.lease_sequence += 1;
    accept(&state, &owner, &report).await.unwrap();
    assert!(
        populated
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    assert!(populated.authority.records.is_empty());
}

#[tokio::test]
async fn oversized_workspace_does_not_publish_a_partial_join_and_recovers_after_removal() {
    let (mut state, owner, report) = installed_fixture().await;
    Arc::get_mut(&mut state)
        .unwrap()
        .discovery
        .max_workspace_cache_bytes = 16 * 1024;
    accept(&state, &owner, &report).await.unwrap();
    let mut index = Index::default();
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes.len(),
        1
    );
    // An uninstalled declaration is still retained by the object index.
    state
        .store
        .put_if(
            "service_endpoint",
            "uninstalled",
            "uninstalled",
            "default",
            &vec![0; 32 * 1024],
            None,
            crate::persistence::WriteCondition::MustCreate,
        )
        .await
        .unwrap();
    let error = index.refresh(&state, "default").await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::ResourceExhausted);
    assert!(index.view.records.is_empty());
    assert!(index.authority.records.is_empty());
    state
        .store
        .delete("service_endpoint", "uninstalled")
        .await
        .unwrap();
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes.len(),
        1
    );
}

#[tokio::test]
async fn hints_refresh_without_one_second_scans_and_missed_notifications_have_a_backstop() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    let slot = state.discovery.slot("default").await.unwrap();
    let first = slot.index.lock().await.refreshes;
    let mut frame = slot.frame.borrow().clone().unwrap();
    frame.1.as_mut().unwrap().routes[0].expires_at =
        Some(openshell_core::time::timestamp_from_millis(current_time_ms() - 1).unwrap());
    slot.frame.send_replace(Some(frame));
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .iter()
            .all(route_is_live)
    );
    assert_eq!(
        slot.index.lock().await.refreshes,
        first,
        "fresh hints require no DB synchronization"
    );

    // Bypass publication to simulate a lost notification from another writer.
    state
        .store
        .delete("service_endpoint", "endpoint")
        .await
        .unwrap();
    let mut frames = slot.frame.subscribe();
    frames.borrow_and_update();
    tokio::time::pause();
    for _ in 0..7 {
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(
            cached_snapshot(&state, "default")
                .await
                .unwrap()
                .routes
                .len(),
            1
        );
        assert_eq!(
            slot.index.lock().await.refreshes,
            first,
            "quiet workspaces do not scan once per second"
        );
    }
    frames.borrow_and_update();
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(5), frames.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    assert_eq!(slot.index.lock().await.refreshes, first + 1);
    slot.publish(
        *state.discovery.changes.borrow(),
        Err(Status::unavailable("synchronization failed")),
    );
    assert_eq!(
        cached_snapshot(&state, "default").await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
}

#[tokio::test]
async fn local_report_and_authenticated_peer_invalidation_refresh_without_config_push() {
    use crate::auth::principal::PeerPrincipal;
    use openshell_core::proto::{
        PeerNotifyConfigUpdateRequest, peer_notify_config_update_request::Scope,
    };

    let (mut state, owner, mut report) = installed_fixture().await;
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .config_delivery_mode = openshell_core::config::ConfigDeliveryMode::Poll;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    let routes = report.routes.clone();
    report.lease_sequence += 1;
    report.routes.clear();
    accept(&state, &owner, &report).await.unwrap();
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    report.lease_sequence += 1;
    report.routes = routes;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );

    // Store changes from another gateway are followed by an authenticated peer
    // notification; the receiving gateway must not need a local push session.
    state
        .store
        .delete("service_endpoint", "endpoint")
        .await
        .unwrap();
    let mut request = Request::new(PeerNotifyConfigUpdateRequest {
        scope: Some(Scope::Discovery(true)),
    });
    let before = *state.discovery.changes.borrow();
    assert_eq!(
        crate::config_delivery::handle_peer_notify_config_update(
            &state,
            Request::new(PeerNotifyConfigUpdateRequest {
                scope: Some(Scope::Discovery(true))
            })
        )
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(*state.discovery.changes.borrow(), before);
    request
        .extensions_mut()
        .insert(Principal::Peer(PeerPrincipal {
            replica_id: "other".into(),
            pod_uid: "other-pod".into(),
        }));
    crate::config_delivery::handle_peer_notify_config_update(&state, request).unwrap();
    assert_eq!(*state.discovery.changes.borrow(), before + 1);
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
}

#[tokio::test]
async fn workspace_and_authority_indexes_share_one_budget() {
    let (mut state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let mut index = Index::default();
    index.refresh(&state, "default").await.unwrap();
    let workspace_bytes = index.view.cache_bytes();
    let authority_bytes = index.authority.cache_bytes();
    assert!(workspace_bytes > 0 && authority_bytes > 0);
    Arc::get_mut(&mut state)
        .unwrap()
        .discovery
        .max_workspace_cache_bytes = workspace_bytes + authority_bytes - 1;
    assert_eq!(
        index.refresh(&state, "default").await.unwrap_err().code(),
        tonic::Code::ResourceExhausted
    );
    assert_eq!(index.view.cache_bytes() + index.authority.cache_bytes(), 0);
}

#[tokio::test]
async fn ongoing_notifications_do_not_starve_an_already_admitted_read() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let snapshot = cached_snapshot(&state, "default").await.unwrap();
    let slot = state.discovery.slot("default").await.unwrap();
    let busy = state
        .discovery
        .collections
        .clone()
        .acquire_many_owned(u32::try_from(MAX_COLLECTIONS).unwrap())
        .await
        .unwrap();
    state.discovery.invalidate();
    let admitted = *state.discovery.changes.borrow();
    let mut read = Box::pin(cached_snapshot(&state, "default"));
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut read)
            .await
            .is_err()
    );
    state.discovery.invalidate();
    // A consistent frame that covers this caller's invalidation is sufficient,
    // even if a later write has queued another background synchronization.
    slot.publish(admitted, Ok(snapshot));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), read)
            .await
            .unwrap()
            .unwrap()
            .routes
            .len(),
        1
    );
    drop(busy);
}

#[tokio::test]
async fn deleting_a_sandbox_invalidates_its_cached_discovery_routes() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    crate::grpc::sandbox::handle_delete_sandbox(
        &state,
        crate::grpc::test_support::authed_request(openshell_core::proto::DeleteSandboxRequest {
            name: "demo".into(),
            workspace_scope: Some(openshell_core::proto::workspace_selector("default")),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
}
