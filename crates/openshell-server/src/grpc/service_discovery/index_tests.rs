// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::grpc::service_advertisement::{accept, test_support::installed_fixture};
use crate::supervisor_owner::{OWNER_TTL, SupervisorOwnerIndex};
use openshell_core::proto::{ServiceEndpoint, SupervisorServiceAdvertisement};

async fn second_sandbox(state: &Arc<ServerState>) {
    let mut sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    let meta = sandbox.metadata.as_mut().unwrap();
    meta.id = "second".into();
    meta.name = "other".into();
    state.store.put_message(&sandbox).await.unwrap();
    let mut endpoint = state
        .store
        .get_message::<ServiceEndpoint>("endpoint")
        .await
        .unwrap()
        .unwrap();
    let meta = endpoint.metadata.as_mut().unwrap();
    meta.id = "second-endpoint".into();
    meta.name = "other--web".into();
    meta.labels.insert("sandbox".into(), "other".into());
    endpoint.sandbox_id = "second".into();
    endpoint.sandbox = "other".into();
    state.store.put_message(&endpoint).await.unwrap();
    let owner = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL)
        .publish(
            "second",
            "second-session",
            "second-instance",
            1,
            "replica",
            "local://replica",
        )
        .await
        .unwrap();
    let config = super::super::policy::build_sandbox_config_snapshot(state, &sandbox)
        .await
        .unwrap();
    let report = SupervisorServiceAdvertisement {
        service_domain: state.config.supervisor_app_listener.domain(),
        configuration_instance_id: config.configuration_instance_id,
        config_revision: config.config_revision,
        routes: config.service_routes,
        lease_sequence: 1,
    };
    accept(state, &owner, &report, current_time_ms() + 60_000)
        .await
        .unwrap();
}

#[tokio::test]
async fn renewals_and_operational_status_updates_reuse_configuration() {
    let (state, owner, mut report) = installed_fixture().await;
    accept(&state, &owner, &report, current_time_ms() + 60_000)
        .await
        .unwrap();
    let mut index = index::Index::default();
    let first = index.refresh(&state, "default").await.unwrap();
    assert_eq!(first.routes.len(), 1);
    assert_eq!(index.configuration_validations, 1);
    for _ in 0..5 {
        report.lease_sequence += 1;
        accept(&state, &owner, &report, current_time_ms() + 60_000)
            .await
            .unwrap();
        let mut sandbox = state
            .store
            .get_message::<Sandbox>("sandbox")
            .await
            .unwrap()
            .unwrap();
        sandbox.status.get_or_insert_with(Default::default).phase =
            openshell_core::proto::SandboxPhase::Ready.into();
        state.store.put_message(&sandbox).await.unwrap();
        let next = index.refresh(&state, "default").await.unwrap();
        assert_eq!(next.routes.len(), 1);
        assert_eq!(
            next.routes[0].installation_version,
            first.routes[0].installation_version
        );
    }
    assert_eq!(
        index.configuration_validations, 1,
        "lease and status refresh must not compile unchanged configuration"
    );
}

#[tokio::test]
async fn declaration_edits_revalidate_only_the_affected_sandbox() {
    let (state, owner, mut report) = installed_fixture().await;
    accept(&state, &owner, &report, current_time_ms() + 60_000)
        .await
        .unwrap();
    second_sandbox(&state).await;
    let mut index = index::Index::default();
    let first = index.refresh(&state, "default").await.unwrap();
    assert_eq!(first.routes.len(), 2);
    assert_eq!(index.configuration_validations, 2);
    let unaffected = first
        .routes
        .iter()
        .find(|r| r.sandbox == "other")
        .unwrap()
        .clone();

    let mut endpoint = state
        .store
        .get_message::<ServiceEndpoint>("endpoint")
        .await
        .unwrap()
        .unwrap();
    endpoint.target_port += 1;
    state.store.put_message(&endpoint).await.unwrap();
    let withdrawn = index.refresh(&state, "default").await.unwrap();
    assert_eq!(withdrawn.routes, vec![unaffected.clone()]);
    assert_eq!(index.configuration_validations, 3);
    // Rejected old evidence is cached until configuration or installation changes.
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes,
        vec![unaffected]
    );
    assert_eq!(index.configuration_validations, 3);

    let sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    let config = super::super::policy::build_sandbox_config_snapshot(&state, &sandbox)
        .await
        .unwrap();
    report.lease_sequence += 1;
    report.config_revision = config.config_revision;
    report.routes = config.service_routes;
    accept(&state, &owner, &report, current_time_ms() + 60_000)
        .await
        .unwrap();
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes.len(),
        2
    );
    assert_eq!(index.configuration_validations, 4);
}

#[tokio::test]
async fn a_declaration_label_change_invalidates_its_previous_sandbox() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report, current_time_ms() + 60_000)
        .await
        .unwrap();
    second_sandbox(&state).await;
    let mut index = index::Index::default();
    let first = index.refresh(&state, "default").await.unwrap();
    assert_eq!(first.routes.len(), 2);
    let unaffected = first
        .routes
        .into_iter()
        .find(|r| r.sandbox == "other")
        .unwrap();
    let mut endpoint = state
        .store
        .get_message::<ServiceEndpoint>("endpoint")
        .await
        .unwrap()
        .unwrap();
    endpoint
        .metadata
        .as_mut()
        .unwrap()
        .labels
        .insert("sandbox".into(), "other".into());
    state.store.put_message(&endpoint).await.unwrap();
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes,
        vec![unaffected]
    );
}

#[tokio::test]
async fn a_newly_accepted_driver_endpoint_replaces_the_cached_address() {
    let (mut state, owner, mut report) = installed_fixture().await;
    accept(&state, &owner, &report, current_time_ms() + 60_000)
        .await
        .unwrap();
    let first = snapshot(&state, "default").await.unwrap();
    let driver = Arc::new(crate::compute::NoopTestDriver::with_app_endpoint(
        openshell_core::proto::compute::v1::SupervisorAppEndpoint {
            host: "10.0.0.99".into(),
            port: 9443,
            runtime_identity: "runtime-a".into(),
            ..Default::default()
        },
    ));
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.compute = inner
        .compute
        .clone()
        .with_app_endpoint_resolver(Some(driver));
    report.lease_sequence += 1;
    accept(&state, &owner, &report, current_time_ms() + 60_000)
        .await
        .unwrap();
    let next = snapshot(&state, "default").await.unwrap();
    assert_eq!(next.routes.len(), 1);
    assert_eq!(next.routes[0].endpoint.as_ref().unwrap().host, "10.0.0.99");
    assert_ne!(
        next.routes[0].installation_version,
        first.routes[0].installation_version
    );
}

#[tokio::test]
async fn cached_renewals_cannot_regress_sequence_or_change_a_deadline_without_a_new_sequence() {
    for replay in [false, true] {
        let (state, owner, mut report) = installed_fixture().await;
        accept(&state, &owner, &report, current_time_ms() + 60_000)
            .await
            .unwrap();
        let mut index = index::Index::default();
        assert_eq!(
            index.refresh(&state, "default").await.unwrap().routes.len(),
            1
        );
        report.lease_sequence += 1;
        accept(&state, &owner, &report, current_time_ms() + 60_000)
            .await
            .unwrap();
        assert_eq!(
            index.refresh(&state, "default").await.unwrap().routes.len(),
            1
        );
        let record = state
            .store
            .get(OBJECT_TYPE, "service-installation:sandbox")
            .await
            .unwrap()
            .unwrap();
        let mut receipt: Installation = serde_json::from_slice(&record.payload).unwrap();
        if replay {
            receipt.sequence -= 1;
        }
        receipt.expires_at_ms += 1000;
        state
            .store
            .put(
                OBJECT_TYPE,
                &record.id,
                &record.name,
                &record.workspace,
                &serde_json::to_vec(&receipt).unwrap(),
                None,
            )
            .await
            .unwrap();
        assert!(
            index
                .refresh(&state, "default")
                .await
                .unwrap()
                .routes
                .is_empty()
        );
        assert_eq!(index.configuration_validations, 1);
    }
}

#[tokio::test]
async fn cancelling_a_reader_does_not_cancel_hydration() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report, current_time_ms() + 60_000)
        .await
        .unwrap();
    let busy = state
        .discovery
        .collections
        .clone()
        .acquire_many_owned(u32::try_from(MAX_COLLECTIONS).unwrap())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(20),
            cached_snapshot(&state, "default")
        )
        .await
        .is_err()
    );
    drop(busy);
    let view = tokio::time::timeout(Duration::from_secs(3), cached_snapshot(&state, "default"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(view.routes.len(), 1);
    let slot = state.discovery.slot("default").await.unwrap();
    assert_eq!(slot.index.lock().await.configuration_validations, 1);
}

#[tokio::test]
async fn unused_workers_stop_polling_and_restart_on_demand() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report, current_time_ms() + 60_000)
        .await
        .unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    tokio::time::sleep(Duration::from_secs(6)).await;
    let slot = state.discovery.slot("default").await.unwrap();
    let stopped_at = slot.index.lock().await.refreshes;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(slot.index.lock().await.refreshes, stopped_at);
    state
        .store
        .delete("service_endpoint", "endpoint")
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

#[tokio::test]
#[ignore = "requires OPENSHELL_TEST_POSTGRES_URL; mise run test:rust:postgres"]
async fn postgres_replicas_hydrate_and_track_remote_renewal_and_configuration_changes() {
    use crate::persistence::WriteCondition;
    use crate::persistence::test_postgres::TestSchema;
    let (mut state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report, current_time_ms() + 60_000)
        .await
        .unwrap();
    let schema = TestSchema::create("discovery_index").await;
    let first_store = Arc::new(schema.connect_store().await);
    for kind in [
        "sandbox",
        "service_endpoint",
        "supervisor_session_owner",
        "provider_profile",
        OBJECT_TYPE,
    ] {
        for row in state.store.list_by_type(kind, 1000, 0).await.unwrap() {
            first_store
                .put_if(
                    kind,
                    &row.id,
                    &row.name,
                    &row.workspace,
                    &row.payload,
                    row.labels.as_deref(),
                    WriteCondition::MustCreate,
                )
                .await
                .unwrap();
        }
    }
    Arc::get_mut(&mut state).unwrap().store = first_store.clone();
    let second_store = schema.connect_store().await;
    let mut first = index::Index::default();
    let a = first.refresh(&state, "default").await.unwrap();
    assert_eq!(a.routes.len(), 1);
    let mut second = index::Index::default();
    assert_eq!(second.refresh(&state, "default").await.unwrap(), a);

    let stored = second_store
        .get(OBJECT_TYPE, "service-installation:sandbox")
        .await
        .unwrap()
        .unwrap();
    let mut receipt: Installation = serde_json::from_slice(&stored.payload).unwrap();
    receipt.sequence += 1;
    receipt.expires_at_ms += 1000;
    second_store
        .put_if(
            OBJECT_TYPE,
            &stored.id,
            &stored.name,
            &stored.workspace,
            &serde_json::to_vec(&receipt).unwrap(),
            None,
            WriteCondition::MatchResourceVersion(stored.resource_version),
        )
        .await
        .unwrap();
    let renewed = first.refresh(&state, "default").await.unwrap();
    assert_ne!(renewed.revision, a.revision);
    assert_eq!(
        renewed.routes[0].installation_version,
        a.routes[0].installation_version
    );
    assert_eq!(first.configuration_validations, 1);

    second_store
        .delete("service_endpoint", "endpoint")
        .await
        .unwrap();
    assert!(
        first
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    assert!(
        second
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    second_store.close().await;
    first_store.close().await;
    schema.drop_schema().await;
}
