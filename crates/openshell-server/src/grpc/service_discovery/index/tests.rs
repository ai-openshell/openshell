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
