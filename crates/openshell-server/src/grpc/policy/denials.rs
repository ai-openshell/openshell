// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Network denials of Cedar sandboxes.
//!
//! A denial is stored as its own record, scoped to the sandbox's id, apart from
//! the sandbox's policy revisions. Deleting the sandbox deletes its denials, and
//! a sandbox created later under the same name has a new id, so it never
//! inherits them. The gateway compiles a sandbox's denials into a layer of
//! `forbid` policies and composes it last into the Cedar policy it delivers.

use std::collections::{BTreeMap, BTreeSet};

use openshell_core::proto::SandboxPolicy as ProtoSandboxPolicy;
use openshell_policy::NetworkDenial;
use serde::{Deserialize, Serialize};
use tonic::Status;

use crate::persistence::{PersistenceError, Store};

/// Object type of a stored denial.
pub const NETWORK_DENIAL_OBJECT_TYPE: &str = "sandbox_network_denial";

/// Most denials one sandbox may hold. Each compiles to two policies, and the
/// composed policy must stay within the Cedar source bounds.
pub(super) const MAX_DENIALS_PER_SANDBOX: usize = 256;

#[derive(Debug, Serialize, Deserialize)]
struct StoredDenial {
    host: String,
    port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binary_path: Option<String>,
    /// The caller's annotations on the update that added the denial.
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

impl From<StoredDenial> for NetworkDenial {
    fn from(stored: StoredDenial) -> Self {
        Self {
            host: stored.host,
            port: stored.port,
            binary_path: stored.binary_path,
        }
    }
}

/// The record name of a denial: unique per sandbox and denial, so adding the
/// same denial twice keeps one record.
fn record_name(sandbox_id: &str, denial: &NetworkDenial) -> String {
    format!(
        "{sandbox_id}/{}:{}/{}",
        denial.host,
        denial.port,
        denial.binary_path.as_deref().unwrap_or("*")
    )
}

/// The sandbox's denials, sorted, without duplicates.
pub(super) async fn load_denials(
    store: &Store,
    sandbox_id: &str,
) -> Result<Vec<NetworkDenial>, Status> {
    let limit = u32::try_from(MAX_DENIALS_PER_SANDBOX + 1).unwrap_or(u32::MAX);
    let records = store
        .list_by_scope(NETWORK_DENIAL_OBJECT_TYPE, sandbox_id, limit, 0)
        .await
        .map_err(|e| Status::internal(format!("list network denials failed: {e}")))?;
    let mut denials = BTreeSet::new();
    for record in records {
        let stored: StoredDenial = serde_json::from_slice(&record.payload)
            .map_err(|e| Status::internal(format!("decode network denial failed: {e}")))?;
        denials.insert(NetworkDenial::from(stored));
    }
    Ok(denials.into_iter().collect())
}

/// Stores `denials` for the sandbox and returns the record ids of those that
/// were new.
///
/// Each denial is checked to compile before any is stored. A denial the
/// sandbox already has is kept once.
pub(super) async fn add_denials(
    store: &Store,
    workspace: &str,
    sandbox_id: &str,
    denials: &[NetworkDenial],
    annotations: &std::collections::HashMap<String, String>,
) -> Result<Vec<String>, Status> {
    openshell_policy::cedar_denial_layer(denials)
        .map_err(|violation| Status::invalid_argument(violation.to_string()))?;

    let existing: BTreeSet<_> = load_denials(store, sandbox_id).await?.into_iter().collect();
    let new: BTreeSet<_> = denials
        .iter()
        .filter(|denial| !existing.contains(*denial))
        .cloned()
        .collect();
    if existing.len() + new.len() > MAX_DENIALS_PER_SANDBOX {
        return Err(Status::resource_exhausted(format!(
            "a sandbox holds at most {MAX_DENIALS_PER_SANDBOX} network denials"
        )));
    }

    let annotations: BTreeMap<_, _> = annotations
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let mut added = Vec::new();
    for denial in new {
        let payload = serde_json::to_vec(&StoredDenial {
            host: denial.host.clone(),
            port: denial.port,
            binary_path: denial.binary_path.clone(),
            annotations: annotations.clone(),
        })
        .map_err(|e| Status::internal(format!("encode network denial failed: {e}")))?;
        let id = uuid::Uuid::new_v4().to_string();
        match store
            .create_scoped(
                NETWORK_DENIAL_OBJECT_TYPE,
                &id,
                &record_name(sandbox_id, &denial),
                workspace,
                sandbox_id,
                &payload,
                None,
            )
            .await
        {
            Ok(_) => added.push(id),
            // A concurrent update stored the same denial.
            Err(PersistenceError::UniqueViolation { .. }) => {}
            Err(e) => {
                remove_denials(store, &added).await;
                return Err(Status::internal(format!(
                    "store network denial failed: {e}"
                )));
            }
        }
    }
    Ok(added)
}

/// Removes denial records by id, best effort. Undoes [`add_denials`] when the
/// revision that records the change cannot be written.
pub(super) async fn remove_denials(store: &Store, ids: &[String]) {
    for id in ids {
        if let Err(error) = store.delete(NETWORK_DENIAL_OBJECT_TYPE, id).await {
            tracing::warn!(%error, denial_id = %id, "failed to remove a network denial");
        }
    }
}

/// Composes `denials` last into a Cedar policy. A YAML policy, or no denials,
/// leaves the policy unchanged.
pub(super) fn apply_denials(
    mut policy: ProtoSandboxPolicy,
    denials: &[NetworkDenial],
) -> Result<ProtoSandboxPolicy, Status> {
    if denials.is_empty() || !policy.is_cedar() {
        return Ok(policy);
    }
    let compose = || {
        let layer = openshell_policy::cedar_denial_layer(denials)?;
        openshell_policy::compose_cedar_layers(&[policy.cedar_source(), &layer])
    };
    let source = compose().map_err(|violation| {
        Status::failed_precondition(format!(
            "composing the sandbox's network denials failed: {violation}"
        ))
    })?;
    policy.cedar_policy = Some(openshell_core::proto::CedarPolicy { source });
    Ok(policy)
}

/// Composes the sandbox's stored denials into its Cedar policy; see
/// [`apply_denials`]. A YAML policy is returned without a store read.
pub(super) async fn apply_stored_denials(
    store: &Store,
    sandbox_id: &str,
    policy: ProtoSandboxPolicy,
) -> Result<ProtoSandboxPolicy, Status> {
    if !policy.is_cedar() {
        return Ok(policy);
    }
    let denials = load_denials(store, sandbox_id).await?;
    apply_denials(policy, &denials)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_name_tells_denials_apart_and_names_every_binary() {
        let endpoint = NetworkDenial {
            host: "api.github.com".to_string(),
            port: 443,
            binary_path: None,
        };
        let binary = NetworkDenial {
            binary_path: Some("/usr/bin/gh".to_string()),
            ..endpoint.clone()
        };
        assert_eq!(record_name("sb-1", &endpoint), "sb-1/api.github.com:443/*");
        assert_eq!(
            record_name("sb-1", &binary),
            "sb-1/api.github.com:443//usr/bin/gh"
        );
        assert_ne!(
            record_name("sb-2", &endpoint),
            record_name("sb-1", &endpoint)
        );
    }

    #[test]
    fn a_yaml_policy_is_never_changed() {
        let policy = ProtoSandboxPolicy::default();
        let denial = NetworkDenial {
            host: "a.com".to_string(),
            port: 443,
            binary_path: None,
        };
        assert_eq!(
            apply_denials(policy.clone(), &[denial]).expect("unchanged"),
            policy
        );
    }
}
