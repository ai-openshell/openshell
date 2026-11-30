// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Persistence-boundary validation of stored policy payloads (RFC 0027).
//!
//! A newer gateway sharing storage, or one rolled back from, can leave policy
//! restrictions this build does not know. Loaders scan the raw bytes before
//! `prost` decodes them so such a policy is refused rather than silently
//! broadened.

use tonic::Status;

use super::{
    FieldIter, LEGACY_STORED_POLICY_RESERVED, ScanOptions, WIRE_LEN, WireRejection, scan_named,
};

const SANDBOX_POLICY: &str = "openshell.sandbox.v1.SandboxPolicy";
const NETWORK_POLICY_RULE: &str = "openshell.sandbox.v1.NetworkPolicyRule";
const NETWORK_ENDPOINT: &str = "openshell.sandbox.v1.NetworkEndpoint";

/// `DraftChunkPayload` fields that carry policy.
const DRAFT_PROPOSED_RULE: u32 = 2;
const DRAFT_CURRENT_EFFECTIVE_POLICY: u32 = 17;
const DRAFT_CANDIDATE_EFFECTIVE_POLICY: u32 = 18;
/// `StoredProviderProfile.profile` and `ProviderProfile.endpoints`.
const STORED_PROFILE: u32 = 2;
const PROFILE_ENDPOINTS: u32 = 6;

const LEGACY: ScanOptions<'static> = ScanOptions {
    allowed_reserved: LEGACY_STORED_POLICY_RESERVED,
};

/// Where a stored policy was loaded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredPolicySource {
    /// A sandbox policy revision.
    History,
    /// The gateway-wide policy setting.
    Global,
    /// `Sandbox.spec.policy`.
    Spec,
}

impl StoredPolicySource {
    /// The `source` label of `openshell_server_stored_policy_unknown_fields_total`.
    const fn label(self) -> &'static str {
        match self {
            Self::History => "policy_history",
            Self::Global => "global_policy",
            Self::Spec => "spec_policy",
        }
    }

    const fn description(self) -> &'static str {
        match self {
            Self::History => "sandbox policy history",
            Self::Global => "global policy setting",
            Self::Spec => "sandbox spec policy",
        }
    }
}

/// Count a stored payload this build refuses, by where it was stored.
fn count(source: &'static str) {
    metrics::counter!(
        "openshell_server_stored_policy_unknown_fields_total",
        "source" => source,
    )
    .increment(1);
}

/// Refuse a stored policy with unknown fields or enum values.
///
/// Returns `FAILED_PRECONDITION` so configuration delivery marks the
/// configuration not admitted. Malformed bytes pass through: the caller's
/// `prost` decode reports them exactly as before.
pub fn require_known_stored_policy(
    payload: &[u8],
    source: StoredPolicySource,
) -> Result<(), Status> {
    match scan_named(SANDBOX_POLICY, payload, LEGACY) {
        Ok(()) | Err(WireRejection::Malformed(_)) => Ok(()),
        Err(rejection) => {
            count(source.label());
            Err(stored_rejection(source.description(), &rejection))
        }
    }
}

/// The status for a stored policy this build cannot represent.
pub fn stored_rejection(source: &str, rejection: &WireRejection) -> Status {
    Status::failed_precondition(format!(
        "{source} uses protobuf fields this gateway ({}) does not know; \
         upgrade the gateway or replace the policy ({rejection})",
        openshell_core::VERSION
    ))
}

/// Scan the policy-bearing fields of a raw `DraftChunkPayload`.
pub fn scan_draft_chunk_payload(payload: &[u8]) -> Result<(), WireRejection> {
    let mut fields = FieldIter::new(payload);
    while let Some(field) = fields.next_field().map_err(WireRejection::Malformed)? {
        let message = match field.number {
            DRAFT_PROPOSED_RULE => NETWORK_POLICY_RULE,
            DRAFT_CURRENT_EFFECTIVE_POLICY | DRAFT_CANDIDATE_EFFECTIVE_POLICY => SANDBOX_POLICY,
            _ => continue,
        };
        require_len(field.wire_type)?;
        scan_named(message, field.value, LEGACY).inspect_err(|_| count("draft_chunk"))?;
    }
    Ok(())
}

/// Scan the endpoint restrictions of a raw `StoredProviderProfile`.
pub fn scan_stored_provider_profile(payload: &[u8]) -> Result<(), WireRejection> {
    let mut fields = FieldIter::new(payload);
    while let Some(field) = fields.next_field().map_err(WireRejection::Malformed)? {
        if field.number != STORED_PROFILE {
            continue;
        }
        require_len(field.wire_type)?;
        let mut profile = FieldIter::new(field.value);
        while let Some(profile_field) = profile.next_field().map_err(WireRejection::Malformed)? {
            if profile_field.number != PROFILE_ENDPOINTS {
                continue;
            }
            require_len(profile_field.wire_type)?;
            scan_named(
                NETWORK_ENDPOINT,
                profile_field.value,
                ScanOptions::default(),
            )
            .inspect_err(|_| count("provider_profile"))?;
        }
    }
    Ok(())
}

fn require_len(wire_type: u8) -> Result<(), WireRejection> {
    if wire_type == WIRE_LEN {
        Ok(())
    } else {
        Err(WireRejection::Malformed(
            "message field has the wrong wire type",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_proto::{DraftChunkPayload, StoredProviderProfile};
    use crate::wire_validation::{ViolationKind, write_len_field, write_varint};
    use openshell_core::proto::{
        NetworkBinary, NetworkEndpoint, NetworkPolicyRule, ProviderProfile, SandboxPolicy,
    };
    use prost::Message;

    fn with_unknown(mut payload: Vec<u8>, tag: u32) -> Vec<u8> {
        write_varint(&mut payload, u64::from(tag) << 3);
        write_varint(&mut payload, 1);
        payload
    }

    fn rule() -> NetworkPolicyRule {
        NetworkPolicyRule {
            name: "github".into(),
            endpoints: vec![NetworkEndpoint {
                host: "github.com".into(),
                port: 443,
                ..Default::default()
            }],
            binaries: vec![NetworkBinary {
                path: "/usr/bin/git".into(),
            }],
        }
    }

    #[test]
    fn stored_policy_with_unknown_field_is_a_failed_precondition() {
        let policy = SandboxPolicy::default().encode_to_vec();
        assert!(require_known_stored_policy(&policy, StoredPolicySource::History).is_ok());
        let status =
            require_known_stored_policy(&with_unknown(policy, 900), StoredPolicySource::History)
                .unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(status.message().contains("#900"), "{}", status.message());
        assert!(crate::grpc::policy::is_configuration_rejection(&status));
    }

    #[test]
    fn stored_policy_tolerates_the_legacy_advisor_flag_only() {
        let mut binary = NetworkBinary {
            path: "/usr/bin/git".into(),
        }
        .encode_to_vec();
        write_varint(&mut binary, 2 << 3);
        write_varint(&mut binary, 1);
        let mut rule = Vec::new();
        write_len_field(&mut rule, 3, &binary);
        let mut entry = Vec::new();
        write_len_field(&mut entry, 1, b"github");
        write_len_field(&mut entry, 2, &rule);
        let mut policy = Vec::new();
        write_len_field(&mut policy, 5, &entry);
        assert!(require_known_stored_policy(&policy, StoredPolicySource::History).is_ok());
    }

    #[test]
    fn malformed_stored_policy_is_left_to_the_decoder() {
        assert!(require_known_stored_policy(&[0x2a, 0x05], StoredPolicySource::History).is_ok());
    }

    #[test]
    fn draft_chunk_scans_policy_fields_only() {
        let payload = DraftChunkPayload {
            rule_name: "github".into(),
            proposed_rule: Some(rule()),
            current_effective_policy: Some(SandboxPolicy::default()),
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(scan_draft_chunk_payload(&payload), Ok(()));
        // An unknown draft wrapper field is not a policy restriction.
        assert_eq!(
            scan_draft_chunk_payload(&with_unknown(payload.clone(), 900)),
            Ok(())
        );

        let mut restricted = payload;
        write_len_field(
            &mut restricted,
            DRAFT_PROPOSED_RULE,
            &with_unknown(rule().encode_to_vec(), 901),
        );
        let Err(WireRejection::Violations { violations, .. }) =
            scan_draft_chunk_payload(&restricted)
        else {
            panic!("expected a violation");
        };
        assert_eq!(violations[0].kind, ViolationKind::UnknownField { tag: 901 });

        let mut candidate = Vec::new();
        write_len_field(
            &mut candidate,
            DRAFT_CANDIDATE_EFFECTIVE_POLICY,
            &with_unknown(Vec::new(), 902),
        );
        assert!(scan_draft_chunk_payload(&candidate).is_err());
    }

    #[test]
    fn stored_profile_scans_endpoint_restrictions() {
        let stored = StoredProviderProfile {
            metadata: None,
            profile: Some(ProviderProfile {
                endpoints: vec![rule().endpoints[0].clone()],
                ..Default::default()
            }),
        };
        let payload = stored.encode_to_vec();
        assert_eq!(scan_stored_provider_profile(&payload), Ok(()));

        let mut profile = stored.profile.unwrap().encode_to_vec();
        write_len_field(
            &mut profile,
            PROFILE_ENDPOINTS,
            &with_unknown(NetworkEndpoint::default().encode_to_vec(), 903),
        );
        let mut restricted = Vec::new();
        write_len_field(&mut restricted, STORED_PROFILE, &profile);
        let Err(WireRejection::Violations { violations, .. }) =
            scan_stored_provider_profile(&restricted)
        else {
            panic!("expected a violation");
        };
        assert_eq!(violations[0].field(), "#903");
    }
}
