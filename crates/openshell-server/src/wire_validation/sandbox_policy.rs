// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Raw `Sandbox.spec.policy` preservation across read-modify-writes.
//!
//! A gateway that decodes a `Sandbox` written by a newer gateway drops the
//! newer policy restrictions. Re-encoding that `Sandbox` after an unrelated
//! change (status, labels, image state) would erase them from storage. These
//! helpers carry the stored policy bytes through such updates unchanged.
//!
//! Callers pass stored payloads *after* legacy time-field migration, the same
//! bytes they hand to `prost`.

use openshell_core::proto::{Sandbox, SandboxPolicy};
use prost::Message;

use super::{FieldIter, WIRE_LEN, WireRejection, write_len_field};

const SANDBOX_POLICY: &str = "openshell.sandbox.v1.SandboxPolicy";

/// `Sandbox.spec`.
const SANDBOX_SPEC: u32 = 2;
/// `SandboxSpec.policy`.
const SPEC_POLICY: u32 = 7;

/// Raw `Sandbox.spec.policy` bytes, or `None` when no policy is encoded.
///
/// Protobuf merges repeated occurrences of an embedded message, so the
/// payloads of every occurrence are concatenated in wire order.
pub fn extract_spec_policy(sandbox: &[u8]) -> Result<Option<Vec<u8>>, WireRejection> {
    let mut policy: Option<Vec<u8>> = None;
    let mut fields = FieldIter::new(sandbox);
    while let Some(field) = fields.next_field().map_err(WireRejection::Malformed)? {
        if field.number != SANDBOX_SPEC {
            continue;
        }
        require_len(field.wire_type)?;
        let mut spec_fields = FieldIter::new(field.value);
        while let Some(spec_field) = spec_fields.next_field().map_err(WireRejection::Malformed)? {
            if spec_field.number == SPEC_POLICY {
                require_len(spec_field.wire_type)?;
                policy
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(spec_field.value);
            }
        }
    }
    Ok(policy)
}

/// The known fields of the encoded sandbox's `spec.policy`, or `None` when it
/// has no policy.
pub fn known_spec_policy(sandbox: &[u8]) -> Result<Option<SandboxPolicy>, WireRejection> {
    extract_spec_policy(sandbox)?
        .map(|policy| {
            SandboxPolicy::decode(policy.as_slice())
                .map_err(|_| WireRejection::Malformed("sandbox policy does not decode"))
        })
        .transpose()
}

/// Replace every `Sandbox.spec.policy` occurrence in `encoded` with `policy`.
///
/// The policy takes the position of the first policy occurrence in the first
/// `spec`, or the end of that `spec` when it has none. A `spec` is created
/// when `encoded` has none and `policy` is `Some`.
pub fn splice_spec_policy(encoded: &[u8], policy: Option<&[u8]>) -> Result<Vec<u8>, WireRejection> {
    let mut output = Vec::with_capacity(encoded.len() + policy.map_or(0, <[u8]>::len) + 8);
    let mut pending = policy;
    let mut fields = FieldIter::new(encoded);
    while let Some(field) = fields.next_field().map_err(WireRejection::Malformed)? {
        if field.number != SANDBOX_SPEC {
            output.extend_from_slice(field.raw);
            continue;
        }
        require_len(field.wire_type)?;
        let spec = rewrite_spec(field.value, pending.take())?;
        write_len_field(&mut output, SANDBOX_SPEC, &spec);
    }
    if let Some(policy) = pending {
        let mut spec = Vec::with_capacity(policy.len() + 8);
        write_len_field(&mut spec, SPEC_POLICY, policy);
        write_len_field(&mut output, SANDBOX_SPEC, &spec);
    }
    Ok(output)
}

/// Encode `updated`, keeping the stored policy bytes from `original` when the
/// update did not change the policy this build understands.
///
/// When `updated.spec.policy` differs from the known fields of the stored
/// policy, the caller intentionally replaced it and the new encoding wins.
pub fn encode_preserving_spec_policy(
    original: &[u8],
    updated: &Sandbox,
) -> Result<Vec<u8>, WireRejection> {
    let encoded = updated.encode_to_vec();
    Ok(preserve_spec_policy(original, &encoded)?.unwrap_or(encoded))
}

/// `encoded` with the stored `spec.policy` bytes of `original` spliced back,
/// or `None` when there is nothing to preserve.
///
/// Splices only when both encodings carry a policy and their known fields
/// are equal, so a removed or replaced policy is never resurrected.
pub fn preserve_spec_policy(
    original: &[u8],
    encoded: &[u8],
) -> Result<Option<Vec<u8>>, WireRejection> {
    let Some(stored) = extract_spec_policy(original)? else {
        return Ok(None);
    };
    let Some(updated) = extract_spec_policy(encoded)? else {
        return Ok(None);
    };
    if stored == updated {
        return Ok(None);
    }
    // Only a policy this build encoded itself can have lost fields. Incoming
    // bytes with fields this build does not know came through intact, so
    // they win over the stored copy.
    if super::scan_named(SANDBOX_POLICY, &updated, super::ScanOptions::default()).is_err() {
        return Ok(None);
    }
    let decode = |bytes: &[u8]| {
        SandboxPolicy::decode(bytes)
            .map_err(|_| WireRejection::Malformed("sandbox policy does not decode"))
    };
    if decode(&stored)? != decode(&updated)? {
        return Ok(None);
    }
    splice_spec_policy(encoded, Some(&stored)).map(Some)
}

fn rewrite_spec(spec: &[u8], policy: Option<&[u8]>) -> Result<Vec<u8>, WireRejection> {
    let mut output = Vec::with_capacity(spec.len() + policy.map_or(0, <[u8]>::len) + 8);
    let mut pending = policy;
    let mut fields = FieldIter::new(spec);
    while let Some(field) = fields.next_field().map_err(WireRejection::Malformed)? {
        if field.number == SPEC_POLICY {
            require_len(field.wire_type)?;
            if let Some(policy) = pending.take() {
                write_len_field(&mut output, SPEC_POLICY, policy);
            }
        } else {
            output.extend_from_slice(field.raw);
        }
    }
    if let Some(policy) = pending {
        write_len_field(&mut output, SPEC_POLICY, policy);
    }
    Ok(output)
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
    use crate::wire_validation::write_varint;
    use openshell_core::proto::NetworkPolicyRule;
    use openshell_core::proto::SandboxSpec;
    use openshell_core::proto::datamodel::v1::ObjectMeta;

    fn policy_with_rule(name: &str) -> SandboxPolicy {
        let mut policy = SandboxPolicy::default();
        policy.network_policies.insert(
            name.to_string(),
            NetworkPolicyRule {
                name: name.to_string(),
                ..Default::default()
            },
        );
        policy
    }

    fn sandbox(policy: Option<SandboxPolicy>) -> Sandbox {
        Sandbox {
            metadata: Some(ObjectMeta {
                id: "sbx-1".into(),
                name: "demo".into(),
                ..Default::default()
            }),
            spec: Some(SandboxSpec {
                log_level: "info".into(),
                policy,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Append an unknown varint field to an encoded message.
    fn with_unknown(mut payload: Vec<u8>, tag: u32, value: u64) -> Vec<u8> {
        write_varint(&mut payload, u64::from(tag) << 3);
        write_varint(&mut payload, value);
        payload
    }

    /// Encode `sandbox` with `policy_bytes` as its raw spec.policy.
    fn encode_with_raw_policy(sandbox: &Sandbox, policy_bytes: &[u8]) -> Vec<u8> {
        splice_spec_policy(&sandbox.encode_to_vec(), Some(policy_bytes)).unwrap()
    }

    #[test]
    fn extract_returns_none_without_policy() {
        assert_eq!(
            extract_spec_policy(&sandbox(None).encode_to_vec()).unwrap(),
            None
        );
        assert_eq!(extract_spec_policy(&[]).unwrap(), None);
    }

    #[test]
    fn extract_returns_exact_policy_bytes() {
        let policy = policy_with_rule("github");
        let raw = with_unknown(policy.encode_to_vec(), 900, 1);
        let stored = encode_with_raw_policy(&sandbox(Some(policy)), &raw);
        assert_eq!(extract_spec_policy(&stored).unwrap(), Some(raw));
    }

    #[test]
    fn extract_merges_repeated_occurrences() {
        let first = policy_with_rule("a").encode_to_vec();
        let second = policy_with_rule("b").encode_to_vec();
        let mut spec_a = Vec::new();
        write_len_field(&mut spec_a, SPEC_POLICY, &first);
        let mut spec_b = Vec::new();
        write_len_field(&mut spec_b, SPEC_POLICY, &second);
        let mut encoded = Vec::new();
        write_len_field(&mut encoded, SANDBOX_SPEC, &spec_a);
        write_len_field(&mut encoded, SANDBOX_SPEC, &spec_b);

        let merged = extract_spec_policy(&encoded).unwrap().unwrap();
        let decoded_sandbox = Sandbox::decode(encoded.as_slice()).unwrap();
        assert_eq!(
            SandboxPolicy::decode(merged.as_slice()).unwrap(),
            decoded_sandbox.spec.unwrap().policy.unwrap()
        );
    }

    #[test]
    fn splice_round_trips_through_prost() {
        let policy = policy_with_rule("github");
        let original = sandbox(Some(policy.clone()));
        let spliced =
            splice_spec_policy(&original.encode_to_vec(), Some(&policy.encode_to_vec())).unwrap();
        assert_eq!(Sandbox::decode(spliced.as_slice()).unwrap(), original);
    }

    #[test]
    fn splice_creates_spec_when_missing() {
        let policy = policy_with_rule("github");
        let bare = Sandbox::default();
        let spliced =
            splice_spec_policy(&bare.encode_to_vec(), Some(&policy.encode_to_vec())).unwrap();
        let decoded = Sandbox::decode(spliced.as_slice()).unwrap();
        assert_eq!(decoded.spec.unwrap().policy.unwrap(), policy);
    }

    #[test]
    fn splice_none_removes_policy() {
        let spliced = splice_spec_policy(
            &sandbox(Some(policy_with_rule("github"))).encode_to_vec(),
            None,
        )
        .unwrap();
        assert_eq!(extract_spec_policy(&spliced).unwrap(), None);
        let decoded = Sandbox::decode(spliced.as_slice()).unwrap();
        assert_eq!(decoded.spec.unwrap().log_level, "info");
    }

    #[test]
    fn unrelated_update_preserves_newer_policy_bytes() {
        let policy = policy_with_rule("github");
        // A newer gateway wrote a restriction this build does not know.
        let newer_policy = with_unknown(policy.encode_to_vec(), 900, 1);
        let stored = encode_with_raw_policy(&sandbox(Some(policy)), &newer_policy);

        // This build decodes (dropping tag 900) and changes only labels.
        let mut updated = Sandbox::decode(stored.as_slice()).unwrap();
        updated
            .metadata
            .as_mut()
            .unwrap()
            .labels
            .insert("team".into(), "infra".into());
        assert_eq!(
            extract_spec_policy(&updated.encode_to_vec()).unwrap(),
            Some(policy_with_rule("github").encode_to_vec()),
            "plain prost re-encoding drops the newer restriction"
        );

        let rewritten = encode_preserving_spec_policy(&stored, &updated).unwrap();
        assert_eq!(extract_spec_policy(&rewritten).unwrap(), Some(newer_policy));
        let decoded = Sandbox::decode(rewritten.as_slice()).unwrap();
        assert_eq!(decoded.metadata.unwrap().labels["team"], "infra");
    }

    #[test]
    fn intentional_policy_replacement_wins() {
        let policy = policy_with_rule("github");
        let newer_policy = with_unknown(policy.encode_to_vec(), 900, 1);
        let stored = encode_with_raw_policy(&sandbox(Some(policy)), &newer_policy);

        let mut updated = Sandbox::decode(stored.as_slice()).unwrap();
        let replacement = policy_with_rule("pypi");
        updated.spec.as_mut().unwrap().policy = Some(replacement.clone());

        let rewritten = encode_preserving_spec_policy(&stored, &updated).unwrap();
        assert_eq!(
            extract_spec_policy(&rewritten).unwrap(),
            Some(replacement.encode_to_vec())
        );
    }

    #[test]
    fn incoming_policy_bytes_with_unknown_fields_are_kept() {
        let policy = policy_with_rule("github");
        let stored = sandbox(Some(policy.clone())).encode_to_vec();
        let newer_policy = with_unknown(policy.encode_to_vec(), 900, 1);
        let incoming = encode_with_raw_policy(&sandbox(Some(policy)), &newer_policy);
        assert_eq!(preserve_spec_policy(&stored, &incoming).unwrap(), None);
    }

    #[test]
    fn preserve_never_resurrects_a_removed_policy() {
        let policy = policy_with_rule("github");
        let newer_policy = with_unknown(policy.encode_to_vec(), 900, 1);
        let stored = encode_with_raw_policy(&sandbox(Some(policy)), &newer_policy);
        let mut updated = Sandbox::decode(stored.as_slice()).unwrap();
        updated.spec.as_mut().unwrap().policy = None;
        assert_eq!(
            preserve_spec_policy(&stored, &updated.encode_to_vec()).unwrap(),
            None
        );
        assert_eq!(
            preserve_spec_policy(&sandbox(None).encode_to_vec(), &stored).unwrap(),
            None
        );
    }

    #[test]
    fn malformed_payload_is_rejected() {
        assert!(matches!(
            extract_spec_policy(&[0x12, 0x05, 0x00]),
            Err(WireRejection::Malformed(_))
        ));
        // Sandbox.spec encoded as a varint.
        assert!(matches!(
            extract_spec_policy(&[0x10, 0x01]),
            Err(WireRejection::Malformed(_))
        ));
    }
}
