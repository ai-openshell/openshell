// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use openshell_core::proto::{
    NetworkBinary, NetworkEndpoint, NetworkPolicyRule, Sandbox, SandboxPolicy,
    SandboxRestartPolicy, SandboxSpec,
};
use prost::Message;

const SANDBOX: &str = "openshell.v1.Sandbox";
const POLICY: &str = "openshell.sandbox.v1.SandboxPolicy";

fn varint_field(output: &mut Vec<u8>, number: u32, value: u64) {
    write_varint(output, u64::from(number) << 3);
    write_varint(output, value);
}

fn with_unknown(mut payload: Vec<u8>, number: u32) -> Vec<u8> {
    varint_field(&mut payload, number, 1);
    payload
}

fn violations(result: Result<(), WireRejection>) -> (Vec<FieldViolation>, bool) {
    match result {
        Err(WireRejection::Violations {
            violations,
            truncated,
        }) => (violations, truncated),
        other => panic!("expected violations, got {other:?}"),
    }
}

fn fields(result: Result<(), WireRejection>) -> Vec<String> {
    violations(result)
        .0
        .iter()
        .map(FieldViolation::field)
        .collect()
}

fn rule_with_endpoints(count: usize) -> NetworkPolicyRule {
    NetworkPolicyRule {
        name: "github".into(),
        endpoints: (0..count)
            .map(|index| NetworkEndpoint {
                host: format!("host{index}.example.com"),
                port: 443,
                ..Default::default()
            })
            .collect(),
        binaries: vec![NetworkBinary {
            path: "/usr/bin/git".into(),
        }],
    }
}

#[test]
fn known_messages_pass() {
    let mut policy = SandboxPolicy::default();
    policy
        .network_policies
        .insert("github".into(), rule_with_endpoints(3));
    let sandbox = Sandbox {
        spec: Some(SandboxSpec {
            policy: Some(policy.clone()),
            restart_policy: SandboxRestartPolicy::OnFailure.into(),
            command: vec!["sleep".into(), "infinity".into()],
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(
        scan_named(POLICY, &policy.encode_to_vec(), ScanOptions::default()),
        Ok(())
    );
    assert_eq!(
        scan_named(SANDBOX, &sandbox.encode_to_vec(), ScanOptions::default()),
        Ok(())
    );
    assert_eq!(scan_named(SANDBOX, &[], ScanOptions::default()), Ok(()));
}

#[test]
fn unknown_root_field_is_reported() {
    let bytes = with_unknown(SandboxPolicy::default().encode_to_vec(), 900);
    let (found, truncated) = violations(scan_named(POLICY, &bytes, ScanOptions::default()));
    assert!(!truncated);
    assert_eq!(
        found,
        vec![FieldViolation {
            path: String::new(),
            kind: ViolationKind::UnknownField { tag: 900 },
        }]
    );
    assert_eq!(found[0].field(), "#900");
}

#[test]
fn nested_paths_name_map_values_and_repeated_indexes() {
    let mut rule = rule_with_endpoints(0);
    let endpoints = [
        NetworkEndpoint {
            host: "a.example.com".into(),
            ..Default::default()
        }
        .encode_to_vec(),
        with_unknown(
            NetworkEndpoint {
                host: "b.example.com".into(),
                ..Default::default()
            }
            .encode_to_vec(),
            901,
        ),
    ];
    rule.endpoints.clear();
    let mut rule_bytes = rule.encode_to_vec();
    for endpoint in &endpoints {
        write_len_field(&mut rule_bytes, 2, endpoint);
    }
    let rule_bytes = with_unknown(rule_bytes, 902);

    // network_policies is map<string, NetworkPolicyRule> at tag 5.
    let mut entry = Vec::new();
    write_len_field(&mut entry, 1, b"caller-authored-key");
    write_len_field(&mut entry, 2, &rule_bytes);
    let mut policy = Vec::new();
    write_len_field(&mut policy, 5, &entry);

    assert_eq!(
        fields(scan_named(POLICY, &policy, ScanOptions::default())),
        vec![
            "network_policies[*].endpoints[1]#901".to_string(),
            "network_policies[*]#902".to_string(),
        ]
    );
}

#[test]
fn reserved_tags_are_reported_unless_allowed() {
    // NetworkBinary reserves tag 2, the legacy advisor_proposed flag.
    let binary = with_unknown(
        NetworkBinary {
            path: "/usr/bin/git".into(),
        }
        .encode_to_vec(),
        2,
    );
    let descriptor = message_descriptor("openshell.sandbox.v1.NetworkBinary").unwrap();
    let (found, _) = violations(scan(&descriptor, &binary, ScanOptions::default()));
    assert_eq!(found[0].kind, ViolationKind::ReservedField { tag: 2 });
    assert_eq!(found[0].description(), "reserved field 2");

    let legacy = ScanOptions {
        allowed_reserved: LEGACY_STORED_POLICY_RESERVED,
    };
    assert_eq!(scan(&descriptor, &binary, legacy), Ok(()));

    // Only the legacy varint encoding is tolerated.
    let mut length_delimited = NetworkBinary {
        path: "/usr/bin/git".into(),
    }
    .encode_to_vec();
    write_len_field(&mut length_delimited, 2, b"not-a-boolean");
    assert_eq!(
        fields(scan(&descriptor, &length_delimited, legacy)),
        vec!["#2".to_string()]
    );

    // The allowance never covers unreserved tags.
    let unreserved = with_unknown(binary, 3);
    assert_eq!(
        fields(scan(&descriptor, &unreserved, legacy)),
        vec!["#3".to_string()]
    );
}

#[test]
fn unknown_enum_values_are_reported() {
    let sandbox = Sandbox {
        spec: Some(SandboxSpec {
            log_level: "info".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut spec = SandboxSpec {
        log_level: "info".into(),
        ..Default::default()
    }
    .encode_to_vec();
    // SandboxSpec.restart_policy = 99.
    varint_field(&mut spec, 15, 99);
    let mut bytes = Sandbox {
        spec: None,
        ..sandbox
    }
    .encode_to_vec();
    write_len_field(&mut bytes, 2, &spec);

    let (found, _) = violations(scan_named(SANDBOX, &bytes, ScanOptions::default()));
    assert_eq!(
        found,
        vec![FieldViolation {
            path: "spec.restart_policy".into(),
            kind: ViolationKind::UnknownEnumValue { value: Some(99) },
        }]
    );
    assert_eq!(found[0].field(), "spec.restart_policy");
    assert_eq!(found[0].description(), "unrecognized enum value 99");
}

#[test]
fn negative_enum_values_decode_like_prost() {
    let mut spec = Vec::new();
    // -1 as a sign-extended ten-byte varint.
    varint_field(&mut spec, 15, u64::MAX);
    let (found, _) = violations(scan_named(
        "openshell.v1.SandboxSpec",
        &spec,
        ScanOptions::default(),
    ));
    assert_eq!(
        found[0].kind,
        ViolationKind::UnknownEnumValue { value: Some(-1) }
    );
}

#[test]
fn packed_repeated_enums_are_checked() {
    // InterceptorBinding.phases is `repeated GatewayInterceptorPhase`.
    let descriptor =
        message_descriptor("openshell.gateway_interceptor.v1.InterceptorBinding").unwrap();
    let mut packed = Vec::new();
    write_varint(&mut packed, 2);
    write_varint(&mut packed, 77);
    let mut bytes = Vec::new();
    write_len_field(&mut bytes, 3, &packed);
    let (found, _) = violations(scan(&descriptor, &bytes, ScanOptions::default()));
    assert_eq!(
        found,
        vec![FieldViolation {
            path: "phases".into(),
            kind: ViolationKind::UnknownEnumValue { value: Some(77) },
        }]
    );

    // Unpacked encoding of the same field is equally checked.
    let mut unpacked = Vec::new();
    varint_field(&mut unpacked, 3, 2);
    assert_eq!(scan(&descriptor, &unpacked, ScanOptions::default()), Ok(()));
    varint_field(&mut unpacked, 3, 78);
    assert_eq!(
        fields(scan(&descriptor, &unpacked, ScanOptions::default())),
        vec!["phases"]
    );
}

#[test]
fn struct_keys_are_not_inspected() {
    let mut nested = prost_types::Struct::default();
    nested.fields.insert(
        "any_caller_key".into(),
        prost_types::Value {
            kind: Some(prost_types::value::Kind::StringValue("value".into())),
        },
    );
    assert_eq!(
        scan_named(
            "google.protobuf.Struct",
            &nested.encode_to_vec(),
            ScanOptions::default()
        ),
        Ok(())
    );
}

#[test]
fn nesting_beyond_limit_is_rejected() {
    fn nested_value(depth: usize) -> prost_types::Value {
        let mut value = prost_types::Value {
            kind: Some(prost_types::value::Kind::NumberValue(1.0)),
        };
        for _ in 0..depth {
            value = prost_types::Value {
                kind: Some(prost_types::value::Kind::ListValue(
                    prost_types::ListValue {
                        values: vec![value],
                    },
                )),
            };
        }
        value
    }
    // Each list level nests ListValue then Value: two messages per level.
    let shallow = nested_value(MAX_DEPTH / 2).encode_to_vec();
    assert_eq!(
        scan_named("google.protobuf.Value", &shallow, ScanOptions::default()),
        Ok(())
    );
    let deep = nested_value(MAX_DEPTH / 2 + 1).encode_to_vec();
    assert_eq!(
        scan_named("google.protobuf.Value", &deep, ScanOptions::default()),
        Err(WireRejection::TooDeep)
    );
}

#[test]
fn violations_stop_after_limit() {
    let mut bytes = Vec::new();
    for number in 0..(u32::try_from(MAX_VIOLATIONS).unwrap() + 4) {
        varint_field(&mut bytes, 900 + number, 1);
    }
    let (found, truncated) = violations(scan_named(POLICY, &bytes, ScanOptions::default()));
    assert_eq!(found.len(), MAX_VIOLATIONS);
    assert!(truncated);

    let mut exact = Vec::new();
    for number in 0..u32::try_from(MAX_VIOLATIONS).unwrap() {
        varint_field(&mut exact, 900 + number, 1);
    }
    let (found, truncated) = violations(scan_named(POLICY, &exact, ScanOptions::default()));
    assert_eq!(found.len(), MAX_VIOLATIONS);
    assert!(!truncated);
}

#[test]
fn malformed_encodings_are_rejected() {
    let options = ScanOptions::default();
    // Truncated length-delimited field.
    assert!(matches!(
        scan_named(POLICY, &[0x2a, 0x05, 0x00], options),
        Err(WireRejection::Malformed(_))
    ));
    // Field number zero.
    assert!(matches!(
        scan_named(POLICY, &[0x00, 0x00], options),
        Err(WireRejection::Malformed(_))
    ));
    // Group wire type.
    assert!(matches!(
        scan_named(POLICY, &[0x0b], options),
        Err(WireRejection::Malformed(_))
    ));
    // Overlong varint.
    assert!(matches!(
        scan_named(POLICY, &[0xff; 11], options),
        Err(WireRejection::Malformed(_))
    ));
    // Message field encoded as a varint: network_policies (tag 5).
    assert!(matches!(
        scan_named(POLICY, &[0x28, 0x01], options),
        Err(WireRejection::Malformed(_))
    ));
}

#[test]
fn unknown_fields_with_any_wire_type_are_skipped() {
    let mut bytes = Vec::new();
    // Tag 900 as fixed64, fixed32, and length-delimited.
    write_varint(&mut bytes, (900 << 3) | 1);
    bytes.extend_from_slice(&[0; 8]);
    write_varint(&mut bytes, (901 << 3) | 5);
    bytes.extend_from_slice(&[0; 4]);
    write_len_field(&mut bytes, 902, b"opaque");
    assert_eq!(
        fields(scan_named(POLICY, &bytes, ScanOptions::default())),
        vec!["#900", "#901", "#902"]
    );
}

#[test]
fn secret_option_resolves() {
    let descriptor = message_descriptor("openshell.compute.v1.AuthenticateSandboxRequest").unwrap();
    assert!(is_secret(
        &descriptor.get_field_by_name("credential").unwrap()
    ));
    let policy = message_descriptor(POLICY).unwrap();
    assert!(!is_secret(&policy.get_field(1).unwrap()));
}

#[test]
fn status_carries_error_info_and_field_violations() {
    let bytes = with_unknown(SandboxPolicy::default().encode_to_vec(), 900);
    let status = scan_named(POLICY, &bytes, ScanOptions::default())
        .unwrap_err()
        .into_status();
    assert_eq!(status.code(), Code::InvalidArgument);
    let details = rpc_error::decode_details(&status).expect("status details");
    let info = details.error_info().expect("error info");
    assert_eq!(info.reason, rpc_error::UNKNOWN_PROTOBUF_FIELD);
    assert_eq!(info.domain, rpc_error::ERROR_DOMAIN);
    assert_eq!(info.metadata["gateway_version"], openshell_core::VERSION);
    let bad_request = details.bad_request().expect("bad request");
    assert_eq!(bad_request.field_violations.len(), 1);
    assert_eq!(bad_request.field_violations[0].field, "#900");
    assert_eq!(
        bad_request.field_violations[0].description,
        "unknown field 900"
    );
}

#[test]
fn malformed_status_has_no_unknown_field_reason() {
    let status = WireRejection::Malformed("truncated field").into_status();
    assert_eq!(status.code(), Code::InvalidArgument);
    assert!(
        rpc_error::decode_details(&status)
            .and_then(|details| details.error_info().cloned())
            .is_none()
    );
}

#[test]
fn display_never_echoes_values() {
    let mut payload = SandboxPolicy::default().encode_to_vec();
    write_len_field(&mut payload, 900, b"super-secret-token");
    let rejection = scan_named(POLICY, &payload, ScanOptions::default()).unwrap_err();
    let rendered = rejection.to_string();
    assert!(!rendered.contains("super-secret-token"));
    let status = rejection.into_status();
    assert!(!status.message().contains("super-secret-token"));
    assert!(
        !String::from_utf8_lossy(status.details()).contains("super-secret-token"),
        "status details must not echo unknown field bytes"
    );
}
