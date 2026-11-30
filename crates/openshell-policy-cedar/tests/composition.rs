// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Composition of gateway-wide and sandbox Cedar policy sets.

use openshell_policy_cedar::CedarEngineError;
use openshell_policy_cedar::composition::{PolicyEffect, compose, policy_entries};

const GLOBAL: &str = r#"
// Fleet baseline.
permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"pypi.org:443"
);

forbid (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"169.254.169.254:80"
);
"#;

const LOCAL: &str = r#"
// The sandbox's own grants.
@id("github/connect")
permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
);
"#;

fn effects(src: &str) -> Vec<PolicyEffect> {
    policy_entries(src)
        .expect("policy parses")
        .into_iter()
        .map(|entry| entry.effect)
        .collect()
}

#[test]
fn entries_keep_source_order_effects_ids_and_text() {
    let entries = policy_entries(&format!("{GLOBAL}{LOCAL}")).expect("policy parses");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].effect, PolicyEffect::Permit);
    assert_eq!(entries[1].effect, PolicyEffect::Forbid);
    assert_eq!(entries[0].id, None, "ids are optional");
    assert_eq!(entries[2].id.as_deref(), Some("github/connect"));
    assert!(
        GLOBAL.contains(&entries[1].text),
        "text is a verbatim slice"
    );
}

#[test]
fn composition_is_the_union_of_the_layers_in_order() {
    let composed = compose(&[GLOBAL, LOCAL]).unwrap();
    assert_eq!(
        effects(&composed),
        [
            PolicyEffect::Permit,
            PolicyEffect::Forbid,
            PolicyEffect::Permit
        ]
    );
    assert!(composed.contains("// Fleet baseline."));
    assert!(composed.contains("// The sandbox's own grants."));
}

#[test]
fn policies_without_ids_compose_even_when_their_text_repeats() {
    let composed = compose(&[GLOBAL, GLOBAL]).unwrap();
    assert_eq!(effects(&composed).len(), 4);
}

#[test]
fn empty_layers_leave_the_other_layer_unchanged() {
    assert_eq!(compose(&["", LOCAL]).unwrap(), LOCAL);
    assert_eq!(compose(&["// only a comment\n", LOCAL]).unwrap(), LOCAL);
    assert_eq!(compose(&[GLOBAL, ""]).unwrap(), GLOBAL);
    let comment = "// a sandbox with no policies yet\n";
    assert_eq!(compose(&["", comment]).unwrap(), comment);
}

#[test]
fn a_layer_that_does_not_parse_is_rejected() {
    assert!(matches!(
        compose(&[GLOBAL, "permit ("]),
        Err(CedarEngineError::PolicyParse(_))
    ));
}

#[test]
fn composition_enforces_the_source_bounds_per_layer() {
    let huge = "// x\n".repeat(openshell_policy_cedar::MAX_POLICY_SOURCE_BYTES / 4);
    assert!(matches!(
        compose(&[&huge, LOCAL]),
        Err(CedarEngineError::PolicyTooLarge { .. })
    ));
}
