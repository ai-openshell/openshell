// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Checks for `@guardrail` forbids: a request one denies is reported as a
//! guardrail denial, which blocks on audit paths too, and the gateway marks
//! the enforced forbids of the gateway-wide layer when it composes it.

use openshell_policy_cedar::composition::{compose, mark_guardrails};
use openshell_policy_cedar::{
    CedarEngine, CedarEngineError, Decision, HttpRequestInput, L7Enforcement,
};

const ENDPOINT: &str = r#"Sandbox::NetworkEndpoint::"api.github.com:443""#;

/// An `HttpRequest` policy on the test endpoint.
fn http_policy(annotations: &str, effect: &str, condition: &str) -> String {
    format!(
        r#"{annotations}
{effect} (
    principal,
    action == Sandbox::Action::"HttpRequest",
    resource == {ENDPOINT}
)
when {{ {condition} }};
"#
    )
}

/// A request routed to the Cedar path `endpoint_path`.
fn request(method: &str, path: &str, endpoint_path: &str) -> HttpRequestInput {
    HttpRequestInput {
        user: "sandbox".to_string(),
        group: "sandbox".to_string(),
        binary_path: "/usr/bin/curl".to_string(),
        host: "api.github.com".to_string(),
        port: 443,
        method: method.to_string(),
        path: path.to_string(),
        endpoint_path: endpoint_path.to_string(),
        ..Default::default()
    }
}

const HOOKS: &str = r#"context.path like("/repos/*/*/hooks/**", "/")"#;
const AUDIT_HOOKS_PATH: &str = "/repos/acme/app/hooks/**";

/// A gateway-wide layer that permits the endpoint and forbids its hooks.
fn gateway_layer() -> String {
    format!(
        "{}{}",
        http_policy(r#"@id("fleet/github")"#, "permit", "true"),
        http_policy(r#"@id("fleet/no-hooks")"#, "forbid", HOOKS),
    )
}

/// A sandbox layer that declares an audit-only path under the hooks.
fn sandbox_layer() -> String {
    http_policy(
        &format!(r#"@path("{AUDIT_HOOKS_PATH}") @enforcement("audit") @id("own/hooks")"#),
        "permit",
        r#"context.method == "POST""#,
    )
}

#[test]
fn a_gateway_wide_forbid_is_a_guardrail_on_a_sandboxs_audit_path() {
    let gateway = mark_guardrails(&gateway_layer()).expect("marks");
    let engine =
        CedarEngine::from_policy_str(&compose(&[&gateway, &sandbox_layer()]).expect("composes"))
            .expect("loads");
    assert_eq!(
        engine
            .l7_endpoint_at("api.github.com", 443, AUDIT_HOOKS_PATH)
            .expect("inspected")
            .enforcement,
        L7Enforcement::Audit,
        "the sandbox's path is audit-only"
    );

    let hook = engine
        .evaluate_l7(&request(
            "POST",
            "/repos/acme/app/hooks/2",
            AUDIT_HOOKS_PATH,
        ))
        .expect("evaluates");
    assert!(
        matches!(&hook.decision, Decision::Deny { matched_policies } if matched_policies == &["fleet/no-hooks"]),
        "{hook:?}"
    );
    assert!(
        hook.guardrail,
        "the gateway-wide forbid blocks on the audit path"
    );

    let other = engine
        .evaluate_l7(&request("GET", "/repos/acme/app", ""))
        .expect("evaluates");
    assert!(other.is_allow());
    assert!(!other.guardrail);
}

#[test]
fn an_unmarked_forbid_on_an_audit_path_is_not_a_guardrail() {
    // Composed without marking, the forbid denies as audit paths always
    // have: the denial is logged, which is what marking prevents.
    let engine = CedarEngine::from_policy_str(
        &compose(&[&gateway_layer(), &sandbox_layer()]).expect("composes"),
    )
    .expect("loads");
    let hook = engine
        .evaluate_l7(&request(
            "POST",
            "/repos/acme/app/hooks/2",
            AUDIT_HOOKS_PATH,
        ))
        .expect("evaluates");
    assert!(!hook.is_allow());
    assert!(!hook.guardrail);
}

#[test]
fn a_denial_no_guardrail_decides_is_not_a_guardrail_denial() {
    let policy = format!(
        "{}{}",
        http_policy("", "permit", r#"context.method == "GET""#),
        http_policy("@guardrail", "forbid", HOOKS),
    );
    let engine = CedarEngine::from_policy_str(&policy).expect("loads");
    let delete = engine
        .evaluate_l7(&request("DELETE", "/repos/acme/app", ""))
        .expect("evaluates");
    assert!(!delete.is_allow(), "no permit matches");
    assert!(!delete.guardrail);
}

#[test]
fn guardrail_marks_only_an_enforced_forbid_and_takes_no_value() {
    for policy in [
        http_policy(r#"@guardrail("gateway")"#, "forbid", HOOKS),
        http_policy("@guardrail", "permit", "true"),
        http_policy(r#"@guardrail @enforcement("audit")"#, "forbid", HOOKS),
        http_policy(r#"@guardrail @enforcement("staged")"#, "forbid", HOOKS),
    ] {
        let error = CedarEngine::from_policy_str(&policy).expect_err("rejected");
        assert!(
            matches!(error, CedarEngineError::UnsupportedPolicy { .. }),
            "{policy}: {error}"
        );
    }
    CedarEngine::from_policy_str(&http_policy(
        r#"@guardrail @enforcement("enforce")"#,
        "forbid",
        HOOKS,
    ))
    .expect("an explicitly enforced forbid may be a guardrail");
}

#[test]
fn marking_leaves_permits_audit_staged_and_marked_forbids_as_written() {
    let unchanged = format!(
        "{}{}{}{}",
        http_policy(r#"@id("p")"#, "permit", "true"),
        http_policy(r#"@enforcement("audit")"#, "forbid", HOOKS),
        http_policy(r#"@enforcement("staged")"#, "forbid", HOOKS),
        http_policy("@guardrail", "forbid", HOOKS),
    );
    assert_eq!(mark_guardrails(&unchanged).expect("marks"), unchanged);

    let marked = mark_guardrails(&format!(
        "// fleet guardrails\n{}{}",
        http_policy(r#"@id("p")"#, "permit", "true"),
        http_policy(r#"@enforcement("enforce") @id("f")"#, "forbid", HOOKS),
    ))
    .expect("marks");
    assert_eq!(marked.matches("@guardrail").count(), 1, "{marked}");
    assert!(
        marked.contains("@guardrail\n@enforcement(\"enforce\") @id(\"f\")"),
        "{marked}"
    );
    CedarEngine::from_policy_str(&marked).expect("the marked layer loads");
}

/// `request` with the repeated query key `tag`.
fn with_tags(values: &[&str]) -> HttpRequestInput {
    HttpRequestInput {
        query: std::collections::BTreeMap::from([(
            "tag".to_string(),
            values.iter().map(ToString::to_string).collect(),
        )]),
        ..request("GET", "/items", "")
    }
}

fn tag_is(value: &str) -> String {
    format!(r#"context.query.hasTag("tag") && context.query.getTag("tag") == "{value}""#)
}

#[test]
fn a_guardrail_in_a_later_query_combination_decides_the_denial() {
    let policy = format!(
        "{}{}{}{}",
        http_policy(r#"@id("a")"#, "permit", &tag_is("a")),
        http_policy(r#"@id("b")"#, "permit", &tag_is("b")),
        http_policy(r#"@id("no-c")"#, "forbid", &tag_is("c")),
        http_policy(
            r#"@guardrail @id("fleet/no-evil")"#,
            "forbid",
            &tag_is("evil")
        ),
    );
    let engine = CedarEngine::from_policy_str(&policy).expect("loads");
    let evaluate = |values: &[&str]| engine.evaluate_l7(&with_tags(values)).expect("evaluates");

    // An earlier denial by an ordinary forbid.
    let after_forbid = evaluate(&["c", "evil"]);
    assert!(after_forbid.guardrail);
    assert!(
        matches!(&after_forbid.decision, Decision::Deny { matched_policies } if matched_policies == &["fleet/no-evil"]),
        "{after_forbid:?}"
    );

    // Combinations allowed by no common permit.
    let no_common = evaluate(&["a", "b", "evil"]);
    assert!(no_common.guardrail, "{no_common:?}");

    let without = evaluate(&["a", "b", "c"]);
    assert!(!without.is_allow());
    assert!(!without.guardrail);
}
