// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end checks that [`CedarEngine::evaluate_l7`] evaluates
//! `HttpRequest` requests against hand-authored `HttpRequest` policies in
//! `tests/fixtures/policies.cedar` — the authoritative Cedar-sourced-sandbox
//! path, where L7 policies are authored directly (no compilation step).

use openshell_policy_cedar::{
    CedarEngine, CedarEngineError, Decision, HttpRequestInput, L7Evaluation,
};

const POLICIES: &str = include_str!("fixtures/policies.cedar");

fn engine() -> CedarEngine {
    CedarEngine::from_policy_str(POLICIES).expect("fixture policy set must parse")
}

fn request(method: &str, path: &str) -> HttpRequestInput {
    HttpRequestInput {
        user: "sandbox".to_string(),
        group: "sandbox".to_string(),
        binary_path: "/sandbox/.venv/bin/python3".to_string(),
        ancestors: Vec::new(),
        host: "integrate.api.nvidia.com".to_string(),
        port: 443,
        method: method.to_string(),
        path: path.to_string(),
        command: String::new(),
        jsonrpc_method: String::new(),
        ..Default::default()
    }
}

#[test]
fn allows_the_exact_permitted_request() {
    let allowed = engine()
        .evaluate_l7(&request("POST", "/v1/chat/completions"))
        .expect("request must be representable in the schema")
        .is_allow();
    assert!(allowed);
}

#[test]
fn denies_a_different_path_on_the_same_tunnel() {
    let allowed = engine()
        .evaluate_l7(&request("POST", "/v1/admin/delete-everything"))
        .expect("request must be representable in the schema")
        .is_allow();
    assert!(!allowed);
}

#[test]
fn denies_wrong_method() {
    let allowed = engine()
        .evaluate_l7(&request("GET", "/v1/chat/completions"))
        .expect("request must be representable in the schema")
        .is_allow();
    assert!(!allowed);
}

#[test]
fn denies_an_endpoint_with_no_http_request_policy() {
    let mut req = request("GET", "/simple/");
    req.host = "pypi.org".to_string();
    let allowed = engine()
        .evaluate_l7(&req)
        .expect("request must be representable in the schema")
        .is_allow();
    assert!(!allowed);
}

#[test]
fn allows_a_dns_resolved_host_with_a_trailing_dot() {
    let mut req = request("POST", "/v1/chat/completions");
    req.host = "integrate.api.nvidia.com.".to_string();
    let allowed = engine()
        .evaluate_l7(&req)
        .expect("request must be representable in the schema")
        .is_allow();
    assert!(allowed);
}

fn end_session(policies: &str) -> Result<L7Evaluation, CedarEngineError> {
    let request = HttpRequestInput {
        host: "mcp.example.com".to_string(),
        mcp_session_termination: true,
        ..request("DELETE", "/mcp")
    };
    CedarEngine::from_policy_str(policies)
        .expect("policy set must parse")
        .evaluate_l7(&request)
}

fn ends_session(policies: &str) -> bool {
    end_session(policies)
        .expect("request must be representable in the schema")
        .is_allow()
}

fn mcp_policy(effect: &str, condition: &str) -> String {
    format!(
        r#"
@protocol("mcp")
{effect} (principal, action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"mcp.example.com:443")
when {{ {condition} }};
"#
    )
}

#[test]
fn only_a_permit_that_reads_session_termination_ends_an_mcp_session() {
    for broad in [
        r#"context.method == "DELETE""#,
        r#"context.path == "/mcp""#,
        "true",
    ] {
        let broad = mcp_policy("permit", broad);
        assert!(!ends_session(&broad), "{broad}");
        for explicit in [
            "context.mcp_session_termination",
            r#"context.method == "DELETE" && context.mcp_session_termination"#,
        ] {
            let policies = broad.clone() + &mcp_policy("permit", explicit);
            assert!(ends_session(&policies), "{policies}");
            // A forbid needs no special condition to apply.
            let forbidden = policies + &mcp_policy("forbid", r#"context.method == "DELETE""#);
            assert!(!ends_session(&forbidden), "{forbidden}");
        }
    }
}

#[test]
fn a_host_glob_permit_does_not_end_an_mcp_session() {
    let glob = |condition: &str| {
        format!(
            r#"
@protocol("mcp")
permit (principal, action == Sandbox::Action::"HttpRequest",
    resource is Sandbox::NetworkEndpoint)
when {{
    resource.host like("*.example.com", ".") && resource.port == 443 && {condition}
}};
"#
        )
    };
    assert!(!ends_session(&glob(r#"context.method == "DELETE""#)));
    assert!(ends_session(&glob("context.mcp_session_termination")));
}

#[test]
fn a_forbid_that_fails_to_evaluate_fails_mcp_session_termination() {
    let explicit = mcp_policy("permit", "context.mcp_session_termination");
    // Integer overflow passes validation but errors at request time.
    let failing = mcp_policy("forbid", "resource.port * 9223372036854775807 > 0");
    assert!(ends_session(&explicit));
    assert!(matches!(
        end_session(&(explicit + &failing)),
        Err(CedarEngineError::Evaluation { .. })
    ));
}

#[test]
fn a_denied_mcp_session_termination_names_the_forbid() {
    let forbid = format!(
        "@id(\"no_delete\"){}",
        mcp_policy("forbid", r#"context.method == "DELETE""#)
    );
    for permit in ["context.mcp_session_termination", "true"] {
        let policies = mcp_policy("permit", permit) + &forbid;
        assert_eq!(
            end_session(&policies).unwrap().decision,
            Decision::Deny {
                matched_policies: vec!["no_delete".to_string()]
            },
            "{permit}"
        );
    }
}
