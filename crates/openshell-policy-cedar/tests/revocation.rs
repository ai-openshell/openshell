// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Revocations compile to `forbid` policies that override grants from any
//! layer and nothing else.

use openshell_policy_cedar::composition::{PolicyEffect, compose, policy_entries};
use openshell_policy_cedar::revocation::{Revocation, compile};
use openshell_policy_cedar::{
    CedarEngine, CedarEngineError, Decision, HttpRequestInput, NetworkConnectRequest,
};

const GRANTS: &str = r#"
permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
);
permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"pypi.org:443"
);
"#;

fn engine(revocations: &[Revocation]) -> CedarEngine {
    let layer = compile(revocations).expect("revocations compile");
    let composed = compose(&[GRANTS, &layer]).expect("layers compose");
    CedarEngine::from_policy_str(&composed).expect("composed policy loads")
}

fn connect(host: &str, binary: &str) -> NetworkConnectRequest {
    NetworkConnectRequest {
        user: "sandbox".to_string(),
        group: "sandbox".to_string(),
        host: host.to_string(),
        port: 443,
        binary_path: binary.to_string(),
        ancestors: Vec::new(),
        binary_aliases: Vec::new(),
        binary_globs: Vec::new(),
        destination_ip: None,
    }
}

fn allowed(engine: &CedarEngine, request: &NetworkConnectRequest) -> bool {
    matches!(
        engine.evaluate_network(request).expect("request evaluates"),
        Decision::Allow { .. }
    )
}

#[test]
fn no_revocations_compile_to_no_policies() {
    assert_eq!(compile(&[]).expect("compiles"), "");
}

#[test]
fn an_endpoint_revocation_denies_it_for_every_binary() {
    let engine = engine(&[Revocation::Endpoint {
        host: "api.github.com".to_string(),
        port: 443,
    }]);
    assert!(!allowed(&engine, &connect("api.github.com", "/usr/bin/gh")));
    assert!(!allowed(
        &engine,
        &connect("api.github.com", "/usr/bin/git")
    ));
    assert!(allowed(&engine, &connect("pypi.org", "/usr/bin/gh")));
}

#[test]
fn a_binary_revocation_denies_only_that_binary_at_the_endpoint() {
    let engine = engine(&[Revocation::EndpointBinary {
        host: "api.github.com".to_string(),
        port: 443,
        binary_path: "/usr/bin/gh".to_string(),
    }]);
    assert!(!allowed(&engine, &connect("api.github.com", "/usr/bin/gh")));
    assert!(allowed(&engine, &connect("api.github.com", "/usr/bin/git")));
    assert!(allowed(&engine, &connect("pypi.org", "/usr/bin/gh")));

    // A descendant of the revoked binary is denied too.
    let mut child = connect("api.github.com", "/usr/bin/curl");
    child.ancestors = vec!["/usr/bin/gh".to_string()];
    assert!(!allowed(&engine, &child));
}

#[test]
fn a_binary_glob_revocation_uses_the_glob_set() {
    let layer = compile(&[Revocation::EndpointBinary {
        host: "pypi.org".to_string(),
        port: 443,
        binary_path: "/sandbox/.venv/bin/*".to_string(),
    }])
    .expect("compiles");
    let engine = CedarEngine::from_policy_str(&compose(&[GRANTS, &layer]).expect("composes"))
        .expect("loads");
    assert_eq!(
        engine.binary_glob_patterns().collect::<Vec<_>>(),
        ["/sandbox/.venv/bin/*"]
    );
    let mut request = connect("pypi.org", "/sandbox/.venv/bin/pip");
    request.binary_globs = vec!["/sandbox/.venv/bin/*".to_string()];
    assert!(!allowed(&engine, &request));
    assert!(allowed(&engine, &connect("pypi.org", "/usr/bin/pip")));
}

#[test]
fn a_revocation_also_denies_requests_inside_an_open_tunnel() {
    let layer = compile(&[Revocation::Endpoint {
        host: "api.github.com".to_string(),
        port: 443,
    }])
    .expect("compiles");
    let http_grant = r#"
permit (
    principal,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
);
"#;
    let composed = compose(&[http_grant, &layer]).expect("composes");
    let entries = policy_entries(&composed).expect("parses");
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.effect == PolicyEffect::Forbid)
            .count(),
        2
    );
    let engine = CedarEngine::from_policy_str(&composed).expect("loads");
    let request = HttpRequestInput {
        user: "sandbox".to_string(),
        group: "sandbox".to_string(),
        binary_path: "/usr/bin/gh".to_string(),
        host: "api.github.com".to_string(),
        port: 443,
        method: "GET".to_string(),
        path: "/repos".to_string(),
        ..HttpRequestInput::default()
    };
    let evaluation = engine.evaluate_l7(&request).expect("evaluates");
    assert!(
        matches!(evaluation.decision, Decision::Deny { .. }),
        "{evaluation:?}"
    );
}

#[test]
fn a_host_that_is_not_a_literal_is_refused() {
    for host in ["*.github.com", "a\"b", "", "a b", "x\\y"] {
        let error = compile(&[Revocation::Endpoint {
            host: host.to_string(),
            port: 443,
        }])
        .expect_err("not a literal host");
        assert!(
            matches!(error, CedarEngineError::InvalidRevocation(_)),
            "{host}"
        );
    }
}

#[test]
fn a_zero_port_and_a_relative_binary_are_refused() {
    assert!(
        compile(&[Revocation::Endpoint {
            host: "a.com".to_string(),
            port: 0,
        }])
        .is_err()
    );
    for binary in ["gh", "/usr/bin/g\"h", "/usr//bin", "/usr/bin/a b"] {
        assert!(
            compile(&[Revocation::EndpointBinary {
                host: "a.com".to_string(),
                port: 443,
                binary_path: binary.to_string(),
            }])
            .is_err(),
            "{binary}"
        );
    }
}
