// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Compilation of revocations into generated `forbid` policies.
//!
//! A revocation names requests a sandbox must be denied. It compiles to
//! `forbid` policies, which override a `permit` from any layer, so a
//! revocation covers the sandbox's own grants and the gateway-wide ones
//! alike, and can only narrow access. The gateway keeps the generated policies
//! as a layer of their own and composes it with the others; see
//! [`compose`](crate::composition::compose).
//!
//! A revocation denies the connection, the `NetworkConnect` action, and never
//! names the endpoint in an `HttpRequest` policy: naming an endpoint there
//! makes it inspected, so a request-level `forbid` would change how the
//! endpoint's traffic is handled, and a native TCP endpoint cannot be
//! inspected at all. Open connections are covered without it, because a Cedar
//! sandbox closes them when its policy changes.
//!
//! The generated text is parsed again before it is returned, so a revocation
//! that does not compile never reaches an engine.

use std::fmt::Write as _;

use openshell_policy_cedar_schema::{actions, context_fields, entity_types};

use crate::CedarEngineError;
use crate::composition::policy_entries;

/// Requests to deny.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    /// Every connection and request to the endpoint, whichever binary makes it.
    Endpoint {
        /// Destination host, a literal without wildcards.
        host: String,
        /// Destination port.
        port: u16,
    },
    /// Connections and requests to the endpoint from one binary, or from a
    /// process that binary is an ancestor of.
    EndpointBinary {
        /// Destination host, a literal without wildcards.
        host: String,
        /// Destination port.
        port: u16,
        /// Absolute path of the binary, or a binary glob.
        binary_path: String,
    },
}

/// Compiles `revocations` into a policy set of `forbid` policies, one
/// `NetworkConnect` forbid for each revocation.
///
/// Returns an empty string for no revocations.
///
/// # Errors
///
/// Returns an error if a host is not a literal host name or address, a port is
/// zero, a binary is not an absolute path or glob, or the generated text does
/// not parse.
pub fn compile(revocations: &[Revocation]) -> Result<String, CedarEngineError> {
    let mut text = String::new();
    for revocation in revocations {
        let (host, port, binary) = match revocation {
            Revocation::Endpoint { host, port } => (host, *port, None),
            Revocation::EndpointBinary {
                host,
                port,
                binary_path,
            } => (host, *port, Some(binary_path.as_str())),
        };
        let endpoint = endpoint_literal(host, port)?;
        let condition = binary.map(binary_condition).transpose()?;
        // Writing to a String cannot fail.
        let _ = write!(
            text,
            "forbid (\n    principal,\n    action == {}::\"{}\",\n    resource == {}::\"{endpoint}\"\n)",
            actions::ACTION_TYPE,
            actions::NETWORK_CONNECT,
            entity_types::NETWORK_ENDPOINT,
        );
        if let Some(condition) = &condition {
            let _ = write!(text, "\nwhen {{ {condition} }}");
        }
        text.push_str(";\n\n");
    }
    let text = text.trim_end().to_string();
    if !text.is_empty() {
        // The generated policies must parse.
        policy_entries(&text)?;
    }
    Ok(text)
}

fn invalid(message: String) -> CedarEngineError {
    CedarEngineError::InvalidRevocation(message)
}

/// The scope literal of an endpoint: the lowercase host and the port.
fn endpoint_literal(host: &str, port: u16) -> Result<String, CedarEngineError> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // Only characters a host name or an IP address literal has, so the text
    // needs no escaping and no wildcard can stand for more than was named.
    let literal = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if !literal {
        return Err(invalid(format!(
            "host {host:?} must be a literal host name or address"
        )));
    }
    if port == 0 {
        return Err(invalid("port must not be zero".to_string()));
    }
    Ok(format!("{host}:{port}"))
}

/// The `when` condition that matches a binary as the policies' permits do:
/// by path, by ancestor, or through a symlink alias; a glob through the
/// glob set.
fn binary_condition(binary: &str) -> Result<String, CedarEngineError> {
    let plain = binary.starts_with('/')
        && binary.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_' | '+' | '*' | '@')
        })
        && !binary.contains("//");
    if !plain {
        return Err(invalid(format!(
            "binary {binary:?} must be an absolute path without spaces or quotes"
        )));
    }
    let path = context_fields::BINARY_PATH;
    if binary.contains('*') {
        return Ok(format!(
            "context.{}.contains(\"{binary}\")",
            context_fields::BINARY_GLOBS
        ));
    }
    Ok(format!(
        "context.{path} == \"{binary}\" || context.{}.contains(\"{binary}\") || context.{}.contains(\"{binary}\")",
        context_fields::ANCESTORS,
        context_fields::BINARY_ALIASES,
    ))
}
