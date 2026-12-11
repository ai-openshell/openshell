// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Composition of Cedar policy sets.
//!
//! A Cedar sandbox's effective policy is the union of policy sets from
//! several layers, such as the gateway-wide policy and the sandbox's own.
//! Cedar evaluates a policy set without regard to order, and a `forbid` in any
//! layer overrides a `permit` in any layer, so the union is the concatenation
//! of the layers' policies. Policies need no ids to compose: Cedar names
//! parsed policies by position, and the composed text is parsed again.

use std::str::FromStr;

use cedar_policy::{Effect, Policy, PolicySet};

use crate::CedarEngineError;
use crate::limits::{check_policy_source, with_stack};

/// Separator between the layers the composer joins.
const LAYER_SEPARATOR: &str = "\n\n";

/// Whether a policy grants or denies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyEffect {
    /// A `permit` policy.
    Permit,
    /// A `forbid` policy.
    Forbid,
}

/// One policy of a Cedar policy set, as composition sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEntry {
    /// The policy's `@id` annotation, if it has one.
    pub id: Option<String>,
    /// Whether the policy permits or forbids.
    pub effect: PolicyEffect,
    /// The policy's text as written, annotations included.
    pub text: String,
}

/// Parses `src` into its policies, in source order.
///
/// # Errors
///
/// Returns an error if `src` exceeds the source bounds or does not parse.
pub fn policy_entries(src: &str) -> Result<Vec<PolicyEntry>, CedarEngineError> {
    let shape = check_policy_source(src)?;
    with_stack(shape.load_stack(), || parse_entries(src))
}

fn parse_entries(src: &str) -> Result<Vec<PolicyEntry>, CedarEngineError> {
    let set = PolicySet::from_str(src).map_err(|e| CedarEngineError::PolicyParse(Box::new(e)))?;
    let mut policies: Vec<&Policy> = set.policies().collect();
    // Cedar names parsed policies `policy0`, `policy1`, ... in source order,
    // but its iteration order is not specified.
    policies.sort_by_key(|policy| positional_index(policy.id().as_ref()));
    Ok(policies
        .into_iter()
        .map(|policy| PolicyEntry {
            id: policy.annotation("id").map(str::to_string),
            effect: match policy.effect() {
                Effect::Permit => PolicyEffect::Permit,
                Effect::Forbid => PolicyEffect::Forbid,
            },
            text: policy.to_string(),
        })
        .collect())
}

/// The source position Cedar encodes in a parsed policy's id.
fn positional_index(id: &str) -> usize {
    id.strip_prefix("policy")
        .and_then(|index| index.parse().ok())
        .unwrap_or(usize::MAX)
}

/// Marks every enforced `forbid` of `src` as a guardrail.
///
/// A guardrail blocks requests on every path, audit paths included; see
/// [`crate::GUARDRAIL_ANNOTATION`]. Staged and audit forbids, and forbids
/// already marked, are left as written. Text with nothing to mark is returned
/// unchanged; otherwise each policy keeps its own text, and comments between
/// policies are dropped.
///
/// The gateway marks the gateway-wide layer before composing it, so a
/// sandbox's own audit path cannot turn a gateway-wide forbid into a logged
/// denial.
///
/// # Errors
///
/// Returns an error if `src` exceeds the source bounds or does not parse.
pub fn mark_guardrails(src: &str) -> Result<String, CedarEngineError> {
    let shape = check_policy_source(src)?;
    with_stack(shape.load_stack(), || {
        let set =
            PolicySet::from_str(src).map_err(|e| CedarEngineError::PolicyParse(Box::new(e)))?;
        let mut policies: Vec<&Policy> = set.policies().collect();
        policies.sort_by_key(|policy| positional_index(policy.id().as_ref()));
        let unmarked = |policy: &Policy| {
            policy.effect() == Effect::Forbid
                && policy.annotation(crate::GUARDRAIL_ANNOTATION).is_none()
                && policy
                    .annotation("enforcement")
                    .is_none_or(|enforcement| enforcement == "enforce")
        };
        if !policies.iter().any(|policy| unmarked(policy)) {
            return Ok(src.to_string());
        }
        let mut text = policies
            .iter()
            .map(|policy| {
                if unmarked(policy) {
                    format!("@{}\n{policy}", crate::GUARDRAIL_ANNOTATION)
                } else {
                    policy.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(LAYER_SEPARATOR);
        text.push('\n');
        Ok(text)
    })
}

/// Composes the union of policy-set `layers`, in the order given.
///
/// Layers that hold no policy are left out, so composing one non-empty
/// layer with empty ones returns that layer's text unchanged, and with no
/// non-empty layer the last layer is returned unchanged; callers put the
/// sandbox's own policy last, so its comments survive. Each layer is
/// checked to parse on its own, so an error names the layer at fault rather
/// than a position in the joined text.
///
/// # Errors
///
/// Returns an error if a layer exceeds the source bounds or does not parse.
pub fn compose(layers: &[&str]) -> Result<String, CedarEngineError> {
    let mut non_empty = Vec::with_capacity(layers.len());
    for layer in layers {
        if !policy_entries(layer)?.is_empty() {
            non_empty.push(*layer);
        }
    }
    Ok(match non_empty.as_slice() {
        [] => layers
            .last()
            .map_or_else(String::new, |layer| (*layer).to_string()),
        [only] => (*only).to_string(),
        many => {
            let mut text = many
                .iter()
                .map(|layer| layer.trim())
                .collect::<Vec<_>>()
                .join(LAYER_SEPARATOR);
            text.push('\n');
            text
        }
    })
}
