// SPDX-License-Identifier: Apache-2.0

//! Firecracker fence-evidence schema and scheduler-side validator.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use openshell_sandboxd_backend_interface::{
    EvidenceError, FenceEvidenceValidator, ValidatedFenceEvidence,
};
use openshell_sandboxd_common::boot::GUEST_CONTROL_VSOCK_PORT;
use openshell_sandboxd_common::fence::{FenceError, NetworkFenceEvidence};
use serde::{Deserialize, Serialize};

/// Schema identifier carried in Firecracker fence evidence.
pub const FENCE_SCHEMA: &str = "openshell.firecracker.fence.v1";

/// Firecracker-specific outer fence evidence combining the host network fence
/// facts with Firecracker's host-only vsock control constraints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerFenceEvidence {
    pub schema: String,
    #[serde(flatten)]
    pub network: NetworkFenceEvidence,
    /// vsock port of the guest init's host-only control channel.
    pub control_vsock_port: u32,
    /// Whether the node accepts guest-initiated vsock connections (always false).
    pub guest_initiated_vsock: bool,
}

impl FirecrackerFenceEvidence {
    /// Construct Firecracker evidence from verified host network fence facts.
    #[must_use]
    pub fn from_network(network: &NetworkFenceEvidence) -> Self {
        Self {
            schema: FENCE_SCHEMA.to_string(),
            network: network.normalized(),
            control_vsock_port: GUEST_CONTROL_VSOCK_PORT,
            guest_initiated_vsock: false,
        }
    }

    /// Canonical JSON encoding with sorted `egress_allow`.
    #[must_use]
    pub fn canonical_json(&self) -> Vec<u8> {
        let canonical = Self {
            schema: self.schema.clone(),
            network: self.network.normalized(),
            control_vsock_port: self.control_vsock_port,
            guest_initiated_vsock: self.guest_initiated_vsock,
        };
        serde_json::to_vec(&canonical).unwrap_or_default()
    }

    /// Validate all Firecracker and host-network fence invariants.
    pub fn check(
        &self,
        generation: &str,
        instance_id: &str,
        supervisor_endpoints: &[SocketAddr],
    ) -> Result<(), FenceError> {
        if self.schema != FENCE_SCHEMA {
            return Err(FenceError::Schema);
        }
        self.network
            .check(generation, instance_id, supervisor_endpoints)?;
        if self.guest_initiated_vsock {
            return Err(FenceError::Incomplete("no guest-initiated vsock"));
        }
        Ok(())
    }
}

/// Scheduler-side validator for `openshell.firecracker.fence.v1`.
#[derive(Clone, Copy, Debug, Default)]
pub struct FirecrackerEvidenceValidator;

impl FenceEvidenceValidator for FirecrackerEvidenceValidator {
    fn backend_name(&self) -> &'static str {
        crate::BACKEND_NAME
    }

    fn schema(&self) -> &'static str {
        FENCE_SCHEMA
    }

    fn validate(
        &self,
        evidence: &[u8],
        generation: &str,
        instance_id: &str,
        supervisor_endpoints: &[SocketAddr],
    ) -> Result<ValidatedFenceEvidence, EvidenceError> {
        let parsed: FirecrackerFenceEvidence =
            serde_json::from_slice(evidence).map_err(|_| EvidenceError::Malformed)?;
        parsed.check(generation, instance_id, supervisor_endpoints)?;
        let mut resource_claims = BTreeMap::new();
        resource_claims.insert(
            "openshell.node.backend".to_string(),
            crate::BACKEND_NAME.to_string(),
        );
        resource_claims.insert(
            "openshell.node.name".to_string(),
            parsed.network.node_name.clone(),
        );
        resource_claims.insert(
            "openshell.node.instance_id".to_string(),
            parsed.network.instance_id.clone(),
        );
        resource_claims.insert(
            "openshell.node.tap".to_string(),
            parsed.network.tap_device.clone(),
        );
        resource_claims.insert(
            "openshell.node.ruleset_digest".to_string(),
            parsed.network.ruleset_digest.clone(),
        );
        Ok(ValidatedFenceEvidence {
            schema: parsed.schema.clone(),
            node_name: parsed.network.node_name.clone(),
            tap_device: parsed.network.tap_device.clone(),
            guest_mac: parsed.network.guest_mac.clone(),
            nft_table: parsed.network.nft_table.clone(),
            ruleset_digest: parsed.network.ruleset_digest.clone(),
            canonical_bytes: parsed.canonical_json(),
            resource_claims,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_network() -> NetworkFenceEvidence {
        NetworkFenceEvidence {
            generation: "generation-1".into(),
            instance_id: "0123456789".into(),
            node_name: "node-a".into(),
            network_device_count: 1,
            tap_device: "osnd0123456789".into(),
            guest_mac: "02:6f:0a:ef:00:02".into(),
            guest_ipv4: "10.239.0.2".into(),
            host_ipv4: "10.239.0.1".into(),
            prefix_len: 30,
            nft_table: "openshell_sandboxd".into(),
            ruleset_digest: "a".repeat(64),
            guest_binding: true,
            ingress_default_drop: true,
            egress_default_drop: true,
            guest_to_host_drop: true,
            egress_allow: vec!["10.96.0.10:7443".into()],
        }
    }

    #[test]
    fn validator_accepts_complete_firecracker_evidence_and_rejects_guest_vsock() {
        let evidence = FirecrackerFenceEvidence::from_network(&sample_network());
        let bytes = evidence.canonical_json();
        let endpoints = ["10.96.0.10:7443".parse().unwrap()];
        let validated = FirecrackerEvidenceValidator
            .validate(&bytes, "generation-1", "0123456789", &endpoints)
            .unwrap();
        assert_eq!(validated.schema, FENCE_SCHEMA);
        assert_eq!(validated.guest_mac, "02:6f:0a:ef:00:02");

        let mut bad = evidence;
        bad.guest_initiated_vsock = true;
        assert_eq!(
            FirecrackerEvidenceValidator.validate(
                &bad.canonical_json(),
                "generation-1",
                "0123456789",
                &endpoints
            ),
            Err(EvidenceError::Refused(FenceError::Incomplete(
                "no guest-initiated vsock"
            )))
        );
    }
}
