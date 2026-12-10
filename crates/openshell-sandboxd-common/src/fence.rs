// SPDX-License-Identifier: Apache-2.0

//! Runtime-neutral host network fence evidence produced by `openshell-sandboxd`.
//!
//! Each sandbox instance gets one host-side TAP/link fenced by nftables so it
//! can reach only the shared supervisor's routed listener endpoints and nothing
//! else. Runtime backends wrap these verified host-network facts into their
//! own versioned evidence schema (adding backend-specific facts such as vsock
//! control restrictions or container runtime confinement).

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// Verified host-side network fence facts for one sandbox generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct NetworkFenceEvidence {
    pub generation: String,
    pub instance_id: String,
    pub node_name: String,
    /// Network devices attached to the instance. Always exactly one.
    pub network_device_count: u32,
    pub tap_device: String,
    pub guest_mac: String,
    pub guest_ipv4: String,
    pub host_ipv4: String,
    pub prefix_len: u8,
    /// nftables table holding the node's guest fence.
    pub nft_table: String,
    /// SHA-256 (hex) of the table's normalized base chains as read back from
    /// the kernel.
    pub ruleset_digest: String,
    /// The table binds this TAP to this guest address (anti-spoofing).
    pub guest_binding: bool,
    /// Guest-bound traffic other than replies to guest connections is dropped.
    pub ingress_default_drop: bool,
    /// Guest traffic to anything but `egress_allow` is dropped.
    pub egress_default_drop: bool,
    /// Guest traffic addressed to the node itself is dropped.
    pub guest_to_host_drop: bool,
    /// Sorted `address:port` TCP endpoints the guest may open connections to.
    pub egress_allow: Vec<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FenceError {
    #[error("fence evidence uses an unknown schema")]
    Schema,
    #[error("fence evidence belongs to another generation or instance")]
    Binding,
    #[error("fence evidence is incomplete: {0}")]
    Incomplete(&'static str),
    #[error("fence evidence allows egress other than the shared supervisor")]
    Egress,
}

impl NetworkFenceEvidence {
    /// Normalize `egress_allow` order so equal evidence serializes identically.
    #[must_use]
    pub fn normalized(&self) -> Self {
        let mut canonical = self.clone();
        canonical.egress_allow.sort();
        canonical.egress_allow.dedup();
        canonical
    }

    /// Refuse network fence facts that do not prove a complete default-deny
    /// fence for this generation's instance with egress limited to exactly
    /// `supervisor_endpoints`.
    pub fn check(
        &self,
        generation: &str,
        instance_id: &str,
        supervisor_endpoints: &[SocketAddr],
    ) -> Result<(), FenceError> {
        if self.generation.is_empty()
            || self.generation != generation
            || self.instance_id.is_empty()
            || self.instance_id != instance_id
        {
            return Err(FenceError::Binding);
        }
        if self.network_device_count != 1 {
            return Err(FenceError::Incomplete("exactly one network device"));
        }
        if self.tap_device.is_empty()
            || self.guest_mac.is_empty()
            || self.guest_ipv4.is_empty()
            || self.host_ipv4.is_empty()
            || self.nft_table.is_empty()
        {
            return Err(FenceError::Incomplete("network coordinates"));
        }
        if self.ruleset_digest.len() != 64
            || !self
                .ruleset_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(FenceError::Incomplete("ruleset digest"));
        }
        if !(self.guest_binding
            && self.ingress_default_drop
            && self.egress_default_drop
            && self.guest_to_host_drop)
        {
            return Err(FenceError::Incomplete("default-deny fence"));
        }
        let mut expected = supervisor_endpoints
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        expected.sort();
        expected.dedup();
        let mut allowed = self.egress_allow.clone();
        allowed.sort();
        allowed.dedup();
        if expected.is_empty() || allowed != expected {
            return Err(FenceError::Egress);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence() -> NetworkFenceEvidence {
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

    fn supervisor() -> Vec<SocketAddr> {
        vec!["10.96.0.10:7443".parse().unwrap()]
    }

    #[test]
    fn complete_network_evidence_is_accepted_and_normalized() {
        evidence()
            .check("generation-1", "0123456789", &supervisor())
            .unwrap();
        let mut reordered = evidence();
        reordered.egress_allow = vec!["10.96.0.11:7443".into(), "10.96.0.10:7443".into()];
        let mut sorted = reordered.clone();
        sorted.egress_allow.sort();
        assert_eq!(reordered.normalized(), sorted);
    }

    type Mutation = fn(&mut NetworkFenceEvidence);

    #[test]
    fn each_missing_network_fact_is_refused() {
        let cases: Vec<(Mutation, FenceError)> = vec![
            (
                |e| e.generation = "generation-0".into(),
                FenceError::Binding,
            ),
            (|e| e.instance_id = "9999999999".into(), FenceError::Binding),
            (
                |e| e.network_device_count = 0,
                FenceError::Incomplete("exactly one network device"),
            ),
            (
                |e| e.network_device_count = 2,
                FenceError::Incomplete("exactly one network device"),
            ),
            (
                |e| e.tap_device.clear(),
                FenceError::Incomplete("network coordinates"),
            ),
            (
                |e| e.ruleset_digest = "xyz".into(),
                FenceError::Incomplete("ruleset digest"),
            ),
            (
                |e| e.guest_binding = false,
                FenceError::Incomplete("default-deny fence"),
            ),
            (
                |e| e.ingress_default_drop = false,
                FenceError::Incomplete("default-deny fence"),
            ),
            (
                |e| e.egress_default_drop = false,
                FenceError::Incomplete("default-deny fence"),
            ),
            (
                |e| e.guest_to_host_drop = false,
                FenceError::Incomplete("default-deny fence"),
            ),
            (
                |e| e.egress_allow.push("1.1.1.1:443".into()),
                FenceError::Egress,
            ),
            (|e| e.egress_allow.clear(), FenceError::Egress),
        ];
        for (mutate, expected) in cases {
            let mut candidate = evidence();
            mutate(&mut candidate);
            assert_eq!(
                candidate.check("generation-1", "0123456789", &supervisor()),
                Err(expected)
            );
        }
    }
}
