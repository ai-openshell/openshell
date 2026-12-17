// SPDX-License-Identifier: Apache-2.0

//! Runtime-neutral boundary provisioning from validated node fence evidence.
//!
//! One set of immutable, node-verified inputs produces both the guest's
//! `BoundaryConfig` and the shared supervisor's `SandboxRuntimeDescriptor`, so
//! their resource claims and evidence digest cannot drift. The supervisor
//! admits the runtime only when its confirmation repeats these exact claims
//! and digest, and the guest only serves the boundary after verifying its
//! expected NIC MAC address from sysfs.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;

use openshell_isolation_interface::contract::{
    BackendError, ProvisioningEvidence, ResolvedWorkloadIdentity,
};
use openshell_sandbox_backend::boundary_protocol::{
    BoundaryConfig, BoundaryListener, GatewayVerificationKey, SandboxRuntimeDescriptor,
    SandboxTlsClientConfig, SandboxTlsServerConfig, SandboxTransport,
};
use openshell_sandboxd_backend_interface::ValidatedFenceEvidence;
use openshell_sandboxd_common::boot::{
    GUEST_NIC_ADDRESS_PATH, GUEST_TLS_CERTIFICATE_PATH, GUEST_TLS_PRIVATE_KEY_PATH,
};

pub const CLAIM_NODE: &str = "openshell.node.name";
pub const CLAIM_INSTANCE_ID: &str = "openshell.node.instance_id";
pub const CLAIM_GENERATION: &str = "openshell.node.generation";
pub const CLAIM_IMAGE_DIGEST: &str = "openshell.node.image_digest";
pub const CLAIM_GUEST_MAC: &str = "openshell.node.guest_mac";
pub const CLAIM_FENCE_DIGEST: &str = "openshell.node.fence_ruleset_digest";
pub const CLAIM_ROUTE: &str = "openshell.node.supervisor_route";

/// Inputs binding one node-scheduled generation to one authenticated boundary.
pub struct NodeBoundarySpec {
    pub boundary_id: String,
    pub generation: String,
    pub instance_id: String,
    pub session_id: openshell_core::SandboxSessionId,
    pub session_rotation: openshell_core::jwt::SessionRotation,
    pub auth_epoch: openshell_core::jwt::CredentialEpoch,
    pub gateway_id: String,
    pub verification_keys: Vec<GatewayVerificationKey>,
    /// Node-verified fence evidence validated by [`EvidenceRegistry`].
    pub fence: ValidatedFenceEvidence,
    pub image_digest: String,
    pub route: String,
    pub supervisor_authority: String,
    pub supervisor_endpoints: Vec<SocketAddr>,
    pub supervisor_tls: SandboxTlsClientConfig,
    pub workload_identity: ResolvedWorkloadIdentity,
    pub child_env: HashMap<String, String>,
    /// Whether the guest runtime stops each exec in the workload so the
    /// supervisor can record it, as the gateway chose when it created the
    /// sandbox (`DriverSandboxSpec.process_exec_events`).
    pub process_exec_events: bool,
}

/// Symmetrically provisioned halves of one authenticated boundary.
pub struct NodeBoundaryProvisioning {
    pub boundary_config: BoundaryConfig,
    pub runtime_descriptor: SandboxRuntimeDescriptor,
}

impl NodeBoundarySpec {
    /// Provision both the guest-side `BoundaryConfig` and supervisor-side
    /// `SandboxRuntimeDescriptor` from validated fence evidence.
    pub fn provision(self) -> Result<NodeBoundaryProvisioning, BackendError> {
        let provisioning_evidence = ProvisioningEvidence::from_enforcement_evidence(
            self.generation.clone(),
            &self.fence.canonical_bytes,
        )?;
        provisioning_evidence.validate(&self.generation)?;

        let mut resource_claims: BTreeMap<String, String> = self.fence.resource_claims;
        resource_claims.insert(CLAIM_NODE.to_string(), self.fence.node_name);
        resource_claims.insert(CLAIM_INSTANCE_ID.to_string(), self.instance_id);
        resource_claims.insert(CLAIM_GENERATION.to_string(), self.generation.clone());
        resource_claims.insert(CLAIM_IMAGE_DIGEST.to_string(), self.image_digest);
        resource_claims.insert(CLAIM_GUEST_MAC.to_string(), self.fence.guest_mac);
        resource_claims.insert(CLAIM_FENCE_DIGEST.to_string(), self.fence.ruleset_digest);
        resource_claims.insert(CLAIM_ROUTE.to_string(), self.route.clone());

        Ok(NodeBoundaryProvisioning {
            boundary_config: BoundaryConfig {
                boundary_id: self.boundary_id.clone(),
                generation: self.generation.clone(),
                session_id: self.session_id,
                session_rotation: self.session_rotation,
                auth_epoch: self.auth_epoch,
                gateway_id: self.gateway_id,
                verification_keys: self.verification_keys,
                listener: BoundaryListener::RuntimeInitiatedTlsTcp {
                    authority: self.supervisor_authority.clone(),
                    addresses: self.supervisor_endpoints,
                    tls: SandboxTlsServerConfig {
                        certificate_chain_path: PathBuf::from(GUEST_TLS_CERTIFICATE_PATH),
                        private_key_path: PathBuf::from(GUEST_TLS_PRIVATE_KEY_PATH),
                    },
                    route: Some(self.route.clone()),
                },
                resource_claims: resource_claims.clone(),
                // The guest proves it runs on the NIC the node created for
                // this generation before opening the boundary channel.
                resource_claim_files: BTreeMap::from([(
                    CLAIM_GUEST_MAC.to_string(),
                    PathBuf::from(GUEST_NIC_ADDRESS_PATH),
                )]),
                workload_identity: self.workload_identity.clone(),
                provisioning_evidence: provisioning_evidence.clone(),
                child_env: self.child_env,
                process_exec_events: self.process_exec_events,
            },
            runtime_descriptor: SandboxRuntimeDescriptor {
                boundary_id: self.boundary_id,
                generation: self.generation,
                session_id: self.session_id,
                workload_identity: self.workload_identity,
                transport: SandboxTransport::RuntimeInitiatedRouted {
                    authority: self.supervisor_authority,
                    route: self.route,
                },
                tls: self.supervisor_tls,
                host_gateway_ip: None,
                resource_claims,
                provisioning_evidence,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_sandbox_backend::boundary_protocol::generate_sandbox_tls_material;

    fn sample_fence(ruleset_digest: &str) -> ValidatedFenceEvidence {
        ValidatedFenceEvidence {
            schema: "openshell.test.fence.v1".into(),
            node_name: "node-a".into(),
            tap_device: "osnd0123456789".into(),
            guest_mac: "02:6f:0a:ef:00:02".into(),
            nft_table: "openshell_sandboxd".into(),
            ruleset_digest: ruleset_digest.into(),
            canonical_bytes: format!("{{\"ruleset_digest\":\"{ruleset_digest}\"}}").into_bytes(),
            resource_claims: BTreeMap::from([(
                "openshell.node.backend".into(),
                "firecracker".into(),
            )]),
        }
    }

    fn sample_spec(fence: ValidatedFenceEvidence) -> NodeBoundarySpec {
        let session_id = openshell_core::SandboxSessionId::new();
        let tls = generate_sandbox_tls_material(session_id).unwrap();
        NodeBoundarySpec {
            boundary_id: "sandbox-1".into(),
            generation: "generation-1".into(),
            instance_id: "0123456789".into(),
            session_id,
            session_rotation: openshell_core::jwt::SessionRotation::new(1).unwrap(),
            auth_epoch: openshell_core::jwt::CredentialEpoch::new(1).unwrap(),
            gateway_id: "gateway-1".into(),
            verification_keys: vec![GatewayVerificationKey {
                key_id: "key-1".into(),
                public_key_pem: "public".into(),
            }],
            fence,
            image_digest: format!("sha256:{}", "b".repeat(64)),
            route: openshell_sandbox_backend::runtime_routed::new_route_handle(),
            supervisor_authority: "openshell-shared-supervisor".into(),
            supervisor_endpoints: vec!["10.96.0.10:7443".parse().unwrap()],
            supervisor_tls: SandboxTlsClientConfig {
                server_name: tls.server_name,
                trust_anchor_pem: tls.trust_anchor_pem,
            },
            workload_identity: ResolvedWorkloadIdentity::new(
                1000,
                1000,
                Vec::new(),
                "image:default".into(),
                format!("sha256:{}", "b".repeat(64)),
            )
            .unwrap(),
            child_env: HashMap::new(),
            process_exec_events: false,
        }
    }

    #[test]
    fn both_sides_bind_identical_claims_evidence_and_route() {
        let provisioned = sample_spec(sample_fence(&"a".repeat(64)))
            .provision()
            .unwrap();
        let config = &provisioned.boundary_config;
        let descriptor = &provisioned.runtime_descriptor;
        assert_eq!(config.resource_claims, descriptor.resource_claims);
        assert_eq!(
            config.provisioning_evidence,
            descriptor.provisioning_evidence
        );
        assert_eq!(config.resource_claims[CLAIM_GUEST_MAC], "02:6f:0a:ef:00:02");
        assert_eq!(
            config.resource_claim_files[CLAIM_GUEST_MAC],
            PathBuf::from(GUEST_NIC_ADDRESS_PATH)
        );
        let BoundaryListener::RuntimeInitiatedTlsTcp {
            route, addresses, ..
        } = &config.listener
        else {
            panic!("guests must dial the shared supervisor");
        };
        let SandboxTransport::RuntimeInitiatedRouted {
            route: descriptor_route,
            ..
        } = &descriptor.transport
        else {
            panic!("the supervisor must serve the routed transport");
        };
        assert_eq!(route.as_deref(), Some(descriptor_route.as_str()));
        assert_eq!(
            addresses,
            &vec!["10.96.0.10:7443".parse::<SocketAddr>().unwrap()]
        );
        openshell_sandbox_backend::validate_runtime_coordinates(descriptor).unwrap();
    }

    /// The guest runtime only traps exec when the gateway asked for it; the
    /// supervisor-side descriptor carries no such flag.
    #[test]
    fn guest_boundary_carries_the_exec_events_choice() {
        for expected in [false, true] {
            let mut spec = sample_spec(sample_fence(&"a".repeat(64)));
            spec.process_exec_events = expected;
            let provisioned = spec.provision().unwrap();
            assert_eq!(provisioned.boundary_config.process_exec_events, expected);
        }
    }

    #[test]
    fn guest_paths_match_sandbox_backend() {
        assert_eq!(
            openshell_sandboxd_common::boot::GUEST_SUPERVISOR_CA_ROOT,
            openshell_sandbox_backend::SUPERVISOR_CA_RUNTIME_ROOT
        );
    }

    #[test]
    fn evidence_digest_changes_with_any_fence_fact() {
        let base = sample_spec(sample_fence(&"a".repeat(64)))
            .provision()
            .unwrap();
        let changed = sample_spec(sample_fence(&"c".repeat(64)))
            .provision()
            .unwrap();
        assert_ne!(
            base.runtime_descriptor.provisioning_evidence,
            changed.runtime_descriptor.provisioning_evidence
        );
    }
}
