// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! CRI provisioning for the shared authenticated boundary protocol, and the
//! check that the workload pod has no route off the host.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use openshell_isolation_interface::contract::{
    BackendError, ProvisioningEvidence, ResolvedWorkloadIdentity,
};
use openshell_sandbox_backend::boundary_protocol::{
    BoundaryConfig, BoundaryListener, GatewayVerificationKey, SandboxRuntimeDescriptor,
    SandboxTlsClientConfig, SandboxTlsServerConfig, SandboxTransport,
};
use serde::Serialize;

pub const CLAIM_POD_SANDBOX_ID: &str = "cri.pod_sandbox_id";
pub const CLAIM_CONTAINER_ID: &str = "cri.container_id";
pub const CLAIM_IMAGE_IDENTITY: &str = "cri.image_identity";

const RTF_GATEWAY: u32 = 0x0002;
const RTF_REJECT: u32 = 0x0200;

#[derive(Serialize)]
struct CriOuterFenceEvidence<'a> {
    pod_sandbox_id: &'a str,
    container_id: &'a str,
    network_namespace: &'static str,
    off_host_routes: usize,
}

impl CriOuterFenceEvidence<'_> {
    fn project(&self, generation: &str) -> Result<ProvisioningEvidence, BackendError> {
        if self.pod_sandbox_id.is_empty()
            || self.container_id.is_empty()
            || self.network_namespace != "pod"
            || self.off_host_routes != 0
        {
            return Err(BackendError::Descriptor(
                "CRI provisioning evidence is incomplete".to_string(),
            ));
        }
        let encoded = serde_json::to_vec(self).map_err(|error| {
            BackendError::Descriptor(format!("encode CRI outer fence evidence: {error}"))
        })?;
        let projection = ProvisioningEvidence::from_enforcement_evidence(generation, &encoded)?;
        projection.validate(generation)?;
        Ok(projection)
    }
}

/// Bind the verified pod fence to the generation being launched.
pub fn provisioning_evidence(
    pod_sandbox_id: &str,
    container_id: &str,
    generation: &str,
) -> Result<ProvisioningEvidence, BackendError> {
    CriOuterFenceEvidence {
        pod_sandbox_id,
        container_id,
        network_namespace: "pod",
        off_host_routes: 0,
    }
    .project(generation)
}

/// Driver-owned inputs that bind one workload container to one boundary.
pub struct CriBoundarySpec {
    pub boundary_id: String,
    pub generation: String,
    pub session_id: openshell_core::SandboxSessionId,
    pub session_rotation: openshell_core::jwt::SessionRotation,
    pub auth_epoch: openshell_core::jwt::CredentialEpoch,
    pub gateway_id: String,
    pub verification_keys: Vec<GatewayVerificationKey>,
    pub pod_sandbox_id: String,
    pub container_id: String,
    pub image_identity: String,
    pub socket: PathBuf,
    /// The supervisor dials a socket the runtime listens on, instead of the
    /// runtime dialing the supervisor.
    pub supervisor_dials: bool,
    pub sandbox_tls: SandboxTlsServerConfig,
    pub supervisor_tls: SandboxTlsClientConfig,
    pub host_gateway_ip: Option<IpAddr>,
    pub workload_identity: ResolvedWorkloadIdentity,
    pub child_env: HashMap<String, String>,
}

/// Workload bootstrap and matching supervisor descriptor.
pub struct CriBoundaryProvisioning {
    pub boundary_config: BoundaryConfig,
    pub runtime_descriptor: SandboxRuntimeDescriptor,
}

impl CriBoundarySpec {
    /// Produce both sides of the protocol from the same CRI coordinates.
    pub fn provision(self) -> Result<CriBoundaryProvisioning, BackendError> {
        let evidence =
            provisioning_evidence(&self.pod_sandbox_id, &self.container_id, &self.generation)?;
        let resource_claims = BTreeMap::from([
            (CLAIM_POD_SANDBOX_ID.to_string(), self.pod_sandbox_id),
            (CLAIM_CONTAINER_ID.to_string(), self.container_id),
            (CLAIM_IMAGE_IDENTITY.to_string(), self.image_identity),
        ]);
        Ok(CriBoundaryProvisioning {
            boundary_config: BoundaryConfig {
                boundary_id: self.boundary_id.clone(),
                generation: self.generation.clone(),
                session_id: self.session_id,
                session_rotation: self.session_rotation,
                auth_epoch: self.auth_epoch,
                gateway_id: self.gateway_id,
                verification_keys: self.verification_keys,
                listener: if self.supervisor_dials {
                    BoundaryListener::Unix {
                        socket_path: self.socket.clone(),
                        tls: self.sandbox_tls,
                    }
                } else {
                    BoundaryListener::RuntimeInitiatedUnix {
                        socket_path: self.socket.clone(),
                        tls: self.sandbox_tls,
                    }
                },
                resource_claims: resource_claims.clone(),
                resource_claim_files: BTreeMap::new(),
                workload_identity: self.workload_identity.clone(),
                provisioning_evidence: evidence.clone(),
                child_env: self.child_env,
            },
            runtime_descriptor: SandboxRuntimeDescriptor {
                boundary_id: self.boundary_id,
                generation: self.generation,
                session_id: self.session_id,
                workload_identity: self.workload_identity,
                transport: if self.supervisor_dials {
                    SandboxTransport::Unix {
                        socket_path: self.socket,
                    }
                } else {
                    SandboxTransport::RuntimeInitiatedUnix {
                        socket_path: self.socket,
                    }
                },
                tls: self.supervisor_tls,
                host_gateway_ip: self.host_gateway_ip,
                resource_claims,
                provisioning_evidence: evidence,
            },
        })
    }
}

/// The IPv4 and IPv6 route tables of a network namespace, in `/proc/net`
/// format.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteTables {
    pub ipv4: String,
    pub ipv6: String,
}

/// Reads the route tables of the network namespace at a path.
pub type RouteReader = fn(&Path) -> Result<RouteTables, String>;

/// Read the route tables of the network namespace bound at `netns` from a
/// dedicated thread, so no runtime thread changes namespace.
pub fn read_netns_routes(netns: &Path) -> Result<RouteTables, String> {
    let netns = netns.to_path_buf();
    std::thread::spawn(move || {
        let file = std::fs::File::open(&netns)
            .map_err(|error| format!("open network namespace {}: {error}", netns.display()))?;
        nix::sched::setns(&file, nix::sched::CloneFlags::CLONE_NEWNET)
            .map_err(|error| format!("enter network namespace {}: {error}", netns.display()))?;
        let ipv4 = std::fs::read_to_string("/proc/thread-self/net/route")
            .map_err(|error| format!("read IPv4 routes: {error}"))?;
        // IPv6 can be disabled in the namespace.
        let ipv6 = std::fs::read_to_string("/proc/thread-self/net/ipv6_route").unwrap_or_default();
        Ok(RouteTables { ipv4, ipv6 })
    })
    .join()
    .map_err(|_| "network namespace route reader panicked".to_string())?
}

/// Routes that could carry traffic off the host: a default route or any
/// route through a gateway. Connected routes on the isolated interface and
/// reject routes are allowed.
pub fn off_host_routes(tables: &RouteTables) -> Vec<String> {
    let mut found = Vec::new();
    for line in tables.ipv4.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [iface, destination, _gateway, flags, _, _, _, mask, ..] = fields.as_slice() else {
            continue;
        };
        let flags = u32::from_str_radix(flags, 16).unwrap_or(0);
        if flags & RTF_REJECT != 0 {
            continue;
        }
        let default = destination.trim_start_matches('0').is_empty()
            && mask.trim_start_matches('0').is_empty();
        if default || flags & RTF_GATEWAY != 0 {
            found.push(format!("ipv4 {destination}/{mask} via {iface}"));
        }
    }
    for line in tables.ipv6.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [destination, prefix, _, _, _, _, _, _, flags, iface] = fields.as_slice() else {
            continue;
        };
        let flags = u32::from_str_radix(flags, 16).unwrap_or(0);
        if flags & RTF_REJECT != 0 {
            continue;
        }
        let default = destination.trim_start_matches('0').is_empty() && *prefix == "00";
        if default || flags & RTF_GATEWAY != 0 {
            found.push(format!("ipv6 {destination}/{prefix} via {iface}"));
        }
    }
    found
}

/// Whether the runtime runs host-network pods without `SELinux` confinement.
///
/// CRI-O does so by default (`hostnetwork_disable_selinux`), and a confined
/// workload cannot connect to an unconfined supervisor's socket; the
/// supervisor then dials the runtime instead.
#[must_use]
pub fn host_network_unconfined<S: std::hash::BuildHasher>(
    info: &HashMap<String, String, S>,
) -> bool {
    info.get("config")
        .and_then(|config| serde_json::from_str::<serde_json::Value>(config).ok())
        .and_then(|config| config.get("crio").cloned())
        .is_some_and(|crio| {
            crio.get("SELinux").and_then(serde_json::Value::as_bool) == Some(true)
                && crio
                    .get("HostNetworkDisableSELinux")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
        })
}

/// The network namespace path from a runtime's verbose pod status. Both
/// containerd and CRI-O report the OCI runtime spec under `info`.
#[must_use]
pub fn netns_path<S: std::hash::BuildHasher>(info: &HashMap<String, String, S>) -> Option<PathBuf> {
    let info: serde_json::Value = serde_json::from_str(info.get("info")?).ok()?;
    info.pointer("/runtimeSpec/linux/namespaces")?
        .as_array()?
        .iter()
        .find(|namespace| namespace.get("type").and_then(|kind| kind.as_str()) == Some("network"))?
        .get("path")?
        .as_str()
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUMMY_IPV4: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t000012C6\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
    const DEFAULT_IPV4: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t010012C6\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
    const REJECT_IPV6: &str = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\nfe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n";
    const DEFAULT_IPV6: &str = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n";

    #[test]
    fn the_isolated_network_has_no_off_host_route() {
        let tables = RouteTables {
            ipv4: DUMMY_IPV4.to_string(),
            ipv6: REJECT_IPV6.to_string(),
        };
        assert!(off_host_routes(&tables).is_empty());
    }

    #[test]
    fn default_and_gateway_routes_are_found() {
        let tables = RouteTables {
            ipv4: DEFAULT_IPV4.to_string(),
            ipv6: DEFAULT_IPV6.to_string(),
        };
        let found = off_host_routes(&tables);
        assert_eq!(found.len(), 2, "{found:?}");
        let gateway_only = RouteTables {
            ipv4: DUMMY_IPV4.replace("0001\t0\t0\t0\t0000FFFF", "0003\t0\t0\t0\t0000FFFF"),
            ipv6: String::new(),
        };
        assert_eq!(off_host_routes(&gateway_only).len(), 1);
    }

    #[test]
    fn netns_path_reads_either_runtimes_verbose_info() {
        let info = HashMap::from([(
            "info".to_string(),
            r#"{"pid":1,"runtimeSpec":{"linux":{"namespaces":[{"type":"pid"},{"type":"network","path":"/var/run/netns/cni-1"}]}}}"#.to_string(),
        )]);
        assert_eq!(
            netns_path(&info),
            Some(PathBuf::from("/var/run/netns/cni-1"))
        );
        let host = HashMap::from([(
            "info".to_string(),
            r#"{"runtimeSpec":{"linux":{"namespaces":[{"type":"pid"}]}}}"#.to_string(),
        )]);
        assert_eq!(netns_path(&host), None);
        assert_eq!(netns_path(&HashMap::new()), None);
    }

    #[test]
    fn unconfined_host_network_is_read_from_cri_o_config() {
        let info = |selinux: bool, disable: bool| {
            HashMap::from([(
                "config".to_string(),
                format!(
                    r#"{{"crio":{{"SELinux":{selinux},"HostNetworkDisableSELinux":{disable}}}}}"#
                ),
            )])
        };
        assert!(host_network_unconfined(&info(true, true)));
        assert!(!host_network_unconfined(&info(false, true)));
        assert!(!host_network_unconfined(&info(true, false)));
        // containerd reports a different configuration.
        let containerd = HashMap::from([(
            "config".to_string(),
            r#"{"enableSelinux":true}"#.to_string(),
        )]);
        assert!(!host_network_unconfined(&containerd));
    }

    #[test]
    fn evidence_rejects_each_missing_fact() {
        for evidence in [
            CriOuterFenceEvidence {
                pod_sandbox_id: "",
                container_id: "c",
                network_namespace: "pod",
                off_host_routes: 0,
            },
            CriOuterFenceEvidence {
                pod_sandbox_id: "p",
                container_id: "",
                network_namespace: "pod",
                off_host_routes: 0,
            },
            CriOuterFenceEvidence {
                pod_sandbox_id: "p",
                container_id: "c",
                network_namespace: "node",
                off_host_routes: 0,
            },
            CriOuterFenceEvidence {
                pod_sandbox_id: "p",
                container_id: "c",
                network_namespace: "pod",
                off_host_routes: 1,
            },
        ] {
            assert!(evidence.project("generation-1").is_err());
        }
        assert!(provisioning_evidence("p", "c", "generation-1").is_ok());
    }

    #[test]
    fn provisioning_binds_pod_container_and_image_claims() {
        let session_id = openshell_core::SandboxSessionId::new();
        let tls =
            openshell_sandbox_backend::boundary_protocol::generate_sandbox_tls_material(session_id)
                .unwrap();
        let provisioned = CriBoundarySpec {
            boundary_id: "sandbox-1".to_string(),
            generation: "generation-1".to_string(),
            session_id,
            session_rotation: openshell_core::jwt::SessionRotation::new(1).unwrap(),
            auth_epoch: openshell_core::jwt::CredentialEpoch::new(1).unwrap(),
            gateway_id: "gateway-1".to_string(),
            verification_keys: Vec::new(),
            pod_sandbox_id: "pod-1".to_string(),
            container_id: "container-1".to_string(),
            image_identity: "sha256:image".to_string(),
            socket: PathBuf::from("/.openshell/channel/control/supervisor/control.sock"),
            supervisor_dials: false,
            sandbox_tls: SandboxTlsServerConfig {
                certificate_chain_path: PathBuf::from("/server.crt"),
                private_key_path: PathBuf::from("/server.key"),
            },
            supervisor_tls: SandboxTlsClientConfig {
                server_name: tls.server_name,
                trust_anchor_pem: tls.trust_anchor_pem,
            },
            host_gateway_ip: None,
            workload_identity: ResolvedWorkloadIdentity::new(
                1000,
                1000,
                Vec::new(),
                "image".to_string(),
                "sha256:image".to_string(),
            )
            .unwrap(),
            child_env: HashMap::new(),
        }
        .provision()
        .unwrap();
        assert_eq!(
            provisioned.boundary_config.resource_claims,
            provisioned.runtime_descriptor.resource_claims
        );
        assert_eq!(
            provisioned.runtime_descriptor.resource_claims[CLAIM_CONTAINER_ID],
            "container-1"
        );
        assert_eq!(
            provisioned.boundary_config.provisioning_evidence,
            provisioned.runtime_descriptor.provisioning_evidence
        );
    }
}
