// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Launch material of a sandbox instance hosted by a supervisor shared by
//! many sandboxes.
//!
//! A sandbox instance is one running generation of a stable Sandbox resource.
//! The gateway assigns instances to the shared supervisor over the private
//! `openshell.supervisor.host.v1` stream; each assignment carries one
//! instance's [`SandboxInstanceRegistration`] as JSON launch material, which
//! the compute driver also persists with the generation so a restarted
//! gateway can recover its assignments. A registration grants the supervisor
//! exactly the per-generation gateway and Sandbox Protocol credentials it
//! carries; it confers no other identity and is never available to a sandbox.

use std::time::Duration;

use openshell_sandbox_backend::boundary_protocol::{SandboxRuntimeDescriptor, SandboxTransport};
use serde::{Deserialize, Serialize};

use crate::proto::SandboxInstanceAssignment;

/// Whether a shared supervisor can serve the instance keyed by `route` over
/// `transport`. The route keys the instance on the host either way: a runtime
/// that reaches the shared listener names it on the wire, and one on its own
/// driver-provisioned Unix socket does not need to.
fn serves_instance(transport: &SandboxTransport, route: &str) -> bool {
    match transport {
        SandboxTransport::RuntimeInitiatedRouted { route: named, .. } => named == route,
        SandboxTransport::RuntimeInitiatedUnix { socket_path } => {
            openshell_core::paths::is_posix_absolute(socket_path)
        }
        _ => false,
    }
}

/// Largest launch material one assignment may carry.
pub const MAX_LAUNCH_MATERIAL_BYTES: usize = 256 * 1024;
/// Largest gateway-wide trust and telemetry data in shared launch material.
///
/// Counts the JSON-encoded additional CA bundle and supervisor OTLP headers and
/// TLS files, leaving the rest of [`MAX_LAUNCH_MATERIAL_BYTES`] to the launch
/// credentials.
pub const MAX_SHARED_TRUST_MATERIAL_BYTES: usize = 192 * 1024;
/// Time a shared supervisor gives a withdrawn sandbox instance's workload to
/// stop before cancelling the instance.
pub const INSTANCE_REMOVAL_GRACE: Duration = Duration::from_secs(20);

/// Why launch material was refused. The message never quotes field values,
/// which include credentials.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RegistrationError(String);

impl RegistrationError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// PEM private key that never appears in `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretPem(String);

impl SecretPem {
    #[must_use]
    pub fn new(pem: String) -> Self {
        Self(pem)
    }

    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretPem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretPem([REDACTED])")
    }
}

/// Proxy interception CA issued for one generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyCaMaterial {
    pub certificate_pem: String,
    pub private_key_pem: SecretPem,
}

/// W3C trace context of the operation that created the generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationTraceContext {
    pub traceparent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracestate: Option<String>,
}

impl RegistrationTraceContext {
    /// The trace context of the current span, for the generation created in
    /// it; `None` outside an exported trace.
    #[must_use]
    pub fn current() -> Option<Self> {
        let environment = openshell_otel::current_trace_context_environment();
        let value = |name: &str| {
            environment
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
        };
        value(openshell_otel::TRACEPARENT_ENV).map(|traceparent| Self {
            traceparent,
            tracestate: value(openshell_otel::TRACESTATE_ENV),
        })
    }
}

/// Trusted launch material for one sandbox instance on a shared supervisor.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxInstanceRegistration {
    /// Route handle the runtime names; also the instance's key on the host.
    pub route: String,
    pub sandbox_id: String,
    pub sandbox_name: String,
    /// Supervisor-side launch descriptor using the routed transport.
    pub runtime_descriptor: SandboxRuntimeDescriptor,
    /// Gateway-issued credentials for exactly this generation.
    pub auth: openshell_core::jwt::SupervisorAuthBundle,
    /// Encoded `MainProcessConfig` for the canonical process.
    pub main_process_spec: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Workload image recorded in the instance's OCSF events.
    #[serde(default)]
    pub container_image: String,
    pub proxy_ca: ProxyCaMaterial,
    /// Operator destination CA bundle (PEM) the instance appends to its
    /// sandbox trust bundle. Omitted when unset so supervisors that refuse it
    /// still accept the material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_ca_bundle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_context: Option<RegistrationTraceContext>,
}

/// Trusted preparation of a physical runtime before a sandbox claims it.
///
/// Contains only public TLS trust and immutable runtime coordinates. A host
/// reserves one slot and queues authenticated connections, without starting
/// a sandbox instance or obtaining operational credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedRuntimeRegistration {
    pub route: String,
    pub runtime_descriptor: SandboxRuntimeDescriptor,
}

impl PreparedRuntimeRegistration {
    pub fn validate(&self) -> Result<(), RegistrationError> {
        openshell_sandbox_backend::runtime_routed::validate_route_handle(&self.route)
            .map_err(|error| RegistrationError::new(error.to_string()))?;
        openshell_sandbox_backend::validate_prepared_runtime_coordinates(&self.runtime_descriptor)
            .map_err(|error| RegistrationError::new(error.to_string()))?;
        match &self.runtime_descriptor.transport {
            SandboxTransport::RuntimeInitiatedRouted { route, .. } if route == &self.route => {
                Ok(())
            }
            _ => Err(RegistrationError::new(
                "prepared runtime requires its routed transport",
            )),
        }
    }

    pub fn to_assignment(&self) -> Result<SandboxInstanceAssignment, RegistrationError> {
        self.validate()?;
        let launch_material = serde_json::to_vec(self)
            .map_err(|_| RegistrationError::new("could not encode prepared runtime"))?;
        if launch_material.len() > MAX_LAUNCH_MATERIAL_BYTES {
            return Err(RegistrationError::new(
                "prepared runtime material is too large",
            ));
        }
        Ok(SandboxInstanceAssignment {
            route: self.route.clone(),
            generation: self.runtime_descriptor.generation.clone(),
            launch_material,
            prepared: true,
            ..Default::default()
        })
    }

    pub fn from_assignment(
        assignment: &SandboxInstanceAssignment,
    ) -> Result<Self, RegistrationError> {
        if !assignment.prepared
            || !assignment.sandbox_id.is_empty()
            || assignment.takeover.is_some()
            || assignment.launch_material.len() > MAX_LAUNCH_MATERIAL_BYTES
        {
            return Err(RegistrationError::new(
                "invalid prepared runtime assignment",
            ));
        }
        let registration: Self = serde_json::from_slice(&assignment.launch_material)
            .map_err(|_| RegistrationError::new("invalid prepared runtime material"))?;
        registration.validate()?;
        if registration.route != assignment.route
            || registration.runtime_descriptor.generation != assignment.generation
        {
            return Err(RegistrationError::new(
                "prepared assignment does not match its material",
            ));
        }
        Ok(registration)
    }

    /// Activation may supply only the logical identity. All physical
    /// coordinates, including the TLS pin, must remain exactly as prepared.
    pub fn validate_activation(
        &self,
        registration: &SandboxInstanceRegistration,
    ) -> Result<(), RegistrationError> {
        registration.validate()?;
        let mut descriptor = registration.runtime_descriptor.clone();
        descriptor.boundary_id.clear();
        if registration.route != self.route || descriptor != self.runtime_descriptor {
            return Err(RegistrationError::new(
                "activation does not match the prepared runtime",
            ));
        }
        Ok(())
    }
}

impl std::fmt::Debug for SandboxInstanceRegistration {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SandboxInstanceRegistration")
            .field("route", &self.route)
            .field("sandbox_id", &self.sandbox_id)
            .field("sandbox_name", &self.sandbox_name)
            .field("runtime_descriptor", &self.runtime_descriptor)
            .field("auth", &self.auth)
            .field("workdir", &self.workdir)
            .field("container_image", &self.container_image)
            .finish_non_exhaustive()
    }
}

impl SandboxInstanceRegistration {
    /// Check that every part of the registration names the same sandbox,
    /// generation, launch session, and route.
    pub fn validate(&self) -> Result<(), RegistrationError> {
        openshell_sandbox_backend::runtime_routed::validate_route_handle(&self.route)
            .map_err(|error| RegistrationError::new(error.to_string()))?;
        let descriptor = &self.runtime_descriptor;
        if !serves_instance(&descriptor.transport, &self.route) {
            return Err(RegistrationError::new(
                "shared supervisor sandbox instances require this route's routed transport \
                 or their own runtime-initiated Unix socket",
            ));
        }
        openshell_sandbox_backend::validate_runtime_coordinates(descriptor)
            .map_err(|error| RegistrationError::new(error.to_string()))?;
        if self.sandbox_id.is_empty() || descriptor.boundary_id != self.sandbox_id {
            return Err(RegistrationError::new(
                "runtime descriptor does not match the registered sandbox",
            ));
        }
        if descriptor.generation != self.auth.runtime_generation.as_str()
            || descriptor.session_id != self.auth.session_id
        {
            return Err(RegistrationError::new(
                "launch credentials do not match the runtime generation",
            ));
        }
        self.auth
            .validate()
            .map_err(|error| RegistrationError::new(error.to_string()))?;
        openshell_core::sandbox_env::MainProcessConfig::decode(&self.main_process_spec)
            .map_err(RegistrationError::new)?;
        if self.proxy_ca.certificate_pem.is_empty()
            || self.proxy_ca.private_key_pem.expose_secret().is_empty()
        {
            return Err(RegistrationError::new("proxy CA material is required"));
        }
        Ok(())
    }

    /// Encode this registration as the launch material of one assignment.
    pub fn to_assignment(&self) -> Result<SandboxInstanceAssignment, RegistrationError> {
        let launch_material = serde_json::to_vec(self).map_err(|error| {
            RegistrationError::new(format!("encode sandbox instance registration: {error}"))
        })?;
        if launch_material.len() > MAX_LAUNCH_MATERIAL_BYTES {
            return Err(RegistrationError::new(
                "sandbox instance launch material is too large",
            ));
        }
        Ok(SandboxInstanceAssignment {
            route: self.route.clone(),
            sandbox_id: self.sandbox_id.clone(),
            generation: self.auth.runtime_generation.to_string(),
            launch_material,
            takeover: None,
            prepared: false,
        })
    }

    /// Decode persisted or transmitted launch material without validating
    /// it. Decoder errors are not reported, because they can quote field
    /// values, including credentials.
    pub fn from_launch_material(material: &[u8]) -> Result<Self, RegistrationError> {
        if material.len() > MAX_LAUNCH_MATERIAL_BYTES {
            return Err(RegistrationError::new(
                "sandbox instance launch material is too large",
            ));
        }
        serde_json::from_slice(material).map_err(|_| {
            RegistrationError::new("sandbox instance launch material is not a valid registration")
        })
    }

    /// Decode and validate one assignment's launch material, checking that
    /// the assignment's own identifiers agree with it.
    pub fn from_assignment(
        assignment: &SandboxInstanceAssignment,
    ) -> Result<Self, RegistrationError> {
        if assignment.prepared {
            return Err(RegistrationError::new(
                "prepared runtime has no sandbox registration",
            ));
        }
        let registration = Self::from_launch_material(&assignment.launch_material)?;
        if registration.route != assignment.route
            || registration.sandbox_id != assignment.sandbox_id
            || registration.auth.runtime_generation.as_str() != assignment.generation
        {
            return Err(RegistrationError::new(
                "sandbox instance assignment does not match its launch material",
            ));
        }
        registration.validate()?;
        Ok(registration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::SandboxSessionId;
    use openshell_core::jwt::{CredentialEpoch, SecretJwt, SessionRotation, SupervisorAuthBundle};
    use openshell_core::sandbox_generation::SandboxGenerationId;
    use openshell_isolation_interface::contract::{ProvisioningEvidence, ResolvedWorkloadIdentity};
    use openshell_sandbox_backend::boundary_protocol::{
        SandboxTlsClientConfig, generate_sandbox_tls_material,
    };

    const ROUTE: &str = "rt-0123456789abcdef";

    /// Launch material for `ROUTE` that is valid apart from its transport.
    fn registration(transport: SandboxTransport) -> SandboxInstanceRegistration {
        let session_id = SandboxSessionId::new();
        let tls = generate_sandbox_tls_material(session_id).unwrap();
        SandboxInstanceRegistration {
            route: ROUTE.to_string(),
            sandbox_id: "sandbox-1".to_string(),
            sandbox_name: "sandbox".to_string(),
            runtime_descriptor: SandboxRuntimeDescriptor {
                boundary_id: "sandbox-1".to_string(),
                generation: "generation-1".to_string(),
                session_id,
                workload_identity: ResolvedWorkloadIdentity::new(
                    1000,
                    1000,
                    vec![],
                    "test".into(),
                    "test-resource".into(),
                )
                .unwrap(),
                transport,
                tls: SandboxTlsClientConfig {
                    server_name: tls.server_name,
                    trust_anchor_pem: tls.trust_anchor_pem,
                },
                host_gateway_ip: None,
                resource_claims: std::collections::BTreeMap::new(),
                provisioning_evidence: ProvisioningEvidence::from_enforcement_evidence(
                    "generation-1",
                    b"test-evidence",
                )
                .unwrap(),
            },
            auth: SupervisorAuthBundle {
                session_id,
                runtime_generation: SandboxGenerationId::parse("generation-1").unwrap(),
                session_rotation: SessionRotation::new(1).unwrap(),
                auth_epoch: CredentialEpoch::new(1).unwrap(),
                gateway_token: SecretJwt::parse("test-gateway-token").unwrap(),
                gateway_expires_at: 0,
                sandbox_token: SecretJwt::parse("test-sandbox-token").unwrap(),
                sandbox_expires_at: i64::MAX,
                ssh_host_private_key: None,
                traces_otlp_headers: None,
                ocsf_otlp_headers: None,
                agent_otlp_headers: None,
                otlp_tls: Vec::new(),
                traces_otlp_tls: None,
                ocsf_otlp_tls: None,
                agent_otlp_tls: None,
            },
            main_process_spec: openshell_core::sandbox_env::MainProcessConfig::encode_driver_spec(
                None,
            )
            .unwrap(),
            workdir: None,
            container_image: String::new(),
            proxy_ca: ProxyCaMaterial {
                certificate_pem: "test-certificate".to_string(),
                private_key_pem: SecretPem::new("test-private-key".to_string()),
            },
            trace_context: None,
        }
    }

    /// A shared supervisor serves an instance whose runtime reaches its
    /// routed listener naming the instance's own route, and no instance on
    /// another route or another kind of transport.
    #[test]
    fn shared_instances_keep_to_their_own_route() {
        let routed = |route: &str| SandboxTransport::RuntimeInitiatedRouted {
            authority: "sandbox.openshell.internal".to_string(),
            route: route.to_string(),
        };
        let served = registration(routed(ROUTE));
        served.validate().unwrap();
        let assignment = served.to_assignment().unwrap();
        SandboxInstanceRegistration::from_assignment(&assignment).unwrap();
        for transport in [
            routed("rt-fedcba9876543210"),
            SandboxTransport::Unix {
                socket_path: "/run/openshell/sandbox/control.sock".into(),
            },
            SandboxTransport::RuntimeInitiatedVsock {
                guest_cid: 3,
                port: 5500,
            },
        ] {
            let error = registration(transport.clone()).validate().unwrap_err();
            assert!(
                error.to_string().contains("routed transport"),
                "{transport:?}: {error}"
            );
        }
    }

    /// A compute driver that hosts a shared supervisor itself can give an
    /// instance its own runtime-initiated Unix socket, as a dedicated
    /// supervisor has, at an absolute path.
    #[test]
    fn shared_instances_may_use_their_own_runtime_initiated_unix_socket() {
        let own_socket = registration(SandboxTransport::RuntimeInitiatedUnix {
            socket_path: "/run/openshell/sandbox/control.sock".into(),
        });
        own_socket.validate().unwrap();
        let assignment = own_socket.to_assignment().unwrap();
        SandboxInstanceRegistration::from_assignment(&assignment).unwrap();
        assert!(
            registration(SandboxTransport::RuntimeInitiatedUnix {
                socket_path: "control.sock".into(),
            })
            .validate()
            .is_err()
        );
    }

    #[test]
    fn assignments_must_agree_with_their_launch_material() {
        let mismatched = SandboxInstanceAssignment {
            route: "rt-0123456789abcdef".to_string(),
            sandbox_id: "sandbox".to_string(),
            generation: "gen".to_string(),
            launch_material: b"{}".to_vec(),
            takeover: None,
            prepared: false,
        };
        let error = SandboxInstanceRegistration::from_assignment(&mismatched).unwrap_err();
        assert!(error.to_string().contains("not a valid registration"));
        let oversized = SandboxInstanceAssignment {
            launch_material: vec![b' '; MAX_LAUNCH_MATERIAL_BYTES + 1],
            ..mismatched
        };
        assert!(
            SandboxInstanceRegistration::from_assignment(&oversized)
                .unwrap_err()
                .to_string()
                .contains("too large")
        );
    }
}
