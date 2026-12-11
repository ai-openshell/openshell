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

/// Largest launch material one assignment may carry.
///
/// The gateway admits at most `sandbox_env::MAX_LAUNCH_WORKLOAD_BYTES` of
/// encoded environment and main-process spec; the remainder holds the
/// boundary configuration, Join material, and credentials (up to 256 KiB of
/// collector TLS files and headers). Matches Kubernetes' 1 MiB Secret limit
/// and `bootstrap::MAX_CONFIG_BYTES`.
pub const MAX_LAUNCH_MATERIAL_BYTES: usize = 1024 * 1024;
/// Room reserved outside the workload input for everything else in the record.
const LAUNCH_MATERIAL_NON_WORKLOAD_BYTES: usize = 384 * 1024;
const _: () = assert!(
    openshell_core::sandbox_env::MAX_LAUNCH_WORKLOAD_BYTES + LAUNCH_MATERIAL_NON_WORKLOAD_BYTES
        <= MAX_LAUNCH_MATERIAL_BYTES
);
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
    /// Launch-pinned bootstrap served through this instance's routed listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<openshell_sandbox_backend::bootstrap::JoinServerConfig>,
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
        match &descriptor.transport {
            SandboxTransport::RuntimeInitiatedRouted { route, .. } if *route == self.route => {}
            _ => {
                return Err(RegistrationError::new(
                    "shared supervisor sandbox instances require this route's routed transport",
                ));
            }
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
        if let Some(bootstrap) = &self.bootstrap
            && (bootstrap.config.boundary_id != descriptor.boundary_id
                || bootstrap.config.generation != descriptor.generation
                || bootstrap.config.session_id != descriptor.session_id
                || bootstrap.config.auth_epoch != self.auth.auth_epoch)
        {
            return Err(RegistrationError::new(
                "bootstrap does not match the runtime generation",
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

    #[test]
    /// The largest workload input the gateway admits must fit in a shared
    /// assignment alongside the Join bootstrap and credentials, and survive
    /// the round trip. Control characters are the worst case: JSON escapes
    /// each as six bytes, and seven inside the doubly encoded process spec.
    fn shared_assignment_accepts_largest_admitted_workload_with_join_bootstrap() {
        use openshell_core::sandbox_env::{
            MAX_LAUNCH_WORKLOAD_BYTES, MainProcessConfig, launch_workload_encoded_size,
        };
        use openshell_sandbox_backend::boundary_protocol::{
            BoundaryConfig, BoundaryListener, GatewayVerificationKey, SandboxTlsClientConfig,
            SandboxTlsServerConfig,
        };
        use std::collections::{BTreeMap, HashMap};
        use std::path::PathBuf;

        let route = "rt-0123456789abcdef".to_string();
        let generation = "gen-large-env".to_string();
        let session_id = openshell_core::SandboxSessionId::new();
        let session_rotation = openshell_core::jwt::SessionRotation::new(1).unwrap();
        let auth_epoch = openshell_core::jwt::CredentialEpoch::new(1).unwrap();
        let workload_identity = serde_json::from_value(serde_json::json!({
            "uid": 1000,
            "gid": 1000,
            "supplementary_gids": [],
            "source": "test",
            "resource_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        }))
        .unwrap();
        let provisioning_evidence = serde_json::from_value(serde_json::json!({
            "generation": generation,
            "evidence_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        }))
        .unwrap();
        let main_process = MainProcessConfig {
            version: MainProcessConfig::VERSION,
            command: vec!["/bin/sh".to_string(), "\u{1}".repeat(32 * 1024)],
            tty: false,
            await_main_process_attachment: false,
        };
        let mut child_env = HashMap::from([("BIG_PAYLOAD".to_string(), String::new())]);
        let unpadded = launch_workload_encoded_size(&child_env, &main_process).unwrap();
        child_env.insert(
            "BIG_PAYLOAD".to_string(),
            "\u{1}".repeat((MAX_LAUNCH_WORKLOAD_BYTES - unpadded) / 6),
        );
        let workload_size = launch_workload_encoded_size(&child_env, &main_process).unwrap();
        assert!(workload_size <= MAX_LAUNCH_WORKLOAD_BYTES);
        assert!(workload_size > MAX_LAUNCH_WORKLOAD_BYTES - 6);
        let boundary_config = BoundaryConfig {
            boundary_id: "sandbox-large-env".to_string(),
            generation: generation.clone(),
            session_id,
            session_rotation,
            auth_epoch,
            gateway_id: "gw-test".to_string(),
            verification_keys: vec![GatewayVerificationKey {
                key_id: "k1".to_string(),
                public_key_pem: "-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----\n"
                    .to_string(),
            }],
            listener: BoundaryListener::RuntimeInitiatedTlsTcp {
                authority: "openshell-supervisor.internal".to_string(),
                addresses: vec!["127.0.0.1:18443".parse().unwrap()],
                tls: SandboxTlsServerConfig {
                    certificate_chain_path: PathBuf::from("/.openshell/state/bootstrap/tls.crt"),
                    private_key_path: PathBuf::from("/.openshell/state/bootstrap/tls.key"),
                },
                route: Some(route.clone()),
            },
            resource_claims: BTreeMap::new(),
            resource_claim_files: BTreeMap::new(),
            workload_identity,
            provisioning_evidence,
            child_env: child_env.clone(),
        };
        let (_, join_server) = openshell_sandbox_backend::bootstrap::provision(
            boundary_config,
            "127.0.0.1:18443".to_string(),
            route.clone(),
            openshell_core::jwt::JOIN_TOKEN_TTL,
        )
        .unwrap();
        let tls =
            openshell_sandbox_backend::boundary_protocol::generate_sandbox_tls_material(session_id)
                .unwrap();
        let mut auth: openshell_core::jwt::SupervisorAuthBundle =
            serde_json::from_value(serde_json::json!({
                "session_id": session_id,
                "runtime_generation": generation,
                "session_rotation": 1,
                "auth_epoch": 1,
                "gateway_token": "test-gateway-token",
                "gateway_expires_at": 0,
                "sandbox_token": "test-bound-sandbox-token",
                "sandbox_expires_at": 0
            }))
            .unwrap();
        // Include 256 KiB of real OTLP telemetry headers + TLS PEMs alongside
        // the maximum 640 KiB worst-case workload to verify the full 1 MiB budget.
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            "A".repeat(48 * 1024)
        );
        auth.traces_otlp_headers = Some(openshell_core::jwt::SecretOtlpHeaders::new(format!(
            "authorization={}",
            "t".repeat(32 * 1024)
        )));
        auth.ocsf_otlp_headers = Some(openshell_core::jwt::SecretOtlpHeaders::new(format!(
            "authorization={}",
            "o".repeat(32 * 1024)
        )));
        auth.agent_otlp_headers = Some(openshell_core::jwt::SecretOtlpHeaders::new(format!(
            "authorization={}",
            "a".repeat(32 * 1024)
        )));
        auth.otlp_tls = vec![openshell_core::jwt::OtlpTlsMaterial {
            ca_pem: Some(pem.clone()),
            client: Some(openshell_core::jwt::OtlpClientIdentity {
                cert_pem: pem.clone(),
                key_pem: openshell_core::jwt::SecretPrivateKeyPem::new(pem),
            }),
        }];
        auth.traces_otlp_tls = Some(0);
        auth.ocsf_otlp_tls = Some(0);
        auth.agent_otlp_tls = Some(0);
        let registration = SandboxInstanceRegistration {
            route: route.clone(),
            sandbox_id: "sandbox-large-env".to_string(),
            sandbox_name: "large-env".to_string(),
            runtime_descriptor: SandboxRuntimeDescriptor {
                boundary_id: "sandbox-large-env".to_string(),
                generation,
                session_id,
                transport: SandboxTransport::RuntimeInitiatedRouted {
                    authority: "openshell-supervisor.internal".to_string(),
                    route,
                },
                workload_identity: join_server.config.workload_identity.clone(),
                tls: SandboxTlsClientConfig {
                    server_name: tls.server_name,
                    trust_anchor_pem: tls.trust_anchor_pem,
                },
                host_gateway_ip: None,
                resource_claims: BTreeMap::new(),
                provisioning_evidence: join_server.config.provisioning_evidence.clone(),
            },
            bootstrap: Some(join_server),
            auth,
            main_process_spec: serde_json::to_string(&main_process).unwrap(),
            workdir: None,
            container_image: "sandbox:latest".to_string(),
            proxy_ca: ProxyCaMaterial {
                certificate_pem: tls.certificate_chain_pem,
                private_key_pem: SecretPem::new(tls.private_key_pem),
            },
            trace_context: None,
        };

        let assignment = registration.to_assignment().unwrap();
        assert!(assignment.launch_material.len() <= MAX_LAUNCH_MATERIAL_BYTES);
        let decoded = SandboxInstanceRegistration::from_assignment(&assignment).unwrap();
        assert_eq!(
            MainProcessConfig::decode(&decoded.main_process_spec).unwrap(),
            main_process
        );
        assert_eq!(decoded.bootstrap.unwrap().config.child_env, child_env);
        assert!(decoded.auth.traces_otlp_headers.is_some());
        assert_eq!(decoded.auth.otlp_tls.len(), 1);
    }
}
