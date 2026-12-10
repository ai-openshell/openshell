// SPDX-License-Identifier: Apache-2.0

//! Pluggable fence-evidence validation boundary for `openshell-sandboxd-scheduler`.
//!
//! Each runtime backend owns its fence evidence schema and registers a
//! [`FenceEvidenceValidator`] in [`EvidenceRegistry`]. The scheduler never
//! validates one backend's evidence under another backend's schema.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use openshell_sandboxd_common::fence::FenceError;

/// Validated, backend-neutral facts extracted from a node's fence evidence,
/// used to populate the sandbox boundary's resource claims and digest binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedFenceEvidence {
    pub schema: String,
    pub node_name: String,
    pub tap_device: String,
    pub guest_mac: String,
    pub nft_table: String,
    pub ruleset_digest: String,
    /// Canonical JSON bytes of the validated evidence (hashed into
    /// `ProvisioningEvidence`).
    pub canonical_bytes: Vec<u8>,
    /// Backend-specific resource claims bound into the boundary descriptor.
    pub resource_claims: BTreeMap<String, String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EvidenceError {
    #[error("scheduler does not validate fence evidence of backend {backend} (schema {schema:?})")]
    Unsupported { backend: String, schema: String },
    #[error("node returned malformed fence evidence")]
    Malformed,
    #[error("node fence evidence refused: {0}")]
    Refused(#[from] FenceError),
}

/// Validates fence evidence produced by one runtime backend.
pub trait FenceEvidenceValidator: Send + Sync {
    /// Backend name (e.g. `"firecracker"`, `"cloud-hypervisor"`, `"gvisor"`).
    fn backend_name(&self) -> &'static str;

    /// Fence evidence schema identifier this validator accepts.
    fn schema(&self) -> &'static str;

    /// Validate `evidence` bytes for `instance_id` at `generation` with
    /// allowed egress equal to `supervisor_endpoints`.
    fn validate(
        &self,
        evidence: &[u8],
        generation: &str,
        instance_id: &str,
        supervisor_endpoints: &[SocketAddr],
    ) -> Result<ValidatedFenceEvidence, EvidenceError>;
}

/// Registry mapping `(backend_name, schema)` pairs to their validators.
#[derive(Clone, Default)]
pub struct EvidenceRegistry {
    validators: BTreeMap<(&'static str, &'static str), Arc<dyn FenceEvidenceValidator>>,
}

impl EvidenceRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, validator: Arc<dyn FenceEvidenceValidator>) {
        self.validators
            .insert((validator.backend_name(), validator.schema()), validator);
    }

    /// Whether `(backend_name, schema)` has a registered validator.
    #[must_use]
    pub fn supports(&self, backend_name: &str, schema: &str) -> bool {
        self.validators
            .keys()
            .any(|(name, s)| *name == backend_name && *s == schema)
    }

    /// Validate evidence under the exact validator registered for
    /// `(backend_name, schema)`. Refuses unknown pairs fail-closed.
    pub fn validate(
        &self,
        backend_name: &str,
        schema: &str,
        evidence: &[u8],
        generation: &str,
        instance_id: &str,
        supervisor_endpoints: &[SocketAddr],
    ) -> Result<ValidatedFenceEvidence, EvidenceError> {
        let validator = self
            .validators
            .iter()
            .find(|((name, s), _)| *name == backend_name && *s == schema)
            .map(|(_, validator)| validator)
            .ok_or_else(|| EvidenceError::Unsupported {
                backend: backend_name.to_string(),
                schema: schema.to_string(),
            })?;
        validator.validate(evidence, generation, instance_id, supervisor_endpoints)
    }
}
