// SPDX-License-Identifier: Apache-2.0

//! Runtime-neutral sandbox scheduler and node-control driver engine.
//!
//! `openshell-sandboxd-scheduler` has no Kubernetes dependency. It maintains a
//! watched pool of `openshell-sandboxd` daemons over mTLS, ranks nodes by image
//! cache warmth, workspace fairness, and tight resource fit, validates each
//! node's fence evidence through a pluggable [`EvidenceRegistry`], persists
//! placement state through the gateway's [`SandboxPlacementStore`], and
//! registers each generation directly with the gateway's in-process
//! [`SharedSupervision`].

pub mod boundary;
pub mod config;
pub mod driver;
pub mod nodes;
pub mod pki;
pub mod scheduler;

use std::sync::Arc;

use openshell_sandboxd_backend_interface::EvidenceRegistry;

/// Build an [`EvidenceRegistry`] populated with all compiled-in runtime
/// backend validators.
#[must_use]
pub fn default_evidence_registry() -> Arc<EvidenceRegistry> {
    #[allow(unused_mut)]
    let mut registry = EvidenceRegistry::new();
    #[cfg(feature = "firecracker")]
    {
        registry.register(Arc::new(
            openshell_sandboxd_backend_firecracker::evidence::FirecrackerEvidenceValidator,
        ));
    }
    Arc::new(registry)
}
