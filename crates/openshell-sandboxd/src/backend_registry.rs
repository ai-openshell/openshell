// SPDX-License-Identifier: Apache-2.0

//! Feature-gated backend selection for `openshell-sandboxd`.

use std::sync::Arc;

use openshell_sandboxd_backend_interface::{BackendDescription, NodeBackend};

use crate::config::{NodeConfig, check_backend_name};

/// Check that a backend's advertised evidence schema is non-empty and
/// recognised before the node serves work.
pub fn check_evidence_schema(description: &BackendDescription) -> anyhow::Result<()> {
    anyhow::ensure!(
        !description.fence_evidence_schema.is_empty(),
        "backend {} does not advertise a fence evidence schema",
        description.binding
    );
    #[cfg(feature = "firecracker")]
    if description.binding.name == openshell_sandboxd_backend_firecracker::BACKEND_NAME {
        anyhow::ensure!(
            description.fence_evidence_schema
                == openshell_sandboxd_backend_firecracker::evidence::FENCE_SCHEMA,
            "Firecracker backend advertised unexpected evidence schema '{}'",
            description.fence_evidence_schema
        );
    }
    Ok(())
}

/// Construct and probe the configured runtime backend.
pub fn select(config: &NodeConfig) -> anyhow::Result<Arc<dyn NodeBackend>> {
    check_backend_name(&config.backend)?;
    #[cfg(feature = "firecracker")]
    if config.backend == openshell_sandboxd_backend_firecracker::BACKEND_NAME {
        let firecracker = config
            .firecracker
            .clone()
            .ok_or_else(|| anyhow::anyhow!("backend 'firecracker' needs a [firecracker] table"))?;
        let backend =
            openshell_sandboxd_backend_firecracker::FirecrackerBackend::probe(firecracker)?;
        check_evidence_schema(backend.describe())?;
        return Ok(Arc::new(backend));
    }
    anyhow::bail!(
        "runtime backend '{}' is not enabled in this build",
        config.backend
    )
}
