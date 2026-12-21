// SPDX-License-Identifier: Apache-2.0

//! Guest isolation and gateway-authorized workload credentials.

use std::collections::BTreeMap;

use openshell_isolation_interface::contract::BackendError;
use serde::{Deserialize, Serialize};

/// The gateway selects guest root or the provisioned non-root identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkloadAuthority {
    Unprivileged { uid: u32, gid: u32 },
    GuestRoot,
}

impl WorkloadAuthority {
    #[must_use]
    pub const fn credentials(self) -> (u32, u32) {
        match self {
            Self::GuestRoot => (0, 0),
            Self::Unprivileged { uid, gid } => (uid, gid),
        }
    }
}

/// Driver-admitted guest runtime profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestRuntimeProfile {
    /// Boot-once BPF LSM enforces shim seal, `filesystem_policy`, `process`
    /// rules, and kernel-sourced telemetry.
    pub bpf_lsm: bool,
    pub authority: WorkloadAuthority,
}

impl GuestRuntimeProfile {
    /// Resolve the gateway request against the isolation available at launch.
    pub fn for_launch(
        auth: &openshell_core::jwt::SupervisorAuthBundle,
        protected_guest: bool,
        uid: u32,
        gid: u32,
    ) -> Result<Option<Self>, BackendError> {
        match (protected_guest, auth.guest_root) {
            (false, true) => Err(BackendError::Descriptor(
                "guest root requires the protected VM runtime".into(),
            )),
            (false, false) => Ok(None),
            (true, true) => Ok(Some(Self::vm_bpf_lsm())),
            (true, false) => Ok(Some(Self::standard(uid, gid))),
        }
    }

    /// Guest root with boot-once BPF LSM enforcement.
    #[must_use]
    pub const fn vm_bpf_lsm() -> Self {
        Self {
            bpf_lsm: true,
            authority: WorkloadAuthority::GuestRoot,
        }
    }

    #[must_use]
    pub const fn standard(uid: u32, gid: u32) -> Self {
        Self {
            bpf_lsm: true,
            authority: WorkloadAuthority::Unprivileged { uid, gid },
        }
    }

    #[must_use]
    pub const fn is_root(self) -> bool {
        matches!(self.authority, WorkloadAuthority::GuestRoot)
    }

    /// Reject profiles that disable required kernel enforcement.
    pub fn validate(&self) -> Result<(), BackendError> {
        if let WorkloadAuthority::Unprivileged { uid, gid } = self.authority
            && (matches!(uid, 0 | u32::MAX) || matches!(gid, 0 | u32::MAX))
        {
            return Err(BackendError::Descriptor(
                "invalid non-root guest credentials".into(),
            ));
        }
        if !self.bpf_lsm {
            return Err(BackendError::Descriptor(
                "guest profile requires bpf_lsm enforcement".to_string(),
            ));
        }
        Ok(())
    }

    /// Validate and encode this profile into a boundary `resource_claims` map.
    pub fn insert_claim(&self, claims: &mut BTreeMap<String, String>) -> Result<(), BackendError> {
        self.validate()?;
        let encoded = serde_json::to_string(self)
            .map_err(|error| BackendError::Descriptor(format!("encode guest profile: {error}")))?;
        claims.insert(
            crate::GUEST_RUNTIME_PROFILE_RESOURCE_CLAIM.to_string(),
            encoded,
        );
        Ok(())
    }

    pub(crate) fn for_workload(
        claims: &BTreeMap<String, String>,
        identity: &openshell_isolation_interface::contract::ResolvedWorkloadIdentity,
    ) -> Result<Option<Self>, BackendError> {
        let profile = Self::from_claims(claims)?;
        if let Some(profile) = profile
            && !profile.is_root()
            && profile.authority.credentials() != (identity.uid, identity.gid)
        {
            return Err(BackendError::Descriptor(
                "guest credentials disagree with workload identity".into(),
            ));
        }
        Ok(profile)
    }

    /// Decode and validate a guest profile from a boundary `resource_claims` map.
    pub fn from_claims(claims: &BTreeMap<String, String>) -> Result<Option<Self>, BackendError> {
        let Some(raw) = claims.get(crate::GUEST_RUNTIME_PROFILE_RESOURCE_CLAIM) else {
            return Ok(None);
        };
        let profile: Self = serde_json::from_str(raw).map_err(|error| {
            BackendError::Descriptor(format!("decode guest profile claim: {error}"))
        })?;
        profile.validate()?;
        Ok(Some(profile))
    }
}

/// Measured enforcement evidence reported on `Confirm` by `openshell-sandbox --guest-runtime`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "audit evidence preserves independently measured security results"
)]
pub struct GuestAuditEvidence {
    /// Profile the runtime was bootstrapped with.
    pub profile: GuestRuntimeProfile,
    /// Real, effective, and saved UID of the runtime (guest PID 1 root).
    pub runtime_uid: u32,
    /// Admitted workload UID. Confirmation precedes workload launch.
    pub workload_uid: u32,
    pub sandbox_dumpable: bool,
    pub core_limit_zero: bool,
    pub native_architecture: String,
    pub kernel_release: String,
    /// The workload root is mounted separately from the read-only runtime root
    /// and every workload process pivots into it.
    pub separate_workload_root: bool,
    /// Boot-once BPF LSM seal hooks are attached and the seal config map is frozen.
    pub bpf_lsm_sealed: bool,
    /// The admitted `filesystem_policy` is loaded into the BPF LSM maps.
    pub bpf_policy_enforced: bool,
    /// Workload processes run in a dedicated loopback-only network namespace
    /// separate from the shim's initial network namespace.
    pub init_net_isolated: bool,
    /// Unmarked tasks cannot open `AF_VSOCK` sockets.
    pub vsock_blocked: bool,
    /// Networking-only `seccomp_notify` mediation (with `io_uring` blocked) is active.
    pub network_mediation: bool,
    /// `seccomp_notify` + `ADDFD` round trip qualified at startup.
    pub seccomp_addfd_send: bool,
    /// Supervisor loss freezes the runtime-owned workload cgroup (`cgroup.freeze`).
    /// When `false`, supervisor loss terminates the workload instead of freezing it.
    pub standing_freeze: bool,
    /// Confirmation occurs before child-local Landlock restrictions are applied.
    pub landlock_applied: bool,
}

impl GuestAuditEvidence {
    /// Validate measured evidence against the profile admitted by the supervisor.
    pub fn validate(&self, admitted: GuestRuntimeProfile) -> Result<(), BackendError> {
        admitted
            .validate()
            .map_err(|error| BackendError::Confirm(error.to_string()))?;
        if self.profile != admitted {
            return Err(BackendError::Confirm(
                "guest runtime evidence names a different profile than the admitted one"
                    .to_string(),
            ));
        }
        let complete = self.runtime_uid == 0
            && self.workload_uid == admitted.authority.credentials().0
            && self.separate_workload_root
            && !self.sandbox_dumpable
            && self.core_limit_zero
            && !self.native_architecture.is_empty()
            && !self.kernel_release.is_empty()
            && self.bpf_lsm_sealed
            && self.bpf_policy_enforced
            && self.init_net_isolated
            && self.vsock_blocked
            && self.network_mediation
            && self.standing_freeze
            && self.seccomp_addfd_send
            && !self.landlock_applied;
        if complete {
            Ok(())
        } else {
            Err(BackendError::Confirm(
                "guest runtime audit evidence is incomplete".to_string(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_evidence() -> GuestAuditEvidence {
        GuestAuditEvidence {
            profile: GuestRuntimeProfile::vm_bpf_lsm(),
            runtime_uid: 0,
            workload_uid: 0,
            sandbox_dumpable: false,
            core_limit_zero: true,
            native_architecture: "x86_64".to_string(),
            kernel_release: "6.12.0".to_string(),
            separate_workload_root: true,
            bpf_lsm_sealed: true,
            bpf_policy_enforced: true,
            init_net_isolated: true,
            vsock_blocked: true,
            network_mediation: true,
            seccomp_addfd_send: true,
            standing_freeze: true,
            landlock_applied: false,
        }
    }

    #[test]
    fn privileged_guest_profile_claim_roundtrip_and_rejection() {
        let mut claims = BTreeMap::new();
        assert_eq!(GuestRuntimeProfile::from_claims(&claims).unwrap(), None);

        let profile = GuestRuntimeProfile::vm_bpf_lsm();
        profile.insert_claim(&mut claims).unwrap();
        assert_eq!(
            GuestRuntimeProfile::from_claims(&claims).unwrap(),
            Some(profile)
        );

        let invalid = GuestRuntimeProfile {
            bpf_lsm: false,
            ..profile
        };
        assert!(invalid.validate().is_err());
        assert!(invalid.insert_claim(&mut claims).is_err());

        claims.insert(
            crate::GUEST_RUNTIME_PROFILE_RESOURCE_CLAIM.to_string(),
            r#"{"bpf_lsm":false}"#.to_string(),
        );
        assert!(GuestRuntimeProfile::from_claims(&claims).is_err());

        claims.insert(
            crate::GUEST_RUNTIME_PROFILE_RESOURCE_CLAIM.to_string(),
            r#"{"bpf_lsm":true,"extra":1}"#.to_string(),
        );
        assert!(GuestRuntimeProfile::from_claims(&claims).is_err());
    }

    #[test]
    fn privileged_audit_evidence_validation_checks_required_fields() {
        let profile = GuestRuntimeProfile::vm_bpf_lsm();
        let evidence = valid_evidence();
        evidence.validate(profile).unwrap();

        let standard = GuestRuntimeProfile::standard(1000, 1001);
        assert!(evidence.validate(standard).is_err());
        let mut ordinary = valid_evidence();
        ordinary.profile = standard;
        assert!(ordinary.validate(standard).is_err());
        ordinary.workload_uid = 1000;
        ordinary.validate(standard).unwrap();
        assert!(ordinary.validate(profile).is_err());
        for id in [0, u32::MAX] {
            assert!(GuestRuntimeProfile::standard(id, 1000).validate().is_err());
            assert!(GuestRuntimeProfile::standard(1000, id).validate().is_err());
        }

        let mut shared = valid_evidence();
        shared.separate_workload_root = false;
        assert!(shared.validate(profile).is_err());

        // Missing seal, policy enforcement, vsock block, or dumpable must fail.
        let mut no_freezer = valid_evidence();
        no_freezer.standing_freeze = false;
        assert!(no_freezer.validate(profile).is_err());

        let mut unsealed = valid_evidence();
        unsealed.bpf_lsm_sealed = false;
        assert!(unsealed.validate(profile).is_err());

        let mut unenforced = valid_evidence();
        unenforced.bpf_policy_enforced = false;
        assert!(unenforced.validate(profile).is_err());

        let mut vsock_open = valid_evidence();
        vsock_open.vsock_blocked = false;
        assert!(vsock_open.validate(profile).is_err());

        let mut dumpable = valid_evidence();
        dumpable.sandbox_dumpable = true;
        assert!(dumpable.validate(profile).is_err());

        let mut landlock = valid_evidence();
        landlock.landlock_applied = true;
        assert!(landlock.validate(profile).is_err());
    }
}
