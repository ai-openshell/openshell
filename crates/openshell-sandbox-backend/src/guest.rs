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

    /// Bind the authorized workload to the provisioned VM identity.
    #[must_use]
    pub const fn for_launch(
        auth: &openshell_core::jwt::SupervisorAuthBundle,
        uid: u32,
        gid: u32,
    ) -> Self {
        if auth.guest_root {
            Self::GuestRoot
        } else {
            Self::Unprivileged { uid, gid }
        }
    }

    #[must_use]
    pub const fn is_root(self) -> bool {
        matches!(self, Self::GuestRoot)
    }

    /// Older VM descriptors bind selectors to the overlay owner without
    /// granting guest authority. Never use this fallback for guest admission.
    pub fn policy_identity(
        claims: &BTreeMap<String, String>,
        identity: &openshell_isolation_interface::contract::ResolvedWorkloadIdentity,
    ) -> Result<Option<Self>, BackendError> {
        Ok(Self::for_workload(claims, identity)?.or_else(|| {
            claims
                .contains_key("vm.generation")
                .then_some(Self::Unprivileged {
                    uid: identity.uid,
                    gid: identity.gid,
                })
        }))
    }

    /// Guest init maps the sandbox account to the driver-owned overlay.
    pub fn validate_selectors(self, user: &str, group: &str) -> Result<(), String> {
        let Self::Unprivileged { uid, gid } = self else {
            if !user.is_empty() || !group.is_empty() {
                return Err(
                    "privileged mode starts as guest root, omit run_as_user and run_as_group"
                        .into(),
                );
            }
            return Ok(());
        };
        for (field, selector, expected) in
            [("run_as_user", user, uid), ("run_as_group", group, gid)]
        {
            if !selector.is_empty()
                && selector != "sandbox"
                && selector.parse::<u32>() != Ok(expected)
            {
                return Err(format!(
                    "VM {field} '{selector}' conflicts with the resolved workload identity {uid}:{gid}; omit the selector or request the driver-owned identity"
                ));
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), BackendError> {
        if let Self::Unprivileged { uid, gid } = *self
            && (matches!(uid, 0 | u32::MAX) || matches!(gid, 0 | u32::MAX))
        {
            return Err(BackendError::Descriptor(
                "invalid non-root guest credentials".into(),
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
            && profile.credentials() != (identity.uid, identity.gid)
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

/// Measured enforcement evidence reported on `Confirm` by `openshell-sandbox guest-boundary`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "audit evidence preserves independently measured security results"
)]
pub struct GuestAuditEvidence {
    /// Profile the runtime was bootstrapped with.
    pub profile: WorkloadAuthority,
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
    /// Required for every guest.
    pub standing_freeze: bool,
    /// Confirmation occurs before child-local Landlock restrictions are applied.
    pub landlock_applied: bool,
}

impl GuestAuditEvidence {
    /// Validate measured evidence against the profile admitted by the supervisor.
    pub fn validate(&self, admitted: WorkloadAuthority) -> Result<(), BackendError> {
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
            && self.workload_uid == admitted.credentials().0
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
            profile: WorkloadAuthority::GuestRoot,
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
        assert_eq!(WorkloadAuthority::from_claims(&claims).unwrap(), None);

        let profile = WorkloadAuthority::GuestRoot;
        profile.insert_claim(&mut claims).unwrap();
        assert_eq!(
            WorkloadAuthority::from_claims(&claims).unwrap(),
            Some(profile)
        );

        let invalid = WorkloadAuthority::Unprivileged { uid: 0, gid: 1000 };
        assert!(invalid.insert_claim(&mut claims).is_err());

        claims.insert(
            crate::GUEST_RUNTIME_PROFILE_RESOURCE_CLAIM.to_string(),
            r#"{"bpf_lsm":false}"#.to_string(),
        );
        assert!(WorkloadAuthority::from_claims(&claims).is_err());

        claims.insert(
            crate::GUEST_RUNTIME_PROFILE_RESOURCE_CLAIM.to_string(),
            r#"{"bpf_lsm":true,"extra":1}"#.to_string(),
        );
        assert!(WorkloadAuthority::from_claims(&claims).is_err());
    }

    #[test]
    fn privileged_audit_evidence_validation_checks_required_fields() {
        let profile = WorkloadAuthority::GuestRoot;
        let evidence = valid_evidence();
        evidence.validate(profile).unwrap();

        let standard = WorkloadAuthority::Unprivileged {
            uid: 1000,
            gid: 1001,
        };
        assert!(evidence.validate(standard).is_err());
        let mut ordinary = valid_evidence();
        ordinary.profile = standard;
        assert!(ordinary.validate(standard).is_err());
        ordinary.workload_uid = 1000;
        ordinary.validate(standard).unwrap();
        assert!(ordinary.validate(profile).is_err());
        for id in [0, u32::MAX] {
            assert!(
                (WorkloadAuthority::Unprivileged { uid: id, gid: 1000 })
                    .validate()
                    .is_err()
            );
            assert!(
                (WorkloadAuthority::Unprivileged { uid: 1000, gid: id })
                    .validate()
                    .is_err()
            );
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
