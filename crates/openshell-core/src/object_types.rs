// SPDX-License-Identifier: Apache-2.0

//! Canonical identifiers for persisted objects.
//!
//! These strings are stored in the database and exposed as metric labels.
//! Add new built-in types to `object_types!` and reuse the generated constants
//! in their persistence callers. Retain historical identifiers for existing data.
//!
//! First-party components can share identifiers here. Driver access to gateway
//! persistence requires a separate contract. New extension types would need a
//! reviewed, bounded registration contract before receiving distinct metric labels.

macro_rules! object_types {
    ($($name:ident = $value:literal),+ $(,)?) => {
        $(pub const $name: &str = $value;)+

        /// All registered identifiers, including historical types.
        pub const ALL: &[&str] = &[$($name),+];

        /// Returns the static identifier for a registered persistence type.
        pub fn canonical(object_type: &str) -> Option<&'static str> {
            match object_type {
                $($name => Some($name),)+
                _ => None,
            }
        }
    };
}

object_types! {
    CONFIG_UPDATE_OPERATION = "config_update_operation",
    ENCRYPTED_GATEWAY_CREDENTIAL = "credential.gateway-encrypted",
    DRAFT_POLICY_CHUNK = "draft_policy_chunk",
    GATEWAY_MEMBER = "gateway_member",
    GATEWAY_SETTINGS = "gateway_settings",
    MUTATION_ADMISSION_COUNT_V1 = "mutation_admission_count_v1",
    MUTATION_ADMISSION_V1 = "mutation_admission_v1",
    PROVIDER = "provider",
    PROVIDER_CREDENTIAL_REFRESH_STATE = "provider_credential_refresh_state",
    PROVIDER_PROFILE = "provider_profile",
    RECONCILER_LEASE = "reconciler_lease",
    SANDBOX = "sandbox",
    SANDBOX_IMAGE_STATE = "sandbox_image_state",
    SANDBOX_POLICY = "sandbox_policy",
    SANDBOX_SETTINGS = "sandbox_settings",
    SANDBOX_SSH_IDENTITY_CANDIDATE_V1 = "sandbox_ssh_identity_candidate_v1",
    SANDBOX_SSH_IDENTITY_V1 = "sandbox_ssh_identity_v1",
    SANDBOX_WORKLOAD_TEMPLATE = "sandbox_workload_template",
    SERVICE_ENDPOINT = "service_endpoint",
    SSH_SESSION = "ssh_session",
    SUPERVISOR_APPLICATION_ASSIGNMENT = "supervisor_application_assignment",
    SUPERVISOR_INSTANCE_ASSIGNMENT = "supervisor_instance_assignment",
    SUPERVISOR_INSTANCE_MATERIAL_CANDIDATE = "supervisor_instance_material_candidate",
    SUPERVISOR_INSTANCE_OWNER = "supervisor_instance_owner",
    SUPERVISOR_INSTANCE_REPORT = "supervisor_instance_report",
    SUPERVISOR_INSTANCE_RETIRED = "supervisor_instance_retired",
    SUPERVISOR_POOL_CAPACITY = "supervisor_pool_capacity",
    SUPERVISOR_POOL_MEMBER = "supervisor_pool_member",
    SUPERVISOR_SERVICE_INSTALLATION = "supervisor_service_installation",
    SUPERVISOR_SESSION_OWNER = "supervisor_session_owner",
    WARM_POOL_JOURNAL = "warm_pool_journal",
    WORKSPACE = "workspace",
    WORKSPACE_MEMBER = "workspace_member",
    WORKSPACE_SECRET = "workspace_secret",
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn identifiers_are_unique() {
        let mut seen = HashSet::new();
        for &object_type in ALL {
            assert!(
                seen.insert(object_type),
                "duplicate identifier: {object_type}"
            );
        }
    }
}
