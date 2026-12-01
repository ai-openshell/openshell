// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Operator-owned external resource admission. GPU attachments are temporarily
//! exempt; this policy must not be interpreted as permission to attach host paths.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::driver_utils::{LABEL_GATEWAY_ID, LABEL_MANAGED_BY, LABEL_SANDBOX_WORKSPACE};
use crate::image_mounts::{ImageIdentity, ValidatedImageMount, parse_image_repository};

const WORKSPACE_PLACEHOLDER: &str = "${workspace}";
const RESERVED_LABEL_KEYS: [&str; 3] =
    [LABEL_MANAGED_BY, LABEL_GATEWAY_ID, LABEL_SANDBOX_WORKSPACE];

/// Operator-owned admission policy shared by every compute driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResourceAdmissionConfig {
    pub enabled: bool,
    pub required_labels: BTreeMap<String, String>,
    /// Positive image-mount allows. Omission preserves the legacy policy JSON.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_mounts: Vec<ImageMountAdmissionRule>,
}

/// Operator approval for one exact workspace and OCI repository identity.
/// Omitting `digest` approves any valid digest in the exact repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageMountAdmissionRule {
    pub workspace: String,
    pub registry: String,
    pub repository: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// Basis on which an image mount passed operator approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageMountApproval {
    ExactDigest,
    Repository,
    AdmissionDisabled,
}

/// Expected image-mount identities for later comparison with rendered state.
/// Keep this record separate from a driver's observed resource inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageMountAdmissionRecord {
    pub version: u32,
    pub workspace: String,
    pub mounts: Vec<AdmittedImageMount>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedImageMount {
    pub identity: ImageIdentity,
    pub target: String,
    pub approval: ImageMountApproval,
}

impl Default for ResourceAdmissionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            required_labels: BTreeMap::from([
                ("openshell.ai/sandbox-attachable".into(), "true".into()),
                (
                    "openshell.ai/sandbox-attachable-workspace".into(),
                    WORKSPACE_PLACEHOLDER.into(),
                ),
            ]),
            image_mounts: Vec::new(),
        }
    }
}

/// Effective policy acknowledged by a driver, including the independent JSON gate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DriverAdmissionConfig {
    pub allow_driver_config: bool,
    pub resource_admission: ResourceAdmissionConfig,
}

impl DriverAdmissionConfig {
    pub fn validate(&self) -> Result<(), String> {
        self.resource_admission.validate()
    }

    /// Versioned acknowledgement. Compare parsed policies, never an untrusted flag.
    #[must_use]
    pub fn acknowledgement(&self) -> String {
        // These types contain only strings, booleans and string-keyed maps.
        let version = if self.resource_admission.image_mounts.is_empty() {
            "v1"
        } else {
            "v2"
        };
        format!(
            "{version}:{}",
            serde_json::to_string(self).expect("serializable admission policy")
        )
    }

    pub fn verify_acknowledgement(&self, value: &str) -> Result<(), String> {
        self.validate()?;
        if !self.resource_admission.enabled
            && self.resource_admission.image_mounts.is_empty()
            && value.is_empty()
        {
            // Explicit legacy-driver opt-out. The gateway still gates caller JSON.
            return Ok(());
        }
        let (version, json) = value
            .split_once(':')
            .ok_or("compute driver does not acknowledge versioned resource admission")?;
        let policy: Self =
            serde_json::from_str(json).map_err(|_| "invalid driver admission acknowledgement")?;
        match version {
            "v1" if policy.resource_admission.image_mounts.is_empty() => {}
            "v1" => {
                return Err("driver acknowledged image-mount policy with admission v1".into());
            }
            "v2" if !policy.resource_admission.image_mounts.is_empty() => {}
            "v2" => {
                return Err("driver acknowledged admission v2 without image-mount rules".into());
            }
            _ => {
                return Err(
                    "compute driver does not acknowledge a supported admission version".into(),
                );
            }
        }
        if policy != *self {
            return Err(
                "compute driver admission policy differs from gateway configuration".into(),
            );
        }
        Ok(())
    }
}

impl std::str::FromStr for DriverAdmissionConfig {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let policy: Self = serde_json::from_str(value).map_err(|error| error.to_string())?;
        policy.validate()?;
        Ok(policy)
    }
}

/// Reserved driver-owned runtime metadata; caller labels must never override it.
pub const CONFIG_USED_LABEL: &str = "openshell.ai/caller-driver-config-used";
pub const IDENTITIES_LABEL: &str = "openshell.ai/resource-admission-identities";

pub fn check_config_provenance(allowed: bool, recorded: Option<&str>) -> Result<(), tonic::Status> {
    match recorded {
        Some("false") => Ok(()),
        Some("true") if allowed => Ok(()),
        _ => Err(tonic::Status::failed_precondition(
            "sandbox uses forbidden driver config or lacks admission provenance; recreate it",
        )),
    }
}

/// Check caller config before resource lookups, including direct driver RPCs.
pub fn check_driver_config(
    allowed: bool,
    config: Option<&prost_types::Struct>,
) -> Result<(), tonic::Status> {
    if !allowed && config.is_some_and(|config| !config.fields.is_empty()) {
        return Err(tonic::Status::failed_precondition(
            "caller driver config is disabled; a gateway administrator must enable allow_driver_config",
        ));
    }
    Ok(())
}

pub fn check_sandbox_driver_config(
    allowed: bool,
    sandbox: &crate::proto::compute::v1::DriverSandbox,
) -> Result<(), tonic::Status> {
    check_driver_config(
        allowed,
        sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .and_then(|template| template.driver_config.as_ref()),
    )
}

impl ResourceAdmissionConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.enabled && self.required_labels.is_empty() {
            return Err(
                "resource_admission.required_labels must not be empty while enabled".into(),
            );
        }
        for (key, value) in &self.required_labels {
            if RESERVED_LABEL_KEYS.contains(&key.as_str()) {
                return Err(format!(
                    "resource admission label key is reserved for driver-owned metadata: {key}"
                ));
            }
            if !valid_label_key(key) {
                return Err(format!("invalid resource admission label key: {key}"));
            }
            if value != WORKSPACE_PLACEHOLDER && !valid_label_value(value) {
                return Err(format!(
                    "invalid resource admission label value for {key}; only whole-value ${{workspace}} substitution is supported"
                ));
            }
        }
        if self.enabled
            && self
                .required_labels
                .values()
                .all(|value| value == WORKSPACE_PLACEHOLDER)
        {
            return Err(
                "resource_admission.required_labels must include a shared approval label".into(),
            );
        }
        for (index, rule) in self.image_mounts.iter().enumerate() {
            if !valid_workspace_name(&rule.workspace) {
                return Err(format!(
                    "resource_admission.image_mounts[{index}].workspace must be an exact valid workspace name"
                ));
            }
            parse_image_repository(&rule.registry, &rule.repository).map_err(|error| {
                format!(
                    "resource_admission.image_mounts[{index}] has an invalid registry/repository: {error}"
                )
            })?;
            if let Some(digest) = &rule.digest
                && !valid_sha256_digest(digest)
            {
                return Err(format!(
                    "resource_admission.image_mounts[{index}].digest must be sha256 followed by 64 hexadecimal characters"
                ));
            }
        }
        Ok(())
    }

    /// Admit already-validated image attachments and return their expected
    /// identities, targets, and approval provenance for later drift checks.
    pub fn admit_image_mounts(
        &self,
        workspace: &str,
        mounts: &[ValidatedImageMount],
    ) -> Result<ImageMountAdmissionRecord, tonic::Status> {
        self.validate()
            .map_err(tonic::Status::failed_precondition)?;
        if mounts.is_empty() {
            return Ok(ImageMountAdmissionRecord {
                version: 1,
                workspace: workspace.to_string(),
                mounts: Vec::new(),
            });
        }
        if !valid_workspace_name(workspace) {
            return Err(tonic::Status::failed_precondition(
                "image mount admission requires a valid authorized workspace identity",
            ));
        }

        let mut admitted = Vec::with_capacity(mounts.len());
        for mount in mounts {
            let approval = if !self.enabled {
                ImageMountApproval::AdmissionDisabled
            } else {
                let mut repository_approval = false;
                let mut exact_digest_approval = false;
                for rule in &self.image_mounts {
                    if rule.workspace != workspace {
                        continue;
                    }
                    let repository = parse_image_repository(&rule.registry, &rule.repository)
                        .map_err(tonic::Status::failed_precondition)?;
                    if repository.registry != mount.image.identity.registry
                        || repository.repository != mount.image.identity.repository
                    {
                        continue;
                    }
                    match &rule.digest {
                        Some(digest)
                            if digest.to_ascii_lowercase()
                                == mount.image.identity.digest.to_ascii_lowercase() =>
                        {
                            exact_digest_approval = true;
                        }
                        Some(_) => {}
                        None => repository_approval = true,
                    }
                }
                if exact_digest_approval {
                    ImageMountApproval::ExactDigest
                } else if repository_approval {
                    ImageMountApproval::Repository
                } else {
                    return Err(tonic::Status::permission_denied(format!(
                        "image mount {}@{} is not approved for workspace '{workspace}'",
                        mount.image.identity.registry, mount.image.identity.repository
                    )));
                }
            };
            admitted.push(AdmittedImageMount {
                identity: mount.image.identity.clone(),
                target: mount.target.clone(),
                approval,
            });
        }
        Ok(ImageMountAdmissionRecord {
            version: 1,
            workspace: workspace.to_string(),
            mounts: admitted,
        })
    }

    /// Evaluate labels read from the resource authority, never caller metadata.
    pub fn admit<'a>(
        &self,
        workspace: &str,
        labels: impl IntoIterator<Item = (&'a String, &'a String)>,
    ) -> Result<(), tonic::Status> {
        self.admit_labels(Some(workspace), labels)
    }

    /// Evaluate a shared operator resource. Fixed approval labels still apply,
    /// but workspace placeholders do not: cluster-scoped and intentionally
    /// shared resources cannot carry one tenant's identity.
    pub fn admit_shared<'a>(
        &self,
        labels: impl IntoIterator<Item = (&'a String, &'a String)>,
    ) -> Result<(), tonic::Status> {
        self.admit_labels(None, labels)
    }

    fn admit_labels<'a>(
        &self,
        workspace: Option<&str>,
        labels: impl IntoIterator<Item = (&'a String, &'a String)>,
    ) -> Result<(), tonic::Status> {
        self.validate()
            .map_err(tonic::Status::failed_precondition)?;
        if !self.enabled {
            return Ok(());
        }
        let labels: BTreeMap<_, _> = labels.into_iter().collect();
        let mut missing = Vec::new();
        for (key, expected) in &self.required_labels {
            let expected = if expected == WORKSPACE_PLACEHOLDER {
                let Some(workspace) = workspace else {
                    continue;
                };
                if workspace.is_empty() || !valid_label_value(workspace) {
                    return Err(tonic::Status::failed_precondition(
                        "resource not admitted: invalid workspace identity",
                    ));
                }
                workspace
            } else {
                expected
            };
            if labels.get(key).map(|value| value.as_str()) != Some(expected) {
                missing.push(format!("{key}={expected}"));
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        Err(tonic::Status::failed_precondition(format!(
            "external resource not admitted by required labels; set {}",
            missing.join(", ")
        )))
    }

    pub fn reject_unlabelable(&self, kind: &str) -> Result<(), tonic::Status> {
        if self.enabled {
            Err(tonic::Status::failed_precondition(format!(
                "{kind} cannot be attached while resource admission is enabled: no trusted label resolver"
            )))
        } else {
            Ok(())
        }
    }
}

// Keep this in sync with the gateway's routable workspace-name contract.
const MAX_WORKSPACE_NAME_BYTES: usize = 19;

fn valid_workspace_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_WORKSPACE_NAME_BYTES
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn valid_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|encoded| {
        encoded.len() == 64 && encoded.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn valid_label_value(value: &str) -> bool {
    value.is_empty()
        || (value.len() <= 63
            && value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && value
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)))
}

fn valid_label_key(key: &str) -> bool {
    let (prefix, name) = key
        .split_once('/')
        .map_or((None, key), |(prefix, name)| (Some(prefix), name));
    !name.is_empty()
        && valid_label_value(name)
        && prefix.is_none_or(|prefix| {
            !prefix.is_empty()
                && prefix.len() <= 253
                && prefix.split('.').all(|part| {
                    !part.is_empty()
                        && part.len() <= 63
                        && part
                            .bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                        && part
                            .as_bytes()
                            .first()
                            .is_some_and(u8::is_ascii_alphanumeric)
                        && part
                            .as_bytes()
                            .last()
                            .is_some_and(u8::is_ascii_alphanumeric)
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(repository: &str, registry: &str, digest: char, target: &str) -> ValidatedImageMount {
        let image = format!(
            "{registry}/{repository}@sha256:{}",
            digest.to_string().repeat(64)
        );
        crate::image_mounts::validate_image_mounts(&[crate::proto::datamodel::v1::ImageMount {
            image,
            target: target.to_string(),
        }])
        .unwrap()
        .remove(0)
    }

    fn rule(
        workspace: &str,
        registry: &str,
        repository: &str,
        digest: Option<char>,
    ) -> ImageMountAdmissionRule {
        ImageMountAdmissionRule {
            workspace: workspace.into(),
            registry: registry.into(),
            repository: repository.into(),
            digest: digest.map(|value| format!("sha256:{}", value.to_string().repeat(64))),
        }
    }

    fn policy_with_rules(image_mounts: Vec<ImageMountAdmissionRule>) -> ResourceAdmissionConfig {
        ResourceAdmissionConfig {
            image_mounts,
            ..ResourceAdmissionConfig::default()
        }
    }

    fn labels(workspace: &str) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("openshell.ai/sandbox-attachable".into(), "true".into()),
            (
                "openshell.ai/sandbox-attachable-workspace".into(),
                workspace.into(),
            ),
        ])
    }

    #[test]
    fn rejects_unapproved_and_cross_workspace_resources() {
        let policy = ResourceAdmissionConfig::default();
        assert!(policy.admit("a", &labels("a")).is_ok());
        assert!(policy.admit("b", &labels("a")).is_err());
        assert!(policy.admit_shared(&labels("a")).is_ok());
        assert!(policy.admit("a", &BTreeMap::new()).is_err());
        assert!(policy.admit_shared(&BTreeMap::new()).is_err());
        assert!(policy.admit("", &labels("")).is_err());
    }

    #[test]
    fn denial_names_every_missing_label() {
        let policy = ResourceAdmissionConfig::default();
        let message = |status: tonic::Status| status.message().to_owned();
        let denied = policy.admit("a", &BTreeMap::new()).unwrap_err();
        assert_eq!(
            message(denied),
            "external resource not admitted by required labels; set \
             openshell.ai/sandbox-attachable=true, \
             openshell.ai/sandbox-attachable-workspace=a"
        );
        let shared = policy.admit_shared(&BTreeMap::new()).unwrap_err();
        assert_eq!(
            message(shared),
            "external resource not admitted by required labels; set \
             openshell.ai/sandbox-attachable=true"
        );
    }

    #[test]
    fn replacement_map_and_explicit_empty_policy() {
        let policy: ResourceAdmissionConfig =
            serde_json::from_str(r#"{"required_labels":{"example.com/approved":"yes"}}"#).unwrap();
        assert_eq!(policy.required_labels.len(), 1);
        assert!(
            policy
                .admit(
                    "a",
                    &BTreeMap::from([("example.com/approved".into(), "yes".into())])
                )
                .is_ok()
        );
        let empty: ResourceAdmissionConfig =
            serde_json::from_str(r#"{"required_labels":{}}"#).unwrap();
        assert!(empty.validate().is_err());
        let workspace_only: ResourceAdmissionConfig = serde_json::from_str(
            r#"{"required_labels":{"openshell.ai/sandbox-attachable-workspace":"${workspace}"}}"#,
        )
        .unwrap();
        assert!(workspace_only.validate().is_err());
        assert!(
            ResourceAdmissionConfig {
                enabled: false,
                ..empty
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn rejects_driver_owned_label_keys() {
        assert!(ResourceAdmissionConfig::default().validate().is_ok());
        for key in RESERVED_LABEL_KEYS {
            let policy = ResourceAdmissionConfig {
                required_labels: BTreeMap::from([
                    ("example.com/approved".into(), "true".into()),
                    (key.into(), "operator-value".into()),
                ]),
                ..Default::default()
            };
            assert_eq!(
                policy.validate(),
                Err(format!(
                    "resource admission label key is reserved for driver-owned metadata: {key}"
                ))
            );
        }
    }

    #[test]
    fn rejects_invalid_labels_and_interpolation() {
        for value in [
            "${workspace.id}",
            "prefix-${workspace}",
            "$HOME",
            "*",
            "x/y",
        ] {
            let policy = ResourceAdmissionConfig {
                required_labels: BTreeMap::from([("approved".into(), value.into())]),
                ..Default::default()
            };
            assert!(policy.validate().is_err(), "{value}");
        }
        for key in ["", "/a", "bad_domain/a", "a/b/c", "-a", "a/"] {
            assert!(!valid_label_key(key), "{key}");
        }
    }

    #[test]
    fn exact_digest_and_repository_rules_are_workspace_scoped() {
        let digest_policy = policy_with_rules(vec![rule(
            "team-a",
            "Registry.Example.COM:05000",
            "team/harness",
            Some('a'),
        )]);
        let admitted = digest_policy
            .admit_image_mounts(
                "team-a",
                &[mount(
                    "team/harness",
                    "registry.example.com:5000",
                    'a',
                    "/opt/tools/",
                )],
            )
            .unwrap();
        assert_eq!(admitted.version, 1);
        assert_eq!(admitted.workspace, "team-a");
        assert_eq!(admitted.mounts[0].target, "/opt/tools");
        assert_eq!(admitted.mounts[0].identity.repository, "team/harness");
        assert_eq!(admitted.mounts[0].approval, ImageMountApproval::ExactDigest);
        assert!(check_driver_config(false, None).is_ok());
        for (workspace, registry, repository, digest) in [
            ("team-a", "registry.example.com:5000", "team/harness", 'b'),
            ("team-b", "registry.example.com:5000", "team/harness", 'a'),
            ("team-a", "other.example.com:5000", "team/harness", 'a'),
            (
                "team-a",
                "registry.example.com:5000",
                "team/harness-extra",
                'a',
            ),
            (
                "team-a",
                "registry.example.com:5000",
                "team/harness/child",
                'a',
            ),
        ] {
            assert!(
                digest_policy
                    .admit_image_mounts(
                        workspace,
                        &[mount(repository, registry, digest, "/opt/tools")],
                    )
                    .is_err(),
                "{workspace} {registry}/{repository} {digest}"
            );
        }

        let repository_policy = policy_with_rules(vec![rule(
            "team-a",
            "registry.example.com:5000",
            "team/harness",
            None,
        )]);
        for digest in ['a', 'b'] {
            assert_eq!(
                repository_policy
                    .admit_image_mounts(
                        "team-a",
                        &[mount(
                            "team/harness",
                            "registry.example.com:5000",
                            digest,
                            "/opt/tools",
                        )],
                    )
                    .unwrap()
                    .mounts[0]
                    .approval,
                ImageMountApproval::Repository
            );
        }
    }

    #[test]
    fn overlapping_rules_choose_specific_provenance_but_repository_rule_remains_authoritative() {
        let mounts = [mount(
            "team/harness",
            "registry.example.com",
            'a',
            "/opt/tools",
        )];
        let combined = policy_with_rules(vec![
            rule("team-a", "registry.example.com", "team/harness", None),
            rule("team-a", "registry.example.com", "team/harness", Some('a')),
        ]);
        assert_eq!(
            combined
                .admit_image_mounts("team-a", &mounts)
                .unwrap()
                .mounts[0]
                .approval,
            ImageMountApproval::ExactDigest
        );
        let repository_only = policy_with_rules(vec![rule(
            "team-a",
            "registry.example.com",
            "team/harness",
            None,
        )]);
        assert_eq!(
            repository_only
                .admit_image_mounts("team-a", &mounts)
                .unwrap()
                .mounts[0]
                .approval,
            ImageMountApproval::Repository
        );
    }

    #[test]
    fn image_rules_reject_wildcards_denies_and_malformed_identities() {
        let invalid = [
            r#"{"image_mounts":[{"workspace":"*","registry":"registry.example.com","repository":"team/harness"}]}"#,
            r#"{"image_mounts":[{"workspace":"team-a","registry":"registry.example.com","repository":"team/*"}]}"#,
            r#"{"image_mounts":[{"workspace":"team-a","registry":"registry.example.com","repository":"team/harness","digest":"sha256:bad"}]}"#,
            r#"{"image_mounts":[{"workspace":"team-a","registry":"registry.example.com","repository":"team/harness","effect":"deny"}]}"#,
            r#"{"image_mounts":[{"workspace":"team-a","registry":"https://registry.example.com","repository":"team/harness"}]}"#,
        ];
        for config in invalid {
            match serde_json::from_str::<ResourceAdmissionConfig>(config) {
                Ok(parsed) => assert!(parsed.validate().is_err(), "{config}"),
                Err(_) => {} // Unknown deny/effect fields fail during strict decoding.
            }
        }
    }

    #[test]
    fn labels_do_not_approve_images_and_disabled_admission_only_skips_approval() {
        let unmatched = mount("team/harness", "registry.example.com", 'a', "/opt/tools");
        let policy = ResourceAdmissionConfig::default();
        assert!(
            policy
                .admit_image_mounts("team-a", &[unmatched.clone()])
                .is_err()
        );

        let disabled = ResourceAdmissionConfig {
            enabled: false,
            ..ResourceAdmissionConfig::default()
        };
        assert_eq!(
            disabled
                .admit_image_mounts("team-a", &[unmatched])
                .unwrap()
                .mounts[0]
                .approval,
            ImageMountApproval::AdmissionDisabled
        );
        assert!(
            crate::image_mounts::validate_image_mounts(&[
                crate::proto::datamodel::v1::ImageMount {
                    image: "registry.example.com/team/harness:latest".into(),
                    target: "/opt/tools".into(),
                }
            ])
            .is_err()
        );
        assert!(
            policy
                .admit_image_mounts("team-a", &[])
                .unwrap()
                .mounts
                .is_empty()
        );
    }

    #[test]
    fn json_gate_is_independent_of_label_opt_out() {
        let config = prost_types::Struct {
            fields: BTreeMap::from([("gpu_device_ids".into(), prost_types::Value::default())]),
        };
        for enabled in [false, true] {
            let policy = DriverAdmissionConfig {
                resource_admission: ResourceAdmissionConfig {
                    enabled,
                    ..Default::default()
                },
                ..Default::default()
            };
            assert!(check_driver_config(policy.allow_driver_config, Some(&config)).is_err());
            assert!(check_driver_config(true, Some(&config)).is_ok());
            assert!(check_driver_config(false, Some(&prost_types::Struct::default())).is_ok());
            assert!(check_driver_config(false, None).is_ok());
        }
    }

    #[test]
    fn driver_acknowledgement_must_match_effective_policy() {
        let policy = DriverAdmissionConfig::default();
        assert!(
            policy
                .verify_acknowledgement(&policy.acknowledgement())
                .is_ok()
        );
        assert!(policy.verify_acknowledgement("").is_err());
        let unsafe_policy = DriverAdmissionConfig {
            resource_admission: ResourceAdmissionConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            policy
                .verify_acknowledgement(&unsafe_policy.acknowledgement())
                .is_err()
        );
        assert!(unsafe_policy.verify_acknowledgement("").is_ok());

        let image_policy = DriverAdmissionConfig {
            resource_admission: policy_with_rules(vec![rule(
                "team-a",
                "registry.example.com",
                "team/harness",
                None,
            )]),
            ..DriverAdmissionConfig::default()
        };
        assert!(image_policy.acknowledgement().starts_with("v2:"));
        assert!(
            image_policy
                .verify_acknowledgement(&image_policy.acknowledgement())
                .is_ok()
        );
        let old_driver_policy = serde_json::to_string(&DriverAdmissionConfig::default()).unwrap();
        assert!(
            image_policy
                .verify_acknowledgement(&format!("v1:{old_driver_policy}"))
                .is_err()
        );
        let disabled_with_rules = DriverAdmissionConfig {
            resource_admission: ResourceAdmissionConfig {
                enabled: false,
                image_mounts: image_policy.resource_admission.image_mounts.clone(),
                ..ResourceAdmissionConfig::default()
            },
            ..DriverAdmissionConfig::default()
        };
        assert!(disabled_with_rules.verify_acknowledgement("").is_err());
        assert!(
            DriverAdmissionConfig::default()
                .acknowledgement()
                .starts_with("v1:")
        );
        assert!(
            !DriverAdmissionConfig::default()
                .acknowledgement()
                .contains("image_mounts")
        );
    }
}
