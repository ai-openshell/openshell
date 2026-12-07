// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Image configuration and workload identity from the CRI image service.

use std::collections::HashMap;

use openshell_core::proto::compute::v1::DriverSandbox;
use openshell_isolation_interface::contract::ResolvedWorkloadIdentity;
use tonic::Status;

use crate::cri;

/// The symbolic selector for `OpenShell`'s default sandbox identity.
const DEFAULT_ACCOUNT: &str = "sandbox";

/// The parts of a pinned image's OCI configuration the driver uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageMetadata {
    pub id: String,
    pub user: String,
    pub working_dir: String,
    pub volumes: Vec<String>,
}

impl ImageMetadata {
    /// Read the OCI configuration from verbose `ImageStatus` information.
    /// containerd and CRI-O both report it as `imageSpec` under `info`.
    pub fn from_status(image: &cri::Image, info: &HashMap<String, String>) -> Result<Self, Status> {
        if image.id.is_empty() {
            return Err(Status::failed_precondition(
                "the CRI runtime did not return an immutable image ID",
            ));
        }
        let spec: serde_json::Value = info
            .get("info")
            .and_then(|info| serde_json::from_str::<serde_json::Value>(info).ok())
            .and_then(|info| info.get("imageSpec").cloned())
            .ok_or_else(|| {
                Status::failed_precondition(format!(
                    "the CRI runtime did not report the configuration of image {}",
                    image.id
                ))
            })?;
        let config = spec.get("config");
        let text = |key: &str| {
            config
                .and_then(|config| config.get(key))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let mut volumes: Vec<String> = config
            .and_then(|config| config.get("Volumes"))
            .and_then(serde_json::Value::as_object)
            .map(|volumes| volumes.keys().cloned().collect())
            .unwrap_or_default();
        volumes.sort();
        Ok(Self {
            id: image.id.clone(),
            user: text("User"),
            working_dir: text("WorkingDir"),
            volumes,
        })
    }
}

/// Resolve the workload identity without reading the image's account
/// databases, which CRI does not expose. Selectors must be numeric or the
/// symbolic `sandbox`, which names `OpenShell`'s default identity, as does an
/// image and policy that name no user.
pub fn resolve_identity(
    sandbox: &DriverSandbox,
    image: &ImageMetadata,
) -> Result<ResolvedWorkloadIdentity, Status> {
    let request = sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.workload_identity.as_ref());
    let requested_user = request.map_or("", |request| request.user.trim());
    let requested_group = request.map_or("", |request| request.group.trim());
    let (image_user, image_group) = image.user.split_once(':').unwrap_or((&image.user, ""));
    let user = if requested_user.is_empty() {
        image_user.trim()
    } else {
        requested_user
    };
    if user.is_empty() {
        return ResolvedWorkloadIdentity::new(
            openshell_core::sandbox_env::DEFAULT_SANDBOX_UID,
            openshell_core::sandbox_env::DEFAULT_SANDBOX_GID,
            Vec::new(),
            "default".to_string(),
            image.id.clone(),
        )
        .map_err(|error| Status::failed_precondition(error.to_string()));
    }
    let group = if !requested_group.is_empty() {
        requested_group
    } else if user == DEFAULT_ACCOUNT {
        DEFAULT_ACCOUNT
    } else {
        image_group.trim()
    };
    let uid = if user == DEFAULT_ACCOUNT {
        openshell_core::sandbox_env::DEFAULT_SANDBOX_UID
    } else {
        user.parse::<u32>().map_err(|_| {
            Status::failed_precondition(format!(
                "workload user '{user}' is a name; the CRI compute driver accepts a numeric UID or '{DEFAULT_ACCOUNT}', so set process.run_as_user or use an image whose USER is numeric"
            ))
        })?
    };
    let gid = match group {
        "" => {
            return Err(Status::failed_precondition(format!(
                "numeric workload UID {uid} has no group; configure process.run_as_group or use an image whose USER is UID:GID"
            )));
        }
        DEFAULT_ACCOUNT => openshell_core::sandbox_env::DEFAULT_SANDBOX_GID,
        group => group.parse::<u32>().map_err(|_| {
            Status::failed_precondition(format!(
                "workload group '{group}' is a name; the CRI compute driver accepts a numeric GID or '{DEFAULT_ACCOUNT}'"
            ))
        })?,
    };
    let source = if requested_user.is_empty() && requested_group.is_empty() {
        "image"
    } else {
        "policy"
    };
    ResolvedWorkloadIdentity::new(uid, gid, Vec::new(), source.to_string(), image.id.clone())
        .map_err(|error| Status::failed_precondition(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::compute::v1::{DriverSandboxSpec, WorkloadIdentityRequest};

    fn image(user: &str) -> ImageMetadata {
        ImageMetadata {
            id: "sha256:image".to_string(),
            user: user.to_string(),
            working_dir: String::new(),
            volumes: Vec::new(),
        }
    }

    fn sandbox(user: &str, group: &str) -> DriverSandbox {
        DriverSandbox {
            spec: Some(DriverSandboxSpec {
                workload_identity: Some(WorkloadIdentityRequest {
                    user: user.to_string(),
                    group: group.to_string(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn verbose_image_status_supplies_user_workdir_and_volumes() {
        let info = HashMap::from([(
            "info".to_string(),
            r#"{"imageSpec":{"config":{"User":"1234:1235","WorkingDir":"/app","Volumes":{"/data":{},"/cache":{}}}}}"#.to_string(),
        )]);
        let metadata = ImageMetadata::from_status(
            &cri::Image {
                id: "sha256:abc".to_string(),
                ..Default::default()
            },
            &info,
        )
        .unwrap();
        assert_eq!(metadata.user, "1234:1235");
        assert_eq!(metadata.working_dir, "/app");
        assert_eq!(metadata.volumes, ["/cache", "/data"]);
        assert!(
            ImageMetadata::from_status(
                &cri::Image {
                    id: "sha256:abc".to_string(),
                    ..Default::default()
                },
                &HashMap::new()
            )
            .is_err()
        );
    }

    #[test]
    fn identity_prefers_policy_then_image_then_default() {
        let identity = resolve_identity(&sandbox("", ""), &image("")).unwrap();
        assert_eq!((identity.uid, identity.gid), (1000, 1000));
        let identity = resolve_identity(&sandbox("", ""), &image("1234:1235")).unwrap();
        assert_eq!((identity.uid, identity.gid), (1234, 1235));
        let identity = resolve_identity(&sandbox("2000", "2001"), &image("1234:1235")).unwrap();
        assert_eq!((identity.uid, identity.gid), (2000, 2001));
        let identity = resolve_identity(&sandbox("2000", ""), &image("1234:1235")).unwrap();
        assert_eq!((identity.uid, identity.gid), (2000, 1235));
        let identity = resolve_identity(&sandbox("sandbox", ""), &image("1234:1235")).unwrap();
        assert_eq!((identity.uid, identity.gid), (1000, 1000));
        let identity = resolve_identity(&sandbox("", ""), &image("sandbox")).unwrap();
        assert_eq!((identity.uid, identity.gid), (1000, 1000));
        let identity = resolve_identity(&sandbox("2000", "sandbox"), &image("")).unwrap();
        assert_eq!((identity.uid, identity.gid), (2000, 1000));
    }

    #[test]
    fn names_root_and_missing_groups_are_rejected() {
        for (user, group, image_user) in [
            ("", "", "agent"),
            ("agent", "100", ""),
            ("1234", "staff", ""),
            ("", "", "1234"),
            ("0", "0", ""),
            ("1234", "0", ""),
        ] {
            assert_eq!(
                resolve_identity(&sandbox(user, group), &image(image_user))
                    .unwrap_err()
                    .code(),
                tonic::Code::FailedPrecondition,
                "{user}:{group} image {image_user}"
            );
        }
    }
}
