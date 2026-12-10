// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The workload image disk for `KubeVirt` sandboxes.
//!
//! A `KubeVirt` sandbox boots two kinds of disk:
//!
//! - the **boot** containerDisk, chosen by the operator (`kubevirt.guest_image`):
//!   kernel, initramfs, the guest init and the static `openshell-sandbox`
//!   boundary. Read-only, digest-pinned.
//! - the **workload** disk built here from the sandbox's own OCI image
//!   (`template.image`): a read-only ext4 filesystem the guest init uses as the
//!   overlay's lower layer, so the workload's root filesystem is exactly the
//!   image the user asked for — while the binaries that enforce the boundary
//!   still come from the operator's boot image.
//!
//! The disk is built by a prep Job rather than by attaching anything the user
//! supplied: the driver renders the filesystem metadata itself (`mke2fs -d`),
//! so a workload image can never present a prepared filesystem the guest would
//! mount as if the operator had made it. One PVC caches one reference; the
//! cache is shared by every sandbox that asks for the same reference, and is
//! never owner-referenced to a sandbox (deleting a sandbox must not break
//! another sandbox's boot disk).
//!
//! ## Why the ext4 is a file on a filesystem PVC, not a raw block PVC
//!
//! The obvious shape — `mkfs.ext4` straight onto a `volumeMode: Block` PVC
//! that `KubeVirt` then attaches as a raw device — does not work on the clusters
//! this lane runs on: the `local-path` provisioner behind k3d (and therefore
//! every disposable local cluster) rejects block claims outright
//! (`rancher.io/local-path does not support block volume provisioning`). The
//! same provisioner accepts a clone `dataSource` but provisions an empty
//! volume, so cloning a prepared disk per sandbox is not an option either.
//!
//! So the prepared filesystem is a *file* (`rootfs.ext4`) on an ordinary
//! filesystem PVC, shared read-only into the guest as a virtio-fs filesystem
//! (the same mechanism the workspace PVC already uses) and loop-mounted
//! read-only there as the overlay's lower layer. The security property is
//! unchanged — the guest mounts a filesystem this driver built, never content
//! the workload supplied — and it works on any storage class that can serve a
//! filesystem PVC.
//!
//! ## State machine
//!
//! 1. no PVC → create the block PVC and the prep Job (`Preparing`).
//! 2. PVC without the prepared annotation → ensure the Job exists; while it
//!    runs the sandbox reports an `ImagePreparing` condition (`Preparing`).
//! 3. Job `Complete` → the driver stamps the prepared annotation on the PVC
//!    (`Prepared`). The VM is released to boot.
//! 4. Job `Failed` → terminal (`Failed`), surfaced as `Ready=False` with the
//!    non-transient `ImagePrepFailed` reason.
//!
//! The cache is keyed by the requested reference, not by the resolved digest:
//! the digest only exists once something pulls the image, and the puller *is*
//! the prep Job. A digest reference (`repo@sha256:…`) is therefore a stable,
//! fully content-addressed key; a tag reference caches the digest that tag
//! resolved to when the Job ran. Pass a digest when the image must be
//! immutable.

use std::collections::BTreeMap;

use k8s_openapi::api::batch::v1::{Job, JobSpec};
use k8s_openapi::api::core::v1::{
    Container, EmptyDirVolumeSource, EnvVar, PersistentVolumeClaim, PersistentVolumeClaimSpec,
    PersistentVolumeClaimVolumeSource, PodSpec, PodTemplateSpec, SecurityContext, Volume,
    VolumeMount, VolumeResourceRequirements,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, ListParams, PostParams};
use openshell_core::driver_utils::{LABEL_MANAGED_BY, LABEL_MANAGED_BY_VALUE};
use openshell_core::proto::compute::v1::DriverSandbox as Sandbox;
use tracing::{info, warn};

use crate::KubernetesDriverError;
use crate::config::{KubeVirtConfig, KubernetesComputeConfig};
use crate::driver::openshell_sandbox_label_selector;

/// `openshell.ai/component` value marking the shared image-cache objects
/// (the block PVC and the prep Job). Nothing else in the driver selects on it;
/// it exists so an operator can find and prune the cache.
pub const IMAGE_CACHE_COMPONENT: &str = "kubevirt-image-cache";
/// Job/PVC label carrying the cache key (a hex digest of the reference).
pub const IMAGE_CACHE_KEY_LABEL: &str = "openshell.ai/kubevirt-image-key";
/// PVC annotation recording the reference whose filesystem the disk holds.
pub const IMAGE_REFERENCE_ANNOTATION: &str = "openshell.ai/kubevirt-image-reference";
/// PVC annotation stamped by the driver once the prep Job succeeded. Its
/// presence — not the Job's — is the cache hit: the Job is short-lived (its
/// `ttlSecondsAfterFinished` removes it), the PVC is the cache.
pub const IMAGE_PREPARED_ANNOTATION: &str = "openshell.ai/kubevirt-image-prepared-at";
/// VM annotation recording which workload image disk the VM attaches.
/// Written at create, read by start and by the prep reconciler.
pub const IMAGE_DISK_ANNOTATION: &str = "openshell.ai/kubevirt-workload-image-disk";
/// VM annotation carrying the workload image reference the disk was built for.
pub const IMAGE_REFERENCE_VM_ANNOTATION: &str = "openshell.ai/kubevirt-workload-image";
/// VM annotation carrying the prep state while the driver waits for the Job:
/// [`IMAGE_PREP_STATE_PREPARING`] or [`IMAGE_PREP_STATE_FAILED`] prefixed with
/// a message. Absent means the VM was released to boot already.
pub const IMAGE_PREP_STATE_ANNOTATION: &str = "openshell.ai/kubevirt-image-prep-state";
pub const IMAGE_PREP_STATE_PREPARING: &str = "preparing";
pub const IMAGE_PREP_STATE_FAILED: &str = "failed";

/// Directory the prep Job mounts the cache PVC at. The Job writes
/// [`IMAGE_DISK_FILE_NAME`] there; the guest reaches the same file through a
/// read-only virtio-fs share of the PVC.
pub const IMAGE_PREP_CACHE_DIR: &str = "/cache";
/// The prepared ext4 filesystem inside the cache PVC.
pub const IMAGE_DISK_FILE_NAME: &str = "rootfs.ext4";
/// Scratch directory the prep container unpacks the image into. An
/// `emptyDir` sized by [`IMAGE_PREP_SCRATCH_SIZE`] holds the OCI layout and
/// the unpacked rootfs (the compressed image *and* its expansion).
pub const IMAGE_PREP_SCRATCH_SIZE: &str = "16Gi";

/// The workload image one sandbox asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadImage {
    /// The distribution reference exactly as requested.
    pub reference: String,
    /// Stable, DNS-safe cache key derived from the reference.
    pub key: String,
}

impl WorkloadImage {
    /// The block PVC holding this reference's prepared ext4 filesystem.
    #[must_use]
    pub fn pvc_name(&self) -> String {
        image_pvc_name(&self.key)
    }

    /// The prep Job that builds that PVC.
    #[must_use]
    pub fn prep_job_name(&self) -> String {
        image_prep_job_name(&self.key)
    }
}

/// What the driver knows about one workload image's disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImagePrepState {
    /// The disk is built: the VM may boot.
    Prepared,
    /// The prep Job is pending or running: the sandbox reports a transient
    /// `ImagePreparing` condition and the driver retries on its next tick.
    Preparing,
    /// The prep Job failed: the sandbox is terminal with this message.
    Failed(String),
}

/// Resolve the workload image for one sandbox: the request's
/// `template.image`, else the operator's `kubevirt.default_workload_image`.
///
/// In `KubeVirt` mode the guest userland *is* this image, so a sandbox with no
/// image has no root filesystem to boot: that is a request error, not a
/// fallback to the boot image.
pub fn workload_image(
    kubevirt: &KubeVirtConfig,
    sandbox: &Sandbox,
) -> Result<WorkloadImage, KubernetesDriverError> {
    let requested = sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.template.as_ref())
        .map(|template| template.image.trim().to_string())
        .unwrap_or_default();
    let reference = if requested.is_empty() {
        kubevirt.default_workload_image.trim().to_string()
    } else {
        requested
    };
    if reference.is_empty() {
        return Err(KubernetesDriverError::InvalidArgument(
            "the kubevirt runtime boots the sandbox's own image as the guest root filesystem; \
             the request did not name one (pass --from <image>, set template.image, or configure \
             default_workload_image on the kubevirt runtime profile)"
                .to_string(),
        ));
    }
    crate::driver::image_update::validate_workload_image(&reference)?;
    Ok(WorkloadImage {
        key: image_cache_key(&reference)?,
        reference,
    })
}

/// The workload image a `VirtualMachine` recorded at create.
///
/// Start and the prep reconciler read the reference the VM was actually
/// created with (not the current config), so a later config edit cannot make
/// a running sandbox's start look for a different disk than the one the VM
/// attaches.
pub fn recorded_workload_image(
    vm: &kube::core::DynamicObject,
) -> Result<WorkloadImage, KubernetesDriverError> {
    let reference = vm
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(IMAGE_REFERENCE_VM_ANNOTATION))
        .map(|reference| reference.trim().to_string())
        .filter(|reference| !reference.is_empty())
        .ok_or_else(|| {
            KubernetesDriverError::Precondition(format!(
                "VirtualMachine is missing its recorded workload image ({IMAGE_REFERENCE_VM_ANNOTATION}); \
                 the sandbox's root filesystem disk cannot be located"
            ))
        })?;
    Ok(WorkloadImage {
        key: image_cache_key(&reference)?,
        reference,
    })
}

/// Cache key for a reference: the first 12 hex digits of its SHA-256. Stable
/// across driver restarts and readable in `kubectl get pvc` output.
pub fn image_cache_key(reference: &str) -> Result<String, KubernetesDriverError> {
    // The key names a shared cache object, so two references that hashed to
    // the same key would serve one workload image's filesystem to the other.
    // A backend hashing failure is therefore reported, never papered over.
    let digest = openshell_crypto::sha256(reference.as_bytes()).map_err(|error| {
        KubernetesDriverError::Message(format!("hash the workload image reference: {error}"))
    })?;
    Ok(digest.iter().take(6).fold(String::new(), |mut key, byte| {
        use std::fmt::Write as _;
        let _ = write!(key, "{byte:02x}");
        key
    }))
}

#[must_use]
pub fn image_pvc_name(key: &str) -> String {
    format!("os-image-{key}")
}

#[must_use]
pub fn image_prep_job_name(key: &str) -> String {
    format!("os-image-prep-{key}")
}

fn cache_labels(key: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            LABEL_MANAGED_BY.to_string(),
            LABEL_MANAGED_BY_VALUE.to_string(),
        ),
        (
            "openshell.ai/component".to_string(),
            IMAGE_CACHE_COMPONENT.to_string(),
        ),
        (IMAGE_CACHE_KEY_LABEL.to_string(), key.to_string()),
    ])
}

/// Render the PVC one workload image's prepared ext4 filesystem lives on.
///
/// An ordinary filesystem claim (see the module docs for why not a block
/// claim). `ReadWriteOnce` is enough: the prep Job writes it once, and every
/// sandbox that reuses the disk attaches it read-only through a virtio-fs
/// share — one node per claim, which is exactly what `ReadWriteOnce` gives.
#[must_use]
pub fn render_image_disk_pvc(
    namespace: &str,
    image: &WorkloadImage,
    config: &KubernetesComputeConfig,
    kubevirt: &KubeVirtConfig,
) -> PersistentVolumeClaim {
    let storage_class = (!config.workspace_storage_class.is_empty())
        .then(|| config.workspace_storage_class.clone());
    PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: Some(image.pvc_name()),
            namespace: Some(namespace.to_string()),
            labels: Some(cache_labels(&image.key)),
            annotations: Some(BTreeMap::from([(
                IMAGE_REFERENCE_ANNOTATION.to_string(),
                image.reference.clone(),
            )])),
            ..Default::default()
        },
        spec: Some(PersistentVolumeClaimSpec {
            access_modes: Some(vec!["ReadWriteOnce".to_string()]),
            resources: Some(VolumeResourceRequirements {
                requests: Some(BTreeMap::from([(
                    "storage".to_string(),
                    Quantity(kubevirt.image_cache_size.clone()),
                )])),
                ..Default::default()
            }),
            storage_class_name: storage_class,
            ..Default::default()
        }),
        status: None,
    }
}

/// Render the prep Job that builds the workload image's ext4 filesystem on
/// [`render_image_disk_pvc`]'s claim.
///
/// The Job is trusted operator code (`kubevirt.image_prep_image`) reading
/// untrusted input (the image), so it runs with the narrowest surface that
/// still works: no `ServiceAccount` token, no host path, no privilege
/// escalation, a read-only root filesystem, and exactly three writable
/// mounts (its own cache PVC, and two scratch `emptyDir`s). It needs root
/// *inside* the container for one job the pull cannot avoid: `mke2fs -d`
/// restores the image's file ownership onto the new filesystem, which only
/// root can do.
#[must_use]
pub fn render_image_prep_job(
    namespace: &str,
    image: &WorkloadImage,
    config: &KubernetesComputeConfig,
    kubevirt: &KubeVirtConfig,
) -> Job {
    let pull_secrets = &config.image_pull_secrets;
    let mut volumes = vec![
        Volume {
            name: "cache".to_string(),
            persistent_volume_claim: Some(PersistentVolumeClaimVolumeSource {
                claim_name: image.pvc_name(),
                read_only: Some(false),
            }),
            ..Default::default()
        },
        Volume {
            name: "scratch".to_string(),
            empty_dir: Some(EmptyDirVolumeSource {
                size_limit: Some(Quantity(IMAGE_PREP_SCRATCH_SIZE.to_string())),
                ..Default::default()
            }),
            ..Default::default()
        },
        Volume {
            name: "tmp".to_string(),
            empty_dir: Some(EmptyDirVolumeSource::default()),
            ..Default::default()
        },
    ];
    let mut volume_mounts = vec![
        VolumeMount {
            name: "cache".to_string(),
            mount_path: IMAGE_PREP_CACHE_DIR.to_string(),
            ..Default::default()
        },
        VolumeMount {
            name: "scratch".to_string(),
            mount_path: "/scratch".to_string(),
            ..Default::default()
        },
        VolumeMount {
            name: "tmp".to_string(),
            mount_path: "/tmp".to_string(),
            ..Default::default()
        },
    ];
    let mut env = vec![
        EnvVar {
            name: "OPENSHELL_IMAGE_REFERENCE".to_string(),
            value: Some(image.reference.clone()),
            ..Default::default()
        },
        EnvVar {
            name: "OPENSHELL_IMAGE_CACHE_DIR".to_string(),
            value: Some(IMAGE_PREP_CACHE_DIR.to_string()),
            ..Default::default()
        },
        EnvVar {
            name: "OPENSHELL_IMAGE_DISK_PATH".to_string(),
            value: Some(format!("{IMAGE_PREP_CACHE_DIR}/{IMAGE_DISK_FILE_NAME}")),
            ..Default::default()
        },
    ];
    // The pull secrets are mounted as the dockerconfigjson files `skopeo`
    // takes with `--authfile`; the entrypoint merges them into one auth file,
    // so a private workload image is pulled with exactly the credentials the
    // operator configured for sandbox workloads.
    let pull_secret_dir = "/var/run/openshell/pull-secrets";
    for (index, secret) in pull_secrets.iter().enumerate() {
        let volume_name = format!("pull-secret-{index}");
        volumes.push(Volume {
            name: volume_name.clone(),
            secret: Some(k8s_openapi::api::core::v1::SecretVolumeSource {
                secret_name: Some(secret.clone()),
                items: Some(vec![k8s_openapi::api::core::v1::KeyToPath {
                    key: ".dockerconfigjson".to_string(),
                    path: "dockerconfigjson".to_string(),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        });
        volume_mounts.push(VolumeMount {
            name: volume_name,
            mount_path: format!("{pull_secret_dir}/{index}"),
            read_only: Some(true),
            ..Default::default()
        });
    }
    env.push(EnvVar {
        name: "OPENSHELL_IMAGE_PULL_SECRET_DIR".to_string(),
        value: Some(pull_secret_dir.to_string()),
        ..Default::default()
    });

    let container = Container {
        name: "prepare".to_string(),
        image: Some(kubevirt.image_prep_image.clone()),
        image_pull_policy: (!kubevirt.image_prep_image_pull_policy.is_empty())
            .then(|| kubevirt.image_prep_image_pull_policy.clone()),
        env: Some(env),
        command: Some(vec![
            "/usr/local/bin/openshell-kubevirt-image-prep".to_string(),
        ]),
        volume_mounts: Some(volume_mounts),
        security_context: Some(SecurityContext {
            read_only_root_filesystem: Some(true),
            allow_privilege_escalation: Some(false),
            ..Default::default()
        }),
        ..Default::default()
    };

    Job {
        metadata: ObjectMeta {
            name: Some(image.prep_job_name()),
            namespace: Some(namespace.to_string()),
            labels: Some(cache_labels(&image.key)),
            annotations: Some(BTreeMap::from([(
                IMAGE_REFERENCE_ANNOTATION.to_string(),
                image.reference.clone(),
            )])),
            ..Default::default()
        },
        spec: Some(JobSpec {
            backoff_limit: Some(1),
            // A large image over a slow link is minutes, not seconds; the
            // deadline is what bounds a wedged prep instead of a driver-side
            // create timeout.
            active_deadline_seconds: Some(1800),
            // The PVC is the cache; the Job is scaffolding. Keep it briefly
            // for `kubectl describe` after a failure, then let it go.
            ttl_seconds_after_finished: Some(900),
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(cache_labels(&image.key)),
                    ..Default::default()
                }),
                spec: Some(PodSpec {
                    restart_policy: Some("Never".to_string()),
                    automount_service_account_token: Some(false),
                    enable_service_links: Some(false),
                    security_context: Some(k8s_openapi::api::core::v1::PodSecurityContext {
                        run_as_non_root: Some(false),
                        run_as_user: Some(0),
                        seccomp_profile: Some(k8s_openapi::api::core::v1::SeccompProfile {
                            type_: "RuntimeDefault".to_string(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    containers: vec![container],
                    volumes: Some(volumes),
                    ..Default::default()
                }),
            },
            ..Default::default()
        }),
        status: None,
    }
}

/// Where one workload image's disk stands, read from the cluster.
///
/// Every branch creates nothing: the caller decides whether to create. The
/// pair of objects is checked together because a PVC without a prepared
/// annotation and without a Job (a gateway crash between the two creates, or
/// an operator's `kubectl delete job`) must resume, not wedge.
pub struct ImageDiskStatus {
    /// Whether the claim exists (the prep Job's output device).
    pub pvc_exists: bool,
    /// Whether the claim carries the driver's prepared stamp: the cache hit.
    pub prepared: bool,
    /// Whether the prep Job exists.
    pub job_exists: bool,
    /// The Job's terminal outcome, when it has one.
    pub job_outcome: Option<ImagePrepOutcome>,
}

impl ImageDiskStatus {
    /// Whether the prep Job finished successfully. Checked independently of
    /// the stamp: a driver crash between the Job finishing and the stamp must
    /// not wedge a create forever.
    #[must_use]
    pub fn job_complete(&self) -> bool {
        matches!(self.job_outcome, Some(ImagePrepOutcome::Complete))
    }

    /// The Job's failure message, when it failed.
    #[must_use]
    pub fn job_failure(&self) -> Option<&str> {
        match self.job_outcome.as_ref() {
            Some(ImagePrepOutcome::Failed(message)) => Some(message.as_str()),
            _ => None,
        }
    }

    /// Where one workload image's disk stands, as the sandbox state machine
    /// reports it.
    #[must_use]
    pub fn state(&self) -> ImagePrepState {
        if self.prepared {
            ImagePrepState::Prepared
        } else if let Some(failure) = self.job_failure() {
            ImagePrepState::Failed(failure.to_string())
        } else {
            ImagePrepState::Preparing
        }
    }
}

/// Read the cache state for one workload image.
pub(super) async fn image_disk_status(
    client: &kube::Client,
    namespace: &str,
    image: &WorkloadImage,
) -> Result<ImageDiskStatus, KubernetesDriverError> {
    let pvc_api: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), namespace);
    let pvc = tokio::time::timeout(
        crate::driver::KUBE_API_TIMEOUT,
        pvc_api.get_opt(&image.pvc_name()),
    )
    .await
    .map_err(|_| {
        KubernetesDriverError::Message(format!(
            "timed out reading image disk PVC {}",
            image.pvc_name()
        ))
    })?
    .map_err(KubernetesDriverError::from_kube)?;
    let prepared = pvc
        .as_ref()
        .and_then(|pvc| pvc.metadata.annotations.as_ref())
        .is_some_and(|annotations| annotations.contains_key(IMAGE_PREPARED_ANNOTATION));
    let job_api: Api<Job> = Api::namespaced(client.clone(), namespace);
    let job = tokio::time::timeout(
        crate::driver::KUBE_API_TIMEOUT,
        job_api.get_opt(&image.prep_job_name()),
    )
    .await
    .map_err(|_| {
        KubernetesDriverError::Message(format!(
            "timed out reading image prep Job {}",
            image.prep_job_name()
        ))
    })?
    .map_err(KubernetesDriverError::from_kube)?;
    Ok(ImageDiskStatus {
        pvc_exists: pvc.is_some(),
        prepared,
        job_exists: job.is_some(),
        job_outcome: job.as_ref().and_then(image_prep_job_outcome),
    })
}

impl crate::KubernetesComputeDriver {
    /// Create the cache PVC and/or the prep Job that are missing, stamp the
    /// PVC once the Job has succeeded, and report where the disk stands.
    /// Idempotent: a second call for the same reference observes (or reuses)
    /// the same objects.
    pub(super) async fn ensure_kubevirt_image_disk(
        &self,
        namespace: &str,
        image: &WorkloadImage,
        kubevirt: &KubeVirtConfig,
    ) -> Result<ImagePrepState, KubernetesDriverError> {
        let status = image_disk_status(&self.client, namespace, image).await?;
        if status.prepared {
            return Ok(ImagePrepState::Prepared);
        }
        if let Some(failure) = status.job_failure() {
            return Ok(ImagePrepState::Failed(failure.to_string()));
        }
        if status.job_complete() {
            mark_image_disk_prepared(&self.client, namespace, image).await?;
            return Ok(ImagePrepState::Prepared);
        }
        if !status.pvc_exists {
            let pvc_api: Api<PersistentVolumeClaim> =
                Api::namespaced(self.client.clone(), namespace);
            let pvc = render_image_disk_pvc(namespace, image, &self.config, kubevirt);
            match tokio::time::timeout(
                crate::driver::KUBE_API_TIMEOUT,
                pvc_api.create(&PostParams::default(), &pvc),
            )
            .await
            {
                Ok(Ok(_)) => {}
                // A concurrent sandbox prepared the same reference first:
                // the object is shared, so an existing one is success.
                Ok(Err(kube::Error::Api(err))) if err.code == 409 => {}
                Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                Err(_) => {
                    return Err(KubernetesDriverError::Message(format!(
                        "timed out creating image disk PVC {}",
                        image.pvc_name()
                    )));
                }
            }
        }
        if !status.job_exists {
            let job_api: Api<Job> = Api::namespaced(self.client.clone(), namespace);
            let job = render_image_prep_job(namespace, image, &self.config, kubevirt);
            match tokio::time::timeout(
                crate::driver::KUBE_API_TIMEOUT,
                job_api.create(&PostParams::default(), &job),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(kube::Error::Api(err))) if err.code == 409 => {}
                Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                Err(_) => {
                    return Err(KubernetesDriverError::Message(format!(
                        "timed out creating image prep Job {}",
                        image.prep_job_name()
                    )));
                }
            }
        }
        Ok(ImagePrepState::Preparing)
    }
}

/// Advance every `KubeVirt` sandbox whose workload image disk is still
/// being prepared.
///
///
/// The create leaves such a VM `Halted` (there is no root filesystem to
/// mount yet) with the `preparing` state on the VM. This tick:
///
/// - releases the VM (`runStrategy: Once`) once the disk is prepared, so
///   the guest boots exactly as a cache-hit create would;
/// - records the terminal failure when the prep Job failed, which the
///   status mapper turns into `Error` — a wedge must be visible, not
///   silent;
/// - keeps the create's in-flight window alive while the Job is still
///   running, so a slow image pull is never mistaken for a create timeout
///   (the Job's own `activeDeadlineSeconds` is the real bound).
pub(super) async fn reconcile_kubevirt_image_prep(client: &kube::Client, namespace: &str) {
    let vm_api = crate::kubevirt::virtual_machine_api(client, namespace);
    let selector = openshell_sandbox_label_selector();
    let Ok(list) = vm_api.list(&ListParams::default().labels(&selector)).await else {
        return;
    };
    for vm in list.items {
        if vm.metadata.deletion_timestamp.is_some() {
            continue;
        }
        let Some(kube_name) = vm.metadata.name.clone() else {
            continue;
        };
        let state = vm
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(IMAGE_PREP_STATE_ANNOTATION))
            .cloned();
        if state.as_deref() != Some(IMAGE_PREP_STATE_PREPARING) {
            continue;
        }
        let Ok(image) = recorded_workload_image(&vm) else {
            continue;
        };
        let disk = match image_disk_status(client, namespace, &image).await {
            Ok(disk) => disk,
            Err(error) => {
                warn!(
                    sandbox = %kube_name,
                    %error,
                    "could not read the workload image disk while releasing a VirtualMachine"
                );
                continue;
            }
        };
        let vm_uid = vm.metadata.uid.clone().unwrap_or_default();
        let release = || {
            serde_json::json!({
                "metadata": {"annotations": {
                    IMAGE_PREP_STATE_ANNOTATION: null,
                    crate::kubevirt::KUBEVIRT_CREATE_IN_FLIGHT_ANNOTATION: null,
                }},
                "spec": {"runStrategy": "Once"}
            })
        };
        // `job_complete` is authoritative for a first prep (the PVC stamp
        // is the driver's, written after the Job finishes); `prepared` is
        // the cache hit for every later sandbox that reuses the disk.
        if disk.prepared || disk.job_complete() {
            if disk.job_complete()
                && !disk.prepared
                && let Err(error) = mark_image_disk_prepared(client, namespace, &image).await
            {
                warn!(sandbox = %kube_name, %error, "could not mark the image disk prepared");
                continue;
            }
            // The release is pinned to the VM UID captured above, so a VM
            // replaced under the same name is never booted here.
            match crate::driver::kubevirt_vm::patch_kubevirt_vm_pinned_to_checked_uid(
                &vm_api,
                &kube_name,
                &vm_uid,
                |_| release(),
            )
            .await
            {
                Ok(_) => info!(
                    sandbox = %kube_name,
                    image = %image.reference,
                    "workload image disk prepared; released the VirtualMachine to boot"
                ),
                Err(error) => {
                    warn!(sandbox = %kube_name, %error, "could not release the VirtualMachine");
                }
            }
            continue;
        }
        if let ImagePrepState::Failed(failure) = disk.state() {
            let patch = serde_json::json!({
                "metadata": {"annotations": {
                    IMAGE_PREP_STATE_ANNOTATION: format!("{IMAGE_PREP_STATE_FAILED}: {failure}"),
                }}
            });
            match crate::driver::kubevirt_vm::patch_kubevirt_vm_pinned_to_checked_uid(
                &vm_api,
                &kube_name,
                &vm_uid,
                |_| patch.clone(),
            )
            .await
            {
                Ok(_) => warn!(
                    sandbox = %kube_name,
                    image = %image.reference,
                    %failure,
                    "workload image prep failed; the sandbox is terminal"
                ),
                Err(error) => warn!(
                    sandbox = %kube_name,
                    %error,
                    "could not record the workload image prep failure"
                ),
            }
            continue;
        }
        // Still preparing: keep the create's in-flight window alive, so a
        // slow pull is never mistaken for a dead create. The Job's own
        // `activeDeadlineSeconds` is the real bound.
        let refreshed = serde_json::json!({
            "metadata": {"annotations": {
                crate::kubevirt::KUBEVIRT_CREATE_IN_FLIGHT_ANNOTATION:
                    openshell_core::time::now_ms().to_string(),
            }}
        });
        let _ = crate::driver::kubevirt_vm::patch_kubevirt_vm_pinned_to_checked_uid(
            &vm_api,
            &kube_name,
            &vm_uid,
            |_| refreshed.clone(),
        )
        .await;
    }
}

/// Stamp the PVC as prepared once its prep Job succeeded. The annotation
/// is the cache hit for every later sandbox that asks for the same
/// reference, so it is written only after the Job reported success.
pub(super) async fn mark_image_disk_prepared(
    client: &kube::Client,
    namespace: &str,
    image: &WorkloadImage,
) -> Result<(), KubernetesDriverError> {
    let pvc_api: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), namespace);
    let patch = serde_json::json!({
        "metadata": {"annotations": {
            IMAGE_PREPARED_ANNOTATION: openshell_core::time::now_ms().to_string(),
        }}
    });
    tokio::time::timeout(
        crate::driver::KUBE_API_TIMEOUT,
        pvc_api.patch(
            &image.pvc_name(),
            &kube::api::PatchParams::default(),
            &kube::api::Patch::Merge(&patch),
        ),
    )
    .await
    .map_err(|_| {
        KubernetesDriverError::Message(format!(
            "timed out marking image disk PVC {} prepared",
            image.pvc_name()
        ))
    })?
    .map_err(KubernetesDriverError::from_kube)?;
    Ok(())
}

/// The prep Job's terminal outcome, from its status conditions or (on API
/// servers that report counts only) its pod counters. `None` means the Job is
/// still running (or has not started): the caller keeps waiting.
#[must_use]
pub fn image_prep_job_outcome(job: &Job) -> Option<ImagePrepOutcome> {
    let status = job.status.as_ref()?;
    if let Some(conditions) = status.conditions.as_ref() {
        if let Some(failed) = conditions
            .iter()
            .find(|condition| condition.type_ == "Failed" && condition.status == "True")
        {
            let reason = failed.reason.clone().unwrap_or_default();
            let message = failed.message.clone().unwrap_or_default();
            return Some(ImagePrepOutcome::Failed(prep_failure_message(
                &reason, &message,
            )));
        }
        if conditions
            .iter()
            .any(|condition| condition.type_ == "Complete" && condition.status == "True")
        {
            return Some(ImagePrepOutcome::Complete);
        }
    }
    // `status.failed` without a condition: the Job controller's pod-failure
    // counter reached the backoff limit.
    if status.failed.unwrap_or(0) > 0 && status.active.unwrap_or(0) == 0 {
        return Some(ImagePrepOutcome::Failed(prep_failure_message(
            "PodFailure",
            "the prep Job's pod failed",
        )));
    }
    None
}

/// A prep Job's terminal outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImagePrepOutcome {
    Complete,
    Failed(String),
}

fn prep_failure_message(reason: &str, message: &str) -> String {
    let hint = if message.contains("no space left") || message.contains("ENOSPC") {
        "; the workload image does not fit kubevirt.image_cache_size"
    } else {
        ""
    };
    if message.is_empty() {
        format!("image prep Job failed ({reason}){hint}")
    } else {
        format!("image prep Job failed ({reason}): {message}{hint}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::compute::v1::{DriverSandboxSpec, DriverSandboxTemplate};

    fn sandbox_with_image(image: &str) -> Sandbox {
        Sandbox {
            id: "sandbox-1".to_string(),
            name: "demo".to_string(),
            workspace: "default".to_string(),
            spec: Some(DriverSandboxSpec {
                template: Some(DriverSandboxTemplate {
                    image: image.to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn config() -> KubeVirtConfig {
        KubeVirtConfig {
            guest_image: "openshell/sandbox-vm:dev".to_string(),
            image_prep_image: "openshell/kubevirt-image-prep:dev".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn workload_image_prefers_the_request() {
        let image = workload_image(&config(), &sandbox_with_image("ubuntu:24.04")).unwrap();
        assert_eq!(image.reference, "ubuntu:24.04");
        assert_eq!(image.pvc_name(), format!("os-image-{}", image.key));
        assert_eq!(image.key.len(), 12);
    }

    #[test]
    fn workload_image_falls_back_to_the_operator_default() {
        let mut config = config();
        config.default_workload_image = "ubuntu:22.04".to_string();
        let image = workload_image(&config, &sandbox_with_image("")).unwrap();
        assert_eq!(image.reference, "ubuntu:22.04");
    }

    #[test]
    fn workload_image_without_any_reference_is_a_request_error() {
        let error = workload_image(&config(), &sandbox_with_image("")).unwrap_err();
        assert!(matches!(error, KubernetesDriverError::InvalidArgument(_)));
        assert!(error.to_string().contains("template.image"));
    }

    #[test]
    fn workload_image_rejects_an_invalid_reference() {
        assert!(workload_image(&config(), &sandbox_with_image("Ubuntu:24.04")).is_err());
        assert!(workload_image(&config(), &sandbox_with_image("../etc/passwd")).is_err());
    }

    #[test]
    fn cache_key_is_stable_and_reference_derived() {
        let key = image_cache_key("ubuntu:24.04").unwrap();
        assert_eq!(key, image_cache_key("ubuntu:24.04").unwrap());
        assert_ne!(key, image_cache_key("ubuntu:24.10").unwrap());
        // A digest reference (the immutable case) keys on content.
        let digest = format!("ubuntu@sha256:{}", "a".repeat(64));
        assert_ne!(key, image_cache_key(&digest).unwrap());
        assert_eq!(key.len(), 12);
        assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn image_disk_pvc_is_a_shared_filesystem_claim() {
        let image = workload_image(&config(), &sandbox_with_image("ubuntu:24.04")).unwrap();
        let pvc = render_image_disk_pvc(
            "sandboxes",
            &image,
            &KubernetesComputeConfig::default(),
            &config(),
        );
        let spec = pvc.spec.expect("pvc spec");
        // A filesystem claim, not a block claim: the local-path provisioner
        // behind k3d refuses block claims, and the guest reaches the prepared
        // filesystem through a virtio-fs share instead of a raw device.
        assert_eq!(spec.volume_mode, None);
        assert_eq!(
            spec.access_modes.as_deref(),
            Some(&["ReadWriteOnce".to_string()][..])
        );
        assert_eq!(
            spec.resources.unwrap().requests.unwrap()["storage"].0,
            "8Gi".to_string()
        );
        // The cache is shared: no owner reference may tie it to a sandbox.
        assert!(pvc.metadata.owner_references.is_none());
        assert_eq!(
            pvc.metadata.labels.unwrap()["openshell.ai/component"],
            IMAGE_CACHE_COMPONENT
        );
        assert_eq!(
            pvc.metadata.annotations.unwrap()[IMAGE_REFERENCE_ANNOTATION],
            "ubuntu:24.04"
        );
    }

    #[test]
    fn image_prep_job_mounts_the_cache_and_never_leaks_credentials() {
        let kubevirt = config();
        let config = KubernetesComputeConfig {
            image_pull_secrets: vec!["workload-pull".to_string()],
            ..KubernetesComputeConfig::default()
        };
        let image = workload_image(&kubevirt, &sandbox_with_image("ubuntu:24.04")).unwrap();
        let job = render_image_prep_job("sandboxes", &image, &config, &kubevirt);
        let spec = job.spec.clone().expect("job spec");
        // The Job is scaffolding around a shared cache: it must not be
        // garbage-collected with, or counted as, one sandbox's object.
        assert!(job.metadata.owner_references.is_none());
        let pod = spec.template.spec.expect("pod spec");
        assert_eq!(pod.automount_service_account_token, Some(false));
        assert_eq!(pod.restart_policy.as_deref(), Some("Never"));
        let container = &pod.containers[0];
        assert_eq!(
            container.image.as_deref(),
            Some("openshell/kubevirt-image-prep:dev")
        );
        let security = container
            .security_context
            .as_ref()
            .expect("security context");
        assert_eq!(security.read_only_root_filesystem, Some(true));
        assert_eq!(security.allow_privilege_escalation, Some(false));
        // No device nodes and no host mounts: the prep container only ever
        // sees its own claim and scratch space.
        assert!(container.volume_devices.is_none());
        let mounts = container.volume_mounts.as_ref().unwrap();
        assert!(
            mounts
                .iter()
                .any(|mount| mount.mount_path == IMAGE_PREP_CACHE_DIR)
        );
        let env: std::collections::HashMap<&str, &str> = container
            .env
            .as_ref()
            .unwrap()
            .iter()
            .filter_map(|env| Some((env.name.as_str(), env.value.as_deref()?)))
            .collect();
        assert_eq!(env["OPENSHELL_IMAGE_REFERENCE"], "ubuntu:24.04");
        assert_eq!(
            env["OPENSHELL_IMAGE_DISK_PATH"],
            format!("{IMAGE_PREP_CACHE_DIR}/{IMAGE_DISK_FILE_NAME}")
        );
        // The pull secret is mounted by name for skopeo, not inlined into the
        // pod spec as a credential value.
        assert!(pod.volumes.unwrap().iter().any(|volume| {
            volume
                .secret
                .as_ref()
                .and_then(|secret| secret.secret_name.as_deref())
                == Some("workload-pull")
        }));
        assert!(!serde_json::to_string(&job).unwrap().contains("auths"));
    }

    #[test]
    fn completed_job_is_complete() {
        let job = Job {
            status: Some(k8s_openapi::api::batch::v1::JobStatus {
                conditions: Some(vec![k8s_openapi::api::batch::v1::JobCondition {
                    type_: "Complete".to_string(),
                    status: "True".to_string(),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            image_prep_job_outcome(&job),
            Some(ImagePrepOutcome::Complete)
        );
    }

    #[test]
    fn failed_job_surfaces_its_reason() {
        let job = Job {
            status: Some(k8s_openapi::api::batch::v1::JobStatus {
                conditions: Some(vec![k8s_openapi::api::batch::v1::JobCondition {
                    type_: "Failed".to_string(),
                    status: "True".to_string(),
                    reason: Some("DeadlineExceeded".to_string()),
                    message: Some("Job was active longer than specified deadline".to_string()),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let Some(ImagePrepOutcome::Failed(failure)) = image_prep_job_outcome(&job) else {
            panic!("expected a failure outcome");
        };
        assert!(failure.contains("DeadlineExceeded"));
        assert!(failure.contains("active longer"));
    }

    #[test]
    fn a_running_job_has_no_outcome_yet() {
        let job = Job {
            status: Some(k8s_openapi::api::batch::v1::JobStatus {
                active: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(image_prep_job_outcome(&job), None);
        assert_eq!(image_prep_job_outcome(&Job::default()), None);
    }

    #[test]
    fn pod_failure_counter_is_a_failure() {
        let job = Job {
            status: Some(k8s_openapi::api::batch::v1::JobStatus {
                failed: Some(2),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            image_prep_job_outcome(&job),
            Some(ImagePrepOutcome::Failed(_))
        ));
    }

    #[test]
    fn out_of_space_hints_at_the_cache_size() {
        let job = Job {
            status: Some(k8s_openapi::api::batch::v1::JobStatus {
                conditions: Some(vec![k8s_openapi::api::batch::v1::JobCondition {
                    type_: "Failed".to_string(),
                    status: "True".to_string(),
                    reason: Some("BackoffLimitExceeded".to_string()),
                    message: Some("mount: no space left on device".to_string()),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let Some(ImagePrepOutcome::Failed(failure)) = image_prep_job_outcome(&job) else {
            panic!("expected a failure outcome");
        };
        assert!(failure.contains("image_cache_size"), "{failure}");
    }

    #[test]
    fn prep_state_carries_a_message_for_the_condition() {
        // The VM annotation is the only channel between the prep reconciler
        // and the status mapper, so its grammar is part of the driver's
        // contract with itself.
        let state = format!("{IMAGE_PREP_STATE_FAILED}: prep Job failed (DeadlineExceeded)");
        assert_eq!(
            state.strip_prefix(IMAGE_PREP_STATE_FAILED),
            Some(": prep Job failed (DeadlineExceeded)")
        );
        assert_eq!(
            IMAGE_PREP_STATE_PREPARING.strip_prefix(IMAGE_PREP_STATE_FAILED),
            None
        );
    }
}
