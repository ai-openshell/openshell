// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! CRI pod and container requests for the workload and supervisor.

use std::collections::HashMap;
use std::path::Path;

use openshell_core::driver_utils::{
    LABEL_MANAGED_BY, LABEL_MANAGED_BY_VALUE, LABEL_SANDBOX_ID, LABEL_SANDBOX_NAME,
    LABEL_SANDBOX_NAMESPACE, LABEL_SANDBOX_WORKSPACE,
};
use openshell_core::proto::compute::v1::{DriverSandbox, DriverSandboxTemplate};
use openshell_isolation_interface::contract::ResolvedWorkloadIdentity;
use tonic::Status;

use crate::cri;
use crate::state::{Owner, SandboxPaths};

pub const LABEL_ISOLATION_BACKEND: &str = "openshell.ai/isolation-backend";
pub const LABEL_ISOLATION_ROLE: &str = "openshell.ai/isolation-role";
pub const ROLE_SANDBOX: &str = "sandbox";
pub const ROLE_SUPERVISOR: &str = "supervisor";

pub const SANDBOX_RUNTIME_MOUNT_PATH: &str = "/.openshell/runtime";
pub const SANDBOX_BINARY_PATH: &str = "/.openshell/runtime/openshell-sandbox";
pub const SUPERVISOR_BINARY_PATH: &str = "/openshell-supervisor";
pub const CHANNEL_MOUNT_PATH: &str = "/.openshell/channel";
pub const CONTROL_MOUNT_PATH: &str = "/.openshell/channel/control";
pub const CONTROL_SOCKET_PATH: &str = "/.openshell/channel/control/supervisor/control.sock";
pub const SANDBOX_SOCKET_PATH: &str = "/.openshell/channel/sandbox/control.sock";
pub const BOOTSTRAP_PATH: &str = "/.openshell/channel/sandbox/bootstrap.json";
pub const CERTIFICATE_PATH: &str = "/.openshell/channel/sandbox/server.crt";
pub const PRIVATE_KEY_PATH: &str = "/.openshell/channel/sandbox/server.key";
pub const SUPERVISOR_STATE_MOUNT_PATH: &str = "/.openshell/supervisor";
pub const SUPERVISOR_HEALTH_SOCKET_PATH: &str = "/run/openshell/health.sock";
pub const WORKLOAD_CONTAINER: &str = "workload";
pub const SUPERVISOR_CONTAINER: &str = "supervisor";

pub const SUPERVISOR_OWNER: Owner = Owner {
    uid: 65_534,
    gid: 65_534,
};

const SELINUX_TYPE: &str = "container_t";
const CPU_PERIOD_US: i64 = 100_000;
const MIN_CPU_QUOTA_US: i64 = 1_000;

/// Values shared by both pods of one sandbox.
pub struct PodIdentity<'a> {
    pub sandbox_id: &'a str,
    pub sandbox_name: &'a str,
    pub workspace: &'a str,
    pub namespace: &'a str,
    pub selinux_level: &'a str,
}

impl PodIdentity<'_> {
    /// Labels that let list and orphan cleanup find this sandbox's objects.
    #[must_use]
    pub fn labels(&self, role: &str) -> HashMap<String, String> {
        HashMap::from([
            (
                LABEL_MANAGED_BY.to_string(),
                LABEL_MANAGED_BY_VALUE.to_string(),
            ),
            (LABEL_SANDBOX_ID.to_string(), self.sandbox_id.to_string()),
            (
                LABEL_SANDBOX_NAME.to_string(),
                self.sandbox_name.to_string(),
            ),
            (
                LABEL_SANDBOX_WORKSPACE.to_string(),
                self.workspace.to_string(),
            ),
            (
                LABEL_SANDBOX_NAMESPACE.to_string(),
                self.namespace.to_string(),
            ),
            (
                LABEL_ISOLATION_BACKEND.to_string(),
                openshell_sandbox_backend::BACKEND_NAME.to_string(),
            ),
            (LABEL_ISOLATION_ROLE.to_string(), role.to_string()),
        ])
    }

    fn metadata(&self, role: &str, nonce: &str) -> cri::PodSandboxMetadata {
        cri::PodSandboxMetadata {
            name: format!("{}-{role}", object_name(self.sandbox_name, self.sandbox_id)),
            uid: format!("{}-{role}-{nonce}", self.sandbox_id),
            namespace: format!("openshell-{}", self.namespace),
            attempt: 0,
        }
    }

    /// Both pods use `container_t` and one MCS level, so each can use the
    /// shared, privately relabelled directories.
    fn selinux(&self) -> cri::SeLinuxOption {
        cri::SeLinuxOption {
            r#type: SELINUX_TYPE.to_string(),
            level: self.selinux_level.to_string(),
            ..Default::default()
        }
    }
}

/// Labels selecting every driver-owned object in `namespace`, optionally for
/// one role and one sandbox.
#[must_use]
pub fn selector(
    namespace: &str,
    role: Option<&str>,
    sandbox_id: Option<&str>,
) -> HashMap<String, String> {
    let mut labels = HashMap::from([
        (
            LABEL_MANAGED_BY.to_string(),
            LABEL_MANAGED_BY_VALUE.to_string(),
        ),
        (LABEL_SANDBOX_NAMESPACE.to_string(), namespace.to_string()),
    ]);
    if let Some(role) = role {
        labels.insert(LABEL_ISOLATION_ROLE.to_string(), role.to_string());
    }
    if let Some(id) = sandbox_id {
        labels.insert(LABEL_SANDBOX_ID.to_string(), id.to_string());
    }
    labels
}

/// A per-sandbox `SELinux` MCS level. Both pods share it so the shared host
/// directories, relabelled privately, stay readable by each. Hosts without
/// `SELinux` ignore it.
#[must_use]
pub fn selinux_level(namespace: &str, sandbox_id: &str) -> String {
    // FNV-1a: a stable spread of categories, not a security boundary.
    let hash = namespace
        .bytes()
        .chain([0])
        .chain(sandbox_id.bytes())
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
    let first = u16::try_from(hash % 1024).unwrap_or_default();
    let mut second = u16::try_from((hash >> 32) % 1024).unwrap_or_default();
    if second == first {
        second = (second + 1) % 1024;
    }
    let (low, high) = if first < second {
        (first, second)
    } else {
        (second, first)
    };
    format!("s0:c{low},c{high}")
}

/// Namespace modes shared by a pod and its container; CRI-O rejects a
/// container whose modes differ from its pod's.
fn namespaces(network: cri::NamespaceMode) -> cri::NamespaceOption {
    cri::NamespaceOption {
        network: network as i32,
        pid: cri::NamespaceMode::Container as i32,
        ipc: cri::NamespaceMode::Pod as i32,
        ..Default::default()
    }
}

fn security_profile_runtime_default() -> cri::SecurityProfile {
    cri::SecurityProfile {
        profile_type: cri::security_profile::ProfileType::RuntimeDefault as i32,
        localhost_ref: String::new(),
    }
}

fn int64(value: u32) -> cri::Int64Value {
    cri::Int64Value {
        value: i64::from(value),
    }
}

fn host_mount(container_path: &str, host_path: &Path, readonly: bool) -> cri::Mount {
    cri::Mount {
        container_path: container_path.to_string(),
        host_path: host_path.display().to_string(),
        readonly,
        selinux_relabel: true,
        ..Default::default()
    }
}

/// The workload pod: its own network namespace on the isolated CNI network.
#[must_use]
pub fn workload_pod_config<S: std::hash::BuildHasher>(
    identity: &PodIdentity<'_>,
    workload: &ResolvedWorkloadIdentity,
    template_labels: &HashMap<String, String, S>,
    paths: &SandboxPaths,
    nonce: &str,
) -> cri::PodSandboxConfig {
    let mut labels: HashMap<String, String> = template_labels
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    labels.extend(identity.labels(ROLE_SANDBOX));
    cri::PodSandboxConfig {
        metadata: Some(identity.metadata("workload", nonce)),
        hostname: hostname(identity.sandbox_name, identity.sandbox_id),
        log_directory: paths.logs().display().to_string(),
        // Policy DNS answers on loopback; names are sent exactly as written.
        dns_config: Some(cri::DnsConfig {
            servers: vec!["127.0.0.53".to_string()],
            searches: Vec::new(),
            options: Vec::new(),
        }),
        labels,
        linux: Some(cri::LinuxPodSandboxConfig {
            sysctls: HashMap::from([(
                "net.ipv4.ip_unprivileged_port_start".to_string(),
                "0".to_string(),
            )]),
            security_context: Some(cri::LinuxSandboxSecurityContext {
                namespace_options: Some(namespaces(cri::NamespaceMode::Pod)),
                selinux_options: Some(identity.selinux()),
                run_as_user: Some(int64(workload.uid)),
                run_as_group: Some(int64(workload.gid)),
                supplemental_groups: workload
                    .supplementary_gids
                    .iter()
                    .copied()
                    .map(i64::from)
                    .collect(),
                supplemental_groups_policy: cri::SupplementalGroupsPolicy::Strict as i32,
                seccomp: Some(security_profile_runtime_default()),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// The supervisor pod: host network, like the Docker driver's default.
#[must_use]
pub fn supervisor_pod_config(
    identity: &PodIdentity<'_>,
    paths: &SandboxPaths,
    nonce: &str,
) -> cri::PodSandboxConfig {
    cri::PodSandboxConfig {
        metadata: Some(identity.metadata("supervisor", nonce)),
        log_directory: paths.logs().display().to_string(),
        labels: identity.labels(ROLE_SUPERVISOR),
        linux: Some(cri::LinuxPodSandboxConfig {
            security_context: Some(cri::LinuxSandboxSecurityContext {
                namespace_options: Some(namespaces(cri::NamespaceMode::Node)),
                selinux_options: Some(identity.selinux()),
                run_as_user: Some(int64(SUPERVISOR_OWNER.uid)),
                run_as_group: Some(int64(SUPERVISOR_OWNER.gid)),
                supplemental_groups_policy: cri::SupplementalGroupsPolicy::Strict as i32,
                seccomp: Some(security_profile_runtime_default()),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Inputs for the workload container.
pub struct WorkloadContainer<'a> {
    pub identity: &'a PodIdentity<'a>,
    pub workload: &'a ResolvedWorkloadIdentity,
    pub image_id: &'a str,
    pub image_ref: &'a str,
    pub sandbox_runtime_image: &'a str,
    pub template_labels: &'a HashMap<String, String>,
    pub environment: Vec<(String, String)>,
    pub resources: cri::LinuxContainerResources,
    pub workspace_root: &'a str,
    pub config_used: bool,
    pub attempt: u32,
}

/// The workload container: `openshell-sandbox` as PID 1 with the exact
/// workload identity, no capabilities, and no-new-privileges.
#[must_use]
pub fn workload_container_config(
    spec: &WorkloadContainer<'_>,
    paths: &SandboxPaths,
) -> cri::ContainerConfig {
    let mut labels = spec.template_labels.clone();
    labels.extend(spec.identity.labels(ROLE_SANDBOX));
    labels.insert(
        openshell_core::resource_admission::CONFIG_USED_LABEL.to_string(),
        spec.config_used.to_string(),
    );
    let mut mounts = vec![
        cri::Mount {
            container_path: SANDBOX_RUNTIME_MOUNT_PATH.to_string(),
            image: Some(cri::ImageSpec {
                image: spec.sandbox_runtime_image.to_string(),
                ..Default::default()
            }),
            readonly: true,
            ..Default::default()
        },
        host_mount(CHANNEL_MOUNT_PATH, &paths.channel(), false),
        // The runtime only dials the supervisor-owned socket.
        host_mount(CONTROL_MOUNT_PATH, &paths.control(), true),
        host_mount(
            openshell_sandbox_backend::SUPERVISOR_CA_RUNTIME_DIR,
            &paths.workload_ca(),
            false,
        ),
    ];
    if spec.workspace_root == openshell_core::driver_mounts::DEFAULT_WORKSPACE_ROOT {
        mounts.push(host_mount(spec.workspace_root, &paths.workspace(), false));
    }
    cri::ContainerConfig {
        metadata: Some(cri::ContainerMetadata {
            name: WORKLOAD_CONTAINER.to_string(),
            attempt: spec.attempt,
        }),
        image: Some(cri::ImageSpec {
            image: spec.image_id.to_string(),
            user_specified_image: spec.image_ref.to_string(),
            ..Default::default()
        }),
        command: vec![SANDBOX_BINARY_PATH.to_string()],
        args: vec!["--bootstrap".to_string(), BOOTSTRAP_PATH.to_string()],
        // The supervisor validates the image workspace; do not chdir first.
        working_dir: "/".to_string(),
        envs: key_values(spec.environment.clone()),
        mounts,
        labels,
        log_path: format!("{WORKLOAD_CONTAINER}.log"),
        linux: Some(cri::LinuxContainerConfig {
            resources: Some(spec.resources.clone()),
            security_context: Some(container_security(
                Owner {
                    uid: spec.workload.uid,
                    gid: spec.workload.gid,
                },
                &spec.workload.supplementary_gids,
                false,
                cri::NamespaceMode::Pod,
                spec.identity,
            )),
        }),
        ..Default::default()
    }
}

/// Inputs for the supervisor container.
pub struct SupervisorContainer<'a> {
    pub identity: &'a PodIdentity<'a>,
    pub image_id: &'a str,
    pub args: Vec<String>,
    pub environment: Vec<(String, String)>,
}

/// The supervisor container: read-only root filesystem, no capabilities,
/// and the supervisor-only directory that the workload never mounts.
#[must_use]
pub fn supervisor_container_config(
    spec: &SupervisorContainer<'_>,
    paths: &SandboxPaths,
) -> cri::ContainerConfig {
    cri::ContainerConfig {
        metadata: Some(cri::ContainerMetadata {
            name: SUPERVISOR_CONTAINER.to_string(),
            attempt: 0,
        }),
        image: Some(cri::ImageSpec {
            image: spec.image_id.to_string(),
            ..Default::default()
        }),
        command: vec![SUPERVISOR_BINARY_PATH.to_string()],
        args: spec.args.clone(),
        envs: key_values(spec.environment.clone()),
        mounts: vec![
            host_mount(CHANNEL_MOUNT_PATH, &paths.channel(), true),
            host_mount(CONTROL_MOUNT_PATH, &paths.control(), false),
            host_mount(SUPERVISOR_STATE_MOUNT_PATH, &paths.supervisor(), true),
            host_mount("/run", &paths.supervisor_run(), false),
            host_mount("/tmp", &paths.supervisor_tmp(), false),
            host_mount("/var/log", &paths.supervisor_log(), false),
        ],
        labels: spec.identity.labels(ROLE_SUPERVISOR),
        log_path: format!("{SUPERVISOR_CONTAINER}.log"),
        linux: Some(cri::LinuxContainerConfig {
            resources: None,
            security_context: Some(container_security(
                SUPERVISOR_OWNER,
                &[],
                true,
                cri::NamespaceMode::Node,
                spec.identity,
            )),
        }),
        ..Default::default()
    }
}

fn container_security(
    owner: Owner,
    supplementary_gids: &[u32],
    readonly_rootfs: bool,
    network: cri::NamespaceMode,
    identity: &PodIdentity<'_>,
) -> cri::LinuxContainerSecurityContext {
    cri::LinuxContainerSecurityContext {
        namespace_options: Some(namespaces(network)),
        capabilities: Some(cri::Capability {
            drop_capabilities: vec!["ALL".to_string()],
            ..Default::default()
        }),
        privileged: false,
        selinux_options: Some(identity.selinux()),
        run_as_user: Some(int64(owner.uid)),
        run_as_group: Some(int64(owner.gid)),
        readonly_rootfs,
        supplemental_groups: supplementary_gids.iter().copied().map(i64::from).collect(),
        supplemental_groups_policy: cri::SupplementalGroupsPolicy::Strict as i32,
        no_new_privs: true,
        seccomp: Some(security_profile_runtime_default()),
        ..Default::default()
    }
}

fn key_values(environment: Vec<(String, String)>) -> Vec<cri::KeyValue> {
    environment
        .into_iter()
        .map(|(key, value)| cri::KeyValue {
            key,
            value: value.into_bytes(),
        })
        .collect()
}

/// Map the template's limits to CRI Linux resources. Requests are not
/// supported, as in the Docker driver. The PID limit uses the cgroup v2
/// `pids.max` file because CRI has no dedicated field.
pub fn container_resources(
    template: &DriverSandboxTemplate,
    pids_limit: Option<std::num::NonZeroI64>,
) -> Result<cri::LinuxContainerResources, Status> {
    let mut resources = cri::LinuxContainerResources::default();
    if let Some(limits) = template.resources.as_ref() {
        if !limits.cpu_request.trim().is_empty() {
            return Err(Status::failed_precondition(
                "cri compute driver does not support resources.requests.cpu",
            ));
        }
        if !limits.memory_request.trim().is_empty() {
            return Err(Status::failed_precondition(
                "cri compute driver does not support resources.requests.memory",
            ));
        }
        if let Some(nano_cpus) = parse_cpu_limit(&limits.cpu_limit)? {
            resources.cpu_period = CPU_PERIOD_US;
            resources.cpu_quota = (nano_cpus / 10_000).max(MIN_CPU_QUOTA_US);
        }
        if let Some(bytes) = parse_memory_limit(&limits.memory_limit)? {
            resources.memory_limit_in_bytes = bytes;
        }
    }
    if let Some(limit) = pids_limit {
        resources
            .unified
            .insert("pids.max".to_string(), limit.get().to_string());
    }
    Ok(resources)
}

#[allow(clippy::cast_possible_truncation)]
fn parse_cpu_limit(value: &str) -> Result<Option<i64>, Status> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let invalid = || {
        Status::failed_precondition(format!(
            "invalid cri cpu_limit '{value}'; expected an integer or millicore quantity"
        ))
    };
    let nano_cpus = if let Some(millicores) = value.strip_suffix('m') {
        millicores
            .parse::<i64>()
            .map_err(|_| invalid())?
            .saturating_mul(1_000_000)
    } else {
        let cores = value.parse::<f64>().map_err(|_| invalid())?;
        if !cores.is_finite() {
            return Err(invalid());
        }
        (cores * 1_000_000_000.0).round() as i64
    };
    if nano_cpus <= 0 {
        return Err(Status::failed_precondition(
            "cri cpu_limit must be greater than zero",
        ));
    }
    Ok(Some(nano_cpus))
}

#[allow(clippy::cast_possible_truncation)]
fn parse_memory_limit(value: &str) -> Result<Option<i64>, Status> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let split = value
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .unwrap_or(value.len());
    let (number, suffix) = value.split_at(split);
    let amount = number.parse::<f64>().map_err(|_| {
        Status::failed_precondition(format!(
            "invalid cri memory_limit '{value}'; expected a Kubernetes-style quantity"
        ))
    })?;
    if !amount.is_finite() || amount <= 0.0 {
        return Err(Status::failed_precondition(
            "cri memory_limit must be greater than zero",
        ));
    }
    let multiplier = match suffix {
        "" => 1_f64,
        "Ki" => 1024_f64,
        "Mi" => 1024_f64.powi(2),
        "Gi" => 1024_f64.powi(3),
        "Ti" => 1024_f64.powi(4),
        "Pi" => 1024_f64.powi(5),
        "Ei" => 1024_f64.powi(6),
        "K" => 1000_f64,
        "M" => 1000_f64.powi(2),
        "G" => 1000_f64.powi(3),
        "T" => 1000_f64.powi(4),
        "P" => 1000_f64.powi(5),
        "E" => 1000_f64.powi(6),
        _ => {
            return Err(Status::failed_precondition(format!(
                "invalid cri memory_limit suffix '{suffix}'"
            )));
        }
    };
    Ok(Some((amount * multiplier).round() as i64))
}

/// A short, valid pod name component.
fn object_name(name: &str, id: &str) -> String {
    let name = sanitize(name);
    let id = sanitize(id);
    let id = &id[..id.len().min(12)];
    let mut name = name[..name.len().min(40)].trim_end_matches('-').to_string();
    if name.is_empty() {
        name.push_str("sandbox");
    }
    format!("{name}-{id}")
}

fn hostname(name: &str, id: &str) -> String {
    let mut hostname = sanitize(name);
    if hostname.is_empty() {
        hostname = sanitize(id);
    }
    hostname.truncate(63);
    hostname.trim_end_matches('-').to_string()
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

/// Sandbox identity labels from a CRI object, for list and lifecycle calls.
#[must_use]
pub fn sandbox_from_labels<S: std::hash::BuildHasher>(
    labels: &HashMap<String, String, S>,
) -> Option<DriverSandbox> {
    Some(DriverSandbox {
        id: labels.get(LABEL_SANDBOX_ID)?.clone(),
        name: labels.get(LABEL_SANDBOX_NAME)?.clone(),
        namespace: labels
            .get(LABEL_SANDBOX_NAMESPACE)
            .cloned()
            .unwrap_or_default(),
        workspace: labels
            .get(LABEL_SANDBOX_WORKSPACE)
            .cloned()
            .unwrap_or_default(),
        spec: None,
        status: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::compute::v1::DriverResourceRequirements;

    fn identity() -> PodIdentity<'static> {
        PodIdentity {
            sandbox_id: "sb-123456789abcdef",
            sandbox_name: "My Sandbox",
            workspace: "ws",
            namespace: "default",
            selinux_level: "s0:c1,c2",
        }
    }

    fn workload() -> ResolvedWorkloadIdentity {
        ResolvedWorkloadIdentity::new(
            1234,
            1235,
            vec![2000],
            "image".to_string(),
            "sha256:image".to_string(),
        )
        .unwrap()
    }

    fn paths() -> SandboxPaths {
        SandboxPaths::new(Path::new("/var/lib/openshell/cri"), "default", "sb-1").unwrap()
    }

    fn workload_spec<'a>(
        identity: &'a PodIdentity<'a>,
        workload: &'a ResolvedWorkloadIdentity,
        labels: &'a HashMap<String, String>,
        workspace_root: &'a str,
    ) -> WorkloadContainer<'a> {
        WorkloadContainer {
            identity,
            workload,
            image_id: "sha256:image",
            image_ref: "example/image:1",
            sandbox_runtime_image: "sha256:runtime",
            template_labels: labels,
            environment: vec![("OPENSHELL_LOG_LEVEL".to_string(), "info".to_string())],
            resources: cri::LinuxContainerResources::default(),
            workspace_root,
            config_used: false,
            attempt: 2,
        }
    }

    #[test]
    fn workload_pod_has_its_own_network_and_the_exact_identity() {
        let identity = identity();
        let labels = HashMap::from([(LABEL_SANDBOX_ID.to_string(), "spoofed".to_string())]);
        let pod = workload_pod_config(&identity, &workload(), &labels, &paths(), "n1");
        let linux = pod.linux.unwrap();
        let security = linux.security_context.unwrap();
        let namespaces = security.namespace_options.unwrap();
        assert_eq!(namespaces.network, cri::NamespaceMode::Pod as i32);
        assert_eq!(namespaces.pid, cri::NamespaceMode::Container as i32);
        assert_eq!(security.run_as_user.unwrap().value, 1234);
        assert_eq!(security.run_as_group.unwrap().value, 1235);
        assert_eq!(security.supplemental_groups, [2000]);
        assert_eq!(
            security.supplemental_groups_policy,
            cri::SupplementalGroupsPolicy::Strict as i32
        );
        assert_eq!(security.selinux_options.unwrap().level, "s0:c1,c2");
        assert_eq!(linux.sysctls["net.ipv4.ip_unprivileged_port_start"], "0");
        assert_eq!(pod.dns_config.unwrap().servers, ["127.0.0.53"]);
        // Template labels cannot override driver-owned labels.
        assert_eq!(pod.labels[LABEL_SANDBOX_ID], "sb-123456789abcdef");
        assert_eq!(pod.labels[LABEL_ISOLATION_ROLE], ROLE_SANDBOX);
        assert_eq!(
            pod.log_directory,
            "/var/lib/openshell/cri/default/sb-1/logs"
        );
        let metadata = pod.metadata.unwrap();
        assert_eq!(metadata.name, "my-sandbox-sb-123456789-workload");
        assert_eq!(metadata.namespace, "openshell-default");
        assert_eq!(metadata.uid, "sb-123456789abcdef-workload-n1");
    }

    #[test]
    fn supervisor_pod_uses_host_network_and_the_supervisor_identity() {
        let identity = identity();
        let pod = supervisor_pod_config(&identity, &paths(), "n1");
        let security = pod.linux.unwrap().security_context.unwrap();
        assert_eq!(
            security.namespace_options.unwrap().network,
            cri::NamespaceMode::Node as i32
        );
        assert_eq!(security.run_as_user.unwrap().value, 65_534);
        let selinux = security.selinux_options.unwrap();
        assert_eq!(selinux.level, "s0:c1,c2");
        assert_eq!(selinux.r#type, "container_t");
        assert!(pod.dns_config.is_none());
        assert_eq!(pod.labels[LABEL_ISOLATION_ROLE], ROLE_SUPERVISOR);
    }

    #[test]
    fn workload_container_is_capability_free_and_mounts_the_channel() {
        let identity = identity();
        let workload = workload();
        let labels = HashMap::new();
        let config = workload_container_config(
            &workload_spec(&identity, &workload, &labels, "/sandbox"),
            &paths(),
        );
        assert_eq!(config.command, [SANDBOX_BINARY_PATH]);
        assert_eq!(config.args, ["--bootstrap", BOOTSTRAP_PATH]);
        assert_eq!(config.working_dir, "/");
        assert_eq!(config.metadata.unwrap().attempt, 2);
        assert_eq!(config.image.as_ref().unwrap().image, "sha256:image");
        assert_eq!(
            config.labels[openshell_core::resource_admission::CONFIG_USED_LABEL],
            "false"
        );
        let security = config.linux.unwrap().security_context.unwrap();
        assert_eq!(security.capabilities.unwrap().drop_capabilities, ["ALL"]);
        assert!(security.no_new_privs);
        assert!(!security.privileged);
        assert!(!security.readonly_rootfs);
        assert_eq!(security.run_as_user.unwrap().value, 1234);
        assert_eq!(
            security.seccomp.unwrap().profile_type,
            cri::security_profile::ProfileType::RuntimeDefault as i32
        );
        let mounts: HashMap<_, _> = config
            .mounts
            .iter()
            .map(|mount| (mount.container_path.as_str(), mount))
            .collect();
        let runtime = mounts[SANDBOX_RUNTIME_MOUNT_PATH];
        assert!(runtime.readonly);
        assert_eq!(runtime.image.as_ref().unwrap().image, "sha256:runtime");
        assert!(runtime.host_path.is_empty());
        assert!(!mounts[CHANNEL_MOUNT_PATH].readonly);
        assert!(mounts[CHANNEL_MOUNT_PATH].selinux_relabel);
        assert!(mounts[CONTROL_MOUNT_PATH].readonly);
        assert!(!mounts.contains_key(SUPERVISOR_STATE_MOUNT_PATH));
        assert_eq!(
            mounts["/sandbox"].host_path,
            "/var/lib/openshell/cri/default/sb-1/workspace"
        );
        assert!(mounts.contains_key(openshell_sandbox_backend::SUPERVISOR_CA_RUNTIME_DIR));
    }

    #[test]
    fn a_custom_workdir_gets_no_workspace_mount() {
        let identity = identity();
        let workload = workload();
        let labels = HashMap::new();
        let config = workload_container_config(
            &workload_spec(&identity, &workload, &labels, "/app"),
            &paths(),
        );
        assert!(
            config
                .mounts
                .iter()
                .all(|mount| mount.container_path != "/sandbox" && mount.container_path != "/app")
        );
    }

    #[test]
    fn supervisor_container_has_read_only_root_and_private_state() {
        let identity = identity();
        let config = supervisor_container_config(
            &SupervisorContainer {
                identity: &identity,
                image_id: "sha256:supervisor",
                args: vec!["--workdir".to_string(), "/sandbox".to_string()],
                environment: Vec::new(),
            },
            &paths(),
        );
        assert_eq!(config.command, [SUPERVISOR_BINARY_PATH]);
        let security = config.linux.unwrap().security_context.unwrap();
        assert!(security.readonly_rootfs);
        assert!(security.no_new_privs);
        assert_eq!(security.capabilities.unwrap().drop_capabilities, ["ALL"]);
        let mounts: HashMap<_, _> = config
            .mounts
            .iter()
            .map(|mount| (mount.container_path.as_str(), mount))
            .collect();
        assert!(mounts[CHANNEL_MOUNT_PATH].readonly);
        assert!(!mounts[CONTROL_MOUNT_PATH].readonly);
        assert!(mounts[SUPERVISOR_STATE_MOUNT_PATH].readonly);
        assert!(!mounts["/run"].readonly);
        assert!(config.mounts.iter().all(|mount| mount.selinux_relabel));
    }

    #[test]
    fn resources_map_limits_and_reject_requests() {
        let template = DriverSandboxTemplate {
            resources: Some(DriverResourceRequirements {
                cpu_limit: "1500m".to_string(),
                memory_limit: "512Mi".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let resources = container_resources(&template, std::num::NonZeroI64::new(2048)).unwrap();
        assert_eq!(resources.cpu_period, 100_000);
        assert_eq!(resources.cpu_quota, 150_000);
        assert_eq!(resources.memory_limit_in_bytes, 512 * 1024 * 1024);
        assert_eq!(resources.unified["pids.max"], "2048");

        let tiny = DriverSandboxTemplate {
            resources: Some(DriverResourceRequirements {
                cpu_limit: "1m".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(container_resources(&tiny, None).unwrap().cpu_quota, 1_000);

        for resources in [
            DriverResourceRequirements {
                cpu_request: "1".to_string(),
                ..Default::default()
            },
            DriverResourceRequirements {
                memory_request: "1Gi".to_string(),
                ..Default::default()
            },
            DriverResourceRequirements {
                cpu_limit: "-1".to_string(),
                ..Default::default()
            },
            DriverResourceRequirements {
                memory_limit: "1Zi".to_string(),
                ..Default::default()
            },
        ] {
            let template = DriverSandboxTemplate {
                resources: Some(resources),
                ..Default::default()
            };
            assert_eq!(
                container_resources(&template, None).unwrap_err().code(),
                tonic::Code::FailedPrecondition
            );
        }
    }

    #[test]
    fn selinux_levels_are_stable_distinct_categories() {
        let level = selinux_level("default", "sb-1");
        assert_eq!(level, selinux_level("default", "sb-1"));
        assert_ne!(level, selinux_level("default", "sb-2"));
        let categories = level.strip_prefix("s0:c").unwrap();
        let (low, high) = categories.split_once(",c").unwrap();
        assert!(low.parse::<u16>().unwrap() < high.parse::<u16>().unwrap());
        assert!(high.parse::<u16>().unwrap() < 1024);
    }

    #[test]
    fn labels_round_trip_the_sandbox_identity() {
        let labels = identity().labels(ROLE_SANDBOX);
        let sandbox = sandbox_from_labels(&labels).unwrap();
        assert_eq!(sandbox.id, "sb-123456789abcdef");
        assert_eq!(sandbox.name, "My Sandbox");
        assert_eq!(sandbox.workspace, "ws");
        assert_eq!(sandbox.namespace, "default");
        let selected = selector("default", Some(ROLE_SANDBOX), Some("sb-123456789abcdef"));
        assert!(
            selected
                .iter()
                .all(|(key, value)| labels.get(key) == Some(value))
        );
    }
}
