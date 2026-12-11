// SPDX-License-Identifier: Apache-2.0

//! Per-workspace shared supervisor provisioning and reconciliation for
//! `supervisor_topology = "workspace"` in managed workspace mode.
//!
//! Each managed workspace namespace (`openshell-<gateway-id>-<workspace>`) gets
//! its own supervisor `ServiceAccount`, workspace-scoped token `Secret`,
//! `Service`, `Deployment`, optional `PodDisruptionBudget`, and same-namespace
//! `NetworkPolicy`. No workspace supervisor holds credentials or network reach
//! for any other workspace.

use std::collections::BTreeMap;
use std::net::IpAddr;

use k8s_openapi::ByteString;
use k8s_openapi::api::apps::v1::{
    Deployment, DeploymentSpec, DeploymentStrategy, RollingUpdateDeployment,
};
use k8s_openapi::api::core::v1::{
    Capabilities, Container, ContainerPort, EmptyDirVolumeSource, EnvVar, EnvVarSource, KeyToPath,
    LocalObjectReference, ObjectFieldSelector, PodSecurityContext, PodSpec, PodTemplateSpec, Probe,
    ProjectedVolumeSource, ResourceRequirements, SeccompProfile, Secret, SecretVolumeSource,
    SecurityContext, Service, ServiceAccount, ServiceAccountTokenProjection, ServicePort,
    ServiceSpec, TCPSocketAction, Toleration, Volume, VolumeMount, VolumeProjection,
};
use k8s_openapi::api::networking::v1::{
    NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyIngressRule, NetworkPolicyPeer,
    NetworkPolicyPort, NetworkPolicySpec,
};
use k8s_openapi::api::policy::v1::{PodDisruptionBudget, PodDisruptionBudgetSpec};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::Error as KubeError;
use kube::api::{Api, ObjectMeta, Patch, PatchParams, PostParams};
use openshell_core::driver_utils::{
    LABEL_GATEWAY_ID, LABEL_MANAGED_BY, LABEL_MANAGED_BY_VALUE, LABEL_SANDBOX_WORKSPACE,
};
use openshell_supervisor_control::SupervisorCredential;
use tracing::{debug, info};

use crate::config::{
    KubernetesComputeConfig, KubernetesImagePullPolicy, SharedSupervisorConfig,
    WorkspaceSupervisorPoolConfig,
};
use crate::driver::{KUBE_API_TIMEOUT, KubernetesComputeDriver, KubernetesDriverError};
use crate::isolation::BOUNDARY_ROLE_LABEL;
use crate::sandbox_runtime::SupervisorClientTls;
use crate::shared_supervisor::{ANNOTATION_TOKEN_EXPIRES_AT, TOKEN_SECRET_KEY, write_token_secret};

pub const LABEL_COMPONENT: &str = "openshell.ai/component";
pub const LABEL_COMPONENT_WORKSPACE_SUPERVISOR: &str = "workspace-supervisor";
const HEALTH_PORT: i32 = 5501;
const TERMINATION_GRACE_PERIOD_SECONDS: i64 = 60;
const PROJECTED_TOKEN_AUDIENCE: &str = "openshell-supervisor";
const PROJECTED_TOKEN_EXPIRATION_SECONDS: i64 = 600;
const SUPERVISOR_TOKEN_MOUNT_PATH: &str = "/etc/openshell/supervisor-token";
const SUPERVISOR_IDENTITY_MOUNT_PATH: &str = "/var/run/secrets/openshell-supervisor";
const GATEWAY_CA_MOUNT_PATH: &str = "/var/run/secrets/openshell-tls";
const APP_TLS_MOUNT_PATH: &str = "/etc/openshell/app-tls";

/// Base labels every workspace supervisor Pod in this gateway carries. Used as
/// `HostAccount.required_pod_labels` so the gateway's `TokenReview` + live Pod
/// verifier proves the authenticating Pod is a managed workspace supervisor
/// owned by this gateway (in addition to matching its workspace label and
/// managed namespace).
pub fn workspace_supervisor_base_labels(gateway_id: &str) -> Vec<(String, String)> {
    vec![
        (
            LABEL_MANAGED_BY.to_string(),
            LABEL_MANAGED_BY_VALUE.to_string(),
        ),
        (LABEL_GATEWAY_ID.to_string(), gateway_id.to_string()),
        (
            LABEL_COMPONENT.to_string(),
            LABEL_COMPONENT_WORKSPACE_SUPERVISOR.to_string(),
        ),
    ]
}

/// Full selector and ownership labels applied to every per-workspace
/// supervisor resource.
pub fn workspace_supervisor_selector_labels(
    gateway_id: &str,
    workspace: &str,
) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    for (key, value) in workspace_supervisor_base_labels(gateway_id) {
        labels.insert(key, value);
    }
    labels.insert(LABEL_SANDBOX_WORKSPACE.to_string(), workspace.to_string());
    labels
}

/// Split a workspace-topology pool member ID (`<workspace>/<pod_name>`) into
/// its workspace and Pod name parts.
pub fn parse_workspace_member_id(member_id: &str) -> Option<(&str, &str)> {
    let (workspace, pod_name) = member_id.split_once('/')?;
    if workspace.is_empty() || pod_name.is_empty() || pod_name.contains('/') {
        return None;
    }
    Some((workspace, pod_name))
}

pub fn is_owned_by_workspace_supervisor(
    labels: Option<&BTreeMap<String, String>>,
    gateway_id: &str,
    workspace: &str,
) -> bool {
    let Some(labels) = labels else {
        return false;
    };
    labels.get(LABEL_MANAGED_BY).map(String::as_str) == Some(LABEL_MANAGED_BY_VALUE)
        && labels.get(LABEL_GATEWAY_ID).map(String::as_str) == Some(gateway_id)
        && labels.get(LABEL_COMPONENT).map(String::as_str)
            == Some(LABEL_COMPONENT_WORKSPACE_SUPERVISOR)
        && labels.get(LABEL_SANDBOX_WORKSPACE).map(String::as_str) == Some(workspace)
}

fn derived_secret_name(base: &str, suffix: &str) -> String {
    let max_base = 253usize.saturating_sub(suffix.len());
    let prefix = base
        .get(..max_base.min(base.len()))
        .unwrap_or(base)
        .trim_end_matches(['-', '.']);
    format!("{prefix}{suffix}")
}

pub fn workspace_supervisor_gateway_ca_secret_name(token_secret_name: &str) -> String {
    derived_secret_name(token_secret_name, "-gateway-ca")
}

pub fn workspace_supervisor_app_tls_secret_name(token_secret_name: &str) -> String {
    derived_secret_name(token_secret_name, "-app-tls")
}

pub fn workspace_supervisor_image_pull_secret_name(
    token_secret_name: &str,
    index: usize,
) -> String {
    derived_secret_name(token_secret_name, &format!("-pull-{index}"))
}

fn format_listen_host(listen_address: &str) -> String {
    match listen_address.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        Ok(IpAddr::V4(ip)) => ip.to_string(),
        Err(_) => listen_address.to_string(),
    }
}

fn extract_https_hostname(endpoint: &str) -> Option<String> {
    let rest = endpoint.strip_prefix("https://")?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(bracketed) = authority.strip_prefix('[') {
        let host = bracketed.split(']').next()?;
        (!host.is_empty()).then(|| host.to_string())
    } else {
        let host = authority.split(':').next()?;
        (!host.is_empty()).then(|| host.to_string())
    }
}

fn image_pull_policy_string(policy: KubernetesImagePullPolicy) -> &'static str {
    match policy {
        KubernetesImagePullPolicy::Always => "Always",
        KubernetesImagePullPolicy::IfNotPresent => "IfNotPresent",
        KubernetesImagePullPolicy::Never => "Never",
    }
}

pub fn workspace_supervisor_service_account(
    namespace: &str,
    service_account_name: &str,
    labels: &BTreeMap<String, String>,
) -> ServiceAccount {
    ServiceAccount {
        metadata: ObjectMeta {
            name: Some(service_account_name.to_string()),
            namespace: Some(namespace.to_string()),
            labels: Some(labels.clone()),
            ..ObjectMeta::default()
        },
        automount_service_account_token: Some(false),
        ..ServiceAccount::default()
    }
}

pub fn workspace_supervisor_token_secret(
    namespace: &str,
    secret_name: &str,
    credential: &SupervisorCredential,
    labels: &BTreeMap<String, String>,
) -> Secret {
    Secret {
        metadata: ObjectMeta {
            name: Some(secret_name.to_string()),
            namespace: Some(namespace.to_string()),
            labels: Some(labels.clone()),
            annotations: Some(BTreeMap::from([(
                ANNOTATION_TOKEN_EXPIRES_AT.to_string(),
                credential.expires_at.to_string(),
            )])),
            ..ObjectMeta::default()
        },
        string_data: Some(BTreeMap::from([(
            TOKEN_SECRET_KEY.to_string(),
            credential.token.expose_secret().to_string(),
        )])),
        ..Secret::default()
    }
}

pub fn workspace_supervisor_gateway_ca_secret(
    namespace: &str,
    secret_name: &str,
    ca_certificate: Vec<u8>,
    labels: &BTreeMap<String, String>,
) -> Secret {
    Secret {
        metadata: ObjectMeta {
            name: Some(secret_name.to_string()),
            namespace: Some(namespace.to_string()),
            labels: Some(labels.clone()),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([(
            "ca.crt".to_string(),
            ByteString(ca_certificate),
        )])),
        ..Secret::default()
    }
}

pub fn workspace_supervisor_copied_secret(
    namespace: &str,
    secret_name: &str,
    source: &Secret,
    labels: &BTreeMap<String, String>,
) -> Secret {
    Secret {
        metadata: ObjectMeta {
            name: Some(secret_name.to_string()),
            namespace: Some(namespace.to_string()),
            labels: Some(labels.clone()),
            ..ObjectMeta::default()
        },
        type_: source.type_.clone(),
        data: source.data.clone(),
        ..Secret::default()
    }
}

pub fn workspace_supervisor_service(
    namespace: &str,
    service_name: &str,
    runtime_port: u16,
    labels: &BTreeMap<String, String>,
) -> Service {
    Service {
        metadata: ObjectMeta {
            name: Some(service_name.to_string()),
            namespace: Some(namespace.to_string()),
            labels: Some(labels.clone()),
            ..ObjectMeta::default()
        },
        spec: Some(ServiceSpec {
            selector: Some(labels.clone()),
            ports: Some(vec![ServicePort {
                name: Some("runtime".to_string()),
                port: i32::from(runtime_port),
                target_port: Some(IntOrString::String("runtime".to_string())),
                protocol: Some("TCP".to_string()),
                ..ServicePort::default()
            }]),
            ..ServiceSpec::default()
        }),
        ..Service::default()
    }
}

pub fn workspace_supervisor_pdb(
    namespace: &str,
    name: &str,
    labels: &BTreeMap<String, String>,
) -> PodDisruptionBudget {
    PodDisruptionBudget {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(namespace.to_string()),
            labels: Some(labels.clone()),
            ..ObjectMeta::default()
        },
        spec: Some(PodDisruptionBudgetSpec {
            max_unavailable: Some(IntOrString::Int(1)),
            selector: Some(LabelSelector {
                match_labels: Some(labels.clone()),
                ..LabelSelector::default()
            }),
            ..PodDisruptionBudgetSpec::default()
        }),
        ..PodDisruptionBudget::default()
    }
}

/// `NetworkPolicy` inside the workspace namespace restricting ingress to the
/// workspace supervisor's runtime port solely to workload Pods in the same
/// namespace (`namespaceSelector` intentionally omitted).
pub fn workspace_supervisor_network_policy(
    namespace: &str,
    name: &str,
    runtime_port: u16,
    labels: &BTreeMap<String, String>,
) -> NetworkPolicy {
    NetworkPolicy {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(namespace.to_string()),
            labels: Some(labels.clone()),
            ..ObjectMeta::default()
        },
        spec: Some(NetworkPolicySpec {
            pod_selector: Some(LabelSelector {
                match_labels: Some(labels.clone()),
                ..LabelSelector::default()
            }),
            policy_types: Some(vec!["Ingress".to_string(), "Egress".to_string()]),
            ingress: Some(vec![NetworkPolicyIngressRule {
                from: Some(vec![NetworkPolicyPeer {
                    pod_selector: Some(LabelSelector {
                        match_labels: Some(BTreeMap::from([(
                            BOUNDARY_ROLE_LABEL.to_string(),
                            "workload".to_string(),
                        )])),
                        ..LabelSelector::default()
                    }),
                    ..NetworkPolicyPeer::default()
                }]),
                ports: Some(vec![NetworkPolicyPort {
                    protocol: Some("TCP".to_string()),
                    port: Some(IntOrString::Int(i32::from(runtime_port))),
                    ..NetworkPolicyPort::default()
                }]),
            }]),
            egress: Some(vec![NetworkPolicyEgressRule::default()]),
        }),
    }
}

pub struct WorkspaceSupervisorSecrets<'a> {
    pub image_pull_secrets: &'a [String],
    pub gateway_ca_secret: Option<&'a str>,
    pub app_tls_secret: Option<&'a str>,
}

#[allow(clippy::too_many_lines)]
pub fn workspace_supervisor_deployment(
    config: &KubernetesComputeConfig,
    shared: &SharedSupervisorConfig,
    pool: &WorkspaceSupervisorPoolConfig,
    workspace: &str,
    namespace: &str,
    secrets: &WorkspaceSupervisorSecrets<'_>,
) -> Deployment {
    let image_pull_secrets = secrets.image_pull_secrets;
    let gateway_ca_secret = secrets.gateway_ca_secret;
    let app_tls_secret = secrets.app_tls_secret;
    let labels = workspace_supervisor_selector_labels(&config.gateway_id, workspace);
    let listen_host = format_listen_host(&pool.listen_address);
    let service_account_name = shared
        .service_account_name
        .as_deref()
        .unwrap_or(&shared.service_name);

    let mut args = vec![
        "--mode=shared".to_string(),
        "--gateway-endpoint".to_string(),
        config.grpc_endpoint.clone(),
        "--address".to_string(),
        format!("{listen_host}:{HEALTH_PORT}"),
        "--token-file".to_string(),
        format!("{SUPERVISOR_TOKEN_MOUNT_PATH}/{TOKEN_SECRET_KEY}"),
        "--identity-token-file".to_string(),
        format!("{SUPERVISOR_IDENTITY_MOUNT_PATH}/token"),
        "--runtime-listen".to_string(),
        format!("{listen_host}:{}", shared.runtime_port),
        "--session-root".to_string(),
        "/run/openshell/sessions".to_string(),
    ];
    if let Some(ipv6_egress) = config.policy_dns_ipv6_egress {
        args.push("--policy-dns-ipv6-egress".to_string());
        args.push(ipv6_egress.as_str().to_string());
    }
    for prefix in &config.nat64_prefixes {
        args.push("--nat64-prefix".to_string());
        args.push(prefix.clone());
    }

    let mut env = Vec::new();
    if let Some(metrics_port) = pool.metrics_port {
        env.push(EnvVar {
            name: "OPENSHELL_METRICS_PORT".to_string(),
            value: Some(metrics_port.to_string()),
            ..EnvVar::default()
        });
    }
    let app = &config.sandbox_runtime.app_listener.common;
    if app.enabled {
        env.push(EnvVar {
            name: "OPENSHELL_APP_LISTENER_ENABLED".to_string(),
            value: Some("true".to_string()),
            ..EnvVar::default()
        });
        env.push(EnvVar {
            name: "OPENSHELL_APP_MAX_CONNECTIONS".to_string(),
            value: Some(app.max_connections.to_string()),
            ..EnvVar::default()
        });
        env.push(EnvVar {
            name: "OPENSHELL_APP_MAX_CONNECTIONS_PER_SANDBOX".to_string(),
            value: Some(app.max_connections_per_sandbox.to_string()),
            ..EnvVar::default()
        });
        env.push(EnvVar {
            name: "OPENSHELL_APP_LISTEN_ADDRESS".to_string(),
            value: Some(format!("{listen_host}:{}", app.port)),
            ..EnvVar::default()
        });
        env.push(EnvVar {
            name: "OPENSHELL_APP_BASE_URL".to_string(),
            value: app.base_url.clone(),
            ..EnvVar::default()
        });
        env.push(EnvVar {
            name: "OPENSHELL_APP_TLS_CERT".to_string(),
            value: Some(format!("{APP_TLS_MOUNT_PATH}/tls.crt")),
            ..EnvVar::default()
        });
        env.push(EnvVar {
            name: "OPENSHELL_APP_TLS_KEY".to_string(),
            value: Some(format!("{APP_TLS_MOUNT_PATH}/tls.key")),
            ..EnvVar::default()
        });
    }

    env.push(EnvVar {
        name: "OPENSHELL_ENDPOINT".to_string(),
        value: Some(config.grpc_endpoint.clone()),
        ..EnvVar::default()
    });
    env.push(EnvVar {
        name: "OPENSHELL_LOG_LEVEL".to_string(),
        value: Some("info".to_string()),
        ..EnvVar::default()
    });
    if gateway_ca_secret.is_some() {
        env.push(EnvVar {
            name: "OPENSHELL_TLS_CA".to_string(),
            value: Some(format!("{GATEWAY_CA_MOUNT_PATH}/ca.crt")),
            ..EnvVar::default()
        });
    }
    if let Some(server_name) = extract_https_hostname(&config.grpc_endpoint) {
        env.push(EnvVar {
            name: "OPENSHELL_GATEWAY_TLS_SERVER_NAME".to_string(),
            value: Some(server_name),
            ..EnvVar::default()
        });
    }
    // Workspace pool member IDs are `<workspace>/<pod_name>`, verified by the
    // gateway against the workspace-scoped JWT and the pod-bound TokenReview.
    env.push(EnvVar {
        name: "OPENSHELL_SUPERVISOR_WORKSPACE".to_string(),
        value: Some(workspace.to_string()),
        ..EnvVar::default()
    });
    env.push(EnvVar {
        name: "OPENSHELL_POD_NAME".to_string(),
        value_from: Some(EnvVarSource {
            field_ref: Some(ObjectFieldSelector {
                field_path: "metadata.name".to_string(),
                ..ObjectFieldSelector::default()
            }),
            ..EnvVarSource::default()
        }),
        ..EnvVar::default()
    });
    env.push(EnvVar {
        name: "OPENSHELL_SUPERVISOR_POOL_MEMBER_ID".to_string(),
        value: Some("$(OPENSHELL_SUPERVISOR_WORKSPACE)/$(OPENSHELL_POD_NAME)".to_string()),
        ..EnvVar::default()
    });
    env.push(EnvVar {
        name: "OPENSHELL_OTLP_METRICS_INSTANCE_ID".to_string(),
        value_from: Some(EnvVarSource {
            field_ref: Some(ObjectFieldSelector {
                field_path: "metadata.uid".to_string(),
                ..ObjectFieldSelector::default()
            }),
            ..EnvVarSource::default()
        }),
        ..EnvVar::default()
    });
    env.push(EnvVar {
        name: "OPENSHELL_SUPERVISOR_POOL_ADVERTISE_IP".to_string(),
        value_from: Some(EnvVarSource {
            field_ref: Some(ObjectFieldSelector {
                field_path: "status.podIP".to_string(),
                ..ObjectFieldSelector::default()
            }),
            ..EnvVarSource::default()
        }),
        ..EnvVar::default()
    });
    env.push(EnvVar {
        name: "OPENSHELL_SUPERVISOR_POOL_MAX_INSTANCES".to_string(),
        value: Some(pool.max_instances_per_member.to_string()),
        ..EnvVar::default()
    });

    let mut ports = Vec::new();
    if let Some(metrics_port) = pool.metrics_port {
        ports.push(ContainerPort {
            name: Some("metrics".to_string()),
            container_port: i32::from(metrics_port),
            protocol: Some("TCP".to_string()),
            ..ContainerPort::default()
        });
    }
    if app.enabled {
        ports.push(ContainerPort {
            name: Some("app".to_string()),
            container_port: i32::from(app.port),
            protocol: Some("TCP".to_string()),
            ..ContainerPort::default()
        });
    }
    ports.push(ContainerPort {
        name: Some("runtime".to_string()),
        container_port: i32::from(shared.runtime_port),
        protocol: Some("TCP".to_string()),
        ..ContainerPort::default()
    });
    ports.push(ContainerPort {
        name: Some("health".to_string()),
        container_port: HEALTH_PORT,
        protocol: Some("TCP".to_string()),
        ..ContainerPort::default()
    });

    let mut volume_mounts = Vec::new();
    let mut volumes = Vec::new();
    if let Some(app_secret_name) = app_tls_secret {
        volume_mounts.push(VolumeMount {
            name: "app-tls".to_string(),
            mount_path: APP_TLS_MOUNT_PATH.to_string(),
            read_only: Some(true),
            ..VolumeMount::default()
        });
        volumes.push(Volume {
            name: "app-tls".to_string(),
            secret: Some(SecretVolumeSource {
                secret_name: Some(app_secret_name.to_string()),
                ..SecretVolumeSource::default()
            }),
            ..Volume::default()
        });
    }
    volume_mounts.push(VolumeMount {
        name: "run".to_string(),
        mount_path: "/run/openshell".to_string(),
        ..VolumeMount::default()
    });
    volume_mounts.push(VolumeMount {
        name: "logs".to_string(),
        mount_path: "/var/log".to_string(),
        ..VolumeMount::default()
    });
    volume_mounts.push(VolumeMount {
        name: "supervisor-token".to_string(),
        mount_path: SUPERVISOR_TOKEN_MOUNT_PATH.to_string(),
        read_only: Some(true),
        ..VolumeMount::default()
    });
    volume_mounts.push(VolumeMount {
        name: "identity".to_string(),
        mount_path: SUPERVISOR_IDENTITY_MOUNT_PATH.to_string(),
        read_only: Some(true),
        ..VolumeMount::default()
    });
    volumes.push(Volume {
        name: "run".to_string(),
        empty_dir: Some(EmptyDirVolumeSource::default()),
        ..Volume::default()
    });
    volumes.push(Volume {
        name: "logs".to_string(),
        empty_dir: Some(EmptyDirVolumeSource::default()),
        ..Volume::default()
    });
    volumes.push(Volume {
        name: "supervisor-token".to_string(),
        secret: Some(SecretVolumeSource {
            secret_name: Some(shared.token_secret_name.clone()),
            ..SecretVolumeSource::default()
        }),
        ..Volume::default()
    });
    volumes.push(Volume {
        name: "identity".to_string(),
        projected: Some(ProjectedVolumeSource {
            sources: Some(vec![VolumeProjection {
                service_account_token: Some(ServiceAccountTokenProjection {
                    audience: Some(PROJECTED_TOKEN_AUDIENCE.to_string()),
                    expiration_seconds: Some(PROJECTED_TOKEN_EXPIRATION_SECONDS),
                    path: "token".to_string(),
                }),
                ..VolumeProjection::default()
            }]),
            ..ProjectedVolumeSource::default()
        }),
        ..Volume::default()
    });
    if let Some(ca_secret_name) = gateway_ca_secret {
        volume_mounts.push(VolumeMount {
            name: "gateway-ca".to_string(),
            mount_path: GATEWAY_CA_MOUNT_PATH.to_string(),
            read_only: Some(true),
            ..VolumeMount::default()
        });
        volumes.push(Volume {
            name: "gateway-ca".to_string(),
            secret: Some(SecretVolumeSource {
                secret_name: Some(ca_secret_name.to_string()),
                items: Some(vec![KeyToPath {
                    key: "ca.crt".to_string(),
                    path: "ca.crt".to_string(),
                    ..KeyToPath::default()
                }]),
                ..SecretVolumeSource::default()
            }),
            ..Volume::default()
        });
    }

    let resources = if pool.resource_requests.is_empty() && pool.resource_limits.is_empty() {
        None
    } else {
        Some(ResourceRequirements {
            requests: (!pool.resource_requests.is_empty()).then(|| {
                pool.resource_requests
                    .iter()
                    .map(|(k, v)| (k.clone(), Quantity(v.clone())))
                    .collect()
            }),
            limits: (!pool.resource_limits.is_empty()).then(|| {
                pool.resource_limits
                    .iter()
                    .map(|(k, v)| (k.clone(), Quantity(v.clone())))
                    .collect()
            }),
            ..ResourceRequirements::default()
        })
    };

    let pod_security_context = PodSecurityContext {
        run_as_non_root: Some(pool.run_as_non_root),
        run_as_user: pool.run_as_user,
        run_as_group: pool.run_as_group,
        fs_group: pool.fs_group,
        seccomp_profile: Some(SeccompProfile {
            type_: "RuntimeDefault".to_string(),
            localhost_profile: None,
        }),
        ..PodSecurityContext::default()
    };

    let tolerations = (!pool.tolerations.is_empty()).then(|| {
        pool.tolerations
            .iter()
            .map(|tol| Toleration {
                key: tol.key.clone(),
                operator: tol.operator.clone(),
                value: tol.value.clone(),
                effect: tol.effect.clone(),
                toleration_seconds: tol.toleration_seconds,
            })
            .collect()
    });

    let image_pull_secret_refs = (!image_pull_secrets.is_empty()).then(|| {
        image_pull_secrets
            .iter()
            .map(|name| LocalObjectReference { name: name.clone() })
            .collect()
    });

    let probe = Probe {
        tcp_socket: Some(TCPSocketAction {
            port: IntOrString::String("health".to_string()),
            ..TCPSocketAction::default()
        }),
        ..Probe::default()
    };

    Deployment {
        metadata: ObjectMeta {
            name: Some(shared.service_name.clone()),
            namespace: Some(namespace.to_string()),
            labels: Some(labels.clone()),
            ..ObjectMeta::default()
        },
        spec: Some(DeploymentSpec {
            replicas: Some(pool.replicas),
            strategy: Some(DeploymentStrategy {
                type_: Some("RollingUpdate".to_string()),
                rolling_update: Some(RollingUpdateDeployment {
                    max_surge: Some(IntOrString::Int(1)),
                    max_unavailable: Some(IntOrString::Int(0)),
                }),
            }),
            selector: LabelSelector {
                match_labels: Some(labels.clone()),
                ..LabelSelector::default()
            },
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(labels),
                    ..ObjectMeta::default()
                }),
                spec: Some(PodSpec {
                    service_account_name: Some(service_account_name.to_string()),
                    automount_service_account_token: Some(false),
                    enable_service_links: Some(false),
                    termination_grace_period_seconds: Some(TERMINATION_GRACE_PERIOD_SECONDS),
                    image_pull_secrets: image_pull_secret_refs,
                    security_context: Some(pod_security_context),
                    node_selector: (!pool.node_selector.is_empty())
                        .then(|| pool.node_selector.clone()),
                    tolerations,
                    priority_class_name: pool.priority_class_name.clone(),
                    containers: vec![Container {
                        name: "supervisor".to_string(),
                        image: Some(config.supervisor_image.clone()),
                        image_pull_policy: Some(
                            image_pull_policy_string(
                                config
                                    .supervisor_image_pull_policy
                                    .unwrap_or(KubernetesImagePullPolicy::IfNotPresent),
                            )
                            .to_string(),
                        ),
                        args: Some(args),
                        env: Some(env),
                        ports: Some(ports),
                        security_context: Some(SecurityContext {
                            allow_privilege_escalation: Some(false),
                            read_only_root_filesystem: Some(true),
                            capabilities: Some(Capabilities {
                                drop: Some(vec!["ALL".to_string()]),
                                ..Capabilities::default()
                            }),
                            ..SecurityContext::default()
                        }),
                        resources,
                        readiness_probe: Some(probe.clone()),
                        liveness_probe: Some(probe),
                        volume_mounts: Some(volume_mounts),
                        ..Container::default()
                    }],
                    volumes: Some(volumes),
                    ..PodSpec::default()
                }),
            },
            ..DeploymentSpec::default()
        }),
        ..Deployment::default()
    }
}

impl KubernetesComputeDriver {
    /// Ensure the per-workspace shared supervisor `ServiceAccount`, token
    /// `Secret`, TLS/pull `Secret` copies, `Service`, `Deployment`, optional
    /// `PodDisruptionBudget`, and optional `NetworkPolicy` exist and are owned
    /// by this gateway and workspace.
    ///
    /// Existing `Deployment` replica counts are preserved across reconciles so
    /// operators can scale individual workspace pools with `kubectl scale`.
    pub(crate) async fn ensure_workspace_supervisor(
        &self,
        workspace: &str,
        namespace: &str,
    ) -> Result<(), KubernetesDriverError> {
        let shared = self.shared_supervisor.as_ref().ok_or_else(|| {
            KubernetesDriverError::Precondition(
                "workspace supervisor topology requires a configured shared_supervisor".to_string(),
            )
        })?;
        let shared_cfg = shared.config();
        let pool = shared_cfg.effective_workspace_pool();
        let labels = workspace_supervisor_selector_labels(&self.config.gateway_id, workspace);

        let sa_name = shared_cfg.service_account_name.as_deref().ok_or_else(|| {
            KubernetesDriverError::Precondition(
                "workspace supervisor topology requires shared_supervisor.service_account_name"
                    .to_string(),
            )
        })?;
        self.ensure_workspace_supervisor_sa(workspace, namespace, sa_name, &labels)
            .await?;

        self.ensure_workspace_supervisor_token_secret(workspace, namespace, shared, &labels)
            .await?;

        let gateway_ca_secret = self
            .ensure_workspace_supervisor_gateway_ca(workspace, namespace, shared_cfg, &labels)
            .await?;

        let app_tls_secret = self
            .ensure_workspace_supervisor_app_tls(workspace, namespace, shared_cfg, &labels)
            .await?;

        let image_pull_secrets = self
            .ensure_workspace_supervisor_image_pull_secrets(
                workspace, namespace, shared_cfg, &labels,
            )
            .await?;

        self.ensure_workspace_supervisor_service(
            workspace,
            namespace,
            &shared_cfg.service_name,
            shared_cfg.runtime_port,
            &labels,
        )
        .await?;

        let deployment = workspace_supervisor_deployment(
            &self.config,
            shared_cfg,
            &pool,
            workspace,
            namespace,
            &WorkspaceSupervisorSecrets {
                image_pull_secrets: &image_pull_secrets,
                gateway_ca_secret: gateway_ca_secret.as_deref(),
                app_tls_secret: app_tls_secret.as_deref(),
            },
        );
        self.ensure_workspace_supervisor_deployment(workspace, namespace, deployment)
            .await?;

        if pool.pod_disruption_budget_enabled {
            let pdb = workspace_supervisor_pdb(namespace, &shared_cfg.service_name, &labels);
            self.ensure_workspace_supervisor_pdb(workspace, namespace, pdb)
                .await?;
        }

        if pool.network_policy_enabled {
            let policy = workspace_supervisor_network_policy(
                namespace,
                &shared_cfg.service_name,
                shared_cfg.runtime_port,
                &labels,
            );
            self.ensure_workspace_supervisor_network_policy(workspace, namespace, policy)
                .await?;
        }

        Ok(())
    }

    async fn ensure_workspace_supervisor_sa(
        &self,
        workspace: &str,
        namespace: &str,
        sa_name: &str,
        labels: &BTreeMap<String, String>,
    ) -> Result<(), KubernetesDriverError> {
        let sa_api: Api<ServiceAccount> = Api::namespaced(self.client.clone(), namespace);
        let sa = workspace_supervisor_service_account(namespace, sa_name, labels);
        match tokio::time::timeout(KUBE_API_TIMEOUT, sa_api.create(&PostParams::default(), &sa))
            .await
        {
            Ok(Ok(_)) => {
                info!(
                    namespace = %namespace,
                    workspace = %workspace,
                    service_account = %sa_name,
                    "created workspace supervisor ServiceAccount"
                );
                Ok(())
            }
            Ok(Err(KubeError::Api(api))) if api.code == 409 => {
                let existing = match tokio::time::timeout(KUBE_API_TIMEOUT, sa_api.get(sa_name))
                    .await
                {
                    Ok(Ok(sa)) => sa,
                    Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => {
                        return Err(KubernetesDriverError::Message(format!(
                            "timeout reading workspace supervisor ServiceAccount {sa_name} in {namespace}"
                        )));
                    }
                };
                if !is_owned_by_workspace_supervisor(
                    existing.metadata.labels.as_ref(),
                    &self.config.gateway_id,
                    workspace,
                ) {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "ServiceAccount {sa_name} in {namespace} exists but is not owned by this gateway's workspace supervisor"
                    )));
                }
                debug!(
                    namespace = %namespace,
                    workspace = %workspace,
                    service_account = %sa_name,
                    "workspace supervisor ServiceAccount already exists"
                );
                Ok(())
            }
            Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout creating workspace supervisor ServiceAccount {sa_name} in {namespace}"
            ))),
        }
    }

    async fn ensure_workspace_supervisor_token_secret(
        &self,
        workspace: &str,
        namespace: &str,
        shared: &crate::shared_supervisor::SharedSupervisor,
        labels: &BTreeMap<String, String>,
    ) -> Result<(), KubernetesDriverError> {
        let secret_name = &shared.config().token_secret_name;
        let secrets: Api<Secret> = Api::namespaced(self.client.clone(), namespace);

        if shared.workspace_token_fresh(workspace) {
            match tokio::time::timeout(KUBE_API_TIMEOUT, secrets.get_opt(secret_name)).await {
                Ok(Ok(Some(existing))) => {
                    if !is_owned_by_workspace_supervisor(
                        existing.metadata.labels.as_ref(),
                        &self.config.gateway_id,
                        workspace,
                    ) {
                        return Err(KubernetesDriverError::Precondition(format!(
                            "Secret {secret_name} in {namespace} exists but is not owned by this gateway's workspace supervisor"
                        )));
                    }
                    return Ok(());
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                Err(_) => {
                    return Err(KubernetesDriverError::Message(format!(
                        "timeout inspecting workspace supervisor token Secret {secret_name} in {namespace}"
                    )));
                }
            }
        }

        let credential = shared
            .supervision()
            .controller()
            .mint_workspace_credential(workspace)
            .map_err(KubernetesDriverError::Precondition)?;
        let secret = workspace_supervisor_token_secret(namespace, secret_name, &credential, labels);

        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            secrets.create(&PostParams::default(), &secret),
        )
        .await
        {
            Ok(Ok(_)) => {
                shared.record_workspace_token(workspace, namespace, credential.expires_at);
                info!(
                    namespace = %namespace,
                    workspace = %workspace,
                    secret = %secret_name,
                    expires_at = credential.expires_at,
                    "created workspace supervisor token Secret"
                );
                Ok(())
            }
            Ok(Err(KubeError::Api(api))) if api.code == 409 => {
                let existing = match tokio::time::timeout(
                    KUBE_API_TIMEOUT,
                    secrets.get(secret_name),
                )
                .await
                {
                    Ok(Ok(existing)) => existing,
                    Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => {
                        return Err(KubernetesDriverError::Message(format!(
                            "timeout reading workspace supervisor token Secret {secret_name} in {namespace}"
                        )));
                    }
                };
                if !is_owned_by_workspace_supervisor(
                    existing.metadata.labels.as_ref(),
                    &self.config.gateway_id,
                    workspace,
                ) {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "Secret {secret_name} in {namespace} exists but is not owned by this gateway's workspace supervisor"
                    )));
                }
                write_token_secret(&secrets, secret_name, &credential)
                    .await
                    .map_err(KubernetesDriverError::Message)?;
                shared.record_workspace_token(workspace, namespace, credential.expires_at);
                Ok(())
            }
            Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout creating workspace supervisor token Secret {secret_name} in {namespace}"
            ))),
        }
    }

    async fn ensure_workspace_supervisor_gateway_ca(
        &self,
        workspace: &str,
        namespace: &str,
        shared_cfg: &SharedSupervisorConfig,
        labels: &BTreeMap<String, String>,
    ) -> Result<Option<String>, KubernetesDriverError> {
        let ca_cert = match self.config.supervisor_client_tls() {
            SupervisorClientTls::Disabled => return Ok(None),
            SupervisorClientTls::Bootstrap => {
                let Some(material) = self.read_client_tls_material().await? else {
                    return Ok(None);
                };
                material.ca_certificate
            }
            SupervisorClientTls::Secret(name) => {
                let source = self.read_source_secret(name).await?;
                source
                    .data
                    .and_then(|mut data| data.remove("ca.crt"))
                    .map(|value| value.0)
                    .ok_or_else(|| {
                        KubernetesDriverError::Precondition(format!(
                            "Secret {name} in {} has no ca.crt",
                            self.config.namespace
                        ))
                    })?
            }
        };
        let target_name =
            workspace_supervisor_gateway_ca_secret_name(&shared_cfg.token_secret_name);
        let secret =
            workspace_supervisor_gateway_ca_secret(namespace, &target_name, ca_cert, labels);
        self.upsert_owned_workspace_secret(workspace, namespace, &target_name, &secret)
            .await?;
        Ok(Some(target_name))
    }

    async fn ensure_workspace_supervisor_app_tls(
        &self,
        workspace: &str,
        namespace: &str,
        shared_cfg: &SharedSupervisorConfig,
        labels: &BTreeMap<String, String>,
    ) -> Result<Option<String>, KubernetesDriverError> {
        if !self.config.sandbox_runtime.app_listener.common.enabled {
            return Ok(None);
        }
        let source_name = &self.config.sandbox_runtime.app_listener.tls_secret_name;
        let source = self.read_source_secret(source_name).await?;
        let target_name = workspace_supervisor_app_tls_secret_name(&shared_cfg.token_secret_name);
        let copy = workspace_supervisor_copied_secret(namespace, &target_name, &source, labels);
        self.upsert_owned_workspace_secret(workspace, namespace, &target_name, &copy)
            .await?;
        Ok(Some(target_name))
    }

    async fn ensure_workspace_supervisor_image_pull_secrets(
        &self,
        workspace: &str,
        namespace: &str,
        shared_cfg: &SharedSupervisorConfig,
        labels: &BTreeMap<String, String>,
    ) -> Result<Vec<String>, KubernetesDriverError> {
        let mut target_names = Vec::with_capacity(self.config.image_pull_secrets.len());
        for (index, source_name) in self.config.image_pull_secrets.iter().enumerate() {
            let source = self.read_source_secret(source_name).await?;
            let target_name =
                workspace_supervisor_image_pull_secret_name(&shared_cfg.token_secret_name, index);
            let copy = workspace_supervisor_copied_secret(namespace, &target_name, &source, labels);
            self.upsert_owned_workspace_secret(workspace, namespace, &target_name, &copy)
                .await?;
            target_names.push(target_name);
        }
        Ok(target_names)
    }

    async fn upsert_owned_workspace_secret(
        &self,
        workspace: &str,
        namespace: &str,
        secret_name: &str,
        secret: &Secret,
    ) -> Result<(), KubernetesDriverError> {
        let secrets: Api<Secret> = Api::namespaced(self.client.clone(), namespace);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            secrets.create(&PostParams::default(), secret),
        )
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(KubeError::Api(api))) if api.code == 409 => {
                let existing = match tokio::time::timeout(
                    KUBE_API_TIMEOUT,
                    secrets.get(secret_name),
                )
                .await
                {
                    Ok(Ok(existing)) => existing,
                    Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => {
                        return Err(KubernetesDriverError::Message(format!(
                            "timeout reading workspace supervisor Secret {secret_name} in {namespace}"
                        )));
                    }
                };
                if !is_owned_by_workspace_supervisor(
                    existing.metadata.labels.as_ref(),
                    &self.config.gateway_id,
                    workspace,
                ) {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "Secret {secret_name} in {namespace} exists but is not owned by this gateway's workspace supervisor"
                    )));
                }
                let patch = Secret {
                    metadata: ObjectMeta {
                        labels: secret.metadata.labels.clone(),
                        ..ObjectMeta::default()
                    },
                    data: secret.data.clone(),
                    ..Secret::default()
                };
                match tokio::time::timeout(
                    KUBE_API_TIMEOUT,
                    secrets.patch(secret_name, &PatchParams::default(), &Patch::Merge(&patch)),
                )
                .await
                {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => Err(KubernetesDriverError::Message(format!(
                        "timeout patching workspace supervisor Secret {secret_name} in {namespace}"
                    ))),
                }
            }
            Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout creating workspace supervisor Secret {secret_name} in {namespace}"
            ))),
        }
    }

    async fn ensure_workspace_supervisor_service(
        &self,
        workspace: &str,
        namespace: &str,
        service_name: &str,
        runtime_port: u16,
        labels: &BTreeMap<String, String>,
    ) -> Result<(), KubernetesDriverError> {
        let services: Api<Service> = Api::namespaced(self.client.clone(), namespace);
        let desired = workspace_supervisor_service(namespace, service_name, runtime_port, labels);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            services.create(&PostParams::default(), &desired),
        )
        .await
        {
            Ok(Ok(_)) => {
                info!(
                    namespace = %namespace,
                    workspace = %workspace,
                    service = %service_name,
                    "created workspace supervisor Service"
                );
                Ok(())
            }
            Ok(Err(KubeError::Api(api))) if api.code == 409 => {
                let existing = match tokio::time::timeout(
                    KUBE_API_TIMEOUT,
                    services.get(service_name),
                )
                .await
                {
                    Ok(Ok(svc)) => svc,
                    Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => {
                        return Err(KubernetesDriverError::Message(format!(
                            "timeout reading workspace supervisor Service {service_name} in {namespace}"
                        )));
                    }
                };
                if !is_owned_by_workspace_supervisor(
                    existing.metadata.labels.as_ref(),
                    &self.config.gateway_id,
                    workspace,
                ) {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "Service {service_name} in {namespace} exists but is not owned by this gateway's workspace supervisor"
                    )));
                }
                let patch = Service {
                    metadata: ObjectMeta {
                        labels: desired.metadata.labels.clone(),
                        ..ObjectMeta::default()
                    },
                    spec: desired.spec,
                    ..Service::default()
                };
                match tokio::time::timeout(
                    KUBE_API_TIMEOUT,
                    services.patch(service_name, &PatchParams::default(), &Patch::Merge(&patch)),
                )
                .await
                {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => Err(KubernetesDriverError::Message(format!(
                        "timeout patching workspace supervisor Service {service_name} in {namespace}"
                    ))),
                }
            }
            Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout creating workspace supervisor Service {service_name} in {namespace}"
            ))),
        }
    }

    async fn ensure_workspace_supervisor_deployment(
        &self,
        workspace: &str,
        namespace: &str,
        mut desired: Deployment,
    ) -> Result<(), KubernetesDriverError> {
        let name = desired
            .metadata
            .name
            .clone()
            .unwrap_or_else(|| "openshell-supervisor".to_string());
        let deployments: Api<Deployment> = Api::namespaced(self.client.clone(), namespace);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            deployments.create(&PostParams::default(), &desired),
        )
        .await
        {
            Ok(Ok(_)) => {
                info!(
                    namespace = %namespace,
                    workspace = %workspace,
                    deployment = %name,
                    "created workspace supervisor Deployment"
                );
                Ok(())
            }
            Ok(Err(KubeError::Api(api))) if api.code == 409 => {
                let existing = match tokio::time::timeout(KUBE_API_TIMEOUT, deployments.get(&name))
                    .await
                {
                    Ok(Ok(existing)) => existing,
                    Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => {
                        return Err(KubernetesDriverError::Message(format!(
                            "timeout reading workspace supervisor Deployment {name} in {namespace}"
                        )));
                    }
                };
                if !is_owned_by_workspace_supervisor(
                    existing.metadata.labels.as_ref(),
                    &self.config.gateway_id,
                    workspace,
                ) {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "Deployment {name} in {namespace} exists but is not owned by this gateway's workspace supervisor"
                    )));
                }
                // Preserve live replica count so manual `kubectl scale` on an
                // individual workspace Deployment survives later reconciles.
                if let (Some(existing_replicas), Some(spec)) = (
                    existing.spec.as_ref().and_then(|spec| spec.replicas),
                    desired.spec.as_mut(),
                ) {
                    spec.replicas = Some(existing_replicas);
                }
                let patch = Deployment {
                    metadata: ObjectMeta {
                        labels: desired.metadata.labels,
                        ..ObjectMeta::default()
                    },
                    spec: desired.spec,
                    ..Deployment::default()
                };
                match tokio::time::timeout(
                    KUBE_API_TIMEOUT,
                    deployments.patch(&name, &PatchParams::default(), &Patch::Merge(&patch)),
                )
                .await
                {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => Err(KubernetesDriverError::Message(format!(
                        "timeout patching workspace supervisor Deployment {name} in {namespace}"
                    ))),
                }
            }
            Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout creating workspace supervisor Deployment {name} in {namespace}"
            ))),
        }
    }

    async fn ensure_workspace_supervisor_pdb(
        &self,
        workspace: &str,
        namespace: &str,
        desired: PodDisruptionBudget,
    ) -> Result<(), KubernetesDriverError> {
        let name = desired
            .metadata
            .name
            .clone()
            .unwrap_or_else(|| "openshell-supervisor".to_string());
        let pdbs: Api<PodDisruptionBudget> = Api::namespaced(self.client.clone(), namespace);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            pdbs.create(&PostParams::default(), &desired),
        )
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(KubeError::Api(api))) if api.code == 409 => {
                let existing = match tokio::time::timeout(KUBE_API_TIMEOUT, pdbs.get(&name)).await {
                    Ok(Ok(existing)) => existing,
                    Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => {
                        return Err(KubernetesDriverError::Message(format!(
                            "timeout reading workspace supervisor PodDisruptionBudget {name} in {namespace}"
                        )));
                    }
                };
                if !is_owned_by_workspace_supervisor(
                    existing.metadata.labels.as_ref(),
                    &self.config.gateway_id,
                    workspace,
                ) {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "PodDisruptionBudget {name} in {namespace} exists but is not owned by this gateway's workspace supervisor"
                    )));
                }
                let patch = PodDisruptionBudget {
                    metadata: ObjectMeta {
                        labels: desired.metadata.labels,
                        ..ObjectMeta::default()
                    },
                    spec: desired.spec,
                    ..PodDisruptionBudget::default()
                };
                match tokio::time::timeout(
                    KUBE_API_TIMEOUT,
                    pdbs.patch(&name, &PatchParams::default(), &Patch::Merge(&patch)),
                )
                .await
                {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => Err(KubernetesDriverError::Message(format!(
                        "timeout patching workspace supervisor PodDisruptionBudget {name} in {namespace}"
                    ))),
                }
            }
            Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout creating workspace supervisor PodDisruptionBudget {name} in {namespace}"
            ))),
        }
    }

    async fn ensure_workspace_supervisor_network_policy(
        &self,
        workspace: &str,
        namespace: &str,
        desired: NetworkPolicy,
    ) -> Result<(), KubernetesDriverError> {
        let name = desired
            .metadata
            .name
            .clone()
            .unwrap_or_else(|| "openshell-supervisor".to_string());
        let policies: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), namespace);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            policies.create(&PostParams::default(), &desired),
        )
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(KubeError::Api(api))) if api.code == 409 => {
                let existing = match tokio::time::timeout(KUBE_API_TIMEOUT, policies.get(&name))
                    .await
                {
                    Ok(Ok(existing)) => existing,
                    Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => {
                        return Err(KubernetesDriverError::Message(format!(
                            "timeout reading workspace supervisor NetworkPolicy {name} in {namespace}"
                        )));
                    }
                };
                if !is_owned_by_workspace_supervisor(
                    existing.metadata.labels.as_ref(),
                    &self.config.gateway_id,
                    workspace,
                ) {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "NetworkPolicy {name} in {namespace} exists but is not owned by this gateway's workspace supervisor"
                    )));
                }
                let patch = NetworkPolicy {
                    metadata: ObjectMeta {
                        labels: desired.metadata.labels,
                        ..ObjectMeta::default()
                    },
                    spec: desired.spec,
                };
                match tokio::time::timeout(
                    KUBE_API_TIMEOUT,
                    policies.patch(&name, &PatchParams::default(), &Patch::Merge(&patch)),
                )
                .await
                {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => Err(KubernetesDriverError::Message(format!(
                        "timeout patching workspace supervisor NetworkPolicy {name} in {namespace}"
                    ))),
                }
            }
            Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout creating workspace supervisor NetworkPolicy {name} in {namespace}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use http::{Request, Response, StatusCode};
    use http_body_util::BodyExt as _;
    use kube::Client;
    use kube::client::Body;
    use openshell_supervisor_control::{SharedSupervision, WorkspaceCredentialMinter};
    use tower::service_fn;

    use crate::config::{SupervisorTopology, WorkspaceMode, WorkspaceSupervisorToleration};
    use crate::shared_supervisor::SharedSupervisor;

    struct FakeMinter;

    impl WorkspaceCredentialMinter for FakeMinter {
        fn mint_workspace_credential(
            &self,
            workspace: &str,
        ) -> Result<SupervisorCredential, String> {
            Ok(SupervisorCredential {
                token: openshell_core::jwt::SecretJwt::parse(format!("header.payload.{workspace}"))
                    .unwrap(),
                expires_at: openshell_core::time::now_ms() / 1000 + 3600,
            })
        }
    }

    fn workspace_config() -> (KubernetesComputeConfig, SharedSupervisorConfig) {
        let shared = SharedSupervisorConfig {
            service_name: "openshell-supervisor".to_string(),
            service_namespace: "openshell".to_string(),
            runtime_port: 5500,
            token_secret_name: "openshell-supervisor-token".to_string(),
            service_account_name: Some("openshell-supervisor".to_string()),
            require_identity_token: true,
            workspace_pool: Some(WorkspaceSupervisorPoolConfig {
                replicas: 2,
                max_instances_per_member: 64,
                listen_address: "::".to_string(),
                metrics_port: Some(9090),
                priority_class_name: Some("high-priority".to_string()),
                node_selector: BTreeMap::from([("pool".to_string(), "supervisors".to_string())]),
                tolerations: vec![WorkspaceSupervisorToleration {
                    key: Some("dedicated".to_string()),
                    operator: Some("Equal".to_string()),
                    value: Some("openshell".to_string()),
                    effect: Some("NoSchedule".to_string()),
                    toleration_seconds: None,
                }],
                resource_requests: BTreeMap::from([("cpu".to_string(), "250m".to_string())]),
                resource_limits: BTreeMap::from([("memory".to_string(), "512Mi".to_string())]),
                ..WorkspaceSupervisorPoolConfig::default()
            }),
        };
        let config = KubernetesComputeConfig {
            gateway_id: "gw1".to_string(),
            namespace: "openshell".to_string(),
            workspace_mode: WorkspaceMode::Managed,
            grpc_endpoint: "https://openshell.openshell.svc.cluster.local:8080".to_string(),
            supervisor_image: "ghcr.io/openshell/supervisor:v1".to_string(),
            client_tls_secret_name: "openshell-client-tls".to_string(),
            supervisor_topology: Some(SupervisorTopology::Workspace),
            shared_supervisor: Some(shared.clone()),
            ..KubernetesComputeConfig::default()
        };
        (config, shared)
    }

    #[test]
    fn deployment_manifest_binds_member_id_to_workspace_and_pod() {
        let (config, shared) = workspace_config();
        let pool = shared.effective_workspace_pool();
        let deployment = workspace_supervisor_deployment(
            &config,
            &shared,
            &pool,
            "team-a",
            "openshell-gw1-team-a",
            &WorkspaceSupervisorSecrets {
                image_pull_secrets: &["openshell-supervisor-token-pull-0".to_string()],
                gateway_ca_secret: Some("openshell-supervisor-token-gateway-ca"),
                app_tls_secret: None,
            },
        );

        let spec = deployment.spec.unwrap();
        assert_eq!(spec.replicas, Some(2));
        let pod_spec = spec.template.spec.unwrap();
        assert_eq!(
            pod_spec.service_account_name.as_deref(),
            Some("openshell-supervisor")
        );
        assert_eq!(pod_spec.automount_service_account_token, Some(false));
        assert_eq!(pod_spec.termination_grace_period_seconds, Some(60));
        assert_eq!(
            pod_spec.priority_class_name.as_deref(),
            Some("high-priority")
        );

        let container = &pod_spec.containers[0];
        let args = container.args.as_ref().unwrap();
        assert!(args.iter().any(|arg| arg == "--mode=shared"));
        assert!(args.iter().any(|arg| arg == "[::]:5500"));
        assert!(args.iter().any(|arg| arg == "[::]:5501"));
        assert!(!args.iter().any(|arg| arg == "--node-supervisor"));

        let env_map: BTreeMap<&str, Option<&str>> = container
            .env
            .as_ref()
            .unwrap()
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_deref()))
            .collect();
        assert_eq!(env_map["OPENSHELL_SUPERVISOR_WORKSPACE"], Some("team-a"));
        assert_eq!(
            env_map["OPENSHELL_SUPERVISOR_POOL_MEMBER_ID"],
            Some("$(OPENSHELL_SUPERVISOR_WORKSPACE)/$(OPENSHELL_POD_NAME)")
        );
        assert_eq!(
            env_map["OPENSHELL_SUPERVISOR_POOL_MAX_INSTANCES"],
            Some("64")
        );
        assert_eq!(
            env_map["OPENSHELL_GATEWAY_TLS_SERVER_NAME"],
            Some("openshell.openshell.svc.cluster.local")
        );
        assert_eq!(
            env_map["OPENSHELL_TLS_CA"],
            Some("/var/run/secrets/openshell-tls/ca.crt")
        );
        assert_eq!(env_map["OPENSHELL_METRICS_PORT"], Some("9090"));
    }

    #[test]
    fn network_policy_allows_only_same_namespace_workloads() {
        let labels = workspace_supervisor_selector_labels("gw1", "team-a");
        let policy = workspace_supervisor_network_policy(
            "openshell-gw1-team-a",
            "openshell-supervisor",
            5500,
            &labels,
        );
        let spec = policy.spec.unwrap();
        let ingress = spec.ingress.unwrap();
        assert_eq!(ingress.len(), 1);
        let peers = ingress[0].from.as_ref().unwrap();
        assert_eq!(peers.len(), 1);
        // No namespaceSelector means Kubernetes evaluates podSelector strictly
        // within the workspace namespace itself.
        assert!(peers[0].namespace_selector.is_none());
        let selector = peers[0]
            .pod_selector
            .as_ref()
            .unwrap()
            .match_labels
            .as_ref()
            .unwrap();
        assert_eq!(
            selector.get(BOUNDARY_ROLE_LABEL).map(String::as_str),
            Some("workload")
        );
    }

    #[test]
    fn parse_workspace_member_id_validates_format() {
        assert_eq!(
            parse_workspace_member_id("team-a/openshell-supervisor-abc"),
            Some(("team-a", "openshell-supervisor-abc"))
        );
        assert_eq!(parse_workspace_member_id("no-slash"), None);
        assert_eq!(parse_workspace_member_id("/pod"), None);
        assert_eq!(parse_workspace_member_id("ws/"), None);
        assert_eq!(parse_workspace_member_id("ws/a/b"), None);
    }

    #[tokio::test]
    async fn ensure_workspace_supervisor_reconciles_and_preserves_scaled_replicas() {
        let (mut config, shared_cfg) = workspace_config();
        config.client_tls_secret_name.clear();

        let store: Arc<Mutex<BTreeMap<String, serde_json::Value>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let store_for_service = Arc::clone(&store);

        let service = service_fn(move |request: Request<Body>| {
            let store = Arc::clone(&store_for_service);
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_string();
                let body_bytes = request.into_body().collect().await.unwrap().to_bytes();

                let mut guard = store.lock().unwrap();
                let (status, payload) = match method.as_str() {
                    "POST" => {
                        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                        let name = json["metadata"]["name"].as_str().unwrap();
                        let key = format!("{path}/{name}");
                        if let std::collections::btree_map::Entry::Vacant(entry) = guard.entry(key)
                        {
                            entry.insert(json.clone());
                            (StatusCode::CREATED, json)
                        } else {
                            (
                                StatusCode::CONFLICT,
                                serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "AlreadyExists",
                                    "code": 409
                                }),
                            )
                        }
                    }
                    "GET" => guard.get(&path).map_or_else(
                        || {
                            (
                                StatusCode::NOT_FOUND,
                                serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                }),
                            )
                        },
                        |obj| (StatusCode::OK, obj.clone()),
                    ),
                    "PATCH" => {
                        let patch_body: serde_json::Value =
                            serde_json::from_slice(&body_bytes).unwrap();
                        let entry = guard.get_mut(&path).unwrap();
                        if let Some(replicas) = patch_body["spec"]["replicas"].as_i64() {
                            entry["spec"]["replicas"] = serde_json::json!(replicas);
                        }
                        (StatusCode::OK, entry.clone())
                    }
                    _ => panic!("unexpected HTTP method {method} {path}"),
                };

                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                        .unwrap(),
                )
            }
        });

        let supervision = SharedSupervision::new();
        supervision
            .controller()
            .set_workspace_credential_minter(Arc::new(FakeMinter));
        let mut driver = KubernetesComputeDriver::new_for_test(config);
        driver.client = Client::new(service, "openshell");
        driver.shared_supervisor = Some(SharedSupervisor::new(shared_cfg, supervision));

        let ns = "openshell-gw1-team-a";
        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();

        let dep_key = format!("/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor");
        assert_eq!(store.lock().unwrap()[&dep_key]["spec"]["replicas"], 2);
        assert!(store.lock().unwrap().contains_key(&format!(
            "/api/v1/namespaces/{ns}/serviceaccounts/openshell-supervisor"
        )));
        assert!(store.lock().unwrap().contains_key(&format!(
            "/api/v1/namespaces/{ns}/secrets/openshell-supervisor-token"
        )));
        assert!(store.lock().unwrap().contains_key(&format!(
            "/api/v1/namespaces/{ns}/services/openshell-supervisor"
        )));
        assert!(store.lock().unwrap().contains_key(&format!(
            "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/openshell-supervisor"
        )));
        assert!(store.lock().unwrap().contains_key(&format!(
            "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/openshell-supervisor"
        )));

        // Simulate an operator manually scaling this workspace's Deployment to 4 replicas.
        store.lock().unwrap().get_mut(&dep_key).unwrap()["spec"]["replicas"] = serde_json::json!(4);

        // Reconciling again must preserve the operator's scaled replica count.
        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        assert_eq!(store.lock().unwrap()[&dep_key]["spec"]["replicas"], 4);
    }

    #[tokio::test]
    async fn ensure_workspace_supervisor_refuses_foreign_deployment() {
        let (mut config, shared_cfg) = workspace_config();
        config.client_tls_secret_name.clear();
        let ns = "openshell-gw1-team-a";
        let dep_key = format!("/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor");

        let mut initial = BTreeMap::new();
        initial.insert(
            dep_key,
            serde_json::json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "openshell-supervisor",
                    "namespace": ns,
                    "labels": { "app": "foreign" }
                }
            }),
        );
        let store = Arc::new(Mutex::new(initial));
        let store_for_service = Arc::clone(&store);

        let service = service_fn(move |request: Request<Body>| {
            let store = Arc::clone(&store_for_service);
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_string();
                let body_bytes = request.into_body().collect().await.unwrap().to_bytes();
                let mut guard = store.lock().unwrap();
                let (status, payload) = match method.as_str() {
                    "POST" => {
                        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                        let name = json["metadata"]["name"].as_str().unwrap();
                        let key = format!("{path}/{name}");
                        if let std::collections::btree_map::Entry::Vacant(entry) = guard.entry(key)
                        {
                            entry.insert(json.clone());
                            (StatusCode::CREATED, json)
                        } else {
                            (
                                StatusCode::CONFLICT,
                                serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "AlreadyExists",
                                    "code": 409
                                }),
                            )
                        }
                    }
                    "GET" => guard.get(&path).map_or_else(
                        || {
                            (
                                StatusCode::NOT_FOUND,
                                serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                }),
                            )
                        },
                        |obj| (StatusCode::OK, obj.clone()),
                    ),
                    _ => panic!("unexpected HTTP method {method} {path}"),
                };
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                        .unwrap(),
                )
            }
        });

        let supervision = SharedSupervision::new();
        supervision
            .controller()
            .set_workspace_credential_minter(Arc::new(FakeMinter));
        let mut driver = KubernetesComputeDriver::new_for_test(config);
        driver.client = Client::new(service, "openshell");
        driver.shared_supervisor = Some(SharedSupervisor::new(shared_cfg, supervision));

        let err = driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("not owned by this gateway's workspace supervisor"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn ensure_and_delete_namespace_manage_workspace_supervisor_lifecycle() {
        let (mut config, shared_cfg) = workspace_config();
        config.client_tls_secret_name.clear();
        let ns = "openshell-gw1-team-a";

        let mut initial = BTreeMap::new();
        initial.insert(
            "/api/v1/namespaces/openshell".to_string(),
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": { "name": "openshell" }
            }),
        );
        let store = Arc::new(Mutex::new(initial));
        let deleted = Arc::new(Mutex::new(Vec::<String>::new()));
        let store_for_service = Arc::clone(&store);
        let deleted_for_service = Arc::clone(&deleted);

        let service = service_fn(move |request: Request<Body>| {
            let store = Arc::clone(&store_for_service);
            let deleted = Arc::clone(&deleted_for_service);
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_string();
                let body_bytes = request.into_body().collect().await.unwrap().to_bytes();
                let mut guard = store.lock().unwrap();
                let (status, payload) = match method.as_str() {
                    "POST" => {
                        let mut json: serde_json::Value =
                            serde_json::from_slice(&body_bytes).unwrap();
                        let name = json["metadata"]["name"].as_str().unwrap().to_string();
                        if json["kind"] == "Namespace" {
                            json["metadata"]["uid"] = serde_json::json!("ns-uid-team-a");
                        }
                        let key = format!("{path}/{name}");
                        if let std::collections::btree_map::Entry::Vacant(entry) = guard.entry(key)
                        {
                            entry.insert(json.clone());
                            (StatusCode::CREATED, json)
                        } else {
                            (
                                StatusCode::CONFLICT,
                                serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "AlreadyExists",
                                    "code": 409
                                }),
                            )
                        }
                    }
                    "GET" => guard.get(&path).map_or_else(
                        || {
                            (
                                StatusCode::NOT_FOUND,
                                serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                }),
                            )
                        },
                        |obj| (StatusCode::OK, obj.clone()),
                    ),
                    "DELETE" => {
                        deleted.lock().unwrap().push(path.clone());
                        guard.remove(&path);
                        (
                            StatusCode::OK,
                            serde_json::json!({ "kind": "Status", "apiVersion": "v1", "status": "Success" }),
                        )
                    }
                    _ => panic!("unexpected HTTP method {method} {path}"),
                };
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                        .unwrap(),
                )
            }
        });

        let supervision = SharedSupervision::new();
        supervision.controller().bind_members_to_workspaces();
        supervision
            .controller()
            .set_workspace_credential_minter(Arc::new(FakeMinter));
        let mut driver = KubernetesComputeDriver::new_for_test(config);
        driver.client = Client::new(service, "openshell");
        let shared = SharedSupervisor::new(shared_cfg, supervision);
        driver.shared_supervisor = Some(shared.clone());

        assert_eq!(driver.ensure_namespace("team-a").await.unwrap(), ns);
        assert!(shared.workspace_token_fresh("team-a"));
        assert!(store.lock().unwrap().contains_key(&format!(
            "/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor"
        )));

        driver.delete_namespace("team-a").await.unwrap();
        assert!(!shared.workspace_token_fresh("team-a"));
        assert_eq!(
            deleted.lock().unwrap().as_slice(),
            &[format!("/api/v1/namespaces/{ns}")]
        );
    }

    #[tokio::test]
    async fn workspace_token_refresher_rotates_expiring_tokens_and_skips_terminating() {
        let (_, shared_cfg) = workspace_config();
        let patched_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let patched_for_service = Arc::clone(&patched_paths);

        let now = openshell_core::time::now_ms() / 1000;
        let service = service_fn(move |request: Request<Body>| {
            let patched = Arc::clone(&patched_for_service);
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_string();
                let (status, payload) = match (method.as_str(), path.as_str()) {
                    ("GET", "/api/v1/namespaces") => (
                        StatusCode::OK,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "NamespaceList",
                            "items": [
                                {
                                    "metadata": {
                                        "name": "openshell-gw1-team-a",
                                        "labels": {
                                            "openshell.ai/managed-by": "openshell",
                                            "openshell.ai/gateway-id": "gw1",
                                            "openshell.ai/sandbox-workspace": "team-a"
                                        }
                                    },
                                    "status": { "phase": "Active" }
                                },
                                {
                                    "metadata": {
                                        "name": "openshell-gw1-dying",
                                        "labels": {
                                            "openshell.ai/managed-by": "openshell",
                                            "openshell.ai/gateway-id": "gw1",
                                            "openshell.ai/sandbox-workspace": "dying"
                                        }
                                    },
                                    "status": { "phase": "Terminating" }
                                },
                                {
                                    "metadata": {
                                        "name": "openshell-gw1-no-secret",
                                        "labels": {
                                            "openshell.ai/managed-by": "openshell",
                                            "openshell.ai/gateway-id": "gw1",
                                            "openshell.ai/sandbox-workspace": "no-secret"
                                        }
                                    },
                                    "status": { "phase": "Active" }
                                }
                            ]
                        }),
                    ),
                    (
                        "GET",
                        "/api/v1/namespaces/openshell-gw1-team-a/secrets/openshell-supervisor-token",
                    ) => (
                        StatusCode::OK,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "metadata": {
                                "name": "openshell-supervisor-token",
                                "namespace": "openshell-gw1-team-a",
                                "labels": {
                                    "openshell.ai/managed-by": "openshell",
                                    "openshell.ai/gateway-id": "gw1",
                                    "openshell.ai/component": "workspace-supervisor",
                                    "openshell.ai/sandbox-workspace": "team-a"
                                },
                                "annotations": {
                                    "openshell.ai/supervisor-token-expires-at": (now + 60).to_string()
                                }
                            }
                        }),
                    ),
                    (
                        "GET",
                        "/api/v1/namespaces/openshell-gw1-no-secret/secrets/openshell-supervisor-token",
                    ) => (
                        StatusCode::NOT_FOUND,
                        serde_json::json!({
                            "kind": "Status",
                            "apiVersion": "v1",
                            "status": "Failure",
                            "reason": "NotFound",
                            "code": 404
                        }),
                    ),
                    (
                        "PATCH",
                        "/api/v1/namespaces/openshell-gw1-team-a/secrets/openshell-supervisor-token",
                    ) => {
                        patched.lock().unwrap().push(path);
                        (
                            StatusCode::OK,
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Secret",
                                "metadata": { "name": "openshell-supervisor-token" }
                            }),
                        )
                    }
                    _ => panic!("unexpected {method} {path}"),
                };
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                        .unwrap(),
                )
            }
        });

        let supervision = SharedSupervision::new();
        supervision
            .controller()
            .set_workspace_credential_minter(Arc::new(FakeMinter));
        let shared = SharedSupervisor::new(shared_cfg, supervision);
        let client = Client::new(service, "openshell");

        shared.refresh_workspace_tokens_once(&client, "gw1").await;
        assert_eq!(
            patched_paths.lock().unwrap().as_slice(),
            &["/api/v1/namespaces/openshell-gw1-team-a/secrets/openshell-supervisor-token"]
        );
        assert!(shared.workspace_token_fresh("team-a"));

        // Second pass skips team-a while its freshly rotated token is still well before half-life.
        shared.refresh_workspace_tokens_once(&client, "gw1").await;
        assert_eq!(patched_paths.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn workspace_token_refresher_rejects_mismatched_namespace_and_unowned_secret() {
        let (_, shared_cfg) = workspace_config();
        let patched_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let patched_for_service = Arc::clone(&patched_paths);

        let now = openshell_core::time::now_ms() / 1000;
        let service = service_fn(move |request: Request<Body>| {
            let patched = Arc::clone(&patched_for_service);
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_string();
                let (status, payload) = match (method.as_str(), path.as_str()) {
                    ("GET", "/api/v1/namespaces") => (
                        StatusCode::OK,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "NamespaceList",
                            "items": [
                                // Rogue namespace whose name does not match openshell-gw1-team-a,
                                // listed ahead of the real workspace namespace.
                                {
                                    "metadata": {
                                        "name": "evil-team-a",
                                        "labels": {
                                            "openshell.ai/managed-by": "openshell",
                                            "openshell.ai/gateway-id": "gw1",
                                            "openshell.ai/sandbox-workspace": "team-a"
                                        }
                                    },
                                    "status": { "phase": "Active" }
                                },
                                // Real managed workspace namespace with an owned Secret.
                                {
                                    "metadata": {
                                        "name": "openshell-gw1-team-a",
                                        "labels": {
                                            "openshell.ai/managed-by": "openshell",
                                            "openshell.ai/gateway-id": "gw1",
                                            "openshell.ai/sandbox-workspace": "team-a"
                                        }
                                    },
                                    "status": { "phase": "Active" }
                                },
                                // Managed namespace containing an unmanaged Secret of the same name.
                                {
                                    "metadata": {
                                        "name": "openshell-gw1-unowned",
                                        "labels": {
                                            "openshell.ai/managed-by": "openshell",
                                            "openshell.ai/gateway-id": "gw1",
                                            "openshell.ai/sandbox-workspace": "unowned"
                                        }
                                    },
                                    "status": { "phase": "Active" }
                                }
                            ]
                        }),
                    ),
                    (
                        "GET",
                        "/api/v1/namespaces/evil-team-a/secrets/openshell-supervisor-token",
                    ) => (
                        StatusCode::OK,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "metadata": {
                                "name": "openshell-supervisor-token",
                                "namespace": "evil-team-a",
                                "labels": {
                                    "openshell.ai/managed-by": "openshell",
                                    "openshell.ai/gateway-id": "gw1",
                                    "openshell.ai/component": "workspace-supervisor",
                                    "openshell.ai/sandbox-workspace": "team-a"
                                },
                                "annotations": {
                                    "openshell.ai/supervisor-token-expires-at": (now + 60).to_string()
                                }
                            }
                        }),
                    ),
                    (
                        "GET",
                        "/api/v1/namespaces/openshell-gw1-team-a/secrets/openshell-supervisor-token",
                    ) => (
                        StatusCode::OK,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "metadata": {
                                "name": "openshell-supervisor-token",
                                "namespace": "openshell-gw1-team-a",
                                "labels": {
                                    "openshell.ai/managed-by": "openshell",
                                    "openshell.ai/gateway-id": "gw1",
                                    "openshell.ai/component": "workspace-supervisor",
                                    "openshell.ai/sandbox-workspace": "team-a"
                                },
                                "annotations": {
                                    "openshell.ai/supervisor-token-expires-at": (now + 60).to_string()
                                }
                            }
                        }),
                    ),
                    (
                        "GET",
                        "/api/v1/namespaces/openshell-gw1-unowned/secrets/openshell-supervisor-token",
                    ) => (
                        StatusCode::OK,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "metadata": {
                                "name": "openshell-supervisor-token",
                                "namespace": "openshell-gw1-unowned",
                                "annotations": {
                                    "openshell.ai/supervisor-token-expires-at": (now + 60).to_string()
                                }
                            }
                        }),
                    ),
                    ("PATCH", _) => {
                        patched.lock().unwrap().push(path);
                        (
                            StatusCode::OK,
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Secret",
                                "metadata": { "name": "openshell-supervisor-token" }
                            }),
                        )
                    }
                    _ => panic!("unexpected {method} {path}"),
                };
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                        .unwrap(),
                )
            }
        });

        let supervision = SharedSupervision::new();
        supervision
            .controller()
            .set_workspace_credential_minter(Arc::new(FakeMinter));
        let shared = SharedSupervisor::new(shared_cfg, supervision);
        let client = Client::new(service, "openshell");

        shared.refresh_workspace_tokens_once(&client, "gw1").await;
        assert_eq!(
            patched_paths.lock().unwrap().as_slice(),
            &["/api/v1/namespaces/openshell-gw1-team-a/secrets/openshell-supervisor-token"]
        );
        assert!(shared.workspace_token_fresh("team-a"));
        assert!(!shared.workspace_token_fresh("unowned"));
    }
}
