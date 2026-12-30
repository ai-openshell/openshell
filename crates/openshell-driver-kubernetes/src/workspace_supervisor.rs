// SPDX-License-Identifier: Apache-2.0

//! Per-workspace shared supervisor provisioning and reconciliation for
//! `supervisor_topology = "workspace"` in managed workspace mode.
//!
//! Each managed workspace namespace gets
//! its own supervisor `ServiceAccount`, workspace-scoped token `Secret`,
//! `Service`, `Deployment`, optional `PodDisruptionBudget`, and same-namespace
//! `NetworkPolicy`. The gateway scopes each supervisor token to its workspace.

use std::collections::BTreeMap;
use std::net::IpAddr;

use k8s_openapi::ByteString;
use k8s_openapi::api::apps::v1::{
    Deployment, DeploymentSpec, DeploymentStrategy, RollingUpdateDeployment,
};
use k8s_openapi::api::core::v1::{
    Capabilities, Container, ContainerPort, EnvVar, EnvVarSource, KeyToPath, LocalObjectReference,
    Namespace, ObjectFieldSelector, PodSecurityContext, PodSpec, PodTemplateSpec, Probe,
    ProjectedVolumeSource, ResourceRequirements, SeccompProfile, Secret, SecurityContext, Service,
    ServiceAccount, ServiceAccountTokenProjection, ServicePort, ServiceSpec, TCPSocketAction,
    Toleration, Volume, VolumeProjection,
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
use kube::api::{Api, DeleteParams, ObjectMeta, Patch, PatchParams, PostParams, Preconditions};
use openshell_core::driver_utils::{
    LABEL_GATEWAY_ID, LABEL_MANAGED_BY, LABEL_MANAGED_BY_VALUE, LABEL_SANDBOX_WORKSPACE,
};
use openshell_supervisor_control::SupervisorCredential;
use tracing::{debug, info};

use crate::config::{
    KubernetesComputeConfig, KubernetesImagePullPolicy, SharedSupervisorConfig,
    WorkspaceSupervisorFsGroup, WorkspaceSupervisorPoolConfig, is_dns_1123_label,
};
use crate::driver::{
    KUBE_API_TIMEOUT, KubernetesComputeDriver, KubernetesDriverError, is_namespace_owned_by_gateway,
};
use crate::isolation::BOUNDARY_ROLE_LABEL;
use crate::sandbox_runtime::{
    CONTROL_HEALTH_PORT, empty_dir_volume, env_var, gateway_tls_server_name, secret_volume,
    volume_mount,
};
use crate::shared_supervisor::{
    ANNOTATION_TOKEN_EXPIRES_AT, SharedSupervisor, TOKEN_SECRET_KEY, workspace_token_present,
};

pub const LABEL_COMPONENT: &str = "openshell.ai/component";
pub const LABEL_COMPONENT_WORKSPACE_SUPERVISOR: &str = "workspace-supervisor";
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

/// Provision and rotate credentials only for the same live, managed namespaces.
pub fn live_supervisor_workspace<'a>(
    ns: &'a Namespace,
    gateway_id: &str,
) -> Option<(&'a str, &'a str)> {
    let name = ns.metadata.name.as_deref()?;
    let labels = ns.metadata.labels.as_ref()?;
    let workspace = labels.get(LABEL_SANDBOX_WORKSPACE)?.as_str();
    if ns.metadata.deletion_timestamp.is_some()
        || ns
            .status
            .as_ref()
            .and_then(|status| status.phase.as_deref())
            == Some("Terminating")
        || !is_namespace_owned_by_gateway(Some(labels), gateway_id)
    {
        return None;
    }
    if !is_dns_1123_label(workspace)
        || !openshell_core::naming::is_managed_workspace_namespace(name, gateway_id, workspace)
    {
        tracing::warn!(
            gateway_id,
            workspace,
            namespace = name,
            "skipping workspace supervisor for namespace not matching expected managed name"
        );
        return None;
    }
    Some((workspace, name))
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

fn resource_meta(namespace: &str, name: &str, labels: &BTreeMap<String, String>) -> ObjectMeta {
    ObjectMeta {
        name: Some(name.to_string()),
        namespace: Some(namespace.to_string()),
        labels: Some(labels.clone()),
        ..ObjectMeta::default()
    }
}

fn field_ref_env(name: &str, field_path: &str) -> EnvVar {
    EnvVar {
        name: name.to_string(),
        value_from: Some(EnvVarSource {
            field_ref: Some(ObjectFieldSelector {
                field_path: field_path.to_string(),
                ..ObjectFieldSelector::default()
            }),
            ..EnvVarSource::default()
        }),
        ..EnvVar::default()
    }
}

fn tcp_port(name: &str, container_port: u16) -> ContainerPort {
    ContainerPort {
        name: Some(name.to_string()),
        container_port: i32::from(container_port),
        protocol: Some("TCP".to_string()),
        ..ContainerPort::default()
    }
}

pub fn workspace_supervisor_service_account(
    namespace: &str,
    service_account_name: &str,
    labels: &BTreeMap<String, String>,
) -> ServiceAccount {
    ServiceAccount {
        metadata: resource_meta(namespace, service_account_name, labels),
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
    let mut metadata = resource_meta(namespace, secret_name, labels);
    metadata.annotations = Some(BTreeMap::from([(
        ANNOTATION_TOKEN_EXPIRES_AT.to_string(),
        credential.expires_at.to_string(),
    )]));
    Secret {
        metadata,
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
        metadata: resource_meta(namespace, secret_name, labels),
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
        metadata: resource_meta(namespace, secret_name, labels),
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
        metadata: resource_meta(namespace, service_name, labels),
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
        metadata: resource_meta(namespace, name, labels),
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
        metadata: resource_meta(namespace, name, labels),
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
        format!("{listen_host}:{CONTROL_HEALTH_PORT}"),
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
        env.push(env_var("OPENSHELL_METRICS_PORT", &metrics_port.to_string()));
    }
    let app = &config.sandbox_runtime.app_listener.common;
    if app.enabled {
        env.extend([
            env_var("OPENSHELL_APP_LISTENER_ENABLED", "true"),
            env_var(
                "OPENSHELL_APP_MAX_CONNECTIONS",
                &app.max_connections.to_string(),
            ),
            env_var(
                "OPENSHELL_APP_MAX_CONNECTIONS_PER_SANDBOX",
                &app.max_connections_per_sandbox.to_string(),
            ),
            env_var(
                "OPENSHELL_APP_LISTEN_ADDRESS",
                &format!("{listen_host}:{}", app.port),
            ),
            env_var(
                "OPENSHELL_APP_BASE_URL",
                app.base_url.as_deref().unwrap_or_default(),
            ),
            env_var(
                "OPENSHELL_APP_TLS_CERT",
                &format!("{APP_TLS_MOUNT_PATH}/tls.crt"),
            ),
            env_var(
                "OPENSHELL_APP_TLS_KEY",
                &format!("{APP_TLS_MOUNT_PATH}/tls.key"),
            ),
        ]);
    }

    env.push(env_var("OPENSHELL_ENDPOINT", &config.grpc_endpoint));
    env.push(env_var("OPENSHELL_LOG_LEVEL", "info"));
    if secrets.gateway_ca_secret.is_some() {
        env.push(env_var(
            "OPENSHELL_TLS_CA",
            &format!("{GATEWAY_CA_MOUNT_PATH}/ca.crt"),
        ));
    }
    if let Some(server_name) = gateway_tls_server_name(&config.grpc_endpoint) {
        env.push(env_var("OPENSHELL_GATEWAY_TLS_SERVER_NAME", &server_name));
    }
    // Workspace pool member IDs are `<workspace>/<pod_name>`, verified by the
    // gateway against the workspace-scoped JWT and the pod-bound TokenReview.
    env.extend([
        env_var("OPENSHELL_SUPERVISOR_WORKSPACE", workspace),
        field_ref_env("OPENSHELL_POD_NAME", "metadata.name"),
        env_var(
            "OPENSHELL_SUPERVISOR_POOL_MEMBER_ID",
            "$(OPENSHELL_SUPERVISOR_WORKSPACE)/$(OPENSHELL_POD_NAME)",
        ),
        field_ref_env("OPENSHELL_OTLP_METRICS_INSTANCE_ID", "metadata.uid"),
        field_ref_env("OPENSHELL_SUPERVISOR_POOL_ADVERTISE_IP", "status.podIP"),
        env_var(
            "OPENSHELL_SUPERVISOR_POOL_MAX_INSTANCES",
            &pool.max_instances_per_member.to_string(),
        ),
    ]);

    let mut ports = Vec::new();
    if let Some(metrics_port) = pool.metrics_port {
        ports.push(tcp_port("metrics", metrics_port));
    }
    if app.enabled {
        ports.push(tcp_port("app", app.port));
    }
    ports.push(tcp_port("runtime", shared.runtime_port));
    ports.push(tcp_port("health", CONTROL_HEALTH_PORT));

    let mut volume_mounts = Vec::new();
    let mut volumes = Vec::new();
    if let Some(app_secret_name) = secrets.app_tls_secret {
        volume_mounts.push(volume_mount("app-tls", APP_TLS_MOUNT_PATH, true));
        volumes.push(secret_volume("app-tls", app_secret_name, None));
    }
    volume_mounts.extend([
        volume_mount("run", "/run/openshell", false),
        volume_mount("logs", "/var/log", false),
        volume_mount("supervisor-token", SUPERVISOR_TOKEN_MOUNT_PATH, true),
        volume_mount("identity", SUPERVISOR_IDENTITY_MOUNT_PATH, true),
    ]);
    volumes.extend([
        empty_dir_volume("run"),
        empty_dir_volume("logs"),
        secret_volume("supervisor-token", &shared.token_secret_name, None),
        Volume {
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
        },
    ]);
    if let Some(ca_secret_name) = secrets.gateway_ca_secret {
        volume_mounts.push(volume_mount("gateway-ca", GATEWAY_CA_MOUNT_PATH, true));
        volumes.push(secret_volume(
            "gateway-ca",
            ca_secret_name,
            Some(KeyToPath {
                key: "ca.crt".to_string(),
                path: "ca.crt".to_string(),
                ..KeyToPath::default()
            }),
        ));
    }

    let resources =
        (!pool.resource_requests.is_empty() || !pool.resource_limits.is_empty()).then(|| {
            ResourceRequirements {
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
            }
        });

    let pod_security_context = PodSecurityContext {
        run_as_non_root: Some(pool.run_as_non_root),
        run_as_user: pool.run_as_user,
        run_as_group: pool.run_as_group,
        fs_group: match pool.fs_group {
            WorkspaceSupervisorFsGroup::Id(id) => Some(id),
            WorkspaceSupervisorFsGroup::Auto => None,
        },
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

    let image_pull_secret_refs = (!secrets.image_pull_secrets.is_empty()).then(|| {
        secrets
            .image_pull_secrets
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
        metadata: resource_meta(namespace, &shared.service_name, &labels),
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
                            config
                                .supervisor_image_pull_policy
                                .unwrap_or(KubernetesImagePullPolicy::IfNotPresent)
                                .as_kubernetes_str()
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

/// JSON merge patches retain omitted fields and merge maps key by key. Clear
/// scheduling settings and security IDs removed by the chart without rescaling.
fn deployment_patch(desired: &Deployment, existing: &Deployment) -> Option<serde_json::Value> {
    let mut spec = desired.spec.clone()?;
    spec.replicas = None;
    let mut patch = serde_json::json!({
        "metadata": {"labels": desired.metadata.labels},
        "spec": spec,
    });
    let pod = &mut patch["spec"]["template"]["spec"];
    for field in [
        "nodeSelector",
        "tolerations",
        "priorityClassName",
        "imagePullSecrets",
    ] {
        if pod.get(field).is_none() {
            pod[field] = serde_json::Value::Null;
        }
    }
    // Removing an explicit ID lets an OpenShift SCC assign one to new Pods.
    let security = &mut pod["securityContext"];
    for field in ["runAsUser", "runAsGroup", "fsGroup"] {
        if security.get(field).is_none() {
            security[field] = serde_json::Value::Null;
        }
    }
    if let Some(selector) = pod["nodeSelector"].as_object_mut()
        && let Some(previous) = existing
            .spec
            .as_ref()
            .and_then(|spec| spec.template.spec.as_ref())
            .and_then(|pod| pod.node_selector.as_ref())
    {
        for key in previous.keys() {
            selector
                .entry(key.clone())
                .or_insert(serde_json::Value::Null);
        }
    }
    Some(patch)
}

impl KubernetesComputeDriver {
    /// Ensure the per-workspace shared supervisor `ServiceAccount`, token
    /// `Secret`, TLS/pull `Secret` copies, `Service`, `Deployment`, optional
    /// `PodDisruptionBudget`, and optional `NetworkPolicy` exist and are owned
    /// by this gateway and workspace.
    ///
    /// Already-reconciled workspace namespaces are tracked on `SharedSupervisor`
    /// so repeated sandbox launches do not re-reconcile manifests; existing
    /// `Deployment` replica counts are preserved across reconciles so operators
    /// can scale individual workspace pools with `kubectl scale`.
    pub(crate) async fn ensure_workspace_supervisor(
        &self,
        workspace: &str,
        namespace: &str,
    ) -> Result<(), KubernetesDriverError> {
        // A restarted Sandbox can still carry labels from a different namespace.
        if !is_dns_1123_label(workspace)
            || !openshell_core::naming::is_managed_workspace_namespace(
                namespace,
                &self.config.gateway_id,
                workspace,
            )
        {
            return Err(KubernetesDriverError::Precondition(format!(
                "namespace {namespace} does not match managed workspace {workspace}"
            )));
        }
        let namespaces = Api::<Namespace>::all(self.client.clone());
        let current = tokio::time::timeout(KUBE_API_TIMEOUT, namespaces.get(namespace))
            .await
            .map_err(|_| {
                KubernetesDriverError::Message(format!("timeout reading namespace {namespace}"))
            })?
            .map_err(KubernetesDriverError::from_kube)?;
        self.ensure_workspace_supervisor_in_namespace(workspace, &current)
            .await
    }

    pub(crate) async fn ensure_workspace_supervisor_in_namespace(
        &self,
        workspace: &str,
        current: &Namespace,
    ) -> Result<(), KubernetesDriverError> {
        let shared = self.shared_supervisor.as_ref().ok_or_else(|| {
            KubernetesDriverError::Precondition(
                "workspace supervisor topology requires a configured shared_supervisor".to_string(),
            )
        })?;
        let Some((_, namespace)) = live_supervisor_workspace(current, &self.config.gateway_id)
            .filter(|(owner, _)| *owner == workspace)
        else {
            shared.untrack_workspace(workspace);
            return Err(KubernetesDriverError::Precondition(format!(
                "workspace {workspace} requires its active managed namespace"
            )));
        };
        if shared.is_workspace_reconciled(workspace, namespace) {
            let policy_enabled = shared
                .config()
                .workspace_pool
                .as_ref()
                .is_none_or(|pool| pool.network_policy_enabled);
            if self
                .cached_resource_present::<Deployment>(shared, workspace, namespace)
                .await?
                && (!policy_enabled
                    || self
                        .cached_resource_present::<NetworkPolicy>(shared, workspace, namespace)
                        .await?)
            {
                return Ok(());
            }
            shared.untrack_workspace(workspace);
        }
        self.reconcile_workspace_supervisor(workspace, namespace, shared)
            .await?;
        shared.mark_workspace_reconciled(workspace, namespace);
        Ok(())
    }

    async fn cached_resource_present<K>(
        &self,
        shared: &SharedSupervisor,
        workspace: &str,
        namespace: &str,
    ) -> Result<bool, KubernetesDriverError>
    where
        K: kube::Resource<Scope = kube::core::NamespaceResourceScope>
            + Clone
            + std::fmt::Debug
            + serde::de::DeserializeOwned,
        K::DynamicType: Default,
    {
        let name = &shared.config().service_name;
        let kind = K::kind(&K::DynamicType::default()).into_owned();
        let api = Api::<K>::namespaced(self.client.clone(), namespace);
        let current = tokio::time::timeout(KUBE_API_TIMEOUT, api.get_metadata_opt(name))
            .await
            .map_err(|_| {
                KubernetesDriverError::Message(format!(
                    "timeout reading workspace supervisor {kind} {name} in {namespace}"
                ))
            })?
            .map_err(KubernetesDriverError::from_kube)?;
        let Some(current) = current else {
            return Ok(false);
        };
        if !is_owned_by_workspace_supervisor(
            current.metadata.labels.as_ref(),
            &self.config.gateway_id,
            workspace,
        ) {
            shared.untrack_workspace(workspace);
            return Err(KubernetesDriverError::Precondition(format!(
                "{kind} {name} in {namespace} is not owned by this gateway's workspace supervisor"
            )));
        }
        if current.metadata.deletion_timestamp.is_some() {
            return Err(KubernetesDriverError::Precondition(format!(
                "workspace supervisor {kind} {name} in {namespace} is being deleted"
            )));
        }
        Ok(true)
    }

    async fn reconcile_workspace_supervisor(
        &self,
        workspace: &str,
        namespace: &str,
        shared: &SharedSupervisor,
    ) -> Result<(), KubernetesDriverError> {
        let shared_cfg = shared.config();
        let pool = shared_cfg.effective_workspace_pool();
        let labels = workspace_supervisor_selector_labels(&self.config.gateway_id, workspace);

        // A Deployment can start Pods as soon as the API accepts it.
        if pool.network_policy_enabled {
            let policy = workspace_supervisor_network_policy(
                namespace,
                &shared_cfg.service_name,
                shared_cfg.runtime_port,
                &labels,
            );
            self.upsert_owned_workspace_resource(
                workspace,
                namespace,
                &shared_cfg.service_name,
                &policy,
                |_| {
                    Some(serde_json::json!({
                        "metadata": {"labels": policy.metadata.labels},
                        "spec": policy.spec,
                    }))
                },
            )
            .await?;
        }

        let sa_name = shared_cfg.service_account_name.as_deref().ok_or_else(|| {
            KubernetesDriverError::Precondition(
                "workspace supervisor topology requires shared_supervisor.service_account_name"
                    .to_string(),
            )
        })?;
        {
            let sa = workspace_supervisor_service_account(namespace, sa_name, &labels);
            self.upsert_owned_workspace_resource(workspace, namespace, sa_name, &sa, |_| None)
                .await?;
        }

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

        {
            let service = workspace_supervisor_service(
                namespace,
                &shared_cfg.service_name,
                shared_cfg.runtime_port,
                &labels,
            );
            self.upsert_owned_workspace_resource(
                workspace,
                namespace,
                &shared_cfg.service_name,
                &service,
                |_| {
                    Some(serde_json::json!({
                        "metadata": {"labels": service.metadata.labels},
                        "spec": service.spec,
                    }))
                },
            )
            .await?;
        }

        {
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
            self.upsert_owned_workspace_resource(
                workspace,
                namespace,
                &shared_cfg.service_name,
                &deployment,
                |existing| deployment_patch(&deployment, existing),
            )
            .await?;
        }

        if pool.pod_disruption_budget_enabled {
            let pdb = workspace_supervisor_pdb(namespace, &shared_cfg.service_name, &labels);
            self.upsert_owned_workspace_resource(
                workspace,
                namespace,
                &shared_cfg.service_name,
                &pdb,
                |_| {
                    Some(serde_json::json!({
                        "metadata": {"labels": pdb.metadata.labels},
                        "spec": pdb.spec,
                    }))
                },
            )
            .await?;
        } else {
            self.remove_owned_workspace_resource::<PodDisruptionBudget>(
                workspace,
                namespace,
                &shared_cfg.service_name,
            )
            .await?;
        }

        if !pool.network_policy_enabled {
            self.narrow_legacy_ssh_policy(namespace).await?;
            self.remove_owned_workspace_resource::<NetworkPolicy>(
                workspace,
                namespace,
                &shared_cfg.service_name,
            )
            .await?;
        }

        Ok(())
    }

    async fn ensure_workspace_supervisor_token_secret(
        &self,
        workspace: &str,
        namespace: &str,
        shared: &SharedSupervisor,
        labels: &BTreeMap<String, String>,
    ) -> Result<(), KubernetesDriverError> {
        let secret_name = &shared.config().token_secret_name;
        if shared.workspace_token_fresh(workspace) {
            let secrets: Api<Secret> = Api::namespaced(self.client.clone(), namespace);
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
                    if workspace_token_present(&existing) {
                        return Ok(());
                    }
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
        self.upsert_owned_workspace_resource(workspace, namespace, secret_name, &secret, |_| {
            Some(serde_json::json!({
                "metadata": {"annotations": secret.metadata.annotations},
                "stringData": secret.string_data,
            }))
        })
        .await?;
        shared.record_workspace_token(workspace, namespace, credential.expires_at);
        Ok(())
    }

    async fn ensure_workspace_supervisor_gateway_ca(
        &self,
        workspace: &str,
        namespace: &str,
        shared_cfg: &SharedSupervisorConfig,
        labels: &BTreeMap<String, String>,
    ) -> Result<Option<String>, KubernetesDriverError> {
        let Some(material) = self.read_client_tls_material().await? else {
            return Ok(None);
        };
        let target_name =
            workspace_supervisor_gateway_ca_secret_name(&shared_cfg.token_secret_name);
        let secret = workspace_supervisor_gateway_ca_secret(
            namespace,
            &target_name,
            material.ca_certificate,
            labels,
        );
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
        let mut source = self.read_source_secret(source_name).await?;
        let data = source.data.get_or_insert_default();
        data.retain(|key, _| matches!(key.as_str(), "tls.crt" | "tls.key"));
        if data.len() != 2 {
            return Err(KubernetesDriverError::Precondition(format!(
                "app TLS Secret {source_name} must contain tls.crt and tls.key"
            )));
        }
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
        self.upsert_owned_workspace_resource(
            workspace,
            namespace,
            secret_name,
            secret,
            |existing| {
                let mut patch = serde_json::json!({
                    "metadata": {"labels": secret.metadata.labels},
                    "data": secret.data,
                });
                // A merge patch keeps omitted keys. Remove old entries explicitly.
                if let (Some(old), Some(data)) = (&existing.data, patch["data"].as_object_mut()) {
                    for key in old.keys() {
                        data.entry(key).or_insert(serde_json::Value::Null);
                    }
                }
                Some(patch)
            },
        )
        .await
    }

    /// Remove a disabled pool resource only if it still matches the object we inspected.
    async fn remove_owned_workspace_resource<K>(
        &self,
        workspace: &str,
        namespace: &str,
        name: &str,
    ) -> Result<(), KubernetesDriverError>
    where
        K: kube::Resource<Scope = kube::core::NamespaceResourceScope>
            + Clone
            + std::fmt::Debug
            + serde::de::DeserializeOwned,
        K::DynamicType: Default,
    {
        let api = Api::<K>::namespaced(self.client.clone(), namespace);
        let kind = K::kind(&K::DynamicType::default()).into_owned();
        tokio::time::timeout(KUBE_API_TIMEOUT, async {
            let Some(object) = api
                .get_metadata_opt(name)
                .await
                .map_err(KubernetesDriverError::from_kube)?
            else {
                return Ok(());
            };
            let meta = object.metadata;
            if !is_owned_by_workspace_supervisor(
                meta.labels.as_ref(),
                &self.config.gateway_id,
                workspace,
            ) {
                return Ok(());
            }
            let (Some(uid), Some(version)) = (
                meta.uid.filter(|s| !s.is_empty()),
                meta.resource_version.filter(|s| !s.is_empty()),
            ) else {
                return Err(KubernetesDriverError::Precondition(format!(
                    "cannot remove workspace supervisor {kind} {name} in {namespace} without UID and resourceVersion"
                )));
            };
            let params = DeleteParams::default().preconditions(Preconditions {
                uid: Some(uid),
                resource_version: Some(version),
            });
            api.delete_opt(name, &params)
                .await
                .map_err(KubernetesDriverError::from_kube)?;
            Ok(())
        })
        .await
        .map_err(|_| KubernetesDriverError::Message(format!(
            "timeout removing workspace supervisor {kind} {name} in {namespace}"
        )))?
    }

    async fn upsert_owned_workspace_resource<K, F>(
        &self,
        workspace: &str,
        namespace: &str,
        name: &str,
        desired: &K,
        build_patch: F,
    ) -> Result<(), KubernetesDriverError>
    where
        K: kube::Resource<Scope = kube::core::NamespaceResourceScope>
            + Clone
            + std::fmt::Debug
            + Send
            + Sync
            + serde::Serialize
            + serde::de::DeserializeOwned,
        K::DynamicType: Default,
        F: FnOnce(&K) -> Option<serde_json::Value> + Send,
    {
        let kind = {
            let dt = K::DynamicType::default();
            K::kind(&dt).into_owned()
        };
        let api: Api<K> = Api::namespaced(self.client.clone(), namespace);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.create(&PostParams::default(), desired),
        )
        .await
        {
            Ok(Ok(_)) => {
                info!(
                    namespace = %namespace,
                    workspace = %workspace,
                    kind = %kind,
                    name = %name,
                    "created workspace supervisor resource"
                );
                Ok(())
            }
            Ok(Err(KubeError::Api(api_err))) if api_err.code == 409 => {
                let existing = match tokio::time::timeout(KUBE_API_TIMEOUT, api.get(name)).await {
                    Ok(Ok(existing)) => existing,
                    Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => {
                        return Err(KubernetesDriverError::Message(format!(
                            "timeout reading workspace supervisor {kind} {name} in {namespace}"
                        )));
                    }
                };
                if !is_owned_by_workspace_supervisor(
                    existing.meta().labels.as_ref(),
                    &self.config.gateway_id,
                    workspace,
                ) {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "{kind} {name} in {namespace} exists but is not owned by this gateway's workspace supervisor"
                    )));
                }
                let Some(mut patch) = build_patch(&existing) else {
                    debug!(
                        namespace = %namespace,
                        workspace = %workspace,
                        kind = %kind,
                        name = %name,
                        "workspace supervisor resource already exists"
                    );
                    return Ok(());
                };
                // A replacement or relabel between GET and PATCH invalidates the ownership check.
                let version = existing
                    .meta()
                    .resource_version
                    .as_ref()
                    .filter(|version| !version.is_empty())
                    .ok_or_else(|| {
                        KubernetesDriverError::Precondition(format!(
                            "{kind} {name} in {namespace} has no resourceVersion"
                        ))
                    })?;
                patch["metadata"]["resourceVersion"] = serde_json::Value::String(version.clone());
                match tokio::time::timeout(
                    KUBE_API_TIMEOUT,
                    api.patch(name, &PatchParams::default(), &Patch::Merge(&patch)),
                )
                .await
                {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
                    Err(_) => Err(KubernetesDriverError::Message(format!(
                        "timeout patching workspace supervisor {kind} {name} in {namespace}"
                    ))),
                }
            }
            Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout creating workspace supervisor {kind} {name} in {namespace}"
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

    #[derive(Clone, Default)]
    struct MockKubeStore {
        objects: Arc<Mutex<BTreeMap<String, serde_json::Value>>>,
        replace_before_patch: Arc<Mutex<BTreeMap<String, serde_json::Value>>>,
        patched: Arc<Mutex<Vec<String>>>,
        deleted: Arc<Mutex<Vec<String>>>,
        request_count: Arc<Mutex<usize>>,
    }

    impl MockKubeStore {
        fn with_workspace() -> Self {
            let store = Self::default();
            let ns = "openshell-gw1-team-a";
            store.insert(
                format!("/api/v1/namespaces/{ns}"),
                managed_namespace_json(ns, "team-a", "Active"),
            );
            store
        }

        fn insert(&self, key: impl Into<String>, value: serde_json::Value) {
            self.objects.lock().unwrap().insert(key.into(), value);
        }

        fn client(&self) -> Client {
            let store = self.clone();
            let service = service_fn(move |request: Request<Body>| {
                let store = store.clone();
                async move {
                    *store.request_count.lock().unwrap() += 1;
                    let method = request.method().clone();
                    let path = request.uri().path().to_string();
                    let body_bytes = request.into_body().collect().await.unwrap().to_bytes();

                    let mut guard = store.objects.lock().unwrap();
                    let (status, payload) = match (method.as_str(), path.as_str()) {
                        ("POST", _) => {
                            let mut json: serde_json::Value =
                                serde_json::from_slice(&body_bytes).unwrap();
                            let name = json["metadata"]["name"].as_str().unwrap().to_string();
                            json["metadata"]["uid"] = serde_json::json!(format!("uid-{name}"));
                            json["metadata"]["resourceVersion"] = "1".into();
                            let key = format!("{path}/{name}");
                            if let std::collections::btree_map::Entry::Vacant(entry) =
                                guard.entry(key)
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
                        ("GET", "/api/v1/namespaces") => {
                            let items: Vec<serde_json::Value> = guard
                                .iter()
                                .filter(|(key, _)| {
                                    key.strip_prefix("/api/v1/namespaces/")
                                        .is_some_and(|rest| !rest.contains('/'))
                                })
                                .map(|(_, value)| value.clone())
                                .collect();
                            (
                                StatusCode::OK,
                                serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "NamespaceList",
                                    "items": items
                                }),
                            )
                        }
                        ("GET", _) => guard.get(&path).map_or_else(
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
                            |obj| {
                                let mut response = obj.clone();
                                // Kubernetes returns stringData writes as bytes in data.
                                if let Some(token) = obj["stringData"][TOKEN_SECRET_KEY].as_str() {
                                    response["data"][TOKEN_SECRET_KEY] =
                                        serde_json::json!(ByteString(token.as_bytes().to_vec()));
                                    response.as_object_mut().unwrap().remove("stringData");
                                }
                                (StatusCode::OK, response)
                            },
                        ),
                        ("PATCH", _) => {
                            let patch_body: serde_json::Value =
                                serde_json::from_slice(&body_bytes).unwrap();
                            let entry = guard.get_mut(&path).unwrap();
                            let replacement =
                                store.replace_before_patch.lock().unwrap().remove(&path);
                            if let Some(newer) = replacement {
                                *entry = newer;
                            }
                            if let Some(version) =
                                patch_body["metadata"]["resourceVersion"].as_str()
                                && entry["metadata"]["resourceVersion"] != version
                            {
                                (
                                    StatusCode::CONFLICT,
                                    serde_json::json!({
                                        "kind": "Status", "apiVersion": "v1", "status": "Failure",
                                        "reason": "Conflict", "message": "resource version changed", "code": 409
                                    }),
                                )
                            } else {
                                store.patched.lock().unwrap().push(path.clone());
                                crate::test_support::merge(entry, &patch_body);
                                (StatusCode::OK, entry.clone())
                            }
                        }
                        ("DELETE", _) => {
                            if path.starts_with("/apis/") {
                                let params: serde_json::Value =
                                    serde_json::from_slice(&body_bytes).unwrap();
                                for key in ["uid", "resourceVersion"] {
                                    let value = &guard[&path]["metadata"][key];
                                    assert!(value.is_string());
                                    assert_eq!(params["preconditions"][key], *value);
                                }
                            }
                            store.deleted.lock().unwrap().push(path.clone());
                            guard.remove(&path);
                            (
                                StatusCode::OK,
                                serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Success"
                                }),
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
            Client::new(service, "openshell")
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

    fn workspace_driver(store: &MockKubeStore) -> (KubernetesComputeDriver, SharedSupervisor) {
        let (mut config, shared_cfg) = workspace_config();
        config.client_tls_secret_name.clear();
        let supervision = SharedSupervision::new();
        supervision.controller().bind_members_to_workspaces();
        supervision
            .controller()
            .set_workspace_credential_minter(Arc::new(FakeMinter));
        let shared = SharedSupervisor::new(shared_cfg, supervision);
        let mut driver = KubernetesComputeDriver::new_for_test(config);
        driver.client = store.client();
        driver.shared_supervisor = Some(shared.clone());
        (driver, shared)
    }

    fn managed_namespace_json(name: &str, workspace: &str, phase: &str) -> serde_json::Value {
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": name,
                "labels": {
                    "openshell.ai/managed-by": "openshell",
                    "openshell.ai/gateway-id": "gw1",
                    "openshell.ai/sandbox-workspace": workspace
                }
            },
            "status": { "phase": phase }
        })
    }

    fn token_secret_json(
        namespace: &str,
        workspace: Option<&str>,
        expires_at: i64,
    ) -> serde_json::Value {
        let mut metadata = serde_json::json!({
            "name": "openshell-supervisor-token",
            "resourceVersion": "1",
            "namespace": namespace,
            "annotations": {
                "openshell.ai/supervisor-token-expires-at": expires_at.to_string()
            }
        });
        if let Some(workspace) = workspace {
            metadata["labels"] = serde_json::json!({
                "openshell.ai/managed-by": "openshell",
                "openshell.ai/gateway-id": "gw1",
                "openshell.ai/component": "workspace-supervisor",
                "openshell.ai/sandbox-workspace": workspace
            });
        }
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": metadata
        })
    }

    #[test]
    fn workspace_pool_overrides_keep_supervisor_secrets_readable() {
        let (config, shared) = workspace_config();
        for (settings, group) in [
            ("replicas = 2", Some(65534)),
            ("fs_group = 2000", Some(2000)),
            (r#"fs_group = "auto""#, None),
        ] {
            let pool = toml::from_str(settings).unwrap();
            let deployment = workspace_supervisor_deployment(
                &config,
                &shared,
                &pool,
                "team-a",
                "openshell-gw1-team-a",
                &WorkspaceSupervisorSecrets {
                    image_pull_secrets: &[],
                    gateway_ca_secret: Some("gateway-ca"),
                    app_tls_secret: Some("app-tls"),
                },
            );
            let pod = deployment.spec.unwrap().template.spec.unwrap();
            let security = pod.security_context.unwrap();
            assert_eq!(security.fs_group, group, "{settings}");
            assert_eq!(security.run_as_non_root, Some(true));
            let volumes = pod.volumes.unwrap();
            for name in ["supervisor-token", "gateway-ca", "app-tls"] {
                let volume = volumes.iter().find(|v| v.name == name).unwrap();
                assert_eq!(volume.secret.as_ref().unwrap().default_mode, Some(0o440));
            }
        }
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
            Some("$$(OPENSHELL_SUPERVISOR_WORKSPACE)/$$(OPENSHELL_POD_NAME)")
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

    #[tokio::test]
    async fn ensure_workspace_supervisor_reconciles_caches_and_preserves_scaled_replicas() {
        let store = MockKubeStore::with_workspace();
        let (driver, shared) = workspace_driver(&store);
        let ns = "openshell-gw1-team-a";

        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        assert!(shared.is_workspace_reconciled("team-a", ns));

        let dep_key = format!("/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor");
        {
            let objects = store.objects.lock().unwrap();
            assert_eq!(objects[&dep_key]["spec"]["replicas"], 2);
            for key in [
                format!("/api/v1/namespaces/{ns}/serviceaccounts/openshell-supervisor"),
                format!("/api/v1/namespaces/{ns}/secrets/openshell-supervisor-token"),
                format!("/api/v1/namespaces/{ns}/services/openshell-supervisor"),
                format!(
                    "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/openshell-supervisor"
                ),
                format!(
                    "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/openshell-supervisor"
                ),
            ] {
                assert!(objects.contains_key(&key), "missing {key}");
            }
        }

        // A restart checks the namespace, Deployment and policy without rewriting them.
        let requests_after_first = *store.request_count.lock().unwrap();
        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        assert_eq!(
            *store.request_count.lock().unwrap(),
            requests_after_first + 3
        );

        // Simulate an operator manually scaling this workspace's Deployment to 4 replicas
        // and the gateway restarting (clearing in-memory reconciliation state).
        store.objects.lock().unwrap().get_mut(&dep_key).unwrap()["spec"]["replicas"] =
            serde_json::json!(4);
        shared.untrack_workspace("team-a");

        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        assert_eq!(
            store.objects.lock().unwrap()[&dep_key]["spec"]["replicas"],
            4
        );
    }

    #[tokio::test]
    async fn workspace_launch_recovers_a_deleted_service_without_rescaling() {
        let store = MockKubeStore::with_workspace();
        let (driver, shared) = workspace_driver(&store);
        let ns = "openshell-gw1-team-a";
        let service = format!("/api/v1/namespaces/{ns}/services/openshell-supervisor");
        let deployment = format!("/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor");
        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        let original = {
            let mut objects = store.objects.lock().unwrap();
            objects.get_mut(&deployment).unwrap()["spec"]["replicas"] = serde_json::json!(3);
            objects.remove(&service).unwrap()
        };
        // A warm launch sees a healthy Deployment and token but no Service.
        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        driver
            .read_shared_supervisor_service(&shared, ns)
            .await
            .unwrap();
        {
            let objects = store.objects.lock().unwrap();
            assert_eq!(objects[&service], original);
            assert_eq!(objects[&deployment]["spec"]["replicas"], 3);
        }
        assert!(shared.is_workspace_reconciled("team-a", ns));

        let mut foreign = original;
        foreign["metadata"]["labels"] = serde_json::json!({"app": "foreign"});
        store.insert(&service, foreign.clone());
        assert!(
            driver
                .read_shared_supervisor_service(&shared, ns)
                .await
                .is_err()
        );
        assert_eq!(store.objects.lock().unwrap()[&service], foreign);
    }

    #[tokio::test]
    async fn workspace_app_tls_copy_only_contains_the_current_certificate_and_key() {
        let store = MockKubeStore::default();
        let (mut driver, shared) = workspace_driver(&store);
        let app = &mut driver.config.sandbox_runtime.app_listener;
        app.common.enabled = true;
        app.tls_secret_name = "app".to_string();
        let source = "/api/v1/namespaces/openshell/secrets/app";
        let ns = "openshell-gw1-team-a";
        let labels = workspace_supervisor_selector_labels("gw1", "team-a");
        let reconcile =
            || driver.ensure_workspace_supervisor_app_tls("team-a", ns, shared.config(), &labels);
        let secret = |data: serde_json::Value| {
            serde_json::json!({
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "app", "namespace": "openshell"},
                "data": data
            })
        };
        let pair = serde_json::json!({"tls.crt": "YQ==", "tls.key": "Yg=="});
        let mut original = pair.clone();
        original["old.key"] = "Yw==".into();
        store.insert(source, secret(original));
        let name = reconcile().await.unwrap().unwrap();
        let target = format!("/api/v1/namespaces/{ns}/secrets/{name}");
        {
            let mut objects = store.objects.lock().unwrap();
            assert_eq!(objects[&target]["data"], pair);
            objects.get_mut(&target).unwrap()["data"]["old.key"] = "Yw==".into();
        }
        let rotated = serde_json::json!({"tls.crt": "ZA==", "tls.key": "ZQ=="});
        store.insert(source, secret(rotated.clone()));
        reconcile().await.unwrap();
        assert_eq!(store.objects.lock().unwrap()[&target]["data"], rotated);
        store.insert(source, secret(serde_json::json!({"tls.crt": "ZA=="})));
        assert!(reconcile().await.is_err());
        assert_eq!(store.objects.lock().unwrap()[&target]["data"], rotated);
    }

    #[tokio::test]
    async fn workspace_cached_pool_recovers_deleted_resources_and_rejects_replacements() {
        let ns = "openshell-gw1-team-a";
        for key in [
            format!("/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor"),
            format!(
                "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/openshell-supervisor"
            ),
        ] {
            let store = MockKubeStore::with_workspace();
            let (driver, shared) = workspace_driver(&store);
            driver
                .ensure_workspace_supervisor("team-a", ns)
                .await
                .unwrap();
            let original = store.objects.lock().unwrap().remove(&key).unwrap();
            driver
                .ensure_workspace_supervisor("team-a", ns)
                .await
                .unwrap();
            assert_eq!(store.objects.lock().unwrap()[&key], original);

            let mut foreign = original;
            foreign["metadata"]["labels"] = serde_json::json!({"app": "foreign"});
            store.insert(&key, foreign.clone());
            assert!(
                driver
                    .ensure_workspace_supervisor("team-a", ns)
                    .await
                    .is_err()
            );
            assert!(!shared.is_workspace_reconciled("team-a", ns));
            assert_eq!(store.objects.lock().unwrap()[&key], foreign);
        }
    }

    #[tokio::test]
    async fn workspace_reconcile_removes_stale_scheduling_fields_without_rescaling() {
        let store = MockKubeStore::with_workspace();
        let (mut driver, shared) = workspace_driver(&store);
        let ns = "openshell-gw1-team-a";
        let key = format!("/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor");
        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        {
            let mut objects = store.objects.lock().unwrap();
            let spec = &mut objects.get_mut(&key).unwrap()["spec"];
            spec["replicas"] = serde_json::json!(3);
            for key in ["runAsUser", "runAsGroup", "fsGroup"] {
                assert_eq!(spec["template"]["spec"]["securityContext"][key], 65534);
            }
            spec["template"]["spec"]["nodeSelector"] = serde_json::json!({"pool": "old"});
        }

        for selector in [
            BTreeMap::from([("zone".to_string(), "west".to_string())]),
            BTreeMap::new(),
        ] {
            let mut config = shared.config().clone();
            let pool = config.workspace_pool.as_mut().unwrap();
            pool.node_selector.clone_from(&selector);
            pool.tolerations.clear();
            pool.priority_class_name = None;
            pool.run_as_user = None;
            pool.run_as_group = None;
            pool.fs_group = WorkspaceSupervisorFsGroup::Auto;
            driver.config.shared_supervisor = Some(config.clone());
            driver.shared_supervisor =
                Some(SharedSupervisor::new(config, shared.supervision().clone()));
            driver
                .ensure_workspace_supervisor("team-a", ns)
                .await
                .unwrap();
            let objects = store.objects.lock().unwrap();
            let spec = &objects[&key]["spec"];
            let pod = &spec["template"]["spec"];
            assert_eq!(spec["replicas"], 3);
            if selector.is_empty() {
                assert!(pod.get("nodeSelector").is_none());
            } else {
                assert_eq!(pod["nodeSelector"], serde_json::json!({"zone": "west"}));
            }
            assert!(pod.get("tolerations").is_none());
            assert!(pod.get("priorityClassName").is_none());
            let security = &pod["securityContext"];
            for key in ["runAsUser", "runAsGroup", "fsGroup"] {
                assert!(
                    security.get(key).is_none(),
                    "{key} should be assigned by the SCC"
                );
            }
            assert_eq!(security["runAsNonRoot"], true);
            assert_eq!(security["seccompProfile"]["type"], "RuntimeDefault");
            assert_eq!(objects[&key]["metadata"]["resourceVersion"], "1");
        }
    }

    #[tokio::test]
    async fn workspace_ssh_ingress_does_not_isolate_supervisors_after_policy_disable() {
        use kube::core::{Selector, SelectorExt as _};

        let ns = openshell_core::naming::managed_workspace_namespace("gw1", "team-a");
        let policies = format!("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies");
        let ssh = format!("{policies}/openshell-sandbox-ssh");
        let runtime = format!("{policies}/openshell-supervisor");
        for ssh_enabled in [false, true] {
            let store = MockKubeStore::default();
            store.insert(
                "/api/v1/namespaces/openshell",
                serde_json::json!({"apiVersion":"v1", "kind":"Namespace", "metadata":{"name":"openshell"}}),
            );
            let (original, _) = workspace_driver(&store);
            original.ensure_namespace("team-a").await.unwrap();
            assert!(store.objects.lock().unwrap().contains_key(&runtime));

            let (mut driver, shared) = workspace_driver(&store);
            let mut config = shared.config().clone();
            config
                .workspace_pool
                .as_mut()
                .unwrap()
                .network_policy_enabled = false;
            driver.config.shared_supervisor = Some(config.clone());
            driver.shared_supervisor =
                Some(SharedSupervisor::new(config, shared.supervision().clone()));
            driver.config.managed_ssh_ingress = crate::config::ManagedSshIngressConfig {
                enabled: ssh_enabled,
                gateway_namespace: "openshell".into(),
                gateway_pod_selector: BTreeMap::from([("app".into(), "gateway".into())]),
            };
            // The previous chart selected every managed Pod for SSH. Disabling
            // the workspace policy must not leave that as the only ingress.
            let legacy = serde_json::json!({
                "apiVersion":"networking.k8s.io/v1", "kind":"NetworkPolicy",
                "metadata":{"name":"openshell-sandbox-ssh", "namespace":ns, "uid":"ssh-uid",
                            "resourceVersion":"17", "labels":{(LABEL_MANAGED_BY):LABEL_MANAGED_BY_VALUE}},
                "spec":{"podSelector":{"matchLabels":{(LABEL_MANAGED_BY):LABEL_MANAGED_BY_VALUE}},
                        "policyTypes":["Ingress"], "ingress":[{"ports":[{"port":2222,"protocol":"TCP"}],
                            "from":[{"podSelector":{"matchLabels":{"app":"gateway"}},
                                     "namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"openshell"}}}]}]}
            });
            store.insert(&ssh, legacy.clone());
            driver.ensure_namespace("team-a").await.unwrap();
            let objects = store.objects.lock().unwrap();
            assert!(!objects.contains_key(&runtime));
            assert_eq!(
                store
                    .patched
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|p| *p == &ssh)
                    .count(),
                1
            );
            let spec = &objects[&ssh]["spec"];
            assert_eq!(spec["ingress"], legacy["spec"]["ingress"]);
            let selector: LabelSelector =
                serde_json::from_value(spec["podSelector"].clone()).unwrap();
            let selector = Selector::try_from(selector).unwrap();
            assert!(selector.matches(&BTreeMap::from([(
                LABEL_MANAGED_BY.into(),
                LABEL_MANAGED_BY_VALUE.into()
            )])));
            assert!(!selector.matches(&workspace_supervisor_selector_labels("gw1", "team-a")));
        }
    }

    #[tokio::test]
    async fn workspace_ssh_migration_preserves_foreign_and_concurrently_replaced_policies() {
        let ns = "openshell-gw1-team-a";
        let path = format!(
            "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/openshell-sandbox-ssh"
        );
        let store = MockKubeStore::default();
        let (driver, _) = workspace_driver(&store);
        let foreign = serde_json::json!({
            "apiVersion":"networking.k8s.io/v1", "kind":"NetworkPolicy",
            "metadata":{"name":"openshell-sandbox-ssh", "uid":"other", "resourceVersion":"2"},
            "spec":{"podSelector":{"matchLabels":{(LABEL_MANAGED_BY):LABEL_MANAGED_BY_VALUE}}}
        });
        store.insert(&path, foreign.clone());
        driver.narrow_legacy_ssh_policy(ns).await.unwrap();
        assert!(store.patched.lock().unwrap().is_empty());

        let mut owned = foreign.clone();
        owned["metadata"]["uid"] = "original".into();
        owned["metadata"]["resourceVersion"] = "1".into();
        owned["metadata"]["labels"] =
            serde_json::json!({(LABEL_MANAGED_BY):LABEL_MANAGED_BY_VALUE});
        store.insert(&path, owned);
        store
            .replace_before_patch
            .lock()
            .unwrap()
            .insert(path.clone(), foreign.clone());
        assert!(driver.narrow_legacy_ssh_policy(ns).await.is_err());
        assert_eq!(store.objects.lock().unwrap()[&path], foreign);
        assert!(store.patched.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn workspace_review_disable_optional_resources_only_removes_owned_objects() {
        let ns = "openshell-gw1-team-a";
        let pdb =
            format!("/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/openshell-supervisor");
        let policy = format!(
            "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/openshell-supervisor"
        );
        for owned in [true, false] {
            let store = MockKubeStore::with_workspace();
            let (driver, _) = workspace_driver(&store);
            driver
                .ensure_workspace_supervisor("team-a", ns)
                .await
                .unwrap();
            for path in [&pdb, &policy] {
                let mut objects = store.objects.lock().unwrap();
                let object = objects.get_mut(path).unwrap();
                if !owned {
                    object["metadata"]["labels"][LABEL_SANDBOX_WORKSPACE] = "team-b".into();
                }
            }

            // A gateway restart reloads the two disabled settings with a cold cache.
            let (mut driver, shared) = workspace_driver(&store);
            let mut config = shared.config().clone();
            let pool = config.workspace_pool.as_mut().unwrap();
            pool.pod_disruption_budget_enabled = false;
            pool.network_policy_enabled = false;
            driver.config.shared_supervisor = Some(config.clone());
            let shared = SharedSupervisor::new(config, shared.supervision().clone());
            driver.shared_supervisor = Some(shared.clone());
            for _ in 0..2 {
                driver
                    .ensure_workspace_supervisor("team-a", ns)
                    .await
                    .unwrap();
                let objects = store.objects.lock().unwrap();
                assert_eq!(objects.contains_key(&pdb), !owned);
                assert_eq!(objects.contains_key(&policy), !owned);
                shared.untrack_workspace("team-a");
            }
            assert_eq!(
                store.deleted.lock().unwrap().len(),
                if owned { 2 } else { 0 }
            );
        }
    }

    #[tokio::test]
    async fn workspace_supervisor_waits_for_its_network_policy() {
        let ns = "openshell-gw1-team-a";
        let store = MockKubeStore::with_workspace();
        let (driver, shared) = workspace_driver(&store);
        let policy = format!(
            "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/openshell-supervisor"
        );
        let deployment = format!("/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor");
        let foreign = serde_json::json!({
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "openshell-supervisor", "namespace": ns},
            "spec": {"podSelector": {"matchLabels": {"app": "other"}}}
        });
        store.insert(&policy, foreign.clone());

        let err = driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap_err();
        assert!(matches!(err, KubernetesDriverError::Precondition(_)));
        assert!(!shared.is_workspace_reconciled("team-a", ns));
        {
            let mut objects = store.objects.lock().unwrap();
            assert!(!objects.contains_key(&deployment));
            assert_eq!(objects.remove(&policy), Some(foreign));
        }

        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        let objects = store.objects.lock().unwrap();
        assert!(objects.contains_key(&policy));
        assert!(objects.contains_key(&deployment));
    }

    #[tokio::test]
    async fn ensure_workspace_supervisor_refuses_foreign_deployment() {
        let ns = "openshell-gw1-team-a";
        let store = MockKubeStore::with_workspace();
        store.insert(
            format!("/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor"),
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
        let (driver, shared) = workspace_driver(&store);

        let err = driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("not owned by this gateway's workspace supervisor"),
            "unexpected error: {err}"
        );
        assert!(!shared.is_workspace_reconciled("team-a", ns));
    }

    #[tokio::test]
    async fn ensure_and_delete_namespace_manage_workspace_supervisor_lifecycle() {
        let ns = openshell_core::naming::managed_workspace_namespace("gw1", "team-a");
        let store = MockKubeStore::default();
        store.insert(
            "/api/v1/namespaces/openshell",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": { "name": "openshell" }
            }),
        );
        let (driver, shared) = workspace_driver(&store);

        assert_eq!(driver.ensure_namespace("team-a").await.unwrap(), ns);
        assert!(shared.workspace_token_fresh("team-a"));
        assert!(shared.is_workspace_reconciled("team-a", &ns));
        assert!(store.objects.lock().unwrap().contains_key(&format!(
            "/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor"
        )));

        driver.delete_namespace("team-a").await.unwrap();
        assert!(!shared.workspace_token_fresh("team-a"));
        assert!(!shared.is_workspace_reconciled("team-a", &ns));
        assert_eq!(
            store.deleted.lock().unwrap().as_slice(),
            &[format!("/api/v1/namespaces/{ns}")]
        );
    }

    #[tokio::test]
    async fn workspace_supervisor_rejects_namespaces_that_cannot_refresh_tokens() {
        let ns = "openshell-gw1-team-a";
        for (workspace, phase) in [("team-b", "Active"), ("team-a", "Terminating")] {
            let store = MockKubeStore::default();
            let (driver, shared) = workspace_driver(&store);
            store.insert(
                format!("/api/v1/namespaces/{ns}"),
                managed_namespace_json(ns, workspace, phase),
            );
            let err = driver
                .ensure_workspace_supervisor("team-a", ns)
                .await
                .unwrap_err();
            assert!(matches!(err, KubernetesDriverError::Precondition(_)));
            assert!(!shared.workspace_token_fresh("team-a"));
            assert!(!store.objects.lock().unwrap().contains_key(&format!(
                "/api/v1/namespaces/{ns}/secrets/openshell-supervisor-token"
            )));
        }
    }

    #[tokio::test]
    async fn workspace_review_rejects_wrong_namespace_before_provisioning() {
        let store = MockKubeStore::default();
        let (driver, shared) = workspace_driver(&store);
        for (ws, ns) in [
            ("team-a", "openshell-gw1-team-b"),
            ("team-a", "openshell"),
            ("-bad", "openshell-gw1--bad"),
        ] {
            let result = driver.ensure_workspace_supervisor(ws, ns).await;
            assert!(matches!(
                result,
                Err(KubernetesDriverError::Precondition(_))
            ));
            assert!(!shared.is_workspace_reconciled(ws, ns));
            assert_eq!(*store.request_count.lock().unwrap(), 0);
            shared.mark_workspace_reconciled(ws, ns);
            assert!(driver.ensure_workspace_supervisor(ws, ns).await.is_err());
            shared.untrack_workspace(ws);
        }
    }

    #[tokio::test]
    async fn workspace_review_missing_token_invalidates_reconciliation() {
        let store = MockKubeStore::default();
        let (driver, shared) = workspace_driver(&store);
        let ns = "openshell-gw1-team-a";
        store.insert(
            format!("/api/v1/namespaces/{ns}"),
            managed_namespace_json(ns, "team-a", "Active"),
        );
        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        let path = format!("/api/v1/namespaces/{ns}/secrets/openshell-supervisor-token");
        assert!(store.objects.lock().unwrap().remove(&path).is_some());
        assert!(shared.workspace_token_fresh("team-a"));
        shared
            .refresh_workspace_tokens_once(&store.client(), "gw1")
            .await;
        assert!(!shared.is_workspace_reconciled("team-a", ns));
        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        assert!(shared.workspace_token_fresh("team-a"));
        assert!(store.objects.lock().unwrap().contains_key(&path));
    }

    #[tokio::test]
    async fn workspace_restart_replaces_stale_token_with_future_expiry_once() {
        let store = MockKubeStore::with_workspace();
        let (_, shared) = workspace_driver(&store);
        let ns = "openshell-gw1-team-a";
        let path = format!("/api/v1/namespaces/{ns}/secrets/openshell-supervisor-token");
        let expires_at = openshell_core::time::now_ms() / 1000 + 3600;
        let mut secret = token_secret_json(ns, Some("team-a"), expires_at);
        secret["data"] = serde_json::json!({ "token": ByteString(b"stale".to_vec()) });
        store.insert(&path, secret);

        let client = store.client();
        shared.refresh_workspace_tokens_once(&client, "gw1").await;
        assert_eq!(
            store.objects.lock().unwrap()[&path]["stringData"][TOKEN_SECRET_KEY],
            "header.payload.team-a"
        );
        shared.refresh_workspace_tokens_once(&client, "gw1").await;
        assert_eq!(*store.patched.lock().unwrap(), [path.as_str()]);
    }

    #[tokio::test]
    async fn workspace_review_empty_token_overrides_cached_and_recorded_expiry() {
        let now = openshell_core::time::now_ms() / 1000;
        let ns = "openshell-gw1-team-a";
        let path = format!("/api/v1/namespaces/{ns}/secrets/openshell-supervisor-token");
        for cached in [false, true] {
            let store = MockKubeStore::default();
            let (_, shared) = workspace_driver(&store);
            store.insert(
                format!("/api/v1/namespaces/{ns}"),
                managed_namespace_json(ns, "team-a", "Active"),
            );
            let mut secret = token_secret_json(ns, Some("team-a"), now + 3600);
            if cached {
                shared.record_workspace_token("team-a", ns, now + 3600);
                secret["data"] = serde_json::json!({ "token": "" });
            }
            store.insert(&path, secret);
            shared
                .refresh_workspace_tokens_once(&store.client(), "gw1")
                .await;
            assert_eq!(*store.patched.lock().unwrap(), [path.as_str()]);
            assert!(shared.workspace_token_fresh("team-a"));
        }
    }

    fn replaced_secret_fixture() -> (MockKubeStore, String) {
        let store = MockKubeStore::default();
        let ns = "openshell-gw1-team-a";
        let path = format!("/api/v1/namespaces/{ns}/secrets/openshell-supervisor-token");
        store.insert(
            format!("/api/v1/namespaces/{ns}"),
            managed_namespace_json(ns, "team-a", "Active"),
        );
        store.insert(&path, token_secret_json(ns, Some("team-a"), 1));
        let mut replacement = token_secret_json(ns, None, 1);
        replacement["metadata"]["resourceVersion"] = "2".into();
        store
            .replace_before_patch
            .lock()
            .unwrap()
            .insert(path.clone(), replacement);
        (store, path)
    }

    #[tokio::test]
    async fn workspace_conflict_rotation_leaves_replaced_secret_untouched() {
        let (store, path) = replaced_secret_fixture();
        let (_, shared) = workspace_driver(&store);
        shared
            .refresh_workspace_tokens_once(&store.client(), "gw1")
            .await;
        assert!(store.replace_before_patch.lock().unwrap().is_empty());
        assert!(
            store.objects.lock().unwrap()[&path]
                .get("stringData")
                .is_none(),
            "rotation wrote to a replacement Secret"
        );
        assert!(!shared.workspace_token_fresh("team-a"));
    }

    #[tokio::test]
    async fn workspace_conflict_reconcile_leaves_replaced_secret_untouched() {
        let (store, path) = replaced_secret_fixture();
        let (driver, shared) = workspace_driver(&store);
        let ns = "openshell-gw1-team-a";
        let result = driver.ensure_workspace_supervisor("team-a", ns).await;
        assert!(store.replace_before_patch.lock().unwrap().is_empty());
        assert!(
            store.objects.lock().unwrap()[&path]
                .get("stringData")
                .is_none(),
            "reconciliation wrote to a replacement Secret"
        );
        assert!(result.is_err());
        assert!(!shared.workspace_token_fresh("team-a"));
        assert!(!shared.is_workspace_reconciled("team-a", ns));
    }

    #[tokio::test]
    async fn workspace_conflict_reconcile_preserves_concurrent_scale() {
        let store = MockKubeStore::with_workspace();
        let (driver, shared) = workspace_driver(&store);
        let ns = "openshell-gw1-team-a";
        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        shared.untrack_workspace("team-a");
        let path = format!("/apis/apps/v1/namespaces/{ns}/deployments/openshell-supervisor");
        let mut scaled = store.objects.lock().unwrap()[&path].clone();
        scaled["metadata"]["resourceVersion"] = "2".into();
        scaled["spec"]["replicas"] = 5.into();
        store
            .replace_before_patch
            .lock()
            .unwrap()
            .insert(path.clone(), scaled);
        let result = driver.ensure_workspace_supervisor("team-a", ns).await;
        assert!(store.replace_before_patch.lock().unwrap().is_empty());
        assert_eq!(store.objects.lock().unwrap()[&path]["spec"]["replicas"], 5);
        assert!(result.is_err());
        assert!(!shared.is_workspace_reconciled("team-a", ns));
        driver
            .ensure_workspace_supervisor("team-a", ns)
            .await
            .unwrap();
        assert!(shared.is_workspace_reconciled("team-a", ns));
        assert_eq!(store.objects.lock().unwrap()[&path]["spec"]["replicas"], 5);
    }

    #[tokio::test]
    async fn workspace_token_writes_require_a_resource_version() {
        let ns = "openshell-gw1-team-a";
        let path = format!("/api/v1/namespaces/{ns}/secrets/openshell-supervisor-token");
        for version in [serde_json::Value::Null, serde_json::json!("")] {
            let store = MockKubeStore::with_workspace();
            let (driver, shared) = workspace_driver(&store);
            let mut secret = token_secret_json(ns, Some("team-a"), 1);
            secret["metadata"]["resourceVersion"] = version;
            store.insert(&path, secret);
            shared
                .refresh_workspace_tokens_once(&store.client(), "gw1")
                .await;
            let error = driver
                .ensure_workspace_supervisor("team-a", ns)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("resourceVersion"));
            assert!(store.patched.lock().unwrap().is_empty());
            assert!(!shared.workspace_token_fresh("team-a"));
            assert!(!shared.is_workspace_reconciled("team-a", ns));
        }
    }

    #[tokio::test]
    async fn workspace_token_refresher_rotates_owned_secrets_and_skips_invalid_targets() {
        let now = openshell_core::time::now_ms() / 1000;
        let store = MockKubeStore::default();
        // Rogue namespace with mismatched name sorts ahead of openshell-gw1-team-a.
        store.insert(
            "/api/v1/namespaces/evil-team-a",
            managed_namespace_json("evil-team-a", "team-a", "Active"),
        );
        store.insert(
            "/api/v1/namespaces/evil-team-a/secrets/openshell-supervisor-token",
            token_secret_json("evil-team-a", Some("team-a"), now + 60),
        );
        // Real active managed workspace namespace with an owned expiring Secret.
        store.insert(
            "/api/v1/namespaces/openshell-gw1-team-a",
            managed_namespace_json("openshell-gw1-team-a", "team-a", "Active"),
        );
        store.insert(
            "/api/v1/namespaces/openshell-gw1-team-a/secrets/openshell-supervisor-token",
            token_secret_json("openshell-gw1-team-a", Some("team-a"), now + 60),
        );
        // Terminating namespace, namespace missing its Secret, and namespace with unowned Secret.
        store.insert(
            "/api/v1/namespaces/openshell-gw1-dying",
            managed_namespace_json("openshell-gw1-dying", "dying", "Terminating"),
        );
        store.insert(
            "/api/v1/namespaces/openshell-gw1-no-secret",
            managed_namespace_json("openshell-gw1-no-secret", "no-secret", "Active"),
        );
        store.insert(
            "/api/v1/namespaces/openshell-gw1-unowned",
            managed_namespace_json("openshell-gw1-unowned", "unowned", "Active"),
        );
        store.insert(
            "/api/v1/namespaces/openshell-gw1-unowned/secrets/openshell-supervisor-token",
            token_secret_json("openshell-gw1-unowned", None, now + 60),
        );

        let (_, shared) = workspace_driver(&store);
        let client = store.client();

        shared.refresh_workspace_tokens_once(&client, "gw1").await;
        assert_eq!(
            store.patched.lock().unwrap().as_slice(),
            &["/api/v1/namespaces/openshell-gw1-team-a/secrets/openshell-supervisor-token"]
        );
        assert!(shared.workspace_token_fresh("team-a"));
        assert!(!shared.workspace_token_fresh("unowned"));

        // Second pass skips team-a while its freshly rotated token is still well before half-life.
        shared.refresh_workspace_tokens_once(&client, "gw1").await;
        assert_eq!(store.patched.lock().unwrap().len(), 1);
    }
}
