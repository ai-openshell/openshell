// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Sandbox lifecycle over CRI: a workload pod on the isolated network and a
//! host-network supervisor pod per sandbox.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::StreamExt as _;
use openshell_core::config::DEFAULT_STOP_TIMEOUT_SECS;
use openshell_core::driver_mounts;
use openshell_core::driver_utils::{
    CONDITION_EXITED, CONDITION_RUNTIME_RESTART, CONDITION_WORKSPACE_VALIDATION_FAILED,
    LABEL_SANDBOX_ID, SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED,
    WORKSPACE_VALIDATION_FAILED_MESSAGE, supervisor_image_should_refresh,
};
use openshell_core::progress::{
    PROGRESS_STEP_PULLING_IMAGE, PROGRESS_STEP_REQUESTING_SANDBOX, PROGRESS_STEP_STARTING_SANDBOX,
    mark_progress_active, mark_progress_complete, mark_progress_detail,
};
use openshell_core::proto::compute::v1::{
    CpuResourceCapabilities, DriverCondition, DriverPlatformEvent, DriverSandbox,
    DriverSandboxStatus, DriverSandboxTemplate, GetCapabilitiesResponse, GpuResourceCapabilities,
    MemoryResourceCapabilities, ResourceCapabilities, WatchSandboxesDeletedEvent,
    WatchSandboxesEvent, WatchSandboxesPlatformEvent, WatchSandboxesSandboxEvent,
    watch_sandboxes_event,
};
use openshell_core::{
    Error, ImagePullPolicy, NetworkSupervisorTrustBundle, Result as CoreResult,
    SupervisorIpv6EgressConfig, UpstreamProxyConfig,
};
use openshell_isolation_interface::contract::ResolvedWorkloadIdentity;
use openshell_sandbox_backend::boundary_protocol::{
    BoundaryConfig, GatewayVerificationKey, SandboxRuntimeDescriptor, SandboxTlsClientConfig,
    SandboxTlsServerConfig, generate_sandbox_tls_material,
};
use opentelemetry::trace::TraceContextExt as _;
use prost::Message as _;
use tokio::sync::{Mutex, Notify, broadcast, oneshot};
use tokio::task::JoinHandle;
use tonic::Status;
use tracing::{Instrument as _, debug, info, warn};
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use url::Url;

use crate::client::{CriClient, RuntimeInfo, status_from_cri};
use crate::config::CriComputeConfig;
use crate::cri;
use crate::image::{ImageMetadata, resolve_identity};
use crate::isolation::{self, CriBoundarySpec, RouteReader};
use crate::spec::{
    self, PodIdentity, ROLE_SANDBOX, ROLE_SUPERVISOR, SUPERVISOR_STATE_MOUNT_PATH,
    SupervisorContainer, WorkloadContainer,
};
use crate::state::{self, Owner, SandboxPaths};

const WATCH_BUFFER: usize = 128;
const WATCH_POLL_INTERVAL: Duration = Duration::from_secs(2);
const WATCH_POLL_MAX_BACKOFF: Duration = Duration::from_secs(30);
const EVENT_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const SUPERVISOR_POLL_INTERVAL: Duration = Duration::from_secs(1);
const READINESS_POLL_INTERVAL: Duration = Duration::from_millis(10);
// Container status RPCs while waiting for readiness run less often.
const READINESS_STATUS_INTERVAL: Duration = Duration::from_millis(250);
// The gateway closes a supervisor session as soon as it commits a sandbox to
// Stopping, just before StopSandbox arrives. Give that request a bounded
// opportunity to mark the exit intentional.
const SUPERVISOR_INTENTIONAL_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
// Longer than the supervisor's own bound on stopping its workload.
const SUPERVISOR_STOP_TIMEOUT_SECS: i64 = 10;
const MAX_LOG_TAIL_BYTES: u64 = 16 * 1024;
const REMOVE_ATTEMPTS: u32 = 20;
const REMOVE_RETRY_DELAY: Duration = Duration::from_millis(100);

const RUNTIME_DESCRIPTOR_FILE: &str = "runtime-descriptor.json";
const SUPERVISOR_AUTH_FILE: &str = "supervisor-auth.json";
const BOOTSTRAP_FILE: &str = "bootstrap.json";
const CERTIFICATE_FILE: &str = "server.crt";
const PRIVATE_KEY_FILE: &str = "server.key";
const MAIN_PROCESS_SPEC_FILE: &str = "main-process.json";
const WORKSPACE_ROOT_FILE: &str = "workspace-root";
const START_GENERATION_FILE: &str = "start-generation";
const WORKLOAD_POD_FILE: &str = "workload-pod.pb";
const WORKLOAD_CONTAINER_FILE: &str = "workload-container.pb";
const IMAGE_ENVIRONMENT_FILE: &str = "image-environment.json";

/// Immutable driver settings resolved at start.
#[derive(Debug, Clone)]
struct RuntimeConfig {
    allow_driver_config: bool,
    resource_admission: openshell_core::resource_admission::ResourceAdmissionConfig,
    default_image: String,
    image_pull_policy: ImagePullPolicy,
    namespace: String,
    state_dir: PathBuf,
    runtime_handler: String,
    stop_timeout_secs: u32,
    log_level: String,
    sandbox_runtime_image_id: String,
    supervisor_image_id: String,
    supervisor_grpc_endpoint: String,
    host_gateway_ip: Option<IpAddr>,
    supervisor_otlp: openshell_core::sandbox_env::SupervisorOtlp,
    supervisor_gateway_name: Option<String>,
    ssh_socket_path: String,
    guest_tls_ca: Option<PathBuf>,
    sandbox_pids_limit: Option<std::num::NonZeroI64>,
    upstream_proxy: UpstreamProxyConfig,
    proxy_ca_bundle: Option<PathBuf>,
    ipv6_egress: SupervisorIpv6EgressConfig,
    network_trust: Option<NetworkSupervisorTrustBundle>,
    supervisor_owner: Owner,
    supervisor_dials: bool,
    read_routes: RouteReader,
}

/// The CRI compute driver.
#[derive(Clone)]
pub struct CriComputeDriver {
    client: CriClient,
    runtime: RuntimeInfo,
    config: Arc<RuntimeConfig>,
    events: broadcast::Sender<WatchSandboxesEvent>,
    pending: Arc<Mutex<HashMap<String, PendingSandbox>>>,
    supervisors: Arc<Mutex<HashMap<String, SupervisorProcess>>>,
    failures: Arc<Mutex<HashMap<String, RuntimeFailure>>>,
    fences: Arc<std::sync::Mutex<Fences>>,
    gates: Arc<std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    changed: Arc<Notify>,
}

struct PendingSandbox {
    sandbox: DriverSandbox,
    task: Option<JoinHandle<()>>,
}

#[derive(Clone)]
struct RuntimeFailure {
    reason: &'static str,
    message: String,
}

#[derive(Default)]
struct Fences {
    starts_in_progress: HashSet<String>,
    stops_requested: HashSet<String>,
    previous_containers: HashMap<String, String>,
}

struct SupervisorProcess {
    shutdown: Option<oneshot::Sender<()>>,
    intentional: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

struct SupervisorPod {
    id: String,
    config: cri::PodSandboxConfig,
}

/// A supervisor pod and the result of creating its container, made while
/// the workload starts. The container is not started yet.
struct PreparedSupervisor {
    pod_id: String,
    container_id: Result<String, Status>,
}

#[derive(Debug, Clone)]
struct ProvisioningFailure {
    reason: &'static str,
    message: String,
}

impl ProvisioningFailure {
    fn new(reason: &'static str, status: &Status) -> Self {
        Self {
            reason,
            message: status.message().to_string(),
        }
    }
}

/// The workload pod and its newest container for one sandbox.
#[derive(Debug, Clone)]
struct Workload {
    sandbox: DriverSandbox,
    pod: cri::PodSandbox,
    container: Option<cri::Container>,
}

impl Workload {
    fn container_state(&self) -> Option<cri::ContainerState> {
        self.container
            .as_ref()
            .and_then(|container| cri::ContainerState::try_from(container.state).ok())
    }
}

/// Context a supervisor monitor needs to fail a sandbox closed.
#[derive(Clone)]
struct FailureContext {
    client: CriClient,
    events: broadcast::Sender<WatchSandboxesEvent>,
    failures: Arc<Mutex<HashMap<String, RuntimeFailure>>>,
    sandbox: DriverSandbox,
    namespace: String,
    container_id: String,
    stop_timeout_secs: u32,
}

impl CriComputeDriver {
    /// Connect to the runtime, prepare the trusted images, reconcile leftover
    /// state, and start watching. Requires root.
    pub async fn new(
        gateway_bind_address: SocketAddr,
        log_level: &str,
        config: &CriComputeConfig,
        network_trust: Option<NetworkSupervisorTrustBundle>,
    ) -> CoreResult<Self> {
        config.validate_table()?;
        if gateway_bind_address.port() == 0 {
            return Err(Error::config(
                "cri compute driver requires a fixed non-zero gateway bind port",
            ));
        }
        if !nix::unistd::geteuid().is_root() {
            return Err(Error::config(
                "the cri compute driver must run as root: it needs the CRI socket and sets the ownership of per-sandbox state directories",
            ));
        }
        if config.sandbox_pids_limit.is_some()
            && !Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
        {
            return Err(Error::config(
                "the cri compute driver applies sandbox_pids_limit through cgroup v2; this host does not use cgroup v2",
            ));
        }
        let (client, runtime) = crate::client::connect_and_check(config.socket_path.as_deref())
            .await
            .map_err(Error::execution)?;
        info!(
            runtime = %runtime.name,
            version = %runtime.version,
            socket = %runtime.socket.display(),
            "Connected to CRI runtime"
        );
        let supervisor_dials = client
            .status(true)
            .await
            .is_ok_and(|status| isolation::host_network_unconfined(&status.info));
        if supervisor_dials {
            info!(
                "The CRI runtime does not confine host-network pods with SELinux; supervisors dial their sandbox runtime"
            );
        }
        let tls = config.guest_tls_ca.is_some();
        let grpc_endpoint = if config.grpc_endpoint.trim().is_empty() {
            let scheme = if tls { "https" } else { "http" };
            format!("{scheme}://127.0.0.1:{}", gateway_bind_address.port())
        } else {
            config.grpc_endpoint.clone()
        };
        Url::parse(&grpc_endpoint).map_err(|error| {
            Error::config(format!(
                "invalid cri grpc_endpoint '{grpc_endpoint}': {error}"
            ))
        })?;
        if grpc_endpoint.starts_with("https://") != tls {
            return Err(Error::config(if tls {
                format!(
                    "guest_tls_ca was provided but grpc_endpoint is '{grpc_endpoint}'; TLS materials require an https:// endpoint"
                )
            } else {
                "cri compute driver requires the gateway CA when grpc_endpoint uses https://"
                    .to_string()
            }));
        }
        let supervisor_image = config
            .supervisor_image
            .clone()
            .unwrap_or_else(openshell_core::config::default_supervisor_image);
        let sandbox_runtime_image = config
            .sandbox_runtime_image
            .clone()
            .unwrap_or_else(openshell_core::config::default_sandbox_runtime_image);
        let supervisor_image_id =
            ensure_runtime_image(&client, &supervisor_image, "supervisor").await?;
        let sandbox_runtime_image_id =
            ensure_runtime_image(&client, &sandbox_runtime_image, "sandbox runtime").await?;
        let runtime_config = RuntimeConfig {
            allow_driver_config: config.allow_driver_config,
            resource_admission: config.resource_admission.clone(),
            default_image: config.default_image.clone(),
            image_pull_policy: config.image_pull_policy,
            namespace: config.sandbox_label.clone(),
            state_dir: config.state_dir.clone(),
            runtime_handler: config.runtime_handler.clone(),
            stop_timeout_secs: DEFAULT_STOP_TIMEOUT_SECS,
            log_level: log_level.to_string(),
            sandbox_runtime_image_id,
            supervisor_image_id,
            host_gateway_ip: config
                .host_gateway_ip
                .or_else(|| supervisor_host_address(&grpc_endpoint)),
            supervisor_grpc_endpoint: grpc_endpoint,
            supervisor_otlp: config.supervisor_otlp.clone(),
            supervisor_gateway_name: config.supervisor_gateway_name.clone(),
            ssh_socket_path: config.ssh_socket_path.clone(),
            guest_tls_ca: config.guest_tls_ca.clone(),
            sandbox_pids_limit: config.sandbox_pids_limit,
            upstream_proxy: config.upstream_proxy.clone(),
            proxy_ca_bundle: config.proxy_ca_bundle.clone(),
            ipv6_egress: config.ipv6_egress.clone(),
            network_trust,
            supervisor_owner: spec::SUPERVISOR_OWNER,
            supervisor_dials,
            read_routes: isolation::read_netns_routes,
        };
        Self::start(client, runtime, runtime_config)
            .await
            .map_err(|status| {
                Error::config(format!(
                    "failed to reconcile CRI sandbox state: {}",
                    status.message()
                ))
            })
    }

    /// Reconcile and start the watch loops for a connected runtime.
    async fn start(
        client: CriClient,
        runtime: RuntimeInfo,
        config: RuntimeConfig,
    ) -> Result<Self, Status> {
        let driver = Self {
            client,
            runtime,
            config: Arc::new(config),
            events: broadcast::channel(WATCH_BUFFER).0,
            pending: Arc::new(Mutex::new(HashMap::new())),
            supervisors: Arc::new(Mutex::new(HashMap::new())),
            failures: Arc::new(Mutex::new(HashMap::new())),
            fences: Arc::new(std::sync::Mutex::new(Fences::default())),
            gates: Arc::new(std::sync::Mutex::new(HashMap::new())),
            changed: Arc::new(Notify::new()),
        };
        driver.reconcile_at_startup().await?;
        tokio::spawn(driver.clone().poll_loop());
        tokio::spawn(driver.clone().event_loop());
        Ok(driver)
    }

    fn capabilities(&self) -> GetCapabilitiesResponse {
        GetCapabilitiesResponse {
            resource_admission_policy: openshell_core::resource_admission::DriverAdmissionConfig {
                allow_driver_config: self.config.allow_driver_config,
                resource_admission: self.config.resource_admission.clone(),
            }
            .acknowledgement(),
            driver_name: "cri".to_string(),
            driver_version: openshell_core::VERSION.to_string(),
            default_image: self.config.default_image.clone(),
            gateway_manages_lifecycle: true,
            supports_sandbox_authentication: false,
            driver_reports_runtime_readiness: false,
            resource_capabilities: Some(ResourceCapabilities {
                cpu: Some(CpuResourceCapabilities {
                    limit_supported: true,
                }),
                memory: Some(MemoryResourceCapabilities {
                    limit_supported: true,
                }),
                gpu: Some(GpuResourceCapabilities {
                    default_selection_supported: false,
                    count_selection_supported: false,
                }),
            }),
            rootfs_tar_staging_dir: String::new(),
            rootfs_tar_max_bytes: 0,
            extension: Some(openshell_core::extension_protocol::extension_metadata(
                openshell_core::extension_protocol::ExtensionFamily::Compute,
                "openshell/cri",
                openshell_core::VERSION,
                Vec::new(),
            )),
        }
    }

    /// Reject everything this driver cannot honor before creating anything.
    fn validated_sandbox<'a>(
        sandbox: &'a DriverSandbox,
        config: &RuntimeConfig,
    ) -> Result<&'a DriverSandboxTemplate, Status> {
        openshell_core::resource_admission::check_sandbox_driver_config(
            config.allow_driver_config,
            sandbox,
        )?;
        let spec = sandbox
            .spec
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("sandbox.spec is required"))?;
        let template = spec
            .template
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("sandbox.spec.template is required"))?;
        if template.image.trim().is_empty() {
            return Err(Status::failed_precondition(
                "cri sandboxes require a template image",
            ));
        }
        if !template.agent_socket_path.trim().is_empty() {
            return Err(Status::failed_precondition(
                "cri compute driver does not support template.agent_socket_path",
            ));
        }
        if template
            .platform_config
            .as_ref()
            .is_some_and(|config| !config.fields.is_empty())
        {
            return Err(Status::failed_precondition(
                "cri compute driver does not support template.platform_config",
            ));
        }
        if template
            .driver_config
            .as_ref()
            .is_some_and(|config| !config.fields.is_empty())
        {
            return Err(Status::failed_precondition(
                "cri compute driver accepts no driver_config: caller-supplied mounts, volumes, and CDI devices are not supported",
            ));
        }
        if template.user_namespaces == Some(true) {
            return Err(Status::failed_precondition(
                "cri compute driver does not support user namespaces",
            ));
        }
        if openshell_core::gpu::effective_driver_gpu_count(
            openshell_core::gpu::driver_gpu_requirements(spec.resource_requirements.as_ref()),
        )
        .map_err(Status::invalid_argument)?
        .is_some()
        {
            return Err(Status::failed_precondition(
                "cri compute driver does not support GPU sandboxes",
            ));
        }
        spec::container_resources(template, config.sandbox_pids_limit)?;
        Ok(template)
    }

    fn paths(&self, sandbox_id: &str) -> Result<SandboxPaths, Status> {
        SandboxPaths::new(&self.config.state_dir, &self.config.namespace, sandbox_id)
    }

    fn gate(&self, sandbox_id: &str) -> Arc<Mutex<()>> {
        self.gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(sandbox_id.to_string())
            .or_default()
            .clone()
    }

    fn fences(&self) -> std::sync::MutexGuard<'_, Fences> {
        self.fences
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // ---------------------------------------------------------------------
    // Observation
    // ---------------------------------------------------------------------

    async fn workloads(&self, sandbox_id: Option<&str>) -> Result<Vec<Workload>, Status> {
        let selector = spec::selector(&self.config.namespace, Some(ROLE_SANDBOX), sandbox_id);
        let pods = self
            .client
            .list_pod_sandboxes(selector.clone())
            .await
            .map_err(|status| status_from_cri("list CRI workload pods", &status))?;
        let containers = self
            .client
            .list_containers(selector)
            .await
            .map_err(|status| status_from_cri("list CRI workload containers", &status))?;
        Ok(group_workloads(pods, containers))
    }

    async fn find_workload(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
    ) -> Result<Option<Workload>, Status> {
        let workloads = self
            .workloads((!sandbox_id.is_empty()).then_some(sandbox_id))
            .await?;
        let mut matches = workloads.into_iter().filter(|workload| {
            (sandbox_id.is_empty() || workload.sandbox.id == sandbox_id)
                && (sandbox_name.is_empty() || workload.sandbox.name == sandbox_name)
        });
        let selected = matches.next();
        if matches.next().is_some() {
            return Err(Status::failed_precondition(
                "multiple managed CRI workloads match the sandbox name",
            ));
        }
        Ok(selected)
    }

    async fn snapshot(&self, workload: &Workload) -> DriverSandbox {
        let mut exit = None;
        if let Some(container) = workload.container.as_ref()
            && workload.container_state() == Some(cri::ContainerState::ContainerExited)
        {
            match self.client.container_status(&container.id).await {
                Ok(status) => exit = status,
                Err(error) => {
                    debug!(container_id = %container.id, %error, "Could not read CRI container exit");
                }
            }
        }
        let mut sandbox = workload.sandbox.clone();
        sandbox.status = Some(workload_status(workload, exit.as_ref()));
        if workload.container_state() == Some(cri::ContainerState::ContainerRunning)
            && let Some(failure) = self.failures.lock().await.get(&sandbox.id).cloned()
        {
            set_ready_condition(
                &mut sandbox,
                error_condition(failure.reason, &failure.message),
            );
        }
        sandbox
    }

    async fn get_sandbox_snapshot(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
    ) -> Result<Option<DriverSandbox>, Status> {
        if let Some(pending) = self.pending_snapshot(sandbox_id, sandbox_name).await? {
            return Ok(Some(pending));
        }
        match self.find_workload(sandbox_id, sandbox_name).await? {
            Some(workload) => Ok(Some(self.snapshot(&workload).await)),
            None => Ok(None),
        }
    }

    async fn current_snapshots(&self) -> Result<Vec<DriverSandbox>, Status> {
        let mut by_id = HashMap::new();
        for workload in self.workloads(None).await? {
            let sandbox = self.snapshot(&workload).await;
            by_id.insert(sandbox.id.clone(), sandbox);
        }
        // Provisioning state is authoritative until the supervisor is ready.
        for (id, pending) in self.pending.lock().await.iter() {
            by_id.insert(id.clone(), pending.sandbox.clone());
        }
        let mut sandboxes: Vec<_> = by_id.into_values().collect();
        sandboxes.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(sandboxes)
    }

    async fn resolve_lifecycle_id(&self, id: &str, name: &str) -> Result<Option<String>, Status> {
        if !id.is_empty() {
            return Ok(Some(id.to_string()));
        }
        Ok(self
            .get_sandbox_snapshot(id, name)
            .await?
            .map(|sandbox| sandbox.id))
    }

    // ---------------------------------------------------------------------
    // Create
    // ---------------------------------------------------------------------

    async fn create_sandbox_inner(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        self.verify_network_trust()?;
        let template = Self::validated_sandbox(sandbox, &self.config)?;
        decode_launch_authentication(
            &sandbox
                .spec
                .as_ref()
                .map(|spec| spec.launch_authentication.clone())
                .unwrap_or_default(),
        )?;
        self.paths(&sandbox.id)?;
        if self.find_workload(&sandbox.id, "").await?.is_some() {
            return Err(Status::already_exists("sandbox already exists"));
        }
        self.reserve_pending(sandbox).await?;
        let image = template.image.clone();
        self.publish_progress(
            &sandbox.id,
            "Scheduled",
            format!("CRI sandbox accepted for image \"{image}\""),
            HashMap::from([("image_ref".to_string(), image.clone())]),
        );
        self.publish_sandbox(pending_snapshot(
            sandbox,
            &self.config.namespace,
            provisioning_condition(),
        ));

        let driver = self.clone();
        let sandbox_for_task = sandbox.clone();
        let parent = tracing::Span::current().context();
        let span = provisioning_span(&parent, sandbox, &image);
        let task = tokio::spawn(
            async move {
                Box::pin(driver.provision(sandbox_for_task)).await;
            }
            .instrument(span),
        );
        let mut pending = self.pending.lock().await;
        if let Some(record) = pending.get_mut(&sandbox.id) {
            record.task = Some(task);
        } else {
            task.abort();
        }
        Ok(())
    }

    async fn provision(&self, sandbox: DriverSandbox) {
        match Box::pin(self.provision_inner(&sandbox)).await {
            Ok(()) => {
                self.pending.lock().await.remove(&sandbox.id);
                match self.get_sandbox_snapshot(&sandbox.id, &sandbox.name).await {
                    Ok(Some(snapshot)) => self.publish_sandbox(snapshot),
                    Ok(None) => {}
                    Err(error) => {
                        warn!(sandbox_id = %sandbox.id, %error, "Failed to publish CRI sandbox snapshot after provisioning");
                    }
                }
            }
            Err(failure) => self.fail_pending(&sandbox, &failure).await,
        }
    }

    async fn provision_inner(&self, sandbox: &DriverSandbox) -> Result<(), ProvisioningFailure> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        let template = Self::validated_sandbox(sandbox, &self.config)
            .map_err(|status| ProvisioningFailure::new("ContainerCreateFailed", &status))?;
        let image = async {
            openshell_otel::record_error_result(
                self.ensure_image(&sandbox.id, &template.image)
                    .await
                    .map_err(|status| ProvisioningFailure::new("ImagePullFailed", &status)),
            )
        }
        .instrument(tracing::info_span!(
            "cri.prepare_image",
            otel.name = "cri.prepare_image",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox.id,
            image.ref = %template.image,
        ))
        .await?;
        let identity = resolve_identity(sandbox, &image)
            .map_err(|status| ProvisioningFailure::new("IdentityResolutionFailed", &status))?;
        let workspace_root = workspace_root(&image)
            .map_err(|status| ProvisioningFailure::new("ContainerCreateFailed", &status))?;
        let resources = spec::container_resources(template, self.config.sandbox_pids_limit)
            .map_err(|status| ProvisioningFailure::new("ContainerCreateFailed", &status))?;
        let paths = self
            .paths(&sandbox.id)
            .map_err(|status| ProvisioningFailure::new("BoundaryStateCreateFailed", &status))?;
        paths
            .create(
                Owner {
                    uid: identity.uid,
                    gid: identity.gid,
                },
                self.config.supervisor_owner,
            )
            .map_err(|status| ProvisioningFailure::new("BoundaryStateCreateFailed", &status))?;

        match Box::pin(self.launch_new(
            sandbox,
            template,
            &image,
            &identity,
            &workspace_root,
            resources,
            &paths,
        ))
        .await
        {
            Ok(Launched::Ready) => span_status.finish(Ok(())),
            Ok(Launched::Stopped) => Ok(()),
            Err(failure) => {
                if let Err(error) = self.remove_sandbox_objects(&sandbox.id, false).await {
                    warn!(sandbox_id = %sandbox.id, %error, "Failed to remove CRI pods after a failed create");
                }
                if let Err(error) = paths.remove() {
                    warn!(sandbox_id = %sandbox.id, %error, "Failed to remove CRI sandbox state after a failed create");
                }
                Err(failure)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn launch_new(
        &self,
        sandbox: &DriverSandbox,
        template: &DriverSandboxTemplate,
        image: &ImageMetadata,
        identity: &ResolvedWorkloadIdentity,
        workspace_root: &str,
        resources: cri::LinuxContainerResources,
        paths: &SandboxPaths,
    ) -> Result<Launched, ProvisioningFailure> {
        let level = spec::selinux_level(&self.config.namespace, &sandbox.id);
        let pod_identity = PodIdentity {
            sandbox_id: &sandbox.id,
            sandbox_name: &sandbox.name,
            workspace: &sandbox.workspace,
            namespace: &self.config.namespace,
            selinux_level: &level,
        };
        let pod_config =
            spec::workload_pod_config(&pod_identity, identity, &template.labels, paths, &nonce());
        let failure = |reason| move |status: Status| ProvisioningFailure::new(reason, &status);
        let supervisor_failure = |status: Status| {
            ProvisioningFailure::new(
                supervisor_start_failure_reason(&status, "ControlSupervisorStartFailed"),
                &status,
            )
        };
        state::write_file(
            &paths.driver().join(WORKLOAD_POD_FILE),
            &pod_config.encode_to_vec(),
            0o600,
            None,
        )
        .map_err(failure("BoundaryStateCreateFailed"))?;
        // The supervisor pod does not depend on the workload pod. Both calls
        // finish before either result is used, so a failure cleanup sees
        // every pod that was created.
        let workload_pod = async {
            let pod_id = self
                .run_workload_pod(&sandbox.id, pod_config.clone())
                .await
                .map_err(failure("PodSandboxCreateFailed"))?;
            self.verify_network_fence(&pod_id)
                .await
                .map_err(failure("OuterFenceRejected"))?;
            Ok::<_, ProvisioningFailure>(pod_id)
        };
        let (pod_id, supervisor_pod) = tokio::join!(workload_pod, self.run_supervisor_pod(sandbox));
        let pod_id = pod_id?;
        let supervisor_pod = supervisor_pod.map_err(supervisor_failure)?;
        let container_config = spec::workload_container_config(
            &WorkloadContainer {
                identity: &pod_identity,
                workload: identity,
                image_id: &image.id,
                image_ref: &template.image,
                sandbox_runtime_image: &self.config.sandbox_runtime_image_id,
                template_labels: &template.labels,
                environment: boundary_environment(sandbox, &self.config),
                resources,
                workspace_root,
                config_used: false,
                attempt: 0,
            },
            paths,
        );
        state::write_file(
            &paths.driver().join(WORKLOAD_CONTAINER_FILE),
            &container_config.encode_to_vec(),
            0o600,
            None,
        )
        .map_err(failure("BoundaryStateCreateFailed"))?;
        let container_id = self
            .create_workload_container(&sandbox.id, &pod_id, container_config, pod_config)
            .await
            .map_err(failure("ContainerCreateFailed"))?;
        self.publish_progress(
            &sandbox.id,
            "Created",
            format!("Created CRI workload container \"{container_id}\""),
            HashMap::from([("container_id".to_string(), container_id.clone())]),
        );
        prepare_boundary_files(
            sandbox,
            &self.config,
            paths,
            &pod_id,
            &container_id,
            image,
            identity,
            workspace_root,
        )
        .map_err(failure("BoundaryConfigWriteFailed"))?;
        self.verify_network_trust().map_err(supervisor_failure)?;
        let supervisor_config = self
            .supervisor_container_config(sandbox, paths)
            .map_err(supervisor_failure)?;
        // The supervisor container is created while the workload starts and
        // is started only after it.
        let (started, supervisor_id) = tokio::join!(
            self.start_workload_container(&sandbox.id, &container_id),
            self.create_supervisor_container(&supervisor_pod, supervisor_config),
        );
        started.map_err(failure("ContainerStartFailed"))?;
        self.failures.lock().await.remove(&sandbox.id);
        let context = self.failure_context(sandbox.clone(), container_id.clone());
        let prepared = PreparedSupervisor {
            pod_id: supervisor_pod.id,
            container_id: supervisor_id,
        };
        if let Err(status) = Box::pin(self.spawn_supervisor(sandbox, context, Some(prepared))).await
        {
            if self.stop_requested(&sandbox.id) {
                debug!(sandbox_id = %sandbox.id, "Ignoring CRI supervisor startup interruption after an explicit stop");
                return Ok(Launched::Stopped);
            }
            return Err(ProvisioningFailure::new(
                supervisor_start_failure_reason(&status, "ControlSupervisorStartFailed"),
                &status,
            ));
        }
        if self.stop_requested(&sandbox.id) {
            self.stop_supervisor(&sandbox.id).await;
            return Ok(Launched::Stopped);
        }
        self.publish_progress(
            &sandbox.id,
            "Started",
            format!("Started CRI workload container \"{container_id}\""),
            HashMap::from([("container_id".to_string(), container_id)]),
        );
        Ok(Launched::Ready)
    }

    async fn run_workload_pod(
        &self,
        sandbox_id: &str,
        config: cri::PodSandboxConfig,
    ) -> Result<String, Status> {
        async {
            openshell_otel::record_error_result(
                self.client
                    .run_pod_sandbox(config, &self.config.runtime_handler)
                    .await
                    .map_err(|status| status_from_cri("run CRI workload pod", &status)),
            )
        }
        .instrument(tracing::info_span!(
            "cri.run_pod_sandbox",
            otel.name = "cri.run_pod_sandbox",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox_id,
            pod.role = ROLE_SANDBOX,
        ))
        .await
    }

    async fn create_workload_container(
        &self,
        sandbox_id: &str,
        pod_id: &str,
        config: cri::ContainerConfig,
        pod_config: cri::PodSandboxConfig,
    ) -> Result<String, Status> {
        async {
            openshell_otel::record_error_result(
                self.client
                    .create_container(pod_id, config, pod_config)
                    .await
                    .map_err(|status| status_from_cri("create CRI workload container", &status)),
            )
        }
        .instrument(tracing::info_span!(
            "cri.create_container",
            otel.name = "cri.create_container",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox_id,
            pod.id = %pod_id,
        ))
        .await
    }

    async fn start_workload_container(
        &self,
        sandbox_id: &str,
        container_id: &str,
    ) -> Result<(), Status> {
        async {
            openshell_otel::record_error_result(
                self.client
                    .start_container(container_id)
                    .await
                    .map_err(|status| status_from_cri("start CRI workload container", &status)),
            )
        }
        .instrument(tracing::info_span!(
            "cri.start_container",
            otel.name = "cri.start_container",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox_id,
            container.id = %container_id,
        ))
        .await
    }

    /// Prove the workload pod has its own network namespace with no route
    /// off the host before any workload process runs.
    async fn verify_network_fence(&self, pod_id: &str) -> Result<(), Status> {
        let status = self
            .client
            .pod_sandbox_status(pod_id)
            .await
            .map_err(|status| status_from_cri("inspect CRI workload pod", &status))?
            .ok_or_else(|| Status::failed_precondition("CRI workload pod disappeared"))?;
        let mode = status
            .status
            .as_ref()
            .and_then(|status| status.linux.as_ref())
            .and_then(|linux| linux.namespaces.as_ref())
            .and_then(|namespaces| namespaces.options.as_ref())
            .map_or(cri::NamespaceMode::Pod as i32, |options| options.network);
        if mode != cri::NamespaceMode::Pod as i32 {
            return Err(Status::failed_precondition(
                "CRI workload pod does not have its own network namespace",
            ));
        }
        let netns = isolation::netns_path(&status.info).ok_or_else(|| {
            Status::failed_precondition(format!(
                "the CRI runtime {} did not report the workload pod's network namespace",
                self.runtime.name
            ))
        })?;
        let read_routes = self.config.read_routes;
        let tables = tokio::task::spawn_blocking(move || read_routes(&netns))
            .await
            .map_err(|error| Status::internal(format!("route check failed: {error}")))?
            .map_err(Status::failed_precondition)?;
        let routes = isolation::off_host_routes(&tables);
        if !routes.is_empty() {
            return Err(Status::failed_precondition(format!(
                "CRI workload pod has routes off the host ({}); the runtime's CNI configuration must contain only the isolated network",
                routes.join(", ")
            )));
        }
        Ok(())
    }

    // ---------------------------------------------------------------------
    // Supervisor
    // ---------------------------------------------------------------------

    fn failure_context(&self, sandbox: DriverSandbox, container_id: String) -> FailureContext {
        FailureContext {
            client: self.client.clone(),
            events: self.events.clone(),
            failures: self.failures.clone(),
            sandbox,
            namespace: self.config.namespace.clone(),
            container_id,
            stop_timeout_secs: self.config.stop_timeout_secs,
        }
    }

    fn verify_network_trust(&self) -> Result<(), Status> {
        if let Some(bundle) = self.config.network_trust.as_ref() {
            bundle.verify_artifact().map_err(|error| {
                Status::failed_precondition(format!(
                    "verify gateway-owned network additional CA artifact: {error}"
                ))
            })?;
        }
        Ok(())
    }

    async fn replace_supervisor(&self, sandbox_id: &str, process: SupervisorProcess) {
        let previous = self
            .supervisors
            .lock()
            .await
            .insert(sandbox_id.to_string(), process);
        if let Some(previous) = previous {
            stop_supervisor_process(previous).await;
        }
    }

    async fn stop_supervisor(&self, sandbox_id: &str) {
        let process = self.supervisors.lock().await.remove(sandbox_id);
        if let Some(process) = process {
            stop_supervisor_process(process).await;
        }
    }

    async fn remove_supervisor_pods(&self, sandbox_id: Option<&str>) -> Result<(), Status> {
        let pods = self
            .client
            .list_pod_sandboxes(spec::selector(
                &self.config.namespace,
                Some(ROLE_SUPERVISOR),
                sandbox_id,
            ))
            .await
            .map_err(|status| status_from_cri("list CRI supervisor pods", &status))?;
        for pod in pods {
            remove_pod(&self.client, &pod.id).await?;
        }
        Ok(())
    }

    /// Stage the supervisor's files and build its container config.
    fn supervisor_container_config(
        &self,
        sandbox: &DriverSandbox,
        paths: &SandboxPaths,
    ) -> Result<cri::ContainerConfig, Status> {
        let driver_dir = paths.driver();
        stage_supervisor_files(&self.config, paths)?;
        let main_process_spec =
            String::from_utf8_lossy(&state::read_file(&driver_dir.join(MAIN_PROCESS_SPEC_FILE))?)
                .into_owned();
        let workspace_root =
            String::from_utf8_lossy(&state::read_file(&driver_dir.join(WORKSPACE_ROOT_FILE))?)
                .into_owned();
        let image_environment: Vec<(String, String)> =
            serde_json::from_slice(&state::read_file(&driver_dir.join(IMAGE_ENVIRONMENT_FILE))?)
                .map_err(|error| Status::internal(format!("decode image environment: {error}")))?;
        let level = spec::selinux_level(&self.config.namespace, &sandbox.id);
        let identity = PodIdentity {
            sandbox_id: &sandbox.id,
            sandbox_name: &sandbox.name,
            workspace: &sandbox.workspace,
            namespace: &self.config.namespace,
            selinux_level: &level,
        };
        let mut environment = supervisor_environment(sandbox, &self.config, &main_process_spec);
        environment.extend(image_environment);
        Ok(spec::supervisor_container_config(
            &SupervisorContainer {
                identity: &identity,
                image_id: &self.config.supervisor_image_id,
                args: supervisor_args(&self.config, &workspace_root),
                environment,
            },
            paths,
        ))
    }

    /// Replace any supervisor pod of the sandbox with a new one.
    async fn run_supervisor_pod(&self, sandbox: &DriverSandbox) -> Result<SupervisorPod, Status> {
        let paths = self.paths(&sandbox.id)?;
        self.remove_supervisor_pods(Some(&sandbox.id)).await?;
        // The health socket of an earlier supervisor would read as ready.
        let _ = std::fs::remove_file(paths.supervisor_health_socket());

        let level = spec::selinux_level(&self.config.namespace, &sandbox.id);
        let identity = PodIdentity {
            sandbox_id: &sandbox.id,
            sandbox_name: &sandbox.name,
            workspace: &sandbox.workspace,
            namespace: &self.config.namespace,
            selinux_level: &level,
        };
        let config = spec::supervisor_pod_config(&identity, &paths, &nonce());
        let id = async {
            openshell_otel::record_error_result(
                self.client
                    .run_pod_sandbox(config.clone(), &self.config.runtime_handler)
                    .await
                    .map_err(|status| status_from_cri("run CRI supervisor pod", &status)),
            )
        }
        .instrument(tracing::info_span!(
            "cri.run_pod_sandbox",
            otel.name = "cri.run_pod_sandbox",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox.id,
            pod.role = ROLE_SUPERVISOR,
        ))
        .await?;
        Ok(SupervisorPod { id, config })
    }

    async fn create_supervisor_container(
        &self,
        pod: &SupervisorPod,
        config: cri::ContainerConfig,
    ) -> Result<String, Status> {
        self.client
            .create_container(&pod.id, config, pod.config.clone())
            .await
            .map_err(|status| status_from_cri("create CRI supervisor container", &status))
    }

    /// Start a supervisor and wait for it to become ready. Without a
    /// prepared supervisor, create its pod and container first.
    async fn spawn_supervisor(
        &self,
        sandbox: &DriverSandbox,
        failure: FailureContext,
        prepared: Option<PreparedSupervisor>,
    ) -> Result<(), Status> {
        let paths = self.paths(&sandbox.id)?;
        // Last check before the trusted supervisor receives the artifact.
        let (pod_id, created) = if let Some(prepared) = prepared {
            (
                prepared.pod_id,
                self.verify_network_trust().and(prepared.container_id),
            )
        } else {
            self.verify_network_trust()?;
            let container_config = self.supervisor_container_config(sandbox, &paths)?;
            let pod = self.run_supervisor_pod(sandbox).await?;
            let created = self
                .create_supervisor_container(&pod, container_config)
                .await;
            (pod.id, created)
        };
        let started = async {
            let id = created?;
            self.client
                .start_container(&id)
                .await
                .map_err(|status| status_from_cri("start CRI supervisor container", &status))?;
            Ok::<_, Status>(id)
        }
        .await;
        let supervisor_id = match started {
            Ok(id) => id,
            Err(status) => {
                let _ = remove_pod(&self.client, &pod_id).await;
                return Err(status);
            }
        };

        let (shutdown, shutdown_requested) = oneshot::channel();
        let intentional = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(monitor_supervisor(
            failure.clone(),
            pod_id,
            supervisor_id.clone(),
            paths.logs(),
            shutdown_requested,
            intentional.clone(),
            self.changed.clone(),
        ));
        // Register before waiting so a concurrent stop or delete owns the
        // supervisor's removal.
        self.replace_supervisor(
            &sandbox.id,
            SupervisorProcess {
                shutdown: Some(shutdown),
                intentional: intentional.clone(),
                task,
            },
        )
        .await;
        if let Err(status) = self
            .wait_for_supervisor_ready(&paths, &supervisor_id, &failure.container_id, &sandbox.id)
            .await
        {
            let ours = {
                let mut supervisors = self.supervisors.lock().await;
                if supervisors
                    .get(&sandbox.id)
                    .is_some_and(|process| Arc::ptr_eq(&process.intentional, &intentional))
                {
                    supervisors.remove(&sandbox.id)
                } else {
                    None
                }
            };
            if let Some(process) = ours {
                stop_supervisor_process(process).await;
            }
            return Err(status);
        }
        Ok(())
    }

    /// Wait until the supervisor's readiness socket accepts a connection.
    /// The gateway owns the provisioning deadline; only an exit fails here.
    async fn wait_for_supervisor_ready(
        &self,
        paths: &SandboxPaths,
        supervisor_id: &str,
        workload_id: &str,
        sandbox_id: &str,
    ) -> Result<(), Status> {
        let health = paths.supervisor_health_socket();
        let mut next_status_check = tokio::time::Instant::now();
        loop {
            if health_socket_accepts(&health).await {
                return Ok(());
            }
            if tokio::time::Instant::now() < next_status_check {
                tokio::time::sleep(READINESS_POLL_INTERVAL).await;
                continue;
            }
            next_status_check = tokio::time::Instant::now() + READINESS_STATUS_INTERVAL;
            let workload = self
                .client
                .container_status(workload_id)
                .await
                .map_err(|status| status_from_cri("inspect CRI workload container", &status))?;
            if workload
                .is_none_or(|status| status.state != cri::ContainerState::ContainerRunning as i32)
            {
                return Err(Status::unavailable(
                    "CRI sandbox exited before supervisor became ready",
                ));
            }
            let supervisor = self
                .client
                .container_status(supervisor_id)
                .await
                .map_err(|status| status_from_cri("inspect CRI supervisor container", &status))?;
            match supervisor {
                Some(status) if status.state == cri::ContainerState::ContainerExited as i32 => {
                    let log_tail = log_tail(&paths.logs(), spec::SUPERVISOR_CONTAINER);
                    if status.exit_code == SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED {
                        warn!(sandbox_id, supervisor_logs = %log_tail, "CRI sandbox rejected the image working directory");
                        return Err(Status::failed_precondition(
                            WORKSPACE_VALIDATION_FAILED_MESSAGE,
                        ));
                    }
                    warn!(sandbox_id, supervisor_logs = %log_tail, "CRI supervisor exited before becoming ready");
                    return Err(Status::unavailable(format!(
                        "CRI supervisor exited before becoming ready{}",
                        format_log_tail(&log_tail)
                    )));
                }
                None => {
                    if let Some(failure) = self.failures.lock().await.get(sandbox_id)
                        && failure.reason == CONDITION_WORKSPACE_VALIDATION_FAILED
                    {
                        return Err(Status::failed_precondition(
                            WORKSPACE_VALIDATION_FAILED_MESSAGE,
                        ));
                    }
                    return Err(Status::unavailable(
                        "CRI supervisor container disappeared before becoming ready",
                    ));
                }
                Some(_) => tokio::time::sleep(READINESS_POLL_INTERVAL).await,
            }
        }
    }

    async fn ensure_supervisor(&self, workload: &Workload) -> Result<(), Status> {
        let sandbox = &workload.sandbox;
        let container_id = workload
            .container
            .as_ref()
            .map(|container| container.id.clone())
            .ok_or_else(|| Status::failed_precondition("CRI workload container is missing"))?;
        let stale = {
            let mut supervisors = self.supervisors.lock().await;
            match supervisors.get(&sandbox.id) {
                Some(process) if !process.task.is_finished() => return Ok(()),
                Some(_) => supervisors.remove(&sandbox.id),
                None => None,
            }
        };
        if let Some(stale) = stale {
            stop_supervisor_process(stale).await;
        }
        let context = self.failure_context(sandbox.clone(), container_id);
        let descriptor = self
            .paths(&sandbox.id)?
            .driver()
            .join(RUNTIME_DESCRIPTOR_FILE);
        if !descriptor.is_file() {
            let status = Status::failed_precondition(
                "CRI sandbox runtime descriptor is missing; refusing to leave the workload running without its supervisor",
            );
            handle_runtime_failure(
                context,
                "ControlSupervisorExited",
                status.message().to_string(),
            )
            .await;
            return Err(status);
        }
        self.failures.lock().await.remove(&sandbox.id);
        match Box::pin(self.spawn_supervisor(sandbox, context.clone(), None)).await {
            Ok(()) => Ok(()),
            Err(status) => {
                handle_runtime_failure(
                    context,
                    supervisor_start_failure_reason(&status, "ControlSupervisorExited"),
                    format!("failed to start CRI supervisor: {}", status.message()),
                )
                .await;
                Err(status)
            }
        }
    }

    // ---------------------------------------------------------------------
    // Stop, start, delete
    // ---------------------------------------------------------------------

    async fn stop_sandbox(&self, sandbox_id: &str, sandbox_name: &str) -> Result<(), Status> {
        let gate = self.gate(sandbox_id);
        let _lifecycle = gate.lock().await;
        self.fences().stops_requested.insert(sandbox_id.to_string());
        let result = self.stop_sandbox_inner(sandbox_id, sandbox_name).await;
        if result.is_err() {
            self.fences().stops_requested.remove(sandbox_id);
        }
        result?;
        if let Some(snapshot) = self.get_sandbox_snapshot(sandbox_id, sandbox_name).await? {
            self.publish_sandbox(snapshot);
        }
        Ok(())
    }

    async fn stop_sandbox_inner(&self, sandbox_id: &str, sandbox_name: &str) -> Result<(), Status> {
        let workload = self.find_workload(sandbox_id, sandbox_name).await?;
        // Cancel a create still waiting for its supervisor before removing it.
        let mut pending = self.remove_pending(sandbox_id, sandbox_name).await?;
        if let Some(task) = pending.as_mut().and_then(|record| record.task.take()) {
            task.abort();
            let _ = task.await;
        }
        self.stop_supervisor(sandbox_id).await;
        self.remove_supervisor_pods(Some(sandbox_id)).await?;
        let Some(workload) = workload else {
            if let Some(record) = pending {
                self.failures.lock().await.remove(&record.sandbox.id);
                self.remove_sandbox_objects(&record.sandbox.id, false)
                    .await?;
                self.paths(&record.sandbox.id)?.remove()?;
                self.publish_deleted(record.sandbox.id);
                return Ok(());
            }
            return Err(Status::not_found("sandbox not found"));
        };
        if let Some(container) = workload.container.as_ref() {
            self.client
                .stop_container(&container.id, i64::from(self.config.stop_timeout_secs))
                .await
                .map_err(|status| status_from_cri("stop CRI workload container", &status))?;
        }
        self.failures.lock().await.remove(sandbox_id);
        Ok(())
    }

    /// Start a stopped sandbox, or reattach a supervisor to a running one.
    /// Returns `Ok(false)` when no workload exists.
    #[tracing::instrument(
        name = "cri.start_sandbox",
        skip_all,
        fields(
            otel.name = "cri.start_sandbox",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox_id,
            sandbox.name = %sandbox_name,
        )
    )]
    async fn start_sandbox(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
        generation_id: &str,
        launch_authentication: &[u8],
    ) -> Result<bool, Status> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        if sandbox_id.is_empty() && sandbox_name.is_empty() {
            return span_status.finish(Err(Status::invalid_argument(
                "sandbox_id or sandbox_name is required",
            )));
        }
        let generation = openshell_core::sandbox_generation::SandboxGenerationId::parse(
            generation_id.to_string(),
        )
        .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let Some(resolved) = self.resolve_lifecycle_id(sandbox_id, sandbox_name).await? else {
            return span_status.finish(Err(Status::not_found("sandbox not found")));
        };
        let gate = self.gate(&resolved);
        let _lifecycle = gate.lock().await;
        {
            let mut fences = self.fences();
            fences.stops_requested.remove(&resolved);
            fences.starts_in_progress.insert(resolved.clone());
        }
        let result = Box::pin(self.start_sandbox_inner(
            &resolved,
            sandbox_name,
            &generation,
            launch_authentication,
        ))
        .await;
        self.fences().starts_in_progress.remove(&resolved);
        span_status.finish(result)
    }

    async fn start_sandbox_inner(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
        generation: &openshell_core::sandbox_generation::SandboxGenerationId,
        launch_authentication: &[u8],
    ) -> Result<bool, Status> {
        self.verify_network_trust()?;
        let Some(workload) = self.find_workload(sandbox_id, sandbox_name).await? else {
            return Ok(false);
        };
        if let Some(container) = workload.container.as_ref()
            && (!self.config.allow_driver_config || self.config.resource_admission.enabled)
        {
            openshell_core::resource_admission::check_config_provenance(
                self.config.allow_driver_config,
                container
                    .labels
                    .get(openshell_core::resource_admission::CONFIG_USED_LABEL)
                    .map(String::as_str),
            )?;
        }
        let paths = self.paths(sandbox_id)?;
        if workload.container_state() == Some(cri::ContainerState::ContainerRunning) {
            adopt_or_verify_generation(&paths, generation)?;
            if !launch_authentication.is_empty() {
                // A gateway restart refreshes supervisor credentials; the
                // running workload keeps its channel identity and processes.
                self.stop_supervisor(sandbox_id).await;
                refresh_supervisor_authentication(&paths, launch_authentication)?;
            }
            Box::pin(self.ensure_supervisor(&workload)).await?;
            return Ok(true);
        }

        if let Some(container) = workload.container.as_ref() {
            self.fences()
                .previous_containers
                .insert(sandbox_id.to_string(), container.id.clone());
        }
        let driver_dir = paths.driver();
        state::write_file(
            &driver_dir.join(START_GENERATION_FILE),
            generation.as_str().as_bytes(),
            0o600,
            None,
        )?;
        let pod_config = cri::PodSandboxConfig::decode(
            state::read_file(&driver_dir.join(WORKLOAD_POD_FILE))?.as_slice(),
        )
        .map_err(|error| {
            Status::failed_precondition(format!("decode CRI workload pod: {error}"))
        })?;
        let mut container_config = cri::ContainerConfig::decode(
            state::read_file(&driver_dir.join(WORKLOAD_CONTAINER_FILE))?.as_slice(),
        )
        .map_err(|error| {
            Status::failed_precondition(format!("decode CRI workload container: {error}"))
        })?;
        // CRI containers cannot restart; replace the exited one. A pod that
        // lost its sandbox, such as after a host restart, is replaced too.
        let pod_ready = workload.pod.state == cri::PodSandboxState::SandboxReady as i32;
        let pod_id = if pod_ready {
            workload.pod.id.clone()
        } else {
            remove_pod(&self.client, &workload.pod.id).await?;
            let mut pod_config = pod_config.clone();
            if let Some(metadata) = pod_config.metadata.as_mut() {
                metadata.uid = format!("{sandbox_id}-workload-{}", nonce());
            }
            let id = self.run_workload_pod(sandbox_id, pod_config).await?;
            self.verify_network_fence(&id).await?;
            id
        };
        let attempt = workload
            .container
            .as_ref()
            .and_then(|container| container.metadata.as_ref())
            .map_or(0, |metadata| metadata.attempt.saturating_add(1));
        if let Some(container) = workload.container.as_ref()
            && pod_ready
        {
            self.client
                .remove_container(&container.id)
                .await
                .map_err(|status| status_from_cri("remove exited CRI workload", &status))?;
        }
        if let Some(metadata) = container_config.metadata.as_mut() {
            metadata.attempt = attempt;
        }
        let container_id = self
            .create_workload_container(sandbox_id, &pod_id, container_config, pod_config)
            .await?;
        if launch_authentication.is_empty() {
            rebind_boundary(&paths, &pod_id, &container_id)?;
        } else {
            refresh_boundary_authentication(&paths, launch_authentication, &pod_id, &container_id)?;
        }
        restore_channel_files(&paths)?;
        self.start_workload_container(sandbox_id, &container_id)
            .await?;
        adopt_or_verify_generation(&paths, generation)?;
        let Some(workload) = self.find_workload(sandbox_id, "").await? else {
            return Ok(false);
        };
        Box::pin(self.ensure_supervisor(&workload)).await?;
        Ok(true)
    }

    async fn delete_sandbox(&self, sandbox_id: &str, sandbox_name: &str) -> Result<bool, Status> {
        let gate = self.gate(sandbox_id);
        let _lifecycle = gate.lock().await;
        let mut pending = self.remove_pending(sandbox_id, sandbox_name).await?;
        if let Some(task) = pending.as_mut().and_then(|record| record.task.take()) {
            task.abort();
            let _ = task.await;
        }
        let workload = self.find_workload(sandbox_id, sandbox_name).await?;
        let resolved = workload
            .as_ref()
            .map(|workload| workload.sandbox.id.clone())
            .or_else(|| pending.as_ref().map(|record| record.sandbox.id.clone()))
            .unwrap_or_else(|| sandbox_id.to_string());
        if resolved.is_empty() {
            return Ok(false);
        }
        self.stop_supervisor(&resolved).await;
        let removed = self.remove_sandbox_objects(&resolved, true).await?;
        let paths = self.paths(&resolved)?;
        let had_state = paths.exists();
        paths.remove()?;
        self.failures.lock().await.remove(&resolved);
        {
            let mut fences = self.fences();
            fences.stops_requested.remove(&resolved);
            fences.starts_in_progress.remove(&resolved);
            fences.previous_containers.remove(&resolved);
        }
        self.gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&resolved);
        let deleted = removed || had_state || pending.is_some();
        if deleted {
            self.publish_deleted(resolved);
        }
        Ok(deleted)
    }

    /// Remove every pod of one sandbox. With `graceful`, stop the workload
    /// container with the stop timeout first.
    async fn remove_sandbox_objects(
        &self,
        sandbox_id: &str,
        graceful: bool,
    ) -> Result<bool, Status> {
        self.remove_supervisor_pods(Some(sandbox_id)).await?;
        let workloads = self.workloads(Some(sandbox_id)).await?;
        let mut removed = false;
        if graceful {
            let containers = self
                .client
                .list_containers(spec::selector(
                    &self.config.namespace,
                    Some(ROLE_SANDBOX),
                    Some(sandbox_id),
                ))
                .await
                .map_err(|status| status_from_cri("list CRI workload containers", &status))?;
            for container in containers {
                if container.state == cri::ContainerState::ContainerRunning as i32 {
                    self.client
                        .stop_container(&container.id, i64::from(self.config.stop_timeout_secs))
                        .await
                        .map_err(|status| status_from_cri("stop CRI workload", &status))?;
                }
            }
        }
        let pods = self
            .client
            .list_pod_sandboxes(spec::selector(
                &self.config.namespace,
                Some(ROLE_SANDBOX),
                Some(sandbox_id),
            ))
            .await
            .map_err(|status| status_from_cri("list CRI workload pods", &status))?;
        for pod in pods {
            remove_pod(&self.client, &pod.id).await?;
            removed = true;
        }
        Ok(removed || !workloads.is_empty())
    }

    async fn reconcile_at_startup(&self) -> Result<(), Status> {
        self.verify_network_trust()?;
        // Supervisors are recreated by StartSandbox from current settings.
        self.remove_supervisor_pods(None).await?;
        let live: HashSet<String> = self
            .workloads(None)
            .await?
            .into_iter()
            .map(|workload| workload.sandbox.id)
            .collect();
        for id in state::sandbox_ids(&self.config.state_dir, &self.config.namespace)? {
            if !live.contains(&id) {
                info!(sandbox_id = %id, "Removing orphaned CRI sandbox state");
                self.paths(&id)?.remove()?;
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------------------
    // Pending records and events
    // ---------------------------------------------------------------------

    async fn reserve_pending(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        let mut pending = self.pending.lock().await;
        if pending.contains_key(&sandbox.id) {
            return Err(Status::already_exists("sandbox already exists"));
        }
        pending.insert(
            sandbox.id.clone(),
            PendingSandbox {
                sandbox: pending_snapshot(
                    sandbox,
                    &self.config.namespace,
                    provisioning_condition(),
                ),
                task: None,
            },
        );
        Ok(())
    }

    async fn pending_snapshot(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
    ) -> Result<Option<DriverSandbox>, Status> {
        let pending = self.pending.lock().await;
        let id = pending_id(&pending, sandbox_id, sandbox_name)?;
        Ok(id.and_then(|id| pending.get(&id).map(|record| record.sandbox.clone())))
    }

    async fn remove_pending(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
    ) -> Result<Option<PendingSandbox>, Status> {
        let mut pending = self.pending.lock().await;
        let Some(id) = pending_id(&pending, sandbox_id, sandbox_name)? else {
            return Ok(None);
        };
        Ok(pending.remove(&id))
    }

    async fn fail_pending(&self, sandbox: &DriverSandbox, failure: &ProvisioningFailure) {
        let snapshot = pending_snapshot(
            sandbox,
            &self.config.namespace,
            error_condition(failure.reason, &failure.message),
        );
        {
            let mut pending = self.pending.lock().await;
            let Some(record) = pending.get_mut(&sandbox.id) else {
                return;
            };
            record.sandbox = snapshot.clone();
            record.task = None;
        }
        self.publish_platform_event(
            sandbox.id.clone(),
            platform_event(
                "Warning",
                failure.reason,
                format!("CRI sandbox provisioning failed: {}", failure.message),
            ),
        );
        self.publish_sandbox(snapshot);
    }

    fn stop_requested(&self, sandbox_id: &str) -> bool {
        self.fences().stops_requested.contains(sandbox_id)
    }

    fn publish_sandbox(&self, sandbox: DriverSandbox) {
        let _ = self.events.send(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Sandbox(
                WatchSandboxesSandboxEvent {
                    sandbox: Some(sandbox),
                },
            )),
        });
    }

    fn publish_deleted(&self, sandbox_id: String) {
        let _ = self.events.send(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Deleted(
                WatchSandboxesDeletedEvent { sandbox_id },
            )),
        });
    }

    fn publish_platform_event(&self, sandbox_id: String, event: DriverPlatformEvent) {
        let _ = self.events.send(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::PlatformEvent(
                WatchSandboxesPlatformEvent {
                    sandbox_id,
                    event: Some(event),
                },
            )),
        });
    }

    fn publish_progress(
        &self,
        sandbox_id: &str,
        reason: &str,
        message: String,
        mut metadata: HashMap<String, String>,
    ) {
        attach_progress_metadata(&mut metadata, reason);
        let mut event = platform_event("Normal", reason, message);
        event.metadata = metadata;
        self.publish_platform_event(sandbox_id.to_string(), event);
    }

    /// Periodic reconcile: a missed runtime event cannot hide a change.
    async fn poll_loop(self) {
        let mut previous = self.snapshot_map().await.unwrap_or_else(|error| {
            warn!(%error, "Failed to seed CRI sandbox watch state");
            HashMap::new()
        });
        let mut backoff = WATCH_POLL_INTERVAL;
        loop {
            tokio::select! {
                () = tokio::time::sleep(backoff) => {}
                () = self.changed.notified() => {}
            }
            match self.snapshot_map().await {
                Ok(current) => {
                    self.publish_diff(&previous, &current);
                    previous = current;
                    backoff = WATCH_POLL_INTERVAL;
                }
                Err(error) => {
                    warn!(%error, backoff_secs = backoff.as_secs(), "Failed to poll CRI sandboxes");
                    backoff = (backoff * 2).min(WATCH_POLL_MAX_BACKOFF);
                }
            }
        }
    }

    /// Wake the reconcile loop on CRI container events. Runtimes that do not
    /// stream events (CRI-O without `enable_pod_events`) end the stream at
    /// once; the periodic reconcile still observes every change.
    async fn event_loop(self) {
        let mut announced = false;
        loop {
            match self.client.container_events().await {
                Ok(mut stream) => {
                    while let Some(event) = stream.next().await {
                        match event {
                            Ok(event) if self.owns_event(&event) => self.changed.notify_waiters(),
                            Ok(_) => {}
                            Err(error) => {
                                debug!(%error, "CRI container event stream ended");
                                break;
                            }
                        }
                    }
                }
                Err(error) => debug!(%error, "CRI container events are unavailable"),
            }
            if !announced {
                debug!(runtime = %self.runtime.name, "CRI container events ended; relying on periodic reconcile");
                announced = true;
            }
            tokio::time::sleep(EVENT_RETRY_INTERVAL).await;
        }
    }

    fn owns_event(&self, event: &cri::ContainerEventResponse) -> bool {
        let namespace = |labels: &HashMap<String, String>| {
            labels.get(openshell_core::driver_utils::LABEL_SANDBOX_NAMESPACE)
                == Some(&self.config.namespace)
        };
        event
            .pod_sandbox_status
            .as_ref()
            .is_some_and(|status| namespace(&status.labels))
            || event
                .containers_statuses
                .iter()
                .any(|status| namespace(&status.labels))
    }

    async fn snapshot_map(&self) -> Result<HashMap<String, DriverSandbox>, Status> {
        Ok(self
            .current_snapshots()
            .await?
            .into_iter()
            .map(|sandbox| (sandbox.id.clone(), sandbox))
            .collect())
    }

    fn publish_diff(
        &self,
        previous: &HashMap<String, DriverSandbox>,
        current: &HashMap<String, DriverSandbox>,
    ) {
        for (id, sandbox) in current {
            if previous.get(id) == Some(sandbox) || self.stale_exit(sandbox) {
                continue;
            }
            self.publish_sandbox(sandbox.clone());
        }
        for id in previous.keys() {
            if !current.contains_key(id) {
                self.publish_deleted(id.clone());
            }
        }
    }

    /// An exit observed during a start, or of the container a start replaced,
    /// must not regress the new run.
    fn stale_exit(&self, sandbox: &DriverSandbox) -> bool {
        if !reports_exit(sandbox) {
            return false;
        }
        let fences = self.fences();
        if fences.starts_in_progress.contains(&sandbox.id) {
            return true;
        }
        let instance = sandbox
            .status
            .as_ref()
            .map_or("", |status| status.instance_id.as_str());
        fences
            .previous_containers
            .get(&sandbox.id)
            .map(String::as_str)
            == Some(instance)
    }

    // ---------------------------------------------------------------------
    // Images
    // ---------------------------------------------------------------------

    async fn ensure_image(&self, sandbox_id: &str, image: &str) -> Result<ImageMetadata, Status> {
        let present = self
            .client
            .image_status(image)
            .await
            .map_err(|status| status_from_cri("inspect CRI image", &status))?;
        let present = match (self.config.image_pull_policy, present) {
            (ImagePullPolicy::Newer, _) => {
                return Err(Status::failed_precondition(
                    "cri image_pull_policy = \"newer\" is supported only by the Podman compute driver",
                ));
            }
            (ImagePullPolicy::Always, _) | (ImagePullPolicy::IfNotPresent, None) => None,
            (ImagePullPolicy::Never, None) => {
                return Err(Status::failed_precondition(format!(
                    "image '{image}' is not present in the CRI runtime and image_pull_policy=never"
                )));
            }
            (_, Some(found)) => Some(found),
        };
        let (found, info) = if let Some(found) = present {
            self.publish_progress(
                sandbox_id,
                "ImagePresent",
                format!("Image \"{image}\" is already present"),
                HashMap::from([("image_ref".to_string(), image.to_string())]),
            );
            found
        } else {
            self.publish_progress(
                sandbox_id,
                "Pulling",
                format!("Pulling image \"{image}\""),
                HashMap::from([("image_ref".to_string(), image.to_string())]),
            );
            self.client.pull_image(image).await.map_err(|status| {
                Status::failed_precondition(format!(
                    "pull image '{image}' failed: {}",
                    status.message()
                ))
            })?;
            self.publish_progress(
                sandbox_id,
                "Pulled",
                format!("Pulled image \"{image}\""),
                HashMap::from([("image_ref".to_string(), image.to_string())]),
            );
            self.client
                .image_status(image)
                .await
                .map_err(|status| status_from_cri("inspect CRI image after pull", &status))?
                .ok_or_else(|| {
                    Status::failed_precondition(format!("image '{image}' is missing after pull"))
                })?
        };
        ImageMetadata::from_status(&found, &info)
    }
}

enum Launched {
    Ready,
    Stopped,
}

fn provisioning_span(
    parent: &opentelemetry::Context,
    sandbox: &DriverSandbox,
    image_ref: &str,
) -> tracing::Span {
    let span = tracing::info_span!(
        parent: None,
        "cri.provision",
        otel.name = "cri.provision",
        otel.status_code = tracing::field::Empty,
        sandbox.id = %sandbox.id,
        sandbox.name = %sandbox.name,
        image.ref = %image_ref,
    );
    let parent_span_context = parent.span().span_context().clone();
    if parent_span_context.is_valid() {
        let parent = opentelemetry::Context::new().with_remote_span_context(parent_span_context);
        let _ = span.set_parent(parent);
    }
    span
}

/// Pull a trusted runtime image when absent or when its tag is mutable, and
/// return its immutable ID.
async fn ensure_runtime_image(client: &CriClient, image: &str, role: &str) -> CoreResult<String> {
    let present = client
        .image_status(image)
        .await
        .map_err(|status| {
            Error::execution(format!(
                "inspect CRI {role} image '{image}': {}",
                status.message()
            ))
        })?
        .is_some();
    if !present || supervisor_image_should_refresh(image) {
        info!(image, role, "Pulling CRI runtime image");
        if let Err(status) = client.pull_image(image).await {
            if !present {
                return Err(Error::config(format!(
                    "failed to pull CRI {role} image '{image}': {}",
                    status.message()
                )));
            }
            warn!(image, error = %status.message(), "Failed to refresh mutable CRI runtime image; using the local image");
        }
    }
    client
        .image_status(image)
        .await
        .map_err(|status| {
            Error::execution(format!(
                "inspect CRI {role} image '{image}': {}",
                status.message()
            ))
        })?
        .map(|(image, _)| image.id)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| Error::config(format!("CRI {role} image '{image}' has no immutable ID")))
}

/// Stop and remove a pod. A missing pod is removed.
async fn remove_pod(client: &CriClient, pod_id: &str) -> Result<(), Status> {
    let mut attempt = 0;
    loop {
        let result = match client.stop_pod_sandbox(pod_id).await {
            Ok(()) => client.remove_pod_sandbox(pod_id).await,
            Err(status) => Err(status),
        };
        match result {
            Ok(()) => return Ok(()),
            // A supervisor monitor can be removing the same pod.
            Err(status) if removal_in_progress(&status) && attempt < REMOVE_ATTEMPTS => {
                attempt += 1;
                tokio::time::sleep(REMOVE_RETRY_DELAY).await;
            }
            Err(status) => return Err(status_from_cri("remove CRI pod", &status)),
        }
    }
}

fn removal_in_progress(status: &Status) -> bool {
    let message = status.message().to_ascii_lowercase();
    message.contains("removing state")
        || message.contains("in progress")
        || message.contains("no such id")
}

/// Group pods and containers by sandbox, keeping the newest pod (ready
/// first) and its newest container.
fn group_workloads(pods: Vec<cri::PodSandbox>, containers: Vec<cri::Container>) -> Vec<Workload> {
    let mut best: HashMap<String, cri::PodSandbox> = HashMap::new();
    for pod in pods {
        let Some(id) = pod.labels.get(LABEL_SANDBOX_ID).cloned() else {
            continue;
        };
        let rank = |pod: &cri::PodSandbox| {
            (
                pod.state == cri::PodSandboxState::SandboxReady as i32,
                pod.created_at,
            )
        };
        match best.get(&id) {
            Some(existing) if rank(existing) >= rank(&pod) => {}
            _ => {
                best.insert(id, pod);
            }
        }
    }
    let mut workloads: Vec<Workload> = best
        .into_values()
        .filter_map(|pod| {
            let sandbox = spec::sandbox_from_labels(&pod.labels)?;
            let container = containers
                .iter()
                .filter(|container| container.pod_sandbox_id == pod.id)
                .max_by_key(|container| container.created_at)
                .cloned();
            Some(Workload {
                sandbox,
                pod,
                container,
            })
        })
        .collect();
    workloads.sort_by(|left, right| left.sandbox.id.cmp(&right.sandbox.id));
    workloads
}

fn workload_status(
    workload: &Workload,
    exit: Option<&cri::ContainerStatus>,
) -> DriverSandboxStatus {
    let (ready, reason, message) = match workload.container_state() {
        Some(cri::ContainerState::ContainerRunning) => (
            "True",
            "BackendReady".to_string(),
            "Container is running".to_string(),
        ),
        Some(cri::ContainerState::ContainerCreated) => (
            "False",
            "Starting".to_string(),
            "Container created".to_string(),
        ),
        Some(cri::ContainerState::ContainerExited) => {
            let (reason, message) = exit_classification(exit);
            ("False", reason, message)
        }
        Some(cri::ContainerState::ContainerUnknown) | None => (
            "False",
            "Starting".to_string(),
            "Container state is unknown".to_string(),
        ),
    };
    DriverSandboxStatus {
        name: workload.pod.metadata.as_ref().map_or_else(
            || workload.sandbox.name.clone(),
            |metadata| metadata.name.clone(),
        ),
        instance_id: workload
            .container
            .as_ref()
            .map(|container| container.id.clone())
            .unwrap_or_default(),
        conditions: vec![DriverCondition {
            r#type: "Ready".to_string(),
            status: ready.to_string(),
            reason,
            message,
            transition_time: None,
        }],
        ..Default::default()
    }
}

/// A signal kill (137/143, not OOM) is the signature of a runtime or host
/// restart and is recoverable. Other exits are terminal.
fn exit_classification(exit: Option<&cri::ContainerStatus>) -> (String, String) {
    match exit {
        Some(status) if status.reason != "OOMKilled" && matches!(status.exit_code, 137 | 143) => (
            CONDITION_RUNTIME_RESTART.to_string(),
            format!(
                "Container terminated by signal (exit code {})",
                status.exit_code
            ),
        ),
        _ => (CONDITION_EXITED.to_string(), "Container exited".to_string()),
    }
}

fn reports_exit(sandbox: &DriverSandbox) -> bool {
    sandbox.status.as_ref().is_some_and(|status| {
        status.conditions.iter().any(|condition| {
            condition.r#type == "Ready"
                && condition.status.eq_ignore_ascii_case("false")
                && condition.reason == CONDITION_EXITED
        })
    })
}

fn pending_id(
    pending: &HashMap<String, PendingSandbox>,
    sandbox_id: &str,
    sandbox_name: &str,
) -> Result<Option<String>, Status> {
    if !sandbox_id.is_empty() {
        return Ok(pending
            .get(sandbox_id)
            .map(|record| record.sandbox.id.clone()));
    }
    let mut matches = pending
        .values()
        .filter(|record| !sandbox_name.is_empty() && record.sandbox.name == sandbox_name)
        .map(|record| record.sandbox.id.clone());
    let first = matches.next();
    if first.is_some() && matches.next().is_some() {
        return Err(Status::failed_precondition(format!(
            "multiple pending CRI sandboxes are named '{sandbox_name}'; use sandbox_id"
        )));
    }
    Ok(first)
}

fn pending_snapshot(
    sandbox: &DriverSandbox,
    namespace: &str,
    condition: DriverCondition,
) -> DriverSandbox {
    DriverSandbox {
        id: sandbox.id.clone(),
        name: sandbox.name.clone(),
        namespace: namespace.to_string(),
        spec: None,
        status: Some(DriverSandboxStatus {
            name: sandbox.name.clone(),
            conditions: vec![condition],
            ..Default::default()
        }),
        workspace: sandbox.workspace.clone(),
    }
}

fn provisioning_condition() -> DriverCondition {
    DriverCondition {
        r#type: "Ready".to_string(),
        status: "False".to_string(),
        reason: "Starting".to_string(),
        message: "CRI pods are starting".to_string(),
        transition_time: None,
    }
}

fn error_condition(reason: &str, message: &str) -> DriverCondition {
    DriverCondition {
        r#type: "Ready".to_string(),
        status: "False".to_string(),
        reason: reason.to_string(),
        message: message.to_string(),
        transition_time: None,
    }
}

fn set_ready_condition(sandbox: &mut DriverSandbox, condition: DriverCondition) {
    let Some(status) = sandbox.status.as_mut() else {
        return;
    };
    if let Some(existing) = status
        .conditions
        .iter_mut()
        .find(|existing| existing.r#type == "Ready")
    {
        *existing = condition;
    } else {
        status.conditions.push(condition);
    }
}

fn platform_event(event_type: &str, reason: &str, message: String) -> DriverPlatformEvent {
    DriverPlatformEvent {
        event_time: openshell_core::time::timestamp_from_millis(openshell_core::time::now_ms())
            .ok(),
        source: "cri".to_string(),
        r#type: event_type.to_string(),
        reason: reason.to_string(),
        message,
        metadata: HashMap::new(),
    }
}

fn attach_progress_metadata(metadata: &mut HashMap<String, String>, reason: &str) {
    let image = metadata.get("image_ref").cloned();
    match reason {
        "Scheduled" => {
            mark_progress_complete(
                metadata,
                PROGRESS_STEP_REQUESTING_SANDBOX,
                "Sandbox allocated",
            );
            mark_progress_active(metadata, PROGRESS_STEP_PULLING_IMAGE);
            if let Some(image) = image {
                mark_progress_detail(metadata, image);
            }
        }
        "Pulling" => {
            mark_progress_active(metadata, PROGRESS_STEP_PULLING_IMAGE);
            if let Some(image) = image {
                mark_progress_detail(metadata, image);
            }
        }
        "ImagePresent" => {
            mark_progress_complete(
                metadata,
                PROGRESS_STEP_PULLING_IMAGE,
                "Image already present",
            );
            mark_progress_active(metadata, PROGRESS_STEP_STARTING_SANDBOX);
        }
        "Pulled" => {
            mark_progress_complete(metadata, PROGRESS_STEP_PULLING_IMAGE, "Image pulled");
            mark_progress_active(metadata, PROGRESS_STEP_STARTING_SANDBOX);
        }
        "Created" => {
            mark_progress_active(metadata, PROGRESS_STEP_STARTING_SANDBOX);
            mark_progress_detail(metadata, "Container created");
        }
        "Started" => {
            mark_progress_active(metadata, PROGRESS_STEP_STARTING_SANDBOX);
            mark_progress_detail(metadata, "Waiting for supervisor relay");
        }
        _ => {}
    }
}

fn nonce() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{:x}", now.as_nanos())
}

/// The image workspace, validated against the control paths and the image's
/// declared volumes, as the Docker driver does.
fn workspace_root(image: &ImageMetadata) -> Result<String, Status> {
    let root = driver_mounts::resolve_oci_workspace_root(&image.working_dir)
        .map_err(Status::failed_precondition)?;
    driver_mounts::validate_workspace_control_path(&root, spec::CHANNEL_MOUNT_PATH)
        .map_err(Status::failed_precondition)?;
    for volume in &image.volumes {
        driver_mounts::validate_container_mount_target(volume).map_err(|error| {
            Status::failed_precondition(format!(
                "invalid image-declared volume '{volume}': {error}"
            ))
        })?;
        driver_mounts::validate_workspace_mount_target(volume, &root).map_err(|_| {
            Status::failed_precondition(format!(
                "image-declared volume '{volume}' masks OCI WorkingDir '{root}' before workspace validation"
            ))
        })?;
        driver_mounts::validate_mount_control_path(volume, spec::CHANNEL_MOUNT_PATH)
            .map_err(Status::failed_precondition)?;
    }
    Ok(root)
}

fn supervisor_host_address(grpc_endpoint: &str) -> Option<IpAddr> {
    let endpoint = Url::parse(grpc_endpoint).ok()?;
    match endpoint.host()? {
        url::Host::Ipv4(address) => Some(IpAddr::V4(address)),
        url::Host::Ipv6(address) => Some(IpAddr::V6(address)),
        url::Host::Domain(domain) if domain.eq_ignore_ascii_case("localhost") => {
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }
        url::Host::Domain(_) => None,
    }
}

fn decode_launch_authentication(
    encoded: &[u8],
) -> Result<openshell_core::jwt::SandboxLaunchAuthentication, Status> {
    if encoded.is_empty() {
        return Err(Status::failed_precondition(
            "cri sandboxes require launch-scoped gateway authentication",
        ));
    }
    let authentication =
        serde_json::from_slice::<openshell_core::jwt::SandboxLaunchAuthentication>(encoded)
            .map_err(|error| {
                Status::failed_precondition(format!(
                    "decode CRI sandbox launch authentication: {error}"
                ))
            })?;
    authentication.validate().map_err(|error| {
        Status::failed_precondition(format!(
            "validate CRI sandbox launch authentication: {error}"
        ))
    })?;
    Ok(authentication)
}

fn verification_keys(
    keys: &[openshell_core::jwt::SessionVerificationKey],
) -> Result<Vec<GatewayVerificationKey>, Status> {
    keys.iter()
        .map(|key| {
            String::from_utf8(key.public_key_pem.clone())
                .map(|public_key_pem| GatewayVerificationKey {
                    key_id: key.key_id.clone(),
                    public_key_pem,
                })
                .map_err(|error| {
                    Status::failed_precondition(format!(
                        "sandbox verification key is not UTF-8 PEM: {error}"
                    ))
                })
        })
        .collect()
}

/// Template and sandbox environment for workload children, without the
/// variables the supervisor owns.
fn child_environment(sandbox: &DriverSandbox) -> HashMap<String, String> {
    let mut environment = sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.template.as_ref())
        .map_or_else(HashMap::new, |template| template.environment.clone());
    if let Some(spec) = sandbox.spec.as_ref() {
        environment.extend(spec.environment.clone());
    }
    for protected in [
        openshell_core::sandbox_env::ENDPOINT,
        openshell_core::sandbox_env::GATEWAY_TLS_SERVER_NAME,
        openshell_core::sandbox_env::MAIN_PROCESS_SPEC,
        openshell_core::sandbox_env::NETWORK_RUNTIME_CAPABILITIES,
        openshell_core::sandbox_env::OCI_IMAGE_USER,
        openshell_core::sandbox_env::SANDBOX,
        openshell_core::sandbox_env::SANDBOX_GID,
        openshell_core::sandbox_env::SANDBOX_ID,
        openshell_core::sandbox_env::SANDBOX_TOKEN,
        openshell_core::sandbox_env::SANDBOX_TOKEN_FILE,
        openshell_core::sandbox_env::SANDBOX_UID,
        openshell_core::sandbox_env::SSH_SOCKET_PATH,
        openshell_core::sandbox_env::TLS_CA,
        openshell_core::sandbox_env::TLS_CERT,
        openshell_core::sandbox_env::TLS_KEY,
        openshell_core::sandbox_env::USER_ENVIRONMENT,
    ] {
        environment.remove(protected);
    }
    environment
}

fn boundary_environment(sandbox: &DriverSandbox, config: &RuntimeConfig) -> Vec<(String, String)> {
    vec![
        (
            openshell_core::sandbox_env::LOG_LEVEL.to_string(),
            openshell_core::driver_utils::sandbox_log_level(sandbox, &config.log_level),
        ),
        (
            openshell_core::sandbox_env::TELEMETRY_ENABLED.to_string(),
            openshell_core::telemetry::enabled_env_value().to_string(),
        ),
    ]
}

fn supervisor_environment(
    sandbox: &DriverSandbox,
    config: &RuntimeConfig,
    main_process_spec: &str,
) -> Vec<(String, String)> {
    use openshell_core::sandbox_env as env;
    let mut environment = vec![
        (
            env::ADMITTED_ISOLATION_BACKEND.to_string(),
            openshell_sandbox_backend::BACKEND_NAME.to_string(),
        ),
        (
            env::MAIN_PROCESS_SPEC.to_string(),
            main_process_spec.to_string(),
        ),
        (
            env::ENDPOINT.to_string(),
            config.supervisor_grpc_endpoint.clone(),
        ),
        (env::SANDBOX_ID.to_string(), sandbox.id.clone()),
        (env::SANDBOX.to_string(), sandbox.name.clone()),
        (
            env::SSH_SOCKET_PATH.to_string(),
            config.ssh_socket_path.clone(),
        ),
        (
            env::PROXY_TLS_DIR.to_string(),
            "/run/openshell/proxy-tls".to_string(),
        ),
        (
            env::NETWORK_RUNTIME_CAPABILITIES.to_string(),
            env::POLICY_DNS_TRANSPARENT_TCP_CAPABILITY.to_string(),
        ),
        (
            env::LOG_LEVEL.to_string(),
            openshell_core::driver_utils::sandbox_log_level(sandbox, &config.log_level),
        ),
        (
            env::TELEMETRY_ENABLED.to_string(),
            openshell_core::telemetry::enabled_env_value().to_string(),
        ),
    ];
    let trace_context = config
        .supervisor_otlp
        .traces
        .iter()
        .flat_map(|_| openshell_otel::current_trace_context_environment());
    environment.extend(
        config
            .supervisor_otlp
            .environment()
            .into_iter()
            .chain(trace_context)
            .chain(
                config
                    .supervisor_gateway_name
                    .iter()
                    .map(|name| (env::GATEWAY_NAME, name.clone())),
            )
            .map(|(name, value)| (name.to_string(), value)),
    );
    if config.guest_tls_ca.is_some() {
        environment.push((
            env::TLS_CA.to_string(),
            format!("{SUPERVISOR_STATE_MOUNT_PATH}/tls/ca.pem"),
        ));
    }
    environment
}

const SUPERVISOR_PROXY_AUTH_FILE: &str = "upstream-proxy-auth";
const SUPERVISOR_PROXY_CA_FILE: &str = "upstream-proxy-ca-bundle.pem";
const SUPERVISOR_ADDITIONAL_CA_FILE: &str = "additional-ca-bundle.pem";

fn supervisor_args(config: &RuntimeConfig, workspace_root: &str) -> Vec<String> {
    let mut args = vec![
        "--backend-descriptor-file".to_string(),
        format!("{SUPERVISOR_STATE_MOUNT_PATH}/runtime-descriptor.json"),
        "--auth-bundle-file".to_string(),
        format!("{SUPERVISOR_STATE_MOUNT_PATH}/auth.json"),
        "--workdir".to_string(),
        workspace_root.to_string(),
        format!(
            "--health-socket-path={}",
            spec::SUPERVISOR_HEALTH_SOCKET_PATH
        ),
    ];
    let proxy = &config.upstream_proxy;
    if let Some(url) = proxy.https_proxy.as_ref() {
        args.extend(["--upstream-proxy".to_string(), url.clone()]);
    }
    if let Some(no_proxy) = proxy.no_proxy.as_ref() {
        args.extend(["--upstream-no-proxy".to_string(), no_proxy.clone()]);
    }
    if proxy.proxy_auth_file.is_some() {
        args.extend([
            "--upstream-proxy-auth-file".to_string(),
            format!("{SUPERVISOR_STATE_MOUNT_PATH}/{SUPERVISOR_PROXY_AUTH_FILE}"),
        ]);
    }
    if proxy.proxy_auth_allow_insecure == Some(true) {
        args.push("--upstream-proxy-auth-allow-insecure".to_string());
    }
    if proxy.proxy_connect_by_hostname == Some(true) {
        args.push("--upstream-proxy-connect-by-hostname".to_string());
    }
    if config.proxy_ca_bundle.is_some() {
        args.extend([
            "--upstream-proxy-ca-bundle".to_string(),
            format!("{SUPERVISOR_STATE_MOUNT_PATH}/{SUPERVISOR_PROXY_CA_FILE}"),
        ]);
    }
    args.extend(config.ipv6_egress.supervisor_args());
    if config.network_trust.is_some() {
        args.extend([
            "--additional-ca-bundle".to_string(),
            format!("{SUPERVISOR_STATE_MOUNT_PATH}/{SUPERVISOR_ADDITIONAL_CA_FILE}"),
        ]);
    }
    args
}

/// Copy the supervisor's credentials and trust material into its private
/// directory, readable only by the supervisor identity.
fn stage_supervisor_files(config: &RuntimeConfig, paths: &SandboxPaths) -> Result<(), Status> {
    let owner = Some(config.supervisor_owner);
    let driver = paths.driver();
    let supervisor = paths.supervisor();
    let auth = state::read_file(&driver.join(SUPERVISOR_AUTH_FILE))?;
    if auth.is_empty() {
        return Err(Status::failed_precondition(
            "CRI supervisor requires launch authentication",
        ));
    }
    state::write_file(
        &supervisor.join("runtime-descriptor.json"),
        &state::read_file(&driver.join(RUNTIME_DESCRIPTOR_FILE))?,
        0o400,
        owner,
    )?;
    state::write_file(&supervisor.join("auth.json"), &auth, 0o400, owner)?;
    if let Some(ca) = config.guest_tls_ca.as_ref() {
        let tls = supervisor.join("tls");
        if !tls.is_dir() {
            std::fs::create_dir(&tls).map_err(|error| {
                Status::internal(format!("create supervisor TLS directory: {error}"))
            })?;
        }
        nix::unistd::chown(
            &tls,
            Some(nix::unistd::Uid::from_raw(config.supervisor_owner.uid)),
            Some(nix::unistd::Gid::from_raw(config.supervisor_owner.gid)),
        )
        .map_err(|error| Status::internal(format!("own supervisor TLS directory: {error}")))?;
        let contents = std::fs::read(ca).map_err(|error| {
            Status::internal(format!("read gateway CA {}: {error}", ca.display()))
        })?;
        state::write_file(&tls.join("ca.pem"), &contents, 0o400, owner)?;
    }
    if let Some(path) = config.upstream_proxy.proxy_auth_file.as_ref() {
        let contents = std::fs::read(path).map_err(|error| {
            Status::internal(format!(
                "read upstream proxy credential {}: {error}",
                path.display()
            ))
        })?;
        state::write_file(
            &supervisor.join(SUPERVISOR_PROXY_AUTH_FILE),
            &contents,
            0o400,
            owner,
        )?;
    }
    if let Some(path) = config.proxy_ca_bundle.as_ref() {
        let path = path
            .to_str()
            .ok_or_else(|| Status::failed_precondition("proxy_ca_bundle must be valid UTF-8"))?;
        let contents = openshell_core::driver_utils::read_upstream_proxy_ca_bundle_file(
            path,
            "proxy_ca_bundle",
        )
        .map_err(Status::failed_precondition)?;
        state::write_file(
            &supervisor.join(SUPERVISOR_PROXY_CA_FILE),
            contents.as_bytes(),
            0o444,
            owner,
        )?;
    }
    if let Some(bundle) = config.network_trust.as_ref() {
        // A per-sandbox copy, so relabelling never touches the gateway file.
        state::write_file(
            &supervisor.join(SUPERVISOR_ADDITIONAL_CA_FILE),
            bundle.pem(),
            0o444,
            owner,
        )?;
    }
    Ok(())
}

/// Write the protocol material for a new workload container.
#[allow(clippy::too_many_arguments)]
fn prepare_boundary_files(
    sandbox: &DriverSandbox,
    config: &RuntimeConfig,
    paths: &SandboxPaths,
    pod_id: &str,
    container_id: &str,
    image: &ImageMetadata,
    identity: &ResolvedWorkloadIdentity,
    workspace_root: &str,
) -> Result<(), Status> {
    let authentication = decode_launch_authentication(
        &sandbox
            .spec
            .as_ref()
            .map(|spec| spec.launch_authentication.clone())
            .unwrap_or_default(),
    )?;
    let session_id = authentication.supervisor.session_id;
    let tls = generate_sandbox_tls_material(session_id)
        .map_err(|error| Status::internal(format!("generate CRI boundary TLS: {error}")))?;
    let provisioning = CriBoundarySpec {
        boundary_id: sandbox.id.clone(),
        generation: authentication.supervisor.runtime_generation.to_string(),
        session_id,
        session_rotation: authentication.supervisor.session_rotation,
        auth_epoch: authentication.supervisor.auth_epoch,
        gateway_id: authentication.gateway_id.clone(),
        verification_keys: verification_keys(&authentication.verification_keys)?,
        pod_sandbox_id: pod_id.to_string(),
        container_id: container_id.to_string(),
        image_identity: image.id.clone(),
        socket: PathBuf::from(if config.supervisor_dials {
            spec::SANDBOX_SOCKET_PATH
        } else {
            spec::CONTROL_SOCKET_PATH
        }),
        supervisor_dials: config.supervisor_dials,
        sandbox_tls: SandboxTlsServerConfig {
            certificate_chain_path: PathBuf::from(spec::CERTIFICATE_PATH),
            private_key_path: PathBuf::from(spec::PRIVATE_KEY_PATH),
        },
        supervisor_tls: SandboxTlsClientConfig {
            server_name: tls.server_name.clone(),
            trust_anchor_pem: tls.trust_anchor_pem.clone(),
        },
        host_gateway_ip: config.host_gateway_ip,
        workload_identity: identity.clone(),
        child_env: child_environment(sandbox),
    }
    .provision()
    .map_err(|error| Status::failed_precondition(error.to_string()))?;
    let driver = paths.driver();
    write_boundary(
        paths,
        &provisioning.boundary_config,
        &provisioning.runtime_descriptor,
        tls.certificate_chain_pem.as_bytes(),
        tls.private_key_pem.as_bytes(),
    )?;
    let supervisor_auth = serde_json::to_vec(&authentication.supervisor)
        .map_err(|error| Status::internal(format!("encode CRI supervisor auth: {error}")))?;
    state::write_file(
        &driver.join(SUPERVISOR_AUTH_FILE),
        &supervisor_auth,
        0o400,
        None,
    )?;
    let main_process_spec =
        openshell_core::sandbox_env::MainProcessConfig::encode_driver_spec(sandbox.spec.as_ref())
            .map_err(|error| Status::internal(format!("encode CRI main process spec: {error}")))?;
    state::write_file(
        &driver.join(MAIN_PROCESS_SPEC_FILE),
        main_process_spec.as_bytes(),
        0o600,
        None,
    )?;
    state::write_file(
        &driver.join(WORKSPACE_ROOT_FILE),
        workspace_root.as_bytes(),
        0o600,
        None,
    )?;
    // The image identity pinned at create, reused after restarts.
    let mut image_environment = Vec::new();
    if let Some(template) = sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.template.as_ref())
    {
        image_environment.push((
            openshell_core::sandbox_env::CONTAINER_IMAGE.to_string(),
            template.image.clone(),
        ));
    }
    image_environment.push((
        openshell_core::sandbox_env::CONTAINER_IMAGE_UID.to_string(),
        image.id.clone(),
    ));
    state::write_file(
        &driver.join(IMAGE_ENVIRONMENT_FILE),
        &serde_json::to_vec(&image_environment)
            .map_err(|error| Status::internal(format!("encode image environment: {error}")))?,
        0o600,
        None,
    )?;
    restore_channel_files(paths)
}

/// Save the driver copies of the bootstrap, TLS identity, and descriptor.
fn write_boundary(
    paths: &SandboxPaths,
    boundary: &BoundaryConfig,
    descriptor: &SandboxRuntimeDescriptor,
    certificate: &[u8],
    private_key: &[u8],
) -> Result<(), Status> {
    let driver = paths.driver();
    let encoded = boundary
        .encode()
        .map_err(|error| Status::internal(error.to_string()))?;
    let descriptor = descriptor
        .backend_descriptor()
        .map_err(|error| Status::internal(error.to_string()))?;
    state::write_file(&driver.join(BOOTSTRAP_FILE), &encoded, 0o400, None)?;
    state::write_file(&driver.join(CERTIFICATE_FILE), certificate, 0o400, None)?;
    state::write_file(&driver.join(PRIVATE_KEY_FILE), private_key, 0o400, None)?;
    state::write_file(
        &driver.join(RUNTIME_DESCRIPTOR_FILE),
        &descriptor.payload,
        0o400,
        None,
    )
}

/// Copy the workload's bootstrap material into the shared channel, owned by
/// the workload identity recorded in the descriptor.
fn restore_channel_files(paths: &SandboxPaths) -> Result<(), Status> {
    let driver = paths.driver();
    let descriptor = read_descriptor(paths)?;
    let owner = Some(Owner {
        uid: descriptor.workload_identity.uid,
        gid: descriptor.workload_identity.gid,
    });
    let channel = paths.channel_sandbox();
    for name in [BOOTSTRAP_FILE, CERTIFICATE_FILE, PRIVATE_KEY_FILE] {
        state::write_file(
            &channel.join(name),
            &state::read_file(&driver.join(name))?,
            0o400,
            owner,
        )?;
    }
    Ok(())
}

fn read_boundary(paths: &SandboxPaths) -> Result<BoundaryConfig, Status> {
    serde_json::from_slice(&state::read_file(&paths.driver().join(BOOTSTRAP_FILE))?).map_err(
        |error| Status::failed_precondition(format!("decode CRI sandbox bootstrap: {error}")),
    )
}

fn read_descriptor(paths: &SandboxPaths) -> Result<SandboxRuntimeDescriptor, Status> {
    serde_json::from_slice(&state::read_file(
        &paths.driver().join(RUNTIME_DESCRIPTOR_FILE),
    )?)
    .map_err(|error| Status::failed_precondition(format!("decode CRI runtime descriptor: {error}")))
}

/// Bind the existing session to a replacement pod and container.
fn rebind_boundary(paths: &SandboxPaths, pod_id: &str, container_id: &str) -> Result<(), Status> {
    let mut boundary = read_boundary(paths)?;
    let mut descriptor = read_descriptor(paths)?;
    bind_claims(&mut boundary, &mut descriptor, pod_id, container_id)?;
    let driver = paths.driver();
    write_boundary(
        paths,
        &boundary,
        &descriptor,
        &state::read_file(&driver.join(CERTIFICATE_FILE))?,
        &state::read_file(&driver.join(PRIVATE_KEY_FILE))?,
    )
}

fn bind_claims(
    boundary: &mut BoundaryConfig,
    descriptor: &mut SandboxRuntimeDescriptor,
    pod_id: &str,
    container_id: &str,
) -> Result<(), Status> {
    for claims in [
        &mut boundary.resource_claims,
        &mut descriptor.resource_claims,
    ] {
        claims.insert(
            isolation::CLAIM_POD_SANDBOX_ID.to_string(),
            pod_id.to_string(),
        );
        claims.insert(
            isolation::CLAIM_CONTAINER_ID.to_string(),
            container_id.to_string(),
        );
    }
    boundary.provisioning_evidence =
        isolation::provisioning_evidence(pod_id, container_id, &boundary.generation)
            .map_err(|error| Status::failed_precondition(error.to_string()))?;
    descriptor.generation.clone_from(&boundary.generation);
    descriptor.provisioning_evidence = boundary.provisioning_evidence.clone();
    Ok(())
}

/// Rotate launch-scoped credentials and bind both peers to a fresh
/// generation and the replacement container.
fn refresh_boundary_authentication(
    paths: &SandboxPaths,
    encoded: &[u8],
    pod_id: &str,
    container_id: &str,
) -> Result<(), Status> {
    let authentication = decode_launch_authentication(encoded)?;
    let mut boundary = read_boundary(paths)?;
    let mut descriptor = read_descriptor(paths)?;
    let session_id = authentication.supervisor.session_id;
    let tls = generate_sandbox_tls_material(session_id)
        .map_err(|error| Status::internal(format!("rotate CRI boundary TLS: {error}")))?;
    boundary.session_id = session_id;
    boundary.generation = authentication.supervisor.runtime_generation.to_string();
    boundary.session_rotation = authentication.supervisor.session_rotation;
    boundary.auth_epoch = authentication.supervisor.auth_epoch;
    boundary.gateway_id = authentication.gateway_id;
    boundary.verification_keys = verification_keys(&authentication.verification_keys)?;
    descriptor.session_id = session_id;
    descriptor.tls = SandboxTlsClientConfig {
        server_name: tls.server_name,
        trust_anchor_pem: tls.trust_anchor_pem,
    };
    bind_claims(&mut boundary, &mut descriptor, pod_id, container_id)?;
    write_boundary(
        paths,
        &boundary,
        &descriptor,
        tls.certificate_chain_pem.as_bytes(),
        tls.private_key_pem.as_bytes(),
    )?;
    let supervisor_auth = serde_json::to_vec(&authentication.supervisor)
        .map_err(|error| Status::internal(format!("encode CRI supervisor auth: {error}")))?;
    state::write_file(
        &paths.driver().join(SUPERVISOR_AUTH_FILE),
        &supervisor_auth,
        0o400,
        None,
    )
}

/// Refresh only the supervisor's credentials for a running workload.
fn refresh_supervisor_authentication(paths: &SandboxPaths, encoded: &[u8]) -> Result<(), Status> {
    let authentication = decode_launch_authentication(encoded)?;
    let supervisor_auth = serde_json::to_vec(&authentication.supervisor)
        .map_err(|error| Status::internal(format!("encode CRI supervisor auth: {error}")))?;
    state::write_file(
        &paths.driver().join(SUPERVISOR_AUTH_FILE),
        &supervisor_auth,
        0o400,
        None,
    )
}

fn adopt_or_verify_generation(
    paths: &SandboxPaths,
    requested: &openshell_core::sandbox_generation::SandboxGenerationId,
) -> Result<(), Status> {
    let path = paths.driver().join(START_GENERATION_FILE);
    match std::fs::read_to_string(&path) {
        Ok(active) if active.trim() == requested.as_str() => Ok(()),
        Ok(active) => Err(Status::failed_precondition(format!(
            "CRI sandbox is already running generation {}",
            active.trim()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            state::write_file(&path, requested.as_str().as_bytes(), 0o600, None)
        }
        Err(error) => Err(Status::failed_precondition(format!(
            "read active CRI sandbox generation {}: {error}",
            path.display()
        ))),
    }
}

fn supervisor_start_failure_reason(status: &Status, default: &'static str) -> &'static str {
    if status.code() == tonic::Code::FailedPrecondition
        && status.message() == WORKSPACE_VALIDATION_FAILED_MESSAGE
    {
        CONDITION_WORKSPACE_VALIDATION_FAILED
    } else {
        default
    }
}

fn supervisor_exit_reason(exit_code: i32) -> &'static str {
    if exit_code == SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED {
        CONDITION_WORKSPACE_VALIDATION_FAILED
    } else {
        "ControlSupervisorExited"
    }
}

/// The last lines of a container's CRI log, without the CRI prefix.
fn log_tail(log_dir: &Path, container: &str) -> String {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let Ok(mut file) = std::fs::File::open(log_dir.join(format!("{container}.log"))) else {
        return String::new();
    };
    let length = file.metadata().map_or(0, |metadata| metadata.len());
    let _ = file.seek(SeekFrom::Start(length.saturating_sub(MAX_LOG_TAIL_BYTES)));
    let mut bytes = Vec::new();
    let _ = file.read_to_end(&mut bytes);
    let text = String::from_utf8_lossy(&bytes);
    let mut output = String::new();
    for line in text
        .lines()
        .rev()
        .take(80)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        // `<timestamp> <stream> <tag> <message>`
        let message = line.splitn(4, ' ').nth(3).unwrap_or(line);
        let _ = writeln!(output, "{message}");
    }
    output.trim().to_string()
}

/// gRPC status messages travel in HTTP/2 headers; keep the tail short.
fn format_log_tail(log_tail: &str) -> String {
    const MAX_STATUS_LOG_TAIL_BYTES: usize = 1024;
    if log_tail.is_empty() {
        String::new()
    } else if log_tail.len() > MAX_STATUS_LOG_TAIL_BYTES {
        let mut start = log_tail.len() - MAX_STATUS_LOG_TAIL_BYTES;
        while !log_tail.is_char_boundary(start) {
            start += 1;
        }
        format!("; log tail: [truncated] {}", &log_tail[start..])
    } else {
        format!("; log tail: {log_tail}")
    }
}

/// Connect through the open parent directory, so a long state path cannot
/// exceed the Unix socket path limit.
async fn health_socket_accepts(socket: &Path) -> bool {
    use std::os::fd::AsRawFd as _;
    let (Some(parent), Some(name)) = (socket.parent(), socket.file_name()) else {
        return false;
    };
    let Ok(directory) = std::fs::File::open(parent) else {
        return false;
    };
    let path = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
    tokio::net::UnixStream::connect(path).await.is_ok()
}

async fn stop_supervisor_process(mut process: SupervisorProcess) {
    process.intentional.store(true, Ordering::Release);
    if let Some(shutdown) = process.shutdown.take() {
        let _ = shutdown.send(());
    }
    let _ = process.task.await;
}

/// Watch one supervisor container. An unexpected exit fails the sandbox
/// closed by stopping its workload.
async fn monitor_supervisor(
    context: FailureContext,
    pod_id: String,
    container_id: String,
    log_dir: PathBuf,
    mut shutdown: oneshot::Receiver<()>,
    intentional: Arc<AtomicBool>,
    changed: Arc<Notify>,
) {
    let client = context.client.clone();
    let remove = || async {
        let _ = remove_pod(&client, &pod_id).await;
    };
    let exit = loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                let _ = client.stop_container(&container_id, SUPERVISOR_STOP_TIMEOUT_SECS).await;
                remove().await;
                return;
            }
            () = tokio::time::sleep(SUPERVISOR_POLL_INTERVAL) => {}
            () = changed.notified() => {}
        }
        match client.container_status(&container_id).await {
            Ok(Some(status)) if status.state != cri::ContainerState::ContainerExited as i32 => {}
            Ok(status) => break status,
            Err(error) => debug!(%container_id, %error, "Could not inspect CRI supervisor"),
        }
    };
    if intentional.load(Ordering::Acquire)
        || matches!(
            tokio::time::timeout(SUPERVISOR_INTENTIONAL_SHUTDOWN_GRACE, &mut shutdown).await,
            Ok(Ok(()))
        )
        || intentional.load(Ordering::Acquire)
    {
        remove().await;
        return;
    }
    let (reason, mut message) = exit.map_or_else(
        || {
            (
                "ControlSupervisorExited",
                "CRI supervisor container disappeared".to_string(),
            )
        },
        |status| {
            (
                supervisor_exit_reason(status.exit_code),
                format!(
                    "CRI supervisor container exited with status {}",
                    status.exit_code
                ),
            )
        },
    );
    let sandbox_id = context.sandbox.id.clone();
    warn!(%sandbox_id, %reason, %message, "CRI supervisor exited unexpectedly");
    let tail = log_tail(&log_dir, spec::SUPERVISOR_CONTAINER);
    if reason == CONDITION_WORKSPACE_VALIDATION_FAILED {
        warn!(%sandbox_id, supervisor_logs = %tail, "CRI sandbox rejected the image working directory");
        message = WORKSPACE_VALIDATION_FAILED_MESSAGE.to_string();
    } else if !tail.is_empty() {
        message.push_str(&format_log_tail(&tail));
    }
    if intentional.load(Ordering::Acquire) {
        remove().await;
        return;
    }
    handle_runtime_failure(context, reason, message).await;
    remove().await;
}

async fn handle_runtime_failure(context: FailureContext, reason: &'static str, message: String) {
    context.failures.lock().await.insert(
        context.sandbox.id.clone(),
        RuntimeFailure {
            reason,
            message: message.clone(),
        },
    );
    let mut snapshot = pending_snapshot(
        &context.sandbox,
        &context.namespace,
        error_condition(reason, &message),
    );
    if let Some(status) = snapshot.status.as_mut() {
        status.instance_id.clone_from(&context.container_id);
    }
    let _ = context.events.send(WatchSandboxesEvent {
        payload: Some(watch_sandboxes_event::Payload::Sandbox(
            WatchSandboxesSandboxEvent {
                sandbox: Some(snapshot),
            },
        )),
    });
    let _ = context.events.send(WatchSandboxesEvent {
        payload: Some(watch_sandboxes_event::Payload::PlatformEvent(
            WatchSandboxesPlatformEvent {
                sandbox_id: context.sandbox.id.clone(),
                event: Some(platform_event(
                    "Warning",
                    reason,
                    format!("{message}; stopping the isolated workload container"),
                )),
            },
        )),
    });
    match context
        .client
        .stop_container(&context.container_id, i64::from(context.stop_timeout_secs))
        .await
    {
        Ok(()) => {
            info!(sandbox_id = %context.sandbox.id, "Stopped CRI sandbox after supervisor failure");
        }
        Err(error) => {
            warn!(sandbox_id = %context.sandbox.id, %error, "Failed to stop CRI sandbox after supervisor failure");
        }
    }
}

mod rpc;
#[cfg(test)]
mod tests;
