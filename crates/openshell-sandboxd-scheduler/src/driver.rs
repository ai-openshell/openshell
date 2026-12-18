// SPDX-License-Identifier: Apache-2.0

//! Runtime-neutral `ComputeDriver` over `openshell-sandboxd` daemons, supervised
//! directly by the gateway's in-process `SharedSupervision` pool and backed by
//! the gateway's `SandboxPlacementStore`.
//!
//! Launch sequence for one generation (`CreateSandbox` or `StartSandbox`):
//!
//! 1. Admit the request and rank compatible nodes from the in-memory index;
//! 2. Atomically reserve capacity on the first node that accepts;
//! 3. Persist the placement and generation through `SandboxPlacementStore`;
//! 4. Prepare the instance (image, writable disk, TAP, fence) and validate the
//!    returned fence evidence through `EvidenceRegistry`;
//! 5. Provision both boundary halves symmetrically from the validated evidence,
//!    persist launch material via `SharedSupervision::launch` before the guest
//!    boots (so capacity refusals abort cleanly before the workload runs);
//! 6. Boot the guest with the sandbox-side `BootBundle` only.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::Stream;
use openshell_core::proto::compute::v1::compute_driver_server::ComputeDriver;
use openshell_core::proto::compute::v1::{
    AuthenticateSandboxRequest, AuthenticateSandboxResponse, CpuResourceCapabilities,
    CreateSandboxRequest, CreateSandboxResponse, DeleteSandboxRequest, DeleteSandboxResponse,
    DeleteWorkspaceRequest, DeleteWorkspaceResponse, DriverCondition, DriverFenceEvidence,
    DriverSandbox, DriverSandboxSpec, DriverSandboxStatus, EnsureWorkspaceRequest,
    EnsureWorkspaceResponse, GetCapabilitiesRequest, GetCapabilitiesResponse, GetSandboxRequest,
    GetSandboxResponse, GpuResourceCapabilities, ListSandboxesRequest, ListSandboxesResponse,
    MemoryResourceCapabilities, ResolvedWorkloadIdentity as ProtoResolvedIdentity,
    ResourceCapabilities, StartSandboxRequest, StartSandboxResponse, StopSandboxRequest,
    StopSandboxResponse, SuspendSandboxRequest, SuspendSandboxResponse,
    ValidateSandboxCreateRequest, ValidateSandboxCreateResponse, WatchSandboxesDeletedEvent,
    WatchSandboxesEvent, WatchSandboxesRequest, WatchSandboxesSandboxEvent, watch_sandboxes_event,
};
use openshell_core::sandbox_placement::{
    PlacementPhase, PlacementStoreError, SandboxPlacement, SandboxPlacementStore,
    StoredLaunchMaterial,
};
use openshell_sandboxd_backend_interface::EvidenceRegistry;
use openshell_sandboxd_common::boot::{BOOT_BUNDLE_VERSION, BootBundle, GuestMode};
use openshell_sandboxd_proto as node_proto;
use openshell_supervisor_control::{
    InstanceSupervision, LaunchError, ProxyCaMaterial, RecoverableInstance, RecoveryOutcome,
    SandboxInstanceRegistration, SecretPem, SharedSupervision,
};
use prost::Message as _;
use tokio::sync::{Mutex, Semaphore, broadcast, watch};
use tonic::{Request, Response, Status};
use tracing::{info, warn};

use crate::boundary::NodeBoundarySpec;
use crate::config::NodeSchedulerConfig;
use crate::nodes::NodePool;
use crate::scheduler::{Demand, rank};

const WORKDIR: &str = "/sandbox";
const STATUS_INTERVAL: Duration = Duration::from_secs(1);
const RECONCILE_INTERVAL: Duration = Duration::from_secs(2);
const RECOVERY_INTERVAL: Duration = Duration::from_secs(5);
const LAUNCH_ADMISSION_WAIT: Duration = Duration::from_secs(30);
const SUPERVISOR_RELEASE_WAIT: Duration = Duration::from_secs(25);

/// Runtime-neutral node-scheduled compute driver.
pub struct NodeSchedulerDriver {
    driver_name: String,
    implementation_name: String,
    config: NodeSchedulerConfig,
    store: Arc<dyn SandboxPlacementStore>,
    nodes: Arc<NodePool>,
    evidence: Arc<EvidenceRegistry>,
    supervision: SharedSupervision,
    events: broadcast::Sender<WatchSandboxesEvent>,
    locks: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
    launches: Arc<Semaphore>,
    workspace_launches: std::sync::Mutex<HashMap<String, Arc<Semaphore>>>,
    published: Mutex<HashMap<String, DriverSandbox>>,
}

fn now_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    i64::try_from(millis).unwrap_or(i64::MAX)
}

fn store_error(error: PlacementStoreError) -> Status {
    match error {
        PlacementStoreError::Conflict => {
            Status::aborted("sandbox placement was updated concurrently")
        }
        PlacementStoreError::Backend(msg) => Status::unavailable(format!("placement store: {msg}")),
    }
}

fn node_error(context: &str, status: Status) -> Status {
    Status::new(status.code(), format!("{context}: {}", status.message()))
}

fn stored_spec(sandbox: &DriverSandbox) -> Vec<u8> {
    let mut stored = sandbox.clone();
    stored.status = None;
    if let Some(spec) = stored.spec.as_mut() {
        spec.sandbox_token.clear();
        spec.launch_authentication.clear();
    }
    stored.encode_to_vec()
}

/// Whether the guest runtime records each exec in the workload. The gateway
/// fixes this when it creates the sandbox; a restart reads it back from the
/// stored spec, so a sandbox keeps the choice it was created with.
fn process_exec_events(spec: Option<&DriverSandboxSpec>) -> bool {
    spec.is_some_and(|spec| spec.process_exec_events)
}

fn decode_launch_authentication(
    bytes: &[u8],
) -> Result<openshell_core::jwt::SandboxLaunchAuthentication, Status> {
    if bytes.is_empty() {
        return Err(Status::failed_precondition(
            "node-scheduled sandboxes require gateway launch authentication",
        ));
    }
    let authentication: openshell_core::jwt::SandboxLaunchAuthentication =
        serde_json::from_slice(bytes)
            .map_err(|_| Status::invalid_argument("launch authentication is malformed"))?;
    authentication
        .validate()
        .map_err(|error| Status::invalid_argument(format!("launch authentication: {error}")))?;
    Ok(authentication)
}

fn condition(
    kind: &str,
    status: &str,
    reason: &str,
    message: impl Into<String>,
) -> DriverCondition {
    DriverCondition {
        r#type: kind.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        message: message.into(),
        transition_time: None,
    }
}

fn new_placement(
    sandbox_id: String,
    name: String,
    workspace: String,
    spec: Vec<u8>,
) -> SandboxPlacement {
    SandboxPlacement {
        sandbox_id,
        name,
        workspace,
        spec,
        phase: PlacementPhase::Placing,
        node: None,
        generation: None,
        reservation_id: None,
        instance_id: None,
        route: None,
        fence_evidence: None,
        uid: None,
        gid: None,
        identity_source: None,
        image_digest: None,
        message: String::new(),
        updated_at_ms: now_ms(),
        resource_version: 0,
    }
}

impl NodeSchedulerDriver {
    #[must_use]
    pub fn new(
        driver_name: impl Into<String>,
        implementation_name: impl Into<String>,
        config: NodeSchedulerConfig,
        store: Arc<dyn SandboxPlacementStore>,
        nodes: Arc<NodePool>,
        evidence: Arc<EvidenceRegistry>,
        supervision: SharedSupervision,
    ) -> Arc<Self> {
        let (events, _) = broadcast::channel(4096);
        let max_in_flight = config.scheduling.max_launches_in_flight.max(1);
        Arc::new(Self {
            driver_name: driver_name.into(),
            implementation_name: implementation_name.into(),
            config,
            store,
            nodes,
            evidence,
            supervision,
            events,
            locks: std::sync::Mutex::new(HashMap::new()),
            launches: Arc::new(Semaphore::new(max_in_flight)),
            workspace_launches: std::sync::Mutex::new(HashMap::new()),
            published: Mutex::new(HashMap::new()),
        })
    }

    async fn lock(&self, sandbox_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(sandbox_id.to_string())
            .or_default()
            .clone();
        lock.lock_owned().await
    }

    #[must_use]
    pub fn capabilities(&self) -> GetCapabilitiesResponse {
        use openshell_core::extension_protocol::{
            COMPUTE_LAUNCH_AUTHENTICATION, ExtensionFamily, extension_metadata,
        };
        let mut extension = extension_metadata(
            ExtensionFamily::Compute,
            &self.implementation_name,
            openshell_core::VERSION,
            [],
        );
        extension
            .required_capabilities
            .push(COMPUTE_LAUNCH_AUTHENTICATION.to_string());
        GetCapabilitiesResponse {
            driver_name: self.driver_name.clone(),
            driver_version: openshell_core::VERSION.to_string(),
            default_image: self.config.default_image.clone(),
            gateway_manages_lifecycle: false,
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
            extension: Some(extension),
            resource_admission_policy: self.config.admission.acknowledgement(),
        }
    }

    pub fn demand(&self, sandbox: &DriverSandbox) -> Result<Demand, Status> {
        let resources = sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .and_then(|template| template.resources.as_ref());
        let pick = |limit: Option<&String>, request: Option<&String>| {
            limit
                .filter(|value| !value.is_empty())
                .or_else(|| request.filter(|value| !value.is_empty()))
                .cloned()
        };
        let cpu = pick(
            resources.map(|r| &r.cpu_limit),
            resources.map(|r| &r.cpu_request),
        );
        let cpu_millis = match cpu {
            Some(cpu) => u32::try_from(
                openshell_sandboxd_common::resources::parse_cpu_millis(&cpu)
                    .map_err(|error| Status::invalid_argument(error.to_string()))?,
            )
            .map_err(|_| Status::invalid_argument("CPU request is too large"))?,
            None => self.config.defaults.vcpus * 1000,
        };
        let memory = pick(
            resources.map(|r| &r.memory_limit),
            resources.map(|r| &r.memory_request),
        );
        let memory_mib = match memory {
            Some(memory) => openshell_sandboxd_common::resources::parse_memory_mib(&memory)
                .map_err(|error| Status::invalid_argument(error.to_string()))?,
            None => self.config.defaults.memory_mib,
        };
        let vcpus = cpu_millis.div_ceil(1000).max(1);
        if vcpus > self.config.limits.max_vcpus || memory_mib > self.config.limits.max_memory_mib {
            return Err(Status::invalid_argument(format!(
                "node-scheduled sandboxes are limited to {} vCPUs and {} MiB",
                self.config.limits.max_vcpus, self.config.limits.max_memory_mib
            )));
        }
        if memory_mib < 128 {
            return Err(Status::invalid_argument(
                "node-scheduled sandboxes require at least 128Mi of memory",
            ));
        }
        Ok(Demand {
            vcpus,
            cpu_millis: cpu_millis.max(100),
            memory_mib,
            disk_mib: self.config.defaults.writable_disk_mib,
        })
    }

    fn image(&self, sandbox: &DriverSandbox) -> String {
        sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .map(|template| template.image.clone())
            .filter(|image| !image.is_empty())
            .unwrap_or_else(|| self.config.default_image.clone())
    }

    pub fn validate(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        openshell_core::resource_admission::check_sandbox_driver_config(
            self.config.admission.allow_driver_config,
            sandbox,
        )?;
        if !openshell_sandboxd_common::ids::is_valid_sandbox_id(&sandbox.id) {
            return Err(Status::invalid_argument(
                "sandbox ID is not usable as a node resource name",
            ));
        }
        let spec = sandbox
            .spec
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("sandbox spec is required"))?;
        if spec
            .resource_requirements
            .as_ref()
            .is_some_and(|requirements| requirements.gpu.is_some())
        {
            return Err(Status::invalid_argument(
                "node-scheduled sandboxes do not support GPUs",
            ));
        }
        if spec.isolation_backend.is_some() {
            return Err(Status::invalid_argument(
                "node-scheduled sandboxes do not support external isolation backends",
            ));
        }
        if self.image(sandbox).is_empty() {
            return Err(Status::invalid_argument("an image is required"));
        }
        self.demand(sandbox)?;
        Ok(())
    }

    async fn admit_launch(
        &self,
        workspace: &str,
    ) -> Result<
        (
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        ),
        Status,
    > {
        let per_workspace = self
            .workspace_launches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(workspace.to_string())
            .or_insert_with(|| {
                Arc::new(Semaphore::new(
                    self.config.scheduling.max_launches_per_workspace.max(1),
                ))
            })
            .clone();
        let workspace_permit =
            tokio::time::timeout(LAUNCH_ADMISSION_WAIT, per_workspace.acquire_owned())
                .await
                .map_err(|_| {
                    Status::resource_exhausted("the workspace has too many launches in flight")
                })?
                .map_err(|_| Status::unavailable("launch admission closed"))?;
        let global_permit = tokio::time::timeout(
            LAUNCH_ADMISSION_WAIT,
            Arc::clone(&self.launches).acquire_owned(),
        )
        .await
        .map_err(|_| Status::resource_exhausted("too many launches in flight"))?
        .map_err(|_| Status::unavailable("launch admission closed"))?;
        Ok((workspace_permit, global_permit))
    }

    async fn place(
        &self,
        record: &SandboxPlacement,
        generation: &str,
        demand: Demand,
        image: &str,
        pinned: Option<&str>,
    ) -> Result<(String, String), Status> {
        let started = Instant::now();
        let candidates = pinned.map_or_else(
            || rank(&self.nodes.views(), demand, image, &record.workspace),
            |node| vec![node.to_string()],
        );
        if candidates.is_empty() {
            if !self.nodes.any_connected() {
                return Err(Status::unavailable(
                    "no openshell-sandboxd daemon is connected",
                ));
            }
            return Err(Status::resource_exhausted(
                "no node has capacity for this sandbox",
            ));
        }
        let reservation_id = format!("{}.{generation}", record.sandbox_id);
        let mut last_error = Status::resource_exhausted("no node accepted the reservation");
        for node_name in candidates
            .into_iter()
            .take(self.config.scheduling.max_placement_attempts.max(1))
        {
            let Some(node) = self.nodes.by_name(&node_name) else {
                last_error = Status::unavailable(format!("node {node_name} is not connected"));
                continue;
            };
            let result = node
                .client()
                .reserve(node_proto::ReserveRequest {
                    reservation_id: reservation_id.clone(),
                    sandbox_id: record.sandbox_id.clone(),
                    generation: generation.to_string(),
                    resources: Some(node_proto::Resources {
                        vcpus: demand.vcpus,
                        cpu_millis: demand.cpu_millis,
                        memory_mib: demand.memory_mib,
                        disk_mib: demand.disk_mib,
                    }),
                    ttl_seconds: self.config.scheduling.reservation_ttl_seconds,
                    workspace: record.workspace.clone(),
                })
                .await;
            match result {
                Ok(_) => {
                    info!(
                        sandbox_id = %record.sandbox_id,
                        node = %node_name,
                        placement_ms = started.elapsed().as_secs_f64() * 1000.0,
                        "placed sandbox generation"
                    );
                    return Ok((node_name, reservation_id));
                }
                Err(status) => {
                    warn!(node = %node_name, error = %status.message(), "node refused the reservation");
                    last_error = status;
                }
            }
        }
        Err(last_error)
    }

    async fn launch(
        &self,
        mut record: SandboxPlacement,
        sandbox: &DriverSandbox,
        authentication: openshell_core::jwt::SandboxLaunchAuthentication,
        pinned: Option<String>,
    ) -> Result<String, Status> {
        let generation = authentication.supervisor.runtime_generation.to_string();
        if !openshell_sandboxd_common::ids::is_valid_generation(&generation) {
            return Err(Status::invalid_argument(
                "runtime generation is not usable as a resource name",
            ));
        }
        let demand = self.demand(sandbox)?;
        let image = self.image(sandbox);
        let _permits = self.admit_launch(&record.workspace).await?;
        let started = Instant::now();

        let (node_name, reservation_id) = self
            .place(&record, &generation, demand, &image, pinned.as_deref())
            .await?;
        record.phase = PlacementPhase::Placing;
        record.node = Some(node_name.clone());
        record.generation = Some(generation.clone());
        record.reservation_id = Some(reservation_id.clone());
        record.instance_id = None;
        record.route = None;
        record.fence_evidence = None;
        record.message = String::new();
        record.updated_at_ms = now_ms();
        match self.store.put(&record).await {
            Ok(version) => record.resource_version = version,
            Err(error) => {
                self.release_reservation(&node_name, &reservation_id).await;
                return Err(store_error(error));
            }
        }
        match self
            .launch_on_node(
                &mut record,
                sandbox,
                &authentication,
                &node_name,
                &reservation_id,
                &image,
            )
            .await
        {
            Ok(()) => {
                info!(
                    sandbox_id = %record.sandbox_id,
                    node = %node_name,
                    launch_ms = started.elapsed().as_secs_f64() * 1000.0,
                    "launched sandbox generation"
                );
                Ok(runtime_identity(&node_name, &record.sandbox_id))
            }
            Err(status) => {
                warn!(sandbox_id = %record.sandbox_id, error = %status.message(), "launch failed; rolling back");
                record.phase = PlacementPhase::Failed;
                record.message = status.message().to_string();
                record.updated_at_ms = now_ms();
                record.resource_version = self.store.put(&record).await.map_err(store_error)?;
                if let Err(error) = self.rollback(&mut record).await {
                    warn!(sandbox_id = %record.sandbox_id, %error, "launch cleanup pending; reconciler will retry");
                }
                Err(status)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn launch_on_node(
        &self,
        record: &mut SandboxPlacement,
        sandbox: &DriverSandbox,
        authentication: &openshell_core::jwt::SandboxLaunchAuthentication,
        node_name: &str,
        reservation_id: &str,
        image: &str,
    ) -> Result<(), Status> {
        let generation = record.generation.clone().unwrap_or_default();
        let node = self
            .nodes
            .by_name(node_name)
            .ok_or_else(|| Status::unavailable(format!("node {node_name} is not connected")))?;
        let selector = sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.workload_identity.as_ref())
            .map(|identity| node_proto::WorkloadIdentitySelector {
                user: identity.user.clone(),
                group: identity.group.clone(),
            });
        let prepared = node
            .client()
            .prepare_instance(node_proto::PrepareInstanceRequest {
                reservation_id: reservation_id.to_string(),
                sandbox_id: record.sandbox_id.clone(),
                generation: generation.clone(),
                image: image.to_string(),
                identity: selector,
                supervisor_endpoints: self
                    .config
                    .supervisor
                    .endpoints
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                writable_disk_mib: self.config.defaults.writable_disk_mib,
            })
            .await
            .map_err(|status| node_error("prepare instance", status))?
            .into_inner();
        if prepared.node_name != node_name {
            return Err(Status::internal("node answered for another node name"));
        }
        let backend = node
            .last_status()
            .and_then(|status| status.backend)
            .ok_or_else(|| {
                Status::unavailable(format!("node {node_name} reports no runtime backend"))
            })?;
        let fence = self
            .evidence
            .validate(
                &backend.name,
                &backend.fence_evidence_schema,
                &prepared.fence_evidence,
                &generation,
                &prepared.instance_id,
                &self.config.supervisor.endpoints,
            )
            .map_err(|error| Status::internal(error.to_string()))?;
        if fence.node_name != node_name {
            return Err(Status::internal("fence evidence names another node"));
        }
        let identity = prepared
            .identity
            .clone()
            .ok_or_else(|| Status::internal("node did not resolve the workload identity"))?;
        let canonical_evidence = fence.canonical_bytes.clone();
        record.instance_id = Some(prepared.instance_id.clone());
        record.fence_evidence = Some(canonical_evidence.clone());
        record.uid = Some(identity.uid);
        record.gid = Some(identity.gid);
        record.identity_source = Some(identity.source.clone());
        record.image_digest = Some(prepared.image_digest.clone());

        let session_id = authentication.supervisor.session_id;
        let tls =
            openshell_sandbox_backend::boundary_protocol::generate_sandbox_tls_material(session_id)
                .map_err(|error| Status::internal(error.to_string()))?;
        let workload_identity =
            openshell_isolation_interface::contract::ResolvedWorkloadIdentity::new(
                identity.uid,
                identity.gid,
                identity.supplementary_gids.clone(),
                identity.source.clone(),
                prepared.image_digest.clone(),
            )
            .map_err(|error| Status::internal(error.to_string()))?;
        let route = openshell_sandbox_backend::runtime_routed::new_route_handle();
        let spec = sandbox.spec.as_ref();
        let mut child_env = spec
            .and_then(|spec| spec.template.as_ref())
            .map(|template| template.environment.clone())
            .unwrap_or_default();
        if let Some(spec) = spec {
            child_env.extend(spec.environment.clone());
        }
        child_env.retain(|name, _| !name.starts_with("OPENSHELL_"));

        let provisioned = NodeBoundarySpec {
            boundary_id: record.sandbox_id.clone(),
            generation: generation.clone(),
            instance_id: prepared.instance_id.clone(),
            session_id,
            session_rotation: authentication.supervisor.session_rotation,
            auth_epoch: authentication.supervisor.auth_epoch,
            gateway_id: authentication.gateway_id.clone(),
            verification_keys: authentication
                .verification_keys
                .iter()
                .map(|key| {
                    String::from_utf8(key.public_key_pem.clone()).map(|public_key_pem| {
                        openshell_sandbox_backend::boundary_protocol::GatewayVerificationKey {
                            key_id: key.key_id.clone(),
                            public_key_pem,
                        }
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| {
                    Status::invalid_argument("gateway verification key is not UTF-8 PEM")
                })?,
            fence,
            image_digest: prepared.image_digest.clone(),
            route: route.clone(),
            supervisor_authority: self.config.supervisor.authority.clone(),
            supervisor_endpoints: self.config.supervisor.endpoints.clone(),
            supervisor_tls: openshell_sandbox_backend::boundary_protocol::SandboxTlsClientConfig {
                server_name: tls.server_name.clone(),
                trust_anchor_pem: tls.trust_anchor_pem.clone(),
            },
            workload_identity,
            child_env,
            process_exec_events: process_exec_events(spec),
        }
        .provision()
        .map_err(|error| Status::internal(error.to_string()))?;

        let proxy_ca = crate::pki::generate_proxy_ca().map_err(Status::internal)?;
        let registration = SandboxInstanceRegistration {
            route: route.clone(),
            sandbox_id: record.sandbox_id.clone(),
            sandbox_name: record.name.clone(),
            runtime_descriptor: provisioned.runtime_descriptor,
            auth: authentication.supervisor.clone(),
            main_process_spec: openshell_core::sandbox_env::MainProcessConfig::encode_driver_spec(
                spec,
            )
            .map_err(|error| {
                Status::invalid_argument(format!("encode main process spec: {error}"))
            })?,
            workdir: Some(WORKDIR.to_string()),
            container_image: image.to_string(),
            proxy_ca: ProxyCaMaterial {
                certificate_pem: proxy_ca.0,
                private_key_pem: SecretPem::new(proxy_ca.1),
            },
            trace_context: None,
        };

        // Persist placement metadata as Launching before publishing the shared
        // supervisor assignment. `SharedSupervision::launch` persists the
        // secret launch material inside its callback before assigning any pool
        // member, so recovery after a crash always finds both records.
        record.route = Some(route.clone());
        record.phase = PlacementPhase::Launching;
        record.updated_at_ms = now_ms();
        record.resource_version = self.store.put(record).await.map_err(store_error)?;

        let store = Arc::clone(&self.store);
        let sandbox_id = record.sandbox_id.clone();
        let workspace = record.workspace.clone();
        let gen_for_persist = generation.clone();
        let route_for_persist = route.clone();
        self.supervision
            .launch(&registration, None, None, move |material| async move {
                store
                    .put_launch_material(&StoredLaunchMaterial {
                        sandbox_id,
                        workspace,
                        generation: gen_for_persist,
                        route: route_for_persist,
                        launch_material: material,
                    })
                    .await
            })
            .await
            .map_err(|error| match error {
                LaunchError::Invalid(err) => Status::invalid_argument(err.to_string()),
                LaunchError::Persist(err) => store_error(err),
                LaunchError::Refused(err) => Status::resource_exhausted(err.to_string()),
                LaunchError::Unplaced(err) => Status::unavailable(err),
            })?;

        let bundle = BootBundle {
            version: BOOT_BUNDLE_VERSION,
            mode: GuestMode::Sandbox,
            sandbox_id: record.sandbox_id.clone(),
            generation: generation.clone(),
            instance_id: prepared.instance_id.clone(),
            hostname: hostname(&record.name),
            uid: identity.uid,
            gid: identity.gid,
            workdir: WORKDIR.to_string(),
            log_level: openshell_core::driver_utils::sandbox_log_level(
                sandbox,
                &self.config.sandbox_log_level,
            ),
            boundary_config: String::from_utf8(
                provisioned
                    .boundary_config
                    .encode()
                    .map_err(|error| Status::internal(error.to_string()))?,
            )
            .map_err(|_| Status::internal("boundary configuration is not UTF-8"))?,
            tls_certificate_chain_pem: tls.certificate_chain_pem,
            tls_private_key_pem: tls.private_key_pem,
            runtime_env: std::collections::BTreeMap::new(),
            privileged: false,
        };
        let drive = bundle
            .encode_config_drive()
            .map_err(|error| Status::internal(error.to_string()))?;
        node.client()
            .boot_instance(node_proto::BootInstanceRequest {
                instance_id: prepared.instance_id.clone(),
                sandbox_id: record.sandbox_id.clone(),
                generation,
                boot_bundle: drive,
                fence_evidence: canonical_evidence,
            })
            .await
            .map_err(|status| node_error("boot instance", status))?;

        record.phase = PlacementPhase::Running;
        record.updated_at_ms = now_ms();
        record.resource_version = self.store.put(record).await.map_err(store_error)?;
        Ok(())
    }

    async fn release_reservation(&self, node_name: &str, reservation_id: &str) {
        if let Some(node) = self.nodes.by_name(node_name) {
            let _ = node
                .client()
                .release(node_proto::ReleaseRequest {
                    reservation_id: reservation_id.to_string(),
                })
                .await;
        }
    }

    async fn rollback(&self, record: &mut SandboxPlacement) -> Result<(), Status> {
        if let Some(route) = &record.route {
            self.supervision.withdraw(route);
        }
        if let (Some(node_name), Some(reservation_id), Some(generation)) =
            (&record.node, &record.reservation_id, &record.generation)
        {
            let node = self
                .nodes
                .by_name(node_name)
                .ok_or_else(|| Status::unavailable("cleanup node is unavailable"))?;
            node.client()
                .stop_instance(node_proto::StopInstanceRequest {
                    sandbox_id: record.sandbox_id.clone(),
                    generation: generation.clone(),
                })
                .await?;
            node.client()
                .release(node_proto::ReleaseRequest {
                    reservation_id: reservation_id.clone(),
                })
                .await?;
        }
        let _ = self.store.delete_launch_material(&record.sandbox_id).await;
        record.route = None;
        record.reservation_id = None;
        record.updated_at_ms = now_ms();
        record.resource_version = self.store.put(record).await.map_err(store_error)?;
        Ok(())
    }

    async fn withdraw_and_release(&self, route: &str, sandbox_id: &str) {
        self.supervision.withdraw(route);
        let deadline = tokio::time::Instant::now() + SUPERVISOR_RELEASE_WAIT;
        let started = Instant::now();
        while tokio::time::Instant::now() < deadline {
            match self.supervision.supervision(route, sandbox_id) {
                InstanceSupervision::Available | InstanceSupervision::Degraded => {}
                InstanceSupervision::Unavailable | InstanceSupervision::Unknown => {
                    info!(
                        sandbox_id,
                        release_ms = started.elapsed().as_secs_f64() * 1000.0,
                        "shared supervisor released sandbox instance"
                    );
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        warn!(
            sandbox_id,
            "shared supervisor did not release the instance in time; stopping instance anyway"
        );
    }

    async fn stop_current(&self, record: &mut SandboxPlacement) -> Result<(), Status> {
        if let Some(route) = record.route.clone() {
            self.withdraw_and_release(&route, &record.sandbox_id).await;
        }
        if let (Some(node_name), Some(generation)) =
            (record.node.clone(), record.generation.clone())
        {
            let node = self
                .nodes
                .by_name(&node_name)
                .ok_or_else(|| Status::unavailable(format!("node {node_name} is not connected")))?;
            node.client()
                .stop_instance(node_proto::StopInstanceRequest {
                    sandbox_id: record.sandbox_id.clone(),
                    generation,
                })
                .await
                .map_err(|status| node_error("stop instance", status))?;
        }
        let _ = self.store.delete_launch_material(&record.sandbox_id).await;
        record.route = None;
        Ok(())
    }

    async fn finish_delete(&self, record: &SandboxPlacement) -> Result<(), Status> {
        if let Some(route) = &record.route {
            self.withdraw_and_release(route, &record.sandbox_id).await;
        }
        if let Some(node_name) = &record.node {
            let node = self
                .nodes
                .by_name(node_name)
                .ok_or_else(|| Status::unavailable(format!("node {node_name} is not connected")))?;
            node.client()
                .delete_instance(node_proto::DeleteInstanceRequest {
                    sandbox_id: record.sandbox_id.clone(),
                })
                .await
                .map_err(|status| node_error("delete instance", status))?;
        }
        self.store
            .remove(&record.sandbox_id)
            .await
            .map_err(store_error)?;
        self.published.lock().await.remove(&record.sandbox_id);
        let _ = self.events.send(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Deleted(
                WatchSandboxesDeletedEvent {
                    sandbox_id: record.sandbox_id.clone(),
                },
            )),
        });
        Ok(())
    }

    fn observe(
        &self,
        record: &SandboxPlacement,
        nodes: &HashMap<String, (node_proto::NodeStatus, bool)>,
    ) -> DriverSandbox {
        let node = record.node.as_ref().and_then(|name| nodes.get(name));
        let instance = node.and_then(|(status, _)| {
            status
                .instances
                .iter()
                .find(|inst| {
                    inst.sandbox_id == record.sandbox_id
                        && Some(&inst.instance_id) == record.instance_id.as_ref()
                })
                .cloned()
        });
        let fresh = node.is_some_and(|(_, fresh)| *fresh);
        let supervision = record
            .route
            .as_deref()
            .map(|route| self.supervision.supervision(route, &record.sandbox_id));
        let mut conditions = Vec::new();
        let mut deleting = false;
        match record.phase {
            PlacementPhase::Placing | PlacementPhase::Launching => {
                conditions.push(condition(
                    "Ready",
                    "False",
                    "Starting",
                    "placing and booting the sandbox instance",
                ));
            }
            PlacementPhase::Running => {
                let inst_phase = instance
                    .as_ref()
                    .and_then(|inst| node_proto::InstancePhase::try_from(inst.phase).ok());
                conditions.push(
                    match (fresh, inst_phase, instance.as_ref().map(|i| i.fence_intact)) {
                        (false, _, _) => condition(
                            "Ready",
                            "False",
                            "DependenciesNotReady",
                            "the sandbox's node is unreachable; its instance state is unknown",
                        ),
                        (true, _, Some(false)) => condition(
                            "Ready",
                            "False",
                            "FenceViolation",
                            "the guest network fence no longer matched its evidence; the instance was terminated",
                        ),
                        (true, Some(node_proto::InstancePhase::Running), _) => match supervision {
                            Some(InstanceSupervision::Available) => condition(
                                "Ready",
                                "True",
                                "Supervised",
                                "the shared supervisor supervises the sandbox instance",
                            ),
                            Some(InstanceSupervision::Unavailable) => condition(
                                "Ready",
                                "False",
                                "SupervisionEnded",
                                "the shared supervisor no longer supervises this generation",
                            ),
                            _ => condition(
                                "Ready",
                                "False",
                                "DependenciesNotReady",
                                "waiting for the shared supervisor to admit the instance",
                            ),
                        },
                        (true, Some(node_proto::InstancePhase::Stopped), _) => condition(
                            "Ready",
                            "False",
                            "InstanceExited",
                            instance.as_ref().map_or_else(String::new, |i| i.message.clone()),
                        ),
                        (true, Some(node_proto::InstancePhase::Failed), _) => condition(
                            "Ready",
                            "False",
                            "InstanceFailed",
                            instance.as_ref().map_or_else(String::new, |i| i.message.clone()),
                        ),
                        (true, None, _) => condition(
                            "Ready",
                            "False",
                            "InstanceMissing",
                            "the node no longer holds the instance",
                        ),
                        (true, Some(_), _) => {
                            condition("Ready", "False", "Starting", "the instance is starting")
                        }
                    },
                );
            }
            PlacementPhase::Stopping | PlacementPhase::Stopped => {
                conditions.push(condition(
                    "Suspended",
                    "True",
                    "Stopped",
                    "the sandbox instance is stopped",
                ));
                conditions.push(condition(
                    "Ready",
                    "False",
                    "Stopped",
                    "the sandbox instance is stopped",
                ));
            }
            PlacementPhase::Deleting => deleting = true,
            PlacementPhase::Failed => {
                conditions.push(condition(
                    "Ready",
                    "False",
                    "LaunchFailed",
                    record.message.clone(),
                ));
            }
        }
        let resolved_identity = match (record.uid, record.gid) {
            (Some(uid), Some(gid)) => Some(ProtoResolvedIdentity {
                uid,
                gid,
                supplementary_gids: Vec::new(),
                source: record.identity_source.clone().unwrap_or_default(),
                resource_digest: record.image_digest.clone().unwrap_or_default(),
            }),
            _ => None,
        };
        let fence_evidence = match (&record.generation, &record.fence_evidence) {
            (Some(generation), Some(evidence)) => {
                openshell_isolation_interface::contract::ProvisioningEvidence::from_enforcement_evidence(
                    generation.clone(),
                    evidence,
                )
                .ok()
                .map(|projection| DriverFenceEvidence {
                    generation: generation.clone(),
                    evidence_digest: projection.evidence_digest.to_string(),
                    resource_claims: HashMap::new(),
                })
            }
            _ => None,
        };
        DriverSandbox {
            id: record.sandbox_id.clone(),
            name: record.name.clone(),
            namespace: record.workspace.clone(),
            spec: None,
            status: Some(DriverSandboxStatus {
                name: record.name.clone(),
                instance_id: record.instance_id.clone().unwrap_or_default(),
                agent_fd: String::new(),
                sandbox_fd: String::new(),
                conditions,
                deleting,
                resolved_identity,
                fence_evidence,
            }),
            workspace: record.workspace.clone(),
        }
    }

    async fn snapshot(&self) -> Result<Vec<DriverSandbox>, Status> {
        let nodes = self.nodes.last_statuses();
        Ok(self
            .store
            .list()
            .await
            .map_err(store_error)?
            .iter()
            .map(|record| self.observe(record, &nodes))
            .collect())
    }

    async fn refresh(&self) {
        let Ok(records) = self.store.list().await else {
            return;
        };
        let nodes = self.nodes.last_statuses();
        let mut published = self.published.lock().await;
        for record in &records {
            let observed = self.observe(record, &nodes);
            if published.get(&record.sandbox_id) != Some(&observed) {
                published.insert(record.sandbox_id.clone(), observed.clone());
                let _ = self.events.send(WatchSandboxesEvent {
                    payload: Some(watch_sandboxes_event::Payload::Sandbox(
                        WatchSandboxesSandboxEvent {
                            sandbox: Some(observed),
                        },
                    )),
                });
            }
        }
        let present = records
            .iter()
            .map(|record| record.sandbox_id.as_str())
            .collect::<HashSet<_>>();
        let gone = published
            .keys()
            .filter(|sandbox_id| !present.contains(sandbox_id.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        for sandbox_id in gone {
            published.remove(&sandbox_id);
            let _ = self.events.send(WatchSandboxesEvent {
                payload: Some(watch_sandboxes_event::Payload::Deleted(
                    WatchSandboxesDeletedEvent { sandbox_id },
                )),
            });
        }
    }

    /// Reconcile the gateway's shared supervisor pool desired set against our
    /// durable placement records.
    pub async fn recover_once(&self) -> RecoveryOutcome {
        let baseline = self.supervision.begin_recovery();
        let Ok(records) = self.store.list().await else {
            return RecoveryOutcome::Kept;
        };
        let candidates = records
            .into_iter()
            .filter(|record| {
                matches!(
                    record.phase,
                    PlacementPhase::Launching | PlacementPhase::Running
                )
            })
            .filter_map(|record| {
                Some(RecoverableInstance {
                    route: record.route?,
                    sandbox_id: record.sandbox_id.clone(),
                    member: None,
                    record: record.sandbox_id,
                })
            })
            .collect::<Vec<_>>();
        let store = Arc::clone(&self.store);
        let outcome = self
            .supervision
            .complete_recovery(baseline, candidates, move |sandbox_id| {
                let store = Arc::clone(&store);
                let sandbox_id = sandbox_id.clone();
                async move {
                    store
                        .get_launch_material(&sandbox_id)
                        .await
                        .map(|opt| opt.map(|material| material.launch_material))
                }
            })
            .await;
        if let RecoveryOutcome::Published(revision) = outcome {
            info!(
                revision,
                "recovered node-scheduled shared supervisor assignments"
            );
        }
        outcome
    }

    async fn reconcile(&self) {
        let Ok(records) = self.store.list().await else {
            return;
        };
        let nodes = self.nodes.last_statuses();
        for record in records {
            match record.phase {
                PlacementPhase::Failed if record.reservation_id.is_some() => {
                    let _guard = self.lock(&record.sandbox_id).await;
                    if let Ok(Some(mut current)) = self.store.get(&record.sandbox_id).await
                        && current.phase == PlacementPhase::Failed
                        && current.reservation_id.is_some()
                        && let Err(error) = self.rollback(&mut current).await
                    {
                        warn!(sandbox_id = %current.sandbox_id, %error, "launch cleanup still pending");
                    }
                }
                PlacementPhase::Deleting => {
                    let _guard = self.lock(&record.sandbox_id).await;
                    if let Ok(Some(current)) = self.store.get(&record.sandbox_id).await
                        && current.phase == PlacementPhase::Deleting
                        && let Err(status) = self.finish_delete(&current).await
                    {
                        warn!(sandbox_id = %current.sandbox_id, error = %status.message(), "delete still pending");
                    }
                }
                PlacementPhase::Stopping => {
                    let _guard = self.lock(&record.sandbox_id).await;
                    if let Ok(Some(mut current)) = self.store.get(&record.sandbox_id).await
                        && current.phase == PlacementPhase::Stopping
                        && self.stop_current(&mut current).await.is_ok()
                    {
                        let expected = current.resource_version;
                        current.phase = PlacementPhase::Stopped;
                        current.updated_at_ms = now_ms();
                        let _ = self.store.put_if_version(&current, expected).await;
                    }
                }
                PlacementPhase::Running => {
                    let ended = record
                        .node
                        .as_ref()
                        .and_then(|name| nodes.get(name))
                        .is_some_and(|(status, fresh)| {
                            *fresh
                                && status
                                    .instances
                                    .iter()
                                    .find(|inst| {
                                        Some(&inst.instance_id) == record.instance_id.as_ref()
                                    })
                                    .is_none_or(|inst| {
                                        matches!(
                                            node_proto::InstancePhase::try_from(inst.phase),
                                            Ok(node_proto::InstancePhase::Stopped
                                                | node_proto::InstancePhase::Failed)
                                        )
                                    })
                        });
                    if ended && let Some(route) = &record.route {
                        self.supervision.withdraw(route);
                    }
                }
                _ => {}
            }
        }
    }

    /// Spawn background status publication, reconciliation, and shared
    /// supervisor recovery tasks. All tasks exit cleanly when `shutdown` fires.
    pub fn spawn_background(self: &Arc<Self>, shutdown: watch::Receiver<bool>) {
        // Recovery loop: keeps trying until the gateway installs its pool
        // records and publishes recovery, then exits.
        let driver = Arc::clone(self);
        let mut recovery_shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                if *recovery_shutdown.borrow() {
                    return;
                }
                if matches!(driver.recover_once().await, RecoveryOutcome::Published(_)) {
                    return;
                }
                tokio::select! {
                    () = tokio::time::sleep(RECOVERY_INTERVAL) => {}
                    _ = recovery_shutdown.changed() => {
                        if *recovery_shutdown.borrow() {
                            return;
                        }
                    }
                }
            }
        });

        let driver = Arc::clone(self);
        let mut status_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut changes = driver.nodes.changes();
            let mut ticker = tokio::time::interval(STATUS_INTERVAL);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    _ = changes.changed() => {}
                    _ = status_shutdown.changed() => {
                        if *status_shutdown.borrow() {
                            return;
                        }
                    }
                }
                driver.refresh().await;
            }
        });

        let driver = Arc::clone(self);
        let mut reconcile_shutdown = shutdown;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    _ = reconcile_shutdown.changed() => {
                        if *reconcile_shutdown.borrow() {
                            return;
                        }
                    }
                }
                driver.reconcile().await;
            }
        });
    }
}

fn runtime_identity(node: &str, sandbox_id: &str) -> String {
    format!("openshell-sandboxd/{node}/{sandbox_id}")
}

fn hostname(name: &str) -> String {
    let cleaned = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "openshell-sandbox".to_string()
    } else {
        trimmed.chars().take(63).collect()
    }
}

type WatchStream = Pin<Box<dyn Stream<Item = Result<WatchSandboxesEvent, Status>> + Send>>;

/// `tonic` gRPC service adapter around [`NodeSchedulerDriver`].
#[derive(Clone)]
pub struct NodeSchedulerService(pub Arc<NodeSchedulerDriver>);

impl std::ops::Deref for NodeSchedulerService {
    type Target = NodeSchedulerDriver;

    fn deref(&self) -> &NodeSchedulerDriver {
        &self.0
    }
}

#[tonic::async_trait]
impl ComputeDriver for NodeSchedulerService {
    async fn get_capabilities(
        &self,
        request: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<GetCapabilitiesResponse>, Status> {
        let capabilities = self.capabilities();
        openshell_core::extension_protocol::validate_gateway_metadata(
            openshell_core::extension_protocol::ExtensionFamily::Compute,
            &self.driver_name,
            capabilities.extension.as_ref(),
            request.into_inner().gateway,
        )
        .map_err(|error| Status::failed_precondition(error.to_string()))?;
        Ok(Response::new(capabilities))
    }

    async fn authenticate_sandbox(
        &self,
        _: Request<AuthenticateSandboxRequest>,
    ) -> Result<Response<AuthenticateSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "node-scheduled sandboxes authenticate with gateway launch credentials",
        ))
    }

    async fn validate_sandbox_create(
        &self,
        request: Request<ValidateSandboxCreateRequest>,
    ) -> Result<Response<ValidateSandboxCreateResponse>, Status> {
        let sandbox = request
            .into_inner()
            .sandbox
            .ok_or_else(|| Status::invalid_argument("sandbox is required"))?;
        self.validate(&sandbox)?;
        Ok(Response::new(ValidateSandboxCreateResponse {}))
    }

    async fn get_sandbox(
        &self,
        request: Request<GetSandboxRequest>,
    ) -> Result<Response<GetSandboxResponse>, Status> {
        let request = request.into_inner();
        let sandboxes = self.snapshot().await?;
        let sandbox = sandboxes
            .into_iter()
            .find(|sandbox| {
                (!request.sandbox_id.is_empty() && sandbox.id == request.sandbox_id)
                    || (request.sandbox_id.is_empty() && sandbox.name == request.name)
            })
            .ok_or_else(|| Status::not_found("sandbox not found"))?;
        Ok(Response::new(GetSandboxResponse {
            sandbox: Some(sandbox),
        }))
    }

    async fn list_sandboxes(
        &self,
        _: Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        Ok(Response::new(ListSandboxesResponse {
            sandboxes: self.snapshot().await?,
        }))
    }

    async fn create_sandbox(
        &self,
        request: Request<CreateSandboxRequest>,
    ) -> Result<Response<CreateSandboxResponse>, Status> {
        let sandbox = request
            .into_inner()
            .sandbox
            .ok_or_else(|| Status::invalid_argument("sandbox is required"))?;
        self.validate(&sandbox)?;
        let authentication = decode_launch_authentication(
            &sandbox
                .spec
                .as_ref()
                .map(|spec| spec.launch_authentication.clone())
                .unwrap_or_default(),
        )?;
        let generation = authentication.supervisor.runtime_generation.to_string();
        let _guard = self.lock(&sandbox.id).await;
        let existing = self.store.get(&sandbox.id).await.map_err(store_error)?;
        let pinned = match &existing {
            Some(record)
                if record.generation.as_deref() == Some(generation.as_str())
                    && matches!(
                        record.phase,
                        PlacementPhase::Launching | PlacementPhase::Running
                    ) =>
            {
                return Ok(Response::new(CreateSandboxResponse {
                    runtime_identity: runtime_identity(
                        record.node.as_deref().unwrap_or_default(),
                        &sandbox.id,
                    ),
                }));
            }
            Some(record) => {
                let mut previous = record.clone();
                if previous.phase == PlacementPhase::Failed && previous.reservation_id.is_some() {
                    self.rollback(&mut previous).await?;
                }
                if matches!(
                    previous.phase,
                    PlacementPhase::Placing | PlacementPhase::Launching | PlacementPhase::Running
                ) {
                    self.stop_current(&mut previous).await?;
                }
                previous.node.clone()
            }
            None => None,
        };
        let mut record = new_placement(
            sandbox.id.clone(),
            sandbox.name.clone(),
            sandbox.workspace.clone(),
            stored_spec(&sandbox),
        );
        record.node.clone_from(&pinned);
        record.resource_version = self.store.put(&record).await.map_err(store_error)?;
        let runtime_identity = self
            .launch(record, &sandbox, authentication, pinned)
            .await?;
        Ok(Response::new(CreateSandboxResponse { runtime_identity }))
    }

    async fn suspend_sandbox(
        &self,
        _request: Request<SuspendSandboxRequest>,
    ) -> Result<Response<SuspendSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "this driver does not advertise suspend-resume; use stop",
        ))
    }

    async fn stop_sandbox(
        &self,
        request: Request<StopSandboxRequest>,
    ) -> Result<Response<StopSandboxResponse>, Status> {
        let request = request.into_inner();
        let _guard = self.lock(&request.sandbox_id).await;
        let mut record = self
            .store
            .get(&request.sandbox_id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| Status::not_found("sandbox not found"))?;
        if matches!(
            record.phase,
            PlacementPhase::Stopped | PlacementPhase::Deleting
        ) {
            return Ok(Response::new(StopSandboxResponse {}));
        }
        record.phase = PlacementPhase::Stopping;
        record.updated_at_ms = now_ms();
        record.resource_version = self.store.put(&record).await.map_err(store_error)?;
        self.stop_current(&mut record).await?;
        record.phase = PlacementPhase::Stopped;
        record.message = String::new();
        record.updated_at_ms = now_ms();
        let _ = self.store.put(&record).await.map_err(store_error)?;
        Ok(Response::new(StopSandboxResponse {}))
    }

    async fn start_sandbox(
        &self,
        request: Request<StartSandboxRequest>,
    ) -> Result<Response<StartSandboxResponse>, Status> {
        let request = request.into_inner();
        let authentication = decode_launch_authentication(&request.launch_authentication)?;
        let generation = authentication.supervisor.runtime_generation.to_string();
        let _guard = self.lock(&request.sandbox_id).await;
        let mut record = self
            .store
            .get(&request.sandbox_id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| Status::not_found("sandbox not found"))?;
        if record.generation.as_deref() == Some(generation.as_str())
            && matches!(
                record.phase,
                PlacementPhase::Launching | PlacementPhase::Running
            )
        {
            return Ok(Response::new(StartSandboxResponse {
                runtime_identity: runtime_identity(
                    record.node.as_deref().unwrap_or_default(),
                    &record.sandbox_id,
                ),
            }));
        }
        if record.phase == PlacementPhase::Deleting {
            return Err(Status::failed_precondition("the sandbox is being deleted"));
        }
        if record.phase == PlacementPhase::Failed && record.reservation_id.is_some() {
            self.rollback(&mut record).await?;
        }
        if matches!(
            record.phase,
            PlacementPhase::Placing
                | PlacementPhase::Launching
                | PlacementPhase::Running
                | PlacementPhase::Stopping
        ) {
            self.stop_current(&mut record).await?;
        }
        let sandbox = DriverSandbox::decode(record.spec.as_slice())
            .map_err(|_| Status::internal("stored sandbox spec is unreadable"))?;
        let pinned = record.node.clone();
        let runtime_identity = self
            .launch(record, &sandbox, authentication, pinned)
            .await?;
        Ok(Response::new(StartSandboxResponse { runtime_identity }))
    }

    async fn delete_sandbox(
        &self,
        request: Request<DeleteSandboxRequest>,
    ) -> Result<Response<DeleteSandboxResponse>, Status> {
        let request = request.into_inner();
        let _guard = self.lock(&request.sandbox_id).await;
        let Some(mut record) = self
            .store
            .get(&request.sandbox_id)
            .await
            .map_err(store_error)?
        else {
            return Ok(Response::new(DeleteSandboxResponse { deleted: false }));
        };
        record.phase = PlacementPhase::Deleting;
        record.updated_at_ms = now_ms();
        record.resource_version = self.store.put(&record).await.map_err(store_error)?;
        if let Err(status) = self.finish_delete(&record).await {
            warn!(sandbox_id = %record.sandbox_id, error = %status.message(), "delete deferred to the reconciler");
        }
        Ok(Response::new(DeleteSandboxResponse { deleted: true }))
    }

    type WatchSandboxesStream = WatchStream;

    async fn watch_sandboxes(
        &self,
        _: Request<WatchSandboxesRequest>,
    ) -> Result<Response<Self::WatchSandboxesStream>, Status> {
        let mut receiver = self.events.subscribe();
        let initial = self.snapshot().await?;
        let (sender, stream) = tokio::sync::mpsc::channel(256);
        tokio::spawn(async move {
            for sandbox in initial {
                let event = WatchSandboxesEvent {
                    payload: Some(watch_sandboxes_event::Payload::Sandbox(
                        WatchSandboxesSandboxEvent {
                            sandbox: Some(sandbox),
                        },
                    )),
                };
                if sender.send(Ok(event)).await.is_err() {
                    return;
                }
            }
            loop {
                match receiver.recv().await {
                    Ok(event) => {
                        if sender.send(Ok(event)).await.is_err() {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = sender
                            .send(Err(Status::data_loss("watch lagged; re-list")))
                            .await;
                        return;
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(stream),
        )))
    }

    async fn ensure_workspace(
        &self,
        _: Request<EnsureWorkspaceRequest>,
    ) -> Result<Response<EnsureWorkspaceResponse>, Status> {
        Ok(Response::new(EnsureWorkspaceResponse {}))
    }

    async fn delete_workspace(
        &self,
        _: Request<DeleteWorkspaceRequest>,
    ) -> Result<Response<DeleteWorkspaceResponse>, Status> {
        Ok(Response::new(DeleteWorkspaceResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A restart launches from the stored spec, which must keep the exec
    /// events choice made at creation while dropping launch secrets.
    #[test]
    fn stored_spec_keeps_the_exec_events_chosen_at_creation() {
        for expected in [false, true] {
            let sandbox = DriverSandbox {
                id: "sandbox-1".to_string(),
                spec: Some(DriverSandboxSpec {
                    process_exec_events: expected,
                    sandbox_token: "token".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let stored = DriverSandbox::decode(stored_spec(&sandbox).as_slice()).unwrap();
            let spec = stored.spec.as_ref();
            assert_eq!(process_exec_events(spec), expected);
            assert!(spec.unwrap().sandbox_token.is_empty());
        }
        assert!(!process_exec_events(None));
    }
}
