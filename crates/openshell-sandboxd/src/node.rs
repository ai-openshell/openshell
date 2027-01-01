// SPDX-License-Identifier: Apache-2.0

//! The `openshell-sandboxd` authoritative state machine.
//!
//! Every mutation is keyed by sandbox ID and runtime generation and is
//! idempotent, so a retried request repeats its outcome and a delayed request
//! naming an older generation cannot touch a newer one. Mutations of one
//! sandbox are serialized; different sandboxes proceed concurrently. Every
//! change is written to the durable inventory before it is acknowledged.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use openshell_sandboxd_backend_interface::{
    BackendDescription, Discovery, InstanceLaunch, InstanceProcess, NodeBackend, StopOutcome,
    WorkloadKind, WorkloadMedia, is_alive, now_ms,
};
use openshell_sandboxd_common::boot::{BootBundle, GuestMode};
use openshell_sandboxd_common::ids::{
    is_valid_generation, is_valid_instance_id, is_valid_sandbox_id,
};
use openshell_sandboxd_common::network::{GuestLink, GuestPool};
use openshell_sandboxd_proto as proto;
use tokio::sync::{Mutex, Semaphore, watch};
use tonic::Status;
use tracing::{info, warn};

use crate::config::NodeConfig;
use crate::ext4::Ext4Tools;
use crate::image::{ImageCache, resolve_identity};
use crate::network::{GuestNetwork, LiveFence, network_evidence_for};
use crate::runtime::RuntimeDisk;
use crate::runtime_telemetry::{InstanceFacts, RuntimeTelemetryReader};
use crate::state::{
    IdentityRecord, InstancePhaseRecord, InstanceRecord, Inventory, ReservationRecord,
    ResourceRecord, SandboxRecord,
};

const HEARTBEAT: Duration = Duration::from_secs(5);
const MAX_RESERVATION_TTL_SECONDS: u32 = 600;

struct NodeState {
    sandboxes: BTreeMap<String, SandboxRecord>,
    reservations: BTreeMap<String, ReservationRecord>,
    /// Admitted reservations whose durable record is still being written.
    pending_reservations: BTreeSet<String>,
    /// Guest slots allocated to instances whose devices are being created.
    pending_slots: BTreeSet<u32>,
    /// Host IDs allocated to sandboxes whose first instance is being prepared.
    pending_host_ids: BTreeSet<u32>,
    draining: bool,
    revision: u64,
    /// Ruleset digest of the fence installed at startup.
    fence_baseline: Option<String>,
    active_boots: u32,
}

pub struct NodeManager {
    config: NodeConfig,
    pool: GuestPool,
    inventory: Arc<Inventory>,
    images: Arc<ImageCache>,
    network: Arc<dyn GuestNetwork>,
    backend: Arc<dyn NodeBackend>,
    runtime_disk: Option<RuntimeDisk>,
    kernel_digest: String,
    instance_id: String,
    state: Mutex<NodeState>,
    sandbox_locks: StdMutex<HashMap<String, Arc<Mutex<()>>>>,
    boots: Semaphore,
    status: watch::Sender<proto::NodeStatus>,
    /// Readers of each running instance's runtime metrics.
    runtime_telemetry: StdMutex<RuntimeTelemetryReader>,
    /// Test hook: holds a boot between spawning the runtime and recording it.
    #[cfg(test)]
    after_spawn: StdMutex<Option<Arc<Semaphore>>>,
    /// Test hook: holds a reservation between admission and persistence.
    #[cfg(test)]
    before_reservation_persist: StdMutex<Option<Arc<Semaphore>>>,
    #[cfg(test)]
    before_prepare: StdMutex<Option<Arc<Semaphore>>>,
}

fn internal(context: &str, error: impl std::fmt::Display) -> Status {
    Status::internal(format!("{context}: {error}"))
}

const fn proto_resources(resources: ResourceRecord) -> proto::Resources {
    proto::Resources {
        vcpus: resources.vcpus,
        cpu_millis: resources.cpu_millis,
        memory_mib: resources.memory_mib,
        disk_mib: resources.disk_mib,
    }
}

fn record_resources(resources: Option<&proto::Resources>) -> ResourceRecord {
    resources.map_or_else(ResourceRecord::default, |resources| ResourceRecord {
        vcpus: resources.vcpus,
        cpu_millis: resources.cpu_millis,
        memory_mib: resources.memory_mib,
        disk_mib: resources.disk_mib,
    })
}

fn proto_link(link: &GuestLink) -> proto::GuestNetwork {
    proto::GuestNetwork {
        tap_device: link.tap_device.clone(),
        guest_ipv4: link.guest_ipv4.to_string(),
        host_ipv4: link.host_ipv4.to_string(),
        prefix_len: u32::from(link.prefix_len),
        guest_mac: link.guest_mac.clone(),
    }
}

const fn phase(phase: InstancePhaseRecord) -> proto::InstancePhase {
    match phase {
        InstancePhaseRecord::Prepared => proto::InstancePhase::Prepared,
        InstancePhaseRecord::Booting => proto::InstancePhase::Booting,
        InstancePhaseRecord::Running => proto::InstancePhase::Running,
        InstancePhaseRecord::Stopping => proto::InstancePhase::Stopping,
        InstancePhaseRecord::Stopped => proto::InstancePhase::Stopped,
        InstancePhaseRecord::Failed => proto::InstancePhase::Failed,
    }
}

/// Whether an instance generation holds the sandbox's slot and capacity.
const fn holds_resources(instance: &InstanceRecord) -> bool {
    matches!(
        instance.phase,
        InstancePhaseRecord::Prepared
            | InstancePhaseRecord::Booting
            | InstancePhaseRecord::Running
            | InstancePhaseRecord::Stopping
    )
}

/// Whether the fence must cover `instance`. A stopping instance's teardown
/// removes its binding outside the state lock; without the binding its traffic
/// is dropped, so the watcher neither checks nor reinstalls it.
const fn fence_guarded(instance: &InstanceRecord) -> bool {
    matches!(
        instance.phase,
        InstancePhaseRecord::Prepared | InstancePhaseRecord::Booting | InstancePhaseRecord::Running
    )
}

fn observation(sandbox_id: &str, instance: &InstanceRecord) -> proto::InstanceObservation {
    proto::InstanceObservation {
        instance_id: instance.instance_id.clone(),
        sandbox_id: sandbox_id.to_string(),
        generation: instance.generation.clone(),
        phase: phase(instance.phase).into(),
        message: instance.message.clone(),
        started_at_ms: instance.started_at_ms.unwrap_or_default(),
        network: Some(proto_link(&instance.link)),
        fence_intact: instance.fence_intact,
        resources: Some(proto_resources(instance.resources)),
        image_digest: instance.image_digest.clone(),
        exit_code: instance.exit_code.unwrap_or_default(),
    }
}

fn instance_process(instance: &InstanceRecord) -> Option<InstanceProcess> {
    Some(InstanceProcess {
        pid: instance.pid?,
        start_ticks: instance.pid_start_ticks?,
        started_at_ms: instance.started_at_ms.unwrap_or_default(),
    })
}

fn random_instance_id() -> Result<String, Status> {
    let bytes = openshell_crypto::random_bytes::<5>()
        .map_err(|error| internal("generate instance ID", error))?;
    Ok(hex::encode(bytes))
}

pub struct NodeManagerParts {
    pub config: NodeConfig,
    pub images: Arc<ImageCache>,
    pub network: Arc<dyn GuestNetwork>,
    pub runtime_disk: Option<RuntimeDisk>,
    pub kernel_digest: String,
    /// The selected, available runtime backend.
    pub backend: Arc<dyn NodeBackend>,
}

fn proto_backend(description: &BackendDescription) -> proto::RuntimeBackend {
    proto::RuntimeBackend {
        name: description.binding.name.clone(),
        profile: description.binding.profile.clone(),
        version: description.version.clone(),
        capabilities: description.capabilities.clone(),
        fence_evidence_schema: description.fence_evidence_schema.clone(),
    }
}

/// Refuse to start over instances another backend or profile launched, unless
/// their termination was confirmed: such instances could be neither adopted nor
/// signaled safely, and their capacity, TAPs, and disks must not be handed to
/// new work. Only `Stopped` confirms termination; `Failed` does not (an
/// ambiguous discovery marks an instance failed while deliberately leaving any
/// matching process alive). A stopped instance's writable disk is
/// backend-neutral and may be reused.
fn check_bindings(
    description: &BackendDescription,
    sandboxes: &BTreeMap<String, SandboxRecord>,
) -> anyhow::Result<()> {
    let foreign = sandboxes
        .values()
        .filter_map(|record| {
            record
                .instance
                .as_ref()
                .map(|inst| (&record.sandbox_id, inst))
        })
        .filter(|(_, inst)| {
            inst.phase != InstancePhaseRecord::Stopped && !description.binding.admits(&inst.backend)
        })
        .map(|(sandbox_id, inst)| format!("{sandbox_id} ({}, {:?})", inst.backend, inst.phase))
        .collect::<Vec<_>>();
    anyhow::ensure!(
        foreign.is_empty(),
        "the inventory holds instances launched by another runtime backend or profile than {} \
         whose termination was not confirmed: {}; none was adopted or signaled. Restore the \
         backend configuration they were launched with, stop or delete them, then change the \
         backend",
        description.binding,
        foreign.join(", ")
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_backend_fence_evidence(
    backend: &dyn NodeBackend,
    live: &LiveFence,
    baseline_digest: &str,
    table: &str,
    node_name: &str,
    instance_id: &str,
    generation: &str,
    link: &GuestLink,
    endpoints: &[SocketAddr],
) -> Option<Vec<u8>> {
    let net_evidence = network_evidence_for(
        live,
        baseline_digest,
        table,
        node_name,
        instance_id,
        generation,
        link,
        endpoints,
    )?;
    net_evidence
        .check(generation, instance_id, endpoints)
        .ok()?;
    backend.build_fence_evidence(&net_evidence).ok()
}

impl NodeManager {
    /// Load the inventory, reconcile it with live processes, devices, and
    /// the fence, and only then return a manager ready for new work.
    pub async fn start(parts: NodeManagerParts) -> anyhow::Result<Arc<Self>> {
        let NodeManagerParts {
            config,
            images,
            network,
            runtime_disk,
            kernel_digest,
            backend,
        } = parts;
        crate::backend_registry::check_evidence_schema(backend.describe())?;
        if backend.describe().workload_kind == WorkloadKind::VmDisks {
            anyhow::ensure!(
                config.guest.is_some() && runtime_disk.is_some(),
                "VM backend {} requires guest configuration and a runtime disk",
                backend.describe().binding
            );
        }
        let pool = GuestPool::parse(&config.network.guest_pool)?;
        let inventory = Arc::new(Inventory::open(&config.state_dir)?);
        let sandboxes = inventory
            .load_sandboxes()?
            .into_iter()
            .map(|record| (record.sandbox_id.clone(), record))
            .collect::<BTreeMap<_, _>>();
        check_bindings(backend.describe(), &sandboxes)?;
        let reservations = inventory
            .load_reservations()?
            .into_iter()
            .map(|record| (record.reservation_id.clone(), record))
            .collect::<BTreeMap<_, _>>();
        let boots = Semaphore::new(config.capacity.max_concurrent_boots.max(1));
        let manager = Arc::new(Self {
            backend,
            pool,
            inventory,
            images,
            network,
            runtime_disk,
            kernel_digest,
            instance_id: uuid::Uuid::new_v4().to_string(),
            state: Mutex::new(NodeState {
                sandboxes,
                reservations,
                pending_reservations: BTreeSet::new(),
                pending_slots: BTreeSet::new(),
                pending_host_ids: BTreeSet::new(),
                draining: false,
                revision: 0,
                fence_baseline: None,
                active_boots: 0,
            }),
            sandbox_locks: StdMutex::new(HashMap::new()),
            boots,
            status: watch::Sender::new(proto::NodeStatus::default()),
            runtime_telemetry: StdMutex::new(RuntimeTelemetryReader::default()),
            #[cfg(test)]
            after_spawn: StdMutex::new(None),
            #[cfg(test)]
            before_reservation_persist: StdMutex::new(None),
            #[cfg(test)]
            before_prepare: StdMutex::new(None),
            config,
        });
        manager.reconcile_at_startup().await?;
        manager.publish().await;
        Ok(manager)
    }

    fn sandbox_lock(&self, sandbox_id: &str) -> Arc<Mutex<()>> {
        self.sandbox_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(sandbox_id.to_string())
            .or_default()
            .clone()
    }

    fn instance_dir(&self, instance_id: &str) -> PathBuf {
        self.config.state_dir.join("instances").join(instance_id)
    }

    fn disk_path(&self, sandbox_id: &str) -> PathBuf {
        self.config
            .state_dir
            .join("disks")
            .join(format!("{sandbox_id}.ext4"))
    }

    const fn allocatable(&self) -> ResourceRecord {
        ResourceRecord {
            vcpus: self.config.capacity.vcpus,
            cpu_millis: self.config.capacity.cpu_millis,
            memory_mib: self.config.capacity.memory_mib,
            disk_mib: self.config.capacity.disk_mib,
        }
    }

    /// Capacity held by reservations (which include running instances) and
    /// retained disks.
    fn committed(&self, state: &NodeState) -> ResourceRecord {
        let mut committed = ResourceRecord::default();
        for reservation in state.reservations.values() {
            let disk_counted = state
                .sandboxes
                .get(&reservation.sandbox_id)
                .is_some_and(|record| record.writable_disk.is_some());
            committed = committed.saturating_add(ResourceRecord {
                vcpus: reservation.resources.vcpus,
                cpu_millis: reservation.resources.cpu_millis,
                memory_mib: reservation.resources.memory_mib
                    + self.config.capacity.runtime_overhead_mib,
                disk_mib: if disk_counted {
                    0
                } else {
                    reservation.resources.disk_mib
                },
            });
        }
        for record in state.sandboxes.values() {
            if record.writable_disk.is_some() {
                committed.disk_mib = committed.disk_mib.saturating_add(record.writable_disk_mib);
            }
        }
        committed
    }

    fn instance_count(state: &NodeState) -> u32 {
        let instances = state
            .sandboxes
            .values()
            .filter(|record| record.instance.as_ref().is_some_and(holds_resources))
            .count();
        let unbound = state
            .reservations
            .values()
            .filter(|reservation| !reservation.bound)
            .count();
        u32::try_from(instances + unbound).unwrap_or(u32::MAX)
    }

    fn snapshot(&self, state: &NodeState) -> proto::NodeStatus {
        proto::NodeStatus {
            node_name: self.config.node_name.clone(),
            manager_instance_id: self.instance_id.clone(),
            revision: state.revision,
            allocatable: Some(proto_resources(self.allocatable())),
            committed: Some(proto_resources(self.committed(state))),
            max_instances: self.config.capacity.max_instances,
            instance_count: Self::instance_count(state),
            draining: state.draining,
            cached_images: self.images.cached_digests(),
            reservations: state.reservations.values().map(reservation_proto).collect(),
            instances: state
                .sandboxes
                .values()
                .filter_map(|record| {
                    record
                        .instance
                        .as_ref()
                        .map(|inst| observation(&record.sandbox_id, inst))
                })
                .collect(),
            architecture: std::env::consts::ARCH.to_string(),
            backend: Some(proto_backend(self.backend.describe())),
            guest_kernel_digest: self.kernel_digest.clone(),
            guest_runtime_digest: self
                .runtime_disk
                .as_ref()
                .map(|disk| disk.digest.clone())
                .unwrap_or_default(),
            active_boots: state.active_boots,
            active_image_preparations: u32::try_from(self.images.active_preparations())
                .unwrap_or(u32::MAX),
            image_references: self.images.cached_references().into_iter().collect(),
        }
    }

    /// Bump the revision and publish the current status.
    async fn publish(&self) {
        let mut state = self.state.lock().await;
        self.publish_locked(&mut state);
    }

    fn publish_locked(&self, state: &mut NodeState) {
        state.revision += 1;
        self.status.send_replace(self.snapshot(state));
    }

    pub fn subscribe(&self) -> watch::Receiver<proto::NodeStatus> {
        self.status.subscribe()
    }

    pub async fn status(&self) -> proto::NodeStatus {
        let state = self.state.lock().await;
        self.snapshot(&state)
    }

    fn persist_sandbox(&self, record: &SandboxRecord) -> Result<(), Status> {
        self.inventory
            .put_sandbox(record)
            .map_err(|error| internal("persist sandbox record", error))
    }

    // ---- reconciliation -------------------------------------------------

    async fn reconcile_at_startup(&self) -> anyhow::Result<()> {
        let mut state = self.state.lock().await;
        let active_links = state
            .sandboxes
            .values()
            .filter_map(|record| record.instance.as_ref())
            .filter(|inst| holds_resources(inst))
            .map(|inst| inst.link.clone())
            .collect::<Vec<_>>();
        match self.network.install(
            &self.config.network.allowed_supervisor_endpoints,
            &active_links,
        ) {
            Ok(live) => {
                info!(digest = %live.ruleset_digest, "installed the guest fence");
                state.fence_baseline = Some(live.ruleset_digest);
            }
            Err(crate::network::FenceError::Disabled) => {
                warn!(
                    "guest networking is disabled; only capability-probe instances can run on this node"
                );
            }
            Err(error) => return Err(error.into()),
        }
        let baseline = state.fence_baseline.clone();
        let live = baseline.as_ref().and_then(|_| self.network.read().ok());
        let mut known_taps = BTreeSet::new();
        let sandbox_ids = state.sandboxes.keys().cloned().collect::<Vec<_>>();
        for sandbox_id in sandbox_ids {
            let Some(record) = state.sandboxes.get_mut(&sandbox_id) else {
                continue;
            };
            let Some(instance) = record.instance.as_mut() else {
                continue;
            };
            let fenced = match (&baseline, &live) {
                (Some(baseline), Some(live)) => build_backend_fence_evidence(
                    self.backend.as_ref(),
                    live,
                    baseline,
                    self.network.table(),
                    &self.config.node_name,
                    &instance.instance_id,
                    &instance.generation,
                    &instance.link,
                    &instance.supervisor_endpoints,
                )
                .is_some_and(|evidence| evidence == instance.fence_evidence),
                _ => false,
            };
            // A boot journaled before the restart: the process, if it was
            // spawned, is found by its instance ID; its PID was never recorded.
            if instance.phase == InstancePhaseRecord::Booting {
                match self.backend.discover(
                    &instance.instance_id,
                    &self.instance_dir(&instance.instance_id),
                    self.backend.host_identity(instance.host_id),
                ) {
                    Discovery::Ambiguous(count) => {
                        // Never signal a process that cannot be identified;
                        // cut the instance's network and leave it to an operator.
                        let _ = self.network.detach(&instance.link);
                        instance.phase = InstancePhaseRecord::Failed;
                        instance.fence_intact = false;
                        instance.message = format!(
                            "{count} processes match this instance's launch; none was adopted or signaled and its network was cut"
                        );
                        warn!(sandbox_id, instance_id = %instance.instance_id, count, "ambiguous instance process discovery");
                    }
                    Discovery::Found(process) if fenced => {
                        instance.phase = InstancePhaseRecord::Running;
                        instance.pid = Some(process.pid);
                        instance.pid_start_ticks = Some(process.start_ticks);
                        instance.started_at_ms = Some(process.started_at_ms);
                        info!(sandbox_id, instance_id = %instance.instance_id, pid = process.pid, "recovered an instance whose boot was interrupted");
                    }
                    Discovery::Found(process) => {
                        // Never let an unverified instance keep running.
                        self.backend.terminate(&process).await;
                        instance.phase = InstancePhaseRecord::Prepared;
                        instance.fence_intact = false;
                        warn!(sandbox_id, instance_id = %instance.instance_id, "terminated an interrupted boot whose fence could not be verified");
                    }
                    Discovery::NotFound => {
                        instance.phase = InstancePhaseRecord::Prepared;
                        info!(sandbox_id, instance_id = %instance.instance_id, "an interrupted boot never started its instance; the instance is prepared again");
                    }
                }
                let record = record.clone();
                self.persist_sandbox(&record)
                    .map_err(|status| anyhow::anyhow!(status.message().to_string()))?;
                let Some(instance) = state
                    .sandboxes
                    .get_mut(&sandbox_id)
                    .and_then(|record| record.instance.as_mut())
                else {
                    continue;
                };
                if instance.phase == InstancePhaseRecord::Prepared
                    || instance.phase == InstancePhaseRecord::Running
                {
                    known_taps.insert(instance.link.tap_device.clone());
                }
                continue;
            }
            // A stop persisted before the restart is finished, never adopted.
            if instance.phase == InstancePhaseRecord::Stopping {
                let instance_dir = self.instance_dir(&instance.instance_id);
                let located = instance_process(instance).filter(is_alive).map_or_else(
                    || {
                        self.backend.discover(
                            &instance.instance_id,
                            &instance_dir,
                            self.backend.host_identity(instance.host_id),
                        )
                    },
                    Discovery::Found,
                );
                let _ = self.network.detach(&instance.link);
                match located {
                    Discovery::Ambiguous(count) => {
                        instance.phase = InstancePhaseRecord::Failed;
                        instance.fence_intact = false;
                        instance.message = format!(
                            "{count} processes match this instance's launch; none was signaled and its network was cut"
                        );
                        warn!(sandbox_id, instance_id = %instance.instance_id, count, "ambiguous instance process discovery while resuming a stop");
                    }
                    Discovery::Found(process) => {
                        self.backend.terminate(&process).await;
                        instance.phase = InstancePhaseRecord::Stopped;
                        instance.message = "stopped (resumed after a node restart)".into();
                    }
                    Discovery::NotFound => {
                        instance.phase = InstancePhaseRecord::Stopped;
                        instance.message = "stopped (resumed after a node restart)".into();
                    }
                }
                if instance.phase == InstancePhaseRecord::Stopped {
                    let _ = std::fs::remove_dir_all(&instance_dir);
                    self.backend.cleanup(&instance.instance_id);
                }
                info!(sandbox_id, instance_id = %instance.instance_id, "finished a stop interrupted by a restart");
                let reservation_id = instance.reservation_id.clone();
                let record = record.clone();
                self.persist_sandbox(&record)
                    .map_err(|status| anyhow::anyhow!(status.message().to_string()))?;
                state.reservations.remove(&reservation_id);
                let _ = self.inventory.remove_reservation(&reservation_id);
                continue;
            }
            match instance.phase {
                InstancePhaseRecord::Running => {
                    let alive =
                        instance_process(instance).is_some_and(|process| is_alive(&process));
                    if alive && fenced {
                        info!(sandbox_id, instance_id = %instance.instance_id, "adopted running instance");
                        known_taps.insert(instance.link.tap_device.clone());
                    } else {
                        if let Some(process) = instance_process(instance) {
                            self.backend.terminate(&process).await;
                        }
                        let _ = self.network.detach(&instance.link);
                        instance.phase = if alive {
                            instance.fence_intact = false;
                            InstancePhaseRecord::Failed
                        } else {
                            InstancePhaseRecord::Stopped
                        };
                        instance.message = if alive {
                            "fence could not be re-verified after a node restart; instance terminated"
                                .into()
                        } else {
                            "instance did not survive while openshell-sandboxd was down".into()
                        };
                        warn!(sandbox_id, instance_id = %instance.instance_id, message = %instance.message, "retired instance at startup");
                        let reservation_id = instance.reservation_id.clone();
                        let record = record.clone();
                        self.persist_sandbox(&record)
                            .map_err(|status| anyhow::anyhow!(status.message().to_string()))?;
                        state.reservations.remove(&reservation_id);
                        let _ = self.inventory.remove_reservation(&reservation_id);
                    }
                }
                InstancePhaseRecord::Prepared => {
                    known_taps.insert(instance.link.tap_device.clone());
                }
                InstancePhaseRecord::Stopped
                | InstancePhaseRecord::Failed
                | InstancePhaseRecord::Booting
                | InstancePhaseRecord::Stopping => {}
            }
        }
        // Remove devices and instance directories nothing owns.
        if let Ok(live) = self.network.read() {
            for tap in live.taps.difference(&known_taps) {
                warn!(tap, "removing an orphaned guest TAP device");
                let _ = std::process::Command::new("ip")
                    .args(["link", "del", "dev", tap])
                    .status();
            }
        }
        let owned_dirs = state
            .sandboxes
            .values()
            .filter_map(|record| record.instance.as_ref())
            .filter(|inst| holds_resources(inst))
            .map(|inst| inst.instance_id.clone())
            .collect::<BTreeSet<_>>();
        if let Ok(entries) = std::fs::read_dir(self.config.state_dir.join("instances")) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !owned_dirs.contains(&name) {
                    let _ = std::fs::remove_dir_all(entry.path());
                    self.backend.cleanup(&name);
                }
            }
        }
        Ok(())
    }

    /// Periodic work: reclaim expired reservations, observe instance exits,
    /// and verify the live fence. Runs until the process exits.
    pub async fn run_maintenance(self: Arc<Self>) {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        let fence_every = self.config.network.verify_interval_seconds.max(1);
        let mut tick: u64 = 0;
        let mut last_heartbeat = tokio::time::Instant::now();
        loop {
            ticker.tick().await;
            tick += 1;
            let mut changed = self.reclaim_expired().await;
            self.poll_runtime_telemetry().await;
            changed |= self.observe_exits().await;
            if tick.is_multiple_of(fence_every) {
                changed |= self.verify_fence().await;
            }
            if changed || last_heartbeat.elapsed() >= HEARTBEAT {
                self.publish().await;
                last_heartbeat = tokio::time::Instant::now();
            }
        }
    }

    async fn reclaim_expired(&self) -> bool {
        let now = now_ms();
        let mut state = self.state.lock().await;
        let expired = state
            .reservations
            .values()
            .filter(|reservation| {
                !reservation.bound
                    && reservation.expires_at_ms < now
                    && !state
                        .pending_reservations
                        .contains(&reservation.reservation_id)
            })
            .map(|reservation| reservation.reservation_id.clone())
            .collect::<Vec<_>>();
        for reservation_id in &expired {
            info!(reservation_id, "reclaimed an expired reservation");
            state.reservations.remove(reservation_id);
            let _ = self.inventory.remove_reservation(reservation_id);
        }
        !expired.is_empty()
    }

    /// Drain the runtime telemetry of `records`' instances and emit the
    /// findings it warrants.
    fn drain_runtime_telemetry<'a>(&self, records: impl IntoIterator<Item = &'a SandboxRecord>) {
        let now = now_ms();
        let mut reader = self
            .runtime_telemetry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for record in records {
            let Some(instance) = &record.instance else {
                continue;
            };
            let Some(paths) = self.backend.runtime_telemetry(
                &instance.instance_id,
                &self.instance_dir(&instance.instance_id),
            ) else {
                continue;
            };
            let facts = InstanceFacts {
                instance_id: instance.instance_id.clone(),
                sandbox_id: record.sandbox_id.clone(),
                generation: instance.generation.clone(),
            };
            if let Some(event) = reader.poll(&self.config.node_name, &facts, &paths, now) {
                warn!(
                    sandbox_id = %record.sandbox_id,
                    instance_id = %instance.instance_id,
                    "instance runtime reported a security-relevant fault"
                );
                openshell_ocsf::emit_ocsf_event(event);
            }
        }
    }

    /// Read every running instance's runtime telemetry; forget the rest.
    async fn poll_runtime_telemetry(&self) {
        let state = self.state.lock().await;
        let running = state
            .sandboxes
            .values()
            .filter(|record| {
                record
                    .instance
                    .as_ref()
                    .is_some_and(|instance| instance.phase == InstancePhaseRecord::Running)
            })
            .collect::<Vec<_>>();
        self.drain_runtime_telemetry(running.iter().copied());
        let live = running
            .iter()
            .filter_map(|record| record.instance.as_ref())
            .map(|instance| instance.instance_id.as_str())
            .collect::<BTreeSet<_>>();
        self.runtime_telemetry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|instance_id| live.contains(instance_id));
    }

    async fn observe_exits(&self) -> bool {
        let mut state = self.state.lock().await;
        let mut exited = Vec::new();
        for record in state.sandboxes.values() {
            if let Some(instance) = &record.instance
                && instance.phase == InstancePhaseRecord::Running
                && !instance_process(instance).is_some_and(|process| is_alive(&process))
            {
                exited.push(record.sandbox_id.clone());
            }
        }
        // A runtime that died on a fault flushes its last metrics line as
        // it exits; read it before the instance stops being tracked.
        self.drain_runtime_telemetry(
            exited
                .iter()
                .filter_map(|sandbox_id| state.sandboxes.get(sandbox_id)),
        );
        for sandbox_id in &exited {
            let Some(record) = state.sandboxes.get_mut(sandbox_id) else {
                continue;
            };
            let Some(instance) = record.instance.as_mut() else {
                continue;
            };
            instance.phase = InstancePhaseRecord::Stopped;
            instance.message = "the instance exited".into();
            let _ = self.network.detach(&instance.link);
            let reservation_id = instance.reservation_id.clone();
            let record = record.clone();
            if let Err(status) = self.persist_sandbox(&record) {
                warn!(sandbox_id, error = %status.message(), "could not persist an instance exit");
            }
            state.reservations.remove(&reservation_id);
            let _ = self.inventory.remove_reservation(&reservation_id);
            info!(sandbox_id, "observed instance exit");
        }
        !exited.is_empty()
    }

    /// Verify the live fence; terminate every instance it no longer covers.
    async fn verify_fence(&self) -> bool {
        let mut state = self.state.lock().await;
        let Some(baseline) = state.fence_baseline.clone() else {
            return false;
        };
        let live = self.network.read().ok();
        let mut broken = Vec::new();
        for record in state.sandboxes.values() {
            let Some(instance) = &record.instance else {
                continue;
            };
            if !fence_guarded(instance) {
                continue;
            }
            let intact = live.as_ref().is_some_and(|live| {
                build_backend_fence_evidence(
                    self.backend.as_ref(),
                    live,
                    &baseline,
                    self.network.table(),
                    &self.config.node_name,
                    &instance.instance_id,
                    &instance.generation,
                    &instance.link,
                    &instance.supervisor_endpoints,
                )
                .is_some_and(|evidence| evidence == instance.fence_evidence)
            });
            if !intact {
                broken.push(record.sandbox_id.clone());
            }
        }
        for sandbox_id in &broken {
            let Some(record) = state.sandboxes.get_mut(sandbox_id) else {
                continue;
            };
            let Some(instance) = record.instance.as_mut() else {
                continue;
            };
            warn!(sandbox_id, instance_id = %instance.instance_id, "guest fence drifted; terminating the instance");
            if let Some(process) = instance_process(instance) {
                self.backend.terminate(&process).await;
            }
            let _ = self.network.detach(&instance.link);
            instance.phase = InstancePhaseRecord::Failed;
            instance.fence_intact = false;
            instance.message =
                "the guest fence no longer matched its evidence; instance terminated".into();
            let reservation_id = instance.reservation_id.clone();
            let record = record.clone();
            let _ = self.persist_sandbox(&record);
            state.reservations.remove(&reservation_id);
            let _ = self.inventory.remove_reservation(&reservation_id);
        }
        if !broken.is_empty() {
            // Restore the fence for future instances.
            let active = state
                .sandboxes
                .values()
                .filter_map(|record| record.instance.as_ref())
                .filter(|inst| fence_guarded(inst))
                .map(|inst| inst.link.clone())
                .collect::<Vec<_>>();
            match self
                .network
                .install(&self.config.network.allowed_supervisor_endpoints, &active)
            {
                Ok(live) => state.fence_baseline = Some(live.ruleset_digest),
                Err(error) => warn!(%error, "could not reinstall the guest fence"),
            }
        }
        !broken.is_empty()
    }

    // ---- operations -----------------------------------------------------

    pub async fn set_draining(&self, draining: bool) {
        let mut state = self.state.lock().await;
        state.draining = draining;
        self.publish_locked(&mut state);
    }

    pub async fn reserve(
        self: &Arc<Self>,
        request: proto::ReserveRequest,
    ) -> Result<proto::Reservation, Status> {
        if !is_valid_sandbox_id(&request.reservation_id)
            || !is_valid_sandbox_id(&request.sandbox_id)
            || !is_valid_generation(&request.generation)
        {
            return Err(Status::invalid_argument(
                "malformed reservation identifiers",
            ));
        }
        let resources = record_resources(request.resources.as_ref());
        if resources.vcpus == 0 || resources.memory_mib == 0 {
            return Err(Status::invalid_argument(
                "a reservation needs vCPUs and memory",
            ));
        }
        let mut state = self.state.lock().await;
        if state.pending_reservations.contains(&request.reservation_id) {
            return Err(Status::unavailable(
                "the reservation is being recorded; retry",
            ));
        }
        if let Some(existing) = state.reservations.get(&request.reservation_id) {
            if existing.sandbox_id != request.sandbox_id
                || existing.generation != request.generation
                || existing.resources != resources
            {
                return Err(Status::already_exists(
                    "reservation ID is in use for another request",
                ));
            }
            return Ok(reservation_proto(existing));
        }
        if state.draining {
            return Err(Status::failed_precondition("node is draining"));
        }
        if let Some(instance) = state
            .sandboxes
            .get(&request.sandbox_id)
            .and_then(|record| record.instance.as_ref())
            && holds_resources(instance)
            && instance.generation != request.generation
        {
            return Err(Status::failed_precondition(
                "another generation of this sandbox is active on the node",
            ));
        }
        let mut requested = state.clone_committed(self);
        requested = requested.saturating_add(ResourceRecord {
            vcpus: resources.vcpus,
            cpu_millis: resources.cpu_millis,
            memory_mib: resources.memory_mib + self.config.capacity.runtime_overhead_mib,
            disk_mib: if state
                .sandboxes
                .get(&request.sandbox_id)
                .is_some_and(|record| record.writable_disk.is_some())
            {
                0
            } else {
                resources.disk_mib
            },
        });
        if !requested.fits(self.allocatable())
            || Self::instance_count(&state) >= self.config.capacity.max_instances
        {
            return Err(Status::resource_exhausted("node capacity is exhausted"));
        }
        let ttl = if request.ttl_seconds == 0 {
            self.config.capacity.default_reservation_ttl_seconds
        } else {
            request.ttl_seconds.min(MAX_RESERVATION_TTL_SECONDS)
        };
        let record = ReservationRecord {
            reservation_id: request.reservation_id.clone(),
            sandbox_id: request.sandbox_id,
            generation: request.generation,
            resources,
            expires_at_ms: now_ms() + i64::from(ttl) * 1000,
            bound: false,
            workspace: request.workspace,
        };
        // Admit under the lock, persist outside it: concurrent reservations
        // fsync in parallel instead of queueing behind one another. A
        // reservation is acknowledged only once durable; until then it holds
        // capacity but every other use of it is refused.
        let reply = reservation_proto(&record);
        let reservation_id = record.reservation_id.clone();
        state
            .reservations
            .insert(reservation_id.clone(), record.clone());
        state.pending_reservations.insert(reservation_id.clone());
        drop(state);
        let manager = self.clone();
        tokio::spawn(async move {
            #[cfg(test)]
            {
                let gate = manager
                    .before_reservation_persist
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                if let Some(gate) = gate {
                    let _ = gate.acquire().await;
                }
            }
            let inventory = manager.inventory.clone();
            let persisted = tokio::task::spawn_blocking(move || inventory.put_reservation(&record))
                .await
                .map_err(|error| internal("persist reservation", error))
                .and_then(|result| result.map_err(|error| internal("persist reservation", error)));
            let mut state = manager.state.lock().await;
            state.pending_reservations.remove(&reservation_id);
            if let Err(status) = persisted {
                state.reservations.remove(&reservation_id);
                manager.publish_locked(&mut state);
                return Err(status);
            }
            manager.publish_locked(&mut state);
            Ok(reply)
        })
        .await
        .map_err(|error| internal("reservation task", error))?
    }

    pub async fn release(&self, reservation_id: &str) -> Result<(), Status> {
        let mut state = self.state.lock().await;
        if state.pending_reservations.contains(reservation_id) {
            return Err(Status::unavailable(
                "the reservation is being recorded; retry",
            ));
        }
        match state.reservations.get(reservation_id) {
            None => return Ok(()),
            Some(reservation) if reservation.bound => {
                return Err(Status::failed_precondition(
                    "the reservation is bound to an instance; stop or delete the instance",
                ));
            }
            Some(_) => {}
        }
        state.reservations.remove(reservation_id);
        self.inventory
            .remove_reservation(reservation_id)
            .map_err(|error| internal("remove reservation", error))?;
        self.publish_locked(&mut state);
        Ok(())
    }

    pub async fn prepare_image(&self, image: &str) -> Result<proto::PrepareImageResponse, Status> {
        let (prepared, cached) = self
            .images
            .prepare(image)
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        if !cached {
            self.publish().await;
        }
        Ok(proto::PrepareImageResponse {
            image_digest: prepared.digest.clone(),
            cached,
        })
    }

    fn prepare_response(&self, instance: &InstanceRecord) -> proto::PrepareInstanceResponse {
        proto::PrepareInstanceResponse {
            instance_id: instance.instance_id.clone(),
            network: Some(proto_link(&instance.link)),
            identity: Some(proto::ResolvedIdentity {
                uid: instance.identity.uid,
                gid: instance.identity.gid,
                supplementary_gids: Vec::new(),
                source: instance.identity.source.clone(),
                resource_digest: instance.image_digest.clone(),
            }),
            image_digest: instance.image_digest.clone(),
            fence_evidence: instance.fence_evidence.clone(),
            node_name: self.config.node_name.clone(),
        }
    }

    pub async fn prepare_instance(
        self: &Arc<Self>,
        request: proto::PrepareInstanceRequest,
    ) -> Result<proto::PrepareInstanceResponse, Status> {
        if !is_valid_sandbox_id(&request.sandbox_id) || !is_valid_generation(&request.generation) {
            return Err(Status::invalid_argument("malformed sandbox identifiers"));
        }
        let guard = self.sandbox_lock(&request.sandbox_id).lock_owned().await;
        let manager = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            #[cfg(test)]
            {
                let gate = manager.before_prepare.lock().unwrap().clone();
                if let Some(gate) = gate {
                    let _ = gate.acquire().await;
                }
            }
            manager.prepare_instance_locked(request).await
        })
        .await
        .map_err(|error| internal("prepare task", error))?
    }

    async fn prepare_instance_locked(
        &self,
        request: proto::PrepareInstanceRequest,
    ) -> Result<proto::PrepareInstanceResponse, Status> {
        if !is_valid_sandbox_id(&request.sandbox_id) || !is_valid_generation(&request.generation) {
            return Err(Status::invalid_argument("malformed sandbox identifiers"));
        }
        let endpoints = request
            .supervisor_endpoints
            .iter()
            .map(|endpoint| endpoint.parse::<SocketAddr>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Status::invalid_argument("malformed supervisor endpoint"))?;
        let allowed = self
            .config
            .network
            .allowed_supervisor_endpoints
            .iter()
            .collect::<BTreeSet<_>>();
        if endpoints.is_empty()
            || endpoints.iter().any(|endpoint| !allowed.contains(endpoint))
            || endpoints.len() != allowed.len()
        {
            return Err(Status::permission_denied(
                "supervisor endpoints must equal the node's configured allow list",
            ));
        }
        // Idempotent repeat, or refusal while another generation is active.
        {
            let state = self.state.lock().await;
            if state.fence_baseline.is_none() {
                return Err(Status::failed_precondition(
                    "guest networking is unavailable on this node; sandbox instances cannot be fenced",
                ));
            }
            if let Some(instance) = state
                .sandboxes
                .get(&request.sandbox_id)
                .and_then(|record| record.instance.as_ref())
                && holds_resources(instance)
            {
                if instance.generation == request.generation {
                    return Ok(self.prepare_response(instance));
                }
                return Err(Status::failed_precondition(
                    "another generation of this sandbox is active on the node",
                ));
            }
            if state.pending_reservations.contains(&request.reservation_id) {
                return Err(Status::unavailable(
                    "the reservation is being recorded; retry",
                ));
            }
            let reservation = state
                .reservations
                .get(&request.reservation_id)
                .ok_or_else(|| {
                    Status::failed_precondition("reservation does not exist or expired")
                })?;
            if reservation.sandbox_id != request.sandbox_id
                || reservation.generation != request.generation
            {
                return Err(Status::failed_precondition(
                    "reservation belongs to another sandbox generation",
                ));
            }
        }

        let (image, _) = self
            .images
            .prepare(&request.image)
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let selector = request.identity.unwrap_or_default();
        let identity =
            resolve_identity(&image.passwd, &image.group, &selector.user, &selector.group)
                .map_err(|error| Status::invalid_argument(error.to_string()))?;

        // The private writable disk is created once and retained across
        // stop/start.
        let existing_disk = {
            let state = self.state.lock().await;
            state.sandboxes.get(&request.sandbox_id).and_then(|record| {
                record
                    .writable_disk
                    .clone()
                    .map(|disk| (disk, record.writable_disk_mib))
            })
        };
        let (disk, disk_mib) = match existing_disk {
            Some(existing) if existing.0.exists() => existing,
            _ => {
                let disk_mib = if request.writable_disk_mib == 0 {
                    self.config.capacity.default_writable_disk_mib
                } else {
                    request.writable_disk_mib
                };
                let path = self.disk_path(&request.sandbox_id);
                std::fs::create_dir_all(path.parent().unwrap_or(&self.config.state_dir))
                    .map_err(|error| internal("create disk directory", error))?;
                let target = path.clone();
                tokio::task::spawn_blocking(move || {
                    Ext4Tools::default().create_writable(&target, disk_mib, "osnd-data")
                })
                .await
                .map_err(|error| internal("create writable disk", error))?
                .map_err(|error| internal("create writable disk", error))?;
                (path, disk_mib)
            }
        };

        let mut state = self.state.lock().await;
        if !state.reservations.contains_key(&request.reservation_id) {
            return Err(Status::failed_precondition(
                "reservation expired during preparation",
            ));
        }
        let used_slots = state
            .sandboxes
            .values()
            .filter_map(|record| record.instance.as_ref())
            .filter(|inst| holds_resources(inst))
            .map(|inst| inst.link.slot)
            .chain(state.pending_slots.iter().copied())
            .collect::<BTreeSet<_>>();
        // The last slot is reserved for the fence self-test.
        let slot = (0..self.pool.slots().saturating_sub(1))
            .find(|slot| !used_slots.contains(slot))
            .ok_or_else(|| Status::resource_exhausted("guest address pool is exhausted"))?;
        let held_host_id = state
            .sandboxes
            .get(&request.sandbox_id)
            .and_then(|record| record.host_id);
        let host_id = match (self.backend.host_id_range(), held_host_id) {
            (None, _) => None,
            (Some(_), Some(held)) => Some(held),
            (Some(mut range), None) => {
                let used = state
                    .sandboxes
                    .values()
                    .filter_map(|record| record.host_id)
                    .chain(state.pending_host_ids.iter().copied())
                    .collect::<BTreeSet<_>>();
                let id = range
                    .find(|id| !used.contains(id))
                    .ok_or_else(|| Status::resource_exhausted("host ID range is exhausted"))?;
                state.pending_host_ids.insert(id);
                Some(id)
            }
        };
        state.pending_slots.insert(slot);
        let baseline = state.fence_baseline.clone().unwrap_or_default();
        drop(state);
        let instance_id = random_instance_id()?;
        debug_assert!(is_valid_instance_id(&instance_id));
        let attached = (|| {
            let link = self
                .pool
                .link(slot, &instance_id)
                .map_err(|error| internal("allocate guest link", error))?;
            let network = self.network.clone();
            let backend = self.backend.clone();
            let host = self.backend.host_identity(host_id);
            let owner = Some((host.uid, host.gid));
            let table = self.network.table().to_string();
            let node_name = self.config.node_name.clone();
            let generation = request.generation.clone();
            let endpoints = endpoints.clone();
            let instance_id = instance_id.clone();
            Ok::<_, Status>(tokio::task::spawn_blocking(move || {
                network
                    .attach(&link, owner)
                    .map_err(|error| internal("attach guest network", error))?;
                let evidence = network.read().ok().and_then(|live| {
                    build_backend_fence_evidence(
                        backend.as_ref(),
                        &live,
                        &baseline,
                        &table,
                        &node_name,
                        &instance_id,
                        &generation,
                        &link,
                        &endpoints,
                    )
                });
                if let Some(evidence) = evidence {
                    Ok((link, evidence))
                } else {
                    let _ = network.detach(&link);
                    Err(Status::internal(
                        "the guest fence could not be verified after attaching the instance",
                    ))
                }
            }))
        })();
        let attached = match attached {
            Ok(task) => task
                .await
                .map_err(|error| internal("attach guest network", error))
                .and_then(|result| result),
            Err(status) => Err(status),
        };
        let mut state = self.state.lock().await;
        state.pending_slots.remove(&slot);
        if let Some(id) = host_id {
            state.pending_host_ids.remove(&id);
        }
        let (link, evidence) = attached?;
        let Some(reservation) = state.reservations.get(&request.reservation_id).cloned() else {
            let _ = self.network.detach(&link);
            return Err(Status::failed_precondition(
                "reservation expired during preparation",
            ));
        };
        let instance = InstanceRecord {
            instance_id: instance_id.clone(),
            generation: request.generation.clone(),
            reservation_id: request.reservation_id.clone(),
            phase: InstancePhaseRecord::Prepared,
            link,
            image_reference: request.image.clone(),
            image_digest: image.digest.clone(),
            identity: IdentityRecord {
                uid: identity.uid,
                gid: identity.gid,
                source: identity.source,
            },
            resources: reservation.resources,
            host_id,
            supervisor_endpoints: endpoints,
            fence_evidence: evidence,
            pid: None,
            pid_start_ticks: None,
            started_at_ms: None,
            exit_code: None,
            message: String::new(),
            fence_intact: true,
            backend: self.backend.describe().binding.clone(),
        };
        let record = SandboxRecord {
            sandbox_id: request.sandbox_id.clone(),
            workspace: reservation.workspace.clone(),
            writable_disk: Some(disk),
            writable_disk_mib: disk_mib,
            host_id,
            instance: Some(instance.clone()),
        };
        if let Err(status) = self.persist_sandbox(&record) {
            let _ = self.network.detach(&instance.link);
            return Err(status);
        }
        let mut bound = reservation;
        bound.bound = true;
        self.inventory
            .put_reservation(&bound)
            .map_err(|error| internal("bind reservation", error))?;
        state
            .reservations
            .insert(bound.reservation_id.clone(), bound);
        state.sandboxes.insert(request.sandbox_id.clone(), record);
        self.publish_locked(&mut state);
        info!(sandbox_id = %request.sandbox_id, instance_id, "prepared instance");
        Ok(self.prepare_response(&instance))
    }

    pub async fn boot_instance(
        self: &Arc<Self>,
        request: proto::BootInstanceRequest,
    ) -> Result<proto::InstanceObservation, Status> {
        if !is_valid_sandbox_id(&request.sandbox_id) || !is_valid_instance_id(&request.instance_id)
        {
            return Err(Status::invalid_argument("malformed instance identifiers"));
        }
        let guard = self.sandbox_lock(&request.sandbox_id).lock_owned().await;
        let (instance, disk) = {
            let state = self.state.lock().await;
            let record = state
                .sandboxes
                .get(&request.sandbox_id)
                .ok_or_else(|| Status::not_found("sandbox has no instance on this node"))?;
            let instance = record
                .instance
                .clone()
                .filter(|inst| {
                    inst.instance_id == request.instance_id && inst.generation == request.generation
                })
                .ok_or_else(|| {
                    Status::failed_precondition("the instance generation does not match")
                })?;
            match instance.phase {
                InstancePhaseRecord::Running => {
                    return Ok(observation(&request.sandbox_id, &instance));
                }
                InstancePhaseRecord::Prepared => {}
                _ => return Err(Status::failed_precondition("the instance is not prepared")),
            }
            (
                instance,
                record
                    .writable_disk
                    .clone()
                    .ok_or_else(|| Status::internal("writable disk missing"))?,
            )
        };
        if !self.backend.describe().binding.admits(&instance.backend) {
            return Err(Status::failed_precondition(format!(
                "the instance was prepared for backend {}, not {}",
                instance.backend,
                self.backend.describe().binding
            )));
        }
        if request.fence_evidence != instance.fence_evidence {
            return Err(Status::failed_precondition(
                "the launch was bound to different fence evidence",
            ));
        }
        // Re-verify the live fence immediately before releasing the guest.
        let baseline = self
            .state
            .lock()
            .await
            .fence_baseline
            .clone()
            .unwrap_or_default();
        let live_evidence = self.network.read().ok().and_then(|live| {
            build_backend_fence_evidence(
                self.backend.as_ref(),
                &live,
                &baseline,
                self.network.table(),
                &self.config.node_name,
                &instance.instance_id,
                &instance.generation,
                &instance.link,
                &instance.supervisor_endpoints,
            )
        });
        if live_evidence.as_deref() != Some(instance.fence_evidence.as_slice()) {
            return Err(Status::failed_precondition(
                "the live guest fence no longer matches the launch evidence",
            ));
        }
        let bundle = BootBundle::decode_config_drive(&request.boot_bundle)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        if bundle.mode != GuestMode::Sandbox
            || bundle.sandbox_id != request.sandbox_id
            || bundle.generation != instance.generation
            || bundle.instance_id != instance.instance_id
            || bundle.uid != instance.identity.uid
            || bundle.gid != instance.identity.gid
        {
            return Err(Status::invalid_argument(
                "the boot bundle does not match the prepared instance",
            ));
        }
        let image = self
            .images
            .get(&instance.image_digest)
            .ok_or_else(|| Status::failed_precondition("the prepared image left the cache"))?;
        let instance_dir = self.instance_dir(&instance.instance_id);
        std::fs::create_dir_all(&instance_dir)
            .map_err(|error| internal("create instance directory", error))?;
        let config_drive = instance_dir.join("config.img");
        crate::state::write_atomic(&config_drive, &request.boot_bundle)
            .map_err(|error| internal("write config drive", error))?;
        let media = match self.backend.describe().workload_kind {
            WorkloadKind::VmDisks => {
                let guest = self
                    .config
                    .guest
                    .as_ref()
                    .ok_or_else(|| Status::failed_precondition("guest config is missing"))?;
                let runtime_disk = self
                    .runtime_disk
                    .as_ref()
                    .ok_or_else(|| Status::failed_precondition("runtime disk is missing"))?;
                WorkloadMedia::VmDisks {
                    kernel: guest.kernel.clone(),
                    runtime_disk: runtime_disk.path.clone(),
                    image_disk: image.disk.clone(),
                    data_disk: disk,
                    config_drive,
                    extra_boot_args: guest.extra_boot_args.clone(),
                }
            }
            WorkloadKind::OciBundle => {
                return Err(Status::unimplemented(
                    "OCI bundle media is not yet implemented",
                ));
            }
        };
        let launch = InstanceLaunch {
            instance_id: instance.instance_id.clone(),
            host: self.backend.host_identity(instance.host_id),
            instance_dir,
            media,
            link: Some(instance.link.clone()),
            vcpus: instance.resources.vcpus,
            memory_mib: instance.resources.memory_mib,
            cpu_millis: instance.resources.cpu_millis,
        };
        self.set_phase(
            &request.sandbox_id,
            &instance.instance_id,
            InstancePhaseRecord::Booting,
            "",
        )
        .await?;
        let manager = self.clone();
        let sandbox_id = request.sandbox_id.clone();
        tokio::spawn(async move {
            let _guard = guard;
            manager.start_journaled(&sandbox_id, launch).await
        })
        .await
        .map_err(|error| internal("boot task", error))?
    }

    async fn set_phase(
        &self,
        sandbox_id: &str,
        instance_id: &str,
        phase: InstancePhaseRecord,
        message: &str,
    ) -> Result<(), Status> {
        let mut state = self.state.lock().await;
        let record = state
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| Status::internal("sandbox record vanished"))?;
        let Some(recorded) = record
            .instance
            .as_mut()
            .filter(|inst| inst.instance_id == instance_id)
        else {
            return Err(Status::internal("instance record vanished"));
        };
        recorded.phase = phase;
        recorded.message = message.to_string();
        let record = record.clone();
        self.persist_sandbox(&record)?;
        self.publish_locked(&mut state);
        Ok(())
    }

    /// Start a journaled instance and record its process. Runs detached from
    /// the requesting RPC while holding the sandbox lock.
    async fn start_journaled(
        self: &Arc<Self>,
        sandbox_id: &str,
        launch: InstanceLaunch,
    ) -> Result<proto::InstanceObservation, Status> {
        let _permit = self
            .boots
            .acquire()
            .await
            .map_err(|_| Status::unavailable("boot limiter closed"))?;
        self.state.lock().await.active_boots += 1;
        let manager = self.clone();
        let instance_id = launch.instance_id.clone();
        let started = tokio::task::spawn_blocking(move || manager.backend.start(&launch))
            .await
            .map_err(|error| internal("start instance", error));
        #[cfg(test)]
        {
            let gate = self
                .after_spawn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(gate) = gate {
                let _ = gate.acquire().await;
            }
        }
        let mut state = self.state.lock().await;
        state.active_boots = state.active_boots.saturating_sub(1);
        let process = match started
            .and_then(|started| started.map_err(|error| internal("start instance", error)))
        {
            Ok(process) => process,
            Err(status) => {
                if let Some(record) = state.sandboxes.get_mut(sandbox_id)
                    && let Some(recorded) = record
                        .instance
                        .as_mut()
                        .filter(|inst| inst.instance_id == instance_id)
                {
                    recorded.phase = InstancePhaseRecord::Failed;
                    recorded.message = status.message().to_string();
                    let reservation_id = recorded.reservation_id.clone();
                    let _ = self.network.detach(&recorded.link);
                    let record = record.clone();
                    let _ = self.persist_sandbox(&record);
                    state.reservations.remove(&reservation_id);
                    let _ = self.inventory.remove_reservation(&reservation_id);
                }
                self.publish_locked(&mut state);
                return Err(status);
            }
        };
        let record = state
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| Status::internal("sandbox record vanished"))?;
        let Some(recorded) = record.instance.as_mut() else {
            return Err(Status::internal("instance record vanished"));
        };
        recorded.phase = InstancePhaseRecord::Running;
        recorded.pid = Some(process.pid);
        recorded.pid_start_ticks = Some(process.start_ticks);
        recorded.started_at_ms = Some(process.started_at_ms);
        let observed = observation(sandbox_id, recorded);
        let record = record.clone();
        if let Err(status) = self.persist_sandbox(&record) {
            self.backend.terminate(&process).await;
            return Err(status);
        }
        // Open the runtime's metrics pipe right away, so a fault in its
        // first moments is not lost between maintenance passes.
        self.drain_runtime_telemetry(std::iter::once(&record));
        self.publish_locked(&mut state);
        info!(
            sandbox_id,
            instance_id,
            pid = process.pid,
            "booted instance"
        );
        Ok(observed)
    }

    /// Stop the sandbox's instance (optionally only `generation`), keep its
    /// writable disk.
    pub async fn stop_instance(
        self: &Arc<Self>,
        sandbox_id: &str,
        generation: &str,
    ) -> Result<bool, Status> {
        if !is_valid_sandbox_id(sandbox_id) {
            return Err(Status::invalid_argument("malformed sandbox ID"));
        }
        let guard = self.sandbox_lock(sandbox_id).lock_owned().await;
        let manager = self.clone();
        let sandbox_id = sandbox_id.to_string();
        let generation = generation.to_string();
        tokio::spawn(async move {
            let _guard = guard;
            manager.stop_locked(&sandbox_id, &generation).await
        })
        .await
        .map_err(|error| internal("stop task", error))?
    }

    async fn stop_locked(&self, sandbox_id: &str, generation: &str) -> Result<bool, Status> {
        let instance = {
            let mut state = self.state.lock().await;
            let Some(record) = state.sandboxes.get_mut(sandbox_id) else {
                return Ok(false);
            };
            let Some(instance) = record.instance.as_mut() else {
                return Ok(false);
            };
            if !generation.is_empty() && instance.generation != generation {
                return Ok(false);
            }
            if !holds_resources(instance) {
                return Ok(false);
            }
            instance.phase = InstancePhaseRecord::Stopping;
            let snapshot = instance.clone();
            let record = record.clone();
            self.persist_sandbox(&record)?;
            self.publish_locked(&mut state);
            snapshot
        };
        let instance_dir = self.instance_dir(&instance.instance_id);
        let located = instance_process(&instance).filter(is_alive).map_or_else(
            || {
                self.backend.discover(
                    &instance.instance_id,
                    &instance_dir,
                    self.backend.host_identity(instance.host_id),
                )
            },
            Discovery::Found,
        );
        let ambiguous = matches!(located, Discovery::Ambiguous(_));
        let outcome = match located {
            Discovery::Found(process) => {
                self.backend
                    .shutdown(&instance.instance_id, &instance_dir, &process)
                    .await
            }
            Discovery::NotFound => StopOutcome::NotRunning,
            Discovery::Ambiguous(count) => StopOutcome::Forced(format!(
                "{count} processes match this instance's launch; none was signaled"
            )),
        };
        let message = match &outcome {
            StopOutcome::Flushed => "stopped after the guest flushed its disks".to_string(),
            StopOutcome::Forced(reason) => {
                format!("stopped forcibly ({reason}); unsynced guest writes may be lost")
            }
            StopOutcome::NotRunning => "stopped".to_string(),
        };
        let _ = self.network.detach(&instance.link);
        let _ = std::fs::remove_dir_all(&instance_dir);
        self.backend.cleanup(&instance.instance_id);
        let mut state = self.state.lock().await;
        if let Some(record) = state.sandboxes.get_mut(sandbox_id)
            && let Some(recorded) = record.instance.as_mut()
            && recorded.instance_id == instance.instance_id
        {
            recorded.phase = if ambiguous {
                InstancePhaseRecord::Failed
            } else {
                InstancePhaseRecord::Stopped
            };
            if ambiguous {
                recorded.fence_intact = false;
            }
            recorded.message.clone_from(&message);
            let record = record.clone();
            self.persist_sandbox(&record)?;
        }
        state.reservations.remove(&instance.reservation_id);
        let _ = self.inventory.remove_reservation(&instance.reservation_id);
        self.publish_locked(&mut state);
        info!(sandbox_id, instance_id = %instance.instance_id, outcome = %message, "stopped instance");
        Ok(true)
    }

    /// Stop the instance and remove everything the node holds for the sandbox.
    pub async fn delete_instance(self: &Arc<Self>, sandbox_id: &str) -> Result<bool, Status> {
        if !is_valid_sandbox_id(sandbox_id) {
            return Err(Status::invalid_argument("malformed sandbox ID"));
        }
        let guard = self.sandbox_lock(sandbox_id).lock_owned().await;
        let manager = self.clone();
        let sandbox_id = sandbox_id.to_string();
        tokio::spawn(async move {
            let _guard = guard;
            manager.delete_locked(&sandbox_id).await
        })
        .await
        .map_err(|error| internal("delete task", error))?
    }

    async fn delete_locked(&self, sandbox_id: &str) -> Result<bool, Status> {
        self.stop_locked(sandbox_id, "").await?;
        let mut state = self.state.lock().await;
        let Some(record) = state.sandboxes.remove(sandbox_id) else {
            let orphaned = state
                .reservations
                .values()
                .filter(|reservation| reservation.sandbox_id == sandbox_id)
                .map(|reservation| reservation.reservation_id.clone())
                .collect::<Vec<_>>();
            for reservation_id in &orphaned {
                state.reservations.remove(reservation_id);
                let _ = self.inventory.remove_reservation(reservation_id);
            }
            if !orphaned.is_empty() {
                self.publish_locked(&mut state);
            }
            return Ok(false);
        };
        if let Some(disk) = &record.writable_disk {
            let _ = std::fs::remove_file(disk);
        }
        let leftover = state
            .reservations
            .values()
            .filter(|reservation| reservation.sandbox_id == sandbox_id)
            .map(|reservation| reservation.reservation_id.clone())
            .collect::<Vec<_>>();
        for reservation_id in &leftover {
            state.reservations.remove(reservation_id);
            let _ = self.inventory.remove_reservation(reservation_id);
        }
        self.inventory
            .remove_sandbox(sandbox_id)
            .map_err(|error| internal("remove sandbox record", error))?;
        self.publish_locked(&mut state);
        info!(sandbox_id, "deleted sandbox resources");
        Ok(true)
    }
}

fn reservation_proto(record: &ReservationRecord) -> proto::Reservation {
    proto::Reservation {
        reservation_id: record.reservation_id.clone(),
        sandbox_id: record.sandbox_id.clone(),
        generation: record.generation.clone(),
        resources: Some(proto_resources(record.resources)),
        expires_at_ms: record.expires_at_ms,
        bound: record.bound,
        workspace: record.workspace.clone(),
    }
}

impl NodeState {
    fn clone_committed(&self, manager: &NodeManager) -> ResourceRecord {
        manager.committed(self)
    }
}

#[cfg(all(test, feature = "firecracker"))]
#[path = "node_tests.rs"]
mod tests;
