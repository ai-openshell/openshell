// SPDX-License-Identifier: Apache-2.0

//! Watched pool of `openshell-sandboxd` daemons over mutually authenticated TLS.
//!
//! Each node has one persistent `WatchNode` stream that keeps the in-memory
//! capacity, runtime backend, and image cache index current. A node whose
//! stream fails or goes silent is unavailable for placement; that is not
//! evidence that its instances stopped.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use openshell_sandboxd_backend_interface::EvidenceRegistry;
use openshell_sandboxd_proto as proto;
use openshell_sandboxd_proto::node_service_client::NodeServiceClient;
use openshell_sandboxd_proto::tls_reload::ReloadingTls;
use tokio::sync::watch;
use tonic::transport::Channel;
use tracing::{info, warn};

use crate::config::RpcTimeouts;
use crate::scheduler::NodeView;

/// Client-side unary RPC wrapper with both local and server-visible deadlines.
#[derive(Clone)]
pub struct NodeClient {
    inner: NodeServiceClient<Channel>,
    timeouts: RpcTimeouts,
}

macro_rules! unary_methods {
    ($($method:ident($request:ident) -> $response:ident : $timeout:ident),* $(,)?) => {
        $(pub async fn $method(&mut self, message: proto::$request) -> Result<tonic::Response<proto::$response>, tonic::Status> {
            let duration = Duration::from_secs(self.timeouts.$timeout);
            let mut request = tonic::Request::new(message);
            request.set_timeout(duration);
            bounded(duration, self.inner.$method(request)).await
        })*
    };
}

impl NodeClient {
    unary_methods! {
        get_node(GetNodeRequest) -> NodeStatus: control_seconds,
        prepare_image(PrepareImageRequest) -> PrepareImageResponse: prepare_seconds,
        set_draining(SetDrainingRequest) -> SetDrainingResponse: control_seconds,
        reserve(ReserveRequest) -> ReserveResponse: control_seconds,
        release(ReleaseRequest) -> ReleaseResponse: control_seconds,
        prepare_instance(PrepareInstanceRequest) -> PrepareInstanceResponse: prepare_seconds,
        boot_instance(BootInstanceRequest) -> BootInstanceResponse: boot_seconds,
        stop_instance(StopInstanceRequest) -> StopInstanceResponse: control_seconds,
        delete_instance(DeleteInstanceRequest) -> DeleteInstanceResponse: control_seconds,
    }
}

async fn bounded<T>(
    duration: Duration,
    future: impl Future<Output = Result<T, tonic::Status>>,
) -> Result<T, tonic::Status> {
    tokio::time::timeout(duration, future).await.map_err(|_| {
        tonic::Status::deadline_exceeded(
            "node-control RPC timed out; mutation outcome may be unknown",
        )
    })?
}

fn reconnect_delay(base: Duration) -> Duration {
    let random = u64::try_from(uuid::Uuid::new_v4().as_u128() & u128::from(u64::MAX)).unwrap_or(0);
    let half = base / 2;
    let span = u64::try_from(half.as_nanos()).unwrap_or(1).max(1);
    half + Duration::from_nanos(random % span)
}

/// A watch stream silent this long marks the node unavailable for placement.
pub const STALE_AFTER: Duration = Duration::from_secs(15);
const RECONNECT_MIN: Duration = Duration::from_millis(250);
const RECONNECT_MAX: Duration = Duration::from_secs(2);
const DNS_INTERVAL: Duration = Duration::from_secs(10);

pub struct NodeHandle {
    pub address: SocketAddr,
    client: RwLock<NodeServiceClient<Channel>>,
    timeouts: RpcTimeouts,
    latest: RwLock<Option<(proto::NodeStatus, Instant)>>,
    retired: watch::Sender<bool>,
}

impl NodeHandle {
    #[must_use]
    pub fn client(&self) -> NodeClient {
        NodeClient {
            inner: self.raw_client(),
            timeouts: self.timeouts.clone(),
        }
    }

    fn raw_client(&self) -> NodeServiceClient<Channel> {
        self.client
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Latest status if it is fresh.
    #[must_use]
    pub fn status(&self) -> Option<proto::NodeStatus> {
        self.latest
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|(_, at)| at.elapsed() < STALE_AFTER)
            .map(|(status, _)| status.clone())
    }

    /// Latest status regardless of age (for observing instances on a
    /// partitioned node without treating them as stopped).
    #[must_use]
    pub fn last_status(&self) -> Option<proto::NodeStatus> {
        self.latest
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|(status, _)| status.clone())
    }

    #[must_use]
    pub fn name(&self) -> Option<String> {
        self.last_status().map(|status| status.node_name)
    }
}

pub struct NodePool {
    nodes: RwLock<HashMap<SocketAddr, Arc<NodeHandle>>>,
    tls: Arc<ReloadingTls<rustls::ClientConfig>>,
    evidence: Arc<EvidenceRegistry>,
    timeouts: RpcTimeouts,
    server_name: String,
    changes: watch::Sender<u64>,
}

impl NodePool {
    #[must_use]
    pub fn new(
        tls: Arc<ReloadingTls<rustls::ClientConfig>>,
        evidence: Arc<EvidenceRegistry>,
        server_name: String,
        timeouts: RpcTimeouts,
    ) -> Arc<Self> {
        Arc::new(Self {
            nodes: RwLock::new(HashMap::new()),
            tls,
            evidence,
            timeouts,
            server_name,
            changes: watch::Sender::new(0),
        })
    }

    #[must_use]
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn handles(&self) -> Vec<Arc<NodeHandle>> {
        self.nodes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// The node currently reporting `name`.
    #[must_use]
    pub fn by_name(&self, name: &str) -> Option<Arc<NodeHandle>> {
        self.handles()
            .into_iter()
            .find(|handle| handle.name().as_deref() == Some(name))
    }

    /// Fresh statuses of every connected node.
    #[must_use]
    pub fn statuses(&self) -> Vec<proto::NodeStatus> {
        self.handles()
            .iter()
            .filter_map(|handle| handle.status())
            .collect()
    }

    /// Statuses including stale ones, keyed by node name with freshness flag.
    #[must_use]
    pub fn last_statuses(&self) -> HashMap<String, (proto::NodeStatus, bool)> {
        self.handles()
            .iter()
            .filter_map(|handle| {
                let fresh = handle.status().is_some();
                handle
                    .last_status()
                    .map(|status| (status.node_name.clone(), (status, fresh)))
            })
            .collect()
    }

    /// Whether any node currently reports fresh status.
    #[must_use]
    pub fn any_connected(&self) -> bool {
        self.handles()
            .iter()
            .any(|handle| handle.status().is_some())
    }

    /// Placement view of every fresh node.
    #[must_use]
    pub fn views(&self) -> Vec<NodeView> {
        self.handles()
            .iter()
            .filter_map(|handle| {
                let status = handle.status()?;
                Some(view_of(&status, &self.evidence))
            })
            .collect()
    }

    /// Start watching `address` unless already known.
    pub fn add(self: &Arc<Self>, address: SocketAddr) -> anyhow::Result<()> {
        let mut nodes = self
            .nodes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if nodes.contains_key(&address) {
            return Ok(());
        }
        let channel = openshell_sandboxd_proto::transport::connect(
            address,
            self.tls.current(),
            &self.server_name,
        )?;
        let handle = Arc::new(NodeHandle {
            address,
            client: RwLock::new(NodeServiceClient::new(channel)),
            timeouts: self.timeouts.clone(),
            latest: RwLock::new(None),
            retired: watch::Sender::new(false),
        });
        nodes.insert(address, Arc::clone(&handle));
        drop(nodes);
        info!(%address, "watching openshell-sandboxd daemon");
        let pool = Arc::clone(self);
        tokio::spawn(async move { pool.watch(handle).await });
        Ok(())
    }

    /// Synchronize the pool's watched addresses to match `present`, adding any
    /// new endpoints and retiring any removed endpoints. Used by DNS and
    /// Kubernetes `EndpointSlice` discovery sources.
    pub fn sync_addresses(self: &Arc<Self>, present: &[SocketAddr]) {
        for address in present {
            if let Err(error) = self.add(*address) {
                warn!(%address, %error, "could not add openshell-sandboxd daemon");
            }
        }
        self.retire_missing(present);
    }

    fn retire_missing(&self, present: &[SocketAddr]) {
        let mut nodes = self
            .nodes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        nodes.retain(|address, handle| {
            let keep = present.contains(address);
            if !keep {
                info!(%address, "openshell-sandboxd daemon left discovery");
                handle.retired.send_replace(true);
            }
            keep
        });
    }

    async fn watch(&self, handle: Arc<NodeHandle>) {
        let mut retired = handle.retired.subscribe();
        let mut backoff = RECONNECT_MIN;
        let mut tls_changes = self.tls.changes();
        loop {
            if *retired.borrow() {
                return;
            }
            tls_changes.borrow_and_update();
            match openshell_sandboxd_proto::transport::connect(
                handle.address,
                self.tls.current(),
                &self.server_name,
            ) {
                Ok(channel) => {
                    *handle
                        .client
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        NodeServiceClient::new(channel);
                }
                Err(error) => {
                    warn!(%error, "could not rebuild node channel");
                    return;
                }
            }
            let mut client = handle.raw_client();
            let response = tokio::select! {
                response = bounded(STALE_AFTER, client.watch_node(proto::WatchNodeRequest {})) => response,
                _ = retired.changed() => return,
                _ = tls_changes.changed() => continue,
            };
            match response {
                Ok(response) => {
                    backoff = RECONNECT_MIN;
                    info!(address = %handle.address, "node watch stream connected");
                    let mut stream = response.into_inner();
                    loop {
                        let next = tokio::select! {
                            next = tokio::time::timeout(STALE_AFTER, stream.message()) => next,
                            _ = retired.changed() => return,
                            _ = tls_changes.changed() => break,
                        };
                        match next {
                            Ok(Ok(Some(status))) => {
                                *handle
                                    .latest
                                    .write()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some((status, Instant::now()));
                                self.changes.send_modify(|count| *count += 1);
                            }
                            Ok(Ok(None)) => break,
                            Ok(Err(error)) => {
                                warn!(address = %handle.address, %error, "node watch stream failed");
                                break;
                            }
                            Err(_) => {
                                warn!(address = %handle.address, "node watch stream went silent");
                                break;
                            }
                        }
                    }
                }
                Err(error) => {
                    warn!(address = %handle.address, %error, "could not watch openshell-sandboxd daemon");
                }
            }
            self.changes.send_modify(|count| *count += 1);
            tokio::select! {
                () = tokio::time::sleep(reconnect_delay(backoff)) => {}
                _ = retired.changed() => return,
                _ = tls_changes.changed() => {},
            }
            backoff = (backoff * 2).min(RECONNECT_MAX);
        }
    }

    /// Keep the pool in sync with a headless Service's DNS A/AAAA records.
    pub async fn discover_dns(
        self: Arc<Self>,
        name: String,
        port: u16,
        mut shutdown: watch::Receiver<bool>,
    ) {
        loop {
            match tokio::net::lookup_host((name.as_str(), port)).await {
                Ok(addresses) => {
                    let addresses = addresses.collect::<Vec<_>>();
                    self.sync_addresses(&addresses);
                }
                Err(error) => warn!(%name, %error, "node daemon DNS discovery failed"),
            }
            tokio::select! {
                () = tokio::time::sleep(DNS_INTERVAL) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
            }
        }
    }
}

#[must_use]
pub fn view_of(status: &proto::NodeStatus, evidence: &EvidenceRegistry) -> NodeView {
    let allocatable = status.allocatable.unwrap_or_default();
    let committed = status.committed.unwrap_or_default();
    let mut workspace_counts: HashMap<String, u32> = HashMap::new();
    for reservation in &status.reservations {
        *workspace_counts
            .entry(reservation.workspace.clone())
            .or_default() += 1;
    }
    let backend_supported = status
        .backend
        .as_ref()
        .is_some_and(|backend| evidence.supports(&backend.name, &backend.fence_evidence_schema));
    NodeView {
        name: status.node_name.clone(),
        connected: true,
        draining: status.draining,
        backend_supported,
        max_instances: status.max_instances,
        instance_count: status.instance_count,
        free_vcpus: i64::from(allocatable.vcpus) - i64::from(committed.vcpus),
        free_cpu_millis: i64::from(allocatable.cpu_millis) - i64::from(committed.cpu_millis),
        free_memory_mib: i64::try_from(allocatable.memory_mib).unwrap_or(i64::MAX)
            - i64::try_from(committed.memory_mib).unwrap_or(i64::MAX),
        free_disk_mib: i64::try_from(allocatable.disk_mib).unwrap_or(i64::MAX)
            - i64::try_from(committed.disk_mib).unwrap_or(i64::MAX),
        cached_images: status.cached_images.clone(),
        image_references: status.image_references.clone(),
        workspace_counts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_rpc_is_bounded_and_reports_uncertain_outcome() {
        let status = bounded::<()>(Duration::from_millis(10), std::future::pending())
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::DeadlineExceeded);
        assert!(status.message().contains("outcome may be unknown"));
        assert_eq!(
            bounded(Duration::from_secs(1), async { Ok(42) })
                .await
                .unwrap(),
            42
        );
        let status = bounded::<()>(Duration::from_secs(1), async {
            Err(tonic::Status::resource_exhausted("full"))
        })
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    }

    #[test]
    fn reconnect_jitter_is_bounded_and_varies() {
        let samples: Vec<_> = (0..32).map(|_| reconnect_delay(RECONNECT_MAX)).collect();
        assert!(
            samples
                .iter()
                .all(|delay| *delay >= RECONNECT_MAX / 2 && *delay < RECONNECT_MAX)
        );
        assert!(samples.windows(2).any(|pair| pair[0] != pair[1]));
    }
}
