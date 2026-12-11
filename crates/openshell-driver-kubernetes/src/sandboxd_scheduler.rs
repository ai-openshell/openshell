// SPDX-License-Identifier: Apache-2.0

//! In-process construction of `openshell-sandboxd-scheduler` for the Kubernetes
//! compute driver when `scheduler = "sandboxd"`.

use std::sync::Arc;
use std::time::Duration;

use openshell_core::sandbox_placement::SandboxPlacementStore;
use openshell_sandboxd_proto::tls_reload::ReloadingTls;
use openshell_sandboxd_scheduler::driver::{NodeSchedulerDriver, NodeSchedulerService};
use openshell_sandboxd_scheduler::nodes::NodePool;
use openshell_supervisor_control::{HostAccount, SharedSupervision};
use tokio::sync::watch;

use crate::config::{KubernetesComputeConfig, KubernetesScheduler, SupervisorTopology};
use crate::driver::KubernetesDriverError;
use crate::sandboxd_discovery::spawn_endpoint_slice_watcher;
use crate::shared_supervisor::SharedSupervisor;

/// Build an in-process [`NodeSchedulerService`] configured from
/// `KubernetesComputeConfig` with `scheduler = "sandboxd"`.
///
/// Connects to Kubernetes to keep the shared supervisor token Secret current
/// and (when `node.service_name` is configured) watch `EndpointSlice`s for
/// `openshell-sandboxd` `DaemonSet` Pods.
pub async fn build_sandboxd_scheduler_service(
    config: KubernetesComputeConfig,
    shutdown_rx: watch::Receiver<bool>,
    supervision: SharedSupervision,
    placement_store: Arc<dyn SandboxPlacementStore>,
) -> Result<Arc<NodeSchedulerService>, KubernetesDriverError> {
    config
        .validate_configuration()
        .map_err(KubernetesDriverError::Precondition)?;
    if config.scheduler != KubernetesScheduler::Sandboxd {
        return Err(KubernetesDriverError::Precondition(
            "build_sandboxd_scheduler_service requires scheduler = \"sandboxd\"".into(),
        ));
    }
    let shared_cfg = config.shared_supervisor.clone().ok_or_else(|| {
        KubernetesDriverError::Precondition(
            "scheduler = \"sandboxd\" requires shared_supervisor".into(),
        )
    })?;
    let node_cfg = config.sandboxd.clone().ok_or_else(|| {
        KubernetesDriverError::Precondition(
            "scheduler = \"sandboxd\" requires [openshell.drivers.kubernetes.sandboxd]".into(),
        )
    })?;

    let base_config = match kube::Config::incluster() {
        Ok(c) => c,
        Err(_) => kube::Config::infer()
            .await
            .map_err(kube::Error::InferConfig)
            .map_err(KubernetesDriverError::from_kube)?,
    };

    let mut api_config = base_config.clone();
    api_config.connect_timeout = Some(Duration::from_secs(10));
    api_config.write_timeout = Some(Duration::from_secs(30));
    let client = kube::Client::try_from(api_config).map_err(KubernetesDriverError::from_kube)?;

    let mut watch_config = base_config;
    watch_config.connect_timeout = Some(Duration::from_secs(10));
    watch_config.read_timeout = None;
    watch_config.write_timeout = Some(Duration::from_secs(30));
    let watch_client =
        kube::Client::try_from(watch_config).map_err(KubernetesDriverError::from_kube)?;

    // Keep the shared supervisor Pod's token Secret current with gateway rotations.
    let shared = SharedSupervisor::new(shared_cfg, supervision.clone());
    let node_topology = config.supervisor_topology == Some(SupervisorTopology::Node);
    if let Some(service_account) = shared.config().service_account_name.clone() {
        shared
            .supervision()
            .controller()
            .require_host_identity(HostAccount {
                namespace: shared.config().service_namespace.clone(),
                service_account,
                identity_required: shared.config().require_identity_token || node_topology,
            });
    }
    if node_topology {
        shared.supervision().controller().bind_members_to_nodes();
    }
    shared.spawn_token_secret_writer(client, shutdown_rx.clone());

    let admission = openshell_core::resource_admission::DriverAdmissionConfig {
        allow_driver_config: config.allow_driver_config,
        resource_admission: config.resource_admission.clone(),
    };
    let scheduler_cfg = node_cfg.to_scheduler_config(
        config.default_image.clone(),
        admission,
        config.host_gateway_ip.parse().ok(),
    );

    let tls = ReloadingTls::from_files(
        &node_cfg.tls.certificate,
        &node_cfg.tls.private_key,
        &node_cfg.tls.ca,
        openshell_sandboxd_proto::transport::client_config,
    )
    .map_err(|error| {
        KubernetesDriverError::Precondition(format!("load node-control client TLS: {error}"))
    })?;
    let evidence = openshell_sandboxd_scheduler::default_evidence_registry();
    let pool = NodePool::new(
        tls,
        Arc::clone(&evidence),
        node_cfg.tls.server_name.clone(),
        node_cfg.rpc_timeouts.clone(),
    );

    for static_node in &node_cfg.static_nodes {
        pool.add(static_node.address).map_err(|error| {
            KubernetesDriverError::Message(format!(
                "add static node {}: {error}",
                static_node.address
            ))
        })?;
    }
    if let Some(service_name) = node_cfg.service_name.clone() {
        let namespace = node_cfg
            .service_namespace
            .clone()
            .unwrap_or_else(|| config.namespace.clone());
        spawn_endpoint_slice_watcher(
            watch_client,
            namespace,
            service_name,
            node_cfg.port,
            Arc::clone(&pool),
            shutdown_rx.clone(),
        );
    } else if let Some(dns) = node_cfg.dns.clone() {
        let pool_dns = Arc::clone(&pool);
        let shutdown_dns = shutdown_rx.clone();
        let port = node_cfg.port;
        tokio::spawn(async move { pool_dns.discover_dns(dns, port, shutdown_dns).await });
    }

    let driver = NodeSchedulerDriver::new(
        "kubernetes",
        "openshell/kubernetes-node",
        scheduler_cfg,
        placement_store,
        pool,
        evidence,
        supervision,
    );
    driver.spawn_background(shutdown_rx);

    Ok(Arc::new(NodeSchedulerService(driver)))
}
