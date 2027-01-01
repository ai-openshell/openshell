// SPDX-License-Identifier: Apache-2.0

//! Linux host node daemon (`openshell-sandboxd`) for `OpenShell` pluggable sandbox
//! runtimes.
//!
//! Runs on worker nodes (for example as a Kubernetes `DaemonSet` or standalone
//! Linux daemon). It is authoritative for local resources — capacity
//! reservations, sandbox runtime processes, the OCI image cache, private
//! writable storage, TAP devices, and the host network fence — and serves an
//! authenticated gRPC control API to the gateway scheduler. Runtime-specific
//! work goes through [`openshell_sandboxd_backend_interface::NodeBackend`].

pub mod config;
pub mod state;

#[cfg(target_os = "linux")]
pub mod backend_registry;
#[cfg(target_os = "linux")]
pub mod ext4;
#[cfg(target_os = "linux")]
pub mod fence_drops;
#[cfg(target_os = "linux")]
pub mod fence_events;
#[cfg(target_os = "linux")]
pub mod image;
#[cfg(target_os = "linux")]
pub mod logging;
#[cfg(target_os = "linux")]
pub mod network;
#[cfg(target_os = "linux")]
pub mod node;
#[cfg(all(target_os = "linux", feature = "firecracker"))]
pub mod qualify;
#[cfg(target_os = "linux")]
pub mod runtime;
#[cfg(target_os = "linux")]
pub mod selftest;
#[cfg(target_os = "linux")]
pub mod server;

/// Assemble and run `openshell-sandboxd` from `config` until the process exits.
#[cfg(target_os = "linux")]
pub async fn serve(mut config: config::NodeConfig) -> anyhow::Result<()> {
    use std::sync::Arc;

    use openshell_sandboxd_backend_interface::WorkloadKind;

    // Fails before any other host work unless the configured backend is
    // implemented and its binaries run on this host.
    let backend = backend_registry::select(&config)?;
    let description = backend.describe();
    tracing::info!(
        backend = %description.binding,
        version = %description.version,
        capabilities = ?description.capabilities,
        "selected runtime backend"
    );
    let images = image::ImageCache::open(
        config.state_dir.join("images"),
        config.images.insecure_registries.clone(),
        config.images.max_image_bytes,
        config.capacity.max_concurrent_image_preparations,
    )?;
    let config_mode_kernel = config.network.mode == config::NetworkMode::Kernel;
    let startup_selftest = config.network.startup_selftest;
    let pool_for_selftest =
        openshell_sandboxd_common::network::GuestPool::parse(&config.network.guest_pool)?;
    let endpoints_for_selftest = config.network.allowed_supervisor_endpoints.clone();
    let network: Arc<dyn network::GuestNetwork> = match config.network.mode {
        config::NetworkMode::Kernel => Arc::new(network::KernelNetwork::new(
            config.network.nft_table.clone(),
            config.network.masquerade,
            pool_for_selftest.cidr(),
        )),
        config::NetworkMode::Disabled => Arc::new(network::DisabledNetwork),
    };
    let network_for_selftest = network.clone();
    let (runtime_disk, kernel_digest) = if description.workload_kind == WorkloadKind::VmDisks {
        let guest = config
            .guest
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("VM backend requires a [guest] table"))?;
        let runtime_disk = runtime::ensure_runtime_disk(
            &config.state_dir.join("runtime"),
            &guest.init,
            &guest.sandbox,
        )?;
        let kernel = std::fs::read(&guest.kernel)?;
        let kernel_hex = hex::encode(openshell_crypto::sha256(&kernel)?);
        let kernel_digest = format!("sha256:{kernel_hex}");
        // The jailer hard-links the kernel into each chroot, so it must live
        // on the state directory's filesystem, not in the container image.
        let staged_kernel = config
            .state_dir
            .join("kernel")
            .join(format!("vmlinux-{}", &kernel_hex[..16]));
        if !staged_kernel.exists() {
            state::write_atomic(&staged_kernel, &kernel)?;
        }
        drop(kernel);
        guest.kernel = staged_kernel;
        (Some(runtime_disk), kernel_digest)
    } else {
        (None, String::new())
    };
    let tls = openshell_sandboxd_proto::tls_reload::ReloadingTls::from_files(
        &config.tls.certificate,
        &config.tls.private_key,
        &config.tls.client_ca,
        openshell_sandboxd_proto::transport::server_config,
    )?;
    let listen = config.listen;
    let client_name = config.tls.client_name.clone();
    let manager = node::NodeManager::start(node::NodeManagerParts {
        config,
        images,
        network,
        runtime_disk,
        kernel_digest,
        backend,
    })
    .await?;
    if config_mode_kernel && startup_selftest != config::StartupSelfTest::Off {
        let report = run_selftest(
            &network_for_selftest,
            &pool_for_selftest,
            &endpoints_for_selftest,
        )
        .await?;
        let gating = report.probes.iter().filter(|probe| {
            startup_selftest == config::StartupSelfTest::Full || probe.expected == "dropped"
        });
        let failures = gating
            .filter(|probe| !probe.passed)
            .map(|probe| probe.name.clone())
            .collect::<Vec<_>>();
        tracing::info!(report = %serde_json::to_string(&report)?, "guest fence self-test");
        anyhow::ensure!(
            failures.is_empty(),
            "the guest fence self-test failed ({}); refusing to serve",
            failures.join(", ")
        );
    }
    tokio::spawn(manager.clone().run_maintenance());
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, "openshell-sandboxd serving the authenticated control API");
    tonic::transport::Server::builder()
        .add_service(
            openshell_sandboxd_proto::node_service_server::NodeServiceServer::new(
                server::Service::new(manager),
            ),
        )
        .serve_with_incoming(openshell_sandboxd_proto::transport::incoming(
            listener,
            move || tls.current(),
            client_name,
        ))
        .await?;
    Ok(())
}

/// Run the behavioral fence self-test against the live table.
#[cfg(target_os = "linux")]
pub async fn run_selftest(
    network: &std::sync::Arc<dyn network::GuestNetwork>,
    pool: &openshell_sandboxd_common::network::GuestPool,
    endpoints: &[std::net::SocketAddr],
) -> anyhow::Result<selftest::SelfTestReport> {
    let supervisor = selftest::first_ipv4(endpoints)
        .ok_or_else(|| anyhow::anyhow!("no IPv4 supervisor endpoint to test"))?;
    let network = network.clone();
    let pool = *pool;
    tokio::task::spawn_blocking(move || selftest::run(network.as_ref(), &pool, supervisor)).await?
}
