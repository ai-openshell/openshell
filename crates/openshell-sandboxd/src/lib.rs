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
pub mod health;
pub mod state;

#[cfg(target_os = "linux")]
pub mod backend_registry;
#[cfg(target_os = "linux")]
pub mod ext4;
#[cfg(target_os = "linux")]
pub mod image;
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
pub async fn serve(config: config::NodeConfig) -> anyhow::Result<()> {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::serve::ListenerExt as _;

    config.validate()?;
    let health = Arc::new(health::Health::default());
    // Install signal handlers before starting initialization/recovery.
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let listener = match config.health_listen {
        Some(address) => Some(tokio::net::TcpListener::bind(address).await?),
        None => None,
    };
    let http = async {
        if let Some(listener) = listener {
            tracing::info!(address = %listener.local_addr()?, "sandboxd health and metrics listener ready");
            let listener = listener.tap_io(|stream| {
                openshell_core::net::set_tcp_nodelay_best_effort(stream);
            });
            axum::serve(listener, health::router(health.clone())).await
        } else {
            std::future::pending::<std::io::Result<()>>().await
        }
    };
    let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
    // Initialization includes synchronous host work. Run it on another runtime
    // worker so the HTTP listener remains responsive during recovery. JoinSet
    // aborts the control task if the HTTP listener fails or this future is dropped.
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(serve_control(config, health.clone(), shutdown_rx));
    let control = async {
        tasks
            .join_next()
            .await
            .ok_or_else(|| anyhow::anyhow!("node control task missing"))?
            .map_err(anyhow::Error::from)?
    };
    tokio::pin!(control);
    let run = async {
        tokio::select! {
            result = &mut control => result,
            signal = async {
                tokio::select! {
                    result = tokio::signal::ctrl_c() => result,
                    _ = terminate.recv() => Ok(()),
                }
            } => {
                health.stop();
                signal?;
                shutdown.send_replace(true);
                // Bound shutdown within the chart's 30-second termination grace.
                tokio::time::timeout(Duration::from_secs(25), &mut control)
                    .await
                    .map_err(|_| anyhow::anyhow!("node control graceful shutdown timed out"))?
            }
        }
    };
    let result = tokio::select! {
        result = run => result,
        result = http => Err(anyhow::anyhow!("health and metrics listener stopped: {result:?}")),
    };
    health.stop();
    result
}

#[cfg(target_os = "linux")]
async fn serve_control(
    mut config: config::NodeConfig,
    health: std::sync::Arc<health::Health>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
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
    health.attach(manager.health_status());
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, "openshell-sandboxd serving the authenticated control API");
    let maintenance = manager.clone().run_maintenance();
    let control = tonic::transport::Server::builder()
        .add_service(
            openshell_sandboxd_proto::node_service_server::NodeServiceServer::new(
                server::Service::new(manager.clone()),
            ),
        )
        .serve_with_incoming_shutdown(
            openshell_sandboxd_proto::transport::incoming(
                listener,
                move || tls.current(),
                client_name,
            ),
            async move {
                while !*shutdown.borrow_and_update() {
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
            },
        );
    tokio::pin!(control);
    // A bound socket alone is insufficient: initialize the gRPC serving future
    // before publishing serving=true. Readiness also requires fresh observations.
    let control = std::future::poll_fn(|cx| {
        use std::future::Future as _;
        let result = control.as_mut().poll(cx);
        health.set_serving(result.is_pending());
        result
    });
    tokio::select! {
        result = control => result?,
        () = maintenance => anyhow::bail!("node maintenance stopped"),
    }
    health.set_serving(false);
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
