// SPDX-License-Identifier: Apache-2.0

#[cfg(target_os = "linux")]
mod linux_main {
    use std::path::PathBuf;
    use std::time::Duration;

    use clap::{Parser, Subcommand};

    #[derive(Parser)]
    #[command(
        name = "openshell-sandboxd",
        about = "OpenShell Linux host node daemon for pluggable sandbox runtimes"
    )]
    struct Cli {
        #[command(subcommand)]
        command: Commands,
    }

    #[derive(Subcommand)]
    enum Commands {
        /// Serve the authenticated node control API.
        Serve {
            #[arg(long, env = "OPENSHELL_SANDBOXD_CONFIG")]
            config: PathBuf,
        },
        /// Validate a configuration file and exit.
        CheckConfig {
            #[arg(long, env = "OPENSHELL_SANDBOXD_CONFIG")]
            config: PathBuf,
        },
        /// Run the behavioral guest-fence self-test against the live fence of a
        /// running `openshell-sandboxd` (impersonates a guest on a reserved TAP).
        FenceSelftest {
            #[arg(long, env = "OPENSHELL_SANDBOXD_CONFIG")]
            config: PathBuf,
        },
        /// Boot one capability-probe VM and print the guest's qualification report.
        #[cfg(feature = "firecracker")]
        Qualify {
            #[arg(long)]
            firecracker: PathBuf,
            #[arg(long)]
            kernel: PathBuf,
            #[arg(long)]
            init: PathBuf,
            #[arg(long)]
            sandbox: PathBuf,
            #[arg(long)]
            state_dir: PathBuf,
            #[arg(long)]
            image: String,
            #[arg(long, default_value = "")]
            user: String,
            #[arg(long, default_value_t = 1)]
            vcpus: u32,
            #[arg(long, default_value_t = 512)]
            memory_mib: u64,
            #[arg(long, default_value_t = 120)]
            timeout_seconds: u64,
            /// Print the full guest console.
            #[arg(long)]
            console: bool,
        },
    }

    pub fn run() -> anyhow::Result<()> {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .with_writer(std::io::stderr)
            .init();
        openshell_crypto::tls::ensure_default_provider();
        let cli = Cli::parse();
        let runtime = tokio::runtime::Runtime::new()?;
        match cli.command {
            Commands::CheckConfig { config } => {
                let config = openshell_sandboxd::config::NodeConfig::load(&config)?;
                println!(
                    "openshell-sandboxd configuration is valid (runtime backend: {})",
                    config.backend
                );
                Ok(())
            }
            Commands::FenceSelftest { config } => {
                let config = openshell_sandboxd::config::NodeConfig::load(&config)?;
                let pool = openshell_sandboxd_common::network::GuestPool::parse(
                    &config.network.guest_pool,
                )?;
                let network: std::sync::Arc<dyn openshell_sandboxd::network::GuestNetwork> =
                    std::sync::Arc::new(openshell_sandboxd::network::KernelNetwork::new(
                        config.network.nft_table.clone(),
                        config.network.masquerade,
                        pool.cidr(),
                    ));
                let report = runtime.block_on(openshell_sandboxd::run_selftest(
                    &network,
                    &pool,
                    &config.network.allowed_supervisor_endpoints,
                ))?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                anyhow::ensure!(report.passed, "the guest fence self-test failed");
                Ok(())
            }
            Commands::Serve { config } => {
                let config = openshell_sandboxd::config::NodeConfig::load(&config)?;
                runtime.block_on(openshell_sandboxd::serve(config))
            }
            #[cfg(feature = "firecracker")]
            Commands::Qualify {
                firecracker,
                kernel,
                init,
                sandbox,
                state_dir,
                image,
                user,
                vcpus,
                memory_mib,
                timeout_seconds,
                console,
            } => runtime.block_on(async {
                let report = openshell_sandboxd::qualify::qualify(
                    openshell_sandboxd::qualify::QualifyRequest {
                        firecracker,
                        kernel,
                        init,
                        sandbox,
                        state_dir,
                        image,
                        user,
                        vcpus,
                        memory_mib,
                        timeout: Duration::from_secs(timeout_seconds),
                    },
                )
                .await?;
                if console {
                    eprintln!("{}", report.console);
                }
                let boot_to_exit_ms =
                    u64::try_from(report.boot_to_exit.as_millis()).unwrap_or(u64::MAX);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "image_digest": report.image_digest,
                        "runtime_digest": report.runtime_digest,
                        "uid": report.uid,
                        "gid": report.gid,
                        "boot_to_exit_ms": boot_to_exit_ms,
                        "qualification": report.report,
                    }))?
                );
                anyhow::ensure!(
                    report
                        .report
                        .as_ref()
                        .and_then(|report| report.get("qualified"))
                        .and_then(serde_json::Value::as_bool)
                        == Some(true),
                    "the guest did not report a successful qualification"
                );
                Ok(())
            }),
        }
    }
}

fn main() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux_main::run()
    }
    #[cfg(not(target_os = "linux"))]
    {
        anyhow::bail!("openshell-sandboxd is only supported on Linux hosts")
    }
}
