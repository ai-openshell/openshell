// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tmachine::config::Config;
use tmachine::{ResolvedEnvironment, install, selection_key, test};

#[derive(Parser)]
#[command(name = "tmachine")]
struct Cli {
    #[arg(long, default_value = "config.yaml")]
    config: PathBuf,

    /// Append a feature to the environment (repeat in layer order).
    #[arg(long = "feature", global = true)]
    features: Vec<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the environment's directory, from TMACHINE_RESOLVE_ENVIRONMENT.
    Setup { environment: String },
    Install {
        /// The environment's boot files: `rootfs.qcow2`, `vmlinuz`, `initrd`,
        /// `root-args`, `layers.tar`, `identity` and optional `inputs.ext4`.
        /// With added features, this must be the directory printed by setup.
        #[arg(long, value_name = "DIR")]
        environment_dir: Option<PathBuf>,
        environment: String,
        installer: String,
    },
    Test {
        /// As for `install`.
        #[arg(long, value_name = "DIR")]
        environment_dir: Option<PathBuf>,
        environment: String,
        installer: String,
        testsuite: String,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // A SIGTERM from CI cancellation must not leave QEMU holding the SSH port.
    tmachine::until_signal(run(cli))
        .await
        .unwrap_or_else(|status| std::process::exit(status))
}

async fn run(cli: Cli) -> Result<()> {
    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::Setup { environment } => {
            let key = selection_key(&environment, &cli.features)?;
            let resolved = ResolvedEnvironment::resolve(&config, &key, None).await?;
            println!("{}", resolved.disk.path().display());
        }
        Command::Install {
            environment_dir,
            environment,
            installer,
        } => {
            let key = selection_key(&environment, &cli.features)?;
            let installer = config.installer(&installer)?;
            let resolved =
                ResolvedEnvironment::resolve(&config, &key, environment_dir.as_deref()).await?;
            install(&resolved.disk, &resolved.environment, installer).await?;
        }
        Command::Test {
            environment_dir,
            environment,
            installer,
            testsuite,
        } => {
            let key = selection_key(&environment, &cli.features)?;
            let installer = config.installer(&installer)?;
            let testsuite = config.testsuite(&testsuite)?;
            let resolved =
                ResolvedEnvironment::resolve(&config, &key, environment_dir.as_deref()).await?;
            test(&resolved.disk, &resolved.environment, installer, testsuite).await?;
        }
    }

    Ok(())
}
