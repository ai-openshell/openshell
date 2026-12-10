// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tmachine::config::{Config, Environment, Installer};
use tmachine::{DEFAULT_DISK_SIZE, assemble_ext4, install, setup, test};

#[derive(Parser)]
#[command(name = "tmachine")]
struct Cli {
    #[arg(long, default_value = "config.yaml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Setup {
        environment: String,
    },
    Install {
        environment: String,
        installer: String,
    },
    Test {
        environment: String,
        installer: String,
        testsuite: String,
    },
    /// Stream ordered `.tar`/`.tar.zst` layers into a sparse ext4 image (used
    /// by the Nix build of each environment's setup disk).
    #[command(hide = true)]
    Assemble {
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = DEFAULT_DISK_SIZE)]
        size: String,
        #[arg(long, default_value = "tmachine-root")]
        label: String,
        #[arg(required = true)]
        layers: Vec<PathBuf>,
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
    if let Command::Assemble {
        output,
        size,
        label,
        layers,
    } = &cli.command
    {
        let summary = assemble_ext4(layers, output, size, label)?;
        eprintln!(
            "assembled {} entries and {} xattrs into {}",
            summary.entries,
            summary.xattrs_applied,
            output.display()
        );
        return Ok(());
    }

    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::Setup { environment } => {
            let disk = setup(&find_environment(&config, &environment)?).await?;
            println!("{}", disk.path().display());
        }
        Command::Install {
            environment,
            installer,
        } => {
            let environment = find_environment(&config, &environment)?;
            let installer = find_installer(&config, &installer)?;
            install(&environment, &installer).await?;
        }
        Command::Test {
            environment,
            installer,
            testsuite,
        } => {
            let environment = find_environment(&config, &environment)?;
            let installer = find_installer(&config, &installer)?;
            let testsuite = config
                .testsuites
                .iter()
                .find(|candidate| candidate.name == testsuite)
                .with_context(|| format!("testsuite {testsuite:?} is not defined"))?;
            test(&environment, &installer, testsuite).await?;
        }
        Command::Assemble { .. } => unreachable!("handled above"),
    }

    Ok(())
}

fn find_installer(config: &Config, name: &str) -> Result<Installer> {
    config
        .installers
        .iter()
        .find(|installer| installer.name == name)
        .with_context(|| format!("installer {name:?} is not defined"))
        .cloned()
}

fn find_environment(config: &Config, name: &str) -> Result<Environment> {
    config
        .environments
        .iter()
        .find(|environment| environment.name == name)
        .with_context(|| format!("environment {name:?} is not defined"))
        .cloned()
}
