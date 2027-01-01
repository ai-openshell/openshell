// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tmachine::config::Config;
use tmachine::{Selection, install, test};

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
    /// Print the environment's directory, from TMACHINE_RESOLVE_ENVIRONMENT.
    Setup(Selection),
    Install(InstallArgs),
    Test {
        #[command(flatten)]
        install: InstallArgs,
        testsuite: String,
    },
}

#[derive(clap::Args)]
struct InstallArgs {
    /// The environment's boot files. With added features, use the directory printed by setup.
    #[arg(long, value_name = "DIR")]
    environment_dir: Option<PathBuf>,
    #[command(flatten)]
    selection: Selection,
    installer: String,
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
    let (args, suite) = match cli.command {
        Command::Setup(selection) => {
            let resolved = selection.resolve(&config, None).await?;
            println!("{}", resolved.disk.path().display());
            return Ok(());
        }
        Command::Install(args) => (args, None),
        Command::Test { install, testsuite } => (install, Some(config.testsuite(&testsuite)?)),
    };
    let installer = config.installer(&args.installer)?;
    let resolved = args
        .selection
        .resolve(&config, args.environment_dir.as_deref())
        .await?;
    if let Some(suite) = suite {
        test(&resolved.disk, &resolved.environment, installer, suite).await?;
    } else {
        install(&resolved.disk, &resolved.environment, installer).await?;
    }

    Ok(())
}

#[test]
fn features_belong_to_the_subcommand_and_keep_their_order() {
    let args = [
        "--feature",
        "spire",
        "ubuntu-k3s",
        "--feature",
        "additional-ca",
    ];
    for (cmd, tail) in [
        ("setup", &[][..]),
        ("install", &["none"][..]),
        ("test", &["none", "boot"][..]),
    ] {
        let cli = Cli::try_parse_from(
            ["tmachine", cmd]
                .into_iter()
                .chain(args)
                .chain(tail.iter().copied()),
        )
        .unwrap();
        let selection = match cli.command {
            Command::Setup(s) => s,
            Command::Install(args) | Command::Test { install: args, .. } => args.selection,
        };
        assert_eq!(selection.environment, "ubuntu-k3s");
        assert_eq!(selection.features, ["spire", "additional-ca"]);
    }
    assert!(
        Cli::try_parse_from([
            "tmachine",
            "--feature",
            "spire",
            "setup",
            "ubuntu-k3s",
            "--feature",
            "additional-ca"
        ])
        .is_err()
    );
}
