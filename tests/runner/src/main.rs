// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `openshell-test-runner`: build a test family for tmachine guests, and run
//! it in one tmachine environment.
//!
//! Run it through `nix run .#openshell-test-runner -- <command>`, which
//! provides the guest cross-compilation toolchain, QEMU, Ansible, and the
//! tmachine configuration.

use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};

use crate::execute::{Run, Status};

mod bundle;
mod disruption;
mod execute;
mod matrix;
mod test_env;

#[derive(Parser)]
#[command(name = "openshell-test-runner")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build a test family's bundle for the guest into a directory, for
    /// `run --bundle`.
    Build(BuildArgs),
    /// Boot a tmachine environment with OpenShell installed, run a test
    /// family in it, and check the results.
    Run(Box<RunArgs>),
    /// Print the rows of a matrix file as the jobs of a GitHub Actions
    /// matrix.
    Matrix(MatrixArgs),
}

/// The tests to build or run.
#[derive(Args)]
struct Selection {
    /// The test family: the path of a workspace under `tests/suites/`, e.g.
    /// `conformance` or `drivers/podman`.
    #[arg(long)]
    family: String,
    /// Only these packages of the family [default: every package].
    #[arg(long = "package", short = 'p', value_name = "PACKAGE")]
    packages: Vec<String>,
}

#[derive(Args)]
struct BuildArgs {
    #[command(flatten)]
    selection: Selection,
    /// The directory to write the bundle to. It must be empty or missing.
    #[arg(long, value_name = "DIR")]
    out: PathBuf,
}

#[derive(Args)]
struct RunArgs {
    /// The tmachine environment to boot, e.g. `ubuntu-docker-rootful`.
    #[arg(long)]
    environment: String,
    /// The tmachine installer that installs OpenShell, e.g. `deb`.
    #[arg(long)]
    installer: String,
    /// Run the row of this matrix file, such as `tests/suites/ci-matrix.yaml`,
    /// that names `--suite`, `--environment` and `--installer`. The file sets
    /// the family, package, disruption, test threads and test timeout.
    #[arg(long, value_name = "FILE", requires = "suite")]
    matrix: Option<PathBuf>,
    /// The row's suite, a name under `suites` in the `--matrix` file.
    #[arg(long, requires = "matrix")]
    suite: Option<String>,
    /// The test family: the path of a workspace under `tests/suites/`, e.g.
    /// `conformance` or `drivers/podman`.
    #[arg(long, required_unless_present = "matrix", conflicts_with = "matrix")]
    family: Option<String>,
    /// Only these packages of the family [default: every package].
    #[arg(
        long = "package",
        short = 'p',
        value_name = "PACKAGE",
        conflicts_with = "matrix"
    )]
    packages: Vec<String>,
    /// Narrow the tests that run; repeat to run the tests that match any
    /// filter. Without `--program` a filter is a nextest filterset, e.g.
    /// `test(/^smoke::/)`. With it, a filter is a part of a test's name, e.g.
    /// `smoke::`, as the program takes them.
    #[arg(long, value_name = "FILTER")]
    filter: Vec<String>,
    /// Run the family's bundle that `build` wrote to this directory instead
    /// of building it. `--package` then selects the tests to run from it.
    #[arg(long, value_name = "DIR", conflicts_with = "program")]
    bundle: Option<PathBuf>,
    /// Run this prebuilt testkit program, such as `openshell-conformance`,
    /// instead of building the family's tests. It must be a static binary for
    /// the guest's architecture (a `*-unknown-linux-musl` build).
    #[arg(long, value_name = "PATH", conflicts_with = "packages")]
    program: Option<PathBuf>,
    /// Maximum number of tests nextest runs at once [default: 1].
    #[arg(long, value_name = "N", conflicts_with = "matrix")]
    test_threads: Option<NonZeroUsize>,
    /// Terminate each test after this many seconds instead of two minutes. It
    /// applies to every test in the run, so put slow tests in rows of their
    /// own. It must be shorter than the whole run's limit.
    #[arg(
        long,
        value_name = "SECS",
        conflicts_with_all = ["program", "matrix"],
        value_parser = clap::value_parser!(u64).range(1..execute::RUN_TIMEOUT.as_secs())
    )]
    test_timeout: Option<u64>,
    /// The gateway name the installer registers with the CLI. The packaged
    /// installers register `openshell`.
    #[arg(long, default_value = "openshell")]
    gateway: String,
    /// For a continuity family: run each scenario's `seed` test, apply this
    /// disruption to the environment, and then run each `verify` test, e.g.
    /// `gateway-restart`.
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with_all = ["filter", "program", "matrix"]
    )]
    disruption: Option<String>,
    /// Keep the VM running after the tests until Enter is pressed.
    #[arg(long)]
    keep: bool,
    /// Where to write `junit.xml`, `nextest.log` and, after a failure, the
    /// guest's diagnostics.
    #[arg(long, default_value = "artifacts/test-results")]
    results: PathBuf,
}

#[derive(Args)]
struct MatrixArgs {
    /// The matrix file, such as `tests/suites/ci-matrix.yaml`.
    #[arg(long, value_name = "FILE")]
    file: PathBuf,
    /// The output format. `github` is the JSON a job's `strategy.matrix` reads.
    #[arg(long, value_enum)]
    format: Format,
    /// The Rust target the suites' bundles are built for, which names them.
    #[arg(long, value_name = "TRIPLE")]
    target: String,
    /// Only the suites whose path is this workspace or under it, e.g.
    /// `drivers` for `drivers/docker` and `drivers/podman`.
    #[arg(long)]
    family: Option<String>,
    /// Include the rows whose installer runs an external compute driver.
    #[arg(long)]
    external_drivers: bool,
    /// Include the rows whose installer upgrades from a released package.
    #[arg(long)]
    upgrade_source: bool,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Format {
    Github,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    // A SIGTERM from CI cancellation must not leave QEMU holding the SSH port.
    let result = match cli.command {
        Command::Build(args) => tmachine::until_signal(build(args)).await,
        Command::Run(args) => tmachine::until_signal(run(*args)).await,
        Command::Matrix(args) => Ok(print_matrix(&args)),
    };
    match result {
        // Exit at once: a blocking build or stdin read would otherwise hold
        // up the runtime's shutdown.
        Err(status) => std::process::exit(status),
        Ok(Ok(code)) => code,
        Ok(Err(error)) => {
            eprintln!("error: {error:#}");
            annotate("E2E suites: runner error", &format!("{error:#}"));
            ExitCode::from(execute::ERROR_EXIT)
        }
    }
}

async fn build(args: BuildArgs) -> Result<ExitCode> {
    let root = repo_root()?;
    let Selection { family, packages } = args.selection;
    let out = args.out;
    // The build blocks, so it runs off the runtime thread to keep the signal
    // handlers responsive.
    tokio::task::spawn_blocking(move || {
        bundle::build(&root, &family, &packages, &out)?;
        eprintln!("==> wrote the {family} bundle to {}", out.display());
        anyhow::Ok(())
    })
    .await
    .context("build task panicked")??;
    Ok(ExitCode::SUCCESS)
}

fn print_matrix(args: &MatrixArgs) -> Result<ExitCode> {
    let matrix = matrix::Matrix::load(&args.file)?;
    let select = matrix::Select {
        family: args.family.as_deref(),
        external_drivers: args.external_drivers,
        upgrade_source: args.upgrade_source,
    };
    let jobs = matrix.jobs(&select, &args.target)?;
    match args.format {
        Format::Github => println!("{}", matrix::github(&jobs)?),
    }
    Ok(ExitCode::SUCCESS)
}

/// What `run` runs: from its flags, or from a row of a matrix file.
struct Selected {
    family: String,
    packages: Vec<String>,
    disruption: Option<String>,
    test_threads: Option<NonZeroUsize>,
    test_timeout: Option<u64>,
}

impl Selected {
    fn new(args: &RunArgs) -> Result<Self> {
        let (Some(file), Some(suite)) = (&args.matrix, &args.suite) else {
            return Ok(Self {
                family: args.family.clone().context("--family is required")?,
                packages: args.packages.clone(),
                disruption: args.disruption.clone(),
                test_threads: args.test_threads,
                test_timeout: args.test_timeout,
            });
        };
        let matrix = matrix::Matrix::load(file)?;
        let row = matrix.find(suite, &args.environment, &args.installer)?;
        // A prebuilt program is the whole suite, built without a package or a
        // per-test timeout, so the row's are left out.
        let program = args.program.is_some();
        ensure!(
            row.disruption.is_none() || (args.filter.is_empty() && !program),
            "suite {suite} applies a disruption, which runs every scenario: drop --filter and --program"
        );
        Ok(Self {
            family: row.path.clone(),
            packages: if program {
                Vec::new()
            } else {
                row.package.iter().cloned().collect()
            },
            disruption: row.disruption.clone(),
            test_threads: row.test_threads,
            test_timeout: row.test_timeout_secs.filter(|_| !program),
        })
    }
}

async fn run(args: RunArgs) -> Result<ExitCode> {
    let root = repo_root()?;
    let Selected {
        family,
        packages,
        disruption,
        test_threads,
        test_timeout,
    } = Selected::new(&args)?;
    let (family, packages) = (&family, &packages);
    family_workspace(&root, family)?;
    // Absolute, because `load_tmachine` changes the working directory.
    let results = std::path::absolute(&args.results)
        .with_context(|| format!("resolve {}", args.results.display()))?;

    let disruption = disruption.as_deref().map(disruption::find).transpose()?;
    let mut filters = args.filter.clone();
    let bundle = if let Some(program) = &args.program {
        eprintln!("==> using the prebuilt {}", program.display());
        bundle::program(program)?
    } else if let Some(dir) = &args.bundle {
        eprintln!("==> using the prebuilt bundle {}", dir.display());
        // A prebuilt bundle may hold more packages than were asked for.
        filters = bundle::narrow(packages, &filters);
        bundle::prebuilt(dir, family, packages)?
    } else {
        // The builds block, so they run off the runtime thread to keep the
        // signal handlers responsive.
        tokio::task::spawn_blocking({
            let (root, family, packages) = (root.clone(), family.clone(), packages.clone());
            move || bundle::build_temp(&root, &family, &packages)
        })
        .await
        .context("build task panicked")??
    };

    let tmachine = load_tmachine(&root)?;
    let status = execute::run(
        &tmachine,
        &Run {
            environment: &args.environment,
            installer: &args.installer,
            gateway: &args.gateway,
            bundle: &bundle,
            filters: &filters,
            test_threads,
            test_timeout: test_timeout.and_then(NonZeroU64::new),
            results: &results,
            keep: args.keep,
            disruption,
        },
    )
    .await;

    let label = format!("{} / {} / {family}", args.environment, args.installer);
    eprintln!("\n{label}: {status}");
    eprintln!("Results: {}", results.display());
    match &status {
        Status::Passed => {}
        Status::Failed => annotate("E2E suites: test failure", &format!("{label}: {status}")),
        Status::Error(_) => annotate("E2E suites: runner error", &format!("{label}: {status}")),
    }
    Ok(status.exit_code())
}

/// The workspace directory of `family`, a relative path under
/// `tests/suites/` such as `drivers/podman`. Each part of the path must be a
/// plain name, so it can't be absolute or leave `tests/suites/`.
fn family_workspace(root: &Path, family: &str) -> Result<PathBuf> {
    check_family(family)?;
    Ok(root.join("tests/suites").join(family))
}

/// Check that `family` is a relative path of plain names, so it can't be
/// absolute or leave `tests/suites/`.
fn check_family(family: &str) -> Result<()> {
    let plain = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    ensure!(
        family.split('/').all(plain),
        "--family must be the path of a workspace under tests/suites/, such as conformance or drivers/podman, got {family:?}"
    );
    Ok(())
}

/// On GitHub Actions, show `message` as an error on the run's summary page.
fn annotate(title: &str, message: &str) {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        return;
    }
    let message = message
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A");
    println!("::error title={title}::{message}");
}

/// Load the tmachine configuration and enter `tests/tmachine/`, which its
/// playbook and input paths are relative to.
fn load_tmachine(root: &Path) -> Result<tmachine::config::Config> {
    let path = std::env::var_os("TMACHINE_CONFIG").context(
        "TMACHINE_CONFIG is not set; run through `nix run .#openshell-test-runner`, which provides it",
    )?;
    let config = tmachine::config::Config::load(Path::new(&path))?;
    let tmachine_dir = root.join("tests/tmachine");
    std::env::set_current_dir(&tmachine_dir)
        .with_context(|| format!("enter {}", tmachine_dir.display()))?;
    Ok(config)
}

fn repo_root() -> Result<PathBuf> {
    let output = std::process::Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("run git rev-parse")?;
    ensure!(
        output.status.success(),
        "not inside the OpenShell repository"
    );
    Ok(PathBuf::from(String::from_utf8(output.stdout)?.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threads_accepts_a_positive_count_for_programs_and_bundles() {
        let args = [
            "runner",
            "run",
            "--environment",
            "ubuntu-k3s",
            "--installer",
            "k3s",
            "--family",
            "conformance",
            "--test-threads",
        ];
        assert!(Cli::try_parse_from(args.into_iter().chain(["0", "--program", "p"])).is_err());
        for source in ["--program", "--bundle"] {
            let cli = Cli::try_parse_from(args.into_iter().chain(["4", source, "p"])).unwrap();
            let Command::Run(run) = cli.command else {
                panic!("not run")
            };
            assert_eq!(run.test_threads.map(NonZeroUsize::get), Some(4));
        }
    }

    #[test]
    fn test_timeout_is_seconds_below_the_run_limit_for_nextest_bundles() {
        let args = [
            "runner",
            "run",
            "--environment",
            "ubuntu-k3s",
            "--installer",
            "k3s-ha",
            "--family",
            "drivers/kubernetes",
            "--test-timeout",
        ];
        let parse = |extra: &[&str]| Cli::try_parse_from(args.iter().chain(extra));
        let Command::Run(run) = parse(&["1200", "--bundle", "b"]).unwrap().command else {
            panic!("not run")
        };
        assert_eq!(run.test_timeout, Some(1200));
        assert!(parse(&["2699"]).is_ok());
        for bad in ["0", "2700", "1.5", "20m"] {
            assert!(parse(&[bad]).is_err(), "{bad}");
        }
        assert!(parse(&["1200", "--program", "p"]).is_err());
    }

    fn run_args(extra: &[&str]) -> Result<RunArgs, clap::Error> {
        let args = ["runner", "run", "--environment", "e", "--installer", "deb"];
        let Command::Run(run) = Cli::try_parse_from(args.iter().chain(extra))?.command else {
            panic!("not run")
        };
        Ok(*run)
    }

    #[test]
    fn matrix_row_replaces_the_family_flags() {
        assert!(run_args(&[]).is_err());
        assert!(run_args(&["--matrix", "m.yaml"]).is_err());
        assert!(run_args(&["--suite", "s"]).is_err());
        assert!(run_args(&["--matrix", "m.yaml", "--suite", "s"]).is_ok());
        for owned in [
            &["--family", "features"][..],
            &["--package", "cdi"],
            &["--test-threads", "2"],
            &["--test-timeout", "60"],
            &["--disruption", "upgrade"],
        ] {
            let args = [&["--matrix", "m.yaml", "--suite", "s"][..], owned].concat();
            assert!(run_args(&args).is_err(), "{owned:?}");
        }
    }

    #[test]
    fn matrix_row_sets_what_the_run_selects() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("m.yaml");
        std::fs::write(
            &file,
            "installers: { deb: {} }
suites:
  conformance: { path: conformance, package: conformance, test_threads: 4, test_timeout_secs: 600 }
  continuity/gateway-restart: { path: continuity, disruption: gateway-restart }
rows:
  - { suite: conformance, environment: e, installer: deb }
  - { suite: continuity/gateway-restart, environment: e, installer: deb }
",
        )
        .unwrap();
        let file = file.to_str().unwrap();
        let select = |extra: &[&str]| {
            let args = [&["--matrix", file][..], extra].concat();
            Selected::new(&run_args(&args).unwrap())
        };

        let built = select(&["--suite", "conformance"]).unwrap();
        assert_eq!(built.family, "conformance");
        assert_eq!(built.packages, ["conformance"]);
        assert_eq!(built.test_threads.map(NonZeroUsize::get), Some(4));
        assert_eq!(built.test_timeout, Some(600));

        // A prebuilt program has no packages and no per-test timeout.
        let program = select(&["--suite", "conformance", "--program", "p"]).unwrap();
        assert!(program.packages.is_empty());
        assert_eq!(program.test_timeout, None);
        assert_eq!(program.test_threads.map(NonZeroUsize::get), Some(4));

        let continuity = select(&["--suite", "continuity/gateway-restart"]).unwrap();
        assert_eq!(continuity.disruption.as_deref(), Some("gateway-restart"));
        for extra in [&["--filter", "x"][..], &["--program", "p"]] {
            let args = [&["--suite", "continuity/gateway-restart"][..], extra].concat();
            assert!(select(&args).is_err(), "{extra:?}");
        }
        assert!(select(&["--suite", "features/cdi"]).is_err());
    }

    #[test]
    fn family_is_a_path_under_tests_suites() {
        let root = Path::new("/repo");
        assert_eq!(
            family_workspace(root, "conformance").unwrap(),
            Path::new("/repo/tests/suites/conformance")
        );
        assert_eq!(
            family_workspace(root, "drivers/podman").unwrap(),
            Path::new("/repo/tests/suites/drivers/podman")
        );
        for family in [
            "",
            "/etc",
            "drivers/",
            "drivers//podman",
            "../tests",
            "drivers/../..",
            ".",
            "..",
            "drivers/.",
            "a b",
        ] {
            assert!(family_workspace(root, family).is_err(), "{family:?}");
        }
    }
}
