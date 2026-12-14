// SPDX-License-Identifier: Apache-2.0

//! GPU workloads run in sandboxes that request a GPU with `--gpu`.
//!
//! The workloads come from a manifest that `mise run e2e:workloads:build`
//! writes (see this suite's README). Each entry names an image and the
//! command to run in it, and whether the command should pass or fail. The
//! suite needs a gateway whose compute driver can give a sandbox a GPU.

use std::path::Path;

use serde::Deserialize;
use testkit::sdk::SandboxPhase;
use testkit::{Context, Error, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The path of the workload manifest.
const MANIFEST_ENV: &str = "OPENSHELL_TEST_GPU_WORKLOAD_MANIFEST";
const SUCCESS_MARKER: &str = "OPENSHELL_GPU_WORKLOAD_SUCCESS";
const FAILURE_MARKER: &str = "OPENSHELL_GPU_WORKLOAD_FAILURE";

#[derive(Debug, Deserialize)]
struct Manifest {
    workloads: Vec<Workload>,
}

#[derive(Debug, Deserialize)]
struct Workload {
    name: String,
    image: String,
    command: Vec<String>,
    expect: Expectation,
    #[serde(default)]
    requirements: Requirements,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Expectation {
    Pass,
    Fail,
}

#[derive(Debug, Default, Deserialize)]
struct Requirements {
    #[serde(default)]
    gpu: bool,
}

/// The manifest's GPU workloads. A missing, empty, or unreadable manifest
/// fails the test.
fn gpu_workloads() -> testkit::Result<Vec<Workload>> {
    let path = testkit::required_env(MANIFEST_ENV, "the GPU workload manifest")?;
    let contents = std::fs::read_to_string(Path::new(&path))
        .context(format!("read the GPU workload manifest {path}"))?;
    let manifest: Manifest = serde_yml::from_str(&contents)
        .map_err(|err| Error::msg(format!("parse the GPU workload manifest {path}: {err}")))?;
    let workloads: Vec<_> = manifest
        .workloads
        .into_iter()
        .filter(|workload| workload.requirements.gpu)
        .collect();
    testkit::ensure!(
        !workloads.is_empty(),
        "the GPU workload manifest {path} has no workloads that require a GPU"
    );
    for workload in &workloads {
        testkit::ensure!(
            !workload.command.is_empty(),
            "workload {} in {path} has no command",
            workload.name
        );
    }
    Ok(workloads)
}

/// Each GPU workload in the manifest, run with `sandbox create --gpu --from
/// <image> -- <command>`, ends as the manifest expects. One that should pass
/// exits 0, prints the success marker and leaves the sandbox Completed. One
/// that should fail exits non-zero, prints the failure marker and leaves the
/// sandbox in Error with that exit code.
///
/// The workloads run one at a time, since a host with one GPU can't give it
/// to two sandboxes at once.
#[testkit::test]
async fn gpu_workloads_end_as_the_manifest_expects(cx: &mut Context) -> testkit::Result {
    for (index, workload) in gpu_workloads()?.iter().enumerate() {
        let name = cx.name(&format!("gpu{index}"));
        cx.track(&name);
        let mut args = vec![
            "sandbox",
            "create",
            "--name",
            &name,
            "--no-tty",
            "--gpu",
            "--from",
            &workload.image,
            "--",
        ];
        args.extend(workload.command.iter().map(String::as_str));
        let output = cx.cli(args).await?;
        let printed = output.output();

        let sandbox = cx.adopt(&name).await?;
        // The phase can trail the CLI's exit by a status update.
        let finished = sandbox.wait_finished().await?;
        let (expected_phase, marker) = match workload.expect {
            Expectation::Pass => {
                testkit::ensure!(
                    output.exit_code == 0,
                    "workload {} ({}) should pass but `{}` exited {}:\n{printed}",
                    workload.name,
                    workload.image,
                    output.command,
                    output.exit_code
                );
                (SandboxPhase::Completed, SUCCESS_MARKER)
            }
            Expectation::Fail => {
                testkit::ensure!(
                    output.exit_code != 0,
                    "workload {} ({}) should fail but `{}` exited 0:\n{printed}",
                    workload.name,
                    workload.image,
                    output.command
                );
                (SandboxPhase::Error, FAILURE_MARKER)
            }
        };
        testkit::ensure!(
            finished.phase == expected_phase && finished.exit_code == Some(output.exit_code),
            "workload {} left sandbox {name} in phase {:?} with exit code {:?}; expected {expected_phase:?} with Some({})",
            workload.name,
            finished.phase,
            finished.exit_code,
            output.exit_code
        );
        testkit::ensure!(
            printed.contains(marker),
            "workload {} ({}) did not print {marker}:\n{printed}",
            workload.name,
            workload.image
        );
        sandbox.delete().await?;
    }
    Ok(())
}
