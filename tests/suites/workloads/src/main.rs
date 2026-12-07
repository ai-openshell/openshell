// SPDX-License-Identifier: Apache-2.0

//! `openshell-workloads`: the workload suite as one program, to run against
//! a gateway without cargo or nextest.

use std::process::ExitCode;

// A dependency that is never named is not linked, and its tests would be
// missing.
use workloads as _;

fn main() -> ExitCode {
    testkit::program::main_for(env!("CARGO_PKG_NAME"), env!("CARGO_BIN_NAME"))
}
