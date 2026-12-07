// SPDX-License-Identifier: Apache-2.0

//! Workloads suite: real tools doing realistic tasks in sandboxes. Each
//! module is one workload; see the README.

mod make;

/// Returns the container image configured for workload `name` via
/// `OPENSHELL_TEST_WORKLOAD_<NAME>_IMAGE`.
pub(crate) fn workload_image(name: &str) -> testkit::Result<String> {
    let var = format!(
        "OPENSHELL_TEST_WORKLOAD_{}_IMAGE",
        name.to_ascii_uppercase()
    );
    testkit::required_env(
        &var,
        &format!("the {name} workload's image (see tests/suites/workloads/README.md)"),
    )
}
