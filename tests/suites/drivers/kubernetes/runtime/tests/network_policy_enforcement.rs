// SPDX-License-Identifier: Apache-2.0

//! A dedicated supervisor refuses to start a workload whose egress policy the
//! cluster does not enforce.

use testkit::Context;

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// A stopped sandbox whose Pod egress was opened fails to start with reason
/// `NetworkPolicyNotEnforced`, without running its main command. It starts once
/// the extra policy is gone.
#[testkit::test]
async fn sandbox_with_open_egress_does_not_start(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    kube_support::egress::open_egress_is_refused(cx).await
}
