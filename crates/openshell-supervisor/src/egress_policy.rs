// SPDX-License-Identifier: Apache-2.0

//! Refuses to start a workload whose egress policy the network does not
//! provably enforce.

use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

use openshell_core::driver_utils::NetworkPolicyRefusal;
use openshell_isolation_interface::contract::BackendError;
use openshell_ocsf::{
    ActivityId, ConfidenceId, ConfigStateChangeBuilder, DetectionFindingBuilder, FindingInfo,
    SeverityId, StateId, StatusId, ocsf_emit,
};
use openshell_sandbox_backend::egress_probe::{
    EgressObservation, EgressProbeListener, EgressVerdict,
};
use tracing::warn;

use crate::ocsf_ctx;

/// How long the network may take to apply a new Pod's policies.
const GRACE: Duration = Duration::from_secs(30);
const INTERVAL: Duration = Duration::from_millis(100);

/// The supervisor did not start the workload.
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
#[error("{}", .0.message())]
pub struct NetworkPolicyRefused(pub NetworkPolicyRefusal);

/// Check that the workload's egress policy blocks a port of this supervisor.
/// `observe` tries the ports on `pod_ip` from the workload's Pod network. They
/// are open only during the check.
pub(crate) async fn require_enforced<F>(
    pod_ip: IpAddr,
    observe: impl FnMut() -> F,
) -> Result<(), NetworkPolicyRefused>
where
    F: Future<Output = Result<EgressObservation, BackendError>>,
{
    let outcome = match EgressProbeListener::open(pod_ip).await {
        Ok(_listener) => judge(observe).await,
        Err(error) => {
            warn!("Cannot open the egress probe ports on {pod_ip}: {error}");
            Err(NetworkPolicyRefusal::Unverified)
        }
    };
    report(outcome, pod_ip);
    outcome.map_err(NetworkPolicyRefused)
}

async fn judge<F>(mut observe: impl FnMut() -> F) -> Result<(), NetworkPolicyRefusal>
where
    F: Future<Output = Result<EgressObservation, BackendError>>,
{
    let mut verdict = EgressVerdict::default();
    let mut last = None;
    let enforced = async {
        loop {
            let observation = observe().await?;
            last = Some(observation);
            if verdict.record(observation) {
                return Ok::<_, BackendError>(());
            }
            tokio::time::sleep(INTERVAL).await;
        }
    };
    match tokio::time::timeout(GRACE, enforced).await {
        Ok(Ok(())) => return Ok(()),
        // The Pod log prints messages without their fields.
        Ok(Err(error)) => warn!("Cannot observe workload egress: {error}"),
        Err(_) => warn!("Workload egress was not shown to be blocked in time: {last:?}"),
    }
    Err(last.map_or(NetworkPolicyRefusal::Unverified, EgressObservation::refusal))
}

fn report(outcome: Result<(), NetworkPolicyRefusal>, pod_ip: IpAddr) {
    let family = if pod_ip.is_ipv6() { "ipv6" } else { "ipv4" };
    let (severity, status, state, message) = match outcome {
        Ok(()) => (
            SeverityId::Informational,
            StatusId::Success,
            StateId::Enabled,
            "Workload egress NetworkPolicy is enforced",
        ),
        Err(NetworkPolicyRefusal::NotEnforced) => (
            SeverityId::High,
            StatusId::Failure,
            StateId::Disabled,
            "Refusing to start the workload: its egress NetworkPolicy is not enforced",
        ),
        Err(NetworkPolicyRefusal::Unverified) => (
            SeverityId::High,
            StatusId::Failure,
            StateId::Unknown,
            "Refusing to start the workload: its egress NetworkPolicy could not be verified",
        ),
    };
    let message = format!("{message} [address_family:{family}]");
    ocsf_emit!(
        ConfigStateChangeBuilder::new(ocsf_ctx())
            .severity(severity)
            .status(status)
            .state(state, "workload_egress_network_policy")
            .message(message.clone())
            .build()
    );
    let Err(refusal) = outcome else {
        return;
    };
    ocsf_emit!(
        DetectionFindingBuilder::new(ocsf_ctx())
            .activity(ActivityId::Open)
            .severity(severity)
            .confidence(match refusal {
                NetworkPolicyRefusal::NotEnforced => ConfidenceId::High,
                NetworkPolicyRefusal::Unverified => ConfidenceId::Low,
            })
            .is_alert(true)
            .finding_info(
                FindingInfo::new("workload-egress-network-policy", refusal.reason())
                    .with_desc(refusal.message()),
            )
            .message(message)
            .build()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_sandbox_backend::egress_probe::EgressPath::{Open, Refused, Unknown};
    use std::cell::Cell;

    fn both(path: openshell_sandbox_backend::egress_probe::EgressPath) -> EgressObservation {
        EgressObservation {
            tcp: path,
            udp: path,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_policy_that_takes_effect_late_still_lets_the_workload_start() {
        let start = tokio::time::Instant::now();
        let outcome = judge(|| async {
            Ok(both(if start.elapsed() < Duration::from_secs(20) {
                Open
            } else {
                Refused
            }))
        })
        .await;
        assert_eq!(outcome, Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_is_refused_with_the_reason_when_no_time_is_left() {
        for (path, refusal) in [
            (Open, NetworkPolicyRefusal::NotEnforced),
            (Unknown, NetworkPolicyRefusal::Unverified),
        ] {
            let start = tokio::time::Instant::now();
            assert_eq!(judge(|| async { Ok(both(path)) }).await, Err(refusal));
            assert_eq!(start.elapsed(), GRACE);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_runtime_that_cannot_observe_is_refused_at_once() {
        let calls = Cell::new(0);
        let outcome = judge(|| {
            calls.set(calls.get() + 1);
            async { Err(BackendError::Unsupported("old runtime".into())) }
        })
        .await;
        assert_eq!(outcome, Err(NetworkPolicyRefusal::Unverified));
        assert_eq!(calls.get(), 1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_launch_is_refused_when_a_port_is_taken() {
        // No other test uses this loopback address.
        let pod_ip = IpAddr::from([127, 69, 17, 30]);
        let _taken = tokio::net::UdpSocket::bind((pod_ip, 5505)).await.unwrap();
        let outcome = require_enforced(pod_ip, || async { Ok(both(Refused)) }).await;
        assert_eq!(outcome.unwrap_err().0, NetworkPolicyRefusal::Unverified);
    }
}
