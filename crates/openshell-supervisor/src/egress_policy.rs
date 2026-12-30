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

/// Where a launch finds the probe ports, and who keeps them open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressProbe {
    /// On this Pod IP. The launch opens them for the time of its check.
    Launch(IpAddr),
    /// On the Pod IP of the shared host, which keeps them open for all the
    /// sandbox instances it runs.
    Host(IpAddr),
}

impl EgressProbe {
    #[must_use]
    pub const fn supervisor_ip(self) -> IpAddr {
        match self {
            Self::Launch(ip) | Self::Host(ip) => ip,
        }
    }
}

/// The supervisor did not start the workload.
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
#[error("{}", .0.message())]
pub struct NetworkPolicyRefused(pub NetworkPolicyRefusal);

/// Check that the workload's egress policy blocks a port of this supervisor.
/// `observe` tries the ports from the workload's Pod network.
///
/// # Errors
///
/// Returns [`NetworkPolicyRefused`] if the network does not provably block it,
/// and any other error if the supervisor lost the runtime during the check.
pub(crate) async fn require_enforced<F>(
    probe: EgressProbe,
    observe: impl FnMut() -> F,
) -> miette::Result<()>
where
    F: Future<Output = Result<EgressObservation, BackendError>>,
{
    let pod_ip = probe.supervisor_ip();
    let opened = match probe {
        EgressProbe::Launch(_) => EgressProbeListener::open(pod_ip).await.map(Some),
        EgressProbe::Host(_) => Ok(None),
    };
    let outcome = match opened {
        Ok(_listener) => judge(observe)
            .await
            .map_err(|error| miette::miette!("Cannot observe workload egress: {error}"))?,
        Err(error) => {
            warn!("Cannot open the egress probe ports on {pod_ip}: {error}");
            Err(NetworkPolicyRefusal::Unverified)
        }
    };
    report(outcome, pod_ip);
    Ok(outcome.map_err(NetworkPolicyRefused)?)
}

async fn judge<F>(
    mut observe: impl FnMut() -> F,
) -> Result<Result<(), NetworkPolicyRefusal>, BackendError>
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
        Ok(Ok(())) => return Ok(Ok(())),
        // The Pod log prints messages without their fields.
        Ok(Err(error @ BackendError::Unsupported(_))) => {
            warn!("Cannot observe workload egress: {error}");
        }
        // The runtime ended, or another supervisor took it over. That says
        // nothing about the network.
        Ok(Err(error)) => return Err(error),
        Err(_) => warn!("Workload egress was not shown to be blocked in time: {last:?}"),
    }
    Ok(Err(last.map_or(
        NetworkPolicyRefusal::Unverified,
        EgressObservation::refusal,
    )))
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
        assert_eq!(outcome.unwrap(), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_is_refused_with_the_reason_when_no_time_is_left() {
        for (path, refusal) in [
            (Open, NetworkPolicyRefusal::NotEnforced),
            (Unknown, NetworkPolicyRefusal::Unverified),
        ] {
            let start = tokio::time::Instant::now();
            let outcome = judge(|| async { Ok(both(path)) }).await;
            assert_eq!(outcome.unwrap(), Err(refusal));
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
        assert_eq!(outcome.unwrap(), Err(NetworkPolicyRefusal::Unverified));
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn losing_the_runtime_is_not_a_refusal() {
        let calls = Cell::new(0);
        let outcome = judge(|| {
            calls.set(calls.get() + 1);
            let first = calls.get() == 1;
            async move {
                first
                    .then(|| both(Open))
                    .ok_or_else(|| BackendError::Denied("another supervisor took over".into()))
            }
        })
        .await;
        assert!(matches!(outcome, Err(BackendError::Denied(_))));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_launch_is_refused_when_a_port_is_taken() {
        // No other test uses this loopback address.
        let pod_ip = IpAddr::from([127, 69, 17, 30]);
        let _taken = tokio::net::UdpSocket::bind((pod_ip, 5505)).await.unwrap();
        let launch = |probe| require_enforced(probe, || async { Ok(both(Refused)) });
        let refused = launch(EgressProbe::Launch(pod_ip)).await.unwrap_err();
        let refused = refused.downcast_ref::<NetworkPolicyRefused>().unwrap();
        assert_eq!(refused.0, NetworkPolicyRefusal::Unverified);
        // A shared host opened its ports itself.
        assert!(launch(EgressProbe::Host(pod_ip)).await.is_ok());
    }
}
