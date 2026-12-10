// SPDX-License-Identifier: Apache-2.0

//! Without the application listener configured, a sandbox's supervisor has
//! no application port, TLS mount or listener setting, and nothing listens on
//! the port the listener would use. The `app-listener` package covers the
//! enabled listener.

use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _, SANDBOX_ID_LABEL, k8s_openapi};
use testkit::{Context, Error, Poll, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The port the listener uses when it is enabled.
const APP_PORT: u16 = 9443;

/// A sandbox's dedicated supervisor Pod renders no application listener and
/// refuses connections on its port.
#[testkit::test]
async fn supervisor_has_no_app_listener_unless_configured(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let sandbox = cx
        .sandbox("nolis")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    let object = cluster.sandbox_object(sandbox.name()).await?;
    let id = kube_support::sandbox_id(&object)?;
    let selector = format!("{SANDBOX_ID_LABEL}={id},openshell.ai/component=supervisor");
    let pod = poll_until(
        &format!("the supervisor Pod of {} to run", sandbox.name()),
        Duration::from_mins(2),
        Duration::from_secs(1),
        async || {
            let pods = cluster
                .api::<Pod>()
                .list(&ListParams::default().labels(&selector))
                .await
                .kube_context(format!("list Pods {selector}"))?;
            Ok(match <[Pod; 1]>::try_from(pods.items) {
                Ok([pod])
                    if pod
                        .status
                        .as_ref()
                        .and_then(|s| s.pod_ip.as_ref())
                        .is_some() =>
                {
                    Poll::Ready(pod)
                }
                Ok(_) => Poll::Pending("the Pod has no IP yet".to_string()),
                Err(items) => Poll::Pending(format!("{} Pods match {selector}", items.len())),
            })
        },
    )
    .await?;
    let name = pod.metadata.name.clone().unwrap_or_default();
    let supervisor = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.containers.iter().find(|c| c.name == "supervisor"))
        .ok_or_else(|| Error::msg(format!("Pod {name} has no supervisor container")))?;
    let ports: Vec<_> = supervisor.ports.iter().flatten().collect();
    testkit::ensure!(
        !ports.iter().any(|port| port.name.as_deref() == Some("app")),
        "the supervisor of {name} has an app port: {ports:?}"
    );
    let mounts: Vec<_> = supervisor.volume_mounts.iter().flatten().collect();
    testkit::ensure!(
        !mounts.iter().any(|mount| mount.name == "app-tls"),
        "the supervisor of {name} mounts app TLS: {mounts:?}"
    );
    let enabled = supervisor.env.iter().flatten().find(|var| {
        var.name == "OPENSHELL_APP_LISTENER_ENABLED" && var.value.as_deref() == Some("true")
    });
    testkit::ensure!(
        enabled.is_none(),
        "the supervisor of {name} enables the app listener"
    );

    let ip = pod
        .status
        .as_ref()
        .and_then(|status| status.pod_ip.as_deref())
        .unwrap_or_default();
    let ip: std::net::IpAddr = ip
        .parse()
        .map_err(|_| Error::msg(format!("Pod {name} has IP {ip:?}")))?;
    #[allow(
        clippy::disallowed_methods,
        reason = "a refused connection is the expected result, so Nagle doesn't matter"
    )]
    let connected = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect((ip, APP_PORT)),
    )
    .await;
    match connected {
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => Ok(()),
        Ok(Ok(_)) => Err(Error::msg(format!(
            "the supervisor of {name} accepted a connection on {ip}:{APP_PORT}"
        ))),
        Ok(Err(error)) => Err(Error::msg(format!(
            "connecting to {ip}:{APP_PORT} should be refused, got {error}"
        ))),
        Err(_) => Err(Error::msg(format!(
            "connecting to {ip}:{APP_PORT} should be refused at once, but timed out"
        ))),
    }
}
