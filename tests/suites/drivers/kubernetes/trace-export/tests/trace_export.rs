// SPDX-License-Identifier: Apache-2.0

//! The gateway and its Kubernetes compute driver export their spans to the
//! environment's OTLP collector (see `otlp-support`), and the driver's spans
//! join the gateway's trace.
//!
//! Ported from `e2e/rust/tests/kubernetes_tracing.rs`, which read the spans
//! back from a Jaeger collector's query API.

use std::time::Duration;

use otlp_support::{Collector, Span};
use testkit::{Context, Error, Poll, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const GATEWAY_SERVICE: &str = "openshell-gateway";
const DRIVER_SERVICE: &str = "openshell-driver-kubernetes";
const GATEWAY_REQUEST: &str = "openshell.v1.OpenShell/CreateSandbox";
const DRIVER_RPC: &str = "openshell.compute.v1.ComputeDriver/CreateSandbox";
const DRIVER_PROVISION: &str = "kubernetes.provision";
const EXPORT_TIMEOUT: Duration = Duration::from_secs(90);

/// Creating a sandbox exports the driver's provision span for it, in the
/// same trace as the gateway's driver RPC client span, so trace context
/// reached the driver, and the gateway's request span. Every one succeeded
/// and carries the resource of a Kubernetes gateway.
#[testkit::test]
async fn gateway_and_driver_spans_reach_the_collector(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let collector = Collector::from_env()?;
    let sandbox = cx.sandbox("tr").create_ready().await?;

    let (provision, client, request) = poll_until(
        &format!(
            "the collector to receive the spans of creating {}",
            sandbox.name()
        ),
        EXPORT_TIMEOUT,
        Duration::from_secs(1),
        async || {
            let spans = collector.spans(&[GATEWAY_REQUEST, DRIVER_RPC, DRIVER_PROVISION])?;
            let Some(provision) = spans.iter().find(|span| {
                is(span, DRIVER_SERVICE, DRIVER_PROVISION)
                    && span.span_attributes.get("sandbox.name").map(String::as_str)
                        == Some(sandbox.name())
            }) else {
                return Ok(Poll::Pending(format!(
                    "no {DRIVER_SERVICE} span {DRIVER_PROVISION} for the sandbox"
                )));
            };
            let Some(client) = spans.iter().find(|span| {
                is(span, GATEWAY_SERVICE, DRIVER_RPC) && span.trace_id == provision.trace_id
            }) else {
                return Ok(Poll::Pending(format!(
                    "no {GATEWAY_SERVICE} span {DRIVER_RPC} in trace {}",
                    provision.trace_id
                )));
            };
            let Some(request) = spans
                .iter()
                .find(|span| is(span, GATEWAY_SERVICE, GATEWAY_REQUEST))
            else {
                return Ok(Poll::Pending(format!(
                    "no {GATEWAY_SERVICE} span {GATEWAY_REQUEST}"
                )));
            };
            Ok(Poll::Ready((
                provision.clone(),
                client.clone(),
                request.clone(),
            )))
        },
    )
    .await?;

    for span in [&provision, &client, &request] {
        expect_exported(span)?;
    }
    Ok(())
}

fn is(span: &Span, service: &str, name: &str) -> bool {
    span.name == name && span.attributes.get("service.name").map(String::as_str) == Some(service)
}

/// `span` succeeded and carries the resource of a Kubernetes gateway.
fn expect_exported(span: &Span) -> testkit::Result {
    let resource = &span.attributes;
    let non_empty = |key: &str| resource.get(key).is_some_and(|value| !value.is_empty());
    if span.error {
        return Err(Error::msg(format!(
            "span {} has an error status",
            span.name
        )));
    }
    testkit::ensure!(
        non_empty("service.version")
            && non_empty("openshell.gateway.name")
            && resource
                .get("openshell.gateway.compute_driver")
                .map(String::as_str)
                == Some("kubernetes"),
        "span {} lacks the resource of a Kubernetes gateway: {resource:?}",
        span.name
    );
    Ok(())
}
