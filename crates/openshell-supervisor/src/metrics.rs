// SPDX-License-Identifier: Apache-2.0

//! Process metrics for shared supervisors.

use std::net::SocketAddr;

use metrics::{Unit, counter, describe_counter, describe_gauge, gauge};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use miette::{IntoDiagnostic, Result, WrapErr};
use openshell_core::sandbox_env::OtlpProtocol;
use openshell_otel::{OtlpExportConfig, OtlpRecorder, OtlpTarget, SdkMeterProvider, ServiceName};
use openshell_supervisor_network::metrics::{LATENCY_HISTOGRAMS, describe_latency_histograms};
use openshell_supervisor_process::installation_metrics;
use opentelemetry::{KeyValue, metrics::MeterProvider as _};
use tokio::net::TcpListener;

use crate::app_listener::InstallRejection;

const SERVICE_NAME: &str = "openshell-supervisor";
const REGISTERED: &str = "openshell_supervisor_app_listener_services_registered";
const ADVERTISED: &str = "openshell_supervisor_app_listener_services_advertised";
const ADDITIONS: &str = "openshell_supervisor_app_listener_service_additions_total";
const UPDATES: &str = "openshell_supervisor_app_listener_service_updates_total";
const REMOVALS: &str = "openshell_supervisor_app_listener_service_removals_total";
const FAILURES: &str = "openshell_supervisor_app_listener_service_registration_failures_total";
const EGRESS_LATENCY_BUCKETS_SECONDS: [f64; 19] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
    5.0, 10.0, 15.0, 30.0, 60.0,
];

#[derive(Clone, Copy)]
pub(crate) enum RemovalReason {
    Withdrawn,
    ConfigurationUnavailable,
    InstallationRejected,
    Teardown,
}

impl RemovalReason {
    const ALL: [Self; 4] = [
        Self::Withdrawn,
        Self::ConfigurationUnavailable,
        Self::InstallationRejected,
        Self::Teardown,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Withdrawn => "withdrawn",
            Self::ConfigurationUnavailable => "configuration_unavailable",
            Self::InstallationRejected => "installation_rejected",
            Self::Teardown => "teardown",
        }
    }
}

fn describe_and_initialize() {
    describe_gauge!(
        REGISTERED,
        Unit::Count,
        "Logical services installed in the supervisor app listener."
    );
    describe_gauge!(
        ADVERTISED,
        Unit::Count,
        "Locally installed services in current gateway-acknowledged reports."
    );
    describe_counter!(ADDITIONS, Unit::Count, "Newly installed logical services.");
    describe_counter!(
        UPDATES,
        Unit::Count,
        "Effective changes to installed logical services."
    );
    describe_counter!(
        REMOVALS,
        Unit::Count,
        "Logical services removed from the app listener."
    );
    describe_counter!(
        FAILURES,
        Unit::Count,
        "Distinct rejected app listener configurations by reason."
    );
    gauge!(REGISTERED).set(0.0);
    gauge!(ADVERTISED).set(0.0);
    counter!(ADDITIONS).increment(0);
    counter!(UPDATES).increment(0);
    for reason in RemovalReason::ALL {
        counter!(REMOVALS, "reason" => reason.label()).increment(0);
    }
    for reason in InstallRejection::RECORDED {
        counter!(FAILURES, "reason" => reason.metric_label()).increment(0);
    }
    installation_metrics::describe_and_initialize();
    describe_latency_histograms();
}

pub(crate) fn record_install(additions: u32, updates: u32) {
    if additions != 0 {
        counter!(ADDITIONS).increment(u64::from(additions));
    }
    if updates != 0 {
        counter!(UPDATES).increment(u64::from(updates));
    }
}

pub(crate) fn record_removal(count: u32, reason: RemovalReason) {
    if count != 0 {
        counter!(REMOVALS, "reason" => reason.label()).increment(u64::from(count));
    }
}

pub(crate) fn record_install_failure(reason: InstallRejection) {
    counter!(FAILURES, "reason" => reason.metric_label()).increment(1);
}

pub(crate) fn change_registered(delta: f64) {
    if delta != 0.0 {
        gauge!(REGISTERED).increment(delta);
    }
}

pub(crate) fn change_advertised(delta: f64) {
    if delta != 0.0 {
        gauge!(ADVERTISED).increment(delta);
    }
}

/// Background exporters owned by one supervisor process.
pub struct Exporters {
    prometheus: Option<tokio::task::JoinHandle<()>>,
    otlp: Option<SdkMeterProvider>,
}

impl Exporters {
    /// Start the independently configured exporters before launching instances.
    pub async fn start(
        bind_address: Option<SocketAddr>,
        otlp_endpoint: Option<&str>,
        protocol: OtlpProtocol,
        gateway_name: Option<&str>,
        instance_id: &str,
    ) -> Result<Self> {
        let listener = if let Some(address) = bind_address {
            Some(
                TcpListener::bind(address)
                    .await
                    .into_diagnostic()
                    .wrap_err_with(|| format!("bind supervisor metrics listener at {address}"))?,
            )
        } else {
            None
        };
        Self::start_with_listener(listener, otlp_endpoint, protocol, gateway_name, instance_id)
    }

    fn start_with_listener(
        listener: Option<TcpListener>,
        otlp_endpoint: Option<&str>,
        protocol: OtlpProtocol,
        gateway_name: Option<&str>,
        instance_id: &str,
    ) -> Result<Self> {
        let builder = listener
            .as_ref()
            .map(|_| {
                let builder = openshell_otel::configure_prometheus_histograms(
                    PrometheusBuilder::new(),
                    &[installation_metrics::REPORT_DURATION],
                )?;
                LATENCY_HISTOGRAMS
                    .iter()
                    .try_fold(builder, |builder, name| {
                        builder.set_buckets_for_metric(
                            Matcher::Full((*name).to_owned()),
                            &EGRESS_LATENCY_BUCKETS_SECONDS,
                        )
                    })
            })
            .transpose()
            .into_diagnostic()?;
        let otlp = otlp_endpoint.and_then(|endpoint| {
            match meter_provider(endpoint, protocol, gateway_name, instance_id) {
                Ok(provider) => Some(provider),
                Err(error) => {
                    tracing::warn!(%error, "Supervisor OTLP metrics export could not be started");
                    None
                }
            }
        });
        let recorder = otlp.as_ref().map(|provider| {
            OtlpRecorder::with_histogram_buckets(
                provider.meter(SERVICE_NAME),
                &LATENCY_HISTOGRAMS,
                &EGRESS_LATENCY_BUCKETS_SECONDS,
            )
        });
        let handle =
            openshell_otel::install_metrics_recorder(builder, recorder).into_diagnostic()?;
        if handle.is_some() || otlp.is_some() {
            describe_and_initialize();
        }
        let prometheus = listener.zip(handle).map(|(listener, handle)| {
            tracing::info!(address = ?listener.local_addr(), "Supervisor metrics listener started");
            tokio::spawn(async move {
                if let Err(error) =
                    axum::serve(listener, openshell_otel::metrics_router(handle)).await
                {
                    tracing::error!(%error, "Supervisor metrics listener failed");
                }
            })
        });
        Ok(Self { prometheus, otlp })
    }

    /// Flush cumulative OTLP metrics before the process exits.
    pub async fn shutdown(mut self) {
        if let Some(task) = self.prometheus.take() {
            task.abort();
        }
        if let Some(provider) = self.otlp.take() {
            match tokio::task::spawn_blocking(move || provider.shutdown()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "Supervisor OTLP metrics shutdown failed"),
                Err(error) => {
                    tracing::warn!(%error, "Supervisor OTLP metrics shutdown task failed");
                }
            }
        }
    }
}

impl Drop for Exporters {
    fn drop(&mut self) {
        if let Some(task) = self.prometheus.take() {
            task.abort();
        }
    }
}

fn meter_provider(
    endpoint: &str,
    protocol: OtlpProtocol,
    gateway_name: Option<&str>,
    instance_id: &str,
) -> std::result::Result<SdkMeterProvider, openshell_otel::SetupError> {
    let mut attributes = openshell_otel::gateway_resource_attributes(gateway_name, None);
    attributes.push(KeyValue::new("service.instance.id", instance_id.to_owned()));
    OtlpTarget::new(&OtlpExportConfig {
        endpoint,
        service_name: ServiceName::Fixed(SERVICE_NAME),
        service_version: Some(openshell_core::VERSION),
        resource_attributes: attributes,
    })?
    .with_protocol(protocol.into())
    .meter_provider()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt as _, Empty};
    use hyper::client::conn::http1;
    use hyper_util::rt::TokioIo;
    use openshell_otel_test_support::OtlpHttpTestServer;
    use opentelemetry_proto::tonic::{
        collector::metrics::v1::ExportMetricsServiceRequest,
        common::v1::any_value,
        metrics::v1::{metric::Data, number_data_point::Value},
    };
    use prost::Message as _;

    async fn scrape(address: SocketAddr) -> String {
        let stream = openshell_core::net::connect_tcp_nodelay_best_effort(address)
            .await
            .unwrap();
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await.unwrap();
        tokio::spawn(connection);
        let response = sender
            .send_request(
                http::Request::get("/metrics")
                    .body(Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn metrics_reach_prometheus_and_otlp_together_or_independently() {
        for (prometheus, otlp) in [(true, false), (false, true), (true, true)] {
            crate::test_environment::Environment::new()
                .set("OTEL_METRIC_EXPORT_INTERVAL", "60000")
                .run_async(async move {
                    let listener = if prometheus {
                        Some(TcpListener::bind("127.0.0.1:0").await.unwrap())
                    } else {
                        None
                    };
                    let address = listener.as_ref().map(|listener| listener.local_addr().unwrap());
                    let mut collector = if otlp { Some(OtlpHttpTestServer::start().await) } else { None };
                    let exporters = Exporters::start_with_listener(
                        listener,
                        collector.as_ref().map(OtlpHttpTestServer::endpoint),
                        OtlpProtocol::HttpProtobuf,
                        Some("metrics-test-gateway"),
                        "metrics-test-member",
                    ).unwrap();

                    record_install(3, 1);
                    change_registered(3.0);
                    let duration = installation_metrics::REPORT_DURATION;
                    ::metrics::histogram!(duration, "operation" => "install", "outcome" => "accepted").record(0.05);
                    for metric in LATENCY_HISTOGRAMS {
                        ::metrics::histogram!(metric, "result" => "success").record(0.0002);
                    }
                    let connect = "openshell_supervisor_upstream_connect_duration_seconds";
                    ::metrics::histogram!(connect, "route" => "proxy", "result" => "timeout").record(30.5);

                    if let Some(address) = address {
                        let text = scrape(address).await;
                        assert!(text.contains(&format!("{REGISTERED} 3")));
                        assert!(text.contains(&format!("{ADDITIONS} 3")));
                        assert!(text.contains(&format!("{REMOVALS}{{reason=\"teardown\"}} 0\n")));
                        assert!(text.contains(&format!("{FAILURES}{{reason=\"invalid_route\"}} 0\n")));
                        assert!(text.contains(&format!("# TYPE {duration} histogram")));
                        assert!(text.lines().any(|line| line.starts_with(&format!("{duration}_count{{")) && line.ends_with(" 1")));
                        for metric in LATENCY_HISTOGRAMS {
                            assert!(text.lines().any(|line| line.starts_with(&format!("{metric}_bucket{{")) && line.contains("le=\"0.00025\"") && line.ends_with(" 1")));
                        }
                        let timeout_buckets = text.lines().filter(|line| {
                            line.starts_with(&format!("{connect}_bucket{{"))
                                && line.contains("result=\"timeout\"")
                        });
                        assert!(timeout_buckets.clone().any(|line| line.contains("le=\"30\"") && line.ends_with(" 0")));
                        assert!(timeout_buckets.clone().any(|line| line.contains("le=\"60\"") && line.ends_with(" 1")));
                    }
                    if let Some(provider) = &exporters.otlp {
                        let provider = provider.clone();
                        tokio::task::spawn_blocking(move || provider.force_flush().unwrap()).await.unwrap();
                    }
                    if let Some(collector) = &mut collector {
                        let export = collector.next_export().await;
                        assert_eq!(export.path, "/v1/metrics");
                        let request = ExportMetricsServiceRequest::decode(export.body).unwrap();
                        let resource = &request.resource_metrics[0];
                        let attributes = &resource.resource.as_ref().unwrap().attributes;
                        let instance_id = attributes.iter()
                            .find(|kv| kv.key == "service.instance.id")
                            .and_then(|kv| kv.value.as_ref())
                            .and_then(|value| value.value.as_ref());
                        assert_eq!(instance_id, Some(&any_value::Value::StringValue("metrics-test-member".to_owned())));
                        let find = |name| resource.scope_metrics.iter().flat_map(|scope| &scope.metrics)
                            .find(|metric| metric.name == name).unwrap().data.as_ref().unwrap();
                        let Data::Gauge(gauge) = find(REGISTERED) else { panic!("registered gauge") };
                        assert_eq!(gauge.data_points[0].value, Some(Value::AsDouble(3.0)));
                        let Data::Sum(counter) = find(ADDITIONS) else { panic!("additions counter") };
                        assert!(counter.is_monotonic);
                        assert_eq!(counter.data_points[0].value, Some(Value::AsInt(3)));
                        for (name, series_count) in [(REMOVALS, 4), (FAILURES, 9)] {
                            let Data::Sum(counter) = find(name) else { panic!("{name} counter") };
                            assert_eq!(counter.data_points.len(), series_count);
                            assert!(counter.data_points.iter().all(|point| point.value == Some(Value::AsInt(0))));
                        }
                        let Data::Histogram(histogram) = find(duration) else { panic!("report duration histogram") };
                        let point = &histogram.data_points[0];
                        assert_eq!(point.count, 1);
                        assert_eq!(point.explicit_bounds, openshell_otel::LATENCY_BUCKETS_SECONDS);
                        for metric in LATENCY_HISTOGRAMS {
                            let Data::Histogram(histogram) = find(metric) else { panic!("{metric} histogram") };
                            let point = histogram.data_points.iter().find(|point| point.sum.is_some_and(|sum| sum < 1.0)).unwrap();
                            assert_eq!(point.count, 1);
                            assert_eq!(point.explicit_bounds, EGRESS_LATENCY_BUCKETS_SECONDS);
                        }
                        let Data::Histogram(histogram) = find(connect) else { panic!("upstream connect histogram") };
                        let point = histogram.data_points.iter().find(|point| point.sum.is_some_and(|sum| sum > 30.0)).unwrap();
                        assert_eq!(point.explicit_bounds, EGRESS_LATENCY_BUCKETS_SECONDS);
                        assert!(point.bucket_counts.ends_with(&[1, 0]));
                    }
                    exporters.shutdown().await;
                }).await;
        }
    }
}
