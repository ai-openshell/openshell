// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared compute-driver tracing setup and in-process RPC instrumentation.

use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};

use opentelemetry::trace::{SpanBuilder, Tracer};
use opentelemetry_sdk::trace::SdkTracer;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::{FilterExt, dynamic_filter_fn, filter_fn};
use tracing_subscriber::prelude::*;
use tracing_subscriber::registry::LookupSpan;

use crate::{
    BoxGrpcStream, CollectorTransport, OtlpExportConfig, OtlpTarget, Protocol, SdkTracerProvider,
    ServiceName, SetupError,
};

/// Target used by every in-process compute-driver RPC boundary.
pub const IN_PROCESS_COMPUTE_DRIVER_TARGET: &str = "openshell_otel::in_process_compute_driver";

/// Define the calling driver crate's [`ComputeDriverTracing`] identity from
/// its Cargo package and crate names.
#[macro_export]
macro_rules! compute_driver_tracing {
    () => {
        $crate::ComputeDriverTracing::new(env!("CARGO_PKG_NAME"), env!("CARGO_CRATE_NAME"))
    };
}

/// Tracing identity and layer factory for one compute-driver service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeDriverTracing {
    service_name: &'static str,
    crate_target_prefix: &'static str,
}

/// Collector transport and resource attributes for a compute driver's provider.
#[derive(Debug, Clone, Copy)]
pub struct DriverProviderConfig<'a> {
    pub transport: &'a CollectorTransport,
    pub service_version: &'static str,
    pub gateway_name: Option<&'a str>,
    pub compute_driver: Option<&'a str>,
}

impl ComputeDriverTracing {
    /// `crate_target_prefix` must be the driver's Rust crate name; it routes
    /// that crate's spans to the driver's provider. Prefer
    /// [`compute_driver_tracing!`](crate::compute_driver_tracing).
    #[must_use]
    pub const fn new(service_name: &'static str, crate_target_prefix: &'static str) -> Self {
        Self {
            service_name,
            crate_target_prefix,
        }
    }

    #[must_use]
    pub const fn service_name(self) -> &'static str {
        self.service_name
    }

    /// Canonical compute-driver name derived from `service.name`.
    #[must_use]
    pub fn compute_driver(self) -> &'static str {
        self.service_name
            .strip_prefix("openshell-driver-")
            .unwrap_or(self.service_name)
    }

    #[must_use]
    pub const fn in_process_target(self) -> &'static str {
        IN_PROCESS_COMPUTE_DRIVER_TARGET
    }

    /// Targets routed to this driver's provider when it runs in-process.
    #[must_use]
    pub const fn in_process_targets(self) -> [&'static str; 2] {
        [self.in_process_target(), self.crate_target_prefix]
    }

    #[must_use]
    pub fn provider_for(
        self,
        endpoint: Option<&str>,
        transport: &CollectorTransport,
        service_version: &'static str,
        gateway_name: Option<&str>,
        compute_driver: Option<&str>,
    ) -> (Option<SdkTracerProvider>, Option<SetupError>) {
        self.provider_for_config(
            endpoint,
            DriverProviderConfig {
                transport,
                service_version,
                gateway_name,
                compute_driver,
            },
        )
    }

    /// Build a provider for a configured endpoint and keep setup failures for
    /// the caller to report after installing its subscriber.
    #[must_use]
    pub fn provider_for_config(
        self,
        endpoint: Option<&str>,
        config: DriverProviderConfig<'_>,
    ) -> (Option<SdkTracerProvider>, Option<SetupError>) {
        crate::provider_for_target(endpoint.map(|endpoint| self.target(endpoint, config)))
    }

    fn target(
        self,
        endpoint: &str,
        config: DriverProviderConfig<'_>,
    ) -> Result<OtlpTarget, SetupError> {
        let target = OtlpTarget::new(&OtlpExportConfig {
            endpoint,
            service_name: ServiceName::Fixed(self.service_name),
            service_version: Some(config.service_version),
            resource_attributes: crate::gateway_resource_attributes(
                config.gateway_name,
                config.compute_driver,
            ),
        })?;
        Ok(target.with_transport(config.transport))
    }

    pub fn layer<S>(self, provider: &SdkTracerProvider) -> crate::OtlpLayer<S>
    where
        S: tracing::Subscriber + for<'span> LookupSpan<'span>,
    {
        crate::layer(provider, self.service_name)
    }

    pub fn in_process_layer<S>(self, provider: &SdkTracerProvider) -> crate::TargetOtlpLayer<S>
    where
        S: tracing::Subscriber + for<'span> LookupSpan<'span>,
    {
        crate::layer_for_target_prefixes(provider, self.service_name, self.in_process_targets())
    }
}

/// Optional in-process server boundary tracing for a compute-driver service.
#[derive(Debug, Clone, Copy)]
pub struct InProcessRpcTracer {
    enabled: bool,
}

impl InProcessRpcTracer {
    #[must_use]
    pub const fn disabled() -> Self {
        Self { enabled: false }
    }

    #[must_use]
    pub const fn enabled() -> Self {
        Self { enabled: true }
    }

    fn span(self, rpc: crate::ComputeDriverRpc) -> Option<tracing::Span> {
        self.enabled.then(|| {
            tracing::info_span!(
                target: IN_PROCESS_COMPUTE_DRIVER_TARGET,
                "driver_rpc",
                otel.name = rpc.operation,
                otel.kind = "server",
                otel.status_code = tracing::field::Empty,
                rpc.system.name = "grpc",
                rpc.method = rpc.operation,
                rpc.response.status_code = tracing::field::Empty,
                error.type = tracing::field::Empty,
            )
        })
    }

    pub async fn trace<T>(
        self,
        rpc: crate::ComputeDriverRpc,
        future: impl Future<Output = Result<T, tonic::Status>>,
    ) -> Result<T, tonic::Status> {
        let Some(span) = self.span(rpc) else {
            return future.await;
        };
        crate::grpc::trace_rpc(span, future).await
    }

    pub async fn trace_stream<T>(
        self,
        rpc: crate::ComputeDriverRpc,
        future: impl Future<Output = Result<BoxGrpcStream<T>, tonic::Status>>,
    ) -> Result<BoxGrpcStream<T>, tonic::Status>
    where
        T: 'static,
    {
        let Some(span) = self.span(rpc) else {
            return future.await;
        };
        crate::grpc::trace_rpc_stream(span, future).await
    }
}

/// Owns and shuts down a compute driver's tracer provider.
pub struct DriverTracingHandle {
    provider: Option<SdkTracerProvider>,
}

/// Named inputs for standalone compute-driver tracing installation.
#[derive(Debug, Clone, Copy)]
pub struct DriverTracingConfig<'a> {
    pub endpoint: Option<&'a str>,
    pub protocol: Protocol,
    /// PEM files for an `https://` collector; see [`crate::OtlpTls::from_files`].
    pub ca_file: Option<&'a std::path::Path>,
    pub cert_file: Option<&'a std::path::Path>,
    pub key_file: Option<&'a std::path::Path>,
    /// How often the PEM files are read again, if ever.
    pub tls_reload_interval: Option<std::time::Duration>,
    pub gateway_name: Option<&'a str>,
    pub service_version: &'static str,
    pub log_level: &'a str,
    /// Whether console logs on stdout carry ANSI escapes. Callers pass
    /// `openshell_core::color::stdout_ansi()` so collected logs stay plain.
    pub ansi: bool,
}

impl Drop for DriverTracingHandle {
    fn drop(&mut self) {
        if let Some(provider) = &self.provider
            && let Err(error) = provider.shutdown()
        {
            tracing::warn!(%error, "OTLP tracer provider shutdown failed");
        }
    }
}

impl DriverTracingConfig<'_> {
    /// The collector transport, with headers from the environment only. Its
    /// TLS files are read again every `tls_reload_interval` from now on.
    pub fn transport(&self) -> Result<CollectorTransport, SetupError> {
        driver_transport(
            self.protocol,
            http::HeaderMap::new(),
            [self.ca_file, self.cert_file, self.key_file],
            self.tls_reload_interval,
        )
    }
}

/// Collector transport with TLS files loaded now and refreshed on an interval.
fn driver_transport(
    protocol: Protocol,
    headers: http::HeaderMap,
    [ca_file, cert_file, key_file]: [Option<&std::path::Path>; 3],
    interval: Option<std::time::Duration>,
) -> Result<CollectorTransport, SetupError> {
    let tls = crate::ReloadableTls::from_files(crate::TlsFiles {
        ca_file: ca_file.map(std::path::Path::to_path_buf),
        cert_file: cert_file.map(std::path::Path::to_path_buf),
        key_file: key_file.map(std::path::Path::to_path_buf),
    })?;
    if let Some(interval) = interval {
        tls.reload_every(interval, report_tls_reload)?;
    }
    Ok(CollectorTransport {
        protocol,
        headers,
        tls,
    })
}

/// Install standalone compute-driver logging and OTLP tracing.
#[must_use]
pub fn install_driver_tracing(
    descriptor: ComputeDriverTracing,
    config: DriverTracingConfig<'_>,
) -> DriverTracingHandle {
    let (provider, setup_error) = match config.transport() {
        Ok(transport) => descriptor.provider_for_config(
            config.endpoint,
            DriverProviderConfig {
                transport: &transport,
                service_version: config.service_version,
                gateway_name: config.gateway_name,
                compute_driver: Some(descriptor.compute_driver()),
            },
        ),
        Err(error) => (None, config.endpoint.map(|_| error)),
    };
    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(config.log_level)),
        )
        .with(tracing_subscriber::fmt::layer().with_ansi(config.ansi))
        .with(provider.as_ref().map(|provider| descriptor.layer(provider)))
        .init();

    if let Some(error) = setup_error {
        tracing::error!(%error, "OTLP exporting could not be started");
    } else if let Some(endpoint) = config.endpoint {
        tracing::info!(endpoint, "OTLP exporting enabled");
    }

    DriverTracingHandle { provider }
}

/// Collector settings supplied after a launched driver is already logging.
#[derive(Debug, Clone, Copy)]
pub struct DeferredExportConfig<'a> {
    pub endpoint: &'a str,
    pub protocol: Protocol,
    /// PEM files for an `https://` collector; see [`crate::OtlpTls::from_files`].
    pub ca_file: Option<&'a std::path::Path>,
    pub cert_file: Option<&'a std::path::Path>,
    pub key_file: Option<&'a std::path::Path>,
    /// How often the PEM files are read again, if ever.
    pub tls_reload_interval: Option<std::time::Duration>,
    pub gateway_name: Option<&'a str>,
    pub service_version: &'static str,
    /// Collector request headers in `OTEL_EXPORTER_OTLP_HEADERS` format.
    pub headers: &'a str,
}

impl DeferredExportConfig<'_> {
    /// The collector transport. Its TLS files are read again every
    /// `tls_reload_interval` from now on.
    pub fn transport(&self) -> Result<CollectorTransport, SetupError> {
        driver_transport(
            self.protocol,
            crate::parse_otlp_headers(self.headers),
            [self.ca_file, self.cert_file, self.key_file],
            self.tls_reload_interval,
        )
    }
}

fn report_tls_reload(reload: crate::TlsReload) {
    match reload {
        crate::TlsReload::Applied => tracing::info!("OTLP collector TLS files reloaded"),
        crate::TlsReload::Failed(error) => tracing::warn!(
            %error,
            "OTLP collector TLS files could not be reloaded; keeping the last valid settings"
        ),
        crate::TlsReload::Recovered => {
            tracing::info!("OTLP collector TLS files can be reloaded again");
        }
    }
}

/// The tracer used by the OpenTelemetry layer installed at startup.
struct DeferredTracer {
    slot: Arc<OnceLock<SdkTracer>>,
}

impl Tracer for DeferredTracer {
    type Span = opentelemetry_sdk::trace::Span;

    fn build_with_context(
        &self,
        builder: SpanBuilder,
        parent: &opentelemetry::Context,
    ) -> Self::Span {
        // The layer admits spans only after this slot has been set, and the
        // tracer stays installed for the lifetime of the layer.
        self.slot
            .get()
            .expect("exportable spans require a configured tracer")
            .build_with_context(builder, parent)
    }
}

/// Handle to a launched driver's tracing, whose OTLP export starts later.
///
/// Cloning shares the same exporter slot. The provider shuts down when the
/// last clone drops.
#[derive(Clone)]
pub struct DeferredDriverTracing {
    inner: Arc<DeferredInner>,
}

struct DeferredInner {
    handle: Mutex<DriverTracingHandle>,
    descriptor: ComputeDriverTracing,
    slot: Arc<OnceLock<SdkTracer>>,
}

impl DeferredDriverTracing {
    /// Start exporting spans created from now on. Spans created earlier are
    /// not exported. Later calls are no-ops that return `Ok`, so a retried
    /// configuration never installs a second exporter.
    pub fn enable_export(&self, config: DeferredExportConfig<'_>) -> Result<(), SetupError> {
        use opentelemetry::trace::TracerProvider as _;

        let mut handle = self
            .inner
            .handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if handle.provider.is_some() {
            return Ok(());
        }
        let transport = config.transport()?;
        let descriptor = self.inner.descriptor;
        let provider = descriptor
            .target(
                config.endpoint,
                DriverProviderConfig {
                    transport: &transport,
                    service_version: config.service_version,
                    gateway_name: config.gateway_name,
                    compute_driver: Some(descriptor.compute_driver()),
                },
            )?
            .tracer_provider()?;
        let tracer = provider.tracer(descriptor.service_name());
        if self.inner.slot.set(tracer).is_err() {
            let _ = provider.shutdown();
            return Ok(());
        }
        tracing::info!(endpoint = config.endpoint, "OTLP exporting enabled");
        handle.provider = Some(provider);
        Ok(())
    }
}

/// Install logging for a launched driver with an empty OTLP slot to fill
/// later with [`DeferredDriverTracing::enable_export`].
///
/// Logs go to stderr: a launched driver's stdout carries its start-up result.
#[must_use]
pub fn install_deferred_driver_tracing(
    descriptor: ComputeDriverTracing,
    log_level: &str,
    ansi: bool,
) -> DeferredDriverTracing {
    let slot = Arc::new(OnceLock::new());
    let ready = Arc::clone(&slot);
    // Check readiness at span creation. The dynamic filter also lets an
    // existing callsite start exporting spans after the tracer is installed.
    let filter = filter_fn(crate::is_exportable_span)
        .and(dynamic_filter_fn(move |_, _| ready.get().is_some()));
    let layer = tracing_opentelemetry::layer()
        .with_tracer(DeferredTracer {
            slot: Arc::clone(&slot),
        })
        .with_filter(filter);
    tracing_subscriber::registry()
        .with(layer)
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level)))
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(ansi)
                .with_writer(std::io::stderr),
        )
        .init();
    DeferredDriverTracing {
        inner: Arc::new(DeferredInner {
            handle: Mutex::new(DriverTracingHandle { provider: None }),
            descriptor,
            slot,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_deferred_export_reads_its_tls_files_again_every_interval() {
        let (old, new) = (
            openshell_otel_test_support::TestPki::generate(),
            openshell_otel_test_support::TestPki::generate(),
        );
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, &old.ca_pem).unwrap();
        let interval = std::time::Duration::from_mins(1);
        let transport = DeferredExportConfig {
            endpoint: "https://traces:4317",
            protocol: Protocol::Grpc,
            ca_file: Some(&ca),
            cert_file: None,
            key_file: None,
            tls_reload_interval: Some(interval),
            gateway_name: None,
            service_version: "1.0",
            headers: "",
        }
        .transport()
        .unwrap();

        std::fs::write(&ca, &new.ca_pem).unwrap();
        tokio::time::sleep(interval + interval / 2).await;
        assert!(
            transport.tls.current().ca_pem() == Some(new.ca_pem.as_bytes()),
            "the CA file was not read again"
        );
    }

    #[test]
    fn tracing_macro_derives_identity_from_the_calling_crate() {
        const TRACING: ComputeDriverTracing = crate::compute_driver_tracing!();

        assert_eq!(TRACING.service_name(), "openshell-otel");
        assert_eq!(TRACING.in_process_targets()[1], "openshell_otel");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn driver_provider_exports_with_the_configured_protocol_and_headers() {
        crate::test_environment::Environment::new()
            .remove("OTEL_EXPORTER_OTLP_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_TRACES_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_LOGS_HEADERS")
            .run_async(async {
                const TRACING: ComputeDriverTracing = crate::compute_driver_tracing!();
                let mut collector = openshell_otel_test_support::OtlpHttpTestServer::start().await;
                let (provider, error) = TRACING.provider_for(
                    Some(collector.endpoint()),
                    &CollectorTransport {
                        protocol: Protocol::HttpProtobuf,
                        headers: crate::parse_otlp_headers("authorization=driver"),
                        tls: crate::ReloadableTls::default(),
                    },
                    "1.2.3",
                    Some("test-gateway"),
                    Some("docker"),
                );
                assert!(error.is_none(), "unexpected setup error: {error:?}");
                let provider = provider.expect("provider");
                let flush =
                    openshell_otel_test_support::spawn_trace_export(provider, "driver-span");

                let export = collector.next_export().await;
                assert_eq!(export.path, "/v1/traces");
                assert_eq!(export.headers["authorization"], "driver");
                flush.await.unwrap().expect("flush succeeds");
            })
            .await;
    }

    #[test]
    fn driver_transport_reads_its_tls_files() {
        let pki = openshell_otel_test_support::TestPki::generate();
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, &pki.ca_pem).unwrap();
        let config = |ca_file, key_file| DriverTracingConfig {
            endpoint: Some("https://collector:4317"),
            protocol: Protocol::Grpc,
            ca_file,
            cert_file: None,
            key_file,
            tls_reload_interval: None,
            gateway_name: None,
            service_version: "1.2.3",
            log_level: "info",
            ansi: false,
        };

        let transport = config(Some(&ca), None).transport().unwrap();
        assert_eq!(
            transport.tls.current().ca_pem(),
            Some(pki.ca_pem.as_bytes())
        );
        assert!(matches!(
            config(None, Some(&ca)).transport(),
            Err(SetupError::TlsFiles(crate::TlsFileError::KeyWithoutCert))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_standalone_driver_reads_its_tls_files_again_every_interval() {
        let (old, new) = (
            openshell_otel_test_support::TestPki::generate(),
            openshell_otel_test_support::TestPki::generate(),
        );
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, &old.ca_pem).unwrap();
        let interval = std::time::Duration::from_mins(1);
        let transport = DriverTracingConfig {
            endpoint: Some("https://collector:4317"),
            protocol: Protocol::Grpc,
            ca_file: Some(&ca),
            cert_file: None,
            key_file: None,
            tls_reload_interval: Some(interval),
            gateway_name: None,
            service_version: "1.2.3",
            log_level: "info",
            ansi: false,
        }
        .transport()
        .unwrap();

        std::fs::write(&ca, &new.ca_pem).unwrap();
        tokio::time::sleep(interval + interval / 2).await;
        assert!(
            transport.tls.current().ca_pem() == Some(new.ca_pem.as_bytes()),
            "the CA file was not read again"
        );
    }

    #[tokio::test]
    async fn disabled_stream_tracing_returns_the_original_box() {
        let stream: BoxGrpcStream<()> = Box::pin(futures::stream::empty());
        let original = std::ptr::from_ref(stream.as_ref().get_ref());

        let returned = InProcessRpcTracer::disabled()
            .trace_stream(crate::rpc::WATCH_SANDBOXES, async move { Ok(stream) })
            .await
            .unwrap();

        assert!(std::ptr::eq(original, returned.as_ref().get_ref()));
    }
}
