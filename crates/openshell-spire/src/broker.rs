// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! SPIFFE Broker API JWT profile with attested Kubernetes objects or node-local processes.

use crate::{configuration_failure, identity_rejected};
use hyper_util::rt::TokioIo;
use openshell_core::config::SpiffeBrokerConfig;
use openshell_core::sandbox_identity::{SandboxIdentityAssertion, SandboxWorkloadReference};
use openshell_core::token_grant_failure::{
    TokenGrantFailure, TokenGrantFailureKind, TokenGrantStage, WORKLOAD_IDENTITY_CALL_TIMEOUT,
};
use prost::Message;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use std::{collections::HashMap, sync::Arc};
use tonic::{
    Request,
    transport::{Channel, Endpoint},
};

// JWT profile and KubernetesObjectReference fields from
// spiffe/spiffe standards/brokerapi.proto.
#[derive(Clone, PartialEq, Message)]
struct AnyReference {
    #[prost(string, tag = "1")]
    type_url: String,
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
}
#[derive(Clone, PartialEq, Message)]
struct WorkloadReference {
    #[prost(message, optional, tag = "1")]
    reference: Option<AnyReference>,
}
#[derive(Clone, PartialEq, Message)]
struct WorkloadPidReference {
    #[prost(int32, tag = "1")]
    pid: i32,
}
#[derive(Clone, PartialEq, Message)]
struct ObjectType {
    #[prost(string, tag = "1")]
    plural: String,
    #[prost(string, tag = "2")]
    group: String,
}
#[derive(Clone, PartialEq, Message)]
struct ObjectKey {
    #[prost(string, tag = "1")]
    namespace: String,
    #[prost(string, tag = "2")]
    name: String,
}
#[derive(Clone, PartialEq, Message)]
struct ObjectReference {
    #[prost(message, optional, tag = "1")]
    r#type: Option<ObjectType>,
    #[prost(message, optional, tag = "2")]
    key: Option<ObjectKey>,
    #[prost(string, tag = "3")]
    uid: String,
}
#[derive(Clone, PartialEq, Message)]
struct FetchRequest {
    #[prost(message, optional, tag = "1")]
    reference: Option<WorkloadReference>,
    #[prost(string, repeated, tag = "2")]
    audience: Vec<String>,
    #[prost(string, tag = "3")]
    spiffe_id: String,
}
#[derive(Clone, PartialEq, Message)]
struct JwtSvid {
    #[prost(string, tag = "1")]
    spiffe_id: String,
    #[prost(string, tag = "2")]
    svid: String,
    #[prost(string, tag = "3")]
    hint: String,
}
#[derive(Clone, PartialEq, Message)]
struct FetchResponse {
    #[prost(message, repeated, tag = "1")]
    svids: Vec<JwtSvid>,
}
#[derive(Clone, PartialEq, Message)]
struct BundlesRequest {
    #[prost(message, optional, tag = "1")]
    reference: Option<WorkloadReference>,
}
#[derive(Clone, PartialEq, Message)]
struct BundlesResponse {
    #[prost(map = "string, bytes", tag = "1")]
    bundles: HashMap<String, Vec<u8>>,
}

fn failure(kind: TokenGrantFailureKind) -> TokenGrantFailure {
    TokenGrantFailure::new(kind, TokenGrantStage::WorkloadIdentity)
}

fn workload_failure(error: spiffe::WorkloadApiError) -> TokenGrantFailure {
    use spiffe::WorkloadApiError;
    failure(match error {
        WorkloadApiError::Endpoint(_) => TokenGrantFailureKind::Configuration,
        WorkloadApiError::NoIdentityIssued | WorkloadApiError::PermissionDenied(_) => {
            TokenGrantFailureKind::WorkloadIdentityRejected
        }
        WorkloadApiError::Transport(spiffe::transport::TransportError::Status(status)) => {
            return status_failure(status);
        }
        WorkloadApiError::Transport(spiffe::transport::TransportError::Tonic(_)) => {
            TokenGrantFailureKind::Unavailable
        }
        _ => TokenGrantFailureKind::Unclassified,
    })
}

fn transport_failure(error: &(dyn std::error::Error + 'static)) -> TokenGrantFailure {
    let mut cause = Some(error);
    while let Some(error) = cause {
        if error.downcast_ref::<rustls::Error>().is_some() {
            return identity_rejected();
        }
        // io::Error does not expose its contained error through source on
        // every platform. Inspect it explicitly for TLS handshake failures.
        if let Some(inner) = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            && inner.downcast_ref::<rustls::Error>().is_some()
        {
            return identity_rejected();
        }
        cause = error.source();
    }
    failure(TokenGrantFailureKind::Unavailable)
}
fn status_failure(status: tonic::Status) -> TokenGrantFailure {
    failure(match status.code() {
        tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
            TokenGrantFailureKind::WorkloadIdentityRejected
        }
        tonic::Code::DeadlineExceeded => TokenGrantFailureKind::Timeout,
        tonic::Code::Unavailable => TokenGrantFailureKind::Unavailable,
        tonic::Code::InvalidArgument | tonic::Code::Unimplemented => {
            TokenGrantFailureKind::Configuration
        }
        _ => TokenGrantFailureKind::Unclassified,
    })
}
fn request<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert("broker.spiffe.io", "true".parse().expect("static metadata"));
    request
}

/// The reference is derived only from the driver's immutable identity retained
/// by the gateway, not mutable workload labels or caller-provided selectors.
fn reference(
    workload: SandboxWorkloadReference<'_>,
    endpoint: &str,
) -> Result<WorkloadReference, TokenGrantFailure> {
    let reference = match workload {
        SandboxWorkloadReference::Kubernetes(runtime) => kubernetes_reference(runtime)?,
        SandboxWorkloadReference::LocalProcess(pid) => {
            // A numeric PID identifies a workload only on the agent's own node.
            if !endpoint
                .strip_prefix("unix:")
                .is_some_and(|path| std::path::Path::new(path).is_absolute())
            {
                return Err(configuration_failure());
            }
            AnyReference {
                type_url: "type.googleapis.com/spiffe.broker.WorkloadPIDReference".into(),
                value: WorkloadPidReference {
                    pid: i32::try_from(pid.get()).map_err(|_| configuration_failure())?,
                }
                .encode_to_vec(),
            }
        }
    };
    Ok(WorkloadReference {
        reference: Some(reference),
    })
}

fn kubernetes_reference(runtime: &str) -> Result<AnyReference, TokenGrantFailure> {
    let parts: Vec<_> = runtime
        .strip_prefix("kubernetes://")
        .ok_or_else(configuration_failure)?
        .split('/')
        .collect();
    let [namespace, uid, component] = parts.as_slice() else {
        return Err(configuration_failure());
    };
    if namespace.is_empty() || component.is_empty() || uid.parse::<uuid::Uuid>().is_err() {
        return Err(configuration_failure());
    }
    Ok(AnyReference {
        type_url: "type.googleapis.com/spiffe.broker.KubernetesObjectReference".into(),
        value: ObjectReference {
            r#type: Some(ObjectType {
                plural: "sandboxes".into(),
                group: "agents.x-k8s.io".into(),
            }),
            // Kubernetes UIDs are cluster-unique. SPIRE resolves this UID itself;
            // an object recreated with the same name cannot satisfy the reference.
            key: None,
            uid: (*uid).to_string(),
        }
        .encode_to_vec(),
    })
}

async fn channel(
    config: &SpiffeBrokerConfig,
    endpoint: &str,
) -> Result<Channel, TokenGrantFailure> {
    use openshell_crypto::tls::spiffe::ServerIdentity;
    let (server_id, identity) = match (&config.server_spiffe_id, &config.server_spiffe_id_prefix) {
        (Some(id), None) => (id, ServerIdentity::Exact(id.clone())),
        (None, Some(prefix)) => (prefix, ServerIdentity::PathPrefix(prefix.clone())),
        _ => return Err(configuration_failure()),
    };
    let workload_endpoint = format!("unix:{}", config.workload_api_socket_path);
    let workload = spiffe::WorkloadApiClient::connect_to(workload_endpoint)
        .await
        .map_err(workload_failure)?;
    // Fetch afresh at every acquisition. Neither client credentials nor trust
    // bundles are pinned across their Workload API rotation.
    let context = workload
        .fetch_x509_context()
        .await
        .map_err(workload_failure)?;
    let svid = context.default_svid().ok_or_else(identity_rejected)?;
    let domain = spiffe::TrustDomain::new(
        openshell_spiffe::trust_domain(server_id).ok_or_else(configuration_failure)?,
    )
    .map_err(|_| configuration_failure())?;
    let bundle = context
        .bundle_set()
        .get(&domain)
        .ok_or_else(identity_rejected)?;
    let mut roots = RootCertStore::empty();
    for cert in bundle.authorities() {
        roots
            .add(CertificateDer::from(cert.as_ref().to_vec()))
            .map_err(|_| identity_rejected())?;
    }
    let chain = svid
        .cert_chain()
        .iter()
        .map(|cert| CertificateDer::from(cert.as_ref().to_vec()))
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        svid.private_key().as_ref().to_vec(),
    ));
    let mut tls = openshell_crypto::tls::try_client_builder()
        .map_err(|_| configuration_failure())?
        .dangerous()
        .with_custom_certificate_verifier(
            openshell_crypto::tls::spiffe::server_verifier_with_identity(roots, identity),
        )
        .with_client_auth_cert(chain, key)
        .map_err(|_| configuration_failure())?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    #[cfg(target_os = "linux")]
    if let Some(path) = endpoint.strip_prefix("unix:") {
        let path = std::path::PathBuf::from(path);
        let workload_api_socket = std::path::PathBuf::from(&config.workload_api_socket_path);
        return Endpoint::from_static("http://broker.invalid")
            .connect_with_connector(tower::service_fn(move |_| {
                let connector = connector.clone();
                let path = path.clone();
                let workload_api_socket = workload_api_socket.clone();
                async move {
                    let socket = tokio::net::UnixStream::connect(path).await?;
                    let workload_api = tokio::net::UnixStream::connect(workload_api_socket).await?;
                    verify_broker_peer(&socket, &workload_api)?;
                    broker_tls(connector, socket).await
                }
            }))
            .await
            .map_err(|error| transport_failure(&error));
    }
    let uri: http::Uri = endpoint.parse().map_err(|_| configuration_failure())?;
    let host = uri
        .host()
        .ok_or_else(configuration_failure)?
        .trim_matches(['[', ']'])
        .to_string();
    let port = uri.port_u16().unwrap_or(443);
    Endpoint::from_static("http://broker.invalid")
        .connect_with_connector(tower::service_fn(move |_| {
            let connector = connector.clone();
            let host = host.clone();
            async move {
                let tcp =
                    openshell_core::net::connect_tcp_nodelay_best_effort((host.as_str(), port))
                        .await?;
                broker_tls(connector, tcp).await
            }
        }))
        .await
        .map_err(|error| transport_failure(&error))
}

#[cfg(target_os = "linux")]
fn verify_broker_peer(
    broker: &tokio::net::UnixStream,
    workload_api: &tokio::net::UnixStream,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    // SPIRE Agent creates both listeners. Bind the broker connection to the
    // process behind the protected Workload API socket that supplies our trust
    // bundles. A broker-only forwarding proxy has different peer credentials.
    let pid = broker
        .peer_cred()?
        .pid()
        .filter(|pid| *pid > 0)
        .ok_or_else(denied)?;
    if workload_api.peer_cred()?.pid() != Some(pid) {
        return Err(denied());
    }
    // A mounted agent socket in another PID namespace would give a numeric
    // workload reference a different meaning.
    let agent = std::fs::metadata(format!("/proc/{pid}/ns/pid"))?;
    let gateway = std::fs::metadata("/proc/self/ns/pid")?;
    if (agent.dev(), agent.ino()) != (gateway.dev(), gateway.ino()) {
        return Err(denied());
    }
    Ok(())
}

// SPIRE uses the same mutually authenticated listener on TCP and Unix sockets.
async fn broker_tls<S>(
    connector: tokio_rustls::TlsConnector,
    socket: S,
) -> std::io::Result<TokioIo<tokio_rustls::client::TlsStream<S>>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let stream = connector
        .connect(
            ServerName::try_from("broker.invalid").expect("static name"),
            socket,
        )
        .await?;
    Ok(TokioIo::new(stream))
}

pub async fn fetch(
    config: &SpiffeBrokerConfig,
    endpoint: &str,
    workload: SandboxWorkloadReference<'_>,
    expected: &str,
    audience: &str,
) -> Result<SandboxIdentityAssertion, TokenGrantFailure> {
    let reference = reference(workload, endpoint)?;
    tokio::time::timeout(WORKLOAD_IDENTITY_CALL_TIMEOUT, async {
        let mut grpc = tonic::client::Grpc::new(channel(config, endpoint).await?);
        grpc.ready()
            .await
            .map_err(|_| failure(TokenGrantFailureKind::Unavailable))?;
        let response: tonic::Response<FetchResponse> = grpc
            .unary(
                request(FetchRequest {
                    reference: Some(reference.clone()),
                    audience: vec![audience.to_string()],
                    spiffe_id: expected.to_string(),
                }),
                http::uri::PathAndQuery::from_static("/spiffe.broker.API/FetchJWTSVID"),
                tonic_prost::ProstCodec::default(),
            )
            .await
            .map_err(status_failure)?;
        let response = response.into_inner();
        let [svid] = response.svids.as_slice() else {
            return Err(identity_rejected());
        };
        if svid.spiffe_id != expected {
            return Err(identity_rejected());
        }
        grpc.ready()
            .await
            .map_err(|_| failure(TokenGrantFailureKind::Unavailable))?;
        let mut stream: tonic::Streaming<BundlesResponse> = grpc
            .server_streaming(
                request(BundlesRequest {
                    reference: Some(reference),
                }),
                http::uri::PathAndQuery::from_static("/spiffe.broker.API/SubscribeToJWTBundles"),
                tonic_prost::ProstCodec::default(),
            )
            .await
            .map_err(status_failure)?
            .into_inner();
        let bundles = stream
            .message()
            .await
            .map_err(status_failure)?
            .ok_or_else(identity_rejected)?;
        let domain = spiffe::TrustDomain::new(
            openshell_spiffe::trust_domain(expected).ok_or_else(configuration_failure)?,
        )
        .map_err(|_| configuration_failure())?;
        let bundle = spiffe::JwtBundle::from_jwt_authorities(
            domain.clone(),
            bundles
                .bundles
                .get(&domain.id_string())
                .ok_or_else(identity_rejected)?,
        )
        .map_err(|_| identity_rejected())?;
        let mut set = spiffe::JwtBundleSet::new();
        set.add_bundle(bundle);
        openshell_crypto::install_jwt_provider();
        let verified = spiffe::JwtSvid::parse_and_validate(&svid.svid, &set, &[audience])
            .map_err(|_| identity_rejected())?;
        if verified.spiffe_id().to_string() != expected {
            return Err(identity_rejected());
        }
        Ok(SandboxIdentityAssertion {
            identity: expected.to_string(),
            token: svid.svid.clone(),
            expires_at: verified.claims().exp(),
        })
    })
    .await
    .map_err(|_| failure(TokenGrantFailureKind::Timeout))?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permanent_identity_failures_are_distinct_from_connection_failures() {
        assert_eq!(
            workload_failure(spiffe::WorkloadApiError::NoIdentityIssued).kind(),
            TokenGrantFailureKind::WorkloadIdentityRejected
        );
        let tls = std::io::Error::other(rustls::Error::General("test rejection".into()));
        assert_eq!(
            transport_failure(&tls).kind(),
            TokenGrantFailureKind::WorkloadIdentityRejected
        );
        let unavailable = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(
            transport_failure(&unavailable).kind(),
            TokenGrantFailureKind::Unavailable
        );
    }
    #[test]
    fn only_driver_authenticated_kubernetes_uid_references_are_accepted() {
        for runtime in [
            "",
            "docker://container",
            "kubernetes://ns/not-a-uid/component",
            "kubernetes://ns/3d185166-01ad-4696-8d7c-ac315d4c01e3/",
        ] {
            assert!(kubernetes_reference(runtime).is_err());
        }
        let reference =
            kubernetes_reference("kubernetes://ns/3d185166-01ad-4696-8d7c-ac315d4c01e3/component")
                .unwrap();
        let object = ObjectReference::decode(reference.value.as_slice()).unwrap();
        assert_eq!(object.uid, "3d185166-01ad-4696-8d7c-ac315d4c01e3");
        assert!(object.key.is_none());
    }
    #[test]
    fn process_references_use_the_broker_pid_field_only_over_a_local_socket() {
        let workload =
            SandboxWorkloadReference::LocalProcess(std::num::NonZeroU32::new(412).unwrap());
        assert!(reference(workload, "https://127.0.0.1").is_err());
        assert!(reference(workload, "unix:relative").is_err());
        let encoded = reference(workload, "unix:/run/spire/broker.sock")
            .unwrap()
            .reference
            .unwrap();
        assert_eq!(
            encoded.type_url,
            "type.googleapis.com/spiffe.broker.WorkloadPIDReference"
        );
        assert_eq!(
            WorkloadPidReference::decode(encoded.value.as_slice())
                .unwrap()
                .pid,
            412
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn local_broker_and_workload_api_must_have_the_same_peer() {
        use std::os::linux::net::SocketAddrExt as _;
        use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
        use std::process::Stdio;

        const RELAY_ADDRESS: &str = "OPENSHELL_TEST_BROKER_RELAY_ADDRESS";
        if let Ok(name) = std::env::var(RELAY_ADDRESS) {
            let address = SocketAddr::from_abstract_name(name).unwrap();
            let mut socket = UnixStream::connect_addr(&address).unwrap();
            // Keep the relay alive until the parent has read its peer credentials.
            assert_eq!(std::io::Read::read(&mut socket, &mut [0]).unwrap(), 0);
            return;
        }

        let (broker, workload_api) = tokio::net::UnixStream::pair().unwrap();
        verify_broker_peer(&broker, &workload_api).unwrap();
        let name = format!("openshell-broker-test-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(&name).unwrap();
        let listener = UnixListener::bind_addr(&address).unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(listener).unwrap();
        let mut relay = tokio::process::Command::new(std::env::current_exe().unwrap())
            .arg("local_broker_and_workload_api_must_have_the_same_peer")
            .env(RELAY_ADDRESS, name)
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        assert_eq!(
            verify_broker_peer(&socket, &workload_api)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        drop(socket);
        assert!(relay.wait().await.unwrap().success());
    }
}
