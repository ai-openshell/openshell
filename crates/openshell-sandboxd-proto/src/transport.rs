// SPDX-License-Identifier: Apache-2.0

//! Mutually authenticated TLS for `openshell-sandboxd` control connections.
//!
//! Both peers present certificates issued by the deployment's node-control CA.
//! `openshell-sandboxd` admits only client certificates valid for the gateway's
//! DNS name; the gateway admits only server certificates valid for the node's
//! DNS name. All cryptography goes through `openshell-crypto`'s provider.

use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::Stream;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tonic::transport::{Channel, Endpoint};

/// DNS name `openshell-sandboxd` server certificates carry by default.
pub const DEFAULT_NODE_SERVER_NAME: &str = "openshell-sandboxd";
/// DNS name gateway client certificates carry by default.
pub const DEFAULT_GATEWAY_CLIENT_NAME: &str = "openshell-gateway";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("TLS material {path}: {message}")]
    Material { path: String, message: String },
    #[error("TLS configuration: {0}")]
    Config(String),
}

/// PEM-encoded certificate chain, key, and peer CA.
#[derive(Clone)]
pub struct TlsMaterial {
    pub certificates: Vec<CertificateDer<'static>>,
    pub key: Arc<PrivateKeyDer<'static>>,
    pub peer_ca: rustls::RootCertStore,
}

impl TlsMaterial {
    pub fn load(certificate: &Path, key: &Path, peer_ca: &Path) -> Result<Self, TransportError> {
        let read = |path: &Path| {
            std::fs::read(path).map_err(|error| TransportError::Material {
                path: path.display().to_string(),
                message: error.to_string(),
            })
        };
        Self::from_pem(&read(certificate)?, &read(key)?, &read(peer_ca)?)
    }

    pub(crate) fn from_pem(
        certificate: &[u8],
        key: &[u8],
        ca: &[u8],
    ) -> Result<Self, TransportError> {
        let invalid =
            |error: rustls::pki_types::pem::Error| TransportError::Config(error.to_string());
        let certificates = CertificateDer::pem_slice_iter(certificate)
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        let key_der = PrivateKeyDer::from_pem_slice(key).map_err(invalid)?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca) {
            roots
                .add(cert.map_err(invalid)?)
                .map_err(|error| TransportError::Config(error.to_string()))?;
        }
        Self::from_der(certificates, key_der, roots)
    }

    pub fn from_der(
        certificates: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        peer_ca: rustls::RootCertStore,
    ) -> Result<Self, TransportError> {
        if certificates.is_empty() || peer_ca.is_empty() {
            return Err(TransportError::Config(
                "a certificate chain and a peer CA are required".into(),
            ));
        }
        Ok(Self {
            certificates,
            key: Arc::new(key),
            peer_ca,
        })
    }
}

/// Server configuration requiring a client certificate from the peer CA.
pub fn server_config(material: &TlsMaterial) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    let provider = openshell_crypto::tls::configuration_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(material.peer_ca.clone()),
        provider,
    )
    .build()
    .map_err(|error| TransportError::Config(error.to_string()))?;
    let mut config = openshell_crypto::tls::try_server_builder()
        .map_err(|error| TransportError::Config(error.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(material.certificates.clone(), material.key.clone_key())
        .map_err(|error| TransportError::Config(error.to_string()))?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(config))
}

/// Client configuration presenting our certificate and trusting the peer CA.
pub fn client_config(material: &TlsMaterial) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    let mut config = openshell_crypto::tls::try_client_builder()
        .map_err(|error| TransportError::Config(error.to_string()))?
        .with_root_certificates(material.peer_ca.clone())
        .with_client_auth_cert(material.certificates.clone(), material.key.clone_key())
        .map_err(|error| TransportError::Config(error.to_string()))?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(config))
}

/// Whether the authenticated peer's end-entity certificate is valid for `name`.
fn peer_has_name(stream: &TlsStream<TcpStream>, name: &str) -> bool {
    let Some(end_entity) = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
    else {
        return false;
    };
    let Ok(server_name) = ServerName::try_from(name.to_string()) else {
        return false;
    };
    webpki::EndEntityCert::try_from(end_entity)
        .and_then(|certificate| certificate.verify_is_valid_for_subject_name(&server_name))
        .is_ok()
}

/// Accept mutually authenticated TLS connections on `listener`.
///
/// Yields only connections whose client certificate is valid for `client_name`.
/// Handshakes run concurrently and are bounded in time.
pub fn incoming(
    listener: TcpListener,
    config: impl Fn() -> Arc<rustls::ServerConfig> + Send + 'static,
    client_name: String,
) -> impl Stream<Item = Result<TlsStream<TcpStream>, std::io::Error>> {
    let (sender, receiver) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!(%error, "node control accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            openshell_core::net::set_tcp_nodelay_best_effort(&tcp);
            let acceptor = tokio_rustls::TlsAcceptor::from(config());
            let sender = sender.clone();
            let client_name = client_name.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(stream)) if peer_has_name(&stream, &client_name) => {
                        let _ = sender.send(Ok(stream)).await;
                    }
                    Ok(Ok(_)) => {
                        tracing::warn!(
                            %peer,
                            "refused node control client with an unexpected identity"
                        );
                    }
                    Ok(Err(error)) => {
                        tracing::warn!(%peer, %error, "node control TLS handshake failed");
                    }
                    Err(_) => tracing::warn!(%peer, "node control TLS handshake timed out"),
                }
            });
        }
    });
    ReceiverStream(receiver)
}

struct ReceiverStream<T>(tokio::sync::mpsc::Receiver<T>);

impl<T> Stream for ReceiverStream<T> {
    type Item = T;
    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<T>> {
        self.0.poll_recv(context)
    }
}

/// A lazily connected channel to an `openshell-sandboxd` at `address`, verifying
/// its certificate for `server_name`.
pub fn connect(
    address: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    server_name: &str,
) -> Result<Channel, TransportError> {
    let server_name = ServerName::try_from(server_name.to_string())
        .map_err(|error| TransportError::Config(error.to_string()))?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let endpoint = Endpoint::from_shared(format!("http://{address}"))
        .map_err(|error| TransportError::Config(error.to_string()))?
        .connect_timeout(Duration::from_secs(5))
        .tcp_nodelay(true)
        .http2_keep_alive_interval(Duration::from_secs(10))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(true)
        .http2_adaptive_window(true);
    Ok(
        endpoint.connect_with_connector_lazy(tower::service_fn(move |_: tonic::transport::Uri| {
            let connector = connector.clone();
            let server_name = server_name.clone();
            async move {
                let tcp = openshell_core::net::connect_tcp_nodelay_best_effort(address).await?;
                let tls = connector.connect(server_name, tcp).await?;
                Ok::<_, std::io::Error>(TokioIo::new(tls))
            }
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    struct Pki {
        ca: rcgen::Certificate,
        ca_params: CertificateParams,
        ca_key: KeyPair,
    }

    impl Pki {
        fn new() -> Self {
            let ca_key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(DnType::CommonName, "test node CA");
            let ca = params.self_signed(&ca_key).unwrap();
            Self {
                ca,
                ca_params: params,
                ca_key,
            }
        }

        fn issue(&self, name: &str) -> TlsMaterial {
            let key = KeyPair::generate().unwrap();
            let params = CertificateParams::new(vec![name.to_string()]).unwrap();
            let issuer = rcgen::Issuer::from_params(&self.ca_params, &self.ca_key);
            let certificate = params.signed_by(&key, &issuer).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(self.ca.der().clone()).unwrap();
            TlsMaterial::from_der(
                vec![certificate.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                roots,
            )
            .unwrap()
        }
    }

    async fn handshake(server: TlsMaterial, client: TlsMaterial, server_name: &str) -> bool {
        use futures::StreamExt as _;
        openshell_crypto::tls::ensure_default_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut accepted = Box::pin(incoming(
            listener,
            {
                let config = server_config(&server).unwrap();
                move || config.clone()
            },
            DEFAULT_GATEWAY_CLIENT_NAME.to_string(),
        ));
        let connector = tokio_rustls::TlsConnector::from(client_config(&client).unwrap());
        let name = ServerName::try_from(server_name.to_string()).unwrap();
        let client_side = tokio::spawn(async move {
            let tcp = openshell_core::net::connect_tcp_nodelay_best_effort(address)
                .await
                .unwrap();
            connector.connect(name, tcp).await.is_ok()
        });
        let server_side = tokio::time::timeout(Duration::from_millis(500), accepted.next()).await;
        let _ = client_side.await;
        matches!(server_side, Ok(Some(Ok(_))))
    }

    #[tokio::test]
    async fn only_the_gateway_identity_from_the_node_ca_is_admitted() {
        let pki = Pki::new();
        assert!(
            handshake(
                pki.issue(DEFAULT_NODE_SERVER_NAME),
                pki.issue(DEFAULT_GATEWAY_CLIENT_NAME),
                DEFAULT_NODE_SERVER_NAME
            )
            .await
        );
        assert!(
            !handshake(
                pki.issue(DEFAULT_NODE_SERVER_NAME),
                pki.issue(DEFAULT_GATEWAY_CLIENT_NAME),
                "another-node-name",
            )
            .await
        );
        assert!(
            !handshake(
                pki.issue(DEFAULT_NODE_SERVER_NAME),
                pki.issue("some-other-workload"),
                DEFAULT_NODE_SERVER_NAME
            )
            .await
        );
        let foreign = Pki::new();
        let mut client = foreign.issue(DEFAULT_GATEWAY_CLIENT_NAME);
        client.peer_ca = pki.issue(DEFAULT_NODE_SERVER_NAME).peer_ca;
        assert!(
            !handshake(
                pki.issue(DEFAULT_NODE_SERVER_NAME),
                client,
                DEFAULT_NODE_SERVER_NAME
            )
            .await
        );
    }
}
