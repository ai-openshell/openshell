// SPDX-License-Identifier: Apache-2.0

//! Shared file-backed TLS configuration.
//!
//! Polling follows Kubernetes Secret symlink swaps as well as ordinary file
//! replacements. Existing connections keep their authenticated session; updates
//! apply to new handshakes.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::watch;

use crate::transport::{TlsMaterial, TransportError};

pub const RELOAD_INTERVAL: Duration = Duration::from_secs(5);

type PemBundle = [Vec<u8>; 3];
type Builder<T> = fn(&TlsMaterial) -> Result<Arc<T>, TransportError>;

struct Active<T> {
    pem: PemBundle,
    config: Arc<T>,
}

pub struct ReloadingTls<T> {
    paths: [PathBuf; 3],
    build: Builder<T>,
    active: RwLock<Active<T>>,
    changes: watch::Sender<u64>,
}

fn read(paths: &[PathBuf; 3]) -> Result<PemBundle, TransportError> {
    let mut pem = [Vec::new(), Vec::new(), Vec::new()];
    for (path, contents) in paths.iter().zip(&mut pem) {
        *contents = std::fs::read(path).map_err(|error| TransportError::Material {
            path: path.display().to_string(),
            message: error.to_string(),
        })?;
    }
    Ok(pem)
}

impl<T: Send + Sync + 'static> ReloadingTls<T> {
    pub fn from_files(
        certificate: &Path,
        key: &Path,
        ca: &Path,
        build: Builder<T>,
    ) -> Result<Arc<Self>, TransportError> {
        let paths = [
            certificate.to_path_buf(),
            key.to_path_buf(),
            ca.to_path_buf(),
        ];
        let pem = read(&paths)?;
        let config = build(&TlsMaterial::from_pem(&pem[0], &pem[1], &pem[2])?)?;
        let result = Arc::new(Self {
            paths,
            build,
            active: RwLock::new(Active { pem, config }),
            changes: watch::Sender::new(0),
        });
        let weak = Arc::downgrade(&result);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(RELOAD_INTERVAL).await;
                let Some(config) = weak.upgrade() else { return };
                let result = tokio::task::spawn_blocking(move || config.reload()).await;
                match result {
                    Ok(Ok(true)) => tracing::info!("reloaded node-control TLS configuration"),
                    Ok(Ok(false)) => {}
                    Ok(Err(error)) => {
                        tracing::warn!(
                            %error,
                            "TLS reload failed; retaining previous configuration"
                        );
                    }
                    Err(error) => tracing::warn!(%error, "TLS reload task failed"),
                }
            }
        });
        Ok(result)
    }

    pub fn current(&self) -> Arc<T> {
        self.active
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .config
            .clone()
    }

    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Publish only a complete, valid replacement. A second read detects a
    /// Secret replacement during the first read. Never publish raw key data.
    fn reload(&self) -> Result<bool, TransportError> {
        let pem = read(&self.paths)?;
        if pem
            == self
                .active
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pem
        {
            return Ok(false);
        }
        let config = (self.build)(&TlsMaterial::from_pem(&pem[0], &pem[1], &pem[2])?)?;
        if read(&self.paths)? != pem {
            return Err(TransportError::Config(
                "TLS files changed while being read; retrying next interval".into(),
            ));
        }
        *self
            .active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Active { pem, config };
        self.changes.send_modify(|revision| *revision += 1);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{client_config, server_config};
    use rcgen::{BasicConstraints, Certificate, CertificateParams, IsCa, KeyPair};

    struct Authority {
        certificate: Certificate,
        key: KeyPair,
        params: CertificateParams,
    }

    impl Authority {
        fn new() -> Self {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            Self {
                certificate: params.self_signed(&key).unwrap(),
                key,
                params,
            }
        }

        fn issue(&self, name: &str) -> PemBundle {
            let key = KeyPair::generate().unwrap();
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let cert = CertificateParams::new(vec![name.into()])
                .unwrap()
                .signed_by(&key, &issuer)
                .unwrap();
            [
                cert.pem().into_bytes(),
                key.serialize_pem().into_bytes(),
                self.certificate.pem().into_bytes(),
            ]
        }
    }

    fn write(directory: &Path, pem: &PemBundle) -> [PathBuf; 3] {
        let paths = [
            directory.join("tls.crt"),
            directory.join("tls.key"),
            directory.join("ca.crt"),
        ];
        for (path, contents) in paths.iter().zip(pem) {
            std::fs::write(path, contents).unwrap();
        }
        paths
    }

    async fn handshake(
        server: Arc<rustls::ServerConfig>,
        client: Arc<rustls::ClientConfig>,
    ) -> bool {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            openshell_core::net::set_tcp_nodelay_best_effort(&tcp);
            tokio_rustls::TlsAcceptor::from(server)
                .accept(tcp)
                .await
                .is_ok()
        };
        let client = async {
            let tcp = openshell_core::net::connect_tcp_nodelay_best_effort(address)
                .await
                .unwrap();
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            tokio_rustls::TlsConnector::from(client)
                .connect(name, tcp)
                .await
                .is_ok()
        };
        let (server, client) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
        server && client
    }

    #[tokio::test]
    async fn rotation_replaces_credentials_and_trust_but_invalid_updates_preserve_both() {
        let first = Authority::new();
        let second = Authority::new();
        let server_dir = tempfile::tempdir().unwrap();
        let client_dir = tempfile::tempdir().unwrap();
        let paths = write(server_dir.path(), &first.issue("localhost"));
        let server =
            ReloadingTls::from_files(&paths[0], &paths[1], &paths[2], server_config).unwrap();
        let paths = write(client_dir.path(), &first.issue("driver"));
        let client =
            ReloadingTls::from_files(&paths[0], &paths[1], &paths[2], client_config).unwrap();
        let old_client = client.current();
        let mut changes = client.changes();
        assert!(handshake(server.current(), client.current()).await);
        assert!(!client.reload().unwrap());
        assert!(!changes.has_changed().unwrap());

        write(server_dir.path(), &second.issue("localhost"));
        assert!(server.reload().unwrap());
        assert!(!handshake(server.current(), old_client.clone()).await);
        write(client_dir.path(), &second.issue("driver"));
        assert!(client.reload().unwrap());
        changes.changed().await.unwrap();
        assert!(handshake(server.current(), client.current()).await);

        let valid_client = client.current();
        std::fs::write(client_dir.path().join("tls.key"), b"partial update").unwrap();
        assert!(client.reload().is_err());
        assert!(Arc::ptr_eq(&valid_client, &client.current()));
        assert!(!changes.has_changed().unwrap());
        assert!(handshake(server.current(), client.current()).await);

        let mut mismatched = second.issue("driver");
        mismatched[1] = first.issue("driver")[1].clone();
        write(client_dir.path(), &mismatched);
        assert!(client.reload().is_err());
        assert!(Arc::ptr_eq(&valid_client, &client.current()));
    }
}
