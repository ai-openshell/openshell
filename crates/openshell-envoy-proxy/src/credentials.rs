// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::time::Duration;

use openshell_sdk::{AuthConfig, ClientConfig, ClientIdentity};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tokio::io::AsyncReadExt as _;
use tonic::Status;

use crate::config::ProxyConfig;

const MAX_FILE_BYTES: usize = 1024 * 1024;
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(5);

// Deliberately does not implement Debug: these bytes include private credentials.
#[derive(PartialEq, Eq)]
pub struct Credentials {
    ca: Option<Vec<u8>>,
    cert: Option<Vec<u8>>,
    key: Option<Vec<u8>>,
    token: Option<Vec<u8>>,
}

async fn read_file(path: &Path) -> Result<Vec<u8>, Status> {
    if !tokio::fs::metadata(path).await.is_ok_and(|m| m.is_file()) {
        return Err(Status::unavailable("credential must be a regular file"));
    }
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| Status::unavailable("credential file unavailable"))?;
    if !file.metadata().await.is_ok_and(|m| m.is_file()) {
        return Err(Status::unavailable("credential must be a regular file"));
    }
    let mut contents = Vec::new();
    file.take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut contents)
        .await
        .map_err(|_| Status::unavailable("credential file unavailable"))?;
    if contents.len() > MAX_FILE_BYTES {
        return Err(Status::unavailable("credential file too large"));
    }
    Ok(contents)
}

async fn resolve(paths: &[&Path]) -> Result<Vec<PathBuf>, Status> {
    let mut resolved = Vec::with_capacity(paths.len());
    for path in paths {
        resolved.push(
            tokio::fs::canonicalize(path)
                .await
                .map_err(|_| Status::unavailable("credential file unavailable"))?,
        );
    }
    Ok(resolved)
}

impl Credentials {
    pub(crate) async fn load(cfg: &ProxyConfig) -> Result<Self, Status> {
        tokio::time::timeout(Duration::from_secs(5), Self::read(cfg))
            .await
            .map_err(|_| Status::unavailable("credential read timed out"))?
    }

    async fn read(cfg: &ProxyConfig) -> Result<Self, Status> {
        let fields = [
            cfg.gateway_ca.as_deref(),
            cfg.discovery_client_cert.as_deref(),
            cfg.discovery_client_key.as_deref(),
            cfg.discovery_token_file.as_deref(),
        ];
        let paths: Vec<_> = fields.iter().flatten().copied().collect();
        let resolved = resolve(&paths).await?;
        let mut contents = Vec::with_capacity(paths.len());
        for path in &resolved {
            contents.push(read_file(path).await?);
        }
        // Secret projections replace ..data atomically. Reject a rotation
        // observed during the read rather than accepting mixed generations.
        if resolve(&paths).await? != resolved {
            return Err(Status::unavailable("credentials changed while reading"));
        }
        let mut contents = contents.into_iter();
        let mut next = |field: Option<&Path>| field.and_then(|_| contents.next());
        let value = Self {
            ca: next(fields[0]),
            cert: next(fields[1]),
            key: next(fields[2]),
            token: next(fields[3]),
        };
        value.client_config(cfg)?;
        Ok(value)
    }

    pub(crate) fn client_config(&self, cfg: &ProxyConfig) -> Result<ClientConfig, Status> {
        let mut client = ClientConfig::new(&cfg.gateway_endpoint);
        client.ca_cert.clone_from(&self.ca);
        if let Some(ca) = &self.ca {
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(ca) {
                roots
                    .add(cert.map_err(|_| Status::unavailable("invalid gateway CA"))?)
                    .map_err(|_| Status::unavailable("invalid gateway CA"))?;
            }
            if roots.is_empty() {
                return Err(Status::unavailable("empty gateway CA"));
            }
        }
        if let (Some(cert), Some(key)) = (&self.cert, &self.key) {
            let chain = CertificateDer::pem_slice_iter(cert)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Status::unavailable("invalid discovery certificate"))?;
            let private_key = PrivateKeyDer::from_pem_slice(key)
                .map_err(|_| Status::unavailable("invalid discovery private key"))?;
            let signer = openshell_crypto::tls::any_supported_signing_key(&private_key)
                .map_err(|_| Status::unavailable("invalid discovery private key"))?;
            rustls::sign::CertifiedKey::new(chain, signer)
                .keys_match()
                .map_err(|_| Status::unavailable("discovery certificate and key do not match"))?;
            client.client_identity = Some(ClientIdentity::new(cert.clone(), key.clone()));
        }
        if let Some(bytes) = &self.token {
            let token = std::str::from_utf8(bytes)
                .map_err(|_| Status::unavailable("invalid token encoding"))?
                .trim();
            if token.is_empty() {
                return Err(Status::unavailable("empty discovery token"));
            }
            client.auth = Some(AuthConfig::oidc(token));
        }
        Ok(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ProxyConfig {
        ProxyConfig::parse_and_validate(
            br#"{"gateway_endpoint":"https://localhost","workspace":"default"}"#,
        )
        .unwrap()
    }

    fn identity(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        let key =
            openshell_crypto::pki::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(dir.join("tls.crt"), key.cert.pem()).unwrap();
        std::fs::write(dir.join("tls.key"), key.key_pair.serialize_pem().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn mismatched_keys_and_bounded_invalid_updates_are_transient() {
        let dir = tempfile::tempdir().unwrap();
        identity(dir.path());
        let mut cfg = config();
        cfg.discovery_client_cert = Some(dir.path().join("tls.crt"));
        cfg.discovery_client_key = Some(dir.path().join("tls.key"));
        assert!(Credentials::load(&cfg).await.is_ok());
        let replacement = openshell_crypto::pki::generate_keypair().unwrap();
        std::fs::write(
            cfg.discovery_client_key.as_ref().unwrap(),
            replacement.serialize_pem().unwrap(),
        )
        .unwrap();
        let error = Credentials::load(&cfg).await.err().unwrap();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert!(!error.message().contains("PRIVATE KEY"));

        let mut cfg = config();
        cfg.discovery_token_file = Some(dir.path().join("token"));
        std::fs::write(
            cfg.discovery_token_file.as_ref().unwrap(),
            vec![b'x'; MAX_FILE_BYTES + 1],
        )
        .unwrap();
        assert_eq!(
            Credentials::load(&cfg).await.err().unwrap().code(),
            tonic::Code::Unavailable
        );
        std::fs::write(cfg.discovery_token_file.as_ref().unwrap(), " ").unwrap();
        assert!(Credentials::load(&cfg).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn projected_secret_rotation_reloads_a_consistent_identity() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        identity(&dir.path().join("generation-a"));
        identity(&dir.path().join("generation-b"));
        symlink("generation-a", dir.path().join("..data")).unwrap();
        symlink("..data/tls.crt", dir.path().join("tls.crt")).unwrap();
        symlink("..data/tls.key", dir.path().join("tls.key")).unwrap();
        let mut cfg = config();
        cfg.discovery_client_cert = Some(dir.path().join("tls.crt"));
        cfg.discovery_client_key = Some(dir.path().join("tls.key"));
        let first = Credentials::load(&cfg).await.unwrap();
        symlink("generation-b", dir.path().join("..next")).unwrap();
        std::fs::rename(dir.path().join("..next"), dir.path().join("..data")).unwrap();
        let second = Credentials::load(&cfg).await.unwrap();
        assert!(first != second);
        assert_eq!(
            second
                .client_config(&cfg)
                .unwrap()
                .client_identity
                .unwrap()
                .certificate,
            std::fs::read(dir.path().join("generation-b/tls.crt")).unwrap()
        );
    }
}
