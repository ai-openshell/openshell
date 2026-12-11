// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Launch authentication on the existing runtime-initiated control connection.
//! TLS authenticates the supervisor before either launch credential is sent.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openshell_core::jwt::{
    MAX_SESSION_CLOCK_LEEWAY, SandboxId, SandboxRuntimeIdentity, SessionJwtIssuer,
    SessionJwtVerifier, SessionTokenProfile, SessionVerificationKey, SystemJwtClock,
};
use openshell_isolation_interface::contract::BoundaryDuplexStream;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::boundary_protocol::{BoundaryConfig, generate_sandbox_tls_material};

pub const SERVER_FILE: &str = "runtime-launch.json";
pub const SERVER_ENV: &str = "OPENSHELL_RUNTIME_LAUNCH_FILE";
pub const TOKEN_ENV: &str = "OPENSHELL_JOIN_TOKEN";
pub const ADDRESS_ENV: &str = "OPENSHELL_SUPERVISOR_ADDRESS";
pub const ENV_KEYS: [(&str, &str); 2] = [
    (TOKEN_ENV, "join-token"),
    (ADDRESS_ENV, "supervisor-address"),
];
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_AUTH_BYTES: usize = 16384;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Small protected launch capability, consumed before workload execution.
/// Contains no workload configuration. Deliberately has no Debug implementation.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub address: String,
    pub join_token: String,
}

/// Trusted launch envelope: the pin authenticates TLS before the bearer is sent.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinToken {
    server_name: String,
    ca_digest: [u8; 32],
    token: String,
    route: String,
    /// Join token expiry (Unix seconds). The runtime retries until then.
    expires_at: i64,
}

/// Supervisor-only immutable launch material, persisted by the compute driver.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinServerConfig {
    pub config: BoundaryConfig,
    pub verification_key: SessionVerificationKey,
    pub signing_key_pem: String,
    pub token_id: String,
    pub certificate_pem: String,
    pub private_key_pem: String,
    /// Original Join token string for idempotent same-generation retries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_token: Option<String>,
}

/// Supervisor-side join material minted before `BoundaryConfig` is finalized.
#[derive(Clone)]
pub struct PendingJoinServer {
    pub verification_key: SessionVerificationKey,
    pub signing_key_pem: String,
    pub token_id: String,
    pub certificate_pem: String,
    pub private_key_pem: String,
    pub client_tls: crate::boundary_protocol::SandboxTlsClientConfig,
    pub join_token: String,
}

impl PendingJoinServer {
    pub fn finish(self, config: BoundaryConfig) -> JoinServerConfig {
        JoinServerConfig {
            config,
            verification_key: self.verification_key,
            signing_key_pem: self.signing_key_pem,
            token_id: self.token_id,
            certificate_pem: self.certificate_pem,
            private_key_pem: self.private_key_pem,
            join_token: Some(self.join_token),
        }
    }
}

/// Driver-private recovery record. Only `credentials` is staged for the runtime.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub credentials: Credentials,
    pub server: JoinServerConfig,
}
impl Launch {
    pub fn provision(
        config: BoundaryConfig,
        address: String,
        route: String,
        join_ttl: Duration,
    ) -> Result<Self, String> {
        let (credentials, server) = provision(config, address, route, join_ttl)?;
        Ok(Self {
            credentials,
            server,
        })
    }
}

/// Mint a Join token and supervisor join material before `BoundaryConfig` is finalized.
pub fn provision_pending(
    identity: &SandboxRuntimeIdentity,
    session_id: openshell_core::sandbox_session::SandboxSessionId,
    gateway_id: &str,
    address: String,
    route: String,
    join_ttl: Duration,
) -> Result<(Credentials, PendingJoinServer), String> {
    let tls = generate_sandbox_tls_material(session_id).map_err(|error| error.to_string())?;
    let key = openshell_crypto::pki::generate_jwt_keypair().map_err(|error| error.to_string())?;
    let signing_key_pem = key.serialize_pem().map_err(|error| error.to_string())?;
    let verification_key = SessionVerificationKey {
        key_id: "runtime-launch".into(),
        public_key_pem: key.public_key_pem().into_bytes(),
    };
    let issuer = SessionJwtIssuer::from_ed25519_pem(
        signing_key_pem.as_bytes(),
        &verification_key.key_id,
        gateway_id,
        None,
        Arc::new(SystemJwtClock),
    )
    .map_err(|error| error.to_string())?;
    let token = issuer
        .mint_join_token(identity, join_ttl)
        .map_err(|error| error.to_string())?;
    let ca = CertificateDer::from_pem_slice(tls.trust_anchor_pem.as_bytes())
        .map_err(|_| "decode join trust anchor")?;
    let join_token = JoinToken {
        server_name: tls.server_name.clone(),
        ca_digest: openshell_crypto::sha256(ca.as_ref()).map_err(|error| error.to_string())?,
        token: token.token.expose_secret().to_string(),
        route,
        expires_at: token.expires_at,
    };
    let join_token = format!(
        "OSJOIN1.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&join_token).map_err(|_| "encode Join token")?)
    );
    Ok((
        Credentials {
            address,
            join_token: join_token.clone(),
        },
        PendingJoinServer {
            verification_key,
            signing_key_pem,
            token_id: token.token_id.to_string(),
            certificate_pem: format!("{}{}", tls.certificate_chain_pem, tls.trust_anchor_pem),
            private_key_pem: tls.private_key_pem,
            client_tls: crate::boundary_protocol::SandboxTlsClientConfig {
                server_name: tls.server_name,
                trust_anchor_pem: tls.trust_anchor_pem,
            },
            join_token,
        },
    ))
}

pub fn provision(
    config: BoundaryConfig,
    address: String,
    route: String,
    join_ttl: Duration,
) -> Result<(Credentials, JoinServerConfig), String> {
    let runtime_identity = identity(&config)?;
    let (credentials, pending) = provision_pending(
        &runtime_identity,
        config.session_id,
        &config.gateway_id,
        address,
        route,
        join_ttl,
    )?;
    Ok((credentials, pending.finish(config)))
}

fn identity(config: &BoundaryConfig) -> Result<SandboxRuntimeIdentity, String> {
    Ok(SandboxRuntimeIdentity {
        sandbox_id: SandboxId::parse(config.boundary_id.clone())
            .map_err(|error| error.to_string())?,
        runtime_generation: openshell_core::sandbox_generation::SandboxGenerationId::parse(
            config.generation.clone(),
        )
        .map_err(|error| error.to_string())?,
        auth_epoch: config.auth_epoch,
    })
}

/// Gateway-backed, atomic redemption for this exact launch generation.
pub trait Redemption: Send + Sync {
    fn redeem(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Authentication {
    Join { token: String },
    Session { token: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authenticated {
    config: Option<BoundaryConfig>,
    session_token: String,
}

/// Server-side TLS + Join/Session authenticator for one sandbox launch.
pub struct Exchange {
    acceptor: tokio_rustls::TlsAcceptor,
    bootstrap: SessionJwtVerifier,
    session: SessionJwtVerifier,
    issuer: SessionJwtIssuer,
    config: JoinServerConfig,
    redemption: Arc<dyn Redemption>,
    redeemed: AtomicBool,
}

impl Exchange {
    pub fn new(
        config: JoinServerConfig,
        redemption: Arc<dyn Redemption>,
    ) -> Result<Arc<Self>, String> {
        let verifier = |profile| {
            SessionJwtVerifier::new(
                &config.config.gateway_id,
                profile,
                [config.verification_key.clone()],
                Arc::new(SystemJwtClock),
            )
            .map_err(|error| error.to_string())
        };
        let bootstrap = verifier(SessionTokenProfile::Join)?;
        let session = verifier(SessionTokenProfile::Runtime)?;
        let issuer = SessionJwtIssuer::from_ed25519_pem(
            config.signing_key_pem.as_bytes(),
            &config.verification_key.key_id,
            &config.config.gateway_id,
            None,
            Arc::new(SystemJwtClock),
        )
        .map_err(|error| error.to_string())?;
        let certs = CertificateDer::pem_slice_iter(config.certificate_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "invalid runtime certificate")?;
        let key = PrivateKeyDer::from_pem_slice(config.private_key_pem.as_bytes())
            .map_err(|_| "invalid runtime key")?;
        let tls = openshell_crypto::tls::try_server_builder()
            .map_err(|_| "runtime TLS unavailable")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|_| "invalid runtime TLS identity")?;
        Ok(Arc::new(Self {
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
            bootstrap,
            session,
            issuer,
            config,
            redemption,
            redeemed: AtomicBool::new(false),
        }))
    }

    pub(crate) async fn authenticate(
        &self,
        raw: BoundaryDuplexStream,
    ) -> Result<BoundaryDuplexStream, String> {
        let exchange = async {
            let mut stream = self
                .acceptor
                .accept(raw)
                .await
                .map_err(|_| "runtime TLS handshake failed")?;
            let request: Authentication = serde_json::from_slice(
                &read_frame(&mut stream, MAX_AUTH_BYTES)
                    .await
                    .map_err(|_| "read runtime credential")?,
            )
            .map_err(|_| "decode runtime credential")?;
            let (token, verifier, bootstrap) = match &request {
                Authentication::Join { token } => (token, &self.bootstrap, true),
                Authentication::Session { token } => (token, &self.session, false),
            };
            let principal = verifier
                .verify(token)
                .map_err(|_| "unauthorized runtime credential")?;
            if principal.sandbox_id.to_string() != self.config.config.boundary_id
                || principal.runtime_generation.to_string() != self.config.config.generation
                || principal.auth_epoch != self.config.config.auth_epoch
                || (bootstrap && principal.token_id.to_string() != self.config.token_id)
            {
                return Err("runtime credential does not name this launch".into());
            }
            if bootstrap {
                if self.redeemed.load(Ordering::Acquire) {
                    return Err("runtime Join token was already redeemed".into());
                }
                self.redemption.redeem().await?;
                self.redeemed.store(true, Ordering::Release);
            }
            let token = self
                .issuer
                .mint_runtime_session(&identity(&self.config.config)?)
                .map_err(|error| error.to_string())?;
            let response = Authenticated {
                config: bootstrap.then(|| self.config.config.clone()),
                session_token: token.token.expose_secret().to_string(),
            };
            let bytes =
                serde_json::to_vec(&response).map_err(|_| "encode runtime configuration")?;
            if bytes.len() > MAX_CONFIG_BYTES {
                return Err("runtime configuration exceeds limit".into());
            }
            write_frame(&mut stream, &bytes)
                .await
                .map_err(|_| "write runtime configuration")?;
            // This same TLS stream now carries HTTP/2 and the Sandbox Protocol.
            let stream: BoundaryDuplexStream = Box::new(stream);
            Ok(stream)
        };
        tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
            .await
            .map_err(|_| "runtime authentication timed out")?
    }
}

pub struct Client {
    address: String,
    credentials: JoinToken,
    session: Mutex<String>,
    tls: Arc<rustls::ClientConfig>,
}

impl Client {
    pub fn new(credentials: Credentials) -> Result<Arc<Self>, String> {
        if credentials.join_token.len() > MAX_AUTH_BYTES {
            return Err("Join token exceeds limit".into());
        }
        let encoded = credentials
            .join_token
            .strip_prefix("OSJOIN1.")
            .ok_or("unsupported Join token")?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| "decode Join token")?;
        let join: JoinToken = serde_json::from_slice(&bytes).map_err(|_| "decode Join token")?;
        if !join.route.is_empty() {
            crate::runtime_routed::validate_route_handle(&join.route)
                .map_err(|error| error.to_string())?;
        }
        let tls = openshell_crypto::tls::try_client_builder()
            .map_err(|_| "runtime TLS unavailable")?
            .dangerous()
            .with_custom_certificate_verifier(openshell_crypto::tls::pinned_ca_verifier(
                join.ca_digest,
            ))
            .with_no_client_auth();
        Ok(Arc::new(Self {
            address: credentials.address,
            credentials: join,
            session: Mutex::new(String::new()),
            tls: Arc::new(tls),
        }))
    }

    /// Time left to join: until the Join token expires, plus clock leeway.
    fn join_window(&self) -> Duration {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let expires_at = u64::try_from(self.credentials.expires_at).unwrap_or(0);
        Duration::from_secs(expires_at.saturating_sub(now)) + MAX_SESSION_CLOCK_LEEWAY
    }

    pub async fn authenticate(
        &self,
        raw: BoundaryDuplexStream,
    ) -> Result<(BoundaryDuplexStream, Option<BoundaryConfig>), String> {
        let (stream, config) = tokio::time::timeout(EXCHANGE_TIMEOUT, self.authenticate_inner(raw))
            .await
            .map_err(|_| "runtime authentication timed out".to_string())??;
        Ok((Box::new(stream), config))
    }

    async fn authenticate_inner<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        raw: S,
    ) -> Result<(tokio_rustls::client::TlsStream<S>, Option<BoundaryConfig>), String> {
        let name = ServerName::try_from(self.credentials.server_name.clone())
            .map_err(|_| "invalid runtime server name")?;
        let mut stream = tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(name, raw)
            .await
            .map_err(|error| format!("authenticate supervisor TLS: {error}"))?;
        let token = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let request = if token.is_empty() {
            Authentication::Join {
                token: self.credentials.token.clone(),
            }
        } else {
            Authentication::Session { token }
        };
        write_frame(
            &mut stream,
            &serde_json::to_vec(&request).map_err(|_| "encode runtime credential")?,
        )
        .await
        .map_err(|_| "send runtime credential")?;
        let response: Authenticated = serde_json::from_slice(
            &read_frame(&mut stream, MAX_CONFIG_BYTES)
                .await
                .map_err(|_| "receive runtime configuration")?,
        )
        .map_err(|_| "decode runtime configuration")?;
        *self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = response.session_token;
        Ok((stream, response.config))
    }

    /// Detach the socket from the temporary single-thread runtime before the
    /// workload launcher forks. Reattach the same TLS session afterward.
    #[cfg(unix)]
    pub async fn bootstrap(&self) -> Result<(BoundaryConfig, Detached), String> {
        enum AttemptOutcome {
            Joined(Box<(BoundaryConfig, Detached)>),
            Redirect(SocketAddr),
        }

        const INITIAL_RETRY_BACKOFF: Duration = Duration::from_millis(250);
        const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(5);

        let candidates: Vec<&str> = self
            .address
            .split(',')
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .collect();
        if candidates.is_empty() {
            return Err("missing runtime supervisor address".into());
        }
        let configured_addresses: Vec<SocketAddr> = candidates
            .iter()
            .filter_map(|candidate| candidate.parse().ok())
            .collect();
        tokio::time::timeout(self.join_window(), async {
            let mut candidate_index = 0usize;
            let mut target = candidates[candidate_index].to_string();
            let mut redirects = 0u8;
            let mut backoff = INITIAL_RETRY_BACKOFF;
            loop {
                let attempt = async {
                    let mut socket = Socket::connect(&target)
                        .await
                        .map_err(|error| error.to_string())?;
                    let mut member = None;
                    if !self.credentials.route.is_empty() {
                        use crate::runtime_routed::{
                            RouteReply, negotiate_route, route_redirect_allowed,
                        };
                        match negotiate_route(&mut socket, &self.credentials.route)
                            .await
                            .map_err(|error| error.to_string())?
                        {
                            RouteReply::Accept(owner) => {
                                member = owner.or_else(|| target.parse().ok());
                            }
                            RouteReply::Redirect(owner)
                                if redirects < 8
                                    && route_redirect_allowed(owner, &configured_addresses) =>
                            {
                                return Ok(AttemptOutcome::Redirect(owner));
                            }
                            _ => return Err("runtime route unavailable".into()),
                        }
                    }
                    let (stream, config) = self.authenticate_inner(socket).await?;
                    let config =
                        config.ok_or("runtime bootstrap response omitted configuration")?;
                    let (socket, connection) = stream.into_inner();
                    Ok::<_, String>(AttemptOutcome::Joined(Box::new((
                        config,
                        Detached {
                            socket: socket.detach().map_err(|error| error.to_string())?,
                            connection,
                            member,
                        },
                    ))))
                };
                match tokio::time::timeout(EXCHANGE_TIMEOUT, attempt).await {
                    Ok(Ok(AttemptOutcome::Joined(result))) => return *result,
                    Ok(Ok(AttemptOutcome::Redirect(owner))) => {
                        redirects += 1;
                        target = owner.to_string();
                        continue;
                    }
                    _ => {
                        candidate_index = (candidate_index + 1) % candidates.len();
                        target = candidates[candidate_index].to_string();
                        redirects = 0;
                    }
                }
                if candidate_index == 0 {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_RETRY_BACKOFF);
                }
            }
        })
        .await
        .map_err(|_| "runtime bootstrap timed out".to_string())
    }
}

#[cfg(unix)]
pub struct Detached {
    socket: DetachedSocket,
    connection: rustls::ClientConnection,
    pub member: Option<SocketAddr>,
}
#[cfg(unix)]
impl Detached {
    pub async fn attach(self, client: &Client) -> Result<BoundaryDuplexStream, String> {
        let raw = self.socket.attach().map_err(|error| error.to_string())?;
        let name = ServerName::try_from(client.credentials.server_name.clone())
            .map_err(|_| "invalid runtime server name")?;
        let stream = tokio_rustls::TlsConnector::from(client.tls.clone())
            .connect_with(name, raw, |connection| *connection = self.connection)
            .await
            .map_err(|error| error.to_string())?;
        Ok(Box::new(stream))
    }
}

#[cfg(unix)]
enum Socket {
    Tcp(tokio::net::TcpStream),
    Unix(tokio::net::UnixStream),
}
#[cfg(unix)]
enum DetachedSocket {
    Tcp(std::net::TcpStream),
    Unix(std::os::unix::net::UnixStream),
}
#[cfg(unix)]
impl DetachedSocket {
    fn attach(self) -> std::io::Result<Socket> {
        match self {
            Self::Tcp(stream) => tokio::net::TcpStream::from_std(stream).map(Socket::Tcp),
            Self::Unix(stream) => tokio::net::UnixStream::from_std(stream).map(Socket::Unix),
        }
    }
}
#[cfg(unix)]
impl Socket {
    fn detach(self) -> std::io::Result<DetachedSocket> {
        match self {
            Self::Tcp(stream) => stream.into_std().map(DetachedSocket::Tcp),
            Self::Unix(stream) => stream.into_std().map(DetachedSocket::Unix),
        }
    }
    async fn connect(address: &str) -> std::io::Result<Self> {
        if let Some(path) = address.strip_prefix("unix:") {
            return tokio::net::UnixStream::connect(path).await.map(Self::Unix);
        }
        #[cfg(target_os = "linux")]
        if let Some(port) = address.strip_prefix("vsock:") {
            let port = port
                .parse()
                .map_err(|_| std::io::Error::other("invalid vsock port"))?;
            let socket = socket2::Socket::new(socket2::Domain::VSOCK, socket2::Type::STREAM, None)?;
            socket.set_nonblocking(true)?;
            match socket.connect(&socket2::SockAddr::vsock(libc::VMADDR_CID_HOST, port)) {
                Ok(()) => {}
                Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => {}
                Err(error) => return Err(error),
            }
            let stream =
                tokio::net::UnixStream::from_std(std::os::unix::net::UnixStream::from(socket))?;
            stream.writable().await?;
            if let Some(error) = stream.take_error()? {
                return Err(error);
            }
            return Ok(Self::Unix(stream));
        }
        let address: SocketAddr = address
            .parse()
            .map_err(|_| std::io::Error::other("invalid runtime address"))?;
        let stream = openshell_core::net::connect_tcp_nodelay_best_effort(address).await?;
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10));
        let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
        Ok(Self::Tcp(stream))
    }
}
#[cfg(unix)]
impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}
#[cfg(unix)]
impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> std::io::Result<()> {
    stream
        .write_u32(u32::try_from(bytes.len()).map_err(std::io::Error::other)?)
        .await?;
    stream.write_all(bytes).await?;
    stream.flush().await
}
async fn read_frame(
    stream: &mut (impl AsyncRead + Unpin),
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let length = stream.read_u32().await? as usize;
    if length > limit {
        return Err(std::io::Error::other(
            "runtime authentication frame exceeds limit",
        ));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::boundary_protocol::{
        BoundaryListener, GatewayVerificationKey, SandboxTlsServerConfig,
    };
    use crate::runtime_routed::{RuntimeRouter, new_route_handle};
    use openshell_core::jwt::{CredentialEpoch, JOIN_TOKEN_TTL, SessionRotation};
    use openshell_core::sandbox_session::SandboxSessionId;
    use openshell_isolation_interface::contract::{ProvisioningEvidence, ResolvedWorkloadIdentity};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    struct AlwaysRedeem;
    impl Redemption for AlwaysRedeem {
        fn redeem(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn sample_config(address: SocketAddr, route: &str) -> BoundaryConfig {
        BoundaryConfig {
            boundary_id: "sandbox-bootstrap-test".into(),
            generation: "gen-1".into(),
            session_id: SandboxSessionId::new(),
            session_rotation: SessionRotation::new(1).unwrap(),
            auth_epoch: CredentialEpoch::new(1).unwrap(),
            gateway_id: "gw-test".into(),
            verification_keys: vec![GatewayVerificationKey {
                key_id: "k1".into(),
                public_key_pem: "pem".into(),
            }],
            listener: BoundaryListener::RuntimeInitiatedTlsTcp {
                authority: "openshell-supervisor.internal".into(),
                addresses: vec![address],
                tls: SandboxTlsServerConfig {
                    certificate_chain_path: PathBuf::from("/tmp/tls.crt"),
                    private_key_path: PathBuf::from("/tmp/tls.key"),
                },
                route: Some(route.into()),
            },
            resource_claims: BTreeMap::new(),
            resource_claim_files: BTreeMap::new(),
            workload_identity: ResolvedWorkloadIdentity::new(
                1000,
                1000,
                Vec::new(),
                "test".into(),
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            )
            .unwrap(),
            provisioning_evidence: ProvisioningEvidence::from_enforcement_evidence(
                "gen-1",
                b"evidence",
            )
            .unwrap(),
            child_env: std::collections::HashMap::new(),
        }
    }

    /// A placement grace longer than the default Join lifetime: the driver
    /// issues a token that outlives it, and the runtime keeps retrying until
    /// that token expires.
    #[tokio::test(start_paused = true)]
    async fn bootstrap_waits_for_late_route_within_issued_join_lifetime() {
        openshell_crypto::tls::ensure_default_provider();
        let router = RuntimeRouter::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = router.local_addr();
        let route = new_route_handle();
        let config = sample_config(addr, &route);
        let runtime_identity = identity(&config).unwrap();
        let placement_grace = Duration::from_mins(30);
        let (credentials, pending) = provision_pending(
            &runtime_identity,
            config.session_id,
            &config.gateway_id,
            addr.to_string(),
            route.clone(),
            JOIN_TOKEN_TTL + placement_grace,
        )
        .unwrap();
        let client_tls = pending.client_tls.clone();
        let server_config = pending.finish(config.clone());
        let client = Client::new(credentials).unwrap();

        let exchange = Exchange::new(server_config, Arc::new(AlwaysRedeem)).unwrap();
        let publisher = tokio::spawn({
            let route = route.clone();
            async move {
                tokio::time::sleep(JOIN_TOKEN_TTL + Duration::from_mins(10)).await;
                let route_reg = router
                    .register_with_bootstrap(&route, &client_tls, Some(exchange))
                    .unwrap();
                let _accepted = route_reg.accept(&client_tls).await.unwrap();
            }
        });

        let (received, _detached) = client.bootstrap().await.unwrap();
        assert_eq!(received.boundary_id, config.boundary_id);
        publisher.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_gives_up_when_join_token_expires() {
        openshell_crypto::tls::ensure_default_provider();
        let router = RuntimeRouter::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = router.local_addr();
        let route = new_route_handle();
        let config = sample_config(addr, &route);
        let runtime_identity = identity(&config).unwrap();
        let (credentials, _pending) = provision_pending(
            &runtime_identity,
            config.session_id,
            &config.gateway_id,
            addr.to_string(),
            route,
            Duration::from_mins(1),
        )
        .unwrap();
        let client = Client::new(credentials).unwrap();
        let started = tokio::time::Instant::now();

        let Err(error) = client.bootstrap().await else {
            panic!("bootstrap without a route must fail");
        };
        assert_eq!(error, "runtime bootstrap timed out");
        assert!(started.elapsed() <= Duration::from_mins(1) + MAX_SESSION_CLOCK_LEEWAY);
        drop(router);
    }

    #[test]
    fn provision_rejects_join_lifetime_beyond_maximum() {
        let addr: SocketAddr = "127.0.0.1:5500".parse().unwrap();
        let route = new_route_handle();
        let config = sample_config(addr, &route);
        let runtime_identity = identity(&config).unwrap();
        let result = provision_pending(
            &runtime_identity,
            config.session_id,
            &config.gateway_id,
            addr.to_string(),
            route,
            openshell_core::jwt::MAX_JOIN_TOKEN_TTL + Duration::from_secs(1),
        );
        assert!(result.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn authenticate_times_out_when_peer_stalls_and_allows_subsequent_retry() {
        openshell_crypto::tls::ensure_default_provider();
        let addr: SocketAddr = "127.0.0.1:5500".parse().unwrap();
        let route = new_route_handle();
        let config = sample_config(addr, &route);
        let runtime_identity = identity(&config).unwrap();
        let (credentials, pending) = provision_pending(
            &runtime_identity,
            config.session_id,
            &config.gateway_id,
            addr.to_string(),
            route,
            JOIN_TOKEN_TTL,
        )
        .unwrap();
        let server_config = pending.finish(config);
        let exchange = Exchange::new(server_config, Arc::new(AlwaysRedeem)).unwrap();
        let client = Client::new(credentials).unwrap();

        // Initial join succeeds and installs the session reconnect token.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn({
            let exchange = exchange.clone();
            async move { exchange.authenticate(Box::new(server_io)).await }
        });
        let (_stream, joined_config) = client.authenticate(Box::new(client_io)).await.unwrap();
        assert!(joined_config.is_some());
        server_task.await.unwrap().unwrap();

        // Stalled peer during reconnect authentication must time out.
        let (stalled_client, _stalled_server) = tokio::io::duplex(64);
        let err = client
            .authenticate(Box::new(stalled_client))
            .await
            .err()
            .expect("stalled reconnect must time out");
        assert!(err.contains("timed out"), "unexpected error: {err}");

        // A subsequent healthy reconnect succeeds.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn({
            let exchange = exchange.clone();
            async move { exchange.authenticate(Box::new(server_io)).await }
        });
        let (_stream, reconnect_config) = client.authenticate(Box::new(client_io)).await.unwrap();
        assert!(reconnect_config.is_none());
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn fresh_join_succeeds_at_maximum_supported_placement_grace() {
        openshell_crypto::tls::ensure_default_provider();
        let addr: SocketAddr = "127.0.0.1:5500".parse().unwrap();
        let route = new_route_handle();
        let config = sample_config(addr, &route);
        let runtime_identity = identity(&config).unwrap();
        let (credentials, pending) = provision_pending(
            &runtime_identity,
            config.session_id,
            &config.gateway_id,
            addr.to_string(),
            route,
            openshell_core::jwt::MAX_JOIN_TOKEN_TTL,
        )
        .unwrap();
        let server_config = pending.finish(config.clone());
        let exchange = Exchange::new(server_config, Arc::new(AlwaysRedeem)).unwrap();
        let client = Client::new(credentials).unwrap();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn({
            let exchange = exchange.clone();
            async move { exchange.authenticate(Box::new(server_io)).await }
        });
        let (_stream, joined_config) = client.authenticate(Box::new(client_io)).await.unwrap();
        assert_eq!(joined_config.unwrap().boundary_id, config.boundary_id);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn exchange_rejects_local_join_replay_without_calling_redemption_again() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingRedeem(AtomicUsize);
        impl Redemption for CountingRedeem {
            fn redeem(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
        }

        openshell_crypto::tls::ensure_default_provider();
        let addr: SocketAddr = "127.0.0.1:5500".parse().unwrap();
        let route = new_route_handle();
        let config = sample_config(addr, &route);
        let runtime_identity = identity(&config).unwrap();
        let (credentials, pending) = provision_pending(
            &runtime_identity,
            config.session_id,
            &config.gateway_id,
            addr.to_string(),
            route,
            JOIN_TOKEN_TTL,
        )
        .unwrap();
        let redemption = Arc::new(CountingRedeem(AtomicUsize::new(0)));
        let exchange = Exchange::new(pending.finish(config), redemption.clone()).unwrap();

        let first = Client::new(credentials.clone()).unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn({
            let exchange = exchange.clone();
            async move { exchange.authenticate(Box::new(server_io)).await }
        });
        first.authenticate(Box::new(client_io)).await.unwrap();
        server_task.await.unwrap().unwrap();
        assert_eq!(redemption.0.load(Ordering::SeqCst), 1);

        let replay = Client::new(credentials).unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn({
            let exchange = exchange.clone();
            async move { exchange.authenticate(Box::new(server_io)).await }
        });
        assert!(replay.authenticate(Box::new(client_io)).await.is_err());
        let err = server_task.await.unwrap().err().unwrap();
        assert!(err.contains("already redeemed"), "unexpected error: {err}");
        assert_eq!(redemption.0.load(Ordering::SeqCst), 1);
    }
}
