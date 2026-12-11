// SPDX-License-Identifier: Apache-2.0

//! Generic OCI registry authentication for `openshell-sandboxd`.
//!
//! Resolves credentials for an OCI image reference in the following order:
//!
//! 1. **Docker `config.json`** (from `[images].docker_config` in `sandboxd.toml`,
//!    or `$DOCKER_CONFIG` when unset; accepts either a file path or a directory
//!    containing `config.json` or `.dockerconfigjson` so Kubernetes
//!    `kubernetes.io/dockerconfigjson` Secrets can be mounted directly):
//!    1. `auths` entries matching the registry host (and optional repository
//!       prefix), supporting `auth` (base64 `username:password`), explicit
//!       `username`/`password`, `registrytoken`, and `identitytoken`.
//!    2. `credHelpers` matching the registry host (invoking
//!       `docker-credential-<helper> get`; an empty helper string disables
//!       `credsStore` for that registry).
//!    3. `credsStore` default helper (`docker-credential-<store> get`).
//! 2. **Ambient cloud metadata** (when `[images].cloud_metadata_auth` is
//!    enabled, default `true`):
//!    - GCP Artifact Registry and Container Registry (`*.pkg.dev`, `gcr.io`,
//!      `*.gcr.io`) via the GCE/GKE metadata server (`oauth2accesstoken`).
//! 3. **Fallback**: [`oci_client::secrets::RegistryAuth::Anonymous`].
//!
//! Docker config files are read on demand so rotated Kubernetes Secret mounts
//! take effect without restarting `openshell-sandboxd`. Tokens, passwords, and
//! raw auth headers are never logged.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use oci_client::Reference;
use oci_client::secrets::RegistryAuth;
use serde::Deserialize;
use tokio::io::AsyncWriteExt as _;
use tracing::{debug, warn};

use crate::config::ImageConfig;

const DOCKER_HUB_CANONICAL_HOST: &str = "index.docker.io";
const DOCKER_HUB_CRED_SERVER_URL: &str = "https://index.docker.io/v1/";
const GCP_METADATA_TOKEN_URL: &str =
    "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token";
const GCP_METADATA_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const GCP_METADATA_TIMEOUT: Duration = Duration::from_secs(2);
const CRED_HELPER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HELPER_NAME_LEN: usize = 128;

const BASE64_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

#[cfg(test)]
#[derive(Clone)]
enum DockerConfigEnv {
    Process,
    Fixed(Option<PathBuf>),
}

/// Resolves OCI registry credentials from Docker config and ambient cloud
/// metadata.
#[derive(Clone)]
pub struct RegistryAuthResolver {
    docker_config: Option<PathBuf>,
    cloud_metadata_auth: bool,
    metadata_client: Option<reqwest::Client>,
    gcp_metadata_url: String,
    helper_timeout: Duration,
    #[cfg(test)]
    docker_config_env: DockerConfigEnv,
    #[cfg(test)]
    helper_search_dir: Option<PathBuf>,
}

impl std::fmt::Debug for RegistryAuthResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegistryAuthResolver")
            .field("docker_config", &self.docker_config)
            .field("cloud_metadata_auth", &self.cloud_metadata_auth)
            .finish()
    }
}

impl RegistryAuthResolver {
    /// Construct a resolver from `[images]` configuration.
    #[must_use]
    pub fn new(config: &ImageConfig) -> Self {
        let metadata_client = if config.cloud_metadata_auth {
            build_metadata_client(GCP_METADATA_CONNECT_TIMEOUT, GCP_METADATA_TIMEOUT)
        } else {
            None
        };
        Self {
            docker_config: config.docker_config.clone(),
            cloud_metadata_auth: config.cloud_metadata_auth,
            metadata_client,
            gcp_metadata_url: GCP_METADATA_TOKEN_URL.to_string(),
            helper_timeout: CRED_HELPER_TIMEOUT,
            #[cfg(test)]
            docker_config_env: DockerConfigEnv::Process,
            #[cfg(test)]
            helper_search_dir: None,
        }
    }

    /// Resolve registry authentication for `reference`, falling back to
    /// [`RegistryAuth::Anonymous`].
    pub async fn resolve(&self, reference: &Reference) -> RegistryAuth {
        let target_host = normalize_registry_host(reference.resolve_registry());
        let target_repo = reference.repository().trim_matches('/');

        if let Some(auth) = self
            .resolve_from_docker_config(&target_host, target_repo)
            .await
        {
            return auth;
        }

        if self.cloud_metadata_auth
            && is_gcp_registry(&target_host)
            && let Some(auth) = self.resolve_gcp_metadata(&target_host).await
        {
            return auth;
        }

        debug!(
            registry = %target_host,
            auth_source = "anonymous",
            "resolved OCI registry credentials"
        );
        RegistryAuth::Anonymous
    }

    fn effective_docker_config_path(&self) -> Option<(PathBuf, bool)> {
        if let Some(path) = &self.docker_config {
            return Some((path.clone(), true));
        }
        #[cfg(test)]
        if let DockerConfigEnv::Fixed(path) = &self.docker_config_env {
            return path.clone().map(|path| (path, false));
        }
        std::env::var_os("DOCKER_CONFIG")
            .filter(|value| !value.is_empty())
            .map(|value| (PathBuf::from(value), false))
    }

    async fn resolve_from_docker_config(
        &self,
        target_host: &str,
        target_repo: &str,
    ) -> Option<RegistryAuth> {
        let (configured_path, explicit) = self.effective_docker_config_path()?;
        let config_file = resolve_docker_config_file(&configured_path, explicit)?;
        let bytes = match tokio::fs::read(&config_file).await {
            Ok(bytes) => bytes,
            Err(error) => {
                warn!(
                    path = %config_file.display(),
                    error = %error,
                    "failed to read Docker registry config"
                );
                return None;
            }
        };
        let Ok(parsed) = serde_json::from_slice::<DockerConfigFile>(&bytes) else {
            warn!(
                path = %config_file.display(),
                "failed to parse Docker registry config JSON"
            );
            return None;
        };

        // 1. Explicit `auths` entry (most specific repository prefix wins).
        if let Some(auth) = lookup_auths(&parsed.auths, target_host, target_repo) {
            debug!(
                registry = %target_host,
                auth_source = "docker-config-auths",
                "resolved OCI registry credentials"
            );
            return Some(auth);
        }

        // 2. Registry-specific `credHelpers` entry.
        if let Some((raw_key, helper)) =
            lookup_cred_helper(&parsed.cred_helpers, target_host, target_repo)
        {
            let helper = helper.trim();
            if helper.is_empty() {
                // Per Docker CLI semantics, an empty helper string disables
                // `credsStore` for this registry.
                debug!(
                    registry = %target_host,
                    "credHelpers entry explicitly disables credsStore for registry"
                );
                return None;
            }
            if let Some(auth) = self.invoke_cred_helper(helper, raw_key, target_host).await {
                debug!(
                    registry = %target_host,
                    auth_source = "docker-config-cred-helper",
                    "resolved OCI registry credentials"
                );
                return Some(auth);
            }
            return None;
        }

        // 3. Default `credsStore` helper.
        if let Some(store) = parsed.creds_store.as_deref().map(str::trim)
            && !store.is_empty()
        {
            let server_url = if target_host == DOCKER_HUB_CANONICAL_HOST {
                DOCKER_HUB_CRED_SERVER_URL
            } else {
                target_host
            };
            if let Some(auth) = self
                .invoke_cred_helper(store, server_url, target_host)
                .await
            {
                debug!(
                    registry = %target_host,
                    auth_source = "docker-config-creds-store",
                    "resolved OCI registry credentials"
                );
                return Some(auth);
            }
        }

        None
    }

    async fn invoke_cred_helper(
        &self,
        helper_suffix: &str,
        server_url: &str,
        target_host: &str,
    ) -> Option<RegistryAuth> {
        if !is_valid_helper_name(helper_suffix) {
            warn!(
                registry = %target_host,
                "ignoring Docker credential helper with invalid name"
            );
            return None;
        }
        let binary_name = format!("docker-credential-{helper_suffix}");
        #[cfg(test)]
        let program = self
            .helper_search_dir
            .as_ref()
            .map_or_else(|| PathBuf::from(&binary_name), |dir| dir.join(&binary_name));
        #[cfg(not(test))]
        let program = PathBuf::from(&binary_name);

        let mut command = tokio::process::Command::new(&program);
        command
            .arg("get")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                if error.kind() == std::io::ErrorKind::NotFound {
                    warn!(
                        registry = %target_host,
                        helper = %binary_name,
                        "Docker credential helper binary not found in PATH"
                    );
                } else {
                    warn!(
                        registry = %target_host,
                        helper = %binary_name,
                        error = %error,
                        "failed to spawn Docker credential helper"
                    );
                }
                return None;
            }
        };

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(server_url.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }

        let output = match tokio::time::timeout(self.helper_timeout, child.wait_with_output()).await
        {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => {
                debug!(
                    registry = %target_host,
                    helper = %binary_name,
                    error = %error,
                    "Docker credential helper failed to complete"
                );
                return None;
            }
            Err(_) => {
                warn!(
                    registry = %target_host,
                    helper = %binary_name,
                    "Docker credential helper timed out"
                );
                return None;
            }
        };

        if !output.status.success() {
            debug!(
                registry = %target_host,
                helper = %binary_name,
                status = ?output.status.code(),
                "Docker credential helper returned non-zero status"
            );
            return None;
        }

        let Ok(response) = serde_json::from_slice::<CredHelperResponse>(&output.stdout) else {
            warn!(
                registry = %target_host,
                helper = %binary_name,
                "Docker credential helper returned invalid JSON"
            );
            return None;
        };

        cred_helper_response_to_auth(response)
    }

    async fn resolve_gcp_metadata(&self, target_host: &str) -> Option<RegistryAuth> {
        let client = self.metadata_client.as_ref()?;
        let response = match client
            .get(&self.gcp_metadata_url)
            .header("Metadata-Flavor", "Google")
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => {
                debug!(
                    registry = %target_host,
                    error = %error,
                    "GCP metadata server unreachable; falling back"
                );
                return None;
            }
        };

        if !response.status().is_success() {
            debug!(
                registry = %target_host,
                status = response.status().as_u16(),
                "GCP metadata server returned non-success status; falling back"
            );
            return None;
        }

        let is_google_flavor = response
            .headers()
            .get("metadata-flavor")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("google"));
        if !is_google_flavor {
            debug!(
                registry = %target_host,
                "metadata response missing Metadata-Flavor: Google header; ignoring"
            );
            return None;
        }

        let Ok(body) = response.bytes().await else {
            debug!(
                registry = %target_host,
                "failed to read GCP metadata token response body"
            );
            return None;
        };

        let Ok(token_response) = serde_json::from_slice::<GcpTokenResponse>(&body) else {
            debug!(
                registry = %target_host,
                "failed to parse GCP metadata token response JSON"
            );
            return None;
        };

        if token_response.access_token.is_empty() {
            debug!(
                registry = %target_host,
                "GCP metadata server returned an empty access token"
            );
            return None;
        }

        debug!(
            registry = %target_host,
            auth_source = "gcp-metadata",
            "resolved OCI registry credentials"
        );
        Some(RegistryAuth::Basic(
            "oauth2accesstoken".to_string(),
            token_response.access_token,
        ))
    }
}

fn build_metadata_client(connect_timeout: Duration, timeout: Duration) -> Option<reqwest::Client> {
    openshell_crypto::tls::ensure_default_provider();
    match reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .build()
    {
        Ok(client) => Some(client),
        Err(error) => {
            warn!(error = %error, "failed to initialize cloud metadata HTTP client");
            None
        }
    }
}

fn resolve_docker_config_file(path: &Path, explicit: bool) -> Option<PathBuf> {
    if path.is_dir() {
        for filename in ["config.json", ".dockerconfigjson"] {
            let candidate = path.join(filename);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        if explicit {
            warn!(
                path = %path.display(),
                "Docker config directory contains neither config.json nor .dockerconfigjson"
            );
        } else {
            debug!(
                path = %path.display(),
                "DOCKER_CONFIG directory contains neither config.json nor .dockerconfigjson"
            );
        }
        return None;
    }
    if path.is_file() {
        return Some(path.to_path_buf());
    }
    if explicit {
        warn!(
            path = %path.display(),
            "configured Docker registry config path does not exist"
        );
    } else {
        debug!(
            path = %path.display(),
            "DOCKER_CONFIG path does not exist"
        );
    }
    None
}

// Intentionally no `Debug` derive on secret-bearing structures.

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize, Default)]
struct DockerConfigFile {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    auths: BTreeMap<String, DockerAuthEntry>,
    #[serde(default, rename = "credsStore")]
    creds_store: Option<String>,
    #[serde(
        default,
        rename = "credHelpers",
        deserialize_with = "deserialize_null_default"
    )]
    cred_helpers: BTreeMap<String, String>,
}

#[derive(Deserialize, Default)]
struct DockerAuthEntry {
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default, rename = "registrytoken")]
    registry_token: Option<String>,
    #[serde(default, rename = "identitytoken")]
    identity_token: Option<String>,
}

#[derive(Deserialize)]
struct CredHelperResponse {
    #[serde(default, rename = "Username")]
    username: String,
    #[serde(default, rename = "Secret")]
    secret: String,
}

#[derive(Deserialize)]
struct GcpTokenResponse {
    #[serde(default)]
    access_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegistryKey {
    host: String,
    repo_prefix: Option<String>,
}

impl RegistryKey {
    fn matches(&self, target_host: &str, target_repo: &str) -> bool {
        if self.host != target_host {
            return false;
        }
        self.repo_prefix.as_deref().is_none_or(|prefix| {
            target_repo == prefix
                || target_repo
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    fn specificity(&self) -> (bool, usize) {
        self.repo_prefix
            .as_deref()
            .map_or((false, 0), |prefix| (true, prefix.len()))
    }
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &input[prefix.len()..])
}

fn canonicalize_docker_hub(host: &str) -> &str {
    match host {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" | "registry.hub.docker.com" => {
            DOCKER_HUB_CANONICAL_HOST
        }
        other => other,
    }
}

/// Normalize a registry hostname or URL into a canonical lowercase `host[:port]`.
pub(crate) fn normalize_registry_host(raw: &str) -> String {
    parse_registry_key(raw).map_or_else(String::new, |key| key.host)
}

fn parse_registry_key(raw: &str) -> Option<RegistryKey> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (default_port, without_scheme) = strip_ascii_prefix_ignore_case(trimmed, "https://")
        .map_or_else(
            || {
                strip_ascii_prefix_ignore_case(trimmed, "http://")
                    .map_or((None, trimmed), |rest| (Some(":80"), rest))
            },
            |rest| (Some(":443"), rest),
        );

    let (host_raw, path_raw) = match without_scheme.split_once('/') {
        Some((host, path)) => (host, path),
        None => (without_scheme, ""),
    };

    let host_lower = host_raw.to_ascii_lowercase();
    let host_stripped = default_port.map_or(host_lower.as_str(), |port| {
        host_lower.strip_suffix(port).unwrap_or(&host_lower)
    });
    if host_stripped.is_empty() {
        return None;
    }
    let host = canonicalize_docker_hub(host_stripped).to_string();

    let path_trimmed = path_raw.trim_matches('/');
    let repo_prefix = match path_trimmed {
        "" | "v1" | "v2" => None,
        other => Some(other.to_string()),
    };

    Some(RegistryKey { host, repo_prefix })
}

fn lookup_auths(
    auths: &BTreeMap<String, DockerAuthEntry>,
    target_host: &str,
    target_repo: &str,
) -> Option<RegistryAuth> {
    let mut best: Option<((bool, usize), RegistryAuth)> = None;
    for (raw_key, entry) in auths {
        let Some(key) = parse_registry_key(raw_key) else {
            continue;
        };
        if !key.matches(target_host, target_repo) {
            continue;
        }
        let Some(auth) = decode_auth_entry(entry, &key.host) else {
            continue;
        };
        let specificity = key.specificity();
        if best
            .as_ref()
            .is_none_or(|(best_spec, _)| specificity > *best_spec)
        {
            best = Some((specificity, auth));
        }
    }
    best.map(|(_, auth)| auth)
}

fn lookup_cred_helper<'a>(
    cred_helpers: &'a BTreeMap<String, String>,
    target_host: &str,
    target_repo: &str,
) -> Option<(&'a str, &'a str)> {
    let mut best: Option<((bool, usize), &str, &str)> = None;
    for (raw_key, helper) in cred_helpers {
        let Some(key) = parse_registry_key(raw_key) else {
            continue;
        };
        if !key.matches(target_host, target_repo) {
            continue;
        }
        let specificity = key.specificity();
        if best
            .as_ref()
            .is_none_or(|(best_spec, _, _)| specificity > *best_spec)
        {
            best = Some((specificity, raw_key.as_str(), helper.as_str()));
        }
    }
    best.map(|(_, raw_key, helper)| (raw_key, helper))
}

fn decode_auth_entry(entry: &DockerAuthEntry, registry_host: &str) -> Option<RegistryAuth> {
    if let Some(encoded) = entry.auth.as_deref() {
        let compact: String = encoded
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect();
        if !compact.is_empty() {
            match BASE64_LENIENT.decode(&compact) {
                Ok(decoded_bytes) => match String::from_utf8(decoded_bytes) {
                    Ok(decoded) => match decoded.split_once(':') {
                        Some((user, pass)) if !user.is_empty() || !pass.is_empty() => {
                            return Some(RegistryAuth::Basic(user.to_string(), pass.to_string()));
                        }
                        Some(_) => {}
                        None => {
                            warn!(
                                registry = %registry_host,
                                "ignoring Docker config auth entry missing ':' separator"
                            );
                        }
                    },
                    Err(_) => {
                        warn!(
                            registry = %registry_host,
                            "ignoring Docker config auth entry with non-UTF-8 credentials"
                        );
                    }
                },
                Err(_) => {
                    warn!(
                        registry = %registry_host,
                        "ignoring Docker config auth entry with invalid base64"
                    );
                }
            }
        }
    }

    let username = entry.username.as_deref().unwrap_or_default();
    let password = entry.password.as_deref().unwrap_or_default();
    if !username.is_empty() || !password.is_empty() {
        return Some(RegistryAuth::Basic(
            username.to_string(),
            password.to_string(),
        ));
    }

    if let Some(token) = entry.registry_token.as_deref().filter(|t| !t.is_empty()) {
        return Some(RegistryAuth::Bearer(token.to_string()));
    }

    if let Some(token) = entry.identity_token.as_deref().filter(|t| !t.is_empty()) {
        return Some(RegistryAuth::Bearer(token.to_string()));
    }

    None
}

fn cred_helper_response_to_auth(response: CredHelperResponse) -> Option<RegistryAuth> {
    if response.username.is_empty() && response.secret.is_empty() {
        return None;
    }
    if response.username == "<token>" {
        return (!response.secret.is_empty()).then_some(RegistryAuth::Bearer(response.secret));
    }
    Some(RegistryAuth::Basic(response.username, response.secret))
}

/// Validate a Docker credential helper suffix (`docker-credential-<suffix>`).
pub(crate) fn is_valid_helper_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HELPER_NAME_LEN
        && name != "."
        && name != ".."
        && !name.contains("..")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Whether `normalized_host` is a Google Artifact Registry or Container
/// Registry host eligible for GCE/GKE metadata credentials.
pub(crate) fn is_gcp_registry(normalized_host: &str) -> bool {
    normalized_host == "gcr.io"
        || normalized_host.ends_with(".gcr.io")
        || normalized_host.ends_with(".pkg.dev")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    fn parse_ref(image: &str) -> Reference {
        image.parse().expect("valid OCI reference")
    }

    fn b64(input: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(input)
    }

    fn resolver_for_test(
        docker_config: Option<PathBuf>,
        docker_config_env: Option<PathBuf>,
        cloud_metadata_auth: bool,
        gcp_metadata_url: String,
    ) -> RegistryAuthResolver {
        let metadata_client = if cloud_metadata_auth {
            build_metadata_client(Duration::from_millis(500), Duration::from_secs(1))
        } else {
            None
        };
        RegistryAuthResolver {
            docker_config,
            cloud_metadata_auth,
            metadata_client,
            gcp_metadata_url,
            helper_timeout: Duration::from_secs(2),
            docker_config_env: DockerConfigEnv::Fixed(docker_config_env),
            helper_search_dir: None,
        }
    }

    async fn spawn_mock_metadata_server(
        response: &'static str,
        delay: Duration,
    ) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0_u8; 2048];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let has_flavor = req
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case("metadata-flavor: google"));
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let payload = if has_flavor {
                    response
                } else {
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = socket.write_all(payload.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        (
            format!("http://{addr}/computeMetadata/v1/instance/service-accounts/default/token"),
            hits,
        )
    }

    #[test]
    fn resolver_and_resolve_future_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        fn assert_send<T: Send>(_: &T) {}
        assert_send_sync::<RegistryAuthResolver>();
        let resolver = RegistryAuthResolver::new(&ImageConfig::default());
        let reference = parse_ref("ghcr.io/org/img:1");
        let future = resolver.resolve(&reference);
        assert_send(&future);
    }

    #[test]
    fn normalizes_registry_hosts_schemes_ports_and_docker_hub_aliases() {
        for docker_hub in [
            "docker.io",
            "index.docker.io",
            "registry-1.docker.io",
            "registry.hub.docker.com",
            "https://index.docker.io/v1/",
            "https://index.docker.io/v1",
            "https://index.docker.io/v2/",
            "HTTPS://REGISTRY-1.DOCKER.IO/v2/",
            "https://docker.io:443/",
        ] {
            assert_eq!(
                normalize_registry_host(docker_hub),
                "index.docker.io",
                "input={docker_hub}"
            );
            assert_eq!(
                parse_registry_key(docker_hub).unwrap().repo_prefix,
                None,
                "input={docker_hub}"
            );
        }

        assert_eq!(normalize_registry_host("https://GHCR.IO/"), "ghcr.io");
        assert_eq!(
            normalize_registry_host("https://ghcr.io:443/v2/"),
            "ghcr.io"
        );
        assert_eq!(
            normalize_registry_host("http://localhost:5000/v2/"),
            "localhost:5000"
        );
        assert_eq!(
            normalize_registry_host("http://registry.local:80/"),
            "registry.local"
        );
        assert_eq!(normalize_registry_host("localhost:5000"), "localhost:5000");

        let scoped = parse_registry_key("https://ghcr.io/my-org/team/").unwrap();
        assert_eq!(scoped.host, "ghcr.io");
        assert_eq!(scoped.repo_prefix.as_deref(), Some("my-org/team"));
        assert!(scoped.matches("ghcr.io", "my-org/team/app"));
        assert!(scoped.matches("ghcr.io", "my-org/team"));
        assert!(!scoped.matches("ghcr.io", "my-org/team-other/app"));
        assert!(!scoped.matches("ghcr.io", "other-org/app"));
    }

    #[test]
    fn recognizes_gcp_registries_strictly() {
        for host in [
            "gcr.io",
            "us.gcr.io",
            "eu.gcr.io",
            "asia.gcr.io",
            "us-central1-docker.pkg.dev",
            "europe-west4-docker.pkg.dev",
        ] {
            assert!(is_gcp_registry(host), "expected GCP host: {host}");
        }
        for host in [
            "ghcr.io",
            "index.docker.io",
            "evilgcr.io",
            "not-pkg.dev",
            "gcr.io:5000",
            "123456789012.dkr.ecr.us-east-1.amazonaws.com",
            "myregistry.azurecr.io",
        ] {
            assert!(!is_gcp_registry(host), "expected non-GCP host: {host}");
        }
    }

    #[test]
    fn validates_credential_helper_names() {
        for valid in ["gcr", "ecr-login", "acr_env", "osxkeychain", "helper.v1"] {
            assert!(is_valid_helper_name(valid), "expected valid: {valid}");
        }
        for invalid in [
            "",
            ".",
            "..",
            "../evil",
            "foo/bar",
            "foo\\bar",
            "a..b",
            "foo;rm",
            "foo bar",
            &"a".repeat(MAX_HELPER_NAME_LEN + 1),
        ] {
            assert!(
                !is_valid_helper_name(invalid),
                "expected invalid: {invalid}"
            );
        }
    }

    #[tokio::test]
    async fn resolves_docker_config_auths_variants_and_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let auth_dockerhub = b64("hubuser:hub:pass:colons");
        let auth_ghcr = format!("{}\n", b64("ghuser:ghp_secret").trim_end_matches('='));
        let auth_empty_user = b64(":token-only");
        let config_json = serde_json::json!({
            "auths": {
                "https://index.docker.io/v1/": { "auth": auth_dockerhub },
                "https://GHCR.IO/v2/": { "auth": auth_ghcr },
                "ghcr.io/scoped-org": { "auth": b64("scoped:scoped-pass") },
                "harbor.example.com": { "username": "huser", "password": "hpass" },
                "acr.azurecr.io": { "identitytoken": "acr-id-token" },
                "bearer.example.com": { "registrytoken": "reg-bearer-token" },
                "emptyuser.example.com": { "auth": auth_empty_user },
                "broken.example.com": { "auth": "!!!not-base64!!!" },
                "nocolon.example.com": { "auth": b64("just-a-string") },
                "empty.example.com": {}
            }
        });
        std::fs::write(&config_path, serde_json::to_vec(&config_json).unwrap()).unwrap();

        let resolver = resolver_for_test(Some(config_path), None, false, String::new());

        // Docker Hub unqualified image and explicit aliases all match https://index.docker.io/v1/
        for image in [
            "alpine:latest",
            "docker.io/library/alpine:latest",
            "index.docker.io/library/alpine:latest",
            "registry-1.docker.io/library/alpine:latest",
        ] {
            assert_eq!(
                resolver.resolve(&parse_ref(image)).await,
                RegistryAuth::Basic("hubuser".into(), "hub:pass:colons".into()),
                "image={image}"
            );
        }

        // Unpadded + whitespace-wrapped base64 + case-insensitive host + /v2/ suffix
        assert_eq!(
            resolver
                .resolve(&parse_ref("ghcr.io/other-org/app:v1"))
                .await,
            RegistryAuth::Basic("ghuser".into(), "ghp_secret".into())
        );

        // Repository-scoped entry wins over registry-wide entry
        assert_eq!(
            resolver
                .resolve(&parse_ref("ghcr.io/scoped-org/sandbox:v1"))
                .await,
            RegistryAuth::Basic("scoped".into(), "scoped-pass".into())
        );
        // Non-matching prefix falls back to registry-wide entry
        assert_eq!(
            resolver
                .resolve(&parse_ref("ghcr.io/scoped-org-two/sandbox:v1"))
                .await,
            RegistryAuth::Basic("ghuser".into(), "ghp_secret".into())
        );

        // Explicit username/password fields
        assert_eq!(
            resolver
                .resolve(&parse_ref("harbor.example.com/proj/img:1"))
                .await,
            RegistryAuth::Basic("huser".into(), "hpass".into())
        );

        // identitytoken -> Bearer
        assert_eq!(
            resolver
                .resolve(&parse_ref("acr.azurecr.io/team/img:1"))
                .await,
            RegistryAuth::Bearer("acr-id-token".into())
        );

        // registrytoken -> Bearer
        assert_eq!(
            resolver
                .resolve(&parse_ref("bearer.example.com/team/img:1"))
                .await,
            RegistryAuth::Bearer("reg-bearer-token".into())
        );

        // Empty username with token
        assert_eq!(
            resolver
                .resolve(&parse_ref("emptyuser.example.com/img:1"))
                .await,
            RegistryAuth::Basic(String::new(), "token-only".into())
        );

        // Malformed / empty / unmatched entries fall back gracefully to Anonymous
        for image in [
            "broken.example.com/img:1",
            "nocolon.example.com/img:1",
            "empty.example.com/img:1",
            "unmatched.example.com/img:1",
        ] {
            assert_eq!(
                resolver.resolve(&parse_ref(image)).await,
                RegistryAuth::Anonymous,
                "image={image}"
            );
        }
    }

    #[tokio::test]
    async fn supports_kubernetes_dockerconfigjson_directory_env_and_secret_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let data_v1 = dir.path().join("..data_v1");
        let data_v2 = dir.path().join("..data_v2");
        std::fs::create_dir_all(&data_v1).unwrap();
        std::fs::create_dir_all(&data_v2).unwrap();

        let v1_json = serde_json::json!({
            "auths": { "registry.internal:5000": { "auth": b64("u1:p1") } }
        });
        let v2_json = serde_json::json!({
            "auths": { "registry.internal:5000": { "auth": b64("u2:p2") } }
        });
        std::fs::write(
            data_v1.join(".dockerconfigjson"),
            serde_json::to_vec(&v1_json).unwrap(),
        )
        .unwrap();
        std::fs::write(
            data_v2.join(".dockerconfigjson"),
            serde_json::to_vec(&v2_json).unwrap(),
        )
        .unwrap();

        let link = dir.path().join(".dockerconfigjson");
        #[cfg(unix)]
        std::os::unix::fs::symlink(data_v1.join(".dockerconfigjson"), &link).unwrap();

        // Discover via DOCKER_CONFIG env fallback when config.docker_config is None
        let resolver =
            resolver_for_test(None, Some(dir.path().to_path_buf()), false, String::new());
        let reference = parse_ref("registry.internal:5000/app/sandbox:v1");
        assert_eq!(
            resolver.resolve(&reference).await,
            RegistryAuth::Basic("u1".into(), "p1".into())
        );

        // Rotate symlink like Kubernetes Secret volume updates
        #[cfg(unix)]
        {
            std::fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink(data_v2.join(".dockerconfigjson"), &link).unwrap();
        }
        assert_eq!(
            resolver.resolve(&reference).await,
            RegistryAuth::Basic("u2".into(), "p2".into())
        );

        // Explicit sandboxd.toml docker_config takes precedence over DOCKER_CONFIG env
        let explicit_file = dir.path().join("explicit.json");
        std::fs::write(
            &explicit_file,
            serde_json::to_vec(&serde_json::json!({
                "auths": { "registry.internal:5000": { "auth": b64("explicit:secret") } }
            }))
            .unwrap(),
        )
        .unwrap();
        let explicit_resolver = resolver_for_test(
            Some(explicit_file),
            Some(dir.path().to_path_buf()),
            false,
            String::new(),
        );
        assert_eq!(
            explicit_resolver.resolve(&reference).await,
            RegistryAuth::Basic("explicit".into(), "secret".into())
        );
    }

    #[tokio::test]
    async fn handles_missing_or_null_or_malformed_docker_config_gracefully() {
        let dir = tempfile::tempdir().unwrap();

        // Missing file
        let missing = resolver_for_test(
            Some(dir.path().join("does-not-exist.json")),
            None,
            false,
            String::new(),
        );
        assert_eq!(
            missing.resolve(&parse_ref("ghcr.io/a/b:1")).await,
            RegistryAuth::Anonymous
        );

        // Invalid JSON
        let bad = dir.path().join("bad.json");
        std::fs::write(&bad, b"{not valid json").unwrap();
        let invalid = resolver_for_test(Some(bad), None, false, String::new());
        assert_eq!(
            invalid.resolve(&parse_ref("ghcr.io/a/b:1")).await,
            RegistryAuth::Anonymous
        );

        // Go-style explicit nulls
        let nulls = dir.path().join("nulls.json");
        std::fs::write(
            &nulls,
            br#"{"auths": null, "credHelpers": null, "credsStore": null}"#,
        )
        .unwrap();
        let null_resolver = resolver_for_test(Some(nulls), None, false, String::new());
        assert_eq!(
            null_resolver.resolve(&parse_ref("ghcr.io/a/b:1")).await,
            RegistryAuth::Anonymous
        );
    }

    #[tokio::test]
    async fn resolves_gcp_metadata_and_respects_precedence_and_gating() {
        let ok_response = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Metadata-Flavor: Google\r\n",
            "Content-Type: application/json\r\n",
            "Connection: close\r\n\r\n",
            r#"{"access_token":"ya29.test-gcp-token","expires_in":3599,"token_type":"Bearer"}"#,
        );
        let (url, hits) = spawn_mock_metadata_server(ok_response, Duration::ZERO).await;

        let resolver = resolver_for_test(None, None, true, url.clone());
        for image in [
            "us-central1-docker.pkg.dev/my-proj/repo/sandbox:v1",
            "gcr.io/my-proj/sandbox:v1",
            "us.gcr.io/my-proj/sandbox:v1",
        ] {
            assert_eq!(
                resolver.resolve(&parse_ref(image)).await,
                RegistryAuth::Basic("oauth2accesstoken".into(), "ya29.test-gcp-token".into()),
                "image={image}"
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        // Non-GCP registries never touch metadata server
        assert_eq!(
            resolver.resolve(&parse_ref("ghcr.io/org/img:1")).await,
            RegistryAuth::Anonymous
        );
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        // cloud_metadata_auth = false disables metadata lookup even for *.pkg.dev
        let disabled = resolver_for_test(None, None, false, url.clone());
        assert_eq!(
            disabled
                .resolve(&parse_ref("us-central1-docker.pkg.dev/p/r/i:1"))
                .await,
            RegistryAuth::Anonymous
        );
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        // Explicit Docker config entry takes precedence over GCP metadata
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        std::fs::write(
            &cfg,
            serde_json::to_vec(&serde_json::json!({
                "auths": {
                    "us-central1-docker.pkg.dev": { "auth": b64("_json_key:keydata") },
                    "gcr.io": {}
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let with_cfg = resolver_for_test(Some(cfg), None, true, url);
        assert_eq!(
            with_cfg
                .resolve(&parse_ref("us-central1-docker.pkg.dev/p/r/i:1"))
                .await,
            RegistryAuth::Basic("_json_key".into(), "keydata".into())
        );
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        // Empty `{}` entry in `auths` for gcr.io falls through to GCP metadata
        assert_eq!(
            with_cfg.resolve(&parse_ref("gcr.io/p/i:1")).await,
            RegistryAuth::Basic("oauth2accesstoken".into(), "ya29.test-gcp-token".into())
        );
        assert_eq!(hits.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn gcp_metadata_errors_missing_flavor_and_timeouts_fall_back_to_anonymous() {
        let missing_flavor = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: application/json\r\n",
            "Connection: close\r\n\r\n",
            r#"{"access_token":"should-not-trust"}"#,
        );
        let (url_no_flavor, _) = spawn_mock_metadata_server(missing_flavor, Duration::ZERO).await;
        let r1 = resolver_for_test(None, None, true, url_no_flavor);
        assert_eq!(
            r1.resolve(&parse_ref("us-central1-docker.pkg.dev/p/r/i:1"))
                .await,
            RegistryAuth::Anonymous
        );

        let not_found = "HTTP/1.1 404 Not Found\r\nMetadata-Flavor: Google\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (url_404, _) = spawn_mock_metadata_server(not_found, Duration::ZERO).await;
        let r2 = resolver_for_test(None, None, true, url_404);
        assert_eq!(
            r2.resolve(&parse_ref("us-central1-docker.pkg.dev/p/r/i:1"))
                .await,
            RegistryAuth::Anonymous
        );

        let slow_ok = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Metadata-Flavor: Google\r\n",
            "Connection: close\r\n\r\n",
            r#"{"access_token":"too-late"}"#,
        );
        let (url_slow, _) = spawn_mock_metadata_server(slow_ok, Duration::from_millis(500)).await;
        let mut r3 = resolver_for_test(None, None, true, url_slow);
        r3.metadata_client =
            build_metadata_client(Duration::from_millis(100), Duration::from_millis(100));
        assert_eq!(
            r3.resolve(&parse_ref("us-central1-docker.pkg.dev/p/r/i:1"))
                .await,
            RegistryAuth::Anonymous
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn invokes_cred_helpers_and_creds_store_with_precedence_and_timeouts() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let write_helper = |suffix: &str, script: &str| {
            let path = bin_dir.join(format!("docker-credential-{suffix}"));
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };

        write_helper(
            "mock",
            "#!/bin/sh\n\
             read -r url\n\
             case \"$url\" in\n\
               *ecr.amazonaws.com*) echo '{\"Username\":\"AWS\",\"Secret\":\"ecr-pass\"}' ;;\n\
               *token.example.com*) echo '{\"Username\":\"<token>\",\"Secret\":\"helper-bearer\"}' ;;\n\
               https://index.docker.io/v1/) echo '{\"Username\":\"store-hub\",\"Secret\":\"store-pass\"}' ;;\n\
               *) exit 1 ;;\n\
             esac\n",
        );
        write_helper("slow", "#!/bin/sh\nsleep 5\n");

        let cfg_path = dir.path().join("config.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec(&serde_json::json!({
                "auths": {
                    "explicit.example.com": { "auth": b64("inline:pass") },
                    "123.dkr.ecr.amazonaws.com": {}
                },
                "credHelpers": {
                    "123.dkr.ecr.amazonaws.com": "mock",
                    "token.example.com": "mock",
                    "disabled.example.com": "",
                    "slow.example.com": "slow",
                    "bad.example.com": "../escape"
                },
                "credsStore": "mock"
            }))
            .unwrap(),
        )
        .unwrap();

        let mut resolver = resolver_for_test(Some(cfg_path), None, false, String::new());
        resolver.helper_search_dir = Some(bin_dir);
        resolver.helper_timeout = Duration::from_secs(2);

        // auths takes precedence over credsStore
        assert_eq!(
            resolver
                .resolve(&parse_ref("explicit.example.com/a/b:1"))
                .await,
            RegistryAuth::Basic("inline".into(), "pass".into())
        );

        // Empty auths entry falls through to credHelpers (Basic)
        assert_eq!(
            resolver
                .resolve(&parse_ref("123.dkr.ecr.amazonaws.com/repo:1"))
                .await,
            RegistryAuth::Basic("AWS".into(), "ecr-pass".into())
        );

        // credHelpers returning `<token>` maps to Bearer
        assert_eq!(
            resolver
                .resolve(&parse_ref("token.example.com/a/b:1"))
                .await,
            RegistryAuth::Bearer("helper-bearer".into())
        );

        // credHelpers with "" suppresses credsStore
        assert_eq!(
            resolver
                .resolve(&parse_ref("disabled.example.com/a/b:1"))
                .await,
            RegistryAuth::Anonymous
        );

        // credsStore fallback for Docker Hub receives https://index.docker.io/v1/
        assert_eq!(
            resolver.resolve(&parse_ref("alpine:latest")).await,
            RegistryAuth::Basic("store-hub".into(), "store-pass".into())
        );

        // Timed-out helper falls back to Anonymous
        resolver.helper_timeout = Duration::from_millis(150);
        assert_eq!(
            resolver.resolve(&parse_ref("slow.example.com/a/b:1")).await,
            RegistryAuth::Anonymous
        );
        resolver.helper_timeout = Duration::from_secs(2);

        // Invalid helper suffix rejected safely -> Anonymous
        assert_eq!(
            resolver.resolve(&parse_ref("bad.example.com/a/b:1")).await,
            RegistryAuth::Anonymous
        );

        // Helper non-zero exit falls back to Anonymous
        assert_eq!(
            resolver
                .resolve(&parse_ref("unknown.example.com/a/b:1"))
                .await,
            RegistryAuth::Anonymous
        );
    }
}
