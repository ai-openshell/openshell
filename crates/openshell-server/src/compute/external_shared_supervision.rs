// SPDX-License-Identifier: Apache-2.0

//! Gateway-owned shared supervision for external compute drivers.
//!
//! A driver that lists `openshell.compute.shared-supervision` only runs
//! workloads. For each launch the gateway:
//!
//! 1. **Reserves** the generation before calling the driver: a route, a
//!    single-use Join token, the supervisor-side Join material, and a proxy CA,
//!    sealed in the credential store and keyed by sandbox. A retry of the same
//!    generation gets the same reservation back while its Join token is unused
//!    and unexpired, so a workload the driver already started can still join.
//! 2. Sends the workload-facing part (`SharedSupervisionLaunch`) with
//!    `CreateSandbox` / `StartSandbox`.
//! 3. **Publishes** the instance on the shared supervisor pool from the
//!    reservation plus the facts the driver returns
//!    (`SharedSupervisionRuntime`).
//!
//! Withdrawal is one rule: an instance is withdrawn once the sandbox record no
//! longer runs its generation ([`ExternalSharedSupervision::withdraw_ended`]).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use crate::persistence::{ObjectId, ObjectName, PersistenceError, WriteCondition};
use crate::supervisor_pool::SupervisorPool;
use openshell_core::ObjectWorkspace as _;
use openshell_core::jwt::{
    SandboxId, SandboxLaunchAuthentication, SandboxRuntimeIdentity, SessionRotation,
    SessionVerificationKey,
};
use openshell_core::proto::Sandbox;
use openshell_core::proto::compute::v1::{
    DriverSandbox, DriverSandboxSpec, SharedSupervisionLaunch, SharedSupervisionRuntime,
};
use openshell_core::proto::datamodel::v1::CredentialHandle;
use openshell_core::sandbox_env::MainProcessConfig;
use openshell_credential_issuer::SecretOwner;
use openshell_isolation_interface::contract::{ProvisioningEvidence, ResolvedWorkloadIdentity};
use openshell_sandbox_backend::bootstrap::{PendingJoinServer, provision_pending};
use openshell_sandbox_backend::boundary_protocol::{
    BoundaryConfig, BoundaryListener, GatewayVerificationKey, SandboxRuntimeDescriptor,
    SandboxTlsClientConfig, SandboxTlsServerConfig, SandboxTransport,
};
use openshell_sandbox_backend::runtime_routed::new_route_handle;
use openshell_supervisor_control::{
    LaunchError, PoolLimits, ProxyCaMaterial, RegistrationTraceContext,
    SandboxInstanceRegistration, SecretPem, SharedSupervision, SupervisorHostController,
};
use prost::Message as _;
use rcgen::{CertificateParams, DnType, IsCa, KeyUsagePurpose};
use serde::{Deserialize, Serialize};
use tonic::Status;

const SUPERVISOR_AUTHORITY: &str = "openshell-supervisor.internal";
const PLACEHOLDER_TLS_CERT_PATH: &str = "/.openshell/state/bootstrap/tls.crt";
const PLACEHOLDER_TLS_KEY_PATH: &str = "/.openshell/state/bootstrap/tls.key";
/// Object type of a sandbox's launch reservation.
const RESERVATION_OBJECT_TYPE: &str = "shared_supervision_launch";
/// Credential key of a reservation's sealed secrets.
const RESERVATION_SECRET_KEY: &str = "SHARED_SUPERVISION_LAUNCH";
/// A reservation whose Join token expires sooner than this is replaced, so the
/// workload has time to dial before the token expires.
const JOIN_REUSE_MARGIN_SECS: i64 = 60;

/// Gateway settings for shared supervision of an external compute driver.
#[derive(Clone, Debug)]
pub struct ExternalSharedSupervisionOptions {
    pub(crate) pool_limits: PoolLimits,
    pub(crate) recovery_timeout_secs: Option<u32>,
    /// The coordinator of a shared supervisor the driver's factory started,
    /// if any; otherwise the gateway creates one.
    pub(crate) supervision: Option<SharedSupervision>,
}

/// Gateway-side shared supervision coordinator for an external compute driver.
#[derive(Clone)]
pub struct ExternalSharedSupervision {
    supervision: SharedSupervision,
    pool: Arc<OnceLock<Arc<SupervisorPool>>>,
}

impl std::fmt::Debug for ExternalSharedSupervision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalSharedSupervision")
            .finish_non_exhaustive()
    }
}

/// Non-secret part of a reservation, stored in the gateway database.
#[derive(Serialize, Deserialize)]
struct ReservationRecord {
    generation: String,
    session_id: String,
    auth_epoch: u64,
    route: String,
    /// Unix seconds.
    join_expires_at: i64,
    /// Encoded `CredentialHandle` of the sealed [`ReservationSecrets`].
    secrets_handle: Vec<u8>,
}

/// Sealed part of a reservation.
#[derive(Clone, Serialize, Deserialize)]
struct ReservationSecrets {
    supervisor_endpoints: Vec<String>,
    join_token: String,
    verification_key: SessionVerificationKey,
    signing_key_pem: String,
    token_id: String,
    certificate_pem: String,
    private_key_pem: String,
    client_tls: SandboxTlsClientConfig,
    proxy_ca_certificate_pem: String,
    proxy_ca_private_key_pem: String,
}

impl ReservationSecrets {
    fn pending_join_server(&self) -> PendingJoinServer {
        PendingJoinServer {
            verification_key: self.verification_key.clone(),
            signing_key_pem: self.signing_key_pem.clone(),
            token_id: self.token_id.clone(),
            certificate_pem: self.certificate_pem.clone(),
            private_key_pem: self.private_key_pem.clone(),
            client_tls: self.client_tls.clone(),
        }
    }
}

/// A launch reserved before calling the driver.
pub struct PreparedSharedLaunch {
    route: String,
    sandbox_id: String,
    sandbox_name: String,
    container_image: String,
    main_process_spec: String,
    child_env: HashMap<String, String>,
    authentication: SandboxLaunchAuthentication,
    secrets: ReservationSecrets,
}

impl PreparedSharedLaunch {
    /// The workload-facing part sent to the driver.
    pub(crate) fn launch(&self) -> SharedSupervisionLaunch {
        SharedSupervisionLaunch {
            supervisor_endpoints: self.secrets.supervisor_endpoints.clone(),
            join_token: self.secrets.join_token.clone(),
            proxy_ca_certificate_pem: self.secrets.proxy_ca_certificate_pem.clone(),
        }
    }
}

impl ExternalSharedSupervision {
    pub(crate) fn new(options: ExternalSharedSupervisionOptions) -> Self {
        let supervision = options.supervision.unwrap_or_default();
        supervision.set_pool_limits(options.pool_limits);
        if let Some(timeout) = options.recovery_timeout_secs {
            supervision.set_recovery_timeout_secs(timeout);
        }
        Self {
            supervision,
            pool: Arc::default(),
        }
    }

    pub(crate) fn controller(&self) -> &SupervisorHostController {
        self.supervision.controller()
    }

    /// Install the gateway's supervisor pool once it starts.
    pub(crate) fn attach_pool(&self, pool: Arc<SupervisorPool>) {
        let _ = self.pool.set(pool);
    }

    fn pool(&self) -> Result<&Arc<SupervisorPool>, Status> {
        self.pool
            .get()
            .ok_or_else(|| Status::unavailable("the shared supervisor pool is not running yet"))
    }

    /// Reserve `authentication`'s generation of `sandbox` and return what the
    /// driver needs to launch it.
    pub(crate) async fn prepare(
        &self,
        sandbox: &Sandbox,
        driver_sandbox: &DriverSandbox,
        authentication: SandboxLaunchAuthentication,
    ) -> Result<PreparedSharedLaunch, Status> {
        authentication
            .validate()
            .map_err(|error| Status::internal(format!("invalid launch authentication: {error}")))?;
        let (route, secrets) = self.reserve(sandbox, &authentication).await?;
        let spec = driver_sandbox.spec.as_ref();
        Ok(PreparedSharedLaunch {
            route,
            sandbox_id: sandbox.object_id().to_string(),
            sandbox_name: sandbox.object_name().to_string(),
            container_image: spec
                .and_then(|spec| spec.template.as_ref())
                .map(|template| template.image.clone())
                .unwrap_or_default(),
            main_process_spec: MainProcessConfig::encode_driver_spec(spec).map_err(|error| {
                Status::invalid_argument(format!("encode main process spec: {error}"))
            })?,
            child_env: build_child_env(spec),
            authentication,
            secrets,
        })
    }

    /// Publish a prepared launch with the facts the driver returned.
    pub(crate) async fn publish(
        &self,
        prepared: PreparedSharedLaunch,
        runtime: SharedSupervisionRuntime,
    ) -> Result<(), Status> {
        let registration = registration(prepared, runtime)?;
        // The pool persists the sealed launch material itself.
        self.supervision
            .launch(&registration, None, None, |_| async {
                Ok::<(), std::convert::Infallible>(())
            })
            .await
            .map_err(|error| match error {
                LaunchError::Persist(never) => match never {},
                LaunchError::Invalid(err) => {
                    Status::internal(format!("invalid shared supervision registration: {err}"))
                }
                LaunchError::Refused(err) => Status::resource_exhausted(err.to_string()),
                LaunchError::Unplaced(reason) => Status::unavailable(reason),
            })
    }

    /// Withdraw the sandbox's instances and reservation whose generation the
    /// sandbox record no longer runs.
    pub(crate) async fn withdraw_ended(&self, sandbox_id: &str) -> Result<(), String> {
        let Some(pool) = self.pool.get() else {
            return Ok(());
        };
        pool.withdraw_ended(sandbox_id).await?;
        let Some((record, version, workspace)) = load_reservation(pool, sandbox_id)
            .await
            .map_err(|status| status.message().to_string())?
        else {
            return Ok(());
        };
        let sandbox = pool
            .store()
            .get_message::<Sandbox>(sandbox_id)
            .await
            .map_err(|error| format!("read sandbox lifecycle state: {error}"))?;
        if crate::supervisor_pool::generation_runs(sandbox.as_ref(), &record.generation) {
            return Ok(());
        }
        match pool
            .store()
            .delete_if(
                RESERVATION_OBJECT_TYPE,
                &reservation_id(sandbox_id),
                version,
            )
            .await
        {
            Ok(_) | Err(PersistenceError::Conflict { .. }) => {}
            Err(error) => return Err(format!("remove shared supervision reservation: {error}")),
        }
        discard_secrets(pool, &workspace, sandbox_id, &record.secrets_handle).await;
        Ok(())
    }

    /// Return the generation's reservation, or replace whatever the sandbox
    /// holds with a fresh one.
    async fn reserve(
        &self,
        sandbox: &Sandbox,
        authentication: &SandboxLaunchAuthentication,
    ) -> Result<(String, ReservationSecrets), Status> {
        let pool = self.pool()?;
        let sandbox_id = sandbox.object_id();
        let workspace = sandbox.object_workspace();
        let owner = SecretOwner::supervisor_instance(workspace, sandbox_id);
        let generation = authentication.supervisor.runtime_generation.as_str();
        let redeemed = sandbox
            .metadata
            .as_ref()
            .and_then(|meta| {
                meta.annotations
                    .get(crate::auth::sandbox_session::REDEEMED_JOIN_GENERATION_ANNOTATION)
            })
            .is_some_and(|value| value == generation);
        // One retry covers a concurrent reservation by another replica.
        for _ in 0..2 {
            let existing = load_reservation(pool, sandbox_id).await?;
            if let Some((record, _, _)) = &existing
                && record.generation == generation
                && record.session_id == authentication.supervisor.session_id.to_string()
                && record.auth_epoch == authentication.supervisor.auth_epoch.get()
                && record.join_expires_at > now_secs() + JOIN_REUSE_MARGIN_SECS
                && !redeemed
            {
                let secrets = unseal(pool, owner, &record.secrets_handle).await?;
                return Ok((record.route.clone(), secrets));
            }
            let supervisor_endpoints = pool
                .live_runtime_addresses()
                .await
                .map_err(Status::unavailable)?;
            if supervisor_endpoints.is_empty() {
                return Err(Status::unavailable(
                    "no shared supervisor is connected to the gateway",
                ));
            }
            let (record, secrets) = mint(sandbox_id, authentication, supervisor_endpoints)?;
            let handle = seal(pool, owner, &secrets).await?;
            let record = ReservationRecord {
                secrets_handle: handle.encode_to_vec(),
                ..record
            };
            let payload = serde_json::to_vec(&record)
                .map_err(|_| Status::internal("encode shared supervision reservation"))?;
            let condition = existing
                .as_ref()
                .map_or(WriteCondition::MustCreate, |(_, version, _)| {
                    WriteCondition::MatchResourceVersion(*version)
                });
            match pool
                .store()
                .put_if(
                    RESERVATION_OBJECT_TYPE,
                    &reservation_id(sandbox_id),
                    sandbox_id,
                    workspace,
                    &payload,
                    None,
                    condition,
                )
                .await
            {
                Ok(_) => {
                    if let Some((previous, _, _)) = existing {
                        // The replaced route can never be joined again.
                        pool.withdraw_route(&previous.route)
                            .await
                            .map_err(Status::unavailable)?;
                        discard_secrets(pool, workspace, sandbox_id, &previous.secrets_handle)
                            .await;
                    }
                    return Ok((record.route, secrets));
                }
                Err(
                    PersistenceError::Conflict { .. } | PersistenceError::UniqueViolation { .. },
                ) => {
                    discard_secrets(pool, workspace, sandbox_id, &record.secrets_handle).await;
                }
                Err(error) => {
                    discard_secrets(pool, workspace, sandbox_id, &record.secrets_handle).await;
                    return Err(Status::unavailable(format!(
                        "store shared supervision reservation: {error}"
                    )));
                }
            }
        }
        Err(Status::aborted(
            "the shared supervision reservation changed concurrently; retry",
        ))
    }
}

/// Object IDs are unique across types, so the sandbox ID needs a prefix.
fn reservation_id(sandbox_id: &str) -> String {
    format!("{RESERVATION_OBJECT_TYPE}:{sandbox_id}")
}

fn now_secs() -> i64 {
    openshell_core::time::now_ms() / 1000
}

async fn load_reservation(
    pool: &SupervisorPool,
    sandbox_id: &str,
) -> Result<Option<(ReservationRecord, u64, String)>, Status> {
    let Some(object) = pool
        .store()
        .get(RESERVATION_OBJECT_TYPE, &reservation_id(sandbox_id))
        .await
        .map_err(|error| {
            Status::unavailable(format!("read shared supervision reservation: {error}"))
        })?
    else {
        return Ok(None);
    };
    let record = serde_json::from_slice(&object.payload)
        .map_err(|_| Status::internal("invalid shared supervision reservation"))?;
    Ok(Some((record, object.resource_version, object.workspace)))
}

fn mint(
    sandbox_id: &str,
    authentication: &SandboxLaunchAuthentication,
    supervisor_endpoints: Vec<String>,
) -> Result<(ReservationRecord, ReservationSecrets), Status> {
    let route = new_route_handle();
    let supervisor = &authentication.supervisor;
    let identity = SandboxRuntimeIdentity {
        sandbox_id: SandboxId::parse(sandbox_id.to_string())
            .map_err(|error| Status::internal(format!("invalid sandbox ID: {error}")))?,
        runtime_generation: supervisor.runtime_generation.clone(),
        auth_epoch: supervisor.auth_epoch,
    };
    let join_expires_at = now_secs()
        + i64::try_from(openshell_core::jwt::JOIN_TOKEN_TTL.as_secs()).unwrap_or(i64::MAX);
    let (credentials, pending) = provision_pending(
        &identity,
        supervisor.session_id,
        &authentication.gateway_id,
        supervisor_endpoints.join(","),
        route.clone(),
        openshell_core::jwt::JOIN_TOKEN_TTL,
    )
    .map_err(|error| Status::internal(format!("provision join token: {error}")))?;
    let proxy_ca = generate_proxy_ca_material()
        .map_err(|error| Status::internal(format!("generate proxy CA material: {error}")))?;
    Ok((
        ReservationRecord {
            generation: supervisor.runtime_generation.to_string(),
            session_id: supervisor.session_id.to_string(),
            auth_epoch: supervisor.auth_epoch.get(),
            route,
            join_expires_at,
            secrets_handle: Vec::new(),
        },
        ReservationSecrets {
            supervisor_endpoints,
            join_token: credentials.join_token,
            verification_key: pending.verification_key,
            signing_key_pem: pending.signing_key_pem,
            token_id: pending.token_id,
            certificate_pem: pending.certificate_pem,
            private_key_pem: pending.private_key_pem,
            client_tls: pending.client_tls,
            proxy_ca_certificate_pem: proxy_ca.certificate_pem,
            proxy_ca_private_key_pem: proxy_ca.private_key_pem.expose_secret().to_string(),
        },
    ))
}

async fn seal(
    pool: &SupervisorPool,
    owner: SecretOwner<'_>,
    secrets: &ReservationSecrets,
) -> Result<CredentialHandle, Status> {
    let value = serde_json::to_string(secrets)
        .map_err(|_| Status::internal("encode shared supervision reservation secrets"))?;
    pool.credentials()
        .store_secrets_with_object_id(
            owner,
            &uuid::Uuid::new_v4().to_string(),
            &HashMap::from([(RESERVATION_SECRET_KEY.to_string(), value)]),
            &HashMap::new(),
        )
        .await
        .map_err(|status| {
            Status::unavailable(format!(
                "seal shared supervision reservation: {}",
                status.message()
            ))
        })?
        .remove(RESERVATION_SECRET_KEY)
        .ok_or_else(|| Status::internal("the credential store kept no reservation secrets"))
}

async fn unseal(
    pool: &SupervisorPool,
    owner: SecretOwner<'_>,
    handle: &[u8],
) -> Result<ReservationSecrets, Status> {
    let handle = CredentialHandle::decode(handle)
        .map_err(|_| Status::internal("invalid shared supervision reservation handle"))?;
    let mut resolved = pool
        .credentials()
        .resolve_secrets(
            owner,
            &HashMap::from([(RESERVATION_SECRET_KEY.to_string(), handle)]),
            0,
        )
        .await
        .map_err(|status| {
            Status::unavailable(format!(
                "load shared supervision reservation: {}",
                status.message()
            ))
        })?;
    let value = resolved
        .values
        .remove(RESERVATION_SECRET_KEY)
        .ok_or_else(|| Status::internal("shared supervision reservation secrets are missing"))?;
    serde_json::from_str(&value)
        .map_err(|_| Status::internal("invalid shared supervision reservation secrets"))
}

async fn discard_secrets(pool: &SupervisorPool, workspace: &str, sandbox_id: &str, handle: &[u8]) {
    let Ok(handle) = CredentialHandle::decode(handle) else {
        return;
    };
    if let Err(status) = pool
        .credentials()
        .delete_secrets(
            SecretOwner::supervisor_instance(workspace, sandbox_id),
            &HashMap::from([(RESERVATION_SECRET_KEY.to_string(), handle)]),
        )
        .await
    {
        tracing::warn!(
            sandbox_id,
            error = %status.message(),
            "could not delete replaced shared supervision reservation secrets"
        );
    }
}

/// Where the workload dials the shared supervisor: the driver's bind-mounted
/// Unix socket, its vsock port, or the supervisor endpoints over TCP.
fn listener(
    prepared: &PreparedSharedLaunch,
    runtime: &SharedSupervisionRuntime,
) -> Result<BoundaryListener, Status> {
    let tls = SandboxTlsServerConfig {
        certificate_chain_path: PathBuf::from(PLACEHOLDER_TLS_CERT_PATH),
        private_key_path: PathBuf::from(PLACEHOLDER_TLS_KEY_PATH),
    };
    let route = prepared.route.clone();
    let unix_socket = runtime.runtime_unix_socket.trim();
    match (unix_socket.is_empty(), runtime.runtime_vsock_port) {
        (false, 0) => {
            let socket_path = PathBuf::from(unix_socket);
            if !socket_path.is_absolute() {
                return Err(Status::invalid_argument(
                    "compute driver runtime_unix_socket must be an absolute path",
                ));
            }
            Ok(BoundaryListener::RuntimeInitiatedRoutedUnix {
                socket_path,
                route,
                tls,
            })
        }
        (true, 0) => Ok(BoundaryListener::RuntimeInitiatedTlsTcp {
            authority: SUPERVISOR_AUTHORITY.to_string(),
            addresses: prepared
                .secrets
                .supervisor_endpoints
                .iter()
                .map(|endpoint| {
                    endpoint.parse::<SocketAddr>().map_err(|error| {
                        Status::internal(format!(
                            "invalid shared supervisor endpoint {endpoint:?}: {error}"
                        ))
                    })
                })
                .collect::<Result<_, _>>()?,
            tls,
            route: Some(route),
        }),
        (true, u32::MAX) => Err(Status::invalid_argument(
            "compute driver runtime_vsock_port must be a valid port",
        )),
        (true, host_port) => Ok(BoundaryListener::RuntimeInitiatedRoutedVsock {
            host_port,
            route,
            tls,
        }),
        (false, _) => Err(Status::invalid_argument(
            "compute driver cannot set both runtime_unix_socket and runtime_vsock_port",
        )),
    }
}

/// Build the supervisor registration from a reservation and the driver's facts.
fn registration(
    prepared: PreparedSharedLaunch,
    runtime: SharedSupervisionRuntime,
) -> Result<SandboxInstanceRegistration, Status> {
    let listener = listener(&prepared, &runtime)?;
    let identity = runtime.resolved_identity.ok_or_else(|| {
        Status::internal("compute driver omitted resolved_identity for shared supervision")
    })?;
    let workload_identity = ResolvedWorkloadIdentity::new(
        identity.uid,
        identity.gid,
        identity.supplementary_gids,
        identity.source,
        identity.resource_digest,
    )
    .map_err(|error| {
        Status::internal(format!(
            "compute driver returned invalid workload identity: {error}"
        ))
    })?;
    let provisioning_evidence: ProvisioningEvidence =
        serde_json::from_slice(&runtime.provisioning_evidence).map_err(|error| {
            Status::internal(format!(
                "compute driver returned invalid provisioning evidence: {error}"
            ))
        })?;
    let resource_claims: BTreeMap<String, String> = runtime.resource_claims.into_iter().collect();
    let SandboxLaunchAuthentication {
        supervisor: auth,
        gateway_id,
        verification_keys,
    } = prepared.authentication;
    let verification_keys = verification_keys
        .into_iter()
        .map(|key| {
            let public_key_pem = String::from_utf8(key.public_key_pem).map_err(|error| {
                Status::internal(format!("invalid gateway verification key PEM: {error}"))
            })?;
            Ok(GatewayVerificationKey {
                key_id: key.key_id,
                public_key_pem,
            })
        })
        .collect::<Result<Vec<_>, Status>>()?;
    let session_rotation = SessionRotation::new(1)
        .map_err(|error| Status::internal(format!("invalid session rotation: {error}")))?;
    let generation = auth.runtime_generation.to_string();
    let pending = prepared.secrets.pending_join_server();
    let tls = pending.client_tls.clone();
    let bootstrap = pending.finish(BoundaryConfig {
        boundary_id: prepared.sandbox_id.clone(),
        generation: generation.clone(),
        session_id: auth.session_id,
        session_rotation,
        auth_epoch: auth.auth_epoch,
        gateway_id,
        verification_keys,
        listener,
        resource_claims: resource_claims.clone(),
        resource_claim_files: BTreeMap::new(),
        workload_identity: workload_identity.clone(),
        provisioning_evidence: provisioning_evidence.clone(),
        child_env: prepared.child_env,
    });
    Ok(SandboxInstanceRegistration {
        sandbox_id: prepared.sandbox_id.clone(),
        sandbox_name: prepared.sandbox_name,
        runtime_descriptor: SandboxRuntimeDescriptor {
            boundary_id: prepared.sandbox_id,
            generation,
            session_id: auth.session_id,
            workload_identity,
            transport: SandboxTransport::RuntimeInitiatedRouted {
                authority: SUPERVISOR_AUTHORITY.to_string(),
                route: prepared.route.clone(),
            },
            tls,
            host_gateway_ip: None,
            resource_claims,
            provisioning_evidence,
        },
        bootstrap: Some(bootstrap),
        auth,
        main_process_spec: prepared.main_process_spec,
        workdir: None,
        container_image: prepared.container_image,
        proxy_ca: ProxyCaMaterial {
            certificate_pem: prepared.secrets.proxy_ca_certificate_pem,
            private_key_pem: SecretPem::new(prepared.secrets.proxy_ca_private_key_pem),
        },
        route: prepared.route,
        trace_context: RegistrationTraceContext::current(),
    })
}

fn build_child_env(spec: Option<&DriverSandboxSpec>) -> HashMap<String, String> {
    let Some(spec) = spec else {
        return HashMap::new();
    };
    let mut env = HashMap::new();
    let template_env = spec
        .template
        .as_ref()
        .map(|template| template.environment.iter());
    for (name, value) in template_env
        .into_iter()
        .flatten()
        .chain(spec.environment.iter())
    {
        if !name.starts_with("OPENSHELL_") {
            env.insert(name.clone(), value.clone());
        }
    }
    env
}

fn generate_proxy_ca_material() -> Result<ProxyCaMaterial, String> {
    let key = openshell_crypto::pki::generate_keypair()
        .map_err(|error| format!("generate proxy CA key: {error}"))?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "OpenShell Sandbox CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "OpenShell");
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = openshell_crypto::pki::self_signed(params, &key)
        .map_err(|error| format!("generate proxy CA certificate: {error}"))?;
    Ok(ProxyCaMaterial {
        certificate_pem: certificate.pem(),
        private_key_pem: SecretPem::new(
            key.serialize_pem()
                .map_err(|error| format!("export proxy CA key: {error}"))?,
        ),
    })
}

#[cfg(test)]
mod tests;
