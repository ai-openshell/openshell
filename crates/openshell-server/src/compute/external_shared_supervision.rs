// SPDX-License-Identifier: Apache-2.0

//! Gateway-owned shared supervision for external compute drivers.
//!
//! Whenever gateway TLS and launch signing are enabled, the gateway attaches
//! `SharedSupervisionLaunch` to `CreateSandbox` / `StartSandbox` requests when
//! at least one shared supervisor replica is connected:
//!
//! - Drivers that run dedicated supervisors ignore the field and return
//!   `shared_supervision: None`.
//! - Drivers that use shared supervision pass the supervisor endpoints,
//!   single-use Join token, and public proxy CA to the workload and return
//!   `SharedSupervisionRuntime` (`resolved_identity`, `provisioning_evidence`,
//!   `resource_claims`, and optional `preferred_member`). Workload config and
//!   TLS private keys stay with the supervisor.
//! - The gateway builds [`SandboxInstanceRegistration`] (including its
//!   `JoinServerConfig` bootstrap) in-process, persists and places it on the
//!   shared supervisor pool, and withdraws routes directly on stop, suspend,
//!   delete, or restart.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::persistence::{ObjectId, ObjectName};
use openshell_core::jwt::{
    SandboxId, SandboxLaunchAuthentication, SandboxRuntimeIdentity, SessionRotation,
    SessionVerificationKey,
};
use openshell_core::proto::Sandbox;
use openshell_core::proto::compute::v1::{
    DriverSandbox, DriverSandboxSpec, SharedSupervisionLaunch, SharedSupervisionRuntime,
};
use openshell_core::sandbox_env::MainProcessConfig;
use openshell_isolation_interface::contract::{ProvisioningEvidence, ResolvedWorkloadIdentity};
use openshell_sandbox_backend::bootstrap::{PendingJoinServer, provision_pending};
use openshell_sandbox_backend::boundary_protocol::{
    BoundaryConfig, BoundaryListener, GatewayVerificationKey, SandboxRuntimeDescriptor,
    SandboxTlsServerConfig, SandboxTransport,
};
use openshell_sandbox_backend::runtime_routed::new_route_handle;
use openshell_supervisor_control::{
    LaunchError, PoolLimits, ProxyCaMaterial, RegistrationTraceContext,
    SandboxAssignmentRetirement, SandboxInstanceRegistration, SecretPem, SharedSupervision,
    SupervisorHostController,
};
use rcgen::{CertificateParams, DnType, IsCa, KeyUsagePurpose};
use tonic::Status;

const SUPERVISOR_AUTHORITY: &str = "openshell-supervisor.internal";
const PLACEHOLDER_TLS_CERT_PATH: &str = "/.openshell/state/bootstrap/tls.crt";
const PLACEHOLDER_TLS_KEY_PATH: &str = "/.openshell/state/bootstrap/tls.key";

/// Gateway configuration passed into `ComputeRuntime::new_remote_driver_with_shared_supervision`.
#[derive(Clone, Debug)]
pub struct ExternalSharedSupervisionOptions {
    pub(crate) pool_limits: PoolLimits,
    pub(crate) recovery_timeout_secs: Option<u32>,
}

/// Gateway-side shared supervision coordinator for an external compute driver.
#[derive(Clone, Debug)]
pub struct ExternalSharedSupervision {
    supervision: SharedSupervision,
}

/// Gateway-side secrets and metadata prepared before calling the driver.
pub struct PreparedSharedLaunch {
    proto: SharedSupervisionLaunch,
    state: PreparedSharedLaunchState,
}

enum PreparedSharedLaunchState {
    /// Fresh launch not yet published to the shared supervisor pool.
    Fresh(Box<FreshSharedLaunch>),
    /// Already-published registration reused on an idempotent same-generation retry.
    Existing,
}

struct FreshSharedLaunch {
    route: String,
    sandbox_id: String,
    sandbox_name: String,
    generation: String,
    gateway_id: String,
    verification_keys: Vec<SessionVerificationKey>,
    supervisor_addrs: Vec<SocketAddr>,
    container_image: String,
    main_process_spec: String,
    child_env: HashMap<String, String>,
    auth: openshell_core::jwt::SupervisorAuthBundle,
    pending_bootstrap: PendingJoinServer,
    proxy_ca: ProxyCaMaterial,
}

impl PreparedSharedLaunch {
    pub(crate) fn proto(&self) -> SharedSupervisionLaunch {
        self.proto.clone()
    }
}

impl ExternalSharedSupervision {
    pub(crate) fn new(options: ExternalSharedSupervisionOptions) -> Self {
        let supervision = SharedSupervision::new();
        supervision.set_pool_limits(options.pool_limits);
        if let Some(timeout) = options.recovery_timeout_secs {
            supervision.set_recovery_timeout_secs(timeout);
        }
        Self { supervision }
    }

    pub(crate) fn controller(&self) -> &SupervisorHostController {
        self.supervision.controller()
    }

    async fn live_supervisor_endpoints(&self) -> Result<Vec<String>, Status> {
        let mut endpoints: BTreeSet<String> = self
            .supervision
            .controller()
            .connected_members()
            .into_iter()
            .filter(|member| !member.leaving)
            .map(|member| member.runtime_address)
            .filter(|address| !address.trim().is_empty())
            .collect();
        if let Some(placement) = self.supervision.controller().placement() {
            let durable = placement.live_runtime_addresses().await.map_err(|error| {
                Status::unavailable(format!("discover shared supervisor endpoints: {error}"))
            })?;
            endpoints.extend(
                durable
                    .into_iter()
                    .filter(|address| !address.trim().is_empty()),
            );
        }
        Ok(endpoints.into_iter().collect())
    }

    async fn existing_generation_registration(
        &self,
        sandbox_id: &str,
        generation: &str,
    ) -> Result<Option<(SandboxInstanceRegistration, Option<String>)>, Status> {
        let (assignment, retry_join_token) = if let Some(placement) =
            self.supervision.controller().placement()
        {
            let Some(published) = placement
                .sandbox_generation_assignment(sandbox_id.to_string(), generation.to_string())
                .await
                .map_err(|error| {
                    Status::unavailable(format!(
                        "read existing shared supervision assignment: {error}"
                    ))
                })?
            else {
                return Ok(None);
            };
            (published.assignment, published.retry_join_token)
        } else if let Some(assignment) = self
            .supervision
            .controller()
            .assignments()
            .into_iter()
            .find(|entry| {
                !entry.prepared && entry.sandbox_id == sandbox_id && entry.generation == generation
            })
        {
            (assignment, None)
        } else {
            return Ok(None);
        };
        SandboxInstanceRegistration::from_assignment(&assignment)
            .map(|registration| Some((registration, retry_join_token)))
            .map_err(|error| {
                Status::internal(format!(
                    "decode existing shared supervision assignment: {error}"
                ))
            })
    }

    /// Mint the route, single-use Join token, supervisor join material, and
    /// proxy CA for one launch when at least one shared supervisor is
    /// connected (across any gateway replica). Reuses an already-published
    /// registration for `(sandbox_id, generation)` on idempotent retries when
    /// it matches the launch session and retains its retry Join token.
    /// Returns `Ok(None)` when no shared supervisor is attached.
    pub(crate) async fn prepare_launch(
        &self,
        sandbox: &Sandbox,
        driver_sandbox: &DriverSandbox,
        authentication: SandboxLaunchAuthentication,
    ) -> Result<Option<PreparedSharedLaunch>, Status> {
        let sandbox_id = sandbox.object_id();
        let generation = authentication.supervisor.runtime_generation.to_string();
        if let Some((existing, retry_join_token)) = self
            .existing_generation_registration(sandbox_id, &generation)
            .await?
        {
            let now = openshell_core::time::now_ms() / 1000;
            let join_redeemed = sandbox
                .metadata
                .as_ref()
                .and_then(|meta| {
                    meta.annotations
                        .get(crate::auth::sandbox_session::REDEEMED_JOIN_GENERATION_ANNOTATION)
                })
                .is_some_and(|redeemed| redeemed == &generation);
            if !join_redeemed
                && existing.auth.session_id == authentication.supervisor.session_id
                && existing.auth.auth_epoch == authentication.supervisor.auth_epoch
                && existing.auth.gateway_expires_at > now
                && existing.auth.sandbox_expires_at > now
                && let Some(join_token) =
                    retry_join_token.filter(|token| join_token_unexpired(token, now))
            {
                let mut supervisor_endpoints = existing
                    .bootstrap
                    .as_ref()
                    .map(|bootstrap| match &bootstrap.config.listener {
                        BoundaryListener::RuntimeInitiatedTlsTcp { addresses, .. } => addresses
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>(),
                        _ => Vec::new(),
                    })
                    .unwrap_or_default();
                if supervisor_endpoints.is_empty() {
                    supervisor_endpoints = self.live_supervisor_endpoints().await?;
                }
                return Ok(Some(PreparedSharedLaunch {
                    proto: SharedSupervisionLaunch {
                        supervisor_endpoints,
                        join_token,
                        proxy_ca_certificate_pem: existing.proxy_ca.certificate_pem,
                    },
                    state: PreparedSharedLaunchState::Existing,
                }));
            }
            // Spent/expired Join tokens, rotated credentials, or records
            // without a retry Join token cannot reuse the prior registration;
            // retire it and mint a clean Join launch.
            self.retire_sandbox(
                sandbox_id,
                SandboxAssignmentRetirement::MatchingGeneration(generation.clone()),
            )
            .await
            .map_err(Status::internal)?;
        }

        let supervisor_endpoints = self.live_supervisor_endpoints().await?;
        if supervisor_endpoints.is_empty() {
            return Ok(None);
        }
        Self::prepare_launch_with_endpoints(
            sandbox,
            driver_sandbox,
            authentication,
            supervisor_endpoints,
        )
        .map(Some)
    }

    fn prepare_launch_with_endpoints(
        sandbox: &Sandbox,
        driver_sandbox: &DriverSandbox,
        authentication: SandboxLaunchAuthentication,
        supervisor_endpoints: Vec<String>,
    ) -> Result<PreparedSharedLaunch, Status> {
        authentication
            .validate()
            .map_err(|error| Status::internal(format!("invalid launch authentication: {error}")))?;
        let supervisor_addrs = supervisor_endpoints
            .iter()
            .map(|endpoint| {
                endpoint.parse::<SocketAddr>().map_err(|error| {
                    Status::internal(format!(
                        "invalid shared supervisor endpoint {endpoint:?}: {error}"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let route = new_route_handle();
        let sandbox_id = sandbox.object_id().to_string();
        let session_id = authentication.supervisor.session_id;
        let generation = authentication.supervisor.runtime_generation.to_string();
        let runtime_identity = SandboxRuntimeIdentity {
            sandbox_id: SandboxId::parse(sandbox_id.clone())
                .map_err(|error| Status::internal(format!("invalid sandbox ID: {error}")))?,
            runtime_generation: authentication.supervisor.runtime_generation.clone(),
            auth_epoch: authentication.supervisor.auth_epoch,
        };
        let (credentials, pending_bootstrap) = provision_pending(
            &runtime_identity,
            session_id,
            &authentication.gateway_id,
            supervisor_endpoints.join(","),
            route.clone(),
            openshell_core::jwt::JOIN_TOKEN_TTL,
        )
        .map_err(|error| Status::internal(format!("provision join token: {error}")))?;
        let proxy_ca = generate_proxy_ca_material()
            .map_err(|error| Status::internal(format!("generate proxy CA material: {error}")))?;
        let main_process_spec = MainProcessConfig::encode_driver_spec(driver_sandbox.spec.as_ref())
            .map_err(|error| {
                Status::invalid_argument(format!("encode main process spec: {error}"))
            })?;
        let container_image = driver_sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .map(|template| template.image.clone())
            .unwrap_or_default();
        let child_env = build_child_env(driver_sandbox.spec.as_ref());

        let proto = SharedSupervisionLaunch {
            supervisor_endpoints,
            join_token: credentials.join_token,
            proxy_ca_certificate_pem: proxy_ca.certificate_pem.clone(),
        };

        Ok(PreparedSharedLaunch {
            proto,
            state: PreparedSharedLaunchState::Fresh(Box::new(FreshSharedLaunch {
                route,
                sandbox_id,
                sandbox_name: sandbox.object_name().to_string(),
                generation,
                gateway_id: authentication.gateway_id,
                verification_keys: authentication.verification_keys,
                supervisor_addrs,
                container_image,
                main_process_spec,
                child_env,
                auth: authentication.supervisor,
                pending_bootstrap,
                proxy_ca,
            })),
        })
    }

    /// Assemble [`SandboxInstanceRegistration`] (including its supervisor-side
    /// `JoinServerConfig`) from the gateway's prepared launch and the driver's
    /// returned runtime coordinates, then publish it to the shared supervisor
    /// pool.
    pub(crate) async fn publish_launch(
        &self,
        prepared: PreparedSharedLaunch,
        runtime: SharedSupervisionRuntime,
    ) -> Result<(), Status> {
        let PreparedSharedLaunch {
            proto,
            state: PreparedSharedLaunchState::Fresh(prepared),
        } = prepared
        else {
            return Ok(());
        };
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
        let preferred_member = (!runtime.preferred_member.trim().is_empty())
            .then_some(runtime.preferred_member.as_str());
        let resource_claims: BTreeMap<String, String> =
            runtime.resource_claims.into_iter().collect();
        let verification_keys = prepared
            .verification_keys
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
        let boundary_config = BoundaryConfig {
            boundary_id: prepared.sandbox_id.clone(),
            generation: prepared.generation.clone(),
            session_id: prepared.auth.session_id,
            session_rotation,
            auth_epoch: prepared.auth.auth_epoch,
            gateway_id: prepared.gateway_id,
            verification_keys,
            listener: BoundaryListener::RuntimeInitiatedTlsTcp {
                authority: SUPERVISOR_AUTHORITY.to_string(),
                addresses: prepared.supervisor_addrs,
                tls: SandboxTlsServerConfig {
                    certificate_chain_path: PathBuf::from(PLACEHOLDER_TLS_CERT_PATH),
                    private_key_path: PathBuf::from(PLACEHOLDER_TLS_KEY_PATH),
                },
                route: Some(prepared.route.clone()),
            },
            resource_claims: resource_claims.clone(),
            resource_claim_files: BTreeMap::new(),
            workload_identity: workload_identity.clone(),
            provisioning_evidence: provisioning_evidence.clone(),
            child_env: prepared.child_env,
        };
        let tls = prepared.pending_bootstrap.client_tls.clone();
        let retry_join_token = proto.join_token;
        let bootstrap = prepared.pending_bootstrap.finish(boundary_config);

        let runtime_descriptor = SandboxRuntimeDescriptor {
            boundary_id: prepared.sandbox_id.clone(),
            generation: prepared.generation,
            session_id: prepared.auth.session_id,
            workload_identity,
            transport: SandboxTransport::RuntimeInitiatedRouted {
                authority: SUPERVISOR_AUTHORITY.to_string(),
                route: prepared.route.clone(),
            },
            tls,
            host_gateway_ip: None,
            resource_claims,
            provisioning_evidence,
        };
        let registration = SandboxInstanceRegistration {
            route: prepared.route,
            sandbox_id: prepared.sandbox_id,
            sandbox_name: prepared.sandbox_name,
            runtime_descriptor,
            bootstrap: Some(bootstrap),
            auth: prepared.auth,
            main_process_spec: prepared.main_process_spec,
            workdir: None,
            container_image: prepared.container_image,
            proxy_ca: prepared.proxy_ca,
            trace_context: RegistrationTraceContext::current(),
        };

        // `SupervisorPool::place_launch` persists the sealed launch material
        // in the gateway's own store, so no external persistence callback is needed.
        self.supervision
            .launch_with_preference(
                &registration,
                None,
                preferred_member,
                Some(retry_join_token),
                None,
                |_| async { Ok::<(), std::convert::Infallible>(()) },
            )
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

    /// Durably retire matching shared-supervisor assignments for `sandbox_id`,
    /// and unassign any matching local routes.
    pub(crate) async fn retire_sandbox(
        &self,
        sandbox_id: &str,
        scope: SandboxAssignmentRetirement,
    ) -> Result<(), String> {
        let controller = self.supervision.controller();
        if let Some(placement) = controller.placement() {
            placement
                .retire_sandbox_assignments(sandbox_id.to_string(), scope)
                .await?;
            return Ok(());
        }
        for assignment in controller.assignments() {
            if !assignment.prepared
                && assignment.sandbox_id == sandbox_id
                && scope.matches(&assignment.generation)
            {
                controller.unassign(&assignment.route);
            }
        }
        Ok(())
    }
}

fn join_token_unexpired(token: &str, now_secs: i64) -> bool {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    #[derive(serde::Deserialize)]
    struct JoinTokenExpiry {
        expires_at: i64,
    }
    let Some(encoded) = token.strip_prefix("OSJOIN1.") else {
        return false;
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(encoded) else {
        return false;
    };
    serde_json::from_slice::<JoinTokenExpiry>(&bytes)
        .is_ok_and(|envelope| envelope.expires_at > now_secs)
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
mod tests {
    use super::*;
    use crate::auth::sandbox_jwt::SandboxSessionJwtAuthority;
    use openshell_core::proto::compute::v1::{
        DriverSandboxSpec, DriverSandboxTemplate, ResolvedWorkloadIdentity as ProtoWorkloadIdentity,
    };
    use openshell_core::proto::{ObjectMeta, Sandbox};
    use openshell_supervisor_control::{
        ActivationRequest, InstancePlacement, PlacementFuture, PlacementRequest,
        PreparationRelease, PreparationRequest, PreparationRetirement, PreparationRevision,
        PreparedRuntime,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct StubPlacement {
        placed: Mutex<Vec<PlacementRequest>>,
        live_addresses: Mutex<Vec<String>>,
        retired: Mutex<Vec<(String, SandboxAssignmentRetirement)>>,
        controller: Mutex<Option<SupervisorHostController>>,
    }

    impl std::fmt::Debug for StubPlacement {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("StubPlacement").finish_non_exhaustive()
        }
    }

    impl InstancePlacement for StubPlacement {
        fn place_launch(&self, request: PlacementRequest) -> PlacementFuture {
            self.placed.lock().unwrap().push(request);
            Box::pin(async { Ok(()) })
        }
        fn prepare_runtime(&self, _request: PreparationRequest) -> PlacementFuture {
            Box::pin(async { Err("unused".into()) })
        }
        fn prepared_runtimes(
            &self,
            _workspace: String,
            _routes: Vec<String>,
        ) -> PlacementFuture<Vec<PreparedRuntime>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn release_preparation(
            &self,
            _revision: PreparationRevision,
        ) -> PlacementFuture<PreparationRelease> {
            Box::pin(async { Err("unused".into()) })
        }
        fn retire_preparation(
            &self,
            _retirement: PreparationRetirement,
        ) -> PlacementFuture<PreparationRelease> {
            Box::pin(async { Err("unused".into()) })
        }
        fn activate_runtime(
            &self,
            _request: ActivationRequest,
        ) -> PlacementFuture<openshell_supervisor_control::proto::SandboxInstanceAssignment>
        {
            Box::pin(async { Err("unused".into()) })
        }
        fn recorded(&self) -> PlacementFuture<BTreeMap<String, i64>> {
            Box::pin(async { Ok(BTreeMap::new()) })
        }
        fn record_recovered(
            &self,
            _assignment: openshell_supervisor_control::proto::SandboxInstanceAssignment,
            _member: Option<String>,
        ) -> PlacementFuture {
            Box::pin(async { Ok(()) })
        }
        fn live_runtime_addresses(&self) -> PlacementFuture<Vec<String>> {
            let addresses = self.live_addresses.lock().unwrap().clone();
            Box::pin(async move { Ok(addresses) })
        }
        fn retire_sandbox_assignments(
            &self,
            sandbox_id: String,
            scope: SandboxAssignmentRetirement,
        ) -> PlacementFuture {
            let controller = self.controller.lock().unwrap().clone();
            if let Some(controller) = controller {
                for assignment in controller.assignments() {
                    if !assignment.prepared
                        && assignment.sandbox_id == sandbox_id
                        && scope.matches(&assignment.generation)
                    {
                        controller.unassign(&assignment.route);
                    }
                }
            }
            self.placed.lock().unwrap().retain(|req| {
                !(req.assignment.sandbox_id == sandbox_id
                    && scope.matches(&req.assignment.generation))
            });
            self.retired.lock().unwrap().push((sandbox_id, scope));
            Box::pin(async { Ok(()) })
        }
        fn sandbox_generation_assignment(
            &self,
            sandbox_id: String,
            generation: String,
        ) -> PlacementFuture<Option<openshell_supervisor_control::PublishedGenerationAssignment>>
        {
            let found = self
                .placed
                .lock()
                .unwrap()
                .iter()
                .find(|req| {
                    req.assignment.sandbox_id == sandbox_id
                        && req.assignment.generation == generation
                })
                .map(
                    |req| openshell_supervisor_control::PublishedGenerationAssignment {
                        assignment: req.assignment.clone(),
                        retry_join_token: req.retry_join_token.clone(),
                    },
                );
            Box::pin(async move { Ok(found) })
        }
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreviousJoinServerConfig {
        config: BoundaryConfig,
        verification_key: SessionVerificationKey,
        signing_key_pem: String,
        token_id: String,
        certificate_pem: String,
        private_key_pem: String,
    }

    #[tokio::test]
    async fn gateway_prepares_publishes_retries_and_retires_shared_launches() {
        let material = openshell_bootstrap::jwt::generate_jwt_key().unwrap();
        let authority = SandboxSessionJwtAuthority::from_pem(
            material.signing_key_pem.as_bytes(),
            material.public_key_pem.as_bytes(),
            material.kid,
            "gw-test",
            Some(std::time::Duration::from_mins(5)),
        )
        .unwrap();
        let auth = authority
            .mint_launch(
                "sb-1",
                openshell_core::sandbox_generation::SandboxGenerationId::from_start_resource_version(
                    1,
                ),
                openshell_core::jwt::CredentialEpoch::new(1).unwrap(),
                uuid::Uuid::new_v4(),
            )
            .unwrap();
        let generation = auth.supervisor.runtime_generation.to_string();

        let supervision = ExternalSharedSupervision::new(ExternalSharedSupervisionOptions {
            pool_limits: PoolLimits::default(),
            recovery_timeout_secs: None,
        });
        let placement = Arc::new(StubPlacement::default());
        *placement.controller.lock().unwrap() = Some(supervision.controller().clone());
        supervision
            .controller()
            .install_placement(placement.clone());

        let sandbox = Sandbox {
            metadata: Some(ObjectMeta {
                id: "sb-1".into(),
                name: "demo".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let driver_sandbox = DriverSandbox {
            id: "sb-1".into(),
            name: "demo".into(),
            spec: Some(DriverSandboxSpec {
                template: Some(DriverSandboxTemplate {
                    image: "ghcr.io/example/sandbox:latest".into(),
                    environment: HashMap::from([
                        ("SHARED".into(), "from-template".into()),
                        ("TEMPLATE_ONLY".into(), "yes".into()),
                        ("OPENSHELL_SECRET".into(), "blocked".into()),
                    ]),
                    ..Default::default()
                }),
                environment: HashMap::from([
                    ("SHARED".into(), "from-sandbox".into()),
                    ("OPENSHELL_TOKEN".into(), "blocked".into()),
                ]),
                command: vec!["/bin/sh".into()],
                await_main_process_attachment: true,
                ..Default::default()
            }),
            ..Default::default()
        };

        let no_member = supervision
            .prepare_launch(&sandbox, &driver_sandbox, auth.clone())
            .await
            .unwrap();
        assert!(no_member.is_none());

        // Discover supervisor endpoints across replicas even with no local connection.
        placement
            .live_addresses
            .lock()
            .unwrap()
            .push("10.96.0.10:50052".into());
        let prepared = supervision
            .prepare_launch(&sandbox, &driver_sandbox, auth.clone())
            .await
            .unwrap()
            .expect("remote live member should enable shared launch");
        let proto = prepared.proto();
        assert_eq!(proto.supervisor_endpoints, vec!["10.96.0.10:50052"]);
        assert!(proto.join_token.starts_with("OSJOIN1."));
        assert!(proto.proxy_ca_certificate_pem.contains("BEGIN CERTIFICATE"));
        assert!(!proto.proxy_ca_certificate_pem.contains("PRIVATE KEY"));

        let evidence =
            ProvisioningEvidence::from_enforcement_evidence(&generation, b"fence-proof").unwrap();
        let runtime = SharedSupervisionRuntime {
            resolved_identity: Some(ProtoWorkloadIdentity {
                uid: 1000,
                gid: 1000,
                supplementary_gids: Vec::new(),
                source: "image".into(),
                resource_digest:
                    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            }),
            provisioning_evidence: serde_json::to_vec(&evidence).unwrap(),
            resource_claims: HashMap::from([("vm_id".into(), "vm-42".into())]),
            preferred_member: "node-a".into(),
        };

        supervision
            .publish_launch(prepared, runtime.clone())
            .await
            .unwrap();

        {
            let placed = placement.placed.lock().unwrap();
            assert_eq!(placed.len(), 1);
            assert_eq!(placed[0].member, None);
            assert_eq!(placed[0].preferred_member.as_deref(), Some("node-a"));
            assert_eq!(placed[0].assignment.sandbox_id, "sb-1");
            let decoded: SandboxInstanceRegistration =
                serde_json::from_slice(&placed[0].assignment.launch_material).unwrap();
            let main_process = MainProcessConfig::decode(&decoded.main_process_spec).unwrap();
            assert!(main_process.await_main_process_attachment);
            let bootstrap = decoded.bootstrap.expect("bootstrap");
            assert_eq!(
                bootstrap.config.child_env,
                HashMap::from([
                    ("SHARED".into(), "from-sandbox".into()),
                    ("TEMPLATE_ONLY".into(), "yes".into()),
                ])
            );
        }

        // Rolling-upgrade compatibility: the serialized supervisor-facing
        // bootstrap payload must decode under the strict pre-PR JoinServerConfig
        // schema (no extra gateway-only retry fields).
        {
            let placed = placement.placed.lock().unwrap();
            let raw: serde_json::Value =
                serde_json::from_slice(&placed[0].assignment.launch_material).unwrap();
            let bootstrap_value = raw.get("bootstrap").cloned().unwrap();
            let decoded: PreviousJoinServerConfig =
                serde_json::from_value(bootstrap_value).expect(
                    "supervisor-facing JoinServerConfig must remain compatible with strict older supervisors",
                );
            assert_eq!(decoded.config.boundary_id, "sb-1");
            assert!(!decoded.verification_key.key_id.is_empty());
            assert!(!decoded.signing_key_pem.is_empty());
            assert!(!decoded.token_id.is_empty());
            assert!(!decoded.certificate_pem.is_empty());
            assert!(!decoded.private_key_pem.is_empty());
            assert_eq!(
                placed[0].retry_join_token.as_deref(),
                Some(proto.join_token.as_str())
            );
        }

        // Same-generation retry with the same session preserves the existing
        // route and original Join token.
        let retry = supervision
            .prepare_launch(&sandbox, &driver_sandbox, auth.clone())
            .await
            .unwrap()
            .expect("same-generation retry should reuse existing launch");
        assert_eq!(retry.proto().join_token, proto.join_token);
        supervision
            .publish_launch(retry, runtime.clone())
            .await
            .unwrap();
        assert_eq!(placement.placed.lock().unwrap().len(), 1);
        assert_eq!(supervision.controller().assignments().len(), 1);

        // Rotated credentials on the same generation (new auth_epoch) retire
        // the prior registration and mint a fresh Join token instead of
        // replaying stale credentials.
        let rotated_auth = authority
            .mint_launch(
                "sb-1",
                openshell_core::sandbox_generation::SandboxGenerationId::from_start_resource_version(
                    1,
                ),
                openshell_core::jwt::CredentialEpoch::new(2).unwrap(),
                uuid::Uuid::new_v4(),
            )
            .unwrap();
        let rotated = supervision
            .prepare_launch(&sandbox, &driver_sandbox, rotated_auth.clone())
            .await
            .unwrap()
            .expect("rotated auth_epoch on same generation should mint new launch");
        assert_ne!(rotated.proto().join_token, proto.join_token);
        assert!(rotated.proto().join_token.starts_with("OSJOIN1."));
        assert!(placement.retired.lock().unwrap().iter().any(|(id, scope)| {
            id == "sb-1"
                && *scope == SandboxAssignmentRetirement::MatchingGeneration(generation.clone())
        }));

        // An already-redeemed Join generation (e.g., crash recovery of a Ready
        // sandbox) also retires and mints a fresh Join token instead of
        // replaying the spent single-use token.
        supervision
            .publish_launch(rotated, runtime.clone())
            .await
            .unwrap();
        let mut redeemed_sandbox = sandbox.clone();
        redeemed_sandbox
            .metadata
            .as_mut()
            .unwrap()
            .annotations
            .insert(
                crate::auth::sandbox_session::REDEEMED_JOIN_GENERATION_ANNOTATION.into(),
                generation.clone(),
            );
        let after_redeem = supervision
            .prepare_launch(&redeemed_sandbox, &driver_sandbox, rotated_auth)
            .await
            .unwrap()
            .expect("already-redeemed generation should mint a fresh Join launch");
        assert!(after_redeem.proto().join_token.starts_with("OSJOIN1."));

        // When durable placement returns None, prepare_launch must not fall back
        // to a stale local controller cache entry (which lacks a retry token).
        supervision
            .publish_launch(after_redeem, runtime)
            .await
            .unwrap();
        placement.placed.lock().unwrap().clear();
        assert!(!supervision.controller().assignments().is_empty());
        let after_remote_retire = supervision
            .prepare_launch(&sandbox, &driver_sandbox, auth)
            .await
            .unwrap()
            .expect("absent durable assignment should mint a fresh launch");
        assert!(
            after_remote_retire
                .proto()
                .join_token
                .starts_with("OSJOIN1.")
        );

        // Generation-scoped retirement preserves a different generation and retires matching ones.
        supervision
            .retire_sandbox(
                "sb-1",
                SandboxAssignmentRetirement::MatchingGeneration("other-gen".into()),
            )
            .await
            .unwrap();
        assert_eq!(supervision.controller().assignments().len(), 1);
        supervision
            .retire_sandbox(
                "sb-1",
                SandboxAssignmentRetirement::MatchingGeneration(generation),
            )
            .await
            .unwrap();
        assert!(supervision.controller().assignments().is_empty());
    }
}
