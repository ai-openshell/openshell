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
    DriverSandbox, SharedSupervisionLaunch, SharedSupervisionRuntime,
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
    SandboxInstanceRegistration, SecretPem, SharedSupervision, SupervisorHostController,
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
    pub(crate) supervision: Option<SharedSupervision>,
}

/// Gateway-side shared supervision coordinator for an external compute driver.
#[derive(Clone, Debug)]
pub struct ExternalSharedSupervision {
    supervision: SharedSupervision,
}

/// Gateway-side secrets and metadata prepared before calling the driver.
pub struct PreparedSharedLaunch {
    route: String,
    sandbox_id: String,
    sandbox_name: String,
    generation: String,
    gateway_id: String,
    verification_keys: Vec<SessionVerificationKey>,
    supervisor_addrs: Vec<SocketAddr>,
    container_image: String,
    main_process_spec: String,
    auth: openshell_core::jwt::SupervisorAuthBundle,
    pending_bootstrap: PendingJoinServer,
    proxy_ca: ProxyCaMaterial,
    proto: SharedSupervisionLaunch,
}

impl PreparedSharedLaunch {
    pub(crate) fn proto(&self) -> SharedSupervisionLaunch {
        self.proto.clone()
    }
}

impl ExternalSharedSupervision {
    pub(crate) fn new(options: ExternalSharedSupervisionOptions) -> Self {
        let supervision = options.supervision.unwrap_or_default();
        supervision.set_pool_limits(options.pool_limits);
        if let Some(timeout) = options.recovery_timeout_secs {
            supervision.set_recovery_timeout_secs(timeout);
        }
        Self { supervision }
    }

    pub(crate) fn controller(&self) -> &SupervisorHostController {
        self.supervision.controller()
    }

    fn live_supervisor_endpoints(&self) -> Vec<String> {
        self.supervision
            .controller()
            .connected_members()
            .into_iter()
            .map(|member| member.runtime_address)
            .filter(|address| !address.trim().is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Mint the route, single-use Join token, supervisor join material, and
    /// proxy CA for one launch when at least one shared supervisor is
    /// connected. Returns `Ok(None)` when no shared supervisor is attached.
    pub(crate) fn prepare_launch(
        &self,
        sandbox: &Sandbox,
        driver_sandbox: &DriverSandbox,
        authentication: SandboxLaunchAuthentication,
    ) -> Result<Option<PreparedSharedLaunch>, Status> {
        let supervisor_endpoints = self.live_supervisor_endpoints();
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

        let proto = SharedSupervisionLaunch {
            supervisor_endpoints,
            join_token: credentials.join_token,
            proxy_ca_certificate_pem: proxy_ca.certificate_pem.clone(),
        };

        Ok(PreparedSharedLaunch {
            route,
            sandbox_id,
            sandbox_name: sandbox.object_name().to_string(),
            generation,
            gateway_id: authentication.gateway_id,
            verification_keys: authentication.verification_keys,
            supervisor_addrs,
            container_image,
            main_process_spec,
            auth: authentication.supervisor,
            pending_bootstrap,
            proxy_ca,
            proto,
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
        let tls_config = SandboxTlsServerConfig {
            certificate_chain_path: PathBuf::from(PLACEHOLDER_TLS_CERT_PATH),
            private_key_path: PathBuf::from(PLACEHOLDER_TLS_KEY_PATH),
        };
        let has_unix = !runtime.runtime_unix_socket.trim().is_empty();
        let has_vsock = runtime.runtime_vsock_port != 0;
        if has_unix && has_vsock {
            return Err(Status::invalid_argument(
                "compute driver cannot set both runtime_unix_socket and runtime_vsock_port",
            ));
        }
        let listener = if has_vsock {
            if runtime.runtime_vsock_port == u32::MAX {
                return Err(Status::invalid_argument(
                    "compute driver runtime_vsock_port must be a valid port",
                ));
            }
            BoundaryListener::RuntimeInitiatedRoutedVsock {
                host_port: runtime.runtime_vsock_port,
                route: prepared.route.clone(),
                tls: tls_config,
            }
        } else if has_unix {
            let socket_path = PathBuf::from(runtime.runtime_unix_socket.trim());
            if !socket_path.is_absolute() {
                return Err(Status::invalid_argument(
                    "compute driver runtime_unix_socket must be an absolute path",
                ));
            }
            BoundaryListener::RuntimeInitiatedRoutedUnix {
                socket_path,
                route: prepared.route.clone(),
                tls: tls_config,
            }
        } else {
            BoundaryListener::RuntimeInitiatedTlsTcp {
                authority: SUPERVISOR_AUTHORITY.to_string(),
                addresses: prepared.supervisor_addrs,
                tls: tls_config,
                route: Some(prepared.route.clone()),
            }
        };
        let boundary_config = BoundaryConfig {
            boundary_id: prepared.sandbox_id.clone(),
            generation: prepared.generation.clone(),
            session_id: prepared.auth.session_id,
            session_rotation,
            auth_epoch: prepared.auth.auth_epoch,
            gateway_id: prepared.gateway_id,
            verification_keys,
            listener,
            resource_claims: resource_claims.clone(),
            resource_claim_files: BTreeMap::new(),
            workload_identity: workload_identity.clone(),
            provisioning_evidence: provisioning_evidence.clone(),
            child_env: HashMap::new(),
        };
        let tls = prepared.pending_bootstrap.client_tls.clone();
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
            .launch(&registration, preferred_member, None, |_| async {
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

    /// Withdraw every shared-supervisor route currently assigned to `sandbox_id`.
    pub(crate) fn withdraw_sandbox(&self, sandbox_id: &str) {
        let controller = self.supervision.controller();
        for assignment in controller.assignments() {
            if assignment.sandbox_id == sandbox_id {
                controller.unassign(&assignment.route);
            }
        }
    }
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

    #[derive(Debug, Default)]
    struct StubPlacement {
        placed: Mutex<Vec<PlacementRequest>>,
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
    }

    #[tokio::test]
    async fn gateway_prepares_publishes_and_withdraws_without_exposing_supervisor_secrets() {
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
            supervision: None,
        });
        let placement = Arc::new(StubPlacement::default());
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
                    ..Default::default()
                }),
                command: vec!["/bin/sh".into()],
                ..Default::default()
            }),
            ..Default::default()
        };

        let no_member = supervision
            .prepare_launch(&sandbox, &driver_sandbox, auth.clone())
            .unwrap();
        assert!(no_member.is_none());

        let auth_clone = auth.clone();
        let prepared = ExternalSharedSupervision::prepare_launch_with_endpoints(
            &sandbox,
            &driver_sandbox,
            auth,
            vec!["10.96.0.10:50052".into()],
        )
        .unwrap();
        let expected_route = prepared.route.clone();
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
            runtime_unix_socket: String::new(),
            runtime_vsock_port: 0,
        };

        supervision.publish_launch(prepared, runtime).await.unwrap();

        {
            let placed = placement.placed.lock().unwrap();
            assert_eq!(placed.len(), 1);
            assert_eq!(placed[0].member.as_deref(), Some("node-a"));
            assert_eq!(placed[0].assignment.sandbox_id, "sb-1");
            assert_eq!(placed[0].assignment.route, expected_route);
            let decoded: SandboxInstanceRegistration =
                serde_json::from_slice(&placed[0].assignment.launch_material).unwrap();
            assert!(decoded.bootstrap.is_some());
        }

        assert_eq!(supervision.controller().assignments().len(), 1);
        supervision.withdraw_sandbox("sb-1");
        assert!(supervision.controller().assignments().is_empty());

        // Unix socket mode emits RuntimeInitiatedRoutedUnix and rejects relative paths.
        let prepared_unix = ExternalSharedSupervision::prepare_launch_with_endpoints(
            &sandbox,
            &driver_sandbox,
            auth_clone,
            vec!["127.0.0.1:1".into()],
        )
        .unwrap();
        let unix_route = prepared_unix.route.clone();
        let unix_runtime = SharedSupervisionRuntime {
            resolved_identity: Some(ProtoWorkloadIdentity {
                uid: 1000,
                gid: 1000,
                supplementary_gids: Vec::new(),
                source: "image".into(),
                resource_digest:
                    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            }),
            provisioning_evidence: serde_json::to_vec(&evidence).unwrap(),
            resource_claims: HashMap::new(),
            preferred_member: String::new(),
            runtime_unix_socket: "/.openshell/channel/control/supervisor/control.sock".into(),
            runtime_vsock_port: 0,
        };
        supervision
            .publish_launch(prepared_unix, unix_runtime)
            .await
            .unwrap();
        let placed = placement.placed.lock().unwrap();
        let decoded_unix: SandboxInstanceRegistration =
            serde_json::from_slice(&placed[1].assignment.launch_material).unwrap();
        let bootstrap = decoded_unix.bootstrap.expect("bootstrap present");
        match bootstrap.config.listener {
            BoundaryListener::RuntimeInitiatedRoutedUnix {
                socket_path, route, ..
            } => {
                assert_eq!(
                    socket_path,
                    PathBuf::from("/.openshell/channel/control/supervisor/control.sock")
                );
                assert_eq!(route, unix_route);
            }
            other => panic!("expected RuntimeInitiatedRoutedUnix, got {other:?}"),
        }
        drop(placed);
        supervision.withdraw_sandbox("sb-1");
    }
}
