// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::auth::sandbox_jwt::SandboxSessionJwtAuthority;
use crate::supervisor_pool::tests::Fixture;
use openshell_core::proto::SandboxPhase;
use openshell_core::proto::compute::v1::{
    DriverSandboxTemplate, ResolvedWorkloadIdentity as ProtoWorkloadIdentity,
};
use openshell_core::sandbox_generation::SandboxGenerationId;

const SANDBOX: &str = "sb-1";

/// The generation `mint_launch` names for start resource version 1.
fn generation() -> String {
    SandboxGenerationId::from_start_resource_version(1).to_string()
}

fn authority() -> SandboxSessionJwtAuthority {
    let material = openshell_bootstrap::jwt::generate_jwt_key().unwrap();
    SandboxSessionJwtAuthority::from_pem(
        material.signing_key_pem.as_bytes(),
        material.public_key_pem.as_bytes(),
        material.kid,
        "gw-test",
        Some(std::time::Duration::from_mins(5)),
    )
    .unwrap()
}

fn launch_authentication(
    authority: &SandboxSessionJwtAuthority,
    session: uuid::Uuid,
) -> SandboxLaunchAuthentication {
    authority
        .mint_launch(
            SANDBOX,
            SandboxGenerationId::from_start_resource_version(1),
            openshell_core::jwt::CredentialEpoch::new(1).unwrap(),
            session,
        )
        .unwrap()
}

fn driver_sandbox() -> DriverSandbox {
    DriverSandbox {
        id: SANDBOX.into(),
        name: SANDBOX.into(),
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
    }
}

fn runtime_facts() -> SharedSupervisionRuntime {
    let evidence =
        ProvisioningEvidence::from_enforcement_evidence(generation(), b"fence-proof").unwrap();
    SharedSupervisionRuntime {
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
        ..Default::default()
    }
}

/// External shared supervision over a pool replica that serves its placement.
fn supervision(fixture: &Fixture) -> (ExternalSharedSupervision, Arc<SupervisorPool>) {
    let supervision = ExternalSharedSupervision::new(ExternalSharedSupervisionOptions {
        pool_limits: PoolLimits::default(),
        recovery_timeout_secs: None,
        supervision: None,
    });
    let pool = fixture.replica_over("gw-a", supervision.controller().clone());
    pool.serve_placement();
    supervision.attach_pool(pool.clone());
    (supervision, pool)
}

async fn stored_sandbox(pool: &SupervisorPool) -> Sandbox {
    pool.store()
        .get_message::<Sandbox>(SANDBOX)
        .await
        .unwrap()
        .unwrap()
}

/// The old supervisor-facing schema, which rolling upgrades still decode.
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
async fn reserves_before_the_driver_publishes_reuses_and_withdraws() {
    let fixture = Fixture::new().await;
    fixture.member("m1", "p1", false).await;
    fixture
        .sandbox(SANDBOX, &generation(), SandboxPhase::Provisioning)
        .await;
    let (supervision, pool) = supervision(&fixture);
    let authority = authority();
    let session = uuid::Uuid::new_v4();
    let sandbox = stored_sandbox(&pool).await;

    let prepared = supervision
        .prepare(
            &sandbox,
            &driver_sandbox(),
            launch_authentication(&authority, session),
        )
        .await
        .unwrap();
    let launch = prepared.launch();
    assert_eq!(launch.supervisor_endpoints, vec!["10.0.0.1:5500"]);
    assert!(launch.join_token.starts_with("OSJOIN1."));
    assert!(
        launch
            .proxy_ca_certificate_pem
            .contains("BEGIN CERTIFICATE")
    );
    assert!(!launch.proxy_ca_certificate_pem.contains("PRIVATE KEY"));

    // The gateway died after the driver call: a retry on another replica's
    // view returns the same Join token the workload already holds.
    let retried = supervision
        .prepare(
            &sandbox,
            &driver_sandbox(),
            launch_authentication(&authority, session),
        )
        .await
        .unwrap();
    assert_eq!(retried.launch().join_token, launch.join_token);
    let route = retried.route.clone();

    supervision.publish(retried, runtime_facts()).await.unwrap();
    // Publishing the same generation again is idempotent.
    supervision
        .publish(prepared, runtime_facts())
        .await
        .unwrap();
    let assignments = supervision.controller().assignments();
    assert_eq!(assignments.len(), 1);
    assert_eq!(assignments[0].route, route);
    assert!(fixture.has_owner(&route).await);

    let registration = SandboxInstanceRegistration::from_assignment(&assignments[0]).unwrap();
    let main_process = MainProcessConfig::decode(&registration.main_process_spec).unwrap();
    assert!(main_process.await_main_process_attachment);
    assert_eq!(
        registration.bootstrap.as_ref().unwrap().config.child_env,
        HashMap::from([
            ("SHARED".into(), "from-sandbox".into()),
            ("TEMPLATE_ONLY".into(), "yes".into()),
        ])
    );
    let raw: serde_json::Value = serde_json::from_slice(&assignments[0].launch_material).unwrap();
    let previous: PreviousJoinServerConfig =
        serde_json::from_value(raw["bootstrap"].clone()).unwrap();
    assert_eq!(previous.config.boundary_id, SANDBOX);
    assert!(!previous.verification_key.key_id.is_empty());
    assert!(!previous.signing_key_pem.is_empty());
    assert!(!previous.token_id.is_empty());
    assert!(!previous.certificate_pem.is_empty());
    assert!(!previous.private_key_pem.is_empty());

    // The running generation is kept.
    supervision.withdraw_ended(SANDBOX).await.unwrap();
    assert_eq!(supervision.controller().assignments().len(), 1);

    // A spent Join token is never handed out again: the reservation is
    // replaced and the old route withdrawn.
    let mut redeemed = stored_sandbox(&pool).await;
    redeemed.metadata.as_mut().unwrap().annotations.insert(
        crate::auth::sandbox_session::REDEEMED_JOIN_GENERATION_ANNOTATION.into(),
        generation(),
    );
    pool.store().put_message(&redeemed).await.unwrap();
    let replaced = supervision
        .prepare(
            &stored_sandbox(&pool).await,
            &driver_sandbox(),
            launch_authentication(&authority, session),
        )
        .await
        .unwrap();
    assert_ne!(replaced.launch().join_token, launch.join_token);
    assert_ne!(replaced.route, route);
    assert!(supervision.controller().assignments().is_empty());
    assert!(!fixture.has_owner(&route).await);

    // Stopping ends the generation: its instance and reservation go.
    let replaced_route = replaced.route.clone();
    supervision
        .publish(replaced, runtime_facts())
        .await
        .unwrap();
    fixture.set_phase(SANDBOX, SandboxPhase::Stopped).await;
    supervision.withdraw_ended(SANDBOX).await.unwrap();
    assert!(supervision.controller().assignments().is_empty());
    assert!(!fixture.has_owner(&replaced_route).await);
    assert!(
        pool.store()
            .get(RESERVATION_OBJECT_TYPE, &reservation_id(SANDBOX))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_launch_without_a_connected_supervisor_is_unavailable() {
    let fixture = Fixture::new().await;
    fixture
        .sandbox(SANDBOX, &generation(), SandboxPhase::Provisioning)
        .await;
    let (supervision, pool) = supervision(&fixture);
    let error = supervision
        .prepare(
            &stored_sandbox(&pool).await,
            &driver_sandbox(),
            launch_authentication(&authority(), uuid::Uuid::new_v4()),
        )
        .await
        .err()
        .expect("no supervisor");
    assert_eq!(error.code(), tonic::Code::Unavailable);
}

#[tokio::test]
async fn the_driver_chooses_how_the_workload_dials_the_supervisor() {
    let fixture = Fixture::new().await;
    fixture.member("m1", "p1", false).await;
    fixture
        .sandbox(SANDBOX, &generation(), SandboxPhase::Provisioning)
        .await;
    let (supervision, pool) = supervision(&fixture);
    let prepared = supervision
        .prepare(
            &stored_sandbox(&pool).await,
            &driver_sandbox(),
            launch_authentication(&authority(), uuid::Uuid::new_v4()),
        )
        .await
        .unwrap();
    let facts = |unix: &str, vsock: u32| SharedSupervisionRuntime {
        runtime_unix_socket: unix.into(),
        runtime_vsock_port: vsock,
        ..runtime_facts()
    };

    assert!(matches!(
        listener(&prepared, &facts("", 0)).unwrap(),
        BoundaryListener::RuntimeInitiatedTlsTcp { addresses, route: Some(route), .. }
            if addresses == vec!["10.0.0.1:5500".parse::<SocketAddr>().unwrap()]
                && route == prepared.route
    ));
    assert!(matches!(
        listener(&prepared, &facts("/.openshell/channel/control/supervisor/runtime.sock", 0))
            .unwrap(),
        BoundaryListener::RuntimeInitiatedRoutedUnix { socket_path, route, .. }
            if socket_path == std::path::Path::new("/.openshell/channel/control/supervisor/runtime.sock")
                && route == prepared.route
    ));
    assert!(matches!(
        listener(&prepared, &facts("", 1024)).unwrap(),
        BoundaryListener::RuntimeInitiatedRoutedVsock { host_port: 1024, route, .. }
            if route == prepared.route
    ));
    for (unix, vsock) in [
        ("relative.sock", 0),
        ("", u32::MAX),
        ("/runtime.sock", 1024),
    ] {
        assert_eq!(
            listener(&prepared, &facts(unix, vsock)).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }
}
