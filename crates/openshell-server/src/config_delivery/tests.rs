// SPDX-License-Identifier: Apache-2.0

//! Deterministic coverage of the header-inventory shortcut and reconciliation.

use super::*;
use crate::gateway_metrics::MetricsCapture;
use crate::policy_store::PolicyStoreExt as _;
use crate::provider_profile_sources::ProviderProfileSources;
use crate::storage_proto::StoredProviderCredentialRefreshState;
use crate::supervisor_session::{AcceptedSession, SessionMode};
use openshell_core::proto::{
    ConfigUpdate, GatewayMessage, ObjectMeta, Provider, ProviderCredentialRefreshStrategy,
    SandboxPolicy, SandboxSpec, SessionAccepted, gateway_message,
};
use prost::Message as _;
use tokio::sync::{mpsc, oneshot};

const SANDBOX: &str = "inventory-sandbox";
const SESSION: &str = "inventory-session";
const BUILDS: &str = "openshell_supervisor_config_builds_total{outcome=\"ok\"}";

async fn write_policy(state: &ServerState, version: i64) {
    let policy = SandboxPolicy {
        version: 1,
        ..Default::default()
    };
    state
        .store
        .put_policy_revision(
            &format!("inventory-policy-{version}"),
            SANDBOX,
            "default",
            version,
            &policy.encode_to_vec(),
            &crate::grpc::policy::deterministic_policy_hash(&policy),
        )
        .await
        .unwrap();
}

async fn write_provider(state: &ServerState, token: &str) {
    state
        .store
        .put_scoped_message(
            &Provider {
                metadata: Some(ObjectMeta {
                    id: "inventory-provider".into(),
                    name: "provider".into(),
                    workspace: "default".into(),
                    ..Default::default()
                }),
                r#type: "github".into(),
                credentials: HashMap::from([("GITHUB_TOKEN".into(), token.into())]),
                ..Default::default()
            },
            "",
        )
        .await
        .unwrap();
}

struct Fixture {
    state: Arc<ServerState>,
    record: Arc<SessionRecord>,
    session: AcceptedSession,
    outbound: mpsc::Receiver<GatewayMessage>,
}

impl Fixture {
    async fn new(provider: bool) -> Self {
        let mut state = crate::grpc::test_support::test_server_state().await;
        Arc::get_mut(&mut state).unwrap().provider_profile_sources =
            ProviderProfileSources::with_default_sources();
        state
            .store
            .put_message(&Sandbox {
                metadata: Some(ObjectMeta {
                    id: SANDBOX.into(),
                    name: SANDBOX.into(),
                    workspace: "default".into(),
                    ..Default::default()
                }),
                spec: Some(SandboxSpec {
                    providers: if provider {
                        vec!["provider".into()]
                    } else {
                        Vec::new()
                    },
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        if provider {
            write_provider(&state, "initial-token").await;
        }
        write_policy(&state, 1).await;
        let sandbox = state
            .store
            .get_message::<Sandbox>(SANDBOX)
            .await
            .unwrap()
            .unwrap();
        let bootstrap = session::build_session_bootstrap(&state, &sandbox, Vec::new())
            .await
            .unwrap();
        assert_eq!(bootstrap.outcome, session::BootstrapOutcome::Built);
        assert!(bootstrap.inputs.is_some());
        let record = Arc::new(SessionRecord::new(Registration {
            sandbox_id: SANDBOX.into(),
            session_id: SESSION.into(),
            workspace: "default".into(),
            providers: sandbox
                .spec
                .as_ref()
                .unwrap()
                .providers
                .iter()
                .cloned()
                .collect(),
            provider_environment: bootstrap.resolved_provider_environment(),
            inputs: bootstrap.inputs,
            captured_seq: 0,
            rebuild: false,
            supported_capabilities: Vec::new(),
        }));
        let (tx, outbound) = mpsc::channel(16);
        state.supervisor_sessions.register_with_mode(
            SANDBOX.into(),
            SESSION.into(),
            tx.clone(),
            oneshot::channel().0,
            SessionMode::Push,
        );
        let (update, in_flight) =
            session::bootstrap_update(bootstrap.config, &SessionAccepted::default());
        state
            .supervisor_sessions
            .begin_config_bootstrap(SANDBOX, SESSION, in_flight, None);
        let accepted = AcceptedSession {
            state: Arc::clone(&state),
            sandbox_id: SANDBOX.into(),
            session_id: SESSION.into(),
            instance_id: "inventory-instance".into(),
            tx,
            supports_session_redirect: false,
            pushes_config: true,
            advertises_services: false,
        };
        assert!(
            session::handle_config_update_result(&accepted, &session::applied_result(&update))
                .await
        );
        // Persisting the bootstrap admission bumps the sandbox resource version;
        // consume that one-time header refresh before checking the steady-state idle path.
        assert!(!Builder(&state).deliver(&record).await.0);
        assert!(record.inputs.lock().unwrap().is_some());
        Self {
            state,
            record,
            session: accepted,
            outbound,
        }
    }

    fn update(&mut self) -> ConfigUpdate {
        while let Ok(message) = self.outbound.try_recv() {
            if let Some(gateway_message::Payload::ConfigUpdate(update)) = message.payload {
                return update;
            }
        }
        panic!("expected a configuration update");
    }

    async fn acknowledge(&self, update: &ConfigUpdate) {
        assert!(
            session::handle_config_update_result(&self.session, &session::applied_result(update))
                .await
        );
    }
}

#[tokio::test]
async fn acknowledged_idle_deliveries_read_only_headers_and_do_not_build() {
    let mut fixture = Box::pin(Fixture::new(false)).await;
    let capture = MetricsCapture::install();
    counter!("openshell_supervisor_config_builds_total", "outcome" => "ok").absolute(7);
    for _ in 0..3 {
        assert_eq!(
            Builder(&fixture.state).deliver(&fixture.record).await,
            (false, None)
        );
    }
    assert_eq!(capture.value(BUILDS), Some(7));
    assert_eq!(capture.value("openshell_server_database_operations_total{backend=\"sqlite\",operation=\"config_input_versions\",object_type=\"mixed\",outcome=\"success\"}"), Some(3));
    for line in capture
        .render()
        .lines()
        .filter(|line| line.starts_with("openshell_server_database_operations_total{"))
    {
        assert!(
            line.contains("operation=\"config_input_versions\""),
            "unexpected payload operation: {line}"
        );
    }
    assert!(fixture.outbound.try_recv().is_err());
}

#[tokio::test]
async fn missed_policy_and_provider_publications_rebuild_on_the_next_delivery() {
    let mut fixture = Box::pin(Fixture::new(true)).await;
    let capture = MetricsCapture::install();
    write_policy(&fixture.state, 2).await;
    assert!(!Builder(&fixture.state).deliver(&fixture.record).await.0);
    let policy_update = fixture.update();
    assert_eq!(policy_update.sandbox_config.as_ref().unwrap().version, 2);
    fixture.acknowledge(&policy_update).await;

    let previous_revision = policy_update
        .provider_environment
        .unwrap()
        .provider_env_revision;
    write_provider(&fixture.state, "replacement-token").await;
    assert!(!Builder(&fixture.state).deliver(&fixture.record).await.0);
    let provider_update = fixture.update();
    let environment = provider_update.provider_environment.as_ref().unwrap();
    assert_ne!(environment.provider_env_revision, previous_revision);
    assert!(
        environment
            .values
            .iter()
            .any(|value| value.value == "replacement-token")
    );
    fixture.acknowledge(&provider_update).await;

    let refresh = StoredProviderCredentialRefreshState {
        metadata: Some(ObjectMeta {
            id: "inventory-refresh".into(),
            name: "inventory-refresh".into(),
            workspace: "default".into(),
            ..Default::default()
        }),
        provider_id: "inventory-provider".into(),
        provider_name: "provider".into(),
        credential_key: "GITHUB_TOKEN".into(),
        strategy: ProviderCredentialRefreshStrategy::Static.into(),
        status: "active".into(),
        next_refresh_at_ms: i64::MAX,
        ..Default::default()
    };
    fixture
        .state
        .store
        .put_scoped_message(&refresh, "inventory-provider")
        .await
        .unwrap();
    assert!(!Builder(&fixture.state).deliver(&fixture.record).await.0);
    let refresh_update = fixture.update();
    assert_ne!(
        refresh_update
            .provider_environment
            .as_ref()
            .unwrap()
            .provider_env_revision,
        environment.provider_env_revision,
    );
    assert_eq!(capture.value(BUILDS), Some(3));
    assert_eq!(
        fixture.state.config_delivery.publications(),
        0,
        "writes bypassed publication"
    );
}

#[tokio::test]
async fn inventory_errors_preserve_the_previous_build_inputs() {
    let fixture = Box::pin(Fixture::new(false)).await;
    let expected = fixture
        .record
        .inputs
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .fingerprint
        .clone();
    fixture.state.store.close_for_test().await;
    for _ in 0..2 {
        assert_eq!(
            Builder(&fixture.state).deliver(&fixture.record).await,
            (true, None)
        );
        assert_eq!(
            fixture
                .record
                .inputs
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .fingerprint,
            expected
        );
    }
}

#[tokio::test]
async fn short_periodic_reconciliation_skips_idle_and_recovers_a_missed_policy_write() {
    let mut fixture = Box::pin(Fixture::new(false)).await;
    let capture = MetricsCapture::install();
    let record = Arc::clone(&fixture.record);
    let state = Arc::clone(&fixture.state);
    let builder = Builder(&state);
    let run = task::run(
        record,
        &state.config_delivery.builds,
        &builder,
        Duration::from_millis(50),
    );
    tokio::pin!(run);
    // Poll the actual task alongside each phase; a bounded clock keeps this
    // integration below one second without a 30-second production sleep.
    tokio::select! {
        () = &mut run => panic!("session unexpectedly closed"),
        () = tokio::time::sleep(Duration::from_millis(150)) => {}
    }
    assert_eq!(capture.value(BUILDS), None);
    assert!(fixture.outbound.try_recv().is_err());
    tokio::select! {
        () = &mut run => panic!("session unexpectedly closed"),
        () = write_policy(&fixture.state, 2) => {}
    }
    let update = tokio::select! {
        () = &mut run => panic!("session unexpectedly closed"),
        update = tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                let message = fixture.outbound.recv().await.unwrap();
                if let Some(gateway_message::Payload::ConfigUpdate(update)) = message.payload {
                    break update;
                }
            }
        }) => update.expect("the next short reconciliation repairs the missed publication"),
    };
    assert_eq!(update.sandbox_config.unwrap().version, 2);
    assert_eq!(capture.value(BUILDS), Some(1));
    fixture.record.close();
    run.await;
}
