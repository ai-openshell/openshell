// SPDX-License-Identifier: Apache-2.0

//! Deterministic coverage of the header-inventory shortcut and reconciliation.

use super::*;
use crate::gateway_metrics::MetricsCapture;
use crate::policy_store::PolicyStoreExt as _;
use crate::provider_profile_sources::ProviderProfileSources;
use crate::storage_proto::StoredProviderCredentialRefreshState;
use crate::supervisor_session::{AcceptedSession, SessionMode};
use openshell_core::proto::{
    ConfigUpdate, GatewayMessage, ObjectMeta, PolicySource, Provider,
    ProviderCredentialRefreshStrategy, SandboxParent, SandboxPolicy, SandboxSpec, ServiceEndpoint,
    SessionAccepted, gateway_message,
};
use prost::Message as _;
use tokio::sync::{mpsc, oneshot};

const SANDBOX: &str = "inventory-sandbox";
const SESSION: &str = "inventory-session";
pub(super) const INVENTORY_ERRORS: &str = r#"openshell_server_database_operations_total{backend="sqlite",operation="config_input_versions",object_type="mixed",outcome="error"}"#;
pub(super) const BUILDS: &str = "openshell_supervisor_config_builds_total{outcome=\"ok\"}";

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

async fn write_refresh(state: &ServerState) {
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
    state
        .store
        .put_scoped_message(&refresh, "inventory-provider")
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
    fn new(provider: bool) -> impl Future<Output = Self> {
        Self::with_listener(provider, false)
    }

    async fn with_listener(provider: bool, listener: bool) -> Self {
        let mut state = crate::grpc::test_support::test_server_state().await;
        let inner = Arc::get_mut(&mut state).unwrap();
        inner.provider_profile_sources = ProviderProfileSources::with_default_sources();
        inner.config.supervisor_app_listener.enabled = listener;
        inner.config.supervisor_app_listener.base_url = Some("https://apps.example.com".into());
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

    async fn sandbox(&self) -> Sandbox {
        self.state
            .store
            .get_message::<Sandbox>(SANDBOX)
            .await
            .unwrap()
            .unwrap()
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

    write_refresh(&fixture.state).await;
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
async fn a_new_parent_disables_skips_and_revokes_providers_before_child_sync() {
    let mut fixture = Box::pin(Fixture::new(true)).await;
    let store = &fixture.state.store;
    let mut child = fixture.sandbox().await;
    let mut parent = Sandbox {
        metadata: Some(ObjectMeta {
            id: "parent".into(),
            name: "parent".into(),
            workspace: "default".into(),
            ..Default::default()
        }),
        spec: child.spec.clone(),
        ..Default::default()
    };
    store.put_message(&parent).await.unwrap();
    child.parent = Some(SandboxParent {
        id: "parent".into(),
        ..Default::default()
    });
    store.put_message(&child).await.unwrap();
    let builder = Builder(&fixture.state);
    let (failed, providers) = builder.deliver(&fixture.record).await;
    assert!(!failed);
    assert!(providers.unwrap().contains("provider"));
    assert!(fixture.record.inputs.lock().unwrap().is_none());

    parent.spec.as_mut().unwrap().providers.clear();
    store.put_message(&parent).await.unwrap();
    assert_eq!(fixture.sandbox().await.spec, child.spec);
    assert_eq!(
        builder.deliver(&fixture.record).await,
        (false, Some(HashSet::new()))
    );
    assert!(fixture.record.inputs.lock().unwrap().is_none());
    let update = fixture.update();
    assert!(update.provider_environment.unwrap().values.is_empty());
}

#[tokio::test]
async fn provider_updated_between_capture_and_load_is_not_cached() {
    let fixture = Box::pin(Fixture::new(true)).await;
    let state = &fixture.state;
    let sandbox = fixture.sandbox().await;
    let before = capture_for_build(state, &sandbox).await.unwrap();
    write_provider(state, "changed").await;
    let inputs = load_sandbox_config_inputs(state, sandbox).await.unwrap();
    let snapshot = build_sandbox_config_snapshot_from_inputs(state, &inputs)
        .await
        .unwrap();
    assert!(BuildInputs::new(Some(before), &inputs, &snapshot).is_none());
    let current = capture_for_build(state, inputs.sandbox()).await;
    assert!(BuildInputs::new(current, &inputs, &snapshot).is_some());
}

#[tokio::test]
async fn transient_service_endpoint_is_removed_on_the_next_delivery() {
    Box::pin(transient_dependency_rollback(true)).await;
}

#[tokio::test]
async fn transient_refresh_state_is_removed_on_the_next_delivery() {
    Box::pin(transient_dependency_rollback(false)).await;
}

async fn transient_dependency_rollback(endpoint: bool) {
    let mut fixture = Box::pin(Fixture::with_listener(!endpoint, endpoint)).await;
    let state = Arc::clone(&fixture.state);
    let sandbox = fixture.sandbox().await;
    let before = capture_for_build(&state, &sandbox).await.unwrap();
    let original = fixture
        .record
        .inputs
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .fingerprint;
    let (kind, id) = if endpoint {
        state
            .store
            .put_message(&ServiceEndpoint {
                metadata: Some(ObjectMeta {
                    id: "endpoint".into(),
                    name: "web".into(),
                    workspace: "default".into(),
                    labels: HashMap::from([("sandbox".into(), SANDBOX.into())]),
                    ..Default::default()
                }),
                sandbox_id: SANDBOX.into(),
                sandbox: SANDBOX.into(),
                name: "web".into(),
                domain: true,
                target_port: 8080,
                ..Default::default()
            })
            .await
            .unwrap();
        ("service_endpoint", "endpoint")
    } else {
        write_refresh(&state).await;
        ("provider_credential_refresh_state", "inventory-refresh")
    };
    let inputs = load_sandbox_config_inputs(&state, sandbox).await.unwrap();
    let snapshot = build_sandbox_config_snapshot_from_inputs(&state, &inputs)
        .await
        .unwrap();
    let during = capture_for_build(&state, inputs.sandbox()).await;
    assert!(BuildInputs::new(during, &inputs, &snapshot).is_some());
    assert_ne!(session::ConfigFingerprint::of(&snapshot), original);
    if endpoint {
        let mut stale_route = snapshot.clone();
        stale_route.service_routes[0].resource_version += 1;
        let current = capture_for_build(&state, inputs.sandbox()).await;
        assert!(BuildInputs::new(current, &inputs, &stale_route).is_none());
    }
    state.store.delete(kind, id).await.unwrap();
    assert_eq!(
        capture_for_build(&state, inputs.sandbox()).await.as_ref(),
        Some(&before)
    );
    assert!(BuildInputs::new(Some(before), &inputs, &snapshot).is_none());

    // Deliver and acknowledge the snapshot that actually included the transient record.
    let (environment, failed) =
        provider_environment(&state, &fixture.record, &inputs, &snapshot).await;
    assert!(failed.is_none());
    assert_eq!(
        state.supervisor_sessions.deliver_config(
            SANDBOX,
            SESSION,
            SupervisorConfig {
                sandbox_config: snapshot,
                provider_environment: environment,
            }
        ),
        DeliveryDisposition::Queued
    );
    let transient = fixture.update();
    fixture.acknowledge(&transient).await;
    assert!(!Builder(&state).deliver(&fixture.record).await.0);
    let repaired = fixture.update().sandbox_config.unwrap();
    assert_eq!(session::ConfigFingerprint::of(&repaired), original);
    assert!(repaired.service_routes.is_empty());
    assert!(fixture.record.inputs.lock().unwrap().is_some());
}

#[tokio::test]
async fn a_failed_global_revision_read_cannot_pin_version_zero() {
    let fixture = Box::pin(Fixture::new(false)).await;
    let state = &fixture.state;
    let policy = SandboxPolicy {
        version: 1,
        ..Default::default()
    };
    let payload = policy.encode_to_vec();
    let settings = serde_json::json!({
        "revision": 1,
        "settings": {"policy": {"type": "Bytes", "value": hex::encode(&payload)}}
    });
    state
        .store
        .put_scoped(
            "gateway_settings",
            "settings",
            "global",
            "",
            "",
            &serde_json::to_vec(&settings).unwrap(),
            None,
        )
        .await
        .unwrap();
    state
        .store
        .put_policy_revision(
            "global-1",
            "__global__",
            "",
            1,
            &payload,
            &crate::grpc::policy::deterministic_policy_hash(&policy),
        )
        .await
        .unwrap();
    // Inventory reads headers. Only the separate policy history read needs status.
    state
        .store
        .execute_for_test(
            "CREATE TEMP VIEW objects AS
             SELECT id, object_type, name, workspace, labels, resource_version, scope, version,
                CASE WHEN scope = '__global__' THEN abs(-9223372036854775808)
                     ELSE status END AS status,
                dedup_key, hit_count, payload, created_at_ms, updated_at_ms
             FROM main.objects",
        )
        .await;
    let sandbox = fixture.sandbox().await;
    let versions = capture_for_build(state, &sandbox).await.unwrap();
    let inputs = load_sandbox_config_inputs(state, sandbox).await.unwrap();
    let degraded = build_sandbox_config_snapshot_from_inputs(state, &inputs)
        .await
        .unwrap();
    assert_eq!(degraded.policy_source(), PolicySource::Global);
    assert_eq!(degraded.global_policy_version, 0);
    assert!(BuildInputs::new(Some(versions.clone()), &inputs, &degraded).is_none());
    state.store.execute_for_test("DROP VIEW temp.objects").await;
    let healthy = build_sandbox_config_snapshot_from_inputs(state, &inputs)
        .await
        .unwrap();
    assert_eq!(healthy.global_policy_version, 1);
    assert!(BuildInputs::new(Some(versions), &inputs, &healthy).is_some());
}

// Only the inventory projects scope for a sandbox. Ordinary sandbox reads
// and policy lookups still work. Drop the read-only view before writing ACKs.
pub(super) async fn fail_inventory(state: &ServerState) {
    state
        .store
        .execute_for_test(
            "CREATE TEMP VIEW objects AS
             SELECT id, object_type, name, workspace, labels, resource_version,
                CASE WHEN object_type = 'sandbox' THEN abs(-9223372036854775808)
                     ELSE scope END AS scope,
                version, status, dedup_key, hit_count, payload, created_at_ms, updated_at_ms
             FROM main.objects",
        )
        .await;
}

#[tokio::test]
async fn failed_capture_still_builds_live_and_bootstrap_configurations() {
    let fixture = Box::pin(Fixture::new(false)).await;
    let state = &fixture.state;
    let sandbox = fixture.sandbox().await;
    fail_inventory(state).await;
    let capture = MetricsCapture::install();
    let Some(BuiltSandboxConfig::Built(_, snapshot, inputs)) =
        build_sandbox_config(state, SANDBOX, Vec::new(), true)
            .await
            .unwrap()
    else {
        panic!("inventory failure must not reject the configuration")
    };
    assert!(inputs.is_none());
    assert!(snapshot.configuration_admitted);
    let bootstrap = session::build_session_bootstrap(state, &sandbox, Vec::new())
        .await
        .unwrap();
    assert_eq!(bootstrap.outcome, session::BootstrapOutcome::Built);
    assert!(bootstrap.inputs.is_none());
    assert_eq!(bootstrap.config.sandbox_config, snapshot);
    assert_eq!(capture.value(INVENTORY_ERRORS), Some(2));
}

#[tokio::test]
async fn oversized_inventory_builds_without_a_second_capture() {
    let fixture = Box::pin(Fixture::new(true)).await;
    fixture
        .state
        .store
        .execute_for_test(
            "UPDATE objects SET labels = json_object('large', hex(zeroblob(524288)))
         WHERE id = 'inventory-provider'",
        )
        .await;
    let capture = MetricsCapture::install();
    assert_eq!(
        Builder(&fixture.state).deliver(&fixture.record).await,
        (false, Some(HashSet::from(["provider".to_string()])))
    );
    assert!(fixture.record.inputs.lock().unwrap().is_none());
    assert_eq!(capture.value(INVENTORY_ERRORS), Some(1));
    assert_eq!(capture.value(BUILDS), Some(1));
}

#[tokio::test(start_paused = true)]
async fn stalled_inventory_is_optional_after_half_a_second() {
    let start = tokio::time::Instant::now();
    let result = optional_inventory::<InputVersions>(SANDBOX, std::future::pending()).await;
    assert!(result.is_none());
    assert_eq!(start.elapsed(), Duration::from_millis(500));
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
