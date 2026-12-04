// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::post,
};
use openshell_bootstrap::jwt::generate_jwt_key;
use openshell_core::config::GatewayJwtConfig;
use openshell_core::proto::datamodel::v1::ObjectMeta;
use openshell_core::proto::{
    AttachSandboxProviderRequest, DetachSandboxProviderRequest, NetworkAccessPreset,
    NetworkEndpoint, ProviderCredentialTokenGrantSubjectToken, ProviderProfile,
    ProviderProfileCategory, ProviderProfileCredential, SandboxPhase, SandboxSpec,
    workspace_selector,
};
use std::{
    num::NonZeroU64,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::{sync::Notify, task::JoinHandle};
use uuid::Uuid;

use super::*;
use crate::auth::principal::{SandboxIdentitySource, SandboxPrincipal};
use crate::auth::sandbox_jwt::SandboxSessionJwtAuthority;
use crate::auth::sandbox_session::PersistedSandboxIdentity;
use crate::grpc::sandbox::{handle_attach_sandbox_provider, handle_detach_sandbox_provider};
use crate::grpc::test_support::{authed_request, test_server_state_with_driver};
use crate::persistence::current_time_ms;

const GATEWAY_ID: &str = "performance-test-gateway";
const ASSERTION_AUDIENCE: &str = "https://issuer.test/";
const SUBJECT_KEY: &str = "subject_token";
// Attaching a provider validates the sandbox name, and the sandbox ID is too long for one.
const SANDBOX_NAME: &str = "grant-sandbox";

#[derive(Debug)]
struct TestSandboxIdentity;

#[async_trait::async_trait]
impl SandboxIdentityProvider for TestSandboxIdentity {
    type Error = TokenGrantFailure;

    async fn fetch_jwt_svid(
        &self,
        gateway_id: &str,
        sandbox_id: &str,
        _audience: &str,
        reference: SandboxWorkloadReference<'_>,
    ) -> Result<SandboxJwtSvid, Self::Error> {
        assert!(
            matches!(reference, SandboxWorkloadReference::Kubernetes(value) if value.starts_with("kubernetes://ns/"))
        );
        Ok(SandboxJwtSvid {
            spiffe_id: format!("spiffe://test.example/gateway/{gateway_id}/sandbox/{sandbox_id}"),
            token: "fixture-assertion".to_string(),
            expires_at: current_time_ms() / 1000 + 300,
        })
    }
}

#[derive(Default)]
struct Issuer {
    warm_calls: AtomicUsize,
    cold_calls: AtomicUsize,
    cold_started: Notify,
    release_cold: Notify,
}

async fn issue(
    State(issuer): State<Arc<Issuer>>,
    Path(grant): Path<String>,
) -> Json<serde_json::Value> {
    let count = match grant.as_str() {
        "warm" => issuer.warm_calls.fetch_add(1, Ordering::Relaxed) + 1,
        "cold" => {
            let count = issuer.cold_calls.fetch_add(1, Ordering::Relaxed) + 1;
            if count == 1 {
                issuer.cold_started.notify_one();
                issuer.release_cold.notified().await;
            }
            count
        }
        _ => panic!("unexpected grant route"),
    };
    Json(serde_json::json!({
        "access_token": format!("{grant}-{count}"),
        "token_type": "Bearer",
        "expires_in": 300,
    }))
}

struct Fixture {
    state: Arc<ServerState>,
    issuer: Arc<Issuer>,
    issuer_task: JoinHandle<()>,
    id: String,
    bearer: String,
    warm_key: String,
    cold_key: String,
}

impl Fixture {
    #[allow(
        clippy::literal_string_with_formatting_args,
        reason = "Axum routes use braces for path parameters"
    )]
    async fn new(warm_ttl_seconds: i64, warm_subject: Option<&str>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let issuer = Arc::new(Issuer::default());
        let app = Router::new()
            .route("/{grant}", post(issue))
            .with_state(issuer.clone());
        let issuer_task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let id = Uuid::new_v4().to_string();
        let provider_name = format!("grant-{id}");
        let mut state = test_server_state_with_driver("kubernetes").await;
        let server = Arc::get_mut(&mut state).unwrap();
        server.config.gateway_jwt = Some(GatewayJwtConfig {
            gateway_id: GATEWAY_ID.into(),
            ttl_secs: NonZeroU64::new(300),
            signing_key_path: PathBuf::default(),
            public_key_path: PathBuf::default(),
            kid_path: PathBuf::default(),
        });
        server.sandbox_identity = Some(Arc::new(TestSandboxIdentity));
        let persisted = PersistedSandboxIdentity::new().unwrap();
        let gateway_key = generate_jwt_key().unwrap();
        let authority = Arc::new(
            SandboxSessionJwtAuthority::from_pem(
                gateway_key.signing_key_pem.as_bytes(),
                gateway_key.public_key_pem.as_bytes(),
                gateway_key.kid,
                GATEWAY_ID,
                Some(Duration::from_mins(5)),
            )
            .unwrap(),
        );
        let bearer = authority
            .mint_persisted_launch(&id, &persisted)
            .unwrap()
            .supervisor
            .gateway_token
            .expose_secret()
            .to_owned();
        server.sandbox_session_jwt_authority = Some(authority);
        let metadata = |name: &str| ObjectMeta {
            id: name.into(),
            name: name.into(),
            workspace: "default".into(),
            ..Default::default()
        };
        let mut sandbox_meta = metadata(&id);
        sandbox_meta.name = SANDBOX_NAME.into();
        persisted.write(&mut sandbox_meta.annotations);
        sandbox_meta.annotations.insert(
            crate::compute::COMPUTE_RUNTIME_IDENTITY_ANNOTATION.into(),
            format!("kubernetes://ns/{id}/runtime"),
        );
        let mut sandbox = Sandbox {
            metadata: Some(sandbox_meta),
            spec: Some(SandboxSpec {
                providers: vec![provider_name.clone()],
                provider_attachment_epoch: "attachment".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sandbox.set_phase(SandboxPhase::Ready as i32);
        server.store.put_message(&sandbox).await.unwrap();
        let credential = |name: &str, header: &str, ttl_seconds| ProviderProfileCredential {
            name: name.into(),
            auth_style: "header".into(),
            header_name: header.into(),
            token_grant: Some(ProviderCredentialTokenGrant {
                token_endpoint: format!("{base_url}/{name}"),
                jwt_svid_audience: ASSERTION_AUDIENCE.into(),
                grant_type: ProviderCredentialTokenGrantType::ClientCredentials as i32,
                cache_ttl: Some(prost_types::Duration {
                    seconds: ttl_seconds,
                    nanos: 0,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut warm = credential("warm", "X-Warm-Token", warm_ttl_seconds);
        let mut provider = Provider {
            metadata: Some(metadata(&provider_name)),
            r#type: format!("profile-{id}"),
            ..Default::default()
        };
        let mut subject_credentials = Vec::new();
        if let Some(value) = warm_subject {
            let grant = warm.token_grant.as_mut().unwrap();
            grant.grant_type = ProviderCredentialTokenGrantType::TokenExchange.into();
            grant.subject_token = Some(ProviderCredentialTokenGrantSubjectToken {
                source: "provider_credential".into(),
                credential: SUBJECT_KEY.into(),
                subject_token_type: oauth::ACCESS_TOKEN_TYPE.into(),
            });
            subject_credentials.push(ProviderProfileCredential {
                name: SUBJECT_KEY.into(),
                ..Default::default()
            });
            provider.credential_handles = server
                .credentials
                .store_provider_credentials(
                    &provider_name,
                    "default",
                    &provider_name,
                    &HashMap::from([(SUBJECT_KEY.into(), value.into())]),
                    &HashMap::new(),
                )
                .await
                .unwrap();
        }
        subject_credentials.extend([warm, credential("cold", "X-Cold-Token", 300)]);
        let profile = ProviderProfile {
            id: provider.r#type.clone(),
            display_name: "Grant performance test profile".into(),
            category: ProviderProfileCategory::Other as i32,
            endpoints: vec![NetworkEndpoint {
                host: "api.example.test".into(),
                port: 443,
                path: "/**".into(),
                protocol: "rest".into(),
                access: NetworkAccessPreset::Full as i32,
                ..Default::default()
            }],
            credentials: subject_credentials,
            ..Default::default()
        };
        let mut credentials = HashMap::new();
        insert_dynamic_credentials_for_profile(
            &mut credentials,
            &openshell_providers::ProviderTypeProfile::from_proto(&profile),
            &provider_name,
            &provider_name,
        )
        .unwrap();
        let key = |name| {
            credentials
                .keys()
                .find(|key| key.ends_with(name))
                .unwrap()
                .clone()
        };
        let (warm_key, cold_key) = (key(":warm"), key(":cold"));
        server.store.put_message(&provider).await.unwrap();
        server
            .store
            .put_message(&crate::provider_profile_sources::stored_provider_profile(
                profile,
            ))
            .await
            .unwrap();

        Self {
            state,
            issuer,
            issuer_task,
            id,
            bearer,
            warm_key,
            cold_key,
        }
    }

    fn request(&self, key: &str) -> Request<GetSandboxProviderAccessTokenRequest> {
        let mut request = Request::new(GetSandboxProviderAccessTokenRequest {
            credential_key: key.into(),
        });
        request
            .extensions_mut()
            .insert(Principal::Sandbox(SandboxPrincipal {
                sandbox_id: self.id.clone(),
                source: SandboxIdentitySource::BootstrapJwt {
                    issuer: format!("openshell-gateway:{GATEWAY_ID}"),
                    auth_epoch: None,
                },
                trust_domain: None,
            }));
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", self.bearer).parse().unwrap(),
        );
        request
    }

    async fn fingerprint(&self, key: &str) -> String {
        let (session, sandbox) = authorize(&self.state, &self.bearer).await.unwrap();
        let configured = grant_configuration(&self.state, &sandbox, key)
            .await
            .unwrap();
        let subject = resolve_subject(&self.state, &configured).await.unwrap();
        cache_key(
            &session,
            &configured,
            subject.as_ref().map(|subject| subject.value.as_str()),
            GATEWAY_ID,
            kubernetes_runtime(&sandbox).unwrap().as_bytes(),
        )
        .unwrap()
    }

    fn spawn_request(
        &self,
        key: &str,
    ) -> JoinHandle<Result<Response<GetSandboxProviderAccessTokenResponse>, Status>> {
        let state = self.state.clone();
        let request = self.request(key);
        tokio::spawn(async move { handle(&state, request).await })
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.issuer_task.abort();
    }
}

fn cache(fingerprint: String, token: &str) {
    ACCESS_TOKENS.set(
        fingerprint,
        &oauth::OAuthTokenResponse {
            access_token: token.into(),
            token_type: "Bearer".into(),
            expires_in: 60,
        },
        current_time_ms() + 60_000,
    );
}

#[tokio::test]
async fn a_cache_hit_is_not_served_past_the_subject_expiry() {
    let fixture = Fixture::new(300, Some("subject")).await;
    let store = &fixture.state.store;
    let mut provider = store
        .get_message::<Provider>(&format!("grant-{}", fixture.id))
        .await
        .unwrap()
        .unwrap();
    provider
        .credential_handles
        .get_mut(SUBJECT_KEY)
        .unwrap()
        .metadata
        .insert(
            "test_expiration_ms".into(),
            (current_time_ms() + 10_000).to_string(),
        );
    store.put_message(&provider).await.unwrap();
    cache(
        fixture.fingerprint(&fixture.warm_key).await,
        "cached-access-token",
    );

    let response = handle(&fixture.state, fixture.request(&fixture.warm_key))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.access_token, "cached-access-token");
    let lifetime = openshell_core::time::duration_to_std(&response.expires_after.unwrap()).unwrap();
    assert!(
        lifetime <= Duration::from_secs(10),
        "served for {lifetime:?}"
    );
}

#[tokio::test]
async fn brokered_token_exchange_cache_hit_resolves_the_subject_once() {
    let fixture = Fixture::new(300, Some("user-token")).await;
    cache(
        fixture.fingerprint(&fixture.warm_key).await,
        "cached-access-token",
    );

    let (first_read, release_first_read) = fixture.state.credentials.gate_next_resolve();
    let exchange = handle(&fixture.state, fixture.request(&fixture.warm_key));
    tokio::pin!(exchange);
    tokio::select! {
        result = &mut exchange => panic!("grant finished before resolving the subject: {result:?}"),
        first_read = first_read => first_read.unwrap(),
    }
    let (second_read, _release_second_read) = fixture.state.credentials.gate_next_resolve();
    release_first_read.send(()).unwrap();
    let response = tokio::select! {
        result = exchange => result.unwrap().into_inner(),
        _ = second_read => panic!("cache hit resolved the subject again"),
    };
    assert_eq!(response.access_token, "cached-access-token");
}

#[tokio::test]
async fn reattaching_provider_during_exchange_rejects_the_in_flight_token() {
    let fixture = Fixture::new(300, None).await;
    let exchange = fixture.spawn_request(&fixture.cold_key);
    tokio::time::timeout(
        Duration::from_secs(5),
        fixture.issuer.cold_started.notified(),
    )
    .await
    .expect("the issuer received the first exchange");
    let provider = format!("grant-{}", fixture.id);
    let detached = handle_detach_sandbox_provider(
        &fixture.state,
        authed_request(DetachSandboxProviderRequest {
            sandbox: SANDBOX_NAME.into(),
            provider: provider.clone(),
            workspace_scope: Some(workspace_selector("default")),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .into_inner();
    assert!(detached.detached);
    let attached = handle_attach_sandbox_provider(
        &fixture.state,
        authed_request(AttachSandboxProviderRequest {
            sandbox: SANDBOX_NAME.into(),
            provider,
            workspace_scope: Some(workspace_selector("default")),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .into_inner();
    assert!(attached.attached);
    fixture.issuer.release_cold.notify_one();

    let error = exchange
        .await
        .unwrap()
        .expect_err("reject the detached grant");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    let new_token = handle(&fixture.state, fixture.request(&fixture.cold_key))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(new_token.access_token, "cold-2");
}

#[tokio::test]
async fn stopping_or_restarting_during_exchange_rejects_the_in_flight_token() {
    for (restart, code) in [
        (false, tonic::Code::FailedPrecondition),
        (true, tonic::Code::Unauthenticated),
    ] {
        let mut fixture = Fixture::new(300, None).await;
        let warm = handle(&fixture.state, fixture.request(&fixture.warm_key))
            .await
            .unwrap();
        assert_eq!(warm.into_inner().access_token, "warm-1");
        let old_warm_request = fixture.request(&fixture.warm_key);
        let in_flight = fixture.spawn_request(&fixture.cold_key);
        tokio::time::timeout(
            Duration::from_secs(5),
            fixture.issuer.cold_started.notified(),
        )
        .await
        .expect("the issuer received the first exchange");
        let store = fixture.state.store.clone();
        let mut sandbox = store
            .get_message::<Sandbox>(&fixture.id)
            .await
            .unwrap()
            .unwrap();
        if restart {
            // A restart installs a new identity: a new generation and launch.
            let annotations = &mut sandbox.metadata.as_mut().unwrap().annotations;
            let launch = PersistedSandboxIdentity::new().unwrap();
            launch.write(annotations);
            let authority = fixture.state.sandbox_session_jwt_authority.as_ref();
            fixture.bearer = authority
                .unwrap()
                .mint_persisted_launch(&fixture.id, &launch)
                .unwrap()
                .supervisor
                .gateway_token
                .expose_secret()
                .to_owned();
        } else {
            sandbox.set_phase(SandboxPhase::Stopping as i32);
        }
        store.put_message(&sandbox).await.unwrap();
        assert_eq!(
            handle(&fixture.state, old_warm_request)
                .await
                .unwrap_err()
                .code(),
            code
        );
        assert_eq!(fixture.issuer.warm_calls.load(Ordering::Relaxed), 1);
        fixture.issuer.release_cold.notify_one();
        assert_eq!(in_flight.await.unwrap().unwrap_err().code(), code);

        // The rejected token was not cached: the next request exchanges again.
        sandbox.set_phase(SandboxPhase::Ready as i32);
        store.put_message(&sandbox).await.unwrap();
        let next = handle(&fixture.state, fixture.request(&fixture.cold_key))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(next.access_token, "cold-2");
    }
}
