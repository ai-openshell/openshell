// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The supervisor token: the credential of the gateway's shared supervisor
//! for the private assignment stream.
//!
//! The token is minted and verified by the launch-signing
//! [`super::sandbox_jwt::SandboxSessionJwtAuthority`] with the same Ed25519
//! key, key ID, and gateway identity as the sandbox session tokens, under a
//! distinct profile (`typ`, subject, claims), so no sandbox, extension, user,
//! or peer credential is accepted on the stream and the supervisor token is
//! accepted nowhere else. A pod-bound token for the supervisor's
//! `ServiceAccount` that accompanies it must verify, and may be required.
//! [`SupervisorTokenAuthenticator`] slots the verifier into the gateway's
//! authenticator chain.

use std::sync::Arc;

use async_trait::async_trait;
use jsonwebtoken::decode_header;
use openshell_core::jwt::SUPERVISOR_JWT_TYPE;
use openshell_supervisor_control::{HOST_IDENTITY_TOKEN_HEADER, HostIdentity};

use super::authenticator::{
    AuthFailureReason, AuthMechanism, AuthRejection, Authentication, Authenticator,
    bearer_credential,
};
use super::peer::{
    GatewayPeerIdentityResolver, ResolvedGatewayPeerIdentity, WorkspaceSupervisorIdentityResolver,
};
use super::principal::{Principal, SupervisorPrincipal};
use super::sandbox_jwt::SandboxSessionJwtAuthority;

/// Authenticates bearers typed as supervisor tokens. Any other bearer is not
/// this authenticator's business; a supervisor-typed bearer that fails
/// verification ends the chain.
pub struct SupervisorTokenAuthenticator {
    authority: Arc<SandboxSessionJwtAuthority>,
    supervisor_identity: Option<Arc<dyn GatewayPeerIdentityResolver>>,
    workspace_identity: Option<Arc<dyn WorkspaceSupervisorIdentityResolver>>,
    identity_required: bool,
}

impl SupervisorTokenAuthenticator {
    /// Accept supervisor tokens alone, with no node, and refuse an identity
    /// token, which nothing can verify.
    pub fn new(authority: Arc<SandboxSessionJwtAuthority>) -> Self {
        Self {
            authority,
            supervisor_identity: None,
            workspace_identity: None,
            identity_required: false,
        }
    }

    /// Accept supervisor tokens only when the identity token in
    /// [`HOST_IDENTITY_TOKEN_HEADER`] resolves through `resolver`, or, unless
    /// `required`, is absent.
    #[must_use]
    pub fn with_identity_resolver(
        mut self,
        resolver: Arc<dyn GatewayPeerIdentityResolver>,
        required: bool,
    ) -> Self {
        self.supervisor_identity = Some(resolver);
        self.workspace_identity = None;
        self.identity_required = required;
        self
    }

    /// Accept only workspace-scoped supervisor tokens whose pod-bound identity
    /// token resolves in that token's managed workspace namespace.
    #[must_use]
    pub fn with_workspace_identity_resolver(
        mut self,
        resolver: Arc<dyn WorkspaceSupervisorIdentityResolver>,
    ) -> Self {
        self.supervisor_identity = None;
        self.workspace_identity = Some(resolver);
        self.identity_required = true;
        self
    }

    /// Recheck the Pod on an already authenticated workspace stream. Deletion
    /// may have been handled by a different gateway replica.
    pub async fn check_workspace_pod(
        &self,
        workspace: &str,
        name: &str,
        uid: &str,
    ) -> Result<(), tonic::Status> {
        self.workspace_identity
            .as_ref()
            .ok_or_else(|| {
                tonic::Status::permission_denied("missing workspace supervisor resolver")
            })?
            .check_pod(workspace, name, uid)
            .await
    }

    /// Resolve the pod identity accompanying a verified supervisor token.
    /// Returns the verified Pod and token expiry. Resolved only after the
    /// supervisor token verified, so callers without it can't trigger a
    /// `TokenReview`.
    async fn resolve_identity(
        &self,
        token: Option<&str>,
        workspace: Option<&str>,
    ) -> Result<Option<(ResolvedGatewayPeerIdentity, Option<i64>)>, AuthRejection> {
        let refuse = |reason, message: &str| {
            AuthRejection::new(
                AuthMechanism::SupervisorToken,
                reason,
                tonic::Status::unauthenticated(message),
            )
        };
        let token = token.filter(|value| !value.is_empty());

        if let Some(workspace_resolver) = &self.workspace_identity {
            let Some(workspace) = workspace else {
                return Err(refuse(
                    AuthFailureReason::InvalidCredential,
                    "workspace supervisor topology requires a workspace-scoped supervisor token",
                ));
            };
            let Some(token) = token else {
                return Err(refuse(
                    AuthFailureReason::MissingCredential,
                    "supervisor identity token is required",
                ));
            };
            let identity = workspace_resolver
                .resolve_for_workspace(workspace, token)
                .await
                .map_err(|rejection| {
                    AuthRejection::new(
                        AuthMechanism::SupervisorToken,
                        rejection.reason,
                        tonic::Status::new(
                            rejection.status.code(),
                            format!("supervisor identity: {}", rejection.status.message()),
                        ),
                    )
                })?
                .ok_or_else(|| {
                    refuse(
                        AuthFailureReason::InvalidCredential,
                        "supervisor identity token is invalid",
                    )
                })?;
            return Ok(Some((identity, openshell_core::jwt::parse_exp_secs(token))));
        }

        if workspace.is_some() {
            return Err(refuse(
                AuthFailureReason::InvalidCredential,
                "workspace-scoped supervisor tokens are not accepted in this topology",
            ));
        }

        let Some(resolver) = &self.supervisor_identity else {
            if token.is_some() {
                return Err(refuse(
                    AuthFailureReason::InvalidCredential,
                    "this gateway has no supervisor ServiceAccount to verify the identity token",
                ));
            }
            return Ok(None);
        };
        let Some(token) = token else {
            if self.identity_required {
                return Err(refuse(
                    AuthFailureReason::MissingCredential,
                    "supervisor identity token is required",
                ));
            }
            return Ok(None);
        };
        let identity = resolver
            .resolve(token)
            .await
            .map_err(|rejection| {
                AuthRejection::new(
                    AuthMechanism::SupervisorToken,
                    rejection.reason,
                    tonic::Status::new(
                        rejection.status.code(),
                        format!("supervisor identity: {}", rejection.status.message()),
                    ),
                )
            })?
            .ok_or_else(|| {
                refuse(
                    AuthFailureReason::InvalidCredential,
                    "supervisor identity token is invalid",
                )
            })?;
        if identity.node_name.is_none() {
            return Err(refuse(
                AuthFailureReason::InvalidCredential,
                "supervisor identity token names an unscheduled pod",
            ));
        }
        // The resolver verified this token, so its `exp` is the API server's.
        Ok(Some((identity, openshell_core::jwt::parse_exp_secs(token))))
    }

    /// Verify a supervisor token and the identity token beside it, if any,
    /// as presented on attach or re-presented on the open stream.
    pub async fn verify(
        &self,
        token: &str,
        identity_token: Option<&str>,
    ) -> Result<HostIdentity, AuthRejection> {
        let authenticated = self.authority.verify_supervisor_token(token)?;
        let identity = self
            .resolve_identity(identity_token, authenticated.workspace.as_deref())
            .await?;
        // The stream ends when either token expires, so it never outlives
        // the Pod that proved the node.
        let expires_at = identity
            .as_ref()
            .and_then(|(_, expiry)| *expiry)
            .map_or(authenticated.expires_at, |identity_expires_at| {
                authenticated.expires_at.min(identity_expires_at)
            });
        let (node, pod_name, pod_ip, pod_uid) = match identity {
            Some((pod, _)) => (
                pod.node_name,
                Some(pod.pod_name),
                pod.pod_ip,
                Some(pod.pod_uid),
            ),
            None => (None, None, None, None),
        };
        Ok(HostIdentity {
            subject: authenticated.subject,
            token_id: authenticated.token_id.to_string(),
            expires_at,
            node,
            pod_uid,
            workspace: authenticated.workspace,
            pod_name,
            pod_ip,
        })
    }
}

impl std::fmt::Debug for SupervisorTokenAuthenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SupervisorTokenAuthenticator")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Authenticator for SupervisorTokenAuthenticator {
    async fn authenticate(
        &self,
        headers: &http::HeaderMap,
        _path: &str,
    ) -> Result<Authentication, AuthRejection> {
        let Some(token) = bearer_credential(headers) else {
            return Ok(Authentication::NotApplicable);
        };
        let Ok(header) = decode_header(token) else {
            return Ok(Authentication::NotApplicable);
        };
        if header.typ.as_deref() != Some(SUPERVISOR_JWT_TYPE) {
            return Ok(Authentication::NotApplicable);
        }
        let identity_token = headers
            .get(HOST_IDENTITY_TOKEN_HEADER)
            .and_then(|value| value.to_str().ok());
        let identity = self.verify(token, identity_token).await?;
        Ok(Authentication::Accepted(Principal::Supervisor(
            SupervisorPrincipal { identity },
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::auth::authenticator::{AuthFailureReason, AuthMechanism};
    use crate::auth::peer::test_support::FakeGatewayPeerResolver;
    use openshell_bootstrap::jwt::generate_jwt_key;

    fn authority(gateway_id: &str) -> Arc<SandboxSessionJwtAuthority> {
        let material = generate_jwt_key().expect("jwt key");
        Arc::new(
            SandboxSessionJwtAuthority::from_pem(
                material.signing_key_pem.as_bytes(),
                material.public_key_pem.as_bytes(),
                material.kid,
                gateway_id,
                None,
            )
            .expect("authority"),
        )
    }

    fn headers(token: &str) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers
    }

    const ATTACH: &str = "/openshell.supervisor.host.v1.SupervisorHost/Attach";

    fn with_identity(token: &str) -> http::HeaderMap {
        let mut headers = headers(token);
        headers.insert(HOST_IDENTITY_TOKEN_HEADER, "pod-token".parse().unwrap());
        headers
    }

    fn resolving(node_name: Option<&str>) -> Arc<FakeGatewayPeerResolver> {
        Arc::new(FakeGatewayPeerResolver::returning(Ok(Some(
            ResolvedGatewayPeerIdentity {
                pod_name: "openshell-supervisor-abc".to_string(),
                pod_uid: "uid".to_string(),
                node_name: node_name.map(ToString::to_string),
                pod_ip: None,
            },
        ))))
    }

    #[tokio::test]
    async fn supervisor_tokens_authenticate_only_as_the_supervisor() {
        let attach = "/openshell.supervisor.host.v1.SupervisorHost/Attach";
        let gateway = authority("test-gateway");
        let minted = gateway
            .mint_supervisor_token(Duration::from_mins(15))
            .expect("mint");
        let authenticator = SupervisorTokenAuthenticator::new(gateway.clone());

        let accepted = authenticator
            .authenticate(&headers(minted.token.expose_secret()), attach)
            .await
            .expect("valid token");
        match accepted {
            Authentication::Accepted(Principal::Supervisor(supervisor)) => {
                assert_eq!(
                    supervisor.identity.subject,
                    "openshell-supervisor:test-gateway"
                );
                assert_eq!(supervisor.identity.token_id, minted.token_id.to_string());
                assert_eq!(supervisor.identity.expires_at, minted.expires_at);
                assert_eq!(supervisor.identity.node, None);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        // Without a resolver, nothing can verify an identity token.
        let unverifiable = authenticator
            .authenticate(&with_identity(minted.token.expose_secret()), attach)
            .await
            .expect_err("an identity token nothing can verify must be refused");
        assert_eq!(unverifiable.reason, AuthFailureReason::InvalidCredential);

        // Session tokens of the same authority, opaque bearers, and non-JWT
        // bearers fall through to the other authenticators.
        let identity = crate::auth::sandbox_session::PersistedSandboxIdentity::new().unwrap();
        let launch = gateway
            .mint_persisted_launch("sandbox-a", &identity)
            .unwrap();
        for bearer in [
            launch.supervisor.gateway_token.expose_secret(),
            "opaque-user-token",
            "a.b.c",
        ] {
            assert!(matches!(
                authenticator
                    .authenticate(&headers(bearer), attach)
                    .await
                    .unwrap(),
                Authentication::NotApplicable
            ));
        }
        // And the session verifier refuses the supervisor token.
        assert!(
            gateway
                .verify_gateway_token(minted.token.expose_secret())
                .is_err()
        );

        // A supervisor-typed token signed by another gateway's key fails
        // closed, as does one for another gateway identity.
        let other_key = authority("test-gateway");
        let foreign = other_key
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        let rejection = authenticator
            .authenticate(&headers(foreign.token.expose_secret()), attach)
            .await
            .expect_err("foreign key must be rejected");
        assert_eq!(rejection.mechanism, AuthMechanism::SupervisorToken);
        assert_eq!(rejection.reason, AuthFailureReason::InvalidCredential);
        assert_eq!(rejection.status.code(), tonic::Code::Unauthenticated);
        let other_gateway = authority("other-gateway");
        let rejection = SupervisorTokenAuthenticator::new(other_gateway.clone())
            .authenticate(
                &headers(
                    other_gateway
                        .mint_supervisor_token(Duration::from_mins(15))
                        .unwrap()
                        .token
                        .expose_secret(),
                ),
                attach,
            )
            .await
            .expect("own token verifies");
        assert!(matches!(rejection, Authentication::Accepted(_)));
    }

    #[tokio::test]
    async fn supervisor_tokens_require_a_pod_identity_after_they_verify() {
        let gateway = authority("test-gateway");
        let minted = gateway
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        let resolver = resolving(Some("node-a"));
        let authenticator = SupervisorTokenAuthenticator::new(gateway.clone())
            .with_identity_resolver(resolver.clone(), true);

        match authenticator
            .authenticate(&with_identity(minted.token.expose_secret()), ATTACH)
            .await
            .unwrap()
        {
            Authentication::Accepted(Principal::Supervisor(supervisor)) => {
                assert_eq!(supervisor.identity.node.as_deref(), Some("node-a"));
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        assert_eq!(*resolver.seen_tokens.lock().unwrap(), ["pod-token"]);

        let missing = authenticator
            .authenticate(&headers(minted.token.expose_secret()), ATTACH)
            .await
            .expect_err("a supervisor token alone must be refused");
        assert_eq!(missing.reason, AuthFailureReason::MissingCredential);
        assert_eq!(missing.status.code(), tonic::Code::Unauthenticated);

        // Unless required, a supervisor without an identity token attaches
        // with no node, but one it sends is still verified.
        let optional = SupervisorTokenAuthenticator::new(gateway.clone())
            .with_identity_resolver(resolver.clone(), false);
        match optional
            .authenticate(&headers(minted.token.expose_secret()), ATTACH)
            .await
            .unwrap()
        {
            Authentication::Accepted(Principal::Supervisor(supervisor)) => {
                assert_eq!(supervisor.identity.node, None);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        assert_eq!(resolver.seen_tokens.lock().unwrap().len(), 1);
        assert!(
            SupervisorTokenAuthenticator::new(gateway.clone())
                .with_identity_resolver(
                    Arc::new(FakeGatewayPeerResolver::returning(Ok(None))),
                    false
                )
                .authenticate(&with_identity(minted.token.expose_secret()), ATTACH)
                .await
                .is_err()
        );
        let unscheduled = SupervisorTokenAuthenticator::new(gateway.clone())
            .with_identity_resolver(resolving(None), true)
            .authenticate(&with_identity(minted.token.expose_secret()), ATTACH)
            .await
            .expect_err("an unscheduled pod proves no node");
        assert_eq!(unscheduled.mechanism, AuthMechanism::SupervisorToken);

        // A forged supervisor token never reaches the resolver.
        let forged = authority("test-gateway")
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        assert!(
            authenticator
                .authenticate(&with_identity(forged.token.expose_secret()), ATTACH)
                .await
                .is_err()
        );
        assert_eq!(resolver.seen_tokens.lock().unwrap().len(), 1);
    }

    /// Credentials re-presented on an open stream pass the checks of an
    /// attach: a valid pair proves the node, and a missing identity token or
    /// a forged supervisor token is refused.
    #[tokio::test]
    async fn refreshed_credentials_are_verified_like_an_attach() {
        let gateway = authority("test-gateway");
        let minted = gateway
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        let resolver = resolving(Some("node-a"));
        let authenticator = SupervisorTokenAuthenticator::new(gateway.clone())
            .with_identity_resolver(resolver.clone(), true);

        let identity = authenticator
            .verify(minted.token.expose_secret(), Some("pod-token"))
            .await
            .unwrap();
        assert_eq!(identity.node.as_deref(), Some("node-a"));
        assert_eq!(identity.pod_uid.as_deref(), Some("uid"));
        assert_eq!(identity.token_id, minted.token_id.to_string());
        assert_eq!(*resolver.seen_tokens.lock().unwrap(), ["pod-token"]);

        let missing = authenticator
            .verify(minted.token.expose_secret(), Some(""))
            .await
            .expect_err("a refresh without the identity token must be refused");
        assert_eq!(missing.reason, AuthFailureReason::MissingCredential);
        let forged = authority("test-gateway")
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        assert!(
            authenticator
                .verify(forged.token.expose_secret(), Some("pod-token"))
                .await
                .is_err()
        );
        assert_eq!(resolver.seen_tokens.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn supervisor_streams_end_when_the_pod_identity_expires() {
        use base64::Engine as _;

        let gateway = authority("test-gateway");
        let minted = gateway
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        let identity_token = |exp: i64| {
            let encode = |value: serde_json::Value| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
            };
            format!(
                "{}.{}.signature",
                encode(serde_json::json!({"alg": "RS256"})),
                encode(serde_json::json!({"exp": exp}))
            )
        };
        let expires_at = |exp: i64| {
            let mut headers = headers(minted.token.expose_secret());
            headers.insert(
                HOST_IDENTITY_TOKEN_HEADER,
                identity_token(exp).parse().unwrap(),
            );
            let authenticator = SupervisorTokenAuthenticator::new(gateway.clone())
                .with_identity_resolver(resolving(Some("node-a")), true);
            async move {
                match authenticator.authenticate(&headers, ATTACH).await.unwrap() {
                    Authentication::Accepted(Principal::Supervisor(supervisor)) => {
                        supervisor.identity.expires_at
                    }
                    other => panic!("unexpected outcome {other:?}"),
                }
            }
        };
        let earlier = minted.expires_at - 300;
        assert_eq!(expires_at(earlier).await, earlier);
        assert_eq!(expires_at(minted.expires_at + 300).await, minted.expires_at);
    }

    #[tokio::test]
    async fn workspace_supervisor_tokens_enforce_workspace_bound_pod_identity() {
        use crate::auth::peer::test_support::FakeWorkspaceSupervisorIdentityResolver;

        let gateway = authority("test-gateway");
        let ws_a = gateway
            .mint_workspace_supervisor_token("team-a", Duration::from_mins(15))
            .unwrap();
        let ws_b = gateway
            .mint_workspace_supervisor_token("team-b", Duration::from_mins(15))
            .unwrap();
        let gateway_wide = gateway
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();

        let resolver = Arc::new(FakeWorkspaceSupervisorIdentityResolver::for_workspace(
            "team-a",
            Ok(Some(ResolvedGatewayPeerIdentity {
                pod_name: "openshell-supervisor-0".to_string(),
                pod_uid: "uid-a".to_string(),
                node_name: Some("node-1".to_string()),
                pod_ip: Some("10.0.0.7".parse().unwrap()),
            })),
        ));
        let authenticator = SupervisorTokenAuthenticator::new(gateway.clone())
            .with_workspace_identity_resolver(resolver.clone());

        // Matching workspace JWT + Pod identity succeeds and binds workspace + pod_name.
        match authenticator
            .authenticate(&with_identity(ws_a.token.expose_secret()), ATTACH)
            .await
            .unwrap()
        {
            Authentication::Accepted(Principal::Supervisor(supervisor)) => {
                assert_eq!(supervisor.identity.workspace.as_deref(), Some("team-a"));
                assert_eq!(supervisor.identity.pod_uid.as_deref(), Some("uid-a"));
                assert_eq!(
                    supervisor.identity.pod_ip,
                    Some("10.0.0.7".parse().unwrap())
                );
                assert_eq!(
                    supervisor.identity.pod_name.as_deref(),
                    Some("openshell-supervisor-0")
                );
                assert_eq!(supervisor.identity.node.as_deref(), Some("node-1"));
            }
            other => panic!("unexpected outcome {other:?}"),
        }

        let refreshed = authenticator
            .verify(ws_a.token.expose_secret(), Some("rotated-pod-token"))
            .await
            .unwrap();
        assert_eq!(refreshed.workspace.as_deref(), Some("team-a"));
        assert_eq!(refreshed.pod_uid.as_deref(), Some("uid-a"));
        let wrong_refresh = authenticator
            .verify(ws_b.token.expose_secret(), Some("rotated-pod-token"))
            .await
            .expect_err("a refresh must bind the token to the Pod's workspace");
        assert_eq!(wrong_refresh.status.code(), tonic::Code::PermissionDenied);

        // Missing pod identity token fails closed.
        let missing = authenticator
            .authenticate(&headers(ws_a.token.expose_secret()), ATTACH)
            .await
            .expect_err("workspace supervisor must present pod-bound identity token");
        assert_eq!(missing.reason, AuthFailureReason::MissingCredential);

        // Cross-workspace token fails closed when pod identity belongs to another namespace.
        let wrong_ws = authenticator
            .authenticate(&with_identity(ws_b.token.expose_secret()), ATTACH)
            .await
            .expect_err("team-b token must fail against team-a namespace");
        assert_eq!(wrong_ws.status.code(), tonic::Code::PermissionDenied);

        // Gateway-wide supervisor token is rejected on workspace-topology gateways.
        let wrong_profile = authenticator
            .authenticate(&with_identity(gateway_wide.token.expose_secret()), ATTACH)
            .await
            .expect_err("gateway-wide token must fail on workspace topology");
        assert_eq!(wrong_profile.reason, AuthFailureReason::InvalidCredential);

        // Workspace-scoped token is rejected on gateway/node-topology gateways.
        let gateway_auth = SupervisorTokenAuthenticator::new(gateway.clone())
            .with_identity_resolver(resolving(Some("node-1")), false);
        let rejected = gateway_auth
            .authenticate(&headers(ws_a.token.expose_secret()), ATTACH)
            .await
            .expect_err("workspace token must fail on non-workspace topology");
        assert_eq!(rejected.reason, AuthFailureReason::InvalidCredential);
    }
}
