// SPDX-License-Identifier: Apache-2.0

//! Current object metadata for validate-phase gateway interceptors.
//!
//! The gateway reads the metadata of each existing object an intercepted
//! write touches after `modify_operation` and immediately before `validate`,
//! so validate bindings see the objects named by the final operation. Targets
//! resolve as the handlers resolve them, and the caller must be able to read
//! the workspace, so `current_state` never describes an object the caller
//! could not reach. Only `ObjectMeta`, without gateway-owned annotations,
//! leaves this module: spec, status, and credentials never reach the
//! interceptor.

use openshell_core::proto::datamodel::v1::{ObjectMeta, WorkspaceSelector};
use openshell_core::proto::{
    ApproveAllDraftChunksRequest, ApproveDraftChunkRequest, AttachSandboxProviderRequest,
    ClearDraftChunksRequest, ConfigureProviderRefreshRequest, CreateSshSessionRequest,
    DeleteProviderRefreshRequest, DeleteProviderRequest, DeleteSandboxRequest,
    DeleteSandboxTemplateRequest, DeleteServiceRequest, DetachSandboxProviderRequest,
    EditDraftChunkRequest, ExposeServiceRequest, Provider, RejectDraftChunkRequest,
    ResumeSandboxRequest, RevokeSshSessionRequest, RotateProviderCredentialRequest, Sandbox,
    SandboxWorkloadTemplate, SshSession, StartSandboxRequest, StopSandboxRequest,
    SubmitPolicyAnalysisRequest, SuspendSandboxRequest, UndoDraftChunkRequest, UpdateConfigRequest,
    UpdateProviderRequest, UpdateSandboxRequest,
};
use openshell_gateway_interceptors::{
    CurrentObjects, CurrentStateFuture, CurrentStateSource, RpcSelector,
};
use prost::Message;
use tonic::Status;

use crate::ServerState;
use crate::auth::principal::Principal;
use crate::auth::workspace_authz::{
    MinWorkspaceRole, has_workspace_access, selected_workspace_name,
};
use crate::persistence::{ObjectType, SetResourceVersion};

const OPEN_SHELL: &str = "openshell.v1.OpenShell";
const SANDBOX_UPDATES: &str = "openshell.v1.SandboxUpdates";

const SANDBOX: &str = "sandbox";
const PROVIDER: &str = "provider";
const SANDBOX_TEMPLATE: &str = "sandboxTemplate";

/// Loads current object metadata from the gateway store for one request.
pub struct GatewayCurrentState<'a> {
    pub state: &'a ServerState,
    pub principal: Option<&'a Principal>,
}

impl CurrentStateSource for GatewayCurrentState<'_> {
    fn load<'a>(
        &'a self,
        selector: &'a RpcSelector,
        operation: &'a [u8],
    ) -> CurrentStateFuture<'a> {
        Box::pin(load_current_objects(
            self.state,
            self.principal,
            selector,
            operation,
        ))
    }
}

/// An existing object an operation touches, named as its handler names it.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    /// A sandbox by name in the selected workspace.
    Sandbox {
        workspace: Option<WorkspaceSelector>,
        name: String,
    },
    /// A sandbox caller's own child, as `DeleteSandbox` resolves it for a
    /// sandbox principal.
    CallerChild {
        workspace: Option<WorkspaceSelector>,
        name: String,
    },
    /// The sandbox of the SSH session that `token` identifies.
    SshSessionSandbox { token: String },
    Provider {
        workspace: Option<WorkspaceSelector>,
        name: String,
    },
    SandboxTemplate {
        workspace: Option<WorkspaceSelector>,
        name: String,
    },
}

/// How `current_state` covers one interceptable RPC.
#[derive(Debug, PartialEq, Eq)]
enum Coverage {
    /// The operation touches these existing objects.
    Targets(Vec<Target>),
    /// The operation writes no existing object with `ObjectMeta`, so
    /// `current_state` is unset.
    Excluded,
    /// No decision has been made for this RPC. Every interceptable RPC must be
    /// classified; a test enforces this.
    Unclassified,
}

fn decode<M: Message + Default>(operation: &[u8]) -> Result<M, Status> {
    M::decode(operation)
        .map_err(|error| Status::invalid_argument(format!("invalid gRPC message: {error}")))
}

fn sandbox(workspace: Option<WorkspaceSelector>, name: String) -> Coverage {
    Coverage::Targets(vec![Target::Sandbox { workspace, name }])
}

fn provider(workspace: Option<WorkspaceSelector>, name: String) -> Coverage {
    Coverage::Targets(vec![Target::Provider { workspace, name }])
}

fn sandbox_and_provider(
    workspace: Option<WorkspaceSelector>,
    sandbox: String,
    provider: String,
) -> Coverage {
    Coverage::Targets(vec![
        Target::Sandbox {
            workspace: workspace.clone(),
            name: sandbox,
        },
        Target::Provider {
            workspace,
            name: provider,
        },
    ])
}

/// Classify an interceptable RPC and name the objects its operation touches.
#[allow(clippy::too_many_lines)]
fn classify(
    selector: &RpcSelector,
    principal: Option<&Principal>,
    operation: &[u8],
) -> Result<Coverage, Status> {
    let refresh_name = super::provider::refresh_provider_name;
    Ok(
        match (selector.service.as_str(), selector.method.as_str()) {
            (SANDBOX_UPDATES, "UpdateSandbox") => {
                let r = decode::<UpdateSandboxRequest>(operation)?;
                sandbox(r.workspace_scope, r.name)
            }
            (OPEN_SHELL, "AttachSandboxProvider") => {
                let r = decode::<AttachSandboxProviderRequest>(operation)?;
                sandbox_and_provider(r.workspace_scope, r.sandbox, r.provider)
            }
            (OPEN_SHELL, "DetachSandboxProvider") => {
                let r = decode::<DetachSandboxProviderRequest>(operation)?;
                sandbox_and_provider(r.workspace_scope, r.sandbox, r.provider)
            }
            (OPEN_SHELL, "DeleteSandbox") => {
                let r = decode::<DeleteSandboxRequest>(operation)?;
                if matches!(principal, Some(Principal::Sandbox(_))) {
                    Coverage::Targets(vec![Target::CallerChild {
                        workspace: r.workspace_scope,
                        name: r.name,
                    }])
                } else {
                    sandbox(r.workspace_scope, r.name)
                }
            }
            (OPEN_SHELL, "StopSandbox") => {
                let r = decode::<StopSandboxRequest>(operation)?;
                sandbox(r.workspace_scope, r.name)
            }
            (OPEN_SHELL, "StartSandbox") => {
                let r = decode::<StartSandboxRequest>(operation)?;
                sandbox(r.workspace_scope, r.name)
            }
            (OPEN_SHELL, "SuspendSandbox") => {
                let r = decode::<SuspendSandboxRequest>(operation)?;
                sandbox(r.workspace_scope, r.name)
            }
            (OPEN_SHELL, "ResumeSandbox") => {
                let r = decode::<ResumeSandboxRequest>(operation)?;
                sandbox(r.workspace_scope, r.name)
            }
            (OPEN_SHELL, "CreateSshSession") => {
                let r = decode::<CreateSshSessionRequest>(operation)?;
                sandbox(r.workspace_scope, r.sandbox)
            }
            (OPEN_SHELL, "RevokeSshSession") => {
                let r = decode::<RevokeSshSessionRequest>(operation)?;
                Coverage::Targets(vec![Target::SshSessionSandbox { token: r.token }])
            }
            (OPEN_SHELL, "ExposeService") => {
                let r = decode::<ExposeServiceRequest>(operation)?;
                sandbox(r.workspace_scope, r.sandbox)
            }
            (OPEN_SHELL, "DeleteService") => {
                let r = decode::<DeleteServiceRequest>(operation)?;
                sandbox(r.workspace_scope, r.sandbox)
            }
            (OPEN_SHELL, "UpdateConfig") => {
                let r = decode::<UpdateConfigRequest>(operation)?;
                // Global updates change gateway-wide settings, not a stored object.
                if r.global {
                    Coverage::Excluded
                } else {
                    sandbox(r.workspace_scope, r.sandbox)
                }
            }
            (OPEN_SHELL, "SubmitPolicyAnalysis") => {
                let r = decode::<SubmitPolicyAnalysisRequest>(operation)?;
                sandbox(r.workspace_scope, r.name)
            }
            (OPEN_SHELL, "ApproveDraftChunk") => {
                let r = decode::<ApproveDraftChunkRequest>(operation)?;
                sandbox(r.workspace_scope, r.sandbox)
            }
            (OPEN_SHELL, "RejectDraftChunk") => {
                let r = decode::<RejectDraftChunkRequest>(operation)?;
                sandbox(r.workspace_scope, r.sandbox)
            }
            (OPEN_SHELL, "ApproveAllDraftChunks") => {
                let r = decode::<ApproveAllDraftChunksRequest>(operation)?;
                sandbox(r.workspace_scope, r.sandbox)
            }
            (OPEN_SHELL, "EditDraftChunk") => {
                let r = decode::<EditDraftChunkRequest>(operation)?;
                sandbox(r.workspace_scope, r.sandbox)
            }
            (OPEN_SHELL, "UndoDraftChunk") => {
                let r = decode::<UndoDraftChunkRequest>(operation)?;
                sandbox(r.workspace_scope, r.sandbox)
            }
            (OPEN_SHELL, "ClearDraftChunks") => {
                let r = decode::<ClearDraftChunksRequest>(operation)?;
                sandbox(r.workspace_scope, r.sandbox)
            }
            (OPEN_SHELL, "UpdateProvider") => {
                let r = decode::<UpdateProviderRequest>(operation)?;
                let name = r
                    .provider
                    .and_then(|provider| provider.metadata)
                    .map(|metadata| metadata.name)
                    .unwrap_or_default();
                provider(r.workspace_scope, name)
            }
            (OPEN_SHELL, "ConfigureProviderRefresh") => {
                let r = decode::<ConfigureProviderRefreshRequest>(operation)?;
                provider(r.workspace_scope, refresh_name(&r.provider).to_string())
            }
            (OPEN_SHELL, "RotateProviderCredential") => {
                let r = decode::<RotateProviderCredentialRequest>(operation)?;
                provider(r.workspace_scope, refresh_name(&r.provider).to_string())
            }
            (OPEN_SHELL, "DeleteProviderRefresh") => {
                let r = decode::<DeleteProviderRefreshRequest>(operation)?;
                provider(r.workspace_scope, refresh_name(&r.provider).to_string())
            }
            (OPEN_SHELL, "DeleteProvider") => {
                let r = decode::<DeleteProviderRequest>(operation)?;
                provider(r.workspace_scope, r.name)
            }
            (OPEN_SHELL, "DeleteSandboxTemplate") => {
                let r = decode::<DeleteSandboxTemplateRequest>(operation)?;
                Coverage::Targets(vec![Target::SandboxTemplate {
                    workspace: r.workspace_scope,
                    name: r.name,
                }])
            }
            // Creates write no existing object, and provider profiles have no
            // `ObjectMeta`.
            (
                OPEN_SHELL,
                "CreateSandbox"
                | "CreateSandboxTemplate"
                | "CreateProvider"
                | "ImportProviderProfiles"
                | "UpdateProviderProfiles"
                | "DeleteProviderProfile",
            ) => Coverage::Excluded,
            _ => Coverage::Unclassified,
        },
    )
}

/// Return the metadata of the existing objects that `operation` touches, or
/// `None` when the RPC writes no existing object.
///
/// Store failures return an error, which fails the request closed rather than
/// validating it without the state an interceptor may depend on.
pub async fn load_current_objects(
    state: &ServerState,
    principal: Option<&Principal>,
    selector: &RpcSelector,
    operation: &[u8],
) -> Result<Option<CurrentObjects>, Status> {
    let targets = match classify(selector, principal, operation)? {
        Coverage::Targets(targets) => targets,
        Coverage::Excluded | Coverage::Unclassified => return Ok(None),
    };
    // Without an authenticated caller, there is nothing the caller may read.
    let Some(principal) = principal else {
        return Ok(Some(CurrentObjects::new()));
    };
    let mut objects = CurrentObjects::new();
    for target in targets {
        let (kind, metadata) = match target {
            Target::Sandbox { workspace, name } => (
                SANDBOX,
                load_sandbox(state, principal, workspace.as_ref(), &name).await?,
            ),
            Target::CallerChild { workspace, name } => (
                SANDBOX,
                load_caller_child(state, principal, workspace.as_ref(), &name).await?,
            ),
            Target::SshSessionSandbox { token } => (
                SANDBOX,
                load_ssh_session_sandbox(state, principal, &token).await?,
            ),
            Target::Provider { workspace, name } => (
                PROVIDER,
                load_by_name::<Provider>(state, principal, workspace.as_ref(), &name, |object| {
                    object.metadata
                })
                .await?,
            ),
            Target::SandboxTemplate { workspace, name } => (
                SANDBOX_TEMPLATE,
                load_by_name::<SandboxWorkloadTemplate>(
                    state,
                    principal,
                    workspace.as_ref(),
                    &name,
                    |object| object.metadata,
                )
                .await?,
            ),
        };
        if let Some(metadata) = metadata {
            objects.insert(kind, interceptor_metadata(metadata));
        }
    }
    Ok(Some(objects))
}

/// Drop annotations under the gateway-owned prefix, which carry session and
/// runtime state.
fn interceptor_metadata(mut metadata: ObjectMeta) -> ObjectMeta {
    metadata
        .annotations
        .retain(|key, _| !key.starts_with(super::validation::RESERVED_ANNOTATION_PREFIX));
    metadata
}

/// Return the selected workspace when the caller may read objects in it.
async fn readable_workspace<'a>(
    state: &ServerState,
    principal: &Principal,
    workspace: Option<&'a WorkspaceSelector>,
) -> Result<Option<&'a str>, Status> {
    // Handlers reject a missing or all-workspaces selection.
    let Ok(workspace) = selected_workspace_name(workspace) else {
        return Ok(None);
    };
    let readable = has_workspace_access(
        &state.store,
        &state.admin_role,
        principal,
        workspace,
        MinWorkspaceRole::User,
    )
    .await?;
    Ok(readable.then_some(workspace))
}

async fn load_by_name<T>(
    state: &ServerState,
    principal: &Principal,
    workspace: Option<&WorkspaceSelector>,
    name: &str,
    metadata: impl FnOnce(T) -> Option<ObjectMeta>,
) -> Result<Option<ObjectMeta>, Status>
where
    T: Message + Default + ObjectType + SetResourceVersion,
{
    if name.is_empty() {
        return Ok(None);
    }
    let Some(workspace) = readable_workspace(state, principal, workspace).await? else {
        return Ok(None);
    };
    state
        .store
        .get_message_by_name::<T>(workspace, name)
        .await
        .map(|object| object.and_then(metadata))
        .map_err(load_error::<T>)
}

fn load_error<T: ObjectType>(error: impl std::fmt::Display) -> Status {
    Status::internal(format!(
        "load current {} for gateway interceptors failed: {error}",
        T::object_type()
    ))
}

/// Resolve a sandbox as `resolve_and_authorize_sandbox_name` does: a sandbox
/// principal reaches only its own sandbox.
async fn load_sandbox(
    state: &ServerState,
    principal: &Principal,
    workspace: Option<&WorkspaceSelector>,
    name: &str,
) -> Result<Option<ObjectMeta>, Status> {
    let metadata = load_by_name::<Sandbox>(state, principal, workspace, name, |sandbox| {
        sandbox.metadata
    })
    .await?;
    Ok(metadata.filter(|metadata| match principal {
        Principal::Sandbox(caller) => metadata.id == caller.sandbox_id,
        _ => true,
    }))
}

/// Resolve the child a sandbox caller deletes, as `DeleteSandbox` does.
async fn load_caller_child(
    state: &ServerState,
    principal: &Principal,
    workspace: Option<&WorkspaceSelector>,
    name: &str,
) -> Result<Option<ObjectMeta>, Status> {
    let Principal::Sandbox(caller) = principal else {
        return Ok(None);
    };
    // The handler rejects a sandbox caller's request that selects a workspace.
    if workspace.is_some() || name.is_empty() {
        return Ok(None);
    }
    match super::sandbox::resolve_caller_child(state, caller, name).await {
        Ok(child) => Ok(child.metadata),
        Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
        Err(status) => Err(status),
    }
}

/// Resolve the sandbox of an SSH session, after the workspace check that
/// `RevokeSshSession` applies to the session.
async fn load_ssh_session_sandbox(
    state: &ServerState,
    principal: &Principal,
    token: &str,
) -> Result<Option<ObjectMeta>, Status> {
    if token.is_empty() {
        return Ok(None);
    }
    let Some(session) = state
        .store
        .get_message::<SshSession>(token)
        .await
        .map_err(load_error::<SshSession>)?
    else {
        return Ok(None);
    };
    let workspace = session
        .metadata
        .as_ref()
        .map_or("", |metadata| metadata.workspace.as_str());
    if !has_workspace_access(
        &state.store,
        &state.admin_role,
        principal,
        workspace,
        MinWorkspaceRole::User,
    )
    .await?
    {
        return Ok(None);
    }
    let metadata = state
        .store
        .get_message::<Sandbox>(&session.sandbox_id)
        .await
        .map_err(load_error::<Sandbox>)?
        .and_then(|sandbox| sandbox.metadata);
    // Another workspace's sandbox is never described through this session.
    Ok(metadata.filter(|metadata| metadata.workspace == workspace))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use openshell_core::proto::{
        CreateSandboxRequest, SandboxParent, SandboxSpec, SandboxStatus,
        SandboxWorkloadTemplateSpec, WorkspaceMember, WorkspaceRole, workspace_selector,
    };
    use openshell_gateway_interceptors::routes::{
        INTERCEPTABLE_METHODS, INTERCEPTABLE_SANDBOX_UPDATE_METHODS,
    };

    use super::*;
    use crate::auth::identity::{Identity, IdentityProvider};
    use crate::auth::principal::UserPrincipal;
    use crate::auth::principal::test_support::sandbox as sandbox_principal;

    const WORKSPACE: &str = "agents";
    const ADMIN_ROLE: &str = "openshell-admin";
    const INTERNAL_ANNOTATION: &str = "internal.openshell.ai/runtime-generation";

    fn meta(id: &str, name: &str) -> ObjectMeta {
        ObjectMeta {
            id: id.into(),
            name: name.into(),
            workspace: WORKSPACE.into(),
            labels: HashMap::from([("example.com/owner".into(), "user-42".into())]),
            annotations: HashMap::from([
                ("example.com/note".into(), "kept".into()),
                (INTERNAL_ANNOTATION.into(), "7".into()),
            ]),
            ..ObjectMeta::default()
        }
    }

    fn user(subject: &str, roles: &[&str]) -> Principal {
        Principal::User(UserPrincipal {
            identity: Identity {
                subject: subject.into(),
                display_name: None,
                roles: roles.iter().map(|role| (*role).to_string()).collect(),
                scopes: vec![],
                provider: IdentityProvider::Oidc,
            },
        })
    }

    fn admin() -> Principal {
        user("platform-admin", &[ADMIN_ROLE])
    }

    fn selector(service: &str, method: &str) -> RpcSelector {
        RpcSelector {
            service: service.into(),
            method: method.into(),
        }
    }

    #[allow(clippy::unnecessary_wraps)] // Matches the request field type.
    fn scope() -> Option<WorkspaceSelector> {
        Some(workspace_selector(WORKSPACE.to_string()))
    }

    struct Fixture {
        state: Arc<ServerState>,
        sandbox: ObjectMeta,
        child: ObjectMeta,
        provider: ObjectMeta,
        template: ObjectMeta,
    }

    /// Stored metadata as interceptors receive it.
    async fn stored<T>(
        state: &ServerState,
        name: &str,
        metadata: fn(T) -> Option<ObjectMeta>,
    ) -> ObjectMeta
    where
        T: Message + Default + ObjectType + SetResourceVersion,
    {
        let metadata = state
            .store
            .get_message_by_name::<T>(WORKSPACE, name)
            .await
            .unwrap()
            .and_then(metadata)
            .unwrap();
        assert!(metadata.annotations.contains_key(INTERNAL_ANNOTATION));
        assert_ne!(metadata.resource_version, 0);
        interceptor_metadata(metadata)
    }

    async fn fixture() -> Fixture {
        let mut state = crate::grpc::test_support::test_server_state().await;
        Arc::get_mut(&mut state).unwrap().admin_role = ADMIN_ROLE.into();
        let store = &state.store;
        store
            .put_message(&Sandbox {
                metadata: Some(meta("sb-1", "dev-1")),
                spec: Some(SandboxSpec {
                    providers: vec!["llm".into()],
                    ..SandboxSpec::default()
                }),
                status: Some(SandboxStatus {
                    agent_pod: "status-only-value".into(),
                    ..SandboxStatus::default()
                }),
                host_key_fingerprint: "SHA256:fingerprint-value".into(),
                ..Sandbox::default()
            })
            .await
            .unwrap();
        store
            .put_message(&Sandbox {
                metadata: Some(meta("sb-child", "dev-1-child")),
                parent: Some(SandboxParent {
                    name: "dev-1".into(),
                    id: "sb-1".into(),
                }),
                ..Sandbox::default()
            })
            .await
            .unwrap();
        store
            .put_message(&Provider {
                metadata: Some(meta("pr-1", "llm")),
                r#type: "openai".into(),
                credentials: HashMap::from([("OPENAI_API_KEY".into(), "sk-secret".into())]),
                ..Provider::default()
            })
            .await
            .unwrap();
        store
            .put_message(&SandboxWorkloadTemplate {
                metadata: Some(meta("tp-1", "base")),
                spec: Some(SandboxWorkloadTemplateSpec::default()),
            })
            .await
            .unwrap();
        store
            .put_message(&SshSession {
                metadata: Some(ObjectMeta {
                    id: "session-token".into(),
                    name: "session".into(),
                    workspace: WORKSPACE.into(),
                    ..ObjectMeta::default()
                }),
                sandbox_id: "sb-1".into(),
                token: "session-token".into(),
                ..SshSession::default()
            })
            .await
            .unwrap();
        store
            .put_message(&WorkspaceMember {
                metadata: Some(ObjectMeta {
                    id: "member-1".into(),
                    name: "member".into(),
                    workspace: WORKSPACE.into(),
                    ..ObjectMeta::default()
                }),
                principal_subject: "member".into(),
                role: WorkspaceRole::User.into(),
            })
            .await
            .unwrap();
        Fixture {
            sandbox: stored::<Sandbox>(&state, "dev-1", |object| object.metadata).await,
            child: stored::<Sandbox>(&state, "dev-1-child", |object| object.metadata).await,
            provider: stored::<Provider>(&state, "llm", |object| object.metadata).await,
            template: stored::<SandboxWorkloadTemplate>(&state, "base", |object| object.metadata)
                .await,
            state,
        }
    }

    async fn load_as(
        fixture: &Fixture,
        principal: &Principal,
        service: &str,
        method: &str,
        operation: &[u8],
    ) -> Option<CurrentObjects> {
        load_current_objects(
            &fixture.state,
            Some(principal),
            &selector(service, method),
            operation,
        )
        .await
        .unwrap()
    }

    async fn load(
        fixture: &Fixture,
        method: &str,
        operation: &impl Message,
    ) -> Option<CurrentObjects> {
        load_as(
            fixture,
            &admin(),
            OPEN_SHELL,
            method,
            &operation.encode_to_vec(),
        )
        .await
    }

    #[test]
    fn every_interceptable_rpc_is_classified() {
        let routes = INTERCEPTABLE_METHODS
            .iter()
            .map(|method| (OPEN_SHELL, *method))
            .chain(
                INTERCEPTABLE_SANDBOX_UPDATE_METHODS
                    .iter()
                    .map(|method| (SANDBOX_UPDATES, *method)),
            );
        for (service, method) in routes {
            let coverage = classify(&selector(service, method), None, &[]).unwrap();
            assert_ne!(
                coverage,
                Coverage::Unclassified,
                "{service}/{method} must map its targets or be excluded in classify"
            );
        }
    }

    #[tokio::test]
    async fn attach_and_detach_receive_sandbox_and_provider_metadata() {
        let fixture = fixture().await;
        let expected = Some(CurrentObjects::from([
            (SANDBOX, fixture.sandbox.clone()),
            (PROVIDER, fixture.provider.clone()),
        ]));
        let attach = AttachSandboxProviderRequest {
            workspace_scope: scope(),
            sandbox: "dev-1".into(),
            provider: "llm".into(),
            ..Default::default()
        };
        assert_eq!(
            load(&fixture, "AttachSandboxProvider", &attach).await,
            expected
        );
        let detach = DetachSandboxProviderRequest {
            workspace_scope: scope(),
            sandbox: "dev-1".into(),
            provider: "llm".into(),
            ..Default::default()
        };
        assert_eq!(
            load(&fixture, "DetachSandboxProvider", &detach).await,
            expected
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn sandbox_writes_receive_sandbox_metadata() {
        let fixture = fixture().await;
        let expected = Some(CurrentObjects::from([(SANDBOX, fixture.sandbox.clone())]));
        let name = || "dev-1".to_string();
        let operations: Vec<(&str, &str, Vec<u8>)> = vec![
            (
                SANDBOX_UPDATES,
                "UpdateSandbox",
                UpdateSandboxRequest {
                    workspace_scope: scope(),
                    name: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "DeleteSandbox",
                DeleteSandboxRequest {
                    workspace_scope: scope(),
                    name: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "StopSandbox",
                StopSandboxRequest {
                    workspace_scope: scope(),
                    name: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "StartSandbox",
                StartSandboxRequest {
                    workspace_scope: scope(),
                    name: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "SuspendSandbox",
                SuspendSandboxRequest {
                    workspace_scope: scope(),
                    name: name(),
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "ResumeSandbox",
                ResumeSandboxRequest {
                    workspace_scope: scope(),
                    name: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "CreateSshSession",
                CreateSshSessionRequest {
                    workspace_scope: scope(),
                    sandbox: name(),
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "RevokeSshSession",
                RevokeSshSessionRequest {
                    token: "session-token".into(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "ExposeService",
                ExposeServiceRequest {
                    workspace_scope: scope(),
                    sandbox: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "DeleteService",
                DeleteServiceRequest {
                    workspace_scope: scope(),
                    sandbox: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "SubmitPolicyAnalysis",
                SubmitPolicyAnalysisRequest {
                    workspace_scope: scope(),
                    name: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "UpdateConfig",
                UpdateConfigRequest {
                    workspace_scope: scope(),
                    sandbox: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "ApproveDraftChunk",
                ApproveDraftChunkRequest {
                    workspace_scope: scope(),
                    sandbox: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "RejectDraftChunk",
                RejectDraftChunkRequest {
                    workspace_scope: scope(),
                    sandbox: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "ApproveAllDraftChunks",
                ApproveAllDraftChunksRequest {
                    workspace_scope: scope(),
                    sandbox: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "EditDraftChunk",
                EditDraftChunkRequest {
                    workspace_scope: scope(),
                    sandbox: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "UndoDraftChunk",
                UndoDraftChunkRequest {
                    workspace_scope: scope(),
                    sandbox: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                OPEN_SHELL,
                "ClearDraftChunks",
                ClearDraftChunksRequest {
                    workspace_scope: scope(),
                    sandbox: name(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
        ];
        for (service, method, operation) in operations {
            let loaded = load_as(&fixture, &admin(), service, method, &operation).await;
            assert_eq!(loaded, expected, "{service}/{method}");
        }
    }

    #[tokio::test]
    async fn provider_writes_receive_provider_metadata() {
        let fixture = fixture().await;
        let expected = Some(CurrentObjects::from([(PROVIDER, fixture.provider.clone())]));
        let operations: Vec<(&str, Vec<u8>)> = vec![
            (
                "UpdateProvider",
                UpdateProviderRequest {
                    workspace_scope: scope(),
                    provider: Some(Provider {
                        metadata: Some(ObjectMeta {
                            name: "llm".into(),
                            ..ObjectMeta::default()
                        }),
                        ..Provider::default()
                    }),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            (
                "DeleteProvider",
                DeleteProviderRequest {
                    workspace_scope: scope(),
                    name: "llm".into(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
        ];
        // Refresh and rotation handlers trim the provider name.
        let mut operations = operations;
        for provider in ["llm", "  llm\t"] {
            operations.extend([
                (
                    "ConfigureProviderRefresh",
                    ConfigureProviderRefreshRequest {
                        workspace_scope: scope(),
                        provider: provider.into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
                (
                    "RotateProviderCredential",
                    RotateProviderCredentialRequest {
                        workspace_scope: scope(),
                        provider: provider.into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
                (
                    "DeleteProviderRefresh",
                    DeleteProviderRefreshRequest {
                        workspace_scope: scope(),
                        provider: provider.into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
            ]);
        }
        for (method, operation) in operations {
            let loaded = load_as(&fixture, &admin(), OPEN_SHELL, method, &operation).await;
            assert_eq!(loaded, expected, "{method}");
        }
    }

    #[tokio::test]
    async fn untrimmed_names_resolve_only_where_handlers_trim() {
        let fixture = fixture().await;
        // These handlers look up the name as sent, so a padded name names no
        // object for them either.
        let stop = StopSandboxRequest {
            workspace_scope: scope(),
            name: " dev-1".into(),
            ..Default::default()
        };
        assert_eq!(
            load(&fixture, "StopSandbox", &stop).await,
            Some(CurrentObjects::new())
        );
        let delete = DeleteProviderRequest {
            workspace_scope: scope(),
            name: "llm ".into(),
            ..Default::default()
        };
        assert_eq!(
            load(&fixture, "DeleteProvider", &delete).await,
            Some(CurrentObjects::new())
        );
    }

    #[tokio::test]
    async fn template_delete_receives_template_metadata() {
        let fixture = fixture().await;
        let delete = DeleteSandboxTemplateRequest {
            workspace_scope: scope(),
            name: "base".into(),
            ..Default::default()
        };
        assert_eq!(
            load(&fixture, "DeleteSandboxTemplate", &delete).await,
            Some(CurrentObjects::from([(
                SANDBOX_TEMPLATE,
                fixture.template.clone()
            )]))
        );
    }

    #[tokio::test]
    async fn gateway_owned_annotations_are_removed() {
        let fixture = fixture().await;
        let stop = StopSandboxRequest {
            workspace_scope: scope(),
            name: "dev-1".into(),
            ..Default::default()
        };
        let objects = load(&fixture, "StopSandbox", &stop).await.unwrap();
        let annotations = &objects[SANDBOX].annotations;
        assert_eq!(annotations.get("example.com/note").unwrap(), "kept");
        assert!(!annotations.contains_key(INTERNAL_ANNOTATION));
    }

    #[tokio::test]
    async fn absent_objects_are_omitted() {
        let fixture = fixture().await;
        let missing_provider = AttachSandboxProviderRequest {
            workspace_scope: scope(),
            sandbox: "dev-1".into(),
            provider: "missing".into(),
            ..Default::default()
        };
        assert_eq!(
            load(&fixture, "AttachSandboxProvider", &missing_provider).await,
            Some(CurrentObjects::from([(SANDBOX, fixture.sandbox.clone())]))
        );
        for (workspace_scope, name) in [
            (scope(), "missing"),
            (Some(workspace_selector("other".to_string())), "dev-1"),
            (None, "dev-1"),
        ] {
            let stop = StopSandboxRequest {
                workspace_scope,
                name: name.into(),
                ..Default::default()
            };
            assert_eq!(
                load(&fixture, "StopSandbox", &stop).await,
                Some(CurrentObjects::new())
            );
        }
        let revoke = RevokeSshSessionRequest {
            token: "missing".into(),
            ..Default::default()
        };
        assert_eq!(
            load(&fixture, "RevokeSshSession", &revoke).await,
            Some(CurrentObjects::new())
        );
    }

    #[tokio::test]
    async fn excluded_rpcs_send_no_current_state() {
        let fixture = fixture().await;
        let create = CreateSandboxRequest {
            workspace_scope: scope(),
            name: "dev-1".into(),
            ..Default::default()
        };
        assert_eq!(load(&fixture, "CreateSandbox", &create).await, None);
        let global = UpdateConfigRequest {
            global: true,
            ..Default::default()
        };
        assert_eq!(load(&fixture, "UpdateConfig", &global).await, None);
    }

    #[tokio::test]
    async fn callers_without_workspace_access_receive_no_metadata() {
        let fixture = fixture().await;
        let attach = AttachSandboxProviderRequest {
            workspace_scope: scope(),
            sandbox: "dev-1".into(),
            provider: "llm".into(),
            ..Default::default()
        }
        .encode_to_vec();
        let revoke = RevokeSshSessionRequest {
            token: "session-token".into(),
            ..Default::default()
        }
        .encode_to_vec();
        let outsider = user("outsider", &[]);
        for (method, operation) in [
            ("AttachSandboxProvider", &attach),
            ("RevokeSshSession", &revoke),
        ] {
            assert_eq!(
                load_as(&fixture, &outsider, OPEN_SHELL, method, operation).await,
                Some(CurrentObjects::new()),
                "{method}"
            );
        }

        let member = user("member", &[]);
        assert_eq!(
            load_as(
                &fixture,
                &member,
                OPEN_SHELL,
                "AttachSandboxProvider",
                &attach
            )
            .await,
            Some(CurrentObjects::from([
                (SANDBOX, fixture.sandbox.clone()),
                (PROVIDER, fixture.provider.clone()),
            ]))
        );

        let unauthenticated = load_current_objects(
            &fixture.state,
            None,
            &selector(OPEN_SHELL, "AttachSandboxProvider"),
            &attach,
        )
        .await
        .unwrap();
        assert_eq!(unauthenticated, Some(CurrentObjects::new()));
    }

    #[tokio::test]
    async fn sandbox_principal_sees_only_its_own_sandbox() {
        let fixture = fixture().await;
        let operation = SubmitPolicyAnalysisRequest {
            workspace_scope: scope(),
            name: "dev-1".into(),
            ..Default::default()
        }
        .encode_to_vec();
        let own = load_as(
            &fixture,
            &sandbox_principal("sb-1"),
            OPEN_SHELL,
            "SubmitPolicyAnalysis",
            &operation,
        )
        .await;
        assert_eq!(
            own,
            Some(CurrentObjects::from([(SANDBOX, fixture.sandbox.clone())]))
        );
        let other = load_as(
            &fixture,
            &sandbox_principal("sb-2"),
            OPEN_SHELL,
            "SubmitPolicyAnalysis",
            &operation,
        )
        .await;
        assert_eq!(other, Some(CurrentObjects::new()));
    }

    #[tokio::test]
    async fn sandbox_principal_delete_receives_its_childs_metadata() {
        let fixture = fixture().await;
        let delete = |name: &str, workspace_scope| {
            DeleteSandboxRequest {
                name: name.into(),
                workspace_scope,
                ..Default::default()
            }
            .encode_to_vec()
        };
        let caller = sandbox_principal("sb-1");
        assert_eq!(
            load_as(
                &fixture,
                &caller,
                OPEN_SHELL,
                "DeleteSandbox",
                &delete("dev-1-child", None)
            )
            .await,
            Some(CurrentObjects::from([(SANDBOX, fixture.child.clone())]))
        );
        // The caller itself, a selected workspace, and another sandbox's
        // child resolve to nothing, as in the handler.
        for (principal, name, workspace_scope) in [
            (&caller, "dev-1", None),
            (&caller, "dev-1-child", scope()),
            (&sandbox_principal("sb-2"), "dev-1-child", None),
        ] {
            assert_eq!(
                load_as(
                    &fixture,
                    principal,
                    OPEN_SHELL,
                    "DeleteSandbox",
                    &delete(name, workspace_scope)
                )
                .await,
                Some(CurrentObjects::new()),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn store_failures_fail_closed() {
        let fixture = fixture().await;
        fixture.state.store.close().await;
        let stop = StopSandboxRequest {
            workspace_scope: scope(),
            name: "dev-1".into(),
            ..Default::default()
        };
        let error = load_current_objects(
            &fixture.state,
            Some(&admin()),
            &selector(OPEN_SHELL, "StopSandbox"),
            &stop.encode_to_vec(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Internal);
    }
}
