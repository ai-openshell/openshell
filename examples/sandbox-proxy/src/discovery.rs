// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use openshell_core::proto::{
    GetServiceRouteSnapshotRequest, WatchServiceRoutesRequest, WorkspaceSelector,
    all_workspaces_selector, workspace_selector,
};
use openshell_sdk::{AuthConfig, ClientConfig, ClientIdentity, OpenShellClient};
use tonic::{Code, Status};

use crate::cache;

#[derive(Parser)]
#[command(about = "Relay application TLS to endpoints returned by ServiceDiscovery")]
pub struct Args {
    #[arg(long)]
    gateway_endpoint: String,
    /// Repeat for a finite set of workspaces.
    #[arg(
        long,
        required_unless_present = "all_workspaces",
        conflicts_with = "all_workspaces"
    )]
    workspace: Vec<String>,
    #[arg(long)]
    all_workspaces: bool,
    #[arg(long, default_value = "127.0.0.1:8443")]
    pub listen_address: std::net::SocketAddr,
    #[arg(long)]
    gateway_ca: Option<PathBuf>,
    #[arg(long, requires = "client_key", conflicts_with = "token_file")]
    client_cert: Option<PathBuf>,
    #[arg(long, requires = "client_cert")]
    client_key: Option<PathBuf>,
    #[arg(long)]
    token_file: Option<PathBuf>,
}

impl Args {
    pub fn validate(&self) -> Result<(), &'static str> {
        let url = url::Url::parse(&self.gateway_endpoint).map_err(|_| "invalid gateway URL")?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("gateway endpoint must be an HTTPS origin");
        }
        Ok(())
    }

    fn selection(&self) -> (Option<WorkspaceSelector>, Vec<String>) {
        if self.all_workspaces {
            (Some(all_workspaces_selector()), vec![])
        } else if self.workspace.len() == 1 {
            (Some(workspace_selector(&self.workspace[0])), vec![])
        } else {
            (None, self.workspace.clone())
        }
    }

    // Re-read credentials on reconnect so mounted credentials can rotate.
    async fn client(&self) -> Result<OpenShellClient, Box<dyn std::error::Error + Send + Sync>> {
        let mut config = ClientConfig::new(&self.gateway_endpoint);
        if let Some(path) = &self.gateway_ca {
            config.ca_cert = Some(tokio::fs::read(path).await?);
        }
        if let (Some(cert), Some(key)) = (&self.client_cert, &self.client_key) {
            config.client_identity = Some(ClientIdentity::new(
                tokio::fs::read(cert).await?,
                tokio::fs::read(key).await?,
            ));
        }
        if let Some(path) = &self.token_file {
            let token = tokio::fs::read_to_string(path).await?;
            if token.trim().is_empty() {
                return Err("empty discovery token".into());
            }
            config.auth = Some(AuthConfig::oidc(token.trim()));
        }
        Ok(OpenShellClient::connect(config).await?)
    }
}

async fn consume(args: &Args, routes: &cache::RouteCache) -> Result<(), Status> {
    let client = args
        .client()
        .await
        .map_err(|_| Status::unavailable("discovery connection failed"))?;
    let mut grpc = client.raw_service_discovery();
    let (workspace_scope, workspaces) = args.selection();
    let initial = tokio::time::timeout(
        Duration::from_secs(10),
        grpc.get_service_route_snapshot(GetServiceRouteSnapshotRequest {
            workspace_scope: workspace_scope.clone(),
            workspaces: workspaces.clone(),
        }),
    )
    .await
    .map_err(|_| Status::deadline_exceeded("snapshot timeout"))??
    .into_inner();
    cache::replace_selected(
        routes,
        initial
            .snapshot
            .ok_or_else(|| Status::data_loss("missing snapshot"))?,
        &args.workspace,
        args.all_workspaces,
    )
    .map_err(Status::data_loss)?;

    let mut stream = grpc
        .watch_service_routes(WatchServiceRoutesRequest {
            workspace_scope,
            workspaces,
        })
        .await?
        .into_inner();
    // Watch messages contain complete views, not incremental changes. The first
    // watch view also covers any changes since the snapshot request.
    loop {
        let message = tokio::time::timeout(Duration::from_secs(70), stream.message())
            .await
            .map_err(|_| Status::deadline_exceeded("watch stalled"))??;
        let Some(message) = message else {
            return Ok(());
        };
        cache::replace_selected(
            routes,
            message
                .snapshot
                .ok_or_else(|| Status::data_loss("missing snapshot"))?,
            &args.workspace,
            args.all_workspaces,
        )
        .map_err(Status::data_loss)?;
    }
}

pub async fn run(args: Args, routes: cache::RouteCache) {
    loop {
        if let Err(error) = consume(&args, &routes).await {
            if matches!(
                error.code(),
                Code::PermissionDenied
                    | Code::Unauthenticated
                    | Code::InvalidArgument
                    | Code::FailedPrecondition
                    | Code::DataLoss
            ) {
                routes.send_replace(cache::Routes::new());
            }
            tracing::warn!(code = ?error.code(), "discovery reconnecting");
        }
        // Relist after the bounded watch ends. During transient failures cached
        // routes remain usable only until their advertised lease deadlines.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
