// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! CRI v1 client over the runtime's Unix socket.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tonic::Status;
use tonic::transport::{Channel, Endpoint};

use crate::cri;
use crate::cri::image_service_client::ImageServiceClient;
use crate::cri::runtime_service_client::RuntimeServiceClient;

/// Sockets tried in order when `socket_path` is unset.
pub const DEFAULT_SOCKETS: [&str; 2] =
    ["/run/containerd/containerd.sock", "/var/run/crio/crio.sock"];

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// The socket file for a configured path or `unix://` URL.
#[must_use]
pub fn socket_file(socket: &Path) -> PathBuf {
    socket
        .to_str()
        .and_then(|path| path.strip_prefix("unix://"))
        .map_or_else(|| socket.to_path_buf(), PathBuf::from)
}

/// The runtime behind a CRI socket, from the `Version` RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeInfo {
    pub socket: PathBuf,
    pub name: String,
    pub version: String,
    pub api_version: String,
}

/// A connected CRI runtime and image service.
#[derive(Clone)]
pub struct CriClient {
    runtime: RuntimeServiceClient<Channel>,
    image: ImageServiceClient<Channel>,
}

impl CriClient {
    /// Connect to `socket`.
    pub async fn connect(socket: &Path) -> Result<Self, String> {
        let path = socket_file(socket);
        let display = path.display().to_string();
        let channel = Endpoint::try_from("http://localhost")
            .map_err(|error| error.to_string())?
            .connect_timeout(CONNECT_TIMEOUT)
            .connect_with_connector(tower::service_fn(move |_| {
                let path = path.clone();
                async move {
                    tokio::net::UnixStream::connect(path)
                        .await
                        .map(TokioIo::new)
                }
            }))
            .await
            .map_err(|error| format!("connect to CRI socket {display}: {error}"))?;
        Ok(Self {
            runtime: RuntimeServiceClient::new(channel.clone())
                .max_decoding_message_size(MAX_MESSAGE_BYTES),
            image: ImageServiceClient::new(channel).max_decoding_message_size(MAX_MESSAGE_BYTES),
        })
    }

    pub async fn version(&self) -> Result<cri::VersionResponse, Status> {
        Box::pin(self.runtime.clone().version(cri::VersionRequest {
            version: "v1".to_string(),
        }))
        .await
        .map(tonic::Response::into_inner)
    }

    pub async fn status(&self, verbose: bool) -> Result<cri::StatusResponse, Status> {
        Box::pin(self.runtime.clone().status(cri::StatusRequest { verbose }))
            .await
            .map(tonic::Response::into_inner)
    }

    /// The image and its verbose information, or `None` when absent.
    pub async fn image_status(
        &self,
        image: &str,
    ) -> Result<Option<(cri::Image, HashMap<String, String>)>, Status> {
        let response = Box::pin(self.image.clone().image_status(cri::ImageStatusRequest {
            image: Some(image_spec(image)),
            verbose: true,
        }))
        .await?
        .into_inner();
        Ok(response.image.map(|image| (image, response.info)))
    }

    pub async fn pull_image(&self, image: &str) -> Result<String, Status> {
        Box::pin(self.image.clone().pull_image(cri::PullImageRequest {
            image: Some(image_spec(image)),
            auth: None,
            sandbox_config: None,
        }))
        .await
        .map(|response| response.into_inner().image_ref)
    }

    pub async fn run_pod_sandbox(
        &self,
        config: cri::PodSandboxConfig,
        runtime_handler: &str,
    ) -> Result<String, Status> {
        Box::pin(
            self.runtime
                .clone()
                .run_pod_sandbox(cri::RunPodSandboxRequest {
                    config: Some(config),
                    runtime_handler: runtime_handler.to_string(),
                }),
        )
        .await
        .map(|response| response.into_inner().pod_sandbox_id)
    }

    /// Stop a pod sandbox. A missing pod is already stopped.
    pub async fn stop_pod_sandbox(&self, id: &str) -> Result<(), Status> {
        match Box::pin(
            self.runtime
                .clone()
                .stop_pod_sandbox(cri::StopPodSandboxRequest {
                    pod_sandbox_id: id.to_string(),
                }),
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(status) if is_not_found(&status) => Ok(()),
            Err(status) => Err(status),
        }
    }

    /// Remove a pod sandbox and its containers. A missing pod is removed.
    pub async fn remove_pod_sandbox(&self, id: &str) -> Result<(), Status> {
        match Box::pin(
            self.runtime
                .clone()
                .remove_pod_sandbox(cri::RemovePodSandboxRequest {
                    pod_sandbox_id: id.to_string(),
                }),
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(status) if is_not_found(&status) => Ok(()),
            Err(status) => Err(status),
        }
    }

    /// The pod status and its verbose information, or `None` when absent.
    pub async fn pod_sandbox_status(
        &self,
        id: &str,
    ) -> Result<Option<cri::PodSandboxStatusResponse>, Status> {
        match Box::pin(
            self.runtime
                .clone()
                .pod_sandbox_status(cri::PodSandboxStatusRequest {
                    pod_sandbox_id: id.to_string(),
                    verbose: true,
                }),
        )
        .await
        {
            Ok(response) => Ok(Some(response.into_inner())),
            Err(status) if is_not_found(&status) => Ok(None),
            Err(status) => Err(status),
        }
    }

    pub async fn list_pod_sandboxes(
        &self,
        labels: HashMap<String, String>,
    ) -> Result<Vec<cri::PodSandbox>, Status> {
        Box::pin(
            self.runtime
                .clone()
                .list_pod_sandbox(cri::ListPodSandboxRequest {
                    filter: Some(cri::PodSandboxFilter {
                        label_selector: labels,
                        ..Default::default()
                    }),
                }),
        )
        .await
        .map(|response| response.into_inner().items)
    }

    pub async fn create_container(
        &self,
        pod_sandbox_id: &str,
        config: cri::ContainerConfig,
        sandbox_config: cri::PodSandboxConfig,
    ) -> Result<String, Status> {
        Box::pin(
            self.runtime
                .clone()
                .create_container(cri::CreateContainerRequest {
                    pod_sandbox_id: pod_sandbox_id.to_string(),
                    config: Some(config),
                    sandbox_config: Some(sandbox_config),
                }),
        )
        .await
        .map(|response| response.into_inner().container_id)
    }

    pub async fn start_container(&self, id: &str) -> Result<(), Status> {
        Box::pin(
            self.runtime
                .clone()
                .start_container(cri::StartContainerRequest {
                    container_id: id.to_string(),
                }),
        )
        .await
        .map(|_| ())
    }

    /// Stop a container, killing it after `timeout_secs`. A missing container
    /// is already stopped.
    pub async fn stop_container(&self, id: &str, timeout_secs: i64) -> Result<(), Status> {
        match Box::pin(
            self.runtime
                .clone()
                .stop_container(cri::StopContainerRequest {
                    container_id: id.to_string(),
                    timeout: timeout_secs,
                }),
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(status) if is_not_found(&status) => Ok(()),
            Err(status) => Err(status),
        }
    }

    /// Remove a container. A missing container is removed.
    pub async fn remove_container(&self, id: &str) -> Result<(), Status> {
        match Box::pin(
            self.runtime
                .clone()
                .remove_container(cri::RemoveContainerRequest {
                    container_id: id.to_string(),
                }),
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(status) if is_not_found(&status) => Ok(()),
            Err(status) => Err(status),
        }
    }

    /// The container status, or `None` when absent.
    pub async fn container_status(&self, id: &str) -> Result<Option<cri::ContainerStatus>, Status> {
        match Box::pin(
            self.runtime
                .clone()
                .container_status(cri::ContainerStatusRequest {
                    container_id: id.to_string(),
                    verbose: false,
                }),
        )
        .await
        {
            Ok(response) => Ok(response.into_inner().status),
            Err(status) if is_not_found(&status) => Ok(None),
            Err(status) => Err(status),
        }
    }

    pub async fn list_containers(
        &self,
        labels: HashMap<String, String>,
    ) -> Result<Vec<cri::Container>, Status> {
        Box::pin(
            self.runtime
                .clone()
                .list_containers(cri::ListContainersRequest {
                    filter: Some(cri::ContainerFilter {
                        label_selector: labels,
                        ..Default::default()
                    }),
                }),
        )
        .await
        .map(|response| response.into_inner().containers)
    }

    pub async fn container_events(
        &self,
    ) -> Result<tonic::Streaming<cri::ContainerEventResponse>, Status> {
        Box::pin(
            self.runtime
                .clone()
                .get_container_events(cri::GetEventsRequest {}),
        )
        .await
        .map(tonic::Response::into_inner)
    }
}

fn image_spec(image: &str) -> cri::ImageSpec {
    cri::ImageSpec {
        image: image.to_string(),
        ..Default::default()
    }
}

/// Runtimes differ in the code they use for a missing object.
#[must_use]
pub fn is_not_found(status: &Status) -> bool {
    if status.code() == tonic::Code::NotFound {
        return true;
    }
    let message = status.message().to_ascii_lowercase();
    matches!(status.code(), tonic::Code::Unknown | tonic::Code::Internal)
        && (message.contains("not found")
            || message.contains("does not exist")
            || message.contains("could not find"))
}

/// Map a CRI error to the driver's status for `operation`.
#[must_use]
pub fn status_from_cri(operation: &str, status: &Status) -> Status {
    let message = format!("{operation} failed: {}", status.message());
    match status.code() {
        _ if is_not_found(status) => Status::not_found(message),
        tonic::Code::AlreadyExists => Status::already_exists(message),
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded => Status::unavailable(message),
        tonic::Code::InvalidArgument | tonic::Code::FailedPrecondition => {
            Status::failed_precondition(message)
        }
        _ => Status::internal(message),
    }
}

/// Connect to the configured socket, or to the first default socket that
/// answers `Version`, and check that the runtime is ready.
pub async fn connect_and_check(socket: Option<&Path>) -> Result<(CriClient, RuntimeInfo), String> {
    let candidates: Vec<PathBuf> = socket.map_or_else(
        || DEFAULT_SOCKETS.iter().map(PathBuf::from).collect(),
        |socket| vec![socket_file(socket)],
    );
    let mut errors = Vec::new();
    for candidate in candidates {
        match probe(&candidate).await {
            Ok(found) => return Ok(found),
            Err(error) if socket.is_some() => return Err(error),
            Err(error) => errors.push(error),
        }
    }
    Err(format!(
        "no CRI runtime answered at {}; configure socket_path ({})",
        DEFAULT_SOCKETS.join(" or "),
        errors.join("; ")
    ))
}

async fn probe(socket: &Path) -> Result<(CriClient, RuntimeInfo), String> {
    let client = CriClient::connect(socket).await?;
    let version = client.version().await.map_err(|status| {
        format!(
            "CRI Version RPC failed at {}: {}",
            socket.display(),
            status.message()
        )
    })?;
    if version.runtime_api_version != "v1" {
        return Err(format!(
            "CRI runtime {} at {} serves API {}, not v1",
            version.runtime_name,
            socket.display(),
            version.runtime_api_version
        ));
    }
    let status = client.status(false).await.map_err(|status| {
        format!(
            "CRI Status RPC failed at {}: {}",
            socket.display(),
            status.message()
        )
    })?;
    check_runtime_conditions(&version.runtime_name, &status)?;
    Ok((
        client,
        RuntimeInfo {
            socket: socket.to_path_buf(),
            name: version.runtime_name,
            version: version.runtime_version,
            api_version: version.runtime_api_version,
        },
    ))
}

/// Fail unless the runtime reports both `RuntimeReady` and `NetworkReady`.
pub fn check_runtime_conditions(runtime: &str, status: &cri::StatusResponse) -> Result<(), String> {
    let conditions = status
        .status
        .as_ref()
        .map(|status| status.conditions.as_slice())
        .unwrap_or_default();
    for (kind, hint) in [
        ("RuntimeReady", "check the runtime's logs"),
        (
            "NetworkReady",
            "install the isolated CNI network in the runtime's CNI configuration directory",
        ),
    ] {
        match conditions.iter().find(|condition| condition.r#type == kind) {
            Some(condition) if condition.status => {}
            Some(condition) => {
                return Err(format!(
                    "CRI runtime {runtime} is not ready: {kind}=false ({}: {}); {hint}",
                    condition.reason, condition.message
                ));
            }
            None => {
                return Err(format!(
                    "CRI runtime {runtime} does not report {kind}; {hint}"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn condition(kind: &str, status: bool) -> cri::RuntimeCondition {
        cri::RuntimeCondition {
            r#type: kind.to_string(),
            status,
            reason: "Reason".to_string(),
            message: "message".to_string(),
        }
    }

    fn status(conditions: Vec<cri::RuntimeCondition>) -> cri::StatusResponse {
        cri::StatusResponse {
            status: Some(cri::RuntimeStatus { conditions }),
            ..Default::default()
        }
    }

    #[test]
    fn unix_urls_and_paths_name_the_same_socket() {
        assert_eq!(
            socket_file(Path::new("unix:///run/crio/crio.sock")),
            PathBuf::from("/run/crio/crio.sock")
        );
        assert_eq!(
            socket_file(Path::new("/run/crio/crio.sock")),
            PathBuf::from("/run/crio/crio.sock")
        );
    }

    #[test]
    fn runtime_and_network_readiness_are_both_required() {
        check_runtime_conditions(
            "containerd",
            &status(vec![
                condition("RuntimeReady", true),
                condition("NetworkReady", true),
            ]),
        )
        .unwrap();
        let error = check_runtime_conditions(
            "cri-o",
            &status(vec![
                condition("RuntimeReady", true),
                condition("NetworkReady", false),
            ]),
        )
        .unwrap_err();
        assert!(error.contains("NetworkReady=false"), "{error}");
        assert!(error.contains("CNI"), "{error}");
        let error =
            check_runtime_conditions("cri-o", &status(vec![condition("RuntimeReady", true)]))
                .unwrap_err();
        assert!(error.contains("does not report NetworkReady"), "{error}");
    }

    #[test]
    fn missing_objects_map_to_not_found_for_either_runtime() {
        assert!(is_not_found(&Status::not_found("x")));
        assert!(is_not_found(&Status::unknown(
            "could not find container \"abc\""
        )));
        assert!(!is_not_found(&Status::internal("disk full")));
        assert_eq!(
            status_from_cri("stop", &Status::unknown("container abc not found")).code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            status_from_cri("pull", &Status::unavailable("down")).code(),
            tonic::Code::Unavailable
        );
        assert_eq!(
            status_from_cri("create", &Status::internal("boom")).code(),
            tonic::Code::Internal
        );
        assert_eq!(
            status_from_cri("create", &Status::already_exists("dup")).code(),
            tonic::Code::AlreadyExists
        );
    }

    #[tokio::test]
    async fn an_unreachable_socket_is_reported() {
        let error = connect_and_check(Some(Path::new("/nonexistent/cri.sock")))
            .await
            .err()
            .unwrap();
        assert!(error.contains("/nonexistent/cri.sock"), "{error}");
    }
}
