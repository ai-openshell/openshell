// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! An in-memory CRI runtime served from the generated tonic stubs.
//!
//! Starting a supervisor container binds its readiness socket under the
//! host directory mounted at `/run`, as the real supervisor does.
//!
//! Pod and container calls are recorded in `calls` as `"<call> <role>"`,
//! with a `" done"` suffix when a delayed call completes. `fail_calls`
//! fails a recorded call by that name.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tonic::{Request, Response, Status};

use crate::cri;
use crate::cri::image_service_server::{ImageService, ImageServiceServer};
use crate::cri::runtime_service_server::{RuntimeService, RuntimeServiceServer};

#[derive(Clone)]
pub struct FakePod {
    pub id: String,
    pub config: cri::PodSandboxConfig,
    pub handler: String,
    pub ready: bool,
    pub created_at: i64,
}

#[derive(Clone)]
pub struct FakeContainer {
    pub id: String,
    pub pod_id: String,
    pub config: cri::ContainerConfig,
    pub state: cri::ContainerState,
    pub exit_code: i32,
    pub created_at: i64,
}

#[derive(Default)]
pub struct FakeState {
    pub images: HashMap<String, (cri::Image, String)>,
    pub pullable: HashMap<String, (cri::Image, String)>,
    pub pods: HashMap<String, FakePod>,
    pub containers: HashMap<String, FakeContainer>,
    pub pulls: Vec<String>,
    pub network_ready: bool,
    pub fail_create_container: bool,
    pub calls: Vec<String>,
    pub fail_calls: HashSet<String>,
    /// Delay for `RunPodSandbox` and `StartContainer`.
    pub call_delay: Duration,
    /// Do not bind the supervisor readiness socket on start.
    pub hold_ready: bool,
    next: i64,
    listeners: HashMap<String, std::os::unix::net::UnixListener>,
}

impl FakeState {
    fn next_id(&mut self, prefix: &str) -> (String, i64) {
        self.next += 1;
        (format!("{prefix}{:04}", self.next), self.next)
    }

    /// Record a call and fail it when injected.
    fn record(&mut self, call: &str, labels: &HashMap<String, String>) -> Result<String, Status> {
        let name = format!(
            "{call} {}",
            labels.get(ROLE_LABEL).map_or("", String::as_str)
        );
        self.calls.push(name.clone());
        if self.fail_calls.contains(&name) {
            return Err(Status::internal(format!("injected {name} failure")));
        }
        Ok(name)
    }
}

const ROLE_LABEL: &str = "openshell.ai/isolation-role";

/// A shared handle on the fake runtime's state.
#[derive(Clone)]
pub struct FakeCri {
    pub state: Arc<Mutex<FakeState>>,
}

impl FakeCri {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(FakeState {
                network_ready: true,
                ..FakeState::default()
            })),
        }
    }

    fn image(id: &str, user: &str, working_dir: &str) -> (cri::Image, String) {
        (
            cri::Image {
                id: id.to_string(),
                ..Default::default()
            },
            serde_json::json!({
                "imageSpec": {"config": {"User": user, "WorkingDir": working_dir}}
            })
            .to_string(),
        )
    }

    /// An image already present in the runtime.
    pub fn with_image(self, reference: &str, id: &str, user: &str) -> Self {
        {
            let mut state = self.state.lock().unwrap();
            let image = Self::image(id, user, "");
            state.images.insert(reference.to_string(), image.clone());
            state.images.insert(id.to_string(), image);
        }
        self
    }

    /// An image the runtime can pull.
    pub fn with_pullable(self, reference: &str, id: &str, user: &str) -> Self {
        self.state
            .lock()
            .unwrap()
            .pullable
            .insert(reference.to_string(), Self::image(id, user, ""));
        self
    }

    pub fn pods(&self) -> Vec<FakePod> {
        self.state.lock().unwrap().pods.values().cloned().collect()
    }

    pub fn containers(&self) -> Vec<FakeContainer> {
        self.state
            .lock()
            .unwrap()
            .containers
            .values()
            .cloned()
            .collect()
    }

    pub fn calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }

    /// Serve on a Unix socket in `dir` from the current Tokio runtime.
    pub fn serve(&self, dir: &Path) -> PathBuf {
        let path = dir.join("cri.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
        let runtime = RuntimeServiceServer::new(self.clone());
        let image = ImageServiceServer::new(self.clone());
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(runtime)
                .add_service(image)
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });
        path
    }
}

fn matches(labels: &HashMap<String, String>, selector: &HashMap<String, String>) -> bool {
    selector
        .iter()
        .all(|(key, value)| labels.get(key) == Some(value))
}

fn health_socket(config: &cri::ContainerConfig) -> Option<PathBuf> {
    config
        .mounts
        .iter()
        .find(|mount| mount.container_path == "/run")
        .map(|mount| PathBuf::from(&mount.host_path).join("openshell/health.sock"))
}

fn ready_conditions(network_ready: bool) -> cri::RuntimeStatus {
    cri::RuntimeStatus {
        conditions: vec![
            cri::RuntimeCondition {
                r#type: "RuntimeReady".to_string(),
                status: true,
                ..Default::default()
            },
            cri::RuntimeCondition {
                r#type: "NetworkReady".to_string(),
                status: network_ready,
                reason: "NoCNIConfig".to_string(),
                message: "no network config found".to_string(),
            },
        ],
    }
}

#[tonic::async_trait]
impl RuntimeService for FakeCri {
    async fn version(
        &self,
        _request: Request<cri::VersionRequest>,
    ) -> Result<Response<cri::VersionResponse>, Status> {
        Ok(Response::new(cri::VersionResponse {
            version: "0.1.0".to_string(),
            runtime_name: "fake".to_string(),
            runtime_version: "1.0.0".to_string(),
            runtime_api_version: "v1".to_string(),
        }))
    }

    async fn status(
        &self,
        _request: Request<cri::StatusRequest>,
    ) -> Result<Response<cri::StatusResponse>, Status> {
        let network_ready = self.state.lock().unwrap().network_ready;
        Ok(Response::new(cri::StatusResponse {
            status: Some(ready_conditions(network_ready)),
            ..Default::default()
        }))
    }

    async fn run_pod_sandbox(
        &self,
        request: Request<cri::RunPodSandboxRequest>,
    ) -> Result<Response<cri::RunPodSandboxResponse>, Status> {
        let request = request.into_inner();
        let config = request.config.unwrap_or_default();
        let (call, delay) = {
            let mut state = self.state.lock().unwrap();
            (
                state.record("RunPodSandbox", &config.labels)?,
                state.call_delay,
            )
        };
        tokio::time::sleep(delay).await;
        let mut state = self.state.lock().unwrap();
        state.calls.push(format!("{call} done"));
        let (id, created_at) = state.next_id("pod");
        state.pods.insert(
            id.clone(),
            FakePod {
                id: id.clone(),
                config,
                handler: request.runtime_handler,
                ready: true,
                created_at,
            },
        );
        Ok(Response::new(cri::RunPodSandboxResponse {
            pod_sandbox_id: id,
        }))
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<cri::StopPodSandboxRequest>,
    ) -> Result<Response<cri::StopPodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        let mut state = self.state.lock().unwrap();
        let Some(pod) = state.pods.get_mut(&id) else {
            return Err(Status::not_found("pod not found"));
        };
        pod.ready = false;
        let stopped: Vec<String> = state
            .containers
            .values_mut()
            .filter(|container| container.pod_id == id)
            .map(|container| {
                if container.state == cri::ContainerState::ContainerRunning {
                    container.state = cri::ContainerState::ContainerExited;
                    container.exit_code = 137;
                }
                container.id.clone()
            })
            .collect();
        for container in stopped {
            state.listeners.remove(&container);
        }
        Ok(Response::new(cri::StopPodSandboxResponse {}))
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<cri::RemovePodSandboxRequest>,
    ) -> Result<Response<cri::RemovePodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        let mut state = self.state.lock().unwrap();
        state.pods.remove(&id);
        state
            .containers
            .retain(|_, container| container.pod_id != id);
        Ok(Response::new(cri::RemovePodSandboxResponse {}))
    }

    async fn pod_sandbox_status(
        &self,
        request: Request<cri::PodSandboxStatusRequest>,
    ) -> Result<Response<cri::PodSandboxStatusResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        let mut state = self.state.lock().unwrap();
        let labels = state
            .pods
            .get(&id)
            .ok_or_else(|| Status::not_found("pod not found"))?
            .config
            .labels
            .clone();
        state.record("PodSandboxStatus", &labels)?;
        let pod = &state.pods[&id];
        let options = pod
            .config
            .linux
            .as_ref()
            .and_then(|linux| linux.security_context.as_ref())
            .and_then(|security| security.namespace_options.clone());
        let host_network = options.as_ref().map(|options| options.network)
            == Some(cri::NamespaceMode::Node as i32);
        let mut namespaces = vec![serde_json::json!({"type": "pid"})];
        if !host_network {
            namespaces
                .push(serde_json::json!({"type": "network", "path": format!("/fake/netns/{id}")}));
        }
        Ok(Response::new(cri::PodSandboxStatusResponse {
            status: Some(cri::PodSandboxStatus {
                id: id.clone(),
                metadata: pod.config.metadata.clone(),
                state: if pod.ready {
                    cri::PodSandboxState::SandboxReady as i32
                } else {
                    cri::PodSandboxState::SandboxNotready as i32
                },
                linux: Some(cri::LinuxPodSandboxStatus {
                    namespaces: Some(cri::Namespace { options }),
                }),
                labels: pod.config.labels.clone(),
                ..Default::default()
            }),
            info: HashMap::from([(
                "info".to_string(),
                serde_json::json!({"runtimeSpec": {"linux": {"namespaces": namespaces}}})
                    .to_string(),
            )]),
            ..Default::default()
        }))
    }

    async fn list_pod_sandbox(
        &self,
        request: Request<cri::ListPodSandboxRequest>,
    ) -> Result<Response<cri::ListPodSandboxResponse>, Status> {
        let selector = request
            .into_inner()
            .filter
            .map(|filter| filter.label_selector)
            .unwrap_or_default();
        let state = self.state.lock().unwrap();
        let items = state
            .pods
            .values()
            .filter(|pod| matches(&pod.config.labels, &selector))
            .map(|pod| cri::PodSandbox {
                id: pod.id.clone(),
                metadata: pod.config.metadata.clone(),
                state: if pod.ready {
                    cri::PodSandboxState::SandboxReady as i32
                } else {
                    cri::PodSandboxState::SandboxNotready as i32
                },
                created_at: pod.created_at,
                labels: pod.config.labels.clone(),
                runtime_handler: pod.handler.clone(),
                ..Default::default()
            })
            .collect();
        Ok(Response::new(cri::ListPodSandboxResponse { items }))
    }

    async fn create_container(
        &self,
        request: Request<cri::CreateContainerRequest>,
    ) -> Result<Response<cri::CreateContainerResponse>, Status> {
        let request = request.into_inner();
        let mut state = self.state.lock().unwrap();
        if state.fail_create_container {
            return Err(Status::internal("injected create failure"));
        }
        if !state.pods.contains_key(&request.pod_sandbox_id) {
            return Err(Status::not_found("pod not found"));
        }
        let config = request.config.unwrap_or_default();
        state.record("CreateContainer", &config.labels)?;
        if let Some(image) = config.image.as_ref()
            && !state.images.contains_key(&image.image)
        {
            return Err(Status::not_found(format!(
                "image {} not found",
                image.image
            )));
        }
        let (id, created_at) = state.next_id("ctr");
        state.containers.insert(
            id.clone(),
            FakeContainer {
                id: id.clone(),
                pod_id: request.pod_sandbox_id,
                config,
                state: cri::ContainerState::ContainerCreated,
                exit_code: 0,
                created_at,
            },
        );
        Ok(Response::new(cri::CreateContainerResponse {
            container_id: id,
        }))
    }

    async fn start_container(
        &self,
        request: Request<cri::StartContainerRequest>,
    ) -> Result<Response<cri::StartContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        let (call, delay) = {
            let mut state = self.state.lock().unwrap();
            let labels = state
                .containers
                .get(&id)
                .ok_or_else(|| Status::not_found("container not found"))?
                .config
                .labels
                .clone();
            (state.record("StartContainer", &labels)?, state.call_delay)
        };
        tokio::time::sleep(delay).await;
        let mut state = self.state.lock().unwrap();
        state.calls.push(format!("{call} done"));
        let hold_ready = state.hold_ready;
        let container = state
            .containers
            .get_mut(&id)
            .ok_or_else(|| Status::not_found("container not found"))?;
        if container.state != cri::ContainerState::ContainerCreated {
            return Err(Status::failed_precondition(
                "container is not in created state",
            ));
        }
        container.state = cri::ContainerState::ContainerRunning;
        let socket = health_socket(&container.config).filter(|_| !hold_ready);
        if let Some(socket) = socket {
            use std::os::fd::AsRawFd as _;
            std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
            let _ = std::fs::remove_file(&socket);
            // Bind through the directory descriptor; test paths can be long.
            let directory = std::fs::File::open(socket.parent().unwrap()).unwrap();
            let short = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
                .join(socket.file_name().unwrap());
            let listener = std::os::unix::net::UnixListener::bind(short).unwrap();
            state.listeners.insert(id, listener);
        }
        Ok(Response::new(cri::StartContainerResponse {}))
    }

    async fn stop_container(
        &self,
        request: Request<cri::StopContainerRequest>,
    ) -> Result<Response<cri::StopContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        let mut state = self.state.lock().unwrap();
        let container = state
            .containers
            .get_mut(&id)
            .ok_or_else(|| Status::not_found("container not found"))?;
        if container.state == cri::ContainerState::ContainerRunning {
            container.state = cri::ContainerState::ContainerExited;
            container.exit_code = 143;
        }
        state.listeners.remove(&id);
        Ok(Response::new(cri::StopContainerResponse {}))
    }

    async fn remove_container(
        &self,
        request: Request<cri::RemoveContainerRequest>,
    ) -> Result<Response<cri::RemoveContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        let mut state = self.state.lock().unwrap();
        state.containers.remove(&id);
        state.listeners.remove(&id);
        Ok(Response::new(cri::RemoveContainerResponse {}))
    }

    async fn container_status(
        &self,
        request: Request<cri::ContainerStatusRequest>,
    ) -> Result<Response<cri::ContainerStatusResponse>, Status> {
        let id = request.into_inner().container_id;
        let state = self.state.lock().unwrap();
        let container = state
            .containers
            .get(&id)
            .ok_or_else(|| Status::not_found("container not found"))?;
        Ok(Response::new(cri::ContainerStatusResponse {
            status: Some(cri::ContainerStatus {
                id: id.clone(),
                metadata: container.config.metadata.clone(),
                state: container.state as i32,
                exit_code: container.exit_code,
                labels: container.config.labels.clone(),
                mounts: container.config.mounts.clone(),
                ..Default::default()
            }),
            info: HashMap::new(),
        }))
    }

    async fn list_containers(
        &self,
        request: Request<cri::ListContainersRequest>,
    ) -> Result<Response<cri::ListContainersResponse>, Status> {
        let selector = request
            .into_inner()
            .filter
            .map(|filter| filter.label_selector)
            .unwrap_or_default();
        let state = self.state.lock().unwrap();
        let containers = state
            .containers
            .values()
            .filter(|container| matches(&container.config.labels, &selector))
            .map(|container| cri::Container {
                id: container.id.clone(),
                pod_sandbox_id: container.pod_id.clone(),
                metadata: container.config.metadata.clone(),
                image: container.config.image.clone(),
                state: container.state as i32,
                created_at: container.created_at,
                labels: container.config.labels.clone(),
                ..Default::default()
            })
            .collect();
        Ok(Response::new(cri::ListContainersResponse { containers }))
    }
}

#[tonic::async_trait]
impl ImageService for FakeCri {
    async fn image_status(
        &self,
        request: Request<cri::ImageStatusRequest>,
    ) -> Result<Response<cri::ImageStatusResponse>, Status> {
        let reference = request
            .into_inner()
            .image
            .map(|image| image.image)
            .unwrap_or_default();
        let state = self.state.lock().unwrap();
        Ok(Response::new(state.images.get(&reference).map_or_else(
            cri::ImageStatusResponse::default,
            |(image, info)| cri::ImageStatusResponse {
                image: Some(image.clone()),
                info: HashMap::from([("info".to_string(), info.clone())]),
            },
        )))
    }

    async fn pull_image(
        &self,
        request: Request<cri::PullImageRequest>,
    ) -> Result<Response<cri::PullImageResponse>, Status> {
        let reference = request
            .into_inner()
            .image
            .map(|image| image.image)
            .unwrap_or_default();
        let mut state = self.state.lock().unwrap();
        state.pulls.push(reference.clone());
        let image = state
            .pullable
            .get(&reference)
            .or_else(|| state.images.get(&reference))
            .cloned()
            .ok_or_else(|| Status::not_found(format!("pull access denied for {reference}")))?;
        let id = image.0.id.clone();
        state.images.insert(reference, image.clone());
        state.images.insert(id.clone(), image);
        Ok(Response::new(cri::PullImageResponse { image_ref: id }))
    }
}
