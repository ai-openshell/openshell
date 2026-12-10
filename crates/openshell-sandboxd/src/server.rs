// SPDX-License-Identifier: Apache-2.0

//! Authenticated node control API.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures::Stream;
use openshell_sandboxd_proto as proto;
use openshell_sandboxd_proto::node_service_server::NodeService;
use prost::Message as _;
use tonic::{Request, Response, Status};

use crate::node::NodeManager;

const WATCH_HEARTBEAT: Duration = Duration::from_secs(5);

pub struct Service {
    manager: Arc<NodeManager>,
}

impl Service {
    #[must_use]
    pub fn new(manager: Arc<NodeManager>) -> Self {
        Self { manager }
    }
}

type StatusStream = Pin<Box<dyn Stream<Item = Result<proto::NodeStatus, Status>> + Send>>;

#[tonic::async_trait]
impl NodeService for Service {
    async fn get_node(
        &self,
        _: Request<proto::GetNodeRequest>,
    ) -> Result<Response<proto::NodeStatus>, Status> {
        Ok(Response::new(self.manager.status().await))
    }

    type WatchNodeStream = StatusStream;

    async fn watch_node(
        &self,
        _: Request<proto::WatchNodeRequest>,
    ) -> Result<Response<Self::WatchNodeStream>, Status> {
        let mut updates = self.manager.subscribe();
        let stream = async_stream(move |sender| async move {
            let current = updates.borrow_and_update().clone();
            trace_snapshot(&current);
            if sender.send(Ok(current)).await.is_err() {
                return;
            }
            loop {
                tokio::select! {
                    changed = updates.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                    () = tokio::time::sleep(WATCH_HEARTBEAT) => {}
                }
                let current = updates.borrow_and_update().clone();
                trace_snapshot(&current);
                if sender.send(Ok(current)).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(stream)))
    }

    async fn reserve(
        &self,
        request: Request<proto::ReserveRequest>,
    ) -> Result<Response<proto::ReserveResponse>, Status> {
        let reservation = self.manager.reserve(request.into_inner()).await?;
        Ok(Response::new(proto::ReserveResponse {
            reservation: Some(reservation),
        }))
    }

    async fn release(
        &self,
        request: Request<proto::ReleaseRequest>,
    ) -> Result<Response<proto::ReleaseResponse>, Status> {
        self.manager
            .release(&request.into_inner().reservation_id)
            .await?;
        Ok(Response::new(proto::ReleaseResponse {}))
    }

    async fn prepare_image(
        &self,
        request: Request<proto::PrepareImageRequest>,
    ) -> Result<Response<proto::PrepareImageResponse>, Status> {
        Ok(Response::new(
            self.manager
                .prepare_image(&request.into_inner().image)
                .await?,
        ))
    }

    async fn prepare_instance(
        &self,
        request: Request<proto::PrepareInstanceRequest>,
    ) -> Result<Response<proto::PrepareInstanceResponse>, Status> {
        Ok(Response::new(
            self.manager.prepare_instance(request.into_inner()).await?,
        ))
    }

    async fn boot_instance(
        &self,
        request: Request<proto::BootInstanceRequest>,
    ) -> Result<Response<proto::BootInstanceResponse>, Status> {
        let instance = self.manager.boot_instance(request.into_inner()).await?;
        Ok(Response::new(proto::BootInstanceResponse {
            instance: Some(instance),
        }))
    }

    async fn stop_instance(
        &self,
        request: Request<proto::StopInstanceRequest>,
    ) -> Result<Response<proto::StopInstanceResponse>, Status> {
        let request = request.into_inner();
        let stopped = self
            .manager
            .stop_instance(&request.sandbox_id, &request.generation)
            .await?;
        Ok(Response::new(proto::StopInstanceResponse { stopped }))
    }

    async fn delete_instance(
        &self,
        request: Request<proto::DeleteInstanceRequest>,
    ) -> Result<Response<proto::DeleteInstanceResponse>, Status> {
        let deleted = self
            .manager
            .delete_instance(&request.into_inner().sandbox_id)
            .await?;
        Ok(Response::new(proto::DeleteInstanceResponse { deleted }))
    }

    async fn set_draining(
        &self,
        request: Request<proto::SetDrainingRequest>,
    ) -> Result<Response<proto::SetDrainingResponse>, Status> {
        self.manager
            .set_draining(request.into_inner().draining)
            .await;
        Ok(Response::new(proto::SetDrainingResponse {}))
    }
}

/// A stream fed by a spawned producer.
fn async_stream<T, F, Fut>(producer: F) -> impl Stream<Item = T> + Send
where
    T: Send + 'static,
    F: FnOnce(tokio::sync::mpsc::Sender<T>) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    tokio::spawn(producer(sender));
    tokio_stream::wrappers::ReceiverStream::new(receiver)
}

/// Measure inventory traffic without logging per-sandbox data or credentials.
fn trace_snapshot(status: &proto::NodeStatus) {
    tracing::debug!(
        node = %status.node_name,
        revision = status.revision,
        status_bytes = status.encoded_len(),
        instances = status.instances.len(),
        reservations = status.reservations.len(),
        cached_images = status.cached_images.len(),
        "sending node status snapshot"
    );
}
