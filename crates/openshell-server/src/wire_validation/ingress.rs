// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Ingress gRPC frame validation (RFC 0027).
//!
//! Each compiled gateway RPC has a static disposition. `Strict` RPCs have
//! every uncompressed request frame scanned before Gateway Interceptors or
//! `tonic` decode it. During `0.x`, `sandbox`, `peer`, and `supervisor` RPCs
//! stay exempt unless their request reaches a policy type.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::LazyLock;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use http_body::{Body, Frame};
use prost_reflect::{Kind, MessageDescriptor};
use tonic::Status;

use super::{DESCRIPTORS, ScanOptions, WireRejection};
use crate::auth::descriptor_authz;
use crate::auth::method_authz::AuthMode;

/// Packages whose services the gateway serves.
const GATEWAY_PACKAGES: &[&str] = &["openshell.v1", "openshell.supervisor.host.v1"];

/// Messages whose presence in a request makes the RPC strict on any auth mode.
const POLICY_TYPES: &[&str] = &[
    "openshell.sandbox.v1.SandboxPolicy",
    "openshell.sandbox.v1.NetworkPolicyRule",
    "openshell.sandbox.v1.NetworkEndpoint",
];

const GRPC_FRAME_HEADER_LEN: usize = 5;

/// How the gateway treats a method's request frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Reject unknown fields and enum values.
    Strict,
    /// Pass frames to `tonic` unchanged.
    Ignore,
}

/// Static ingress metadata for one compiled RPC.
#[derive(Debug)]
pub struct IngressMethod {
    pub disposition: Disposition,
    pub input: MessageDescriptor,
    pub client_streaming: bool,
    /// `openshell.v1.OpenShell` style service name, for metrics.
    pub service: String,
    pub method: String,
}

static METHODS: LazyLock<HashMap<String, IngressMethod>> = LazyLock::new(build_methods);

/// Ingress metadata for a gRPC request path, if the gateway compiles it.
pub fn method(path: &str) -> Option<&'static IngressMethod> {
    METHODS.get(path)
}

fn build_methods() -> HashMap<String, IngressMethod> {
    let policy_types: HashSet<&str> = POLICY_TYPES.iter().copied().collect();
    let mut methods = HashMap::new();
    for service in DESCRIPTORS.services() {
        if !GATEWAY_PACKAGES.contains(&service.parent_file().package_name()) {
            continue;
        }
        for method in service.methods() {
            let path = format!("/{}/{}", service.full_name(), method.name());
            let input = method.input();
            let auth_mode = descriptor_authz::lookup(&path).map(|entry| entry.auth_mode);
            let disposition = disposition(auth_mode, reaches_any(&input, &policy_types));
            methods.insert(
                path,
                IngressMethod {
                    disposition,
                    input,
                    client_streaming: method.is_client_streaming(),
                    service: service.full_name().to_string(),
                    method: method.name().to_string(),
                },
            );
        }
    }
    methods
}

fn disposition(auth_mode: Option<AuthMode>, carries_policy: bool) -> Disposition {
    match auth_mode {
        Some(
            AuthMode::Unauthenticated | AuthMode::Bearer | AuthMode::Operator | AuthMode::Dual,
        ) => Disposition::Strict,
        // Internal runtime and HA peer protocols stay exempt during 0.x
        // unless a policy can ride along (RFC 0027).
        Some(AuthMode::Sandbox | AuthMode::Peer | AuthMode::Supervisor) | None => {
            if carries_policy {
                Disposition::Strict
            } else {
                Disposition::Ignore
            }
        }
    }
}

/// Whether `root`'s transitive message closure contains any of `targets`.
fn reaches_any(root: &MessageDescriptor, targets: &HashSet<&str>) -> bool {
    let mut seen = HashSet::new();
    let mut stack = vec![root.clone()];
    while let Some(message) = stack.pop() {
        if !seen.insert(message.full_name().to_string()) {
            continue;
        }
        if targets.contains(message.full_name()) {
            return true;
        }
        for field in message.fields() {
            if let Kind::Message(child) = field.kind() {
                stack.push(child);
            }
        }
    }
    false
}

/// Count and convert a scanner rejection into the ingress status.
fn reject(method: &IngressMethod, rejection: WireRejection) -> Status {
    if matches!(rejection, WireRejection::Violations { .. }) {
        metrics::counter!(
            "openshell_server_grpc_unknown_fields_total",
            "service" => method.service.clone(),
            "method" => method.method.clone(),
        )
        .increment(1);
    }
    rejection.into_status()
}

/// Incremental gRPC length-prefixed frame reassembler.
///
/// HTTP/2 `DATA` chunks may split one frame or coalesce several. The header
/// is checked as soon as its five bytes arrive, so an oversized or compressed
/// frame is refused before its payload is buffered.
#[derive(Debug)]
struct FrameDecoder {
    buffer: BytesMut,
    max_message_bytes: usize,
}

impl FrameDecoder {
    fn new(max_message_bytes: usize) -> Self {
        Self {
            buffer: BytesMut::new(),
            max_message_bytes,
        }
    }

    fn push(&mut self, data: &mut impl Buf) {
        while data.has_remaining() {
            let chunk = data.chunk();
            self.buffer.extend_from_slice(chunk);
            let len = chunk.len();
            data.advance(len);
        }
    }

    /// The next complete frame, header included.
    fn next_frame(&mut self) -> Result<Option<Bytes>, Status> {
        if self.buffer.len() < GRPC_FRAME_HEADER_LEN {
            return Ok(None);
        }
        if self.buffer[0] != 0 {
            return Err(Status::unimplemented(
                "compressed gRPC request frames are not supported",
            ));
        }
        let length = u32::from_be_bytes([
            self.buffer[1],
            self.buffer[2],
            self.buffer[3],
            self.buffer[4],
        ]);
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        if length > self.max_message_bytes {
            return Err(Status::resource_exhausted(format!(
                "gRPC message length {length} exceeds limit of {} bytes",
                self.max_message_bytes
            )));
        }
        let total = GRPC_FRAME_HEADER_LEN + length;
        if self.buffer.len() < total {
            return Ok(None);
        }
        Ok(Some(self.buffer.split_to(total).freeze()))
    }

    fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }
}

fn truncated_frame() -> Status {
    Status::invalid_argument("gRPC request ended inside a message frame")
}

fn scan_frame(method: &IngressMethod, frame: &[u8]) -> Result<(), Status> {
    super::scan(
        &method.input,
        &frame[GRPC_FRAME_HEADER_LEN..],
        ScanOptions::default(),
    )
    .map_err(|rejection| reject(method, rejection))
}

fn status_from_body_error(error: Box<dyn std::error::Error + Send + Sync>) -> Status {
    Status::from_error(error)
}

/// Read and validate the single request message of a unary or
/// server-streaming RPC.
///
/// Returns the frame bytes unchanged, or no bytes when the body is empty so
/// `tonic` reports the missing message.
pub async fn collect_single_frame<B>(
    method: &IngressMethod,
    mut body: B,
    max_message_bytes: usize,
) -> Result<Bytes, Status>
where
    B: Body<Data = Bytes, Error = Box<dyn std::error::Error + Send + Sync>> + Unpin,
{
    use http_body_util::BodyExt;

    let mut decoder = FrameDecoder::new(max_message_bytes);
    let mut message: Option<Bytes> = None;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(status_from_body_error)?;
        let Ok(mut data) = frame.into_data() else {
            continue;
        };
        if message.is_some() && data.has_remaining() {
            return Err(second_message());
        }
        decoder.push(&mut data);
        if let Some(frame) = decoder.next_frame()? {
            if !decoder.is_empty() {
                return Err(second_message());
            }
            scan_frame(method, &frame)?;
            message = Some(frame);
        }
    }
    if !decoder.is_empty() {
        return Err(truncated_frame());
    }
    Ok(message.unwrap_or_default())
}

fn second_message() -> Status {
    Status::invalid_argument("unary gRPC request must contain exactly one message")
}

/// Request body that validates each frame of a client-streaming RPC before
/// passing it on unchanged.
///
/// A rejected frame surfaces as a body error carrying the `tonic::Status`, so
/// `tonic::Status::from_error` hands handlers the exact code and details.
pub struct ValidatingBody<B> {
    inner: B,
    method: &'static IngressMethod,
    decoder: FrameDecoder,
    pending_error: Option<Status>,
    finished: bool,
}

impl<B> ValidatingBody<B> {
    pub fn new(inner: B, method: &'static IngressMethod, max_message_bytes: usize) -> Self {
        Self {
            inner,
            method,
            decoder: FrameDecoder::new(max_message_bytes),
            pending_error: None,
            finished: false,
        }
    }

    /// Validated complete frames, or the first error after them.
    fn drain(&mut self) -> Option<Result<Bytes, Status>> {
        let mut validated = BytesMut::new();
        loop {
            match self.decoder.next_frame() {
                Ok(Some(frame)) => {
                    if let Err(status) = scan_frame(self.method, &frame) {
                        self.pending_error = Some(status);
                        break;
                    }
                    validated.extend_from_slice(&frame);
                }
                Ok(None) => break,
                Err(status) => {
                    self.pending_error = Some(status);
                    break;
                }
            }
        }
        if !validated.is_empty() {
            return Some(Ok(validated.freeze()));
        }
        self.pending_error.take().map(Err)
    }

    fn fail(&mut self, status: Status) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        self.finished = true;
        Poll::Ready(Some(Err(Box::new(status))))
    }
}

type BodyError = Box<dyn std::error::Error + Send + Sync>;

impl<B> Body for ValidatingBody<B>
where
    B: Body<Data = Bytes, Error = BodyError> + Unpin,
{
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            if let Some(status) = this.pending_error.take() {
                return this.fail(status);
            }
            if this.finished {
                return Poll::Ready(None);
            }
            match this.drain() {
                Some(Ok(data)) => return Poll::Ready(Some(Ok(Frame::data(data)))),
                Some(Err(status)) => return this.fail(status),
                None => {}
            }
            match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(mut data) => this.decoder.push(&mut data),
                    Err(frame) => return Poll::Ready(Some(Ok(frame))),
                },
                Some(Err(error)) => {
                    this.finished = true;
                    return Poll::Ready(Some(Err(error)));
                }
                None => {
                    if !this.decoder.is_empty() {
                        return this.fail(truncated_frame());
                    }
                    this.finished = true;
                    return Poll::Ready(None);
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }
}

/// Test support: a `tonic` request stream whose raw `frames` (message
/// payloads, without gRPC headers) pass through ingress validation for
/// `path`, as they would behind the gateway's multiplexer.
#[cfg(test)]
pub fn validated_request_stream<T>(path: &str, frames: &[Vec<u8>]) -> tonic::Streaming<T>
where
    T: prost::Message + Default + Send + 'static,
{
    struct Decode<T>(std::marker::PhantomData<T>);

    impl<T: prost::Message + Default> tonic::codec::Decoder for Decode<T> {
        type Item = T;
        type Error = Status;

        fn decode(&mut self, buf: &mut tonic::codec::DecodeBuf<'_>) -> Result<Option<T>, Status> {
            T::decode(buf)
                .map(Some)
                .map_err(|error| Status::internal(error.to_string()))
        }
    }

    let mut body = Vec::new();
    for frame in frames {
        body.push(0);
        body.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_be_bytes());
        body.extend_from_slice(frame);
    }
    let method = method(path).unwrap_or_else(|| panic!("missing ingress method {path}"));
    let body = http_body_util::BodyExt::map_err(
        http_body_util::Full::new(Bytes::from(body)),
        |never: std::convert::Infallible| -> BodyError { match never {} },
    );
    tonic::Streaming::new_request(
        Decode(std::marker::PhantomData),
        ValidatingBody::new(body, method, usize::MAX),
        None,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_validation::write_varint;
    use http_body_util::{BodyExt, StreamBody};
    use openshell_core::proto::{
        ExecSandboxInput, ExecSandboxRequest, GetSandboxRequest, exec_sandbox_input,
    };
    use openshell_core::rpc_error;
    use prost::Message;

    const MAX: usize = 1_048_576;

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0];
        out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn with_unknown(mut payload: Vec<u8>, tag: u32) -> Vec<u8> {
        write_varint(&mut payload, u64::from(tag) << 3);
        write_varint(&mut payload, 1);
        payload
    }

    type TestBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BodyError>;

    /// A body that yields `chunks` as separate `DATA` frames.
    fn chunked(chunks: Vec<Vec<u8>>) -> TestBody {
        let frames = chunks
            .into_iter()
            .map(|chunk| Ok::<_, BodyError>(Frame::data(Bytes::from(chunk))));
        StreamBody::new(futures::stream::iter(frames)).boxed_unsync()
    }

    fn path_method(path: &str) -> &'static IngressMethod {
        method(path).unwrap_or_else(|| panic!("missing {path}"))
    }

    fn unknown_field_reason(status: &Status) -> Option<String> {
        rpc_error::decode_details(status)
            .and_then(|details| details.error_info().map(|info| info.reason.clone()))
    }

    #[test]
    fn every_compiled_gateway_rpc_has_a_disposition() {
        descriptor_authz::init().unwrap();
        let mut compiled = 0;
        for service in DESCRIPTORS.services() {
            if !GATEWAY_PACKAGES.contains(&service.parent_file().package_name()) {
                continue;
            }
            for rpc in service.methods() {
                compiled += 1;
                let path = format!("/{}/{}", service.full_name(), rpc.name());
                assert!(
                    descriptor_authz::lookup(&path).is_some(),
                    "{path} has no authorization entry"
                );
                assert!(method(&path).is_some(), "{path} has no ingress disposition");
            }
        }
        assert_eq!(METHODS.len(), compiled);
    }

    #[test]
    fn streaming_dispositions_match_rfc() {
        let expected = [
            ("/openshell.v1.OpenShell/ExecSandbox", Disposition::Strict),
            ("/openshell.v1.OpenShell/WatchSandbox", Disposition::Strict),
            (
                "/openshell.v1.ServiceDiscovery/WatchServiceRoutes",
                Disposition::Strict,
            ),
            (
                "/openshell.v1.OpenShell/ExecSandboxInteractive",
                Disposition::Strict,
            ),
            ("/openshell.v1.OpenShell/ForwardTcp", Disposition::Strict),
            (
                "/openshell.v1.OpenShell/PushSandboxLogs",
                Disposition::Ignore,
            ),
            (
                "/openshell.v1.OpenShell/ConnectSupervisor",
                Disposition::Ignore,
            ),
            ("/openshell.v1.OpenShell/RelayStream", Disposition::Ignore),
            ("/openshell.v1.OpenShell/PeerRelay", Disposition::Ignore),
            (
                "/openshell.supervisor.host.v1.SupervisorHost/Attach",
                Disposition::Ignore,
            ),
        ];
        for (path, disposition) in expected {
            assert_eq!(path_method(path).disposition, disposition, "{path}");
        }
        let streaming = METHODS
            .values()
            .filter(|method| method.client_streaming)
            .count()
            + DESCRIPTORS
                .services()
                .filter(|service| GATEWAY_PACKAGES.contains(&service.parent_file().package_name()))
                .flat_map(|service| service.methods().collect::<Vec<_>>())
                .filter(|method| method.is_server_streaming() && !method.is_client_streaming())
                .count();
        assert_eq!(streaming, expected.len(), "streaming RPC inventory changed");
    }

    #[test]
    fn policy_bearing_internal_rpcs_are_strict() {
        let submit = path_method("/openshell.v1.OpenShell/SubmitPolicyAnalysis");
        assert_eq!(
            descriptor_authz::lookup("/openshell.v1.OpenShell/SubmitPolicyAnalysis")
                .unwrap()
                .auth_mode,
            AuthMode::Sandbox
        );
        assert_eq!(submit.disposition, Disposition::Strict);
        assert_eq!(
            path_method("/openshell.v1.OpenShell/UpdateConfig").disposition,
            Disposition::Strict
        );
        for (path, entry) in METHODS.iter() {
            let auth_mode = descriptor_authz::lookup(path).unwrap().auth_mode;
            let carries_policy = reaches_any(&entry.input, &POLICY_TYPES.iter().copied().collect());
            if carries_policy {
                assert_eq!(entry.disposition, Disposition::Strict, "{path}");
            }
            if matches!(
                auth_mode,
                AuthMode::Sandbox | AuthMode::Peer | AuthMode::Supervisor
            ) && !carries_policy
            {
                assert_eq!(entry.disposition, Disposition::Ignore, "{path}");
            }
        }
    }

    #[tokio::test]
    async fn unary_frame_split_across_chunks_is_accepted() {
        let method = path_method("/openshell.v1.OpenShell/GetSandbox");
        let bytes = frame(
            &GetSandboxRequest {
                name: "demo".into(),
                ..Default::default()
            }
            .encode_to_vec(),
        );
        let chunks = bytes.chunks(2).map(<[u8]>::to_vec).collect();
        let collected = collect_single_frame(method, chunked(chunks), MAX)
            .await
            .unwrap();
        assert_eq!(collected.as_ref(), bytes.as_slice());
    }

    #[tokio::test]
    async fn unary_unknown_field_is_rejected_with_details() {
        let method = path_method("/openshell.v1.OpenShell/GetSandbox");
        let payload = with_unknown(
            GetSandboxRequest {
                name: "demo".into(),
                ..Default::default()
            }
            .encode_to_vec(),
            900,
        );
        let status = collect_single_frame(method, chunked(vec![frame(&payload)]), MAX)
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            unknown_field_reason(&status).as_deref(),
            Some(rpc_error::UNKNOWN_PROTOBUF_FIELD)
        );
    }

    #[tokio::test]
    async fn unary_framing_errors() {
        let method = path_method("/openshell.v1.OpenShell/GetSandbox");
        let one = frame(&GetSandboxRequest::default().encode_to_vec());

        let mut two = one.clone();
        two.extend_from_slice(&one);
        let status = collect_single_frame(method, chunked(vec![two]), MAX)
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);

        let status = collect_single_frame(method, chunked(vec![one.clone(), one.clone()]), MAX)
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);

        let status = collect_single_frame(method, chunked(vec![vec![0, 0, 0, 0, 9, 1]]), MAX)
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);

        let mut compressed = one.clone();
        compressed[0] = 1;
        let status = collect_single_frame(method, chunked(vec![compressed]), MAX)
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unimplemented);

        assert!(
            collect_single_frame(method, chunked(Vec::new()), MAX)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn oversized_frame_is_refused_from_its_header() {
        let method = path_method("/openshell.v1.OpenShell/GetSandbox");
        let header = {
            let mut header = vec![0];
            header.extend_from_slice(&u32::try_from(MAX + 1).unwrap().to_be_bytes());
            header
        };
        let status = collect_single_frame(method, chunked(vec![header.clone()]), MAX)
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);

        // A larger per-route limit admits the same length.
        let payload = vec![0u8; MAX + 1];
        let mut big = header;
        big.extend_from_slice(&payload);
        let status = collect_single_frame(method, chunked(vec![big]), MAX * 4)
            .await
            .unwrap_err();
        // The payload is not a valid GetSandboxRequest; the size check passed.
        assert_ne!(status.code(), tonic::Code::ResourceExhausted);
    }

    fn exec_start() -> Vec<u8> {
        ExecSandboxInput {
            payload: Some(exec_sandbox_input::Payload::Start(ExecSandboxRequest {
                sandbox: "demo".into(),
                command: vec!["sh".into()],
                ..Default::default()
            })),
        }
        .encode_to_vec()
    }

    fn exec_stdin(data: &[u8]) -> Vec<u8> {
        ExecSandboxInput {
            payload: Some(exec_sandbox_input::Payload::Stdin(data.to_vec())),
        }
        .encode_to_vec()
    }

    async fn drain_body(body: ValidatingBody<TestBody>) -> (Vec<u8>, Option<Status>) {
        let mut body = body;
        let mut data = Vec::new();
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(frame) => data.extend_from_slice(&frame.into_data().unwrap()),
                Err(error) => return (data, Some(Status::from_error(error))),
            }
        }
        (data, None)
    }

    #[tokio::test]
    async fn streaming_frames_pass_through_unchanged() {
        let method = path_method("/openshell.v1.OpenShell/ExecSandboxInteractive");
        let mut stream = frame(&exec_start());
        stream.extend_from_slice(&frame(&exec_stdin(b"echo hi\n")));
        stream.extend_from_slice(&frame(&exec_stdin(&[0xff; 64])));
        // Coalesced and split chunks.
        let chunks = stream.chunks(7).map(<[u8]>::to_vec).collect();
        let (data, error) = drain_body(ValidatingBody::new(chunked(chunks), method, MAX)).await;
        assert!(error.is_none());
        assert_eq!(data, stream);
    }

    #[tokio::test]
    async fn streaming_unknown_field_after_valid_frames_is_rejected() {
        let method = path_method("/openshell.v1.OpenShell/ExecSandboxInteractive");
        let start = frame(&exec_start());
        let bad = frame(&with_unknown(exec_stdin(b"x"), 900));
        let mut stream = start.clone();
        stream.extend_from_slice(&bad);
        let (data, error) =
            drain_body(ValidatingBody::new(chunked(vec![stream]), method, MAX)).await;
        assert_eq!(data, start, "frames before the rejected one pass through");
        let status = error.expect("validation error");
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            unknown_field_reason(&status).as_deref(),
            Some(rpc_error::UNKNOWN_PROTOBUF_FIELD)
        );
    }

    #[tokio::test]
    async fn streaming_truncated_frame_is_rejected() {
        let method = path_method("/openshell.v1.OpenShell/ExecSandboxInteractive");
        let mut start = frame(&exec_start());
        start.pop();
        let (_, error) = drain_body(ValidatingBody::new(chunked(vec![start]), method, MAX)).await;
        assert_eq!(error.unwrap().code(), tonic::Code::InvalidArgument);
    }
}
