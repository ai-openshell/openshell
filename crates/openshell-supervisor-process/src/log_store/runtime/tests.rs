// SPDX-License-Identifier: Apache-2.0

use super::*;
use openshell_core::proto::{
    GetSandboxLogsRequest, PlatformEvent, SandboxLogLine, WatchSandboxRequest,
};
use openshell_core::supervisor_logs::read_reply;

fn line(message: &str) -> SandboxLogLine {
    SandboxLogLine {
        sandbox_id: "sb-a".into(),
        source: "sandbox".into(),
        level: "INFO".into(),
        message: message.into(),
        ..Default::default()
    }
}

fn serve(
    runtime: &LogRuntime,
    operation: Operation,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    let (reader, writer) = tokio::io::duplex(64 * 1024);
    let runtime = runtime.clone();
    let task = tokio::spawn(async move {
        runtime
            .serve(
                SupervisorLogRequest {
                    operation: Some(operation),
                },
                writer,
            )
            .await;
    });
    (reader, task)
}

async fn history(runtime: &LogRuntime, request: GetSandboxLogsRequest) -> Vec<SandboxLogLine> {
    let (mut stream, task) = serve(runtime, Operation::History(request));
    let mut lines = Vec::new();
    loop {
        let frame = read_reply(&mut stream).await.unwrap();
        if let Some(SandboxStreamEvent {
            payload: Some(Payload::Log(line)),
            ..
        }) = frame.event
        {
            lines.push(line);
        }
        if frame.end {
            break;
        }
    }
    task.await.unwrap();
    lines
}

#[tokio::test]
async fn capture_history_filters_and_restart_use_supervisor_storage() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let task = tokio::spawn(worker.run());
    let mut first = line("before threshold");
    first.event_time = Some(prost_types::Timestamp {
        seconds: 1,
        nanos: 100,
    });
    sink.capture(first);
    let mut second = line("at threshold");
    second.event_time = Some(prost_types::Timestamp {
        seconds: 1,
        nanos: 101,
    });
    sink.capture(second);
    let request = GetSandboxLogsRequest {
        since_time: Some(prost_types::Timestamp {
            seconds: 1,
            nanos: 101,
        }),
        sources: vec!["sandbox".into()],
        min_level: "info".into(),
        ..Default::default()
    };
    let lines = history(&runtime, request).await;
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].message, "at threshold");
    assert!(
        history(
            &runtime,
            GetSandboxLogsRequest {
                sources: vec!["gateway".into()],
                ..Default::default()
            }
        )
        .await
        .is_empty()
    );
    drop(sink);
    task.await.unwrap();
    drop(runtime);
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let task = tokio::spawn(worker.run());
    assert_eq!(
        history(&runtime, GetSandboxLogsRequest::default())
            .await
            .len(),
        2
    );
    drop(sink);
    task.await.unwrap();
}

#[tokio::test]
async fn gateway_events_merge_with_capture_and_follow_cancels() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let worker = tokio::spawn(worker.run());
    sink.capture(line("before event"));
    let (mut append, task) = serve(
        &runtime,
        Operation::Append(SandboxStreamEvent {
            payload: Some(Payload::Event(PlatformEvent {
                source: "docker".into(),
                reason: "Started".into(),
                ..Default::default()
            })),
            cursor: String::new(),
        }),
    );
    assert!(read_reply(&mut append).await.unwrap().end);
    task.await.unwrap();
    let (mut watch, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            follow_events: true,
            log_tail_lines: 1,
            event_tail: 1,
            ..Default::default()
        }),
    );
    let first = read_reply(&mut watch).await.unwrap().event.unwrap();
    let second = read_reply(&mut watch).await.unwrap().event.unwrap();
    assert!(matches!(first.payload, Some(Payload::Log(_))));
    assert!(matches!(second.payload, Some(Payload::Event(_))));
    assert!(first.cursor < second.cursor);
    sink.capture(line("live"));
    let live = read_reply(&mut watch).await.unwrap().event.unwrap();
    assert!(live.cursor > second.cursor);
    drop(watch);
    tokio::time::timeout(std::time::Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    drop(sink);
    worker.await.unwrap();
}

#[tokio::test]
async fn replay_selects_log_and_event_tails_independently() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let worker = tokio::spawn(worker.run());
    runtime
        .access(|store| {
            store.append_platform(PlatformEvent {
                reason: "Started".into(),
                ..Default::default()
            })?;
            for _ in 0..10 {
                store.append_log(line("later log"), None)?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let (mut watch, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            follow_events: true,
            log_tail_lines: 1,
            event_tail: 1,
            ..Default::default()
        }),
    );
    let first = read_reply(&mut watch).await.unwrap().event.unwrap();
    let second = read_reply(&mut watch).await.unwrap().event.unwrap();
    assert!(matches!(first.payload, Some(Payload::Event(_))));
    assert!(matches!(second.payload, Some(Payload::Log(_))));
    assert!(first.cursor < second.cursor);
    drop(watch);
    task.await.unwrap();
    drop(sink);
    worker.await.unwrap();
}

#[tokio::test]
async fn resume_uses_disk_when_recent_memory_no_longer_contains_the_cursor() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let worker = tokio::spawn(worker.run());
    sink.capture(line("first"));
    runtime.checkpoint().await.unwrap();
    let first = runtime
        .access(|store| Ok(store.tail(1)[0].cursor()))
        .await
        .unwrap();
    // Append from the trusted relay path so this test fills retained storage
    // without relying on producer scheduling or queue capacity.
    runtime
        .access(|store| {
            for _ in 0..80 {
                store.append_log(line(&"x".repeat(8192)), None)?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let (mut watch, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            resume_after_cursor: first,
            ..Default::default()
        }),
    );
    let mut previous = String::new();
    for _ in 0..80 {
        let event = read_reply(&mut watch).await.unwrap().event.unwrap();
        assert!(event.cursor > previous);
        previous = event.cursor;
    }
    drop(watch);
    task.await.unwrap();
    drop(sink);
    worker.await.unwrap();
}

#[tokio::test]
async fn queue_loss_is_bounded_and_visible_without_blocking_producers() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    for _ in 0..200 {
        sink.capture(line("queued"));
    }
    assert_eq!(runtime.submitted.load(Ordering::Acquire), 64);
    assert_eq!(runtime.dropped.load(Ordering::Relaxed), 136);
    let worker = tokio::spawn(worker.run());
    let (mut watch, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            log_tail_lines: 1,
            ..Default::default()
        }),
    );
    assert!(matches!(
        read_reply(&mut watch).await.unwrap().event.unwrap().payload,
        Some(Payload::Log(_))
    ));
    let warning = read_reply(&mut watch).await.unwrap().event.unwrap();
    assert!(matches!(warning.payload, Some(Payload::Warning(_))));
    drop(watch);
    task.await.unwrap();
    drop(sink);
    worker.await.unwrap();
}

#[tokio::test]
async fn foreign_append_and_bad_resume_fail_without_changing_history() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let worker = tokio::spawn(worker.run());
    let mut foreign = line("forged");
    foreign.sandbox_id = "sb-b".into();
    let (mut stream, task) = serve(
        &runtime,
        Operation::Append(SandboxStreamEvent {
            payload: Some(Payload::Log(foreign)),
            cursor: String::new(),
        }),
    );
    assert_eq!(
        read_reply(&mut stream).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    task.await.unwrap();
    assert!(
        history(&runtime, GetSandboxLogsRequest::default())
            .await
            .is_empty()
    );
    let (mut stream, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            resume_after_cursor: "malformed".into(),
            ..Default::default()
        }),
    );
    assert_eq!(
        read_reply(&mut stream).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    task.await.unwrap();
    drop(sink);
    worker.await.unwrap();
}
