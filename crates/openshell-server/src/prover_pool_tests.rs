// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::sync::{Mutex, mpsc};
use std::thread;
use tokio::sync::oneshot;

fn options() -> Options {
    Options::parse(|_| None).unwrap()
}

#[test]
fn bounds_and_rollback_are_explicit() {
    let c = options();
    assert!(c.enabled);
    assert_eq!((c.workers, c.queue), (2, 32));
    assert_eq!(c.idle, Duration::from_secs(60));
    for (name, value) in [
        ("ENABLED", "maybe"),
        ("WORKERS", "0"),
        ("WORKERS", "-1"),
        ("QUEUE", "18446744073709551615"),
        ("IDLE_SECONDS", "0"),
        ("TIMEOUT_SECONDS", "0"),
    ] {
        assert!(
            Options::parse(
                |key| (key == format!("OPENSHELL_Z3_POOL_{name}")).then(|| value.to_owned())
            )
            .is_err()
        );
    }
    let off =
        Options::parse(|key| (key == "OPENSHELL_Z3_POOL_ENABLED").then(|| "false".to_owned()))
            .unwrap();
    assert!(!off.enabled);
}

struct Marker(mpsc::Sender<()>);
impl Drop for Marker {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}
thread_local! {
    static TLS: std::cell::RefCell<Option<Marker>> = const { std::cell::RefCell::new(None) };
}

#[tokio::test]
async fn worker_owns_tls_and_drops_it_on_idle_then_restarts() {
    let pool = Pool::new(Options {
        idle: Duration::from_millis(50),
        ..options()
    })
    .unwrap();
    let mut prior = thread::current().id();
    for _ in 0..2 {
        let (tx, rx) = mpsc::channel();
        let id = pool
            .run(move || {
                TLS.with(|tls| *tls.borrow_mut() = Some(Marker(tx)));
                thread::current().id()
            })
            .await
            .unwrap();
        assert_ne!(id, prior);
        assert_ne!(id, thread::current().id());
        rx.recv_timeout(Duration::from_secs(3))
            .expect("worker TLS still alive");
        prior = id;
    }
}

#[tokio::test]
async fn burst_caps_parallel_work_and_fails_fast_at_capacity() {
    let pool = Arc::new(Pool::new(options()).unwrap());
    let workers = Arc::new(Mutex::new(std::collections::HashSet::new()));
    // Hold both workers until every request has either acquired a slot or failed.
    let (release, wait) = tokio::sync::watch::channel(false);
    let mut jobs = tokio::task::JoinSet::new();
    for n in 0..64 {
        let (pool, workers, mut wait) = (pool.clone(), workers.clone(), wait.clone());
        jobs.spawn(async move {
            pool.run(move || {
                workers.lock().unwrap().insert(thread::current().id());
                tokio::runtime::Handle::current().block_on(async {
                    let _ = wait.changed().await;
                });
                n
            })
            .await
        });
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        for _ in 0..30 {
            assert_eq!(jobs.join_next().await.unwrap().unwrap(), Err("full"));
        }
        while workers.lock().unwrap().len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(pool.slots.available_permits(), 0);
    release.send(true).unwrap();
    let mut answers = std::collections::HashSet::new();
    while let Some(job) = jobs.join_next().await {
        assert!(answers.insert(job.unwrap().unwrap()));
    }
    assert_eq!(answers.len(), 34);
    assert_eq!(workers.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn timeout_does_not_reuse_busy_worker_or_execute_expired_queue() {
    let pool = Arc::new(
        Pool::new(Options {
            workers: 1,
            queue: 1,
            timeout: Duration::from_millis(150),
            ..options()
        })
        .unwrap(),
    );
    let (start, running) = oneshot::channel();
    let (stop, wait) = mpsc::channel();
    let p = pool.clone();
    let job = tokio::spawn(async move {
        p.run(move || {
            let _ = start.send(());
            let _ = wait.recv_timeout(Duration::from_secs(4));
        })
        .await
    });
    running.await.unwrap();
    let (ran, seen) = mpsc::channel();
    assert_eq!(
        pool.run(move || ran.send(()).unwrap()).await,
        Err("timeout")
    );
    assert_eq!(job.await.unwrap(), Err("timeout"));
    assert_eq!(pool.slots.available_permits(), 0);
    stop.send(()).unwrap();
    assert!(matches!(
        seen.recv_timeout(Duration::from_secs(2)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
    assert_eq!(pool.run(|| 42).await, Ok(42));
}

#[tokio::test]
async fn panic_never_returns_a_result_and_pool_recovers() {
    let pool = Pool::new(options()).unwrap();
    assert_eq!(
        pool.run(|| -> usize { panic!("test") }).await,
        Err("worker failed")
    );
    assert_eq!(pool.run(|| 7).await, Ok(7));
}

#[tokio::test]
async fn explicit_rollback_preserves_inline_validation() {
    let pool = Pool::new(Options {
        enabled: false,
        ..options()
    })
    .unwrap();
    let caller = thread::current().id();
    assert_eq!(pool.run(|| thread::current().id()).await, Ok(caller));
}

#[tokio::test]
async fn dropping_request_cancels_queued_solver() {
    let pool = Arc::new(
        Pool::new(Options {
            workers: 1,
            queue: 1,
            ..options()
        })
        .unwrap(),
    );
    let (stop, wait) = mpsc::channel();
    let (start, started) = oneshot::channel();
    let p = pool.clone();
    let busy = tokio::spawn(async move {
        p.run(move || {
            let _ = start.send(());
            let _ = wait.recv_timeout(Duration::from_secs(4));
        })
        .await
    });
    started.await.unwrap();
    let (ran, seen) = mpsc::channel();
    let p = pool.clone();
    let queued = tokio::spawn(async move { p.run(move || ran.send(()).unwrap()).await });
    tokio::time::timeout(Duration::from_secs(2), async {
        while pool.slots.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    queued.abort();
    assert!(queued.await.unwrap_err().is_cancelled());
    stop.send(()).unwrap();
    busy.await.unwrap().unwrap();
    assert!(matches!(
        seen.recv_timeout(Duration::from_secs(2)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
}
