// SPDX-License-Identifier: Apache-2.0
//! Keep the prover's thread-local contexts off the Gateway's permanent workers.
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::Semaphore;
use tokio::task::AbortHandle;
use tracing::info;

struct Options {
    enabled: bool,
    workers: usize,
    queue: usize,
    idle: Duration,
    timeout: Duration,
}

impl Options {
    fn parse(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let read = |name: &str, default, min, max| {
            let key = format!("OPENSHELL_Z3_POOL_{name}");
            let Some(raw) = get(&key) else {
                return Ok(default);
            };
            raw.parse::<usize>()
                .ok()
                .filter(|v| (min..=max).contains(v))
                .ok_or_else(|| format!("{key} must be in {min}..={max}"))
        };
        let enabled = match get("OPENSHELL_Z3_POOL_ENABLED").as_deref() {
            None | Some("true") => true,
            Some("false") => false,
            _ => return Err("OPENSHELL_Z3_POOL_ENABLED must be true or false".into()),
        };
        Ok(Self {
            enabled,
            workers: read("WORKERS", 2, 1, 64)?,
            queue: read("QUEUE", 32, 0, 4096)?,
            idle: Duration::from_secs(read("IDLE_SECONDS", 60, 1, 3600)? as u64),
            timeout: Duration::from_secs(read("TIMEOUT_SECONDS", 30, 1, 3600)? as u64),
        })
    }
}

#[derive(Debug)]
pub(crate) struct Pool {
    runtime: Option<Runtime>,
    slots: Arc<Semaphore>,
    timeout: Duration,
}

struct CancelQueued(AbortHandle);

impl Drop for CancelQueued {
    fn drop(&mut self) {
        // Blocking tasks already executing cannot be aborted. Their permits
        // are owned by the closure until the actual work has finished.
        self.0.abort();
    }
}

impl Pool {
    pub(crate) fn from_env() -> Result<Self, String> {
        Self::new(Options::parse(|key| {
            std::env::var_os(key).map(|s| s.to_string_lossy().into_owned())
        })?)
    }

    fn new(options: Options) -> Result<Self, String> {
        let Options {
            enabled,
            workers,
            queue,
            idle,
            timeout,
        } = options;
        let runtime = if enabled {
            // No async driver or core worker. Only the lazy, expiring blocking
            // threads of this private runtime ever see a solver.
            let rt = Builder::new_current_thread()
                .thread_name("openshell-z3")
                .max_blocking_threads(workers)
                .thread_keep_alive(idle)
                .on_thread_start(|| info!("z3 worker started"))
                .on_thread_stop(|| {
                    info!("z3 worker stopped");
                })
                .build()
                .map_err(|err| format!("cannot initialize z3 pool: {err}"))?;
            info!(
                "z3 pool enabled workers={workers} queue={queue} idle_seconds={} timeout_seconds={}",
                idle.as_secs(),
                timeout.as_secs()
            );
            Some(rt)
        } else {
            info!("z3 pool disabled, running inline");
            None
        };
        Ok(Self {
            runtime,
            slots: Arc::new(Semaphore::new(workers + queue)),
            timeout,
        })
    }

    pub(crate) async fn run<T: Send + 'static>(
        &self,
        solve: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, &'static str> {
        let Some(runtime) = &self.runtime else {
            return Ok(solve());
        };
        let deadline = Instant::now() + self.timeout;
        let permit = self.slots.clone().try_acquire_owned().map_err(|_| "full")?;
        // Tokio panics on OS thread creation failure. A rejected submission
        // must take the same unavailable path as a failed running task.
        let job = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.spawn_blocking(move || {
                let _permit = permit;
                (Instant::now() < deadline).then(solve)
            })
        }))
        .map_err(|_| "spawn failed")?;
        let _cancel = CancelQueued(job.abort_handle());
        let result = tokio::time::timeout_at(deadline.into(), job)
            .await
            .map_err(|_| "timeout")?
            .map_err(|_| "worker failed")?;
        // A ready JoinHandle can win the timeout race after its deadline.
        result
            .filter(|_| Instant::now() < deadline)
            .ok_or("timeout")
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            // ServerState can be dropped inside the Gateway's async runtime.
            runtime.shutdown_background();
        }
    }
}

#[cfg(test)]
#[path = "prover_pool_tests.rs"]
mod tests;
