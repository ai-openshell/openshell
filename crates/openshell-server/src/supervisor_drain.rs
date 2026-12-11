// SPDX-License-Identifier: Apache-2.0

//! Planned gateway session transfers and relay lifetime tracking.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

/// `[openshell.gateway.supervisor_sessions]`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SupervisorSessionsConfig {
    /// Move idle established sessions after gateway membership changes.
    pub rebalance_enabled: bool,
    /// Minimum interval between transfers and membership stabilization window.
    pub rebalance_interval_secs: u32,
    /// Maximum time shutdown waits for existing relays after control handoff.
    pub drain_timeout_secs: u32,
}

impl Default for SupervisorSessionsConfig {
    fn default() -> Self {
        Self {
            rebalance_enabled: true,
            rebalance_interval_secs: 10,
            drain_timeout_secs: 30,
        }
    }
}

impl SupervisorSessionsConfig {
    pub(crate) fn interval(self) -> Duration {
        Duration::from_secs(u64::from(self.rebalance_interval_secs))
    }
}

#[derive(Debug, Default)]
pub struct RelayActivity {
    counts: Mutex<HashMap<String, usize>>,
    changed: Notify,
}

impl RelayActivity {
    pub(crate) fn track(self: &Arc<Self>, sandbox_id: &str) -> Arc<RelayLease> {
        *self
            .counts
            .lock()
            .unwrap()
            .entry(sandbox_id.to_string())
            .or_default() += 1;
        Arc::new(RelayLease {
            activity: self.clone(),
            sandbox_id: sandbox_id.to_string(),
        })
    }

    pub(crate) fn idle(&self, sandbox_id: &str) -> bool {
        !self.counts.lock().unwrap().contains_key(sandbox_id)
    }

    pub(crate) async fn drain(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, async {
            loop {
                let changed = self.changed.notified();
                if self.counts.lock().unwrap().is_empty() {
                    return;
                }
                changed.await;
            }
        })
        .await
        .is_ok()
    }
}

/// Shared by pending setup and both halves of an established relay.
#[derive(Debug)]
pub struct RelayLease {
    activity: Arc<RelayActivity>,
    sandbox_id: String,
}

impl Drop for RelayLease {
    fn drop(&mut self) {
        let mut counts = self.activity.counts.lock().unwrap();
        let count = counts.get_mut(&self.sandbox_id).expect("tracked relay");
        *count -= 1;
        if *count == 0 {
            counts.remove(&self.sandbox_id);
        }
        self.activity.changed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drain_waits_for_both_relay_halves_and_has_a_deadline() {
        let activity = Arc::new(RelayActivity::default());
        let inbound = activity.track("sandbox");
        let outbound = inbound.clone();
        drop(inbound);
        assert!(!activity.idle("sandbox"));
        assert!(!activity.drain(Duration::from_millis(1)).await);
        drop(outbound);
        assert!(activity.drain(Duration::from_secs(1)).await);
        assert!(activity.idle("sandbox"));
    }
}
