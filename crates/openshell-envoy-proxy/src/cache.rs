// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use envoy_proxy_dynamic_modules_rust_sdk::EnvoyNetworkFilterScheduler;
use openshell_core::proto::ServiceRouteSnapshot;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_METADATA_BYTES: usize = 4 * 1024 * 1024;

/// Event ID committed to an Envoy worker thread to immediately sever a live connection.
pub const REVOKE_EVENT_ID: u64 = 1;

#[derive(Clone)]
pub struct Route {
    pub endpoint: SocketAddr,
    pub version: String,
    pub deadline: Instant,
    /// Identity changes after a lapse, withdrawal, or installation replacement.
    pub lease_epoch: Arc<()>,
    pub connections: Arc<Semaphore>,
}

pub struct ActiveConnection {
    pub hostname: String,
    pub endpoint: SocketAddr,
    pub version: String,
    pub lease_epoch: Arc<()>,
    pub scheduler: Box<dyn EnvoyNetworkFilterScheduler>,
}

pub struct Checkout {
    pub route: Route,
    pub permit: OwnedSemaphorePermit,
}

struct State {
    routes: BTreeMap<String, Route>,
    active: HashMap<u64, ActiveConnection>,
}

pub struct RouteRegistry {
    state: Mutex<State>,
    discovery_ready: AtomicBool,
    max_routes: usize,
    max_connections_per_host: usize,
    max_lease: Duration,
}

impl RouteRegistry {
    pub fn new(max_routes: usize, max_connections_per_host: usize, max_lease: Duration) -> Self {
        Self {
            state: Mutex::new(State {
                routes: BTreeMap::new(),
                active: HashMap::new(),
            }),
            discovery_ready: AtomicBool::new(false),
            max_routes,
            max_connections_per_host,
            max_lease,
        }
    }

    pub fn set_ready(&self, ready: bool) {
        self.discovery_ready.store(ready, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.discovery_ready.load(Ordering::Acquire)
    }

    /// Look up an unexpired route, acquire a per-hostname permit, and register
    /// the connection for active revocation.
    pub fn checkout_and_register(
        &self,
        conn_id: u64,
        hostname: &str,
        scheduler: impl FnOnce() -> Box<dyn EnvoyNetworkFilterScheduler>,
    ) -> Result<Checkout, &'static str> {
        if !valid_hostname(hostname) {
            return Err("invalid SNI hostname");
        }
        let now = Instant::now();
        let mut state = self.state.lock().expect("registry lock");
        let route = state
            .routes
            .get(hostname)
            .filter(|r| r.deadline > now)
            .cloned()
            .ok_or("unknown or expired service")?;
        let permit = route
            .connections
            .clone()
            .try_acquire_owned()
            .map_err(|_| "service connection limit")?;
        state.active.insert(
            conn_id,
            ActiveConnection {
                hostname: hostname.to_string(),
                endpoint: route.endpoint,
                version: route.version.clone(),
                lease_epoch: route.lease_epoch.clone(),
                scheduler: scheduler(),
            },
        );
        Ok(Checkout { route, permit })
    }

    pub fn unregister(&self, conn_id: u64) {
        let mut state = self.state.lock().expect("registry lock");
        state.active.remove(&conn_id);
    }

    /// Clear all cached routes (e.g. on authorization failure) and revoke all active connections.
    pub fn clear_and_revoke_all(&self) -> usize {
        let to_revoke: Vec<Box<dyn EnvoyNetworkFilterScheduler>> = {
            let mut state = self.state.lock().expect("registry lock");
            state.routes.clear();
            state.active.drain().map(|(_, c)| c.scheduler).collect()
        };
        let count = to_revoke.len();
        for scheduler in to_revoke {
            scheduler.commit(REVOKE_EVENT_ID);
        }
        count
    }

    /// Atomically replace the route view and immediately revoke any active
    /// connection whose route was withdrawn, expired, or replaced.
    pub fn replace_snapshot(
        &self,
        snapshot: ServiceRouteSnapshot,
        workspace: &str,
    ) -> Result<usize, &'static str> {
        if snapshot.routes.len() > self.max_routes || snapshot.revision.is_empty() {
            return Err("invalid snapshot bounds or revision");
        }
        let now_ms = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "invalid system clock")?
                .as_millis(),
        )
        .map_err(|_| "invalid system clock")?;
        let now = Instant::now();

        let to_revoke: Vec<Box<dyn EnvoyNetworkFilterScheduler>> = {
            let mut state = self.state.lock().expect("registry lock");
            let mut next = BTreeMap::new();
            let mut metadata_bytes = snapshot.revision.len();

            for route in snapshot.routes {
                metadata_bytes = metadata_bytes
                    .saturating_add(route.hostname.len())
                    .saturating_add(route.installation_version.len())
                    .saturating_add(route.workspace.len())
                    .saturating_add(route.sandbox.len())
                    .saturating_add(route.name.len());
                if metadata_bytes > MAX_METADATA_BYTES
                    || !valid_workspace(&route.workspace)
                    || route.workspace != workspace
                    || !valid_hostname(&route.hostname)
                    || route.installation_version.is_empty()
                {
                    return Err("invalid discovered route identity");
                }
                let endpoint = route.endpoint.ok_or("missing supervisor endpoint")?;
                let host: IpAddr = endpoint.host.parse().map_err(|_| "invalid supervisor IP")?;
                let port = u16::try_from(endpoint.port)
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or("invalid supervisor port")?;
                let expiry = route
                    .expires_at
                    .as_ref()
                    .and_then(|v| openshell_core::time::timestamp_to_millis(v).ok())
                    .ok_or("invalid installation expiry")?;
                let remaining = expiry.saturating_sub(now_ms);
                if remaining <= 0 {
                    continue;
                }
                let deadline =
                    now + Duration::from_millis(remaining.unsigned_abs()).min(self.max_lease);
                let socket_addr = SocketAddr::new(host, port);
                let lease_epoch = state
                    .routes
                    .get(&route.hostname)
                    .filter(|prev| {
                        prev.deadline > now
                            && prev.version == route.installation_version
                            && prev.endpoint == socket_addr
                    })
                    .map_or_else(|| Arc::new(()), |prev| prev.lease_epoch.clone());
                let connections = state.routes.get(&route.hostname).map_or_else(
                    || Arc::new(Semaphore::new(self.max_connections_per_host)),
                    |prev| prev.connections.clone(),
                );
                if next
                    .insert(
                        route.hostname,
                        Route {
                            endpoint: socket_addr,
                            version: route.installation_version,
                            deadline,
                            lease_epoch,
                            connections,
                        },
                    )
                    .is_some()
                {
                    return Err("duplicate discovered hostname");
                }
            }

            state.routes = next;
            collect_revoked(&mut state, now)
        };

        let count = to_revoke.len();
        for scheduler in to_revoke {
            scheduler.commit(REVOKE_EVENT_ID);
        }
        Ok(count)
    }

    /// Sweep expired routes and revoke any active connections whose lease lapsed.
    pub fn sweep_expired(&self) -> usize {
        let now = Instant::now();
        let to_revoke: Vec<Box<dyn EnvoyNetworkFilterScheduler>> = {
            let mut state = self.state.lock().expect("registry lock");
            collect_revoked(&mut state, now)
        };
        let count = to_revoke.len();
        for scheduler in to_revoke {
            scheduler.commit(REVOKE_EVENT_ID);
        }
        count
    }
}

fn collect_revoked(state: &mut State, now: Instant) -> Vec<Box<dyn EnvoyNetworkFilterScheduler>> {
    let mut expired_ids = Vec::new();
    for (&conn_id, conn) in &state.active {
        let still_valid = state.routes.get(&conn.hostname).is_some_and(|r| {
            r.deadline > now
                && r.version == conn.version
                && r.endpoint == conn.endpoint
                && Arc::ptr_eq(&r.lease_epoch, &conn.lease_epoch)
        });
        if !still_valid {
            expired_ids.push(conn_id);
        }
    }
    expired_ids
        .into_iter()
        .filter_map(|id| state.active.remove(&id).map(|c| c.scheduler))
        .collect()
}

pub fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub fn valid_workspace(name: &str) -> bool {
    valid_hostname(name) && name.len() <= 19 && !name.contains('.')
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::{DiscoveredServiceRoute, ServiceRouteEndpoint};
    use std::sync::atomic::AtomicU64;

    struct TestScheduler(Arc<AtomicU64>);
    impl EnvoyNetworkFilterScheduler for TestScheduler {
        fn commit(&self, event_id: u64) {
            self.0.fetch_add(event_id, Ordering::SeqCst);
        }
    }

    fn now_ms() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    }

    fn make_snapshot(version: &str, ttl_ms: i64) -> ServiceRouteSnapshot {
        ServiceRouteSnapshot {
            revision: format!("rev-{version}"),
            routes: vec![DiscoveredServiceRoute {
                workspace: "default".into(),
                sandbox: "demo".into(),
                name: "web".into(),
                hostname: "demo.example.com".into(),
                installation_version: version.into(),
                endpoint: Some(ServiceRouteEndpoint {
                    host: "127.0.0.1".into(),
                    port: 9443,
                }),
                expires_at: openshell_core::time::timestamp_from_millis(now_ms() + ttl_ms).ok(),
                ..Default::default()
            }],
        }
    }

    #[test]
    fn renewal_keeps_connection_alive_and_version_change_revokes_it() {
        let reg = RouteRegistry::new(64, 8, Duration::from_secs(15));
        reg.replace_snapshot(make_snapshot("owner-1", 10_000), "default")
            .unwrap();

        let revoked = Arc::new(AtomicU64::new(0));
        let revoked_clone = revoked.clone();
        let _checkout = reg
            .checkout_and_register(42, "demo.example.com", || {
                Box::new(TestScheduler(revoked_clone))
            })
            .unwrap();

        assert_eq!(
            reg.replace_snapshot(make_snapshot("owner-1", 14_000), "default")
                .unwrap(),
            0
        );
        assert_eq!(revoked.load(Ordering::SeqCst), 0);

        assert_eq!(
            reg.replace_snapshot(make_snapshot("owner-2", 14_000), "default")
                .unwrap(),
            1
        );
        assert_eq!(revoked.load(Ordering::SeqCst), REVOKE_EVENT_ID);
    }

    #[test]
    fn lease_expiry_revokes_connection_during_outage() {
        let reg = RouteRegistry::new(64, 8, Duration::from_secs(15));
        reg.replace_snapshot(make_snapshot("owner-1", 50), "default")
            .unwrap();

        let revoked = Arc::new(AtomicU64::new(0));
        let revoked_clone = revoked.clone();
        let _checkout = reg
            .checkout_and_register(7, "demo.example.com", || {
                Box::new(TestScheduler(revoked_clone))
            })
            .unwrap();

        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(reg.sweep_expired(), 1);
        assert_eq!(revoked.load(Ordering::SeqCst), REVOKE_EVENT_ID);
    }
}
