// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openshell_core::proto::ServiceRouteSnapshot;
use tokio::sync::watch;
use tokio::time::Instant;

#[derive(Clone)]
pub struct Route {
    pub endpoint: SocketAddr,
    pub version: String,
    pub deadline: Instant,
    // Identity changes after a lapse, withdrawal, or installation replacement.
    pub lease_epoch: Arc<()>,
}

pub type Routes = BTreeMap<String, Route>;
pub type RouteCache = watch::Sender<Routes>;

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

/// A complete view is validated before replacement. Receipt never extends a
/// gateway's absolute expiry; a monotonic deadline prevents local clock rollback.
pub fn replace_selected(
    cache: &RouteCache,
    snapshot: ServiceRouteSnapshot,
    workspaces: &[String],
    all_workspaces: bool,
) -> Result<(), &'static str> {
    let now_ms = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "invalid system clock")?
            .as_millis(),
    )
    .map_err(|_| "invalid system clock")?;
    let now = Instant::now();
    let old = cache.borrow();
    let mut next = Routes::new();
    for route in snapshot.routes {
        if (!all_workspaces && !workspaces.contains(&route.workspace))
            || !valid_hostname(&route.hostname)
            || route.installation_version.is_empty()
        {
            return Err("invalid discovered route identity");
        }
        let endpoint = route.endpoint.ok_or("missing supervisor endpoint")?;
        let host: IpAddr = endpoint.host.parse().map_err(|_| "invalid supervisor IP")?;
        let port = u16::try_from(endpoint.port)
            .ok()
            .filter(|port| *port != 0)
            .ok_or("invalid supervisor port")?;
        let expiry = route
            .expires_at
            .as_ref()
            .and_then(|value| openshell_core::time::timestamp_to_millis(value).ok())
            .ok_or("invalid installation expiry")?;
        let remaining = expiry.saturating_sub(now_ms);
        if remaining <= 0 {
            continue;
        }
        let deadline = now + Duration::from_millis(remaining.unsigned_abs());
        let lease_epoch = old
            .get(&route.hostname)
            .filter(|previous| {
                previous.deadline > now
                    && previous.version == route.installation_version
                    && previous.endpoint == SocketAddr::new(host, port)
            })
            .map_or_else(|| Arc::new(()), |previous| previous.lease_epoch.clone());
        if next
            .insert(
                route.hostname,
                Route {
                    endpoint: SocketAddr::new(host, port),
                    version: route.installation_version,
                    deadline,
                    lease_epoch,
                },
            )
            .is_some()
        {
            return Err("duplicate discovered hostname");
        }
    }
    drop(old);
    cache.send_replace(next);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::{DiscoveredServiceRoute, ServiceRouteEndpoint};

    #[test]
    fn full_views_replace_routes_and_expired_entries_are_unusable() {
        let (cache, _) = watch::channel(Routes::new());
        let millis = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let mut snapshot = ServiceRouteSnapshot {
            revision: "opaque-revision".into(),
            routes: vec![DiscoveredServiceRoute {
                workspace: "default".into(),
                hostname: "enh47uqyj7bpyttz.example.com".into(),
                installation_version: "owner-1".into(),
                endpoint: Some(ServiceRouteEndpoint {
                    host: "127.0.0.1".into(),
                    port: 9443,
                }),
                expires_at: openshell_core::time::timestamp_from_millis(millis + 30_000).ok(),
                ..Default::default()
            }],
        };
        let scopes = vec!["default".into()];
        replace_selected(&cache, snapshot.clone(), &scopes, false).unwrap();
        let host = &snapshot.routes[0].hostname;
        assert!(cache.borrow().contains_key(host));
        assert!(!cache.borrow().contains_key("unknown.example.com"));
        let epoch = cache.borrow()[host].lease_epoch.clone();
        replace_selected(&cache, snapshot.clone(), &scopes, false).unwrap();
        assert!(Arc::ptr_eq(&epoch, &cache.borrow()[host].lease_epoch));
        replace_selected(&cache, ServiceRouteSnapshot::default(), &scopes, false).unwrap();
        assert!(cache.borrow().is_empty());
        replace_selected(&cache, snapshot.clone(), &scopes, false).unwrap();
        assert!(!Arc::ptr_eq(&epoch, &cache.borrow()[host].lease_epoch));
        snapshot.routes[0].expires_at =
            openshell_core::time::timestamp_from_millis(millis - 1).ok();
        replace_selected(&cache, snapshot, &scopes, false).unwrap();
        assert!(cache.borrow().is_empty());
    }
}
