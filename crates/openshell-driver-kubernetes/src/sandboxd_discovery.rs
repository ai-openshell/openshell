// SPDX-License-Identifier: Apache-2.0

//! Kubernetes `EndpointSlice` discovery for `openshell-sandboxd` `DaemonSet` Pods.
//!
//! Watches `discovery.k8s.io/v1` `EndpointSlice` resources matching the
//! headless `openshell-sandboxd` Service label (`kubernetes.io/service-name`) and
//! synchronizes ready Pod endpoints directly into [`NodePool`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use futures::StreamExt;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::Api;
use kube_runtime::watcher::{self, Event};
use openshell_sandboxd_scheduler::nodes::NodePool;
use tokio::sync::watch;
use tracing::{info, warn};

const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// Extract all ready endpoint `SocketAddr`s from one `EndpointSlice`.
#[must_use]
pub fn extract_ready_addresses(slice: &EndpointSlice, default_port: u16) -> Vec<SocketAddr> {
    let port = slice
        .ports
        .as_ref()
        .and_then(|ports| ports.iter().find_map(|p| p.port))
        .and_then(|port| u16::try_from(port).ok())
        .filter(|&port| port != 0)
        .unwrap_or(default_port);

    let mut addresses = Vec::new();
    for endpoint in &slice.endpoints {
        let ready = endpoint
            .conditions
            .as_ref()
            .and_then(|c| c.ready)
            .unwrap_or(true);
        if !ready {
            continue;
        }
        for raw in &endpoint.addresses {
            if let Ok(ip) = raw.parse::<IpAddr>() {
                addresses.push(SocketAddr::new(ip, port));
            }
        }
    }
    addresses
}

fn flatten_slices(slices: &BTreeMap<String, Vec<SocketAddr>>) -> Vec<SocketAddr> {
    let unique: BTreeSet<SocketAddr> = slices.values().flatten().copied().collect();
    unique.into_iter().collect()
}

/// Continuously watch `EndpointSlice` resources for `service_name` in
/// `namespace` and feed ready node addresses into `pool` until `shutdown` fires.
pub fn spawn_endpoint_slice_watcher(
    client: kube::Client,
    namespace: String,
    service_name: String,
    default_port: u16,
    pool: Arc<NodePool>,
    mut shutdown: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let api: Api<EndpointSlice> = Api::namespaced(client, &namespace);
        let config =
            watcher::Config::default().labels(&format!("{SERVICE_NAME_LABEL}={service_name}"));
        let mut stream = std::pin::pin!(watcher::watcher(api, config));
        let mut slices: BTreeMap<String, Vec<SocketAddr>> = BTreeMap::new();
        info!(
            %namespace,
            %service_name,
            default_port,
            "watching Kubernetes EndpointSlices for openshell-sandboxd daemons"
        );
        loop {
            let next = tokio::select! {
                item = stream.next() => item,
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                    continue;
                }
            };
            let Some(event) = next else {
                return;
            };
            match event {
                Ok(Event::Apply(slice)) => {
                    if let Some(name) = slice.metadata.name.clone() {
                        slices.insert(name, extract_ready_addresses(&slice, default_port));
                        pool.sync_addresses(&flatten_slices(&slices));
                    }
                }
                Ok(Event::Delete(slice)) => {
                    if let Some(name) = slice.metadata.name.as_deref() {
                        slices.remove(name);
                        pool.sync_addresses(&flatten_slices(&slices));
                    }
                }
                Ok(Event::Init) => {
                    slices.clear();
                }
                Ok(Event::InitApply(slice)) => {
                    if let Some(name) = slice.metadata.name.clone() {
                        slices.insert(name, extract_ready_addresses(&slice, default_port));
                    }
                }
                Ok(Event::InitDone) => {
                    pool.sync_addresses(&flatten_slices(&slices));
                }
                Err(error) => {
                    warn!(%namespace, %service_name, %error, "EndpointSlice watch error; retrying");
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointPort};

    #[test]
    fn extracts_only_ready_addresses_and_uses_slice_port() {
        let slice = EndpointSlice {
            address_type: "IPv4".into(),
            ports: Some(vec![EndpointPort {
                port: Some(7701),
                ..Default::default()
            }]),
            endpoints: vec![
                Endpoint {
                    addresses: vec!["10.0.0.10".into()],
                    conditions: Some(EndpointConditions {
                        ready: Some(true),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                Endpoint {
                    addresses: vec!["10.0.0.11".into()],
                    conditions: Some(EndpointConditions {
                        ready: Some(false),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                Endpoint {
                    addresses: vec!["10.0.0.12".into()],
                    conditions: None,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let addrs = extract_ready_addresses(&slice, 7700);
        assert_eq!(
            addrs,
            vec![
                "10.0.0.10:7701".parse::<SocketAddr>().unwrap(),
                "10.0.0.12:7701".parse::<SocketAddr>().unwrap(),
            ]
        );
    }
}
