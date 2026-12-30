// SPDX-License-Identifier: Apache-2.0

//! Placement: choose nodes for one sandbox generation.
//!
//! Pure functions over the in-memory node index so placement stays off the
//! network until the chosen node atomically reserves capacity. Ranking:
//!
//! 1. only connected, non-draining nodes with room for the request whose
//!    runtime backend and fence evidence schema the scheduler validates;
//! 2. nodes with the image already cached first;
//! 3. nodes where the workspace holds less than its fair share of instances;
//! 4. tightest fit by memory, then CPU;
//! 5. node name, for determinism.
//!
//! The node daemon remains authoritative: a node that refuses the reservation
//! is skipped and the next ranked node is tried.

use std::collections::HashMap;

/// Resources required by one sandbox generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Demand {
    pub vcpus: u32,
    pub cpu_millis: u32,
    pub memory_mib: u64,
    pub disk_mib: u64,
}

/// Scheduler view of one node's current capacity and cache state.
#[derive(Clone, Debug, Default)]
pub struct NodeView {
    pub name: String,
    pub connected: bool,
    pub draining: bool,
    /// Whether the node runs a runtime backend whose fence evidence the
    /// scheduler's `EvidenceRegistry` validates.
    pub backend_supported: bool,
    pub max_instances: u32,
    pub instance_count: u32,
    pub free_vcpus: i64,
    pub free_cpu_millis: i64,
    pub free_memory_mib: i64,
    pub free_disk_mib: i64,
    pub cached_images: Vec<String>,
    pub image_references: HashMap<String, String>,
    /// Active instances and reservations per workspace on the node.
    pub workspace_counts: HashMap<String, u32>,
}

/// Per-instance host memory overhead charged beyond guest memory.
pub const ESTIMATED_OVERHEAD_MIB: u64 = 32;

impl NodeView {
    #[must_use]
    pub fn fits(&self, demand: Demand) -> bool {
        self.connected
            && self.backend_supported
            && !self.draining
            && self.instance_count < self.max_instances
            && self.free_vcpus >= i64::from(demand.vcpus)
            && self.free_cpu_millis >= i64::from(demand.cpu_millis)
            && self.free_memory_mib
                >= i64::try_from(demand.memory_mib.saturating_add(ESTIMATED_OVERHEAD_MIB))
                    .unwrap_or(i64::MAX)
            && self.free_disk_mib >= i64::try_from(demand.disk_mib).unwrap_or(i64::MAX)
    }

    #[must_use]
    pub fn has_image(&self, image: &str) -> bool {
        if let Some(digest) = self.image_references.get(image) {
            return self.cached_images.iter().any(|cached| cached == digest);
        }
        image
            .rsplit_once('@')
            .is_some_and(|(_, digest)| self.cached_images.iter().any(|cached| cached == digest))
    }

    /// Whether `workspace` already holds at least its fair share of this node's
    /// instance slots.
    #[must_use]
    pub fn over_fair_share(&self, workspace: &str) -> bool {
        let held = self.workspace_counts.get(workspace).copied().unwrap_or(0);
        let mut tenants = u32::try_from(self.workspace_counts.len()).unwrap_or(u32::MAX);
        if !self.workspace_counts.contains_key(workspace) {
            tenants = tenants.saturating_add(1);
        }
        let share = self.max_instances.div_ceil(tenants.max(1));
        held >= share
    }
}

/// Rank candidate nodes for `demand`, best first.
#[must_use]
pub fn rank(nodes: &[NodeView], demand: Demand, image: &str, workspace: &str) -> Vec<String> {
    let mut candidates = nodes
        .iter()
        .filter(|node| node.fits(demand))
        .collect::<Vec<_>>();
    candidates.sort_by_key(|node| {
        (
            !node.has_image(image),
            node.over_fair_share(workspace),
            node.free_memory_mib - i64::try_from(demand.memory_mib).unwrap_or(i64::MAX),
            node.free_cpu_millis - i64::from(demand.cpu_millis),
            node.name.clone(),
        )
    });
    candidates
        .into_iter()
        .map(|node| node.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, free_memory: i64) -> NodeView {
        NodeView {
            name: name.into(),
            connected: true,
            draining: false,
            backend_supported: true,
            max_instances: 16,
            instance_count: 0,
            free_vcpus: 16,
            free_cpu_millis: 16_000,
            free_memory_mib: free_memory,
            free_disk_mib: 100_000,
            ..NodeView::default()
        }
    }

    const DEMAND: Demand = Demand {
        vcpus: 1,
        cpu_millis: 1000,
        memory_mib: 512,
        disk_mib: 1024,
    };

    #[test]
    fn cached_images_win_then_tightest_fit() {
        let mut cached = node("cached", 8192);
        cached
            .image_references
            .insert("alpine:3".into(), "sha256:a".into());
        cached.cached_images.push("sha256:a".into());
        let tight = node("tight", 1024);
        let loose = node("loose", 4096);
        assert_eq!(
            rank(
                &[loose, tight.clone(), cached.clone()],
                DEMAND,
                "alpine:3",
                "w"
            ),
            vec!["cached", "tight", "loose"]
        );
        let mut stale = cached;
        stale
            .image_references
            .insert("alpine:3".into(), "sha256:b".into());
        assert_eq!(rank(&[stale, tight], DEMAND, "alpine:3", "w")[0], "tight");
    }

    #[test]
    fn digest_pinned_references_match_cached_digests() {
        let mut cached = node("cached", 8192);
        cached
            .cached_images
            .push(format!("sha256:{}", "c".repeat(64)));
        assert!(cached.has_image(&format!("registry/x@sha256:{}", "c".repeat(64))));
        assert!(!cached.has_image("registry/x:latest"));
    }

    #[test]
    fn nodes_without_room_or_connectivity_are_excluded() {
        let full = node("full", 300);
        let mut draining = node("draining", 8192);
        draining.draining = true;
        let mut disconnected = node("disconnected", 8192);
        disconnected.connected = false;
        let mut no_slots = node("no-slots", 8192);
        no_slots.instance_count = no_slots.max_instances;
        let mut unsupported_backend = node("unsupported-backend", 8192);
        unsupported_backend.backend_supported = false;
        let ok = node("ok", 8192);
        assert_eq!(
            rank(
                &[
                    full,
                    draining,
                    disconnected,
                    no_slots,
                    unsupported_backend,
                    ok,
                ],
                DEMAND,
                "img",
                "w"
            ),
            vec!["ok"]
        );
    }

    #[test]
    fn a_workspace_over_its_share_spreads_to_other_nodes() {
        let mut crowded = node("crowded", 2048);
        crowded.workspace_counts.insert("burst".into(), 8);
        crowded.workspace_counts.insert("other".into(), 1);
        let roomy = node("roomy", 8192);
        assert_eq!(
            rank(&[crowded.clone(), roomy.clone()], DEMAND, "img", "burst")[0],
            "roomy"
        );
        assert_eq!(
            rank(&[crowded, roomy], DEMAND, "img", "other")[0],
            "crowded"
        );
    }

    #[test]
    fn default_attempts_place_every_launch_that_ranks_one_stale_view() {
        // Launches in flight rank the same node view, which does not yet show
        // their reservations, so each finds the best-ranked nodes already full.
        let scheduling = crate::config::SchedulingConfig::default();
        let burst = scheduling.max_launches_in_flight;
        let view = (0..burst)
            .map(|index| {
                let mut one_slot_left = node(&format!("node-{index:03}"), 8192);
                one_slot_left.instance_count = one_slot_left.max_instances - 1;
                one_slot_left
            })
            .collect::<Vec<_>>();
        let mut free_slots = view
            .iter()
            .map(|node| (node.name.clone(), node.max_instances - node.instance_count))
            .collect::<HashMap<_, _>>();
        let mut failed = 0;
        for _ in 0..burst {
            let reserved = rank(&view, DEMAND, "img", "w")
                .iter()
                .take(scheduling.max_placement_attempts.max(1))
                .any(|name| {
                    let free = free_slots.get_mut(name).expect("ranked node exists");
                    let accepted = *free > 0;
                    if accepted {
                        *free -= 1;
                    }
                    accepted
                });
            if !reserved {
                failed += 1;
            }
        }
        assert_eq!(
            failed, 0,
            "launches gave up while other nodes still had room"
        );
    }
}
