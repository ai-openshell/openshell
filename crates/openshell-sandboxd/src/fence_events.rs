// SPDX-License-Identifier: Apache-2.0

//! OCSF events for traffic the guest fence dropped.
//!
//! The fence is the host's backstop behind in-guest mediation: traffic it
//! drops is traffic that bypassed the supervisor path. Each event is
//! attributed to the instance whose TAP the traffic crossed: `device.uid` is
//! the instance id (the id the runtime gives the VM) and `device.container`
//! names the sandbox, matching how supervisor events identify the isolation
//! instance.
//!
//! Every drop window produces a Network Activity [4001] event (Refuse,
//! Denied, Blocked). A window that warrants attention, a spoofed source or an
//! instance's first egress bypass in a finding window, additionally produces
//! a Detection Finding [2004] correlated with it through
//! `metadata.correlation_uid`. Details the OCSF classes do not model (the
//! node, TAP, nft table, generation, ruleset digest, drop class, counts, and
//! window) travel under `unmapped.fence_drop`.

use openshell_ocsf::{
    ActionId, ActivityId, ConfidenceId, Container, DetectionFindingBuilder, Device, DispositionId,
    Endpoint, EventContext, EventOrigin, FindingInfo, NetworkActivityBuilder, OcsfEvent, Product,
    SeverityId, StatusId,
};
use openshell_sandboxd_common::ids::TAP_PREFIX;
use openshell_sandboxd_common::network::GuestLink;
use serde_json::json;

use crate::network::{DropClass, DropCount};

/// Product name stamped into `metadata.product`.
pub const PRODUCT_NAME: &str = "OpenShell Sandboxd";

/// Facts about the node and its fence, shared by every event of a pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FenceFacts {
    pub node_name: String,
    pub nft_table: String,
    pub ruleset_digest: String,
}

/// The instance a TAP belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceFacts {
    pub instance_id: String,
    pub sandbox_id: String,
    pub generation: String,
    pub link: GuestLink,
}

/// Drops of one class on one instance's TAP over a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DropWindow {
    pub class: DropClass,
    pub count: DropCount,
    /// Milliseconds since the Unix epoch.
    pub start_ms: i64,
    pub end_ms: i64,
    /// Earlier windows of this class whose events rate limiting withheld;
    /// their counts are included in `count`.
    pub suppressed: u64,
}

/// Why a drop window also raised a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingReason {
    /// The guest sent traffic with a source address its TAP is not bound to.
    Spoofed,
    /// The instance's first egress drop in the finding window.
    FirstEgressBypass,
}

/// Network Activity event for one drop window.
#[must_use]
pub fn drop_activity(
    fence: &FenceFacts,
    instance: &InstanceFacts,
    window: &DropWindow,
    correlation_uid: Option<&str>,
) -> OcsfEvent {
    let context = context(fence, Some(instance));
    let packets = window.count.packets;
    let event = NetworkActivityBuilder::new(&context)
        .activity(ActivityId::Refuse)
        .action(ActionId::Denied)
        .disposition(DispositionId::Blocked)
        .severity(SeverityId::Medium)
        .status(StatusId::Failure)
        .dst_endpoint(guest_endpoint(instance, window.class))
        .firewall_rule(window.class.counter_name(), "nftables")
        .log_source(log_source(fence))
        .unmapped("fence_drop", drop_details(fence, Some(instance), window))
        .message(format!(
            "guest fence dropped {packets} {} packet(s) of instance {}",
            window.class.as_str(),
            instance.instance_id
        ))
        .build();
    finish(
        event,
        &context,
        Some((instance, window.class)),
        window.end_ms,
        correlation_uid,
    )
}

/// Detection Finding raised alongside [`drop_activity`] for the same window.
#[must_use]
pub fn drop_finding(
    fence: &FenceFacts,
    instance: &InstanceFacts,
    window: &DropWindow,
    reason: FindingReason,
    correlation_uid: &str,
) -> OcsfEvent {
    let context = context(fence, Some(instance));
    let (uid_kind, title, description, confidence) = match reason {
        FindingReason::Spoofed => (
            "spoofed-source",
            "Guest Fence Dropped Spoofed Traffic",
            "A guest sent traffic with a source address its network interface is not bound to",
            ConfidenceId::High,
        ),
        FindingReason::FirstEgressBypass => (
            "egress-bypass",
            "Guest Fence Dropped Unmediated Egress",
            "A guest sent traffic around its supervisor path to a destination the fence does not allow",
            ConfidenceId::Medium,
        ),
    };
    let packets = window.count.packets.to_string();
    let event = DetectionFindingBuilder::new(&context)
        .activity(ActivityId::Open)
        .action(ActionId::Denied)
        .disposition(DispositionId::Blocked)
        .severity(SeverityId::High)
        .is_alert(true)
        .confidence(confidence)
        .finding_info(
            FindingInfo::new(
                &format!(
                    "fence-{uid_kind}:{}:{}",
                    instance.instance_id, window.start_ms
                ),
                title,
            )
            .with_desc(description),
        )
        .evidence_pairs(&[
            ("instance_id", instance.instance_id.as_str()),
            ("tap_device", instance.link.tap_device.as_str()),
            ("drop_class", window.class.as_str()),
            ("packets", packets.as_str()),
        ])
        .log_source(log_source(fence))
        .correlation_uid(correlation_uid)
        .unmapped("fence_drop", drop_details(fence, Some(instance), window))
        .message(format!("{title} on instance {}", instance.instance_id))
        .build();
    finish(
        event,
        &context,
        Some((instance, window.class)),
        window.end_ms,
        Some(correlation_uid),
    )
}

/// One node-level event standing in for drop windows deferred because the
/// node reached its per-pass event ceiling. The deferred windows' counts
/// are reported by later passes.
#[must_use]
pub fn ceiling_summary(
    fence: &FenceFacts,
    deferred_windows: u64,
    deferred_instances: u64,
    start_ms: i64,
    end_ms: i64,
) -> OcsfEvent {
    let context = context(fence, None);
    let event = NetworkActivityBuilder::new(&context)
        .activity(ActivityId::Refuse)
        .action(ActionId::Denied)
        .disposition(DispositionId::Blocked)
        .severity(SeverityId::Medium)
        .status(StatusId::Failure)
        .dst_endpoint(Endpoint::from_name(&format!("{TAP_PREFIX}*")))
        .log_source(log_source(fence))
        .unmapped(
            "fence_drop_summary",
            json!({
                "node_name": fence.node_name,
                "nft_table": fence.nft_table,
                "ruleset_digest": fence.ruleset_digest,
                "deferred_windows": deferred_windows,
                "deferred_instances": deferred_instances,
                "window_start_ms": start_ms,
                "window_end_ms": end_ms,
            }),
        )
        .message(format!(
            "guest fence drop events reached the node ceiling; {deferred_windows} window(s) of {deferred_instances} instance(s) deferred"
        ))
        .build();
    finish(event, &context, None, end_ms, None)
}

fn context(fence: &FenceFacts, instance: Option<&InstanceFacts>) -> EventContext {
    let sandbox_id = instance
        .map(|instance| instance.sandbox_id.clone())
        .unwrap_or_default();
    EventContext {
        sandbox_name: sandbox_id.clone(),
        sandbox_id,
        container_image: String::new(),
        container_image_uid: None,
        hostname: fence.node_name.clone(),
        product_version: env!("CARGO_PKG_VERSION").to_string(),
        proxy_ip: std::net::IpAddr::from([0, 0, 0, 0]),
        proxy_port: 0,
        origin: EventOrigin::Supervisor,
    }
}

/// The guest side of the dropped traffic: its TAP and, unless the source
/// was spoofed, its bound address.
fn guest_endpoint(instance: &InstanceFacts, class: DropClass) -> Endpoint {
    let mut endpoint = Endpoint::from_name(&instance.link.tap_device);
    if class != DropClass::Spoofed {
        endpoint.ip = Some(instance.link.guest_ipv4.to_string());
    }
    endpoint
}

fn log_source(fence: &FenceFacts) -> String {
    format!("nftables:inet/{}", fence.nft_table)
}

fn drop_details(
    fence: &FenceFacts,
    instance: Option<&InstanceFacts>,
    window: &DropWindow,
) -> serde_json::Value {
    let mut details = json!({
        "node_name": fence.node_name,
        "nft_table": fence.nft_table,
        "ruleset_digest": fence.ruleset_digest,
        "drop_class": window.class.as_str(),
        "packets": window.count.packets,
        "bytes": window.count.bytes,
        "window_start_ms": window.start_ms,
        "window_end_ms": window.end_ms,
        "suppressed_count": window.suppressed,
    });
    if let Some(instance) = instance {
        details["instance_id"] = json!(instance.instance_id);
        details["sandbox_id"] = json!(instance.sandbox_id);
        details["generation"] = json!(instance.generation);
        details["tap_device"] = json!(instance.link.tap_device);
        details["guest_ipv4"] = json!(instance.link.guest_ipv4.to_string());
    }
    details
}

/// Adjust what the supervisor-oriented builders assume: this producer is the
/// node daemon, observes a Linux host, has no proxy, and identifies the
/// instance as the device. The builders' profile lists are kept, as every `OpenShell`
/// producer declares them (and the vendored schemas cover only those
/// combinations); the profiles' attributes are optional.
fn finish(
    mut event: OcsfEvent,
    context: &EventContext,
    dropped_on: Option<(&InstanceFacts, DropClass)>,
    time_ms: i64,
    correlation_uid: Option<&str>,
) -> OcsfEvent {
    let instance = dropped_on.map(|(instance, _)| instance);
    let mut device = Device::linux(&context.hostname);
    device.uid = instance.map(|instance| instance.instance_id.clone());
    device.container = instance.map(|instance| Container {
        name: instance.sandbox_id.clone(),
        uid: Some(instance.sandbox_id.clone()),
        image: None,
    });
    let base = match &mut event {
        OcsfEvent::NetworkActivity(activity) => {
            activity.proxy_endpoint = None;
            if dropped_on.is_some_and(|(_, class)| class != DropClass::Ingress) {
                // The guest was the source; nothing is known of where the
                // traffic was headed.
                activity.src_endpoint = activity.dst_endpoint.take();
            }
            &mut activity.base
        }
        OcsfEvent::DetectionFinding(finding) => &mut finding.base,
        _ => unreachable!("only network activity and findings are built here"),
    };
    base.set_time(time_ms);
    base.set_device(device);
    base.metadata.product = Product {
        name: PRODUCT_NAME.to_string(),
        vendor_name: "OpenShell".to_string(),
        version: Some(context.product_version.clone()),
    };
    if let Some(uid) = correlation_uid {
        base.metadata.correlation_uid = Some(uid.to_string());
    }
    event
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn fence() -> FenceFacts {
        FenceFacts {
            node_name: "node-a".into(),
            nft_table: "openshell_sandboxd".into(),
            ruleset_digest: "a".repeat(64),
        }
    }

    pub fn instance() -> InstanceFacts {
        InstanceFacts {
            instance_id: "0123456789".into(),
            sandbox_id: "sandbox-1".into(),
            generation: "gen-1".into(),
            link: openshell_sandboxd_common::network::GuestPool::parse("10.239.0.0/22")
                .unwrap()
                .link(0, "0123456789")
                .unwrap(),
        }
    }

    fn window(class: DropClass) -> DropWindow {
        DropWindow {
            class,
            count: DropCount {
                packets: 3,
                bytes: 180,
            },
            start_ms: 1_765_000_000_000,
            end_ms: 1_765_000_005_000,
            suppressed: 2,
        }
    }

    fn json(event: &OcsfEvent) -> serde_json::Value {
        event.to_json().unwrap()
    }

    pub fn assert_valid(event: &OcsfEvent) {
        let value = json(event);
        if let Err(error) = openshell_ocsf_validate::validate_event(&value) {
            panic!("invalid OCSF event: {error}\n{value:#}");
        }
    }

    #[test]
    fn drop_activity_attributes_the_vm_and_validates() {
        for class in DropClass::ALL {
            let event = drop_activity(&fence(), &instance(), &window(class), Some("corr-1"));
            assert_valid(&event);
            let value = json(&event);
            assert_eq!(value["class_uid"], 4001);
            assert_eq!(value["activity_id"], 5);
            assert_eq!(value["action_id"], 2);
            assert_eq!(value["disposition_id"], 2);
            assert_eq!(value["severity_id"], 3);
            assert_eq!(value["device"]["uid"], "0123456789");
            assert_eq!(value["device"]["hostname"], "node-a");
            assert_eq!(value["device"]["os"]["name"], "Linux");
            assert_eq!(value["device"]["container"]["uid"], "sandbox-1");
            assert_eq!(value["metadata"]["product"]["name"], PRODUCT_NAME);
            assert_eq!(value["metadata"]["correlation_uid"], "corr-1");
            assert_eq!(
                value["metadata"]["log_source"],
                "nftables:inet/openshell_sandboxd"
            );
            assert_eq!(value["time"], 1_765_000_005_000_i64);
            assert!(value.get("proxy_endpoint").is_none());
            assert_eq!(value["firewall_rule"]["name"], class.counter_name());
            let details = &value["unmapped"]["fence_drop"];
            assert_eq!(details["drop_class"], class.as_str());
            assert_eq!(details["packets"], 3);
            assert_eq!(details["bytes"], 180);
            assert_eq!(details["suppressed_count"], 2);
            assert_eq!(details["tap_device"], "osnd0123456789");
            assert_eq!(details["generation"], "gen-1");
            assert_eq!(details["ruleset_digest"], "a".repeat(64));
            assert_eq!(details["window_start_ms"], 1_765_000_000_000_i64);
        }
    }

    #[test]
    fn guest_is_the_source_of_egress_and_the_destination_of_ingress() {
        let egress = json(&drop_activity(
            &fence(),
            &instance(),
            &window(DropClass::Egress),
            None,
        ));
        assert_eq!(egress["src_endpoint"]["ip"], "10.239.0.2");
        assert_eq!(egress["src_endpoint"]["name"], "osnd0123456789");
        assert!(egress.get("dst_endpoint").is_none());
        assert!(egress["metadata"].get("correlation_uid").is_none());

        let ingress = json(&drop_activity(
            &fence(),
            &instance(),
            &window(DropClass::Ingress),
            None,
        ));
        assert_eq!(ingress["dst_endpoint"]["ip"], "10.239.0.2");
        assert!(ingress.get("src_endpoint").is_none());

        // A spoofed source is not the bound address, so none is claimed.
        let spoofed = json(&drop_activity(
            &fence(),
            &instance(),
            &window(DropClass::Spoofed),
            None,
        ));
        assert_eq!(spoofed["src_endpoint"]["name"], "osnd0123456789");
        assert!(spoofed["src_endpoint"].get("ip").is_none());
    }

    #[test]
    fn findings_are_correlated_alerts_and_validate() {
        for (class, reason, confidence) in [
            (DropClass::Spoofed, FindingReason::Spoofed, 3),
            (DropClass::Egress, FindingReason::FirstEgressBypass, 2),
        ] {
            let event = drop_finding(&fence(), &instance(), &window(class), reason, "corr-1");
            assert_valid(&event);
            let value = json(&event);
            assert_eq!(value["class_uid"], 2004);
            assert_eq!(value["severity_id"], 4);
            assert_eq!(value["is_alert"], true);
            assert_eq!(value["confidence_id"], confidence);
            assert_eq!(value["device"]["uid"], "0123456789");
            assert_eq!(value["metadata"]["correlation_uid"], "corr-1");
            assert!(
                value["finding_info"]["uid"]
                    .as_str()
                    .unwrap()
                    .ends_with(":0123456789:1765000000000")
            );
        }
    }

    #[test]
    fn ceiling_summary_is_node_level_and_validates() {
        let event = ceiling_summary(&fence(), 40, 7, 1, 2);
        assert_valid(&event);
        let value = json(&event);
        assert!(value["device"].get("uid").is_none());
        assert!(value["device"].get("container").is_none());
        assert_eq!(
            value["unmapped"]["fence_drop_summary"]["deferred_windows"],
            40
        );
        assert_eq!(
            value["unmapped"]["fence_drop_summary"]["deferred_instances"],
            7
        );
    }
}
