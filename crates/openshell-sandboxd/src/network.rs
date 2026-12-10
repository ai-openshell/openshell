// SPDX-License-Identifier: Apache-2.0

//! Guest network devices and the node's host network fence.
//!
//! Each instance gets a TAP device named `osnd<instance_id>` configured as the
//! host end of a point-to-point `/30`. One nftables table (`inet <table>`)
//! fences every guest:
//!
//! - traffic from a TAP must carry that TAP's bound guest address
//!   (anti-spoofing), must be TCP, and must be addressed — as originally
//!   addressed, before any service DNAT — to an allowed supervisor endpoint;
//!   everything else from guests is dropped, whether forwarded or addressed
//!   to the node itself;
//! - traffic to a TAP is accepted only as part of a connection the guest
//!   opened; the node and other guests cannot open connections into a guest;
//! - forwarded guest traffic is masqueraded to the node address.
//!
//! Replies to guests must route through the main table, where the TAP routes
//! live. CNIs that add source-based policy routing per pod (the AWS VPC CNI
//! sends everything from a pod through its ENI's table) would otherwise send
//! a supervisor's replies off the node, so installing the fence also ensures
//! a `to <guest pool> lookup main` rule ahead of such rules.
//!
//! The installed table is read back from the kernel and reduced to a
//! normalized digest of its chains and the supervisor endpoint set (dynamic
//! per-instance bindings are verified separately). Evidence for an instance is
//! produced only from that read-back, and the live table is re-verified before
//! each boot and periodically while instances run.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::Command;

use openshell_sandboxd_common::fence::NetworkFenceEvidence;
use openshell_sandboxd_common::ids::TAP_PREFIX;
use openshell_sandboxd_common::network::GuestLink;
use serde_json::Value;

#[derive(Debug, thiserror::Error)]
pub enum FenceError {
    #[error("{tool} failed: {message}")]
    Tool { tool: &'static str, message: String },
    #[error("the live fence does not match the installed fence: {0}")]
    Drift(String),
    #[error("guest networking is disabled on this node")]
    Disabled,
}

/// What the live table proves, read back from the kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveFence {
    pub ruleset_digest: String,
    pub bindings: BTreeSet<(String, Ipv4Addr)>,
    pub egress_allow: BTreeSet<SocketAddr>,
    pub taps: BTreeSet<String>,
}

/// Node-level fence operations. Implemented with `ip` and `nft`; tests of the
/// node state machine substitute a recording implementation.
pub trait GuestNetwork: Send + Sync {
    /// Install or replace the fence table with exactly `endpoints` allowed,
    /// keeping the bindings of `active` links.
    fn install(
        &self,
        endpoints: &[SocketAddr],
        active: &[GuestLink],
    ) -> Result<LiveFence, FenceError>;
    /// Create the TAP of `link` and bind it to the guest address.
    fn attach(&self, link: &GuestLink, owner: Option<(u32, u32)>) -> Result<(), FenceError>;
    /// Remove the binding and the TAP. Idempotent.
    fn detach(&self, link: &GuestLink) -> Result<(), FenceError>;
    /// Read the live fence back.
    fn read(&self) -> Result<LiveFence, FenceError>;
    fn table(&self) -> &str;
}

/// Runtime-neutral host network fence evidence for one instance from a live
/// read-back; `None` when the live fence does not cover the instance exactly.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn network_evidence_for(
    live: &LiveFence,
    baseline_digest: &str,
    table: &str,
    node_name: &str,
    instance_id: &str,
    generation: &str,
    link: &GuestLink,
    endpoints: &[SocketAddr],
) -> Option<NetworkFenceEvidence> {
    let bound = live
        .bindings
        .contains(&(link.tap_device.clone(), link.guest_ipv4));
    let endpoints = endpoints.iter().copied().collect::<BTreeSet<_>>();
    let complete = live.ruleset_digest == baseline_digest
        && bound
        && live.taps.contains(&link.tap_device)
        && endpoints.is_subset(&live.egress_allow)
        && live.egress_allow == endpoints;
    complete.then(|| NetworkFenceEvidence {
        generation: generation.to_string(),
        instance_id: instance_id.to_string(),
        node_name: node_name.to_string(),
        network_device_count: 1,
        tap_device: link.tap_device.clone(),
        guest_mac: link.guest_mac.clone(),
        guest_ipv4: link.guest_ipv4.to_string(),
        host_ipv4: link.host_ipv4.to_string(),
        prefix_len: link.prefix_len,
        nft_table: table.to_string(),
        ruleset_digest: live.ruleset_digest.clone(),
        guest_binding: true,
        ingress_default_drop: true,
        egress_default_drop: true,
        guest_to_host_drop: true,
        egress_allow: endpoints.iter().map(ToString::to_string).collect(),
    })
}

/// Render the fence table.
#[must_use]
pub fn render_table(
    table: &str,
    endpoints: &[SocketAddr],
    masquerade: bool,
    active: &[GuestLink],
) -> String {
    let mut endpoint_elements = endpoints
        .iter()
        .filter_map(|endpoint| match endpoint {
            SocketAddr::V4(endpoint) => Some(format!("{} . {}", endpoint.ip(), endpoint.port())),
            SocketAddr::V6(_) => None,
        })
        .collect::<Vec<_>>();
    endpoint_elements.sort();
    let endpoint_set = if endpoint_elements.is_empty() {
        String::new()
    } else {
        format!("elements = {{ {} }}", endpoint_elements.join(", "))
    };
    let mut bindings = active
        .iter()
        .map(|link| format!("\"{}\" . {}", link.tap_device, link.guest_ipv4))
        .collect::<Vec<_>>();
    bindings.sort();
    let binding_set = if bindings.is_empty() {
        String::new()
    } else {
        format!("elements = {{ {} }}", bindings.join(", "))
    };
    let masquerade_chain = if masquerade {
        format!(
            "  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    iifname \"{TAP_PREFIX}*\" masquerade\n  }}\n"
        )
    } else {
        String::new()
    };
    format!(
        "table inet {table} {{\n\
  set guest_bindings {{\n    type ifname . ipv4_addr\n    {binding_set}\n  }}\n\
  set supervisor_endpoints {{\n    type ipv4_addr . inet_service\n    {endpoint_set}\n  }}\n\
  counter spoofed_drop {{\n  }}\n\
  counter egress_drop {{\n  }}\n\
  counter ingress_drop {{\n  }}\n\
  chain guest_source {{\n\
    meta nfproto != ipv4 counter name \"egress_drop\" drop\n\
    iifname . ip saddr != @guest_bindings counter name \"spoofed_drop\" drop\n\
  }}\n\
  chain prerouting {{\n    type filter hook prerouting priority raw - 10; policy accept;\n    iifname \"{TAP_PREFIX}*\" jump guest_source\n  }}\n\
  chain guest_egress {{\n\
    meta nfproto != ipv4 counter name \"egress_drop\" drop\n\
    iifname . ip saddr != @guest_bindings counter name \"spoofed_drop\" drop\n\
    meta l4proto tcp ct original ip daddr . ct original proto-dst @supervisor_endpoints accept\n\
    counter name \"egress_drop\" drop\n\
  }}\n\
  chain guest_ingress {{\n\
    ct state established,related accept\n\
    counter name \"ingress_drop\" drop\n\
  }}\n\
  chain input {{\n    type filter hook input priority filter - 10; policy accept;\n    iifname \"{TAP_PREFIX}*\" jump guest_egress\n  }}\n\
  chain forward {{\n    type filter hook forward priority filter - 10; policy accept;\n    iifname \"{TAP_PREFIX}*\" jump guest_egress\n    oifname \"{TAP_PREFIX}*\" jump guest_ingress\n  }}\n\
  chain output {{\n    type filter hook output priority filter - 10; policy accept;\n    oifname \"{TAP_PREFIX}*\" jump guest_ingress\n  }}\n\
{masquerade_chain}}}\n"
    )
}

/// Reduce `nft -j list table` output to the fence's static structure: chains
/// and rules without handles or counter values, plus the supervisor set.
/// Returns the canonical JSON and the parsed dynamic parts.
pub fn normalize_listing(listing: &str, table: &str) -> Result<(Vec<u8>, LiveFence), FenceError> {
    let parsed: Value = serde_json::from_str(listing).map_err(|error| FenceError::Tool {
        tool: "nft",
        message: format!("unreadable JSON listing: {error}"),
    })?;
    let items = parsed
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| FenceError::Drift("listing has no nftables array".into()))?;
    let mut canonical = Vec::new();
    let mut bindings = BTreeSet::new();
    let mut egress_allow = BTreeSet::new();
    let mut saw_table = false;
    for item in items {
        let Some(object) = item.as_object() else {
            continue;
        };
        if let Some(table_item) = object.get("table") {
            saw_table = table_item.get("name").and_then(Value::as_str) == Some(table);
            continue;
        }
        if let Some(set) = object.get("set") {
            let name = set.get("name").and_then(Value::as_str).unwrap_or_default();
            let elements = set
                .get("elem")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            match name {
                "guest_bindings" => {
                    for element in elements {
                        if let Some((tap, address)) = concat_pair(&element)
                            && let Ok(address) = address.parse()
                        {
                            bindings.insert((tap, address));
                        }
                    }
                    canonical.push(serde_json::json!({"set": "guest_bindings"}));
                }
                "supervisor_endpoints" => {
                    for element in elements {
                        if let Some((address, port)) = concat_pair(&element)
                            && let Ok(endpoint) = format!("{address}:{port}").parse()
                        {
                            egress_allow.insert(endpoint);
                        }
                    }
                    canonical.push(serde_json::json!({
                        "set": "supervisor_endpoints",
                        "elem": egress_allow.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    }));
                }
                other => canonical.push(serde_json::json!({"set": other})),
            }
            continue;
        }
        if let Some(chain) = object.get("chain") {
            let mut chain = chain.clone();
            strip_volatile(&mut chain);
            canonical.push(serde_json::json!({"chain": chain}));
            continue;
        }
        if let Some(rule) = object.get("rule") {
            let mut rule = rule.clone();
            strip_volatile(&mut rule);
            canonical.push(serde_json::json!({"rule": rule}));
        }
    }
    if !saw_table {
        return Err(FenceError::Drift(format!("table {table} is missing")));
    }
    canonical.sort_by_key(ToString::to_string);
    let bytes =
        serde_json::to_vec(&canonical).map_err(|error| FenceError::Drift(error.to_string()))?;
    let digest =
        openshell_crypto::sha256(&bytes).map_err(|error| FenceError::Drift(error.to_string()))?;
    Ok((
        bytes,
        LiveFence {
            ruleset_digest: hex::encode(digest),
            bindings,
            egress_allow,
            taps: BTreeSet::new(),
        },
    ))
}

fn concat_pair(element: &Value) -> Option<(String, String)> {
    let parts = element.get("concat")?.as_array()?;
    let text = |value: &Value| -> Option<String> {
        value
            .as_str()
            .map(str::to_string)
            .or_else(|| value.as_u64().map(|number| number.to_string()))
    };
    Some((text(parts.first()?)?, text(parts.get(1)?)?))
}

fn strip_volatile(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("handle");
            if let Some(counter) = map.get_mut("counter")
                && counter.is_object()
            {
                *counter = Value::Null;
            }
            for nested in map.values_mut() {
                strip_volatile(nested);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_volatile(item);
            }
        }
        _ => {}
    }
}

/// Priority of the guest pool routing rule. It must sort before the AWS VPC
/// CNI's per-pod rules (512 and up).
pub const GUEST_ROUTE_RULE_PREF: u32 = 510;

/// Whether an `ip rule show` listing already routes `guest_pool` through the
/// main table at [`GUEST_ROUTE_RULE_PREF`].
#[must_use]
pub fn has_guest_route_rule(listing: &str, guest_pool: &str) -> bool {
    let prefix = format!("{GUEST_ROUTE_RULE_PREF}:");
    let selector = format!("to {guest_pool} lookup main");
    listing.lines().any(|line| {
        let line = line.trim();
        line.starts_with(&prefix)
            && line
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .ends_with(&selector)
    })
}

/// `ip`/`nft` implementation.
pub struct KernelNetwork {
    table: String,
    masquerade: bool,
    guest_pool: String,
    ip: String,
    nft: String,
}

impl KernelNetwork {
    #[must_use]
    pub fn new(table: String, masquerade: bool, guest_pool: String) -> Self {
        Self {
            table,
            masquerade,
            guest_pool,
            ip: "ip".into(),
            nft: "nft".into(),
        }
    }

    fn ensure_guest_route_rule(&self) -> Result<(), FenceError> {
        let listing = Self::run(
            "ip",
            Command::new(&self.ip).args(["-4", "rule", "show"]),
            None,
        )?;
        if has_guest_route_rule(&listing, &self.guest_pool) {
            return Ok(());
        }
        let pref = GUEST_ROUTE_RULE_PREF.to_string();
        Self::run(
            "ip",
            Command::new(&self.ip).args([
                "-4",
                "rule",
                "add",
                "to",
                &self.guest_pool,
                "lookup",
                "main",
                "pref",
                &pref,
            ]),
            None,
        )?;
        Ok(())
    }

    fn run(
        tool: &'static str,
        command: &mut Command,
        input: Option<&str>,
    ) -> Result<String, FenceError> {
        use std::io::Write as _;
        command
            .stdin(if input.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = command.spawn().map_err(|error| FenceError::Tool {
            tool,
            message: error.to_string(),
        })?;
        if let Some(input) = input
            && let Some(mut stdin) = child.stdin.take()
        {
            stdin
                .write_all(input.as_bytes())
                .map_err(|error| FenceError::Tool {
                    tool,
                    message: error.to_string(),
                })?;
        }
        let output = child.wait_with_output().map_err(|error| FenceError::Tool {
            tool,
            message: error.to_string(),
        })?;
        if !output.status.success() {
            return Err(FenceError::Tool {
                tool,
                message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn live_taps() -> BTreeSet<String> {
        std::fs::read_dir("/sys/class/net")
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter_map(|entry| entry.file_name().into_string().ok())
                    .filter(|name| name.starts_with(TAP_PREFIX))
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl GuestNetwork for KernelNetwork {
    fn install(
        &self,
        endpoints: &[SocketAddr],
        active: &[GuestLink],
    ) -> Result<LiveFence, FenceError> {
        // Replace atomically: one nft transaction deletes and recreates the
        // table, so there is no window without a fence.
        let exists = Self::run(
            "nft",
            Command::new(&self.nft).args(["list", "table", "inet", &self.table]),
            None,
        )
        .is_ok();
        let mut script = String::new();
        if exists {
            use std::fmt::Write as _;
            let _ = writeln!(script, "delete table inet {}", self.table);
        }
        script.push_str(&render_table(
            &self.table,
            endpoints,
            self.masquerade,
            active,
        ));
        Self::run(
            "nft",
            Command::new(&self.nft).args(["-f", "-"]),
            Some(&script),
        )?;
        self.ensure_guest_route_rule()?;
        self.read()
    }

    fn attach(&self, link: &GuestLink, owner: Option<(u32, u32)>) -> Result<(), FenceError> {
        if Self::live_taps().contains(&link.tap_device) {
            self.detach(link)?;
        }
        // One `ip` process for the device and one `nft` transaction for the
        // binding keep attachment cheap under launch bursts.
        let ownership = owner
            .map(|(uid, gid)| format!(" user {uid} group {gid}"))
            .unwrap_or_default();
        let batch = format!(
            "tuntap add dev {tap} mode tap{ownership}\naddr add {cidr} dev {tap}\nlink set dev {tap} up\n",
            tap = link.tap_device,
            cidr = link.host_cidr(),
        );
        Self::run(
            "ip",
            Command::new(&self.ip).args(["-batch", "-"]),
            Some(&batch),
        )?;
        Self::run(
            "nft",
            Command::new(&self.nft).args(["-f", "-"]),
            Some(&format!(
                "add element inet {} guest_bindings {{ \"{}\" . {} }}\n",
                self.table, link.tap_device, link.guest_ipv4
            )),
        )?;
        Ok(())
    }

    fn detach(&self, link: &GuestLink) -> Result<(), FenceError> {
        let _ = Self::run(
            "nft",
            Command::new(&self.nft).args(["-f", "-"]),
            Some(&format!(
                "delete element inet {} guest_bindings {{ \"{}\" . {} }}\n",
                self.table, link.tap_device, link.guest_ipv4
            )),
        );
        if Self::live_taps().contains(&link.tap_device) {
            Self::run(
                "ip",
                Command::new(&self.ip).args(["link", "del", "dev", &link.tap_device]),
                None,
            )?;
        }
        Ok(())
    }

    fn read(&self) -> Result<LiveFence, FenceError> {
        let listing = Self::run(
            "nft",
            Command::new(&self.nft).args(["-j", "list", "table", "inet", &self.table]),
            None,
        )?;
        let (_, mut live) = normalize_listing(&listing, &self.table)?;
        live.taps = Self::live_taps();
        Ok(live)
    }

    fn table(&self) -> &str {
        &self.table
    }
}

/// Guest networking for nodes that cannot create network devices.
///
/// For example an unprivileged development host. Only capability-probe
/// instances, which have no NIC, can run; sandbox instances are refused
/// because no fence evidence can be produced.
pub struct DisabledNetwork;

impl GuestNetwork for DisabledNetwork {
    fn install(&self, _: &[SocketAddr], _: &[GuestLink]) -> Result<LiveFence, FenceError> {
        Err(FenceError::Disabled)
    }
    fn attach(&self, _: &GuestLink, _: Option<(u32, u32)>) -> Result<(), FenceError> {
        Err(FenceError::Disabled)
    }
    fn detach(&self, _: &GuestLink) -> Result<(), FenceError> {
        Ok(())
    }
    fn read(&self) -> Result<LiveFence, FenceError> {
        Err(FenceError::Disabled)
    }
    fn table(&self) -> &'static str {
        "disabled"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link() -> GuestLink {
        openshell_sandboxd_common::network::GuestPool::parse("10.239.0.0/22")
            .unwrap()
            .link(0, "0123456789")
            .unwrap()
    }

    #[test]
    fn rendered_table_is_default_deny_with_supervisor_only_egress() {
        let endpoints = vec!["10.96.0.10:7443".parse().unwrap()];
        let table = render_table("openshell_sandboxd", &endpoints, true, &[link()]);
        assert!(table.contains("elements = { 10.96.0.10 . 7443 }"));
        assert!(table.contains("elements = { \"osnd0123456789\" . 10.239.0.2 }"));
        assert!(
            table.contains(
                "iifname . ip saddr != @guest_bindings counter name \"spoofed_drop\" drop"
            )
        );
        assert!(
            table.contains(
                "ct original ip daddr . ct original proto-dst @supervisor_endpoints accept"
            )
        );
        // Both guest chains end in an unconditional drop.
        for chain in ["guest_egress", "guest_ingress"] {
            let body = table.split(&format!("chain {chain} {{")).nth(1).unwrap();
            let body = body.split('}').next().unwrap();
            assert!(body.trim().lines().last().unwrap().trim().ends_with("drop"));
            assert!(!body.trim().lines().last().unwrap().contains("ct "));
        }
        // Guest traffic to the node itself goes through the same egress chain.
        assert!(table.contains("type filter hook input priority filter - 10; policy accept;\n    iifname \"osnd*\" jump guest_egress"));
        assert!(table.contains("masquerade"));
        assert!(!render_table("openshell_sandboxd", &endpoints, false, &[]).contains("masquerade"));
    }

    fn listing(counter_packets: u64, handle: u64, endpoint_port: u64) -> String {
        serde_json::json!({"nftables": [
            {"metainfo": {"version": "1.0.9"}},
            {"table": {"family": "inet", "name": "openshell_sandboxd", "handle": handle}},
            {"set": {"family": "inet", "name": "guest_bindings", "table": "openshell_sandboxd", "type": ["ifname", "ipv4_addr"], "handle": handle,
                "elem": [{"concat": ["osnd0123456789", "10.239.0.2"]}]}},
            {"set": {"family": "inet", "name": "supervisor_endpoints", "table": "openshell_sandboxd", "type": ["ipv4_addr", "inet_service"], "handle": handle,
                "elem": [{"concat": ["10.96.0.10", endpoint_port]}]}},
            {"chain": {"family": "inet", "table": "openshell_sandboxd", "name": "guest_egress", "handle": handle}},
            {"rule": {"family": "inet", "table": "openshell_sandboxd", "chain": "guest_egress", "handle": handle + 1,
                "expr": [{"counter": {"packets": counter_packets, "bytes": counter_packets * 60}}, {"drop": null}]}}
        ]})
        .to_string()
    }

    #[test]
    fn guest_route_rule_is_detected_only_at_its_priority_and_pool() {
        let eks = "0:\tfrom all lookup local\n510:\tfrom all to 10.239.0.0/20 lookup main\n512:\tfrom all to 100.146.75.160 lookup main\n1536:\tfrom 100.146.75.160 lookup 2\n32766:\tfrom all lookup main\n";
        assert!(has_guest_route_rule(eks, "10.239.0.0/20"));
        assert!(!has_guest_route_rule(eks, "10.240.0.0/20"));
        let gke = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n";
        assert!(!has_guest_route_rule(gke, "10.239.0.0/20"));
        let other_pref = "511:\tfrom all to 10.239.0.0/20 lookup main\n";
        assert!(!has_guest_route_rule(other_pref, "10.239.0.0/20"));
        let other_table = "510:\tfrom all to 10.239.0.0/20 lookup 2\n";
        assert!(!has_guest_route_rule(other_table, "10.239.0.0/20"));
    }

    #[test]
    fn normalized_digest_ignores_handles_counters_and_bindings_but_not_rules() {
        let (_, first) = normalize_listing(&listing(0, 5, 7443), "openshell_sandboxd").unwrap();
        let (_, second) = normalize_listing(&listing(99, 77, 7443), "openshell_sandboxd").unwrap();
        assert_eq!(first.ruleset_digest, second.ruleset_digest);
        assert_eq!(
            first.bindings,
            BTreeSet::from([("osnd0123456789".to_string(), Ipv4Addr::new(10, 239, 0, 2))])
        );
        assert_eq!(
            first.egress_allow,
            BTreeSet::from(["10.96.0.10:7443".parse().unwrap()])
        );
        let (_, changed) = normalize_listing(&listing(0, 5, 8443), "openshell_sandboxd").unwrap();
        assert_ne!(first.ruleset_digest, changed.ruleset_digest);
        assert!(normalize_listing(&listing(0, 5, 7443), "other_table").is_err());
    }

    #[test]
    fn evidence_requires_binding_device_baseline_and_exact_endpoints() {
        let link = link();
        let endpoints: Vec<SocketAddr> = vec!["10.96.0.10:7443".parse().unwrap()];
        let live = LiveFence {
            ruleset_digest: "b".repeat(64),
            bindings: BTreeSet::from([(link.tap_device.clone(), link.guest_ipv4)]),
            egress_allow: endpoints.iter().copied().collect(),
            taps: BTreeSet::from([link.tap_device.clone()]),
        };
        let baseline = "b".repeat(64);
        let evidence = network_evidence_for(
            &live,
            &baseline,
            "openshell_sandboxd",
            "node-a",
            "0123456789",
            "gen-1",
            &link,
            &endpoints,
        )
        .unwrap();
        evidence.check("gen-1", "0123456789", &endpoints).unwrap();

        let mut drifted = live.clone();
        drifted.ruleset_digest = "c".repeat(64);
        assert!(
            network_evidence_for(
                &drifted,
                &baseline,
                "openshell_sandboxd",
                "node-a",
                "0123456789",
                "gen-1",
                &link,
                &endpoints
            )
            .is_none()
        );
        let mut unbound = live.clone();
        unbound.bindings.clear();
        assert!(
            network_evidence_for(
                &unbound,
                &baseline,
                "openshell_sandboxd",
                "node-a",
                "0123456789",
                "gen-1",
                &link,
                &endpoints
            )
            .is_none()
        );
        let mut no_device = live.clone();
        no_device.taps.clear();
        assert!(
            network_evidence_for(
                &no_device,
                &baseline,
                "openshell_sandboxd",
                "node-a",
                "0123456789",
                "gen-1",
                &link,
                &endpoints
            )
            .is_none()
        );
        let mut wider = live;
        wider.egress_allow.insert("1.1.1.1:443".parse().unwrap());
        assert!(
            network_evidence_for(
                &wider,
                &baseline,
                "openshell_sandboxd",
                "node-a",
                "0123456789",
                "gen-1",
                &link,
                &endpoints
            )
            .is_none()
        );
    }
}
