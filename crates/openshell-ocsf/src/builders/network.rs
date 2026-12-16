// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Builder for Network Activity [4001] events.

use crate::builders::{CommonFields, ContextRef};
use crate::enums::{ActionId, ActivityId, DispositionId};
use crate::events::EventClass;
use crate::events::{NetworkActivityEvent, OcsfEvent};
use crate::objects::{Actor, ConnectionInfo, Endpoint, FirewallRule, NetworkTraffic};

/// Builder for Network Activity [4001] events.
pub struct NetworkActivityBuilder<'a, EndpointState = MissingNetworkEndpoint> {
    ctx: ContextRef<'a>,
    activity: ActivityId,
    activity_name: Option<String>,
    action: Option<ActionId>,
    disposition: Option<DispositionId>,
    common: CommonFields,
    src_endpoint: Option<Endpoint>,
    dst_endpoint: Option<Endpoint>,
    actor: Option<Actor>,
    firewall_rule: Option<FirewallRule>,
    connection_info: Option<ConnectionInfo>,
    time_range: Option<(i64, i64)>,
    cumulative_traffic: Option<NetworkTraffic>,
    endpoint_state: std::marker::PhantomData<EndpointState>,
}

/// Marker for a Network Activity builder without an endpoint.
pub struct MissingNetworkEndpoint;

/// Marker for a Network Activity builder with a source or destination endpoint.
pub struct HasNetworkEndpoint;

impl<'a> NetworkActivityBuilder<'a, MissingNetworkEndpoint> {
    /// Start building a Network Activity event.
    ///
    /// A Network Activity must include a source or destination endpoint before
    /// it can be built.
    ///
    /// ```compile_fail
    /// use openshell_ocsf::NetworkActivityBuilder;
    ///
    /// NetworkActivityBuilder::new(openshell_ocsf::ctx::ctx()).build();
    /// ```
    #[must_use]
    pub fn new(ctx: impl Into<ContextRef<'a>>) -> Self {
        Self {
            ctx: ctx.into(),
            activity: ActivityId::Unknown,
            activity_name: None,
            action: None,
            disposition: None,
            common: CommonFields::default(),
            src_endpoint: None,
            dst_endpoint: None,
            actor: None,
            firewall_rule: None,
            connection_info: None,
            time_range: None,
            cumulative_traffic: None,
            endpoint_state: std::marker::PhantomData,
        }
    }

    #[must_use]
    pub fn src_endpoint_addr(
        self,
        ip: std::net::IpAddr,
        port: u16,
    ) -> NetworkActivityBuilder<'a, HasNetworkEndpoint> {
        self.with_src_endpoint(Endpoint::from_ip(ip, port))
    }

    #[must_use]
    pub fn dst_endpoint(
        self,
        endpoint: Endpoint,
    ) -> NetworkActivityBuilder<'a, HasNetworkEndpoint> {
        self.with_dst_endpoint(endpoint)
    }
}

impl NetworkActivityBuilder<'_, HasNetworkEndpoint> {
    #[must_use]
    pub fn src_endpoint_addr(mut self, ip: std::net::IpAddr, port: u16) -> Self {
        self.src_endpoint = Some(Endpoint::from_ip(ip, port));
        self
    }

    #[must_use]
    pub fn dst_endpoint(mut self, endpoint: Endpoint) -> Self {
        self.dst_endpoint = Some(endpoint);
        self
    }
}

impl<'a, EndpointState> NetworkActivityBuilder<'a, EndpointState> {
    fn with_src_endpoint(
        self,
        endpoint: Endpoint,
    ) -> NetworkActivityBuilder<'a, HasNetworkEndpoint> {
        NetworkActivityBuilder {
            ctx: self.ctx,
            activity: self.activity,
            activity_name: self.activity_name,
            action: self.action,
            disposition: self.disposition,
            common: self.common,
            src_endpoint: Some(endpoint),
            dst_endpoint: self.dst_endpoint,
            actor: self.actor,
            firewall_rule: self.firewall_rule,
            connection_info: self.connection_info,
            time_range: self.time_range,
            cumulative_traffic: self.cumulative_traffic,
            endpoint_state: std::marker::PhantomData,
        }
    }

    fn with_dst_endpoint(
        self,
        endpoint: Endpoint,
    ) -> NetworkActivityBuilder<'a, HasNetworkEndpoint> {
        NetworkActivityBuilder {
            ctx: self.ctx,
            activity: self.activity,
            activity_name: self.activity_name,
            action: self.action,
            disposition: self.disposition,
            common: self.common,
            src_endpoint: self.src_endpoint,
            dst_endpoint: Some(endpoint),
            actor: self.actor,
            firewall_rule: self.firewall_rule,
            connection_info: self.connection_info,
            time_range: self.time_range,
            cumulative_traffic: self.cumulative_traffic,
            endpoint_state: std::marker::PhantomData,
        }
    }

    /// Set the connection lifetime (milliseconds since epoch).
    #[must_use]
    pub fn time_range(mut self, start_ms: i64, end_ms: i64) -> Self {
        self.time_range = Some((start_ms, end_ms));
        self
    }

    #[must_use]
    pub fn cumulative_traffic(mut self, traffic: NetworkTraffic) -> Self {
        self.cumulative_traffic = Some(traffic);
        self
    }

    #[must_use]
    pub fn activity_name(mut self, name: impl Into<String>) -> Self {
        self.activity_name = Some(name.into());
        self
    }
    #[must_use]
    pub fn connection_info(mut self, info: ConnectionInfo) -> Self {
        self.connection_info = Some(info);
        self
    }

    #[must_use]
    pub fn actor_process(mut self, process: crate::objects::Process) -> Self {
        self.actor = Some(Actor::process(process));
        self
    }

    #[must_use]
    pub fn firewall_rule(mut self, name: &str, rule_type: &str) -> Self {
        self.firewall_rule = Some(FirewallRule::new(name, rule_type));
        self
    }

    /// Set the firewall rule and the policy generation that evaluated it.
    ///
    /// Use this for allow and deny decisions so the event names the exact
    /// policy generation, not only the rule name.
    #[must_use]
    pub fn firewall_rule_at_generation(
        mut self,
        name: &str,
        rule_type: &str,
        generation: u64,
    ) -> Self {
        self.firewall_rule =
            Some(FirewallRule::new(name, rule_type).with_policy_generation(generation));
        self
    }

    /// Set a prepared firewall rule, such as one built with
    /// [`FirewallRule::with_policy_generation`] for a decision or without a
    /// generation for a rejection made before policy evaluation.
    #[must_use]
    pub fn firewall_rule_value(mut self, rule: FirewallRule) -> Self {
        self.firewall_rule = Some(rule);
        self
    }
}

impl_activity_setter!(NetworkActivityBuilder<EndpointState>);
impl_action_disposition_setters!(NetworkActivityBuilder<EndpointState>);
impl_builder_setters!(NetworkActivityBuilder<EndpointState>);

impl NetworkActivityBuilder<'_, HasNetworkEndpoint> {
    /// Finalize and return the `OcsfEvent`.
    #[must_use]
    pub fn build(self) -> OcsfEvent {
        let activity_name = self
            .activity_name
            .unwrap_or_else(|| self.activity.network_label().to_string());
        let metadata =
            self.ctx
                .metadata(&["security_control", "network_proxy", "container", "host"]);

        let mut base = self.ctx.base_event(
            EventClass::NetworkActivity,
            self.activity.as_u8(),
            &activity_name,
            metadata,
            self.common,
        );
        if let Some((start_ms, end_ms)) = self.time_range {
            base.set_time_range(start_ms, end_ms);
        }

        let mut actor = self.actor;
        self.ctx.attribute_actor(&mut actor);
        OcsfEvent::NetworkActivity(NetworkActivityEvent {
            base,
            src_endpoint: self.src_endpoint,
            dst_endpoint: self.dst_endpoint,
            proxy_endpoint: Some(self.ctx.proxy_endpoint()),
            actor,
            firewall_rule: self.firewall_rule,
            connection_info: self.connection_info,
            cumulative_traffic: self.cumulative_traffic,
            action: self.action,
            disposition: self.disposition,
            is_src_dst_assignment_known: Some(true),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builders::test_sandbox_context;
    use crate::enums::{SeverityId, StatusId};
    use crate::objects::{NetworkTraffic, Process};

    #[test]
    fn test_network_activity_builder() {
        let ctx = test_sandbox_context();
        let event = NetworkActivityBuilder::new(&ctx)
            .activity(ActivityId::Open)
            .action(ActionId::Allowed)
            .disposition(DispositionId::Allowed)
            .severity(SeverityId::Informational)
            .status(StatusId::Success)
            .dst_endpoint(Endpoint::from_domain("api.example.com", 443))
            .actor_process(Process::new("python3", 42).with_cmd_line("python3 /app/main.py"))
            .firewall_rule("default-egress", "mechanistic")
            .message("CONNECT api.example.com:443 allowed")
            .build();

        let json = event.to_json().unwrap();
        assert_eq!(json["class_uid"], 4001);
        assert_eq!(json["activity_name"], "Open");
        assert_eq!(json["action"], "Allowed");
        assert_eq!(json["disposition"], "Allowed");
        assert_eq!(json["dst_endpoint"]["domain"], "api.example.com");
        assert_eq!(json["actor"]["process"]["name"], "python3");
        assert_eq!(json["firewall_rule"]["name"], "default-egress");
        assert_eq!(json["device"]["container"]["name"], "my-sandbox");
        assert_eq!(json["device"]["hostname"], "sandbox-abc123");
        assert_eq!(json["is_src_dst_assignment_known"], true);
        assert!(
            json["firewall_rule"].get("version").is_none(),
            "decisions built without a generation leave firewall_rule.version unset"
        );
    }

    #[test]
    fn test_network_decision_records_policy_generation() {
        let ctx = test_sandbox_context();
        let event = NetworkActivityBuilder::new(&ctx)
            .activity(ActivityId::Open)
            .action(ActionId::Denied)
            .disposition(DispositionId::Blocked)
            .severity(SeverityId::Medium)
            .dst_endpoint(Endpoint::from_domain("httpbin.org", 443))
            .firewall_rule_at_generation("-", "opa", 4)
            .message("CONNECT denied httpbin.org:443")
            .build();

        let json = event.to_json().unwrap();
        assert_eq!(json["firewall_rule"]["name"], "-");
        assert_eq!(json["firewall_rule"]["type"], "opa");
        assert_eq!(json["firewall_rule"]["version"], "4");
        openshell_ocsf_validate::validate_event(&json)
            .unwrap_or_else(|e| panic!("firewall_rule.version must stay schema-valid: {e}"));
    }

    #[test]
    fn close_reports_connection_uid_lifetime_and_cumulative_traffic() {
        let ctx = test_sandbox_context();
        let event = NetworkActivityBuilder::new(&ctx)
            .activity(ActivityId::Close)
            .status(StatusId::Success)
            .dst_endpoint(Endpoint::from_domain("api.example.com", 443))
            .connection_info(ConnectionInfo::new("tcp").with_uid("conn-1"))
            .time_range(1_000, 3_500)
            .cumulative_traffic(NetworkTraffic::new(2_048, 512))
            .message("CLOSE api.example.com:443")
            .build();

        let json = event.to_json().unwrap();
        assert_eq!(json["activity_name"], "Close");
        assert_eq!(json["type_uid"], 400_102);
        assert_eq!(json["connection_info"]["uid"], "conn-1");
        assert_eq!(json["start_time"], 1_000);
        assert_eq!(json["end_time"], 3_500);
        assert_eq!(json["duration"], 2_500);
        assert_eq!(json["cumulative_traffic"]["bytes_in"], 2_048);
        assert_eq!(json["cumulative_traffic"]["bytes_out"], 512);
        assert_eq!(json["cumulative_traffic"]["bytes"], 2_560);
        assert!(json.get("traffic").is_none());
        openshell_ocsf_validate::validate_event(&json)
            .unwrap_or_else(|e| panic!("Close must be schema-valid: {e}"));
    }

    #[test]
    fn events_without_a_time_range_omit_lifetime_fields() {
        let ctx = test_sandbox_context();
        let json = NetworkActivityBuilder::new(&ctx)
            .activity(ActivityId::Open)
            .dst_endpoint(Endpoint::from_domain("api.example.com", 443))
            .connection_info(ConnectionInfo::new("tcp"))
            .build()
            .to_json()
            .unwrap();
        for field in ["start_time", "end_time", "duration", "cumulative_traffic"] {
            assert!(json.get(field).is_none(), "{field} must be omitted");
        }
        assert!(json["connection_info"].get("uid").is_none());
    }
}
