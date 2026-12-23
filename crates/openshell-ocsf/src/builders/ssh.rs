// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Builder for SSH Activity [4007] events.

use crate::builders::{CommonFields, ContextRef};
use crate::enums::{ActionId, ActivityId, DispositionId};
use crate::events::EventClass;
use crate::events::{OcsfEvent, SshActivityEvent};
use crate::objects::{Actor, Endpoint};

/// Builder for SSH Activity [4007] events.
pub struct SshActivityBuilder<'a, EndpointState = MissingSshEndpoint> {
    ctx: ContextRef<'a>,
    activity: ActivityId,
    action: Option<ActionId>,
    disposition: Option<DispositionId>,
    common: CommonFields,
    src_endpoint: Option<Endpoint>,
    dst_endpoint: Option<Endpoint>,
    actor: Option<Actor>,
    endpoint_state: std::marker::PhantomData<EndpointState>,
}

/// Marker for an SSH Activity builder without a source or destination endpoint.
pub struct MissingSshEndpoint;

/// Marker for an SSH Activity builder with a source or destination endpoint.
pub struct HasSshEndpoint;

impl<'a> SshActivityBuilder<'a, MissingSshEndpoint> {
    /// Start building an SSH Activity event.
    ///
    /// An SSH Activity must identify a source or destination endpoint before it
    /// can be built.
    ///
    /// ```compile_fail
    /// use openshell_ocsf::SshActivityBuilder;
    ///
    /// SshActivityBuilder::new(openshell_ocsf::ctx::ctx()).build();
    /// ```
    #[must_use]
    pub fn new(ctx: impl Into<ContextRef<'a>>) -> Self {
        Self {
            ctx: ctx.into(),
            activity: ActivityId::Unknown,
            action: None,
            disposition: None,
            common: CommonFields::default(),
            src_endpoint: None,
            dst_endpoint: None,
            actor: None,
            endpoint_state: std::marker::PhantomData,
        }
    }
}

impl<'a, EndpointState> SshActivityBuilder<'a, EndpointState> {
    /// Set the source endpoint from an address.
    #[must_use]
    pub fn src_endpoint_addr(
        mut self,
        ip: std::net::IpAddr,
        port: u16,
    ) -> SshActivityBuilder<'a, HasSshEndpoint> {
        self.src_endpoint = Some(Endpoint::from_ip(ip, port));
        self.with_endpoint()
    }

    /// Set the destination endpoint.
    #[must_use]
    pub fn dst_endpoint(mut self, endpoint: Endpoint) -> SshActivityBuilder<'a, HasSshEndpoint> {
        self.dst_endpoint = Some(endpoint);
        self.with_endpoint()
    }

    fn with_endpoint(self) -> SshActivityBuilder<'a, HasSshEndpoint> {
        SshActivityBuilder {
            ctx: self.ctx,
            activity: self.activity,
            action: self.action,
            disposition: self.disposition,
            common: self.common,
            src_endpoint: self.src_endpoint,
            dst_endpoint: self.dst_endpoint,
            actor: self.actor,
            endpoint_state: std::marker::PhantomData,
        }
    }

    /// Set the acting process.
    #[must_use]
    pub fn actor_process(mut self, process: crate::objects::Process) -> Self {
        self.actor = Some(Actor::process(process));
        self
    }
}

impl_activity_setter!(SshActivityBuilder<EndpointState>);
impl_action_disposition_setters!(SshActivityBuilder<EndpointState>);
impl_builder_setters!(SshActivityBuilder<EndpointState>);

impl SshActivityBuilder<'_, HasSshEndpoint> {
    #[must_use]
    pub fn build(self) -> OcsfEvent {
        let activity_name = self.activity.network_label().to_string();
        let base = self.ctx.base_event(
            EventClass::SshActivity,
            self.activity.as_u8(),
            &activity_name,
            self.ctx
                .metadata(&["security_control", "container", "host"]),
            self.common,
        );

        OcsfEvent::SshActivity(SshActivityEvent {
            base,
            src_endpoint: self.src_endpoint,
            dst_endpoint: self.dst_endpoint,
            actor: self.actor,
            action: self.action,
            disposition: self.disposition,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builders::test_sandbox_context;
    use crate::enums::SeverityId;

    #[test]
    fn test_ssh_activity_builder() {
        let ctx = test_sandbox_context();
        let event = SshActivityBuilder::new(&ctx)
            .activity(ActivityId::Open)
            .action(ActionId::Allowed)
            .disposition(DispositionId::Allowed)
            .severity(SeverityId::Informational)
            .src_endpoint_addr("10.42.0.1".parse().unwrap(), 48201)
            .message("SSH handshake accepted via NSSH1")
            .build();

        let json = event.to_json().unwrap();
        assert_eq!(json["class_uid"], 4007);
    }
}
