// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Builder for Device Config State Change [5019] events.

use crate::builders::{CommonFields, ContextRef};
use crate::enums::{SecurityLevelId, StateId};
use crate::events::EventClass;
use crate::events::{DeviceConfigStateChangeEvent, OcsfEvent};

/// Builder for Device Config State Change [5019] events.
pub struct ConfigStateChangeBuilder<'a> {
    ctx: ContextRef<'a>,
    common: CommonFields,
    state_id: Option<StateId>,
    state_label: Option<String>,
    security_level: Option<SecurityLevelId>,
}

impl<'a> ConfigStateChangeBuilder<'a> {
    #[must_use]
    pub fn new(ctx: impl Into<ContextRef<'a>>) -> Self {
        Self {
            ctx: ctx.into(),
            common: CommonFields::default(),
            state_id: None,
            state_label: None,
            security_level: None,
        }
    }

    /// Set state with a custom label (OCSF `state_id` + display label).
    #[must_use]
    pub fn state(mut self, id: StateId, label: &str) -> Self {
        self.state_id = Some(id);
        self.state_label = Some(label.to_string());
        self
    }

    #[must_use]
    pub fn security_level(mut self, id: SecurityLevelId) -> Self {
        self.security_level = Some(id);
        self
    }

    #[must_use]
    pub fn build(self) -> OcsfEvent {
        let base = self.ctx.base_event(
            EventClass::DeviceConfigStateChange,
            1,
            "Log", // activity_id=1 (Log)
            self.ctx
                .metadata(&["security_control", "container", "host"]),
            self.common,
        );

        OcsfEvent::DeviceConfigStateChange(DeviceConfigStateChangeEvent {
            base,
            state: self.state_id,
            state_custom_label: self.state_label,
            security_level: self.security_level,
        })
    }
}

impl_builder_setters!(ConfigStateChangeBuilder);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builders::test_sandbox_context;
    use crate::enums::{SeverityId, StatusId};

    #[test]
    fn test_config_state_change_builder() {
        let ctx = test_sandbox_context();
        let event = ConfigStateChangeBuilder::new(&ctx)
            .state(StateId::Enabled, "loaded")
            .security_level(SecurityLevelId::Secure)
            .severity(SeverityId::Informational)
            .status(StatusId::Success)
            .unmapped("policy_version", serde_json::json!("v3"))
            .unmapped("policy_hash", serde_json::json!("sha256:abc123"))
            .message("Policy reloaded successfully")
            .build();

        let json = event.to_json().unwrap();
        assert_eq!(json["class_uid"], 5019);
        assert_eq!(json["state_id"], 2);
        assert_eq!(json["security_level"], "Secure");
        assert_eq!(json["unmapped"]["policy_version"], "v3");
    }
}
