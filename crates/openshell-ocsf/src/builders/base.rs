// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Builder for Base Event [0].

use crate::builders::{CommonFields, ContextRef};
use crate::events::EventClass;
use crate::events::{BaseEvent, OcsfEvent};

/// Builder for Base Event [0] — events without a specific OCSF class.
pub struct BaseEventBuilder<'a> {
    ctx: ContextRef<'a>,
    common: CommonFields,
    activity_name: Option<String>,
}

impl<'a> BaseEventBuilder<'a> {
    #[must_use]
    pub fn new(ctx: impl Into<ContextRef<'a>>) -> Self {
        Self {
            ctx: ctx.into(),
            common: CommonFields::default(),
            activity_name: None,
        }
    }

    #[must_use]
    pub fn activity_name(mut self, name: impl Into<String>) -> Self {
        self.activity_name = Some(name.into());
        self
    }

    #[must_use]
    pub fn build(self) -> OcsfEvent {
        let activity_name = self.activity_name.as_deref().unwrap_or("Other");
        let base = self.ctx.base_event(
            EventClass::Base,
            99,
            activity_name,
            self.ctx.metadata(&["container", "host"]),
            self.common,
        );

        OcsfEvent::Base(BaseEvent { base })
    }
}

impl_builder_setters!(BaseEventBuilder);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builders::test_sandbox_context;
    use crate::enums::{SeverityId, StatusId};

    #[test]
    fn test_base_event_builder() {
        let ctx = test_sandbox_context();
        let event = BaseEventBuilder::new(&ctx)
            .severity(SeverityId::Informational)
            .status(StatusId::Success)
            .activity_name("Network Namespace Created")
            .message("Network namespace created")
            .unmapped("namespace", serde_json::json!("openshell-sandbox-abc123"))
            .unmapped("host_ip", serde_json::json!("10.42.0.1"))
            .build();

        let json = event.to_json().unwrap();
        assert_eq!(json["class_uid"], 0);
        assert_eq!(json["activity_name"], "Network Namespace Created");
        assert_eq!(json["message"], "Network namespace created");
        assert_eq!(json["unmapped"]["namespace"], "openshell-sandbox-abc123");
    }
}
