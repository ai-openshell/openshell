// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Builder for Application Lifecycle [6002] events.

use crate::builders::{CommonFields, ContextRef};
use crate::enums::ActivityId;
use crate::events::EventClass;
use crate::events::{ApplicationLifecycleEvent, OcsfEvent};
use crate::objects::Product;

/// Builder for Application Lifecycle [6002] events.
pub struct AppLifecycleBuilder<'a> {
    ctx: ContextRef<'a>,
    activity: ActivityId,
    common: CommonFields,
}

impl<'a> AppLifecycleBuilder<'a> {
    #[must_use]
    pub fn new(ctx: impl Into<ContextRef<'a>>) -> Self {
        Self {
            ctx: ctx.into(),
            activity: ActivityId::Unknown,
            common: CommonFields::default(),
        }
    }

    #[must_use]
    pub fn build(self) -> OcsfEvent {
        let activity_name = self.activity.lifecycle_label().to_string();
        let base = self.ctx.base_event(
            EventClass::ApplicationLifecycle,
            self.activity.as_u8(),
            &activity_name,
            self.ctx.metadata(&["container", "host"]),
            self.common,
        );

        OcsfEvent::ApplicationLifecycle(ApplicationLifecycleEvent {
            base,
            app: Product::openshell_sandbox(&self.ctx.product_version),
        })
    }
}

impl_activity_setter!(AppLifecycleBuilder);
impl_builder_setters!(AppLifecycleBuilder);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builders::test_sandbox_context;
    use crate::enums::{SeverityId, StatusId};

    #[test]
    fn test_app_lifecycle_builder() {
        let ctx = test_sandbox_context();
        let event = AppLifecycleBuilder::new(&ctx)
            .activity(ActivityId::Reset) // Start
            .severity(SeverityId::Informational)
            .status(StatusId::Success)
            .message("Starting sandbox")
            .build();

        let json = event.to_json().unwrap();
        assert_eq!(json["class_uid"], 6002);
        assert_eq!(json["activity_name"], "Start");
        assert_eq!(json["app"]["name"], "OpenShell Sandbox Supervisor");
        assert_eq!(json["status"], "Success");
        assert!(json.get("status_detail").is_none());
    }

    #[test]
    fn test_app_lifecycle_builder_status_detail() {
        let ctx = test_sandbox_context();
        let event = AppLifecycleBuilder::new(&ctx)
            .activity(ActivityId::Fail) // Stop
            .severity(SeverityId::High)
            .status(StatusId::Failure)
            .status_detail("SupervisionEnded")
            .build();

        let json = event.to_json().unwrap();
        assert_eq!(json["activity_name"], "Stop");
        assert_eq!(json["status"], "Failure");
        assert_eq!(json["status_detail"], "SupervisionEnded");
    }
}
