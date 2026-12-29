// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OCSF v1.8.0 event class definitions.

mod api_activity;
mod app_lifecycle;
mod authentication;
pub(crate) mod base_event;
mod class;
mod config_state_change;
mod detection_finding;
mod http_activity;
mod network_activity;
mod process_activity;
pub(crate) mod serde_helpers;
mod ssh_activity;

pub use api_activity::ApiActivityEvent;
pub use app_lifecycle::ApplicationLifecycleEvent;
pub use authentication::AuthenticationEvent;
pub use base_event::{BaseEvent, BaseEventData};
pub use class::EventClass;
pub use config_state_change::DeviceConfigStateChangeEvent;
pub use detection_finding::DetectionFindingEvent;
pub use http_activity::HttpActivityEvent;
pub use network_activity::NetworkActivityEvent;
pub use process_activity::ProcessActivityEvent;
pub use ssh_activity::SshActivityEvent;

use serde::{Deserialize, Serialize};

/// Defines `OcsfEvent` and its per-variant dispatch from one list. Each
/// variant shares its name with its [`EventClass`].
macro_rules! ocsf_events {
    ($($(#[$doc:meta])* $variant:ident($event:ty),)*) => {
        /// Top-level OCSF event enum encompassing all supported event classes.
        ///
        /// Serialization delegates directly to the inner event struct (untagged).
        /// Deserialization dispatches on the `class_uid` field to select the
        /// correct variant, avoiding the ambiguity of `#[serde(untagged)]`.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum OcsfEvent {
            $($(#[$doc])* $variant($event),)*
        }

        impl Serialize for OcsfEvent {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                match self {
                    $(Self::$variant(e) => e.serialize(serializer),)*
                }
            }
        }

        impl<'de> Deserialize<'de> for OcsfEvent {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = serde_json::Value::deserialize(deserializer)?;
                let class_uid = value
                    .get("class_uid")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| serde::de::Error::missing_field("class_uid"))?;
                let class = u32::try_from(class_uid)
                    .ok()
                    .and_then(EventClass::from_uid)
                    .ok_or_else(|| {
                        serde::de::Error::custom(format!("unknown OCSF class_uid: {class_uid}"))
                    })?;
                match class {
                    $(EventClass::$variant => serde_json::from_value(value).map(Self::$variant),)*
                }
                .map_err(serde::de::Error::custom)
            }
        }

        impl OcsfEvent {
            /// Returns the OCSF event class of this event.
            #[must_use]
            pub fn class(&self) -> EventClass {
                match self {
                    $(Self::$variant(_) => EventClass::$variant,)*
                }
            }

            /// Returns the base event data common to all event classes.
            #[must_use]
            pub fn base(&self) -> &BaseEventData {
                match self {
                    $(Self::$variant(e) => &e.base,)*
                }
            }

            /// Returns mutable base data common to all event classes.
            pub(crate) fn base_mut(&mut self) -> &mut BaseEventData {
                match self {
                    $(Self::$variant(e) => &mut e.base,)*
                }
            }
        }
    };
}

ocsf_events! {
    /// Network Activity [4001]
    NetworkActivity(NetworkActivityEvent),
    /// HTTP Activity [4002]
    HttpActivity(HttpActivityEvent),
    /// SSH Activity [4007]
    SshActivity(SshActivityEvent),
    /// Process Activity [1007]
    ProcessActivity(ProcessActivityEvent),
    /// Authentication [3002]
    Authentication(AuthenticationEvent),
    /// Detection Finding [2004]
    DetectionFinding(DetectionFindingEvent),
    /// Application Lifecycle [6002]
    ApplicationLifecycle(ApplicationLifecycleEvent),
    /// Device Config State Change [5019]
    DeviceConfigStateChange(DeviceConfigStateChangeEvent),
    /// API Activity [6003]
    ApiActivity(ApiActivityEvent),
    /// Base Event [0]
    Base(BaseEvent),
}

impl OcsfEvent {
    /// Returns the OCSF `class_uid` for this event.
    #[must_use]
    pub fn class_uid(&self) -> u32 {
        self.class().uid()
    }

    /// Context-derived sandbox attribution, never request-supplied resources.
    #[must_use]
    pub fn sandbox_id(&self) -> Option<&str> {
        self.base()
            .device
            .as_ref()
            .and_then(|device| device.container.as_ref())
            .and_then(|container| container.uid.as_deref())
            .or_else(|| self.base().unmapped.as_ref()?.get("sandbox_id")?.as_str())
            .filter(|id| !id.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builders::{
        ApiActivityBuilder, AppLifecycleBuilder, AuthenticationBuilder, BaseEventBuilder,
        ConfigStateChangeBuilder, DetectionFindingBuilder, HttpActivityBuilder,
        NetworkActivityBuilder, ProcessActivityBuilder, SshActivityBuilder, test_sandbox_context,
    };
    use crate::enums::*;
    use crate::objects::*;

    /// Verify that every event class round-trips through JSON and deserializes
    /// to the correct `OcsfEvent` variant (not silently matching the wrong one).
    #[test]
    fn test_roundtrip_network_activity() {
        let ctx = test_sandbox_context();
        let event = NetworkActivityBuilder::new(&ctx)
            .activity(ActivityId::Open)
            .action(ActionId::Allowed)
            .disposition(DispositionId::Allowed)
            .severity(SeverityId::Informational)
            .dst_endpoint(Endpoint::from_domain("example.com", 443))
            .build();

        let json = serde_json::to_value(&event).unwrap();
        let deserialized: OcsfEvent = serde_json::from_value(json).unwrap();
        assert!(matches!(deserialized, OcsfEvent::NetworkActivity(_)));
        assert_eq!(deserialized.class_uid(), 4001);
    }

    #[test]
    fn test_roundtrip_http_activity() {
        let ctx = test_sandbox_context();
        let event = HttpActivityBuilder::new(&ctx)
            .activity(ActivityId::Reset)
            .action(ActionId::Allowed)
            .severity(SeverityId::Informational)
            .http_request(HttpRequest::new(
                "GET",
                Url::new("https", "example.com", "/", 443),
            ))
            .build();

        let json = serde_json::to_value(&event).unwrap();
        let deserialized: OcsfEvent = serde_json::from_value(json).unwrap();
        assert!(matches!(deserialized, OcsfEvent::HttpActivity(_)));
        assert_eq!(deserialized.class_uid(), 4002);
    }

    #[test]
    fn test_roundtrip_ssh_activity() {
        let ctx = test_sandbox_context();
        let event = SshActivityBuilder::new(&ctx)
            .activity(ActivityId::Open)
            .action(ActionId::Allowed)
            .severity(SeverityId::Informational)
            .dst_endpoint(Endpoint::from_domain("sandbox.local", 22))
            .build();

        let json = serde_json::to_value(&event).unwrap();
        let deserialized: OcsfEvent = serde_json::from_value(json).unwrap();
        assert!(matches!(deserialized, OcsfEvent::SshActivity(_)));
        assert_eq!(deserialized.class_uid(), 4007);
    }

    #[test]
    fn test_roundtrip_process_activity() {
        let ctx = test_sandbox_context();
        let event = ProcessActivityBuilder::new(&ctx)
            .activity(ActivityId::Open)
            .severity(SeverityId::Informational)
            .process(Process::new("test", 1))
            .actor_process(Process::new("openshell-sandbox", 1))
            .build();

        let json = serde_json::to_value(&event).unwrap();
        let deserialized: OcsfEvent = serde_json::from_value(json).unwrap();
        assert!(matches!(deserialized, OcsfEvent::ProcessActivity(_)));
        assert_eq!(deserialized.class_uid(), 1007);
    }

    #[test]
    fn test_roundtrip_detection_finding() {
        let ctx = test_sandbox_context();
        let event = DetectionFindingBuilder::new(&ctx)
            .severity(SeverityId::High)
            .finding_info(FindingInfo::new("test-uid", "Test Finding"))
            .build();

        let json = serde_json::to_value(&event).unwrap();
        let deserialized: OcsfEvent = serde_json::from_value(json).unwrap();
        assert!(matches!(deserialized, OcsfEvent::DetectionFinding(_)));
        assert_eq!(deserialized.class_uid(), 2004);
    }

    #[test]
    fn correlation_uid_can_be_set_on_any_event_class() {
        let ctx = test_sandbox_context();
        let mut event = AuthenticationBuilder::new(
            &ctx,
            User::other("user-1", "User"),
            Service::new("gateway"),
        )
        .status(StatusId::Success)
        .build();

        event.base_mut().metadata.correlation_uid = Some("request-123".into());

        assert_eq!(
            event.base().metadata.correlation_uid.as_deref(),
            Some("request-123")
        );
        assert_eq!(
            serde_json::to_value(&event).unwrap()["metadata"]["correlation_uid"],
            "request-123"
        );
    }

    #[test]
    fn test_roundtrip_application_lifecycle() {
        let ctx = test_sandbox_context();
        let event = AppLifecycleBuilder::new(&ctx)
            .activity(ActivityId::Reset)
            .severity(SeverityId::Informational)
            .status(StatusId::Success)
            .build();

        let json = serde_json::to_value(&event).unwrap();
        let deserialized: OcsfEvent = serde_json::from_value(json).unwrap();
        assert!(matches!(deserialized, OcsfEvent::ApplicationLifecycle(_)));
        assert_eq!(deserialized.class_uid(), 6002);
    }

    #[test]
    fn test_roundtrip_config_state_change() {
        let ctx = test_sandbox_context();
        let event = ConfigStateChangeBuilder::new(&ctx)
            .state(StateId::Enabled, "loaded")
            .severity(SeverityId::Informational)
            .build();

        let json = serde_json::to_value(&event).unwrap();
        let deserialized: OcsfEvent = serde_json::from_value(json).unwrap();
        assert!(matches!(
            deserialized,
            OcsfEvent::DeviceConfigStateChange(_)
        ));
        assert_eq!(deserialized.class_uid(), 5019);
    }

    #[test]
    fn test_roundtrip_base_event() {
        let ctx = test_sandbox_context();
        let event = BaseEventBuilder::new(&ctx)
            .severity(SeverityId::Informational)
            .message("test")
            .build();

        let json = serde_json::to_value(&event).unwrap();
        let deserialized: OcsfEvent = serde_json::from_value(json).unwrap();
        assert!(matches!(deserialized, OcsfEvent::Base(_)));
        assert_eq!(deserialized.class_uid(), 0);
    }

    #[test]
    fn test_roundtrip_api_activity_with_ai_model() {
        let ctx = test_sandbox_context();
        let event = ApiActivityBuilder::new(&ctx, "POST /v1/messages")
            .severity(SeverityId::Informational)
            .ai_model(AiModel::new("claude-3-haiku", "anthropic"))
            .build();

        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["class_uid"], 6003);
        assert_eq!(json["activity_id"], 99);
        assert_eq!(json["ai_model"]["name"], "claude-3-haiku");
        assert_eq!(json["ai_model"]["ai_provider"], "anthropic");
        assert_eq!(json["api"]["operation"], "POST /v1/messages");
        assert!(json.get("api_operation").is_none());
        assert!(json.get("actor").is_some());
        assert!(json.get("src_endpoint").is_some());
        assert!(
            json["metadata"]["profiles"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == "ai_operation")
        );

        let deserialized: OcsfEvent = serde_json::from_value(json).unwrap();
        assert!(matches!(deserialized, OcsfEvent::ApiActivity(_)));
        assert_eq!(deserialized.class_uid(), 6003);
        assert!(deserialized.base().ai_model.is_some());
    }

    #[test]
    fn test_roundtrip_authentication() {
        let ctx = test_sandbox_context();
        let event = AuthenticationBuilder::new(
            &ctx,
            User::unidentified(),
            Service::new("openshell-gateway"),
        )
        .build();

        let json = serde_json::to_value(&event).unwrap();
        let deserialized: OcsfEvent = serde_json::from_value(json).unwrap();
        assert!(matches!(deserialized, OcsfEvent::Authentication(_)));
        assert_eq!(deserialized.class_uid(), 3002);
    }

    #[test]
    fn test_deserialize_unknown_class_uid_errors() {
        let json = serde_json::json!({"class_uid": 9999});
        let result = serde_json::from_value::<OcsfEvent>(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_deserialize_missing_class_uid_errors() {
        let json = serde_json::json!({"severity_id": 1});
        let result = serde_json::from_value::<OcsfEvent>(json);
        assert!(result.is_err());
    }
}
