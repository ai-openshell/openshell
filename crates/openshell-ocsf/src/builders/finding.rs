// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Builder for Detection Finding [2004] events.

use crate::builders::{CommonFields, ContextRef, EventOrigin};
use crate::enums::{ActionId, ActivityId, ConfidenceId, DispositionId, SeverityId};
use crate::events::EventClass;
use crate::events::{DetectionFindingEvent, OcsfEvent};
use crate::objects::{Evidence, FindingInfo, Remediation};

/// Builder for Detection Finding [2004] events.
pub struct DetectionFindingBuilder<'a> {
    ctx: ContextRef<'a>,
    activity: ActivityId,
    common: CommonFields,
    action: Option<ActionId>,
    disposition: Option<DispositionId>,
    finding_info: Option<FindingInfo>,
    evidences: Vec<Evidence>,
    remediation: Option<Remediation>,
    is_alert: Option<bool>,
    confidence: Option<ConfidenceId>,
    correlation_uid: Option<String>,
}

impl<'a> DetectionFindingBuilder<'a> {
    #[must_use]
    pub fn new(ctx: impl Into<ContextRef<'a>>) -> Self {
        Self {
            ctx: ctx.into(),
            activity: ActivityId::Open,
            common: CommonFields {
                severity: SeverityId::Medium,
                ..CommonFields::default()
            },
            action: None,
            disposition: None,
            finding_info: None,
            evidences: Vec::new(),
            remediation: None,
            is_alert: None,
            confidence: None,
            correlation_uid: None,
        }
    }

    #[must_use]
    pub fn finding_info(mut self, info: FindingInfo) -> Self {
        self.finding_info = Some(info);
        self
    }
    #[must_use]
    pub fn is_alert(mut self, alert: bool) -> Self {
        self.is_alert = Some(alert);
        self
    }
    #[must_use]
    pub fn confidence(mut self, id: ConfidenceId) -> Self {
        self.confidence = Some(id);
        self
    }

    /// Set the identifier shared by events about the same incident.
    #[must_use]
    pub fn correlation_uid(mut self, uid: impl Into<String>) -> Self {
        self.correlation_uid = Some(uid.into());
        self
    }

    /// Add a remediation description.
    #[must_use]
    pub fn remediation(mut self, desc: &str) -> Self {
        self.remediation = Some(Remediation::new(desc));
        self
    }

    /// Add evidence from multiple pairs.
    #[must_use]
    pub fn evidence_pairs(mut self, pairs: &[(&str, &str)]) -> Self {
        self.evidences.push(Evidence::from_pairs(pairs));
        self
    }

    #[must_use]
    pub fn build(self) -> OcsfEvent {
        let activity_name = self.activity.finding_label().to_string();
        // Only supervisors describe a container on the producing device.
        let profiles: &[&str] = match self.ctx.origin {
            EventOrigin::Gateway { .. } => &["security_control", "host"],
            EventOrigin::Supervisor => &["security_control", "container", "host"],
        };
        let mut metadata = self.ctx.metadata(profiles);
        metadata.correlation_uid = self.correlation_uid;

        let base = self.ctx.base_event(
            EventClass::DetectionFinding,
            self.activity.as_u8(),
            &activity_name,
            metadata,
            self.common,
        );

        OcsfEvent::DetectionFinding(DetectionFindingEvent {
            base,
            finding_info: self
                .finding_info
                .unwrap_or_else(|| FindingInfo::new("unknown", "Unknown Finding")),
            evidences: if self.evidences.is_empty() {
                None
            } else {
                Some(self.evidences)
            },
            remediation: self.remediation,
            is_alert: self.is_alert,
            confidence: self.confidence,
            action: self.action,
            disposition: self.disposition,
        })
    }
}

impl_activity_setter!(DetectionFindingBuilder);
impl_action_disposition_setters!(DetectionFindingBuilder);
impl_builder_setters!(DetectionFindingBuilder);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builders::{test_gateway_context, test_sandbox_context};

    #[test]
    fn gateway_finding_identifies_context_sandbox_in_unmapped() {
        // Gateway-wide findings name no sandbox; MXC findings name the
        // sandbox they concern.
        for (sandbox_id, profiles) in [
            ("", serde_json::json!(["security_control", "host"])),
            ("sb-1", serde_json::json!(["security_control", "host"])),
        ] {
            let mut ctx = test_gateway_context();
            ctx.sandbox_id = sandbox_id.to_string();
            let json = DetectionFindingBuilder::new(&ctx)
                .finding_info(FindingInfo::new(
                    "cross-sandbox-access",
                    "Cross-Sandbox Access",
                ))
                .correlation_uid("6f1c2d3e-4b5a-4c6d-8e7f-9a0b1c2d3e4f")
                .build()
                .to_json()
                .unwrap();

            assert_eq!(
                json["metadata"]["correlation_uid"],
                "6f1c2d3e-4b5a-4c6d-8e7f-9a0b1c2d3e4f"
            );
            assert_eq!(json["metadata"]["profiles"], profiles, "{sandbox_id:?}");
            assert!(json["device"].get("container").is_none());
            assert!(json.get("resources").is_none());
            assert_eq!(
                json["unmapped"]["sandbox_id"].as_str(),
                (!sandbox_id.is_empty()).then_some(sandbox_id)
            );
        }
    }

    #[test]
    fn test_detection_finding_builder() {
        let ctx = test_sandbox_context();
        let event = DetectionFindingBuilder::new(&ctx)
            .activity(ActivityId::Open) // Create
            .action(ActionId::Denied)
            .disposition(DispositionId::Blocked)
            .severity(SeverityId::High)
            .is_alert(true)
            .confidence(ConfidenceId::High)
            .unmapped("source_rule", "nonce_replay")
            .finding_info(
                FindingInfo::new("nssh1-replay-abc", "NSSH1 Nonce Replay Attack")
                    .with_desc("A nonce was replayed."),
            )
            .evidence_pairs(&[("nonce", "0xdeadbeef")])
            .message("NSSH1 nonce replay detected")
            .build();

        let json = event.to_json().unwrap();
        assert_eq!(json["class_uid"], 2004);
        assert_eq!(json["finding_info"]["title"], "NSSH1 Nonce Replay Attack");
        assert_eq!(json["is_alert"], true);
        assert_eq!(json["confidence"], "High");
        assert_eq!(json["unmapped"]["source_rule"], "nonce_replay");
    }
}
