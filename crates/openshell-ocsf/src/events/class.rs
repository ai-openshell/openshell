// SPDX-License-Identifier: Apache-2.0

//! The OCSF event classes this crate emits.

/// An OCSF event class, identified by its `class_uid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum EventClass {
    Base = 0,
    ProcessActivity = 1007,
    DetectionFinding = 2004,
    Authentication = 3002,
    NetworkActivity = 4001,
    HttpActivity = 4002,
    SshActivity = 4007,
    DeviceConfigStateChange = 5019,
    ApplicationLifecycle = 6002,
    ApiActivity = 6003,
}

impl EventClass {
    pub const fn from_uid(uid: u32) -> Option<Self> {
        Some(match uid {
            0 => Self::Base,
            1007 => Self::ProcessActivity,
            2004 => Self::DetectionFinding,
            3002 => Self::Authentication,
            4001 => Self::NetworkActivity,
            4002 => Self::HttpActivity,
            4007 => Self::SshActivity,
            5019 => Self::DeviceConfigStateChange,
            6002 => Self::ApplicationLifecycle,
            6003 => Self::ApiActivity,
            _ => return None,
        })
    }

    pub const fn uid(self) -> u32 {
        self as u32
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Base => "Base Event",
            Self::ProcessActivity => "Process Activity",
            Self::DetectionFinding => "Detection Finding",
            Self::Authentication => "Authentication",
            Self::NetworkActivity => "Network Activity",
            Self::HttpActivity => "HTTP Activity",
            Self::SshActivity => "SSH Activity",
            Self::DeviceConfigStateChange => "Device Config State Change",
            Self::ApplicationLifecycle => "Application Lifecycle",
            Self::ApiActivity => "API Activity",
        }
    }

    pub const fn category_uid(self) -> u8 {
        match self {
            Self::Base => 0,
            Self::ProcessActivity => 1,
            Self::DetectionFinding => 2,
            Self::Authentication => 3,
            Self::NetworkActivity | Self::HttpActivity | Self::SshActivity => 4,
            Self::DeviceConfigStateChange => 5,
            Self::ApplicationLifecycle | Self::ApiActivity => 6,
        }
    }

    pub const fn category_name(self) -> &'static str {
        match self.category_uid() {
            1 => "System Activity",
            2 => "Findings",
            3 => "Identity & Access Management",
            4 => "Network Activity",
            5 => "Discovery",
            6 => "Application Activity",
            _ => "Uncategorized",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::EventClass;

    #[test]
    fn uid_round_trips_and_sets_category() {
        for class in [
            EventClass::Base,
            EventClass::ProcessActivity,
            EventClass::DetectionFinding,
            EventClass::Authentication,
            EventClass::NetworkActivity,
            EventClass::HttpActivity,
            EventClass::SshActivity,
            EventClass::DeviceConfigStateChange,
            EventClass::ApplicationLifecycle,
            EventClass::ApiActivity,
        ] {
            assert_eq!(EventClass::from_uid(class.uid()), Some(class));
            assert_eq!(u32::from(class.category_uid()), class.uid() / 1000);
        }
        assert_eq!(EventClass::from_uid(4003), None);
    }
}
