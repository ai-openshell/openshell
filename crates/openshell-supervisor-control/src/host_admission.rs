// SPDX-License-Identifier: Apache-2.0

//! Compute-driver admission of an authenticated supervisor host.

use std::{future::Future, pin::Pin};

/// A driver's additional checks on the physical resource named by a verified
/// host identity token. Admission runs before a host receives assignments.
pub trait HostAdmission: Send + Sync {
    fn validate<'a>(
        &'a self,
        resource_name: &'a str,
        resource_uid: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}
