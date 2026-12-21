// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Strict `/proc/<tid>/status` identity lookups.
//!
//! Signal and scheduling mediation both need the thread group a numeric TID
//! belongs to. The status file names it without following a path the workload
//! can replace. A missing file is reported as ESRCH so callers keep the native
//! "no such process" result for a target that has already exited.

use std::io;

/// Resolve the thread group ID that owns `tid`.
///
/// Returns ESRCH when the task is gone or its status file carries no usable
/// `Tgid:` line, since either case means no live thread group answers for it.
pub(crate) fn thread_group_id(tid: u32) -> io::Result<u32> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::from_raw_os_error(libc::ESRCH)
        } else {
            error
        }
    })?;
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix("Tgid:")
                .and_then(|value| value.trim().parse::<u32>().ok())
        })
        .ok_or_else(|| io::Error::from_raw_os_error(libc::ESRCH))
}

/// Value of the `name:` line in `/proc/self/status` text.
pub fn status_field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    status.lines().find_map(|line| {
        line.strip_prefix(name)
            .and_then(|value| value.strip_prefix(':'))
            .map(str::trim)
    })
}

/// Hex value of the `name:` line, an error when it is missing or malformed.
pub fn status_hex(status: &str, name: &str) -> Result<u64, String> {
    let value =
        status_field(status, name).ok_or_else(|| format!("process status omitted {name}"))?;
    u64::from_str_radix(value, 16).map_err(|error| format!("parse process status {name}: {error}"))
}

/// Decimal value of the `name:` line, an error when it is missing or malformed.
pub fn status_decimal(status: &str, name: &str) -> Result<u64, String> {
    let value =
        status_field(status, name).ok_or_else(|| format!("process status omitted {name}"))?;
    value
        .parse()
        .map_err(|error| format!("parse process status {name}: {error}"))
}

/// Ambient capability set, empty on kernels without ambient capabilities.
///
/// Those kernels (Linux before 4.3, gVisor before release-20260615.0) omit the
/// `CapAmb` line. Treating it as zero is safe because the ambient set is a
/// subset of the permitted and inheritable sets. Callers must therefore also
/// require `CapPrm` and `CapInh` to be zero, as `qualify_runtime` and the
/// boundary confirmation do.
pub fn ambient_capabilities(status: &str) -> Result<u64, String> {
    if status_field(status, "CapAmb").is_none() {
        return Ok(0);
    }
    status_hex(status, "CapAmb")
}

#[cfg(test)]
mod tests {
    use super::*;

    const GVISOR: &str = "CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n";

    #[test]
    fn missing_ambient_set_is_empty() {
        assert_eq!(ambient_capabilities(GVISOR), Ok(0));
    }

    #[test]
    fn present_ambient_set_is_read() {
        assert_eq!(ambient_capabilities("CapAmb:\t0000000000000001\n"), Ok(1));
    }

    #[test]
    fn malformed_ambient_set_is_an_error() {
        assert!(ambient_capabilities("CapAmb:\tzz\n").is_err());
    }

    #[test]
    fn other_missing_sets_stay_errors() {
        assert!(status_hex(GVISOR, "CapEff").is_err());
        assert!(status_decimal(GVISOR, "NoNewPrivs").is_err());
    }
}
