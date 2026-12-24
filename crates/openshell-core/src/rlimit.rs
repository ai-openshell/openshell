// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Process resource limits.

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// Soft limit used when neither the hard limit nor the kernel bounds it.
/// Linux rejects values above `fs.nr_open`, whose default is 2^20; macOS
/// accepts `OPEN_MAX` when `kern.maxfilesperproc` cannot be read.
#[cfg(not(target_os = "macos"))]
const UNLIMITED_HARD_TARGET: u64 = 1 << 20;
#[cfg(target_os = "macos")]
const UNLIMITED_HARD_TARGET: u64 = 10_240;

/// The kernel's per-process descriptor ceiling. macOS enforces
/// `kern.maxfilesperproc` even when `RLIMIT_NOFILE` reports more and rejects
/// a soft limit above it.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn kernel_ceiling() -> Option<u64> {
    let mut value: libc::c_int = 0;
    let mut size = size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated, `value` is a writable `c_int` of
    // `size` bytes, and no new value is set.
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut value).cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == 0 {
        u64::try_from(value).ok().filter(|&ceiling| ceiling > 0)
    } else {
        None
    }
}

#[cfg(not(target_os = "macos"))]
fn kernel_ceiling() -> Option<u64> {
    None
}

/// Open file limits around [`try_raise_nofile_limit`]. `None` is unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NofileLimit {
    pub previous_soft: Option<u64>,
    pub soft: Option<u64>,
    pub hard: Option<u64>,
}

/// Raise the soft `RLIMIT_NOFILE` to the hard limit and log the result.
///
/// Container runtimes commonly hand processes a soft limit of 1024, far
/// below what a long-running server holding a connection per sandbox needs.
/// Child processes inherit the raised limit, so call this only in processes
/// that do not launch workloads directly.
pub fn raise_nofile_limit() {
    match try_raise_nofile_limit() {
        // The supervisor's console layer prints only the message of plain
        // events, so the values belong in it rather than in fields.
        Ok(limit) => tracing::info!(
            "open file limit soft={} hard={} previous_soft={}",
            display_limit(limit.soft),
            display_limit(limit.hard),
            display_limit(limit.previous_soft)
        ),
        Err(error) => tracing::warn!(%error, "could not raise the open file limit"),
    }
}

/// Raise the soft `RLIMIT_NOFILE` to the hard limit. Never lowers it.
///
/// # Errors
///
/// The kernel rejected the new soft limit.
pub fn try_raise_nofile_limit() -> std::io::Result<NofileLimit> {
    let current = getrlimit(Resource::Nofile);
    let target = [current.maximum, kernel_ceiling()]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(UNLIMITED_HARD_TARGET);
    if current.current.is_some_and(|soft| soft < target) {
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(target),
                maximum: current.maximum,
            },
        )?;
    }
    let raised = getrlimit(Resource::Nofile);
    Ok(NofileLimit {
        previous_soft: current.current,
        soft: raised.current,
        hard: raised.maximum,
    })
}

/// Descriptors a server holds apart from its per-sandbox ones: listeners,
/// log files, TLS material, and database and collector connections.
const BASE_DESCRIPTORS: u64 = 1024;

/// Warn when the effective open file limit cannot hold a configured capacity.
///
/// The capacity is `per_sandbox` descriptors for each of `sandboxes`
/// sandboxes; `setting` names the configuration that sets `sandboxes`. Call
/// it after [`raise_nofile_limit`], so it reports only a limit that could not
/// be raised far enough.
pub fn warn_if_nofile_limit_below(sandboxes: usize, per_sandbox: u64, setting: &str) {
    let limit = binding_limit(getrlimit(Resource::Nofile).current, kernel_ceiling());
    if let Some(needed) = nofile_shortfall(limit.value, sandboxes, per_sandbox) {
        tracing::warn!(
            "open file limit {}={} is below the ~{needed} descriptors needed for {setting}; raise {} or lower that setting",
            limit.name,
            display_limit(limit.value),
            limit.remedy
        );
    }
}

#[derive(Debug, PartialEq, Eq)]
struct BindingLimit {
    value: Option<u64>,
    name: &'static str,
    remedy: &'static str,
}

/// The limit that caps descriptors. The kernel ceiling wins ties: a soft limit
/// raised to it cannot grow until the ceiling does.
fn binding_limit(soft: Option<u64>, ceiling: Option<u64>) -> BindingLimit {
    match ceiling {
        Some(ceiling) if soft.is_none_or(|soft| ceiling <= soft) => BindingLimit {
            value: Some(ceiling),
            name: "kern.maxfilesperproc",
            remedy: "kern.maxfilesperproc",
        },
        _ => BindingLimit {
            value: soft,
            name: "soft",
            remedy: "the container runtime's hard RLIMIT_NOFILE",
        },
    }
}

/// The descriptors `sandboxes` need when `soft` cannot hold them.
fn nofile_shortfall(soft: Option<u64>, sandboxes: usize, per_sandbox: u64) -> Option<u64> {
    let needed = BASE_DESCRIPTORS.saturating_add(
        u64::try_from(sandboxes)
            .unwrap_or(u64::MAX)
            .saturating_mul(per_sandbox),
    );
    soft.is_some_and(|soft| soft < needed).then_some(needed)
}

fn display_limit(limit: Option<u64>) -> String {
    limit.map_or_else(|| "unlimited".to_string(), |limit| limit.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_below_the_budget_reports_what_is_needed() {
        assert_eq!(nofile_shortfall(Some(1024), 128, 16), Some(3072));
        assert_eq!(nofile_shortfall(Some(3071), 128, 16), Some(3072));
    }

    #[test]
    fn a_limit_that_holds_the_budget_is_enough() {
        assert_eq!(nofile_shortfall(Some(3072), 128, 16), None);
        assert_eq!(nofile_shortfall(Some(524_288), 1024, 16), None);
        assert_eq!(nofile_shortfall(None, usize::MAX, u64::MAX), None);
    }

    #[test]
    fn the_kernel_ceiling_binds_at_or_below_the_soft_limit() {
        for soft in [Some(92_160), Some(200_000), None] {
            assert_eq!(
                binding_limit(soft, Some(92_160)).name,
                "kern.maxfilesperproc"
            );
        }
        assert_eq!(
            binding_limit(Some(92_160), Some(92_160)).value,
            Some(92_160)
        );
    }

    #[test]
    fn the_soft_limit_binds_below_the_kernel_ceiling() {
        assert_eq!(binding_limit(Some(1024), Some(92_160)).name, "soft");
        assert_eq!(binding_limit(Some(1024), None).value, Some(1024));
        assert_eq!(binding_limit(None, None).value, None);
    }

    #[test]
    fn a_huge_budget_saturates() {
        assert_eq!(
            nofile_shortfall(Some(1 << 20), usize::MAX, u64::MAX),
            Some(u64::MAX)
        );
    }
}
