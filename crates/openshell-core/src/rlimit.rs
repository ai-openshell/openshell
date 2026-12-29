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
    let limit = getrlimit(Resource::Nofile);
    if let Some(warning) = nofile_warning(
        limit.current,
        limit.maximum,
        kernel_ceiling(),
        sandboxes,
        per_sandbox,
        setting,
    ) {
        tracing::warn!("{warning}");
    }
}

/// The capacity warning, naming every ceiling below the budget so raising
/// what it names is enough. When no ceiling is short the soft limit itself is
/// the problem, such as after a failed raise.
fn nofile_warning(
    soft: Option<u64>,
    hard: Option<u64>,
    ceiling: Option<u64>,
    sandboxes: usize,
    per_sandbox: u64,
    setting: &str,
) -> Option<String> {
    let effective = [soft, ceiling].into_iter().flatten().min();
    let needed = nofile_shortfall(effective, sandboxes, per_sandbox)?;
    let short = |limit: Option<u64>| limit.is_some_and(|limit| limit < needed);
    let mut limits = vec![format!("soft={}", display_limit(soft))];
    let mut remedies = Vec::new();
    if short(hard) {
        limits.push(format!("hard={}", display_limit(hard)));
        remedies.push("the container runtime's hard RLIMIT_NOFILE");
    }
    if short(ceiling) {
        limits.push(format!("kern.maxfilesperproc={}", display_limit(ceiling)));
        remedies.push("kern.maxfilesperproc");
    }
    if remedies.is_empty() {
        remedies.push("the soft RLIMIT_NOFILE");
    }
    Some(format!(
        "open file limit {} is below the ~{needed} descriptors needed for {setting}; raise {} or lower that setting",
        limits.join(" "),
        remedies.join(" and ")
    ))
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

    fn warning(soft: Option<u64>, hard: Option<u64>, ceiling: Option<u64>) -> Option<String> {
        nofile_warning(soft, hard, ceiling, 1024, 16, "capacity=1024")
    }

    const SUFFIX: &str = "is below the ~17408 descriptors needed for capacity=1024";

    #[test]
    fn a_short_hard_limit_is_named() {
        assert_eq!(
            warning(Some(1024), Some(1024), None).as_deref(),
            Some(&*format!(
                "open file limit soft=1024 hard=1024 {SUFFIX}; raise the container runtime's hard RLIMIT_NOFILE or lower that setting"
            ))
        );
    }

    #[test]
    fn a_kernel_ceiling_reached_by_the_raise_is_named() {
        assert_eq!(
            warning(Some(12_288), Some(32_768), Some(12_288)).as_deref(),
            Some(&*format!(
                "open file limit soft=12288 kern.maxfilesperproc=12288 {SUFFIX}; raise kern.maxfilesperproc or lower that setting"
            ))
        );
    }

    #[test]
    fn a_kernel_ceiling_below_the_soft_limit_is_named() {
        assert_eq!(
            warning(Some(200_000), None, Some(12_288)).as_deref(),
            Some(&*format!(
                "open file limit soft=200000 kern.maxfilesperproc=12288 {SUFFIX}; raise kern.maxfilesperproc or lower that setting"
            ))
        );
    }

    #[test]
    fn both_short_ceilings_are_named() {
        assert_eq!(
            warning(Some(12_288), Some(12_288), Some(12_288)).as_deref(),
            Some(&*format!(
                "open file limit soft=12288 hard=12288 kern.maxfilesperproc=12288 {SUFFIX}; raise the container runtime's hard RLIMIT_NOFILE and kern.maxfilesperproc or lower that setting"
            ))
        );
    }

    #[test]
    fn a_soft_limit_left_below_its_ceilings_is_named() {
        assert_eq!(
            warning(Some(1024), Some(524_288), None).as_deref(),
            Some(&*format!(
                "open file limit soft=1024 {SUFFIX}; raise the soft RLIMIT_NOFILE or lower that setting"
            ))
        );
    }

    #[test]
    fn limits_that_hold_the_budget_do_not_warn() {
        assert_eq!(warning(Some(32_768), Some(32_768), Some(92_160)), None);
        assert_eq!(warning(None, None, None), None);
    }

    #[test]
    fn a_huge_budget_saturates() {
        assert_eq!(
            nofile_shortfall(Some(1 << 20), usize::MAX, u64::MAX),
            Some(u64::MAX)
        );
    }
}
