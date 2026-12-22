// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Process resource limits.

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// Soft limit used when the hard limit is unlimited. Linux rejects values
/// above `fs.nr_open`, whose default is 2^20; macOS rejects values above
/// `OPEN_MAX`.
#[cfg(not(target_os = "macos"))]
const UNLIMITED_HARD_TARGET: u64 = 1 << 20;
#[cfg(target_os = "macos")]
const UNLIMITED_HARD_TARGET: u64 = 10_240;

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
    let target = current.maximum.map_or(UNLIMITED_HARD_TARGET, |hard| {
        if cfg!(target_os = "macos") {
            hard.min(UNLIMITED_HARD_TARGET)
        } else {
            hard
        }
    });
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

fn display_limit(limit: Option<u64>) -> String {
    limit.map_or_else(|| "unlimited".to_string(), |limit| limit.to_string())
}
