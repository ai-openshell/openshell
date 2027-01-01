// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Lowers this test binary's own `RLIMIT_NOFILE`, so it holds a single test.

#![cfg(unix)]

use openshell_core::rlimit::try_raise_nofile_limit;
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

#[test]
fn raises_a_low_soft_limit_toward_the_hard_limit() {
    let inherited = getrlimit(Resource::Nofile);
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(256),
            maximum: inherited.maximum,
        },
    )
    .expect("lower the soft limit");

    let raised = try_raise_nofile_limit().expect("raise the soft limit");
    assert_eq!(raised.previous_soft, Some(256));
    assert_eq!(raised.hard, inherited.maximum);
    let soft = raised.soft.expect("a bounded soft limit");
    assert!(soft > 256, "soft limit stayed at {soft}");
    if let Some(hard) = raised.hard {
        assert!(soft <= hard);
    }

    let again = try_raise_nofile_limit().expect("raise again");
    assert_eq!(again.previous_soft, raised.soft);
    assert_eq!(again.soft, raised.soft);
}
