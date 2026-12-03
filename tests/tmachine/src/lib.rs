// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Isolated QEMU test machines provisioned with Ansible, or the host itself.
//!
//! The `tmachine` binary drives one-shot `setup`, `install`, and `test`
//! commands, and prints the key of an environment's setup layer with
//! `layer-key`. Callers that need to act on a running machine use [`Session`].
//! A binary that starts machines should run its work in [`until_signal`], so
//! a `SIGTERM` does not leave QEMU running.
//!
//! A machine of kind `host` is the machine tmachine runs on: provisioning runs
//! the playbooks against it and the session acts on it directly. It needs
//! `TMACHINE_ALLOW_HOST=1` when it has playbooks to run, because nothing undoes
//! their changes.

pub mod ansible;
pub mod config;
mod qemu;

pub use qemu::{
    ALLOW_HOST_VAR, Session, install, setup, setup_layer_key, ssh_port, test, until_signal,
};
