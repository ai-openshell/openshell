// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Process evidence for compute drivers and gateways using a node-local identity broker.

use std::io;

use crate::proto::compute::v1::LocalWorkloadProcess;

/// A specific process lifetime held across a broker request.
///
/// The caller supplies the immutable workload object obtained through the engine.
/// The handle checks OS evidence independently of the engine's generation binding.
#[derive(Debug)]
pub struct LocalProcessHandle {
    reference: LocalWorkloadProcess,
    #[cfg(target_os = "linux")]
    pidfd: std::os::fd::OwnedFd,
}

impl LocalProcessHandle {
    /// Capture evidence for a live process in the caller's Linux PID namespace.
    ///
    /// Returns an error if procfs uses a different PID view or the process has exited.
    /// It doesn't check that `pid` belongs to `runtime_identity`: a PID reused
    /// after the engine lookup is pinned under the old identity. Recheck the
    /// engine binding after `capture` and before relying on the handle.
    #[cfg(target_os = "linux")]
    pub fn capture(runtime_identity: String, pid: u32) -> io::Result<Self> {
        use std::fs;
        use std::os::unix::fs::MetadataExt as _;

        use rustix::process::{Pid, PidfdFlags, pidfd_open};

        let os_pid = i32::try_from(pid).ok().and_then(Pid::from_raw);
        let os_pid = os_pid
            .filter(|_| !runtime_identity.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing workload identity or invalid PID",
                )
            })?;

        // A host procfs mount inside another PID namespace could describe a
        // different process from the one that pidfd_open sees at the same PID.
        let own_status = fs::read("/proc/self/status")?;
        let same_view = own_status
            .split(|&c| c == b'\n')
            .find_map(|line| line.strip_prefix(b"NSpid:"))
            .and_then(|pids| std::str::from_utf8(pids).ok())
            .and_then(|pids| pids.trim().parse::<u32>().ok())
            == Some(std::process::id());
        if !same_view {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "procfs PID namespace mismatch",
            ));
        }

        let pidfd = pidfd_open(os_pid, PidfdFlags::empty())?;
        let stat = fs::read(format!("/proc/{pid}/stat"))?;
        // The parenthesized command may contain arbitrary bytes, spaces and ')'.
        // State is field 3, the first token after the final closing parenthesis.
        let start_time_ticks = stat
            .iter()
            .rposition(|&b| b == b')')
            .and_then(|end| std::str::from_utf8(&stat[end + 1..]).ok())
            .and_then(|fields| fields.split_ascii_whitespace().nth(19))
            .and_then(|ticks| ticks.parse().ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid process start time")
            })?;
        let reference = LocalWorkloadProcess {
            runtime_identity,
            pid,
            start_time_ticks,
            boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .to_owned(),
            pid_namespace_inode: fs::metadata("/proc/self/ns/pid")?.ino(),
        };
        let handle = Self { reference, pidfd };
        // If the original process vanished during the procfs reads, discard
        // the snapshot even when a replacement is already using its PID.
        handle.ensure_live()?;
        Ok(handle)
    }

    /// Return an unsupported error on systems without Linux process evidence.
    #[cfg(not(target_os = "linux"))]
    pub fn capture(_runtime_identity: String, _pid: u32) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Return the wire evidence associated with the pinned process lifetime.
    #[must_use]
    pub fn reference(&self) -> &LocalWorkloadProcess {
        &self.reference
    }

    /// Fail if the captured process has exited, including before it is reaped.
    pub fn ensure_live(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use rustix::event::{PollFd, PollFlags, Timespec, poll};

            let mut fds = [PollFd::new(&self.pidfd, PollFlags::IN)];
            if poll(&mut fds, Some(&Timespec::default()))? == 0 {
                return Ok(());
            }
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "workload process exited",
            ))
        }
        #[cfg(not(target_os = "linux"))]
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn captured_process_cannot_be_used_after_exit() {
        use std::process::{Command, Stdio};

        // Keep the child alive until its stdin closes so the test has no timing dependency.
        let mut child = Command::new("cat").stdin(Stdio::piped()).spawn().unwrap();
        let handle = LocalProcessHandle::capture("engine-object".to_owned(), child.id()).unwrap();
        let again = LocalProcessHandle::capture("engine-object".to_owned(), child.id()).unwrap();
        assert_eq!(handle.reference(), again.reference());
        assert_eq!(handle.reference().pid, child.id());
        assert!(!handle.reference().boot_id.is_empty());
        assert_ne!(handle.reference().pid_namespace_inode, 0);
        assert!(child.wait().unwrap().success());
        assert_eq!(
            handle.ensure_live().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
