// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Prepared seccomp self-protection for same-UID workload children.
//!
//! The program is built before `fork` and installed in the child after it has
//! inherited a user-notification filter. It does not allocate while
//! installing. The brokered program (`prepare`) deliberately leaves mediated
//! networking syscalls alone so the older `USER_NOTIF` action can still win,
//! and does the same for scheduling and limit calls except those that name the
//! trusted leader. The program for a child without a broker
//! (`prepare_without_broker`) limits those calls to the caller itself.

#![allow(unsafe_code)]

use std::io;

const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
const SECCOMP_DATA_ARGS_OFFSET: u32 = 16;
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const CLOSE_RANGE_UNSHARE_FLAG: u32 = 1 << 1;
const CLOSE_RANGE_CLOEXEC_FLAG: u32 = 1 << 2;
const F_SETOWN_COMMAND: u32 = 8;
const F_SETSIG_COMMAND: u32 = 10;
const F_SETOWN_EX_COMMAND: u32 = 15;
const FIOSETOWN_REQUEST: u32 = 0x8901;
const SIOCSPGRP_REQUEST: u32 = 0x8902;
const CLONE_NAMESPACE_FLAGS: u32 = (libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWNS
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWUTS) as u32;

/// A prebuilt child filter that can be installed without heap allocation.
pub struct ChildHardeningProgram {
    instructions: Vec<libc::sock_filter>,
}

impl ChildHardeningProgram {
    /// Install this filter on the calling thread only.
    ///
    /// The caller must invoke this from the post-fork child after all
    /// sandbox-wide TSYNC work and the launcher's `NEW_LISTENER` filter.
    pub fn install(&mut self) -> io::Result<()> {
        mark_inherited_descriptors_close_on_exec()?;
        set_no_new_privileges()?;
        let len = u16::try_from(self.instructions.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "child seccomp filter is too large",
            )
        })?;
        let mut program = libc::sock_fprog {
            len,
            filter: self.instructions.as_mut_ptr(),
        };
        // SAFETY: `program` references the prebuilt cBPF instruction vector
        // for the complete syscall. No TSYNC flag is used.
        let result = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0,
                std::ptr::addr_of_mut!(program),
            )
        };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Number of cBPF instructions, exposed for admission diagnostics.
    #[must_use]
    pub fn instruction_count(&self) -> usize {
        self.instructions.len()
    }
}

/// Mark every descriptor above stdio close-on-exec in the post-fork child.
///
/// Workloads receive INET sockets only through broker injection, which binds
/// them to loopback first. A descriptor the sandbox process inherited from its
/// container runtime, or opened without `O_CLOEXEC`, must never cross `exec`
/// as an unconfined socket. The command's stdio is already installed on 0-2
/// when `pre_exec` hooks run. This is a single async-signal-safe syscall.
///
/// # Errors
///
/// Returns the kernel error; kernels without `CLOSE_RANGE_CLOEXEC` (before
/// Linux 5.11) fail closed.
pub fn mark_inherited_descriptors_close_on_exec() -> io::Result<()> {
    // SAFETY: close_range takes scalar arguments and only sets FD_CLOEXEC.
    let result = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3_u32,
            u32::MAX,
            CLOSE_RANGE_CLOEXEC_FLAG,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Build the same-UID workload self-protection program before `fork`.
///
/// `sandbox_tgid` is the sandbox PID as visible from its workload namespace.
/// The filter blocks thread-targeting operations that name the trusted sandbox
/// leader and blocks process-directed operations with the same target. The
/// ordinary workload listener additionally mediates `kill`, `tkill`,
/// `rt_sigqueueinfo`, and `SIGCONT` sent with `tgkill` or
/// `rt_tgsigqueueinfo`: Linux accepts nonleader TIDs for these operations, so a
/// static TGID comparison alone cannot protect future sandbox worker threads.
/// The same comparison covers the trusted leader as the target of `prlimit64`,
/// the `sched_set*` calls, and `setpriority`, which are otherwise mediated by
/// the broker so the workload can still reconfigure its own thread group.
///
/// The child must inherit [`install_workload_listener`]: this program alone
/// lets those calls reach any other same-UID task. A child without that
/// listener takes [`prepare_without_broker`] instead.
///
/// The caller must already have matching real, effective, and saved IDs. Those
/// IDs are captured before `fork` so workload `setresuid`/`setresgid` calls can
/// preserve the identity without gaining authority to change it.
///
/// [`install_workload_listener`]: crate::linux::seccomp_notify::install_workload_listener
pub fn prepare(sandbox_tgid: u32) -> io::Result<ChildHardeningProgram> {
    build(
        sandbox_tgid,
        ProcessIdentity::current()?,
        Mediation::Brokered,
    )
}

/// Build the self-protection program for a child no broker mediates.
///
/// Nothing can check a named scheduling, priority, or resource-limit target
/// for such a child, so the program decides those calls alone: `prlimit64` and
/// the `sched_set*` calls are limited to `pid == 0`, the caller itself, and
/// `setpriority` is denied.
///
/// As with [`prepare`], the caller must already have matching real, effective,
/// and saved IDs.
pub fn prepare_without_broker(sandbox_tgid: u32) -> io::Result<ChildHardeningProgram> {
    build(
        sandbox_tgid,
        ProcessIdentity::current()?,
        Mediation::Unbrokered,
    )
}

/// The fixed workload UID and GID that `setresuid`/`setresgid` may preserve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcessIdentity {
    uid: u32,
    gid: u32,
}

impl ProcessIdentity {
    /// Read the calling process's identity before `fork`.
    fn current() -> io::Result<Self> {
        Self::from_res_ids(nix::unistd::getresuid()?, nix::unistd::getresgid()?)
    }

    /// Accept only an identity whose real, effective, and saved IDs match.
    fn from_res_ids(user: nix::unistd::ResUid, group: nix::unistd::ResGid) -> io::Result<Self> {
        if user.real != user.effective
            || user.saved != user.effective
            || group.real != group.effective
            || group.saved != group.effective
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "child hardening requires matching real, effective, and saved IDs",
            ));
        }
        Ok(Self {
            uid: user.effective.as_raw(),
            gid: group.effective.as_raw(),
        })
    }
}

/// Whether a broker behind the inherited workload listener decides the calls
/// this program cannot narrow alone.
#[derive(Clone, Copy)]
enum Mediation {
    /// The child inherits the workload listener.
    Brokered,
    /// No broker: this program decides alone.
    Unbrokered,
}

fn build(
    sandbox_tgid: u32,
    identity: ProcessIdentity,
    mediation: Mediation,
) -> io::Result<ChildHardeningProgram> {
    if sandbox_tgid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sandbox TGID must be nonzero",
        ));
    }

    let mut instructions = vec![
        stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET),
        jump(BPF_JMP_JEQ_K, native_audit_arch(), 1, 0),
        stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS),
        stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET),
    ];
    #[cfg(target_arch = "x86_64")]
    instructions.extend([
        jump(BPF_JMP_JSET_K, X32_SYSCALL_BIT, 0, 1),
        stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS),
    ]);

    for syscall in [
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_pidfd_send_signal,
        libc::SYS_kcmp,
        libc::SYS_process_madvise,
        libc::SYS_process_mrelease,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_capset,
        libc::SYS_setuid,
        libc::SYS_setgid,
        libc::SYS_setreuid,
        libc::SYS_setregid,
        libc::SYS_setfsuid,
        libc::SYS_setfsgid,
        libc::SYS_setgroups,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_ioprio_set,
    ] {
        append_unconditional_errno(&mut instructions, syscall, libc::EPERM)?;
    }

    // GNU Make resets its effective IDs before launching each recipe, even
    // when it is already running with the intended identity. Permit only the
    // fixed workload ID or the kernel's "leave unchanged" sentinel in every
    // slot; changing any real, effective, or saved ID remains denied.
    append_identity_preserving_setres(&mut instructions, libc::SYS_setresuid, identity.uid)?;
    append_identity_preserving_setres(&mut instructions, libc::SYS_setresgid, identity.gid)?;

    // Modern launchers fall back from clone3 and pidfd_open only for ENOSYS.
    // Returning EPERM here breaks otherwise portable process creation. The
    // fallback paths remain constrained: namespace creation is denied from
    // clone's scalar flags and no pidfd can be acquired.
    append_unconditional_errno(&mut instructions, libc::SYS_clone3, libc::ENOSYS)?;
    append_unconditional_errno(&mut instructions, libc::SYS_pidfd_open, libc::ENOSYS)?;
    append_argument_masked_deny(&mut instructions, libc::SYS_clone, 0, CLONE_NAMESPACE_FLAGS)?;

    for (syscall, argument) in [
        (libc::SYS_kill, 0),
        (libc::SYS_tkill, 0),
        (libc::SYS_tgkill, 0),
        (libc::SYS_rt_sigqueueinfo, 0),
        (libc::SYS_rt_tgsigqueueinfo, 0),
    ] {
        append_argument_equal_deny(&mut instructions, syscall, argument, sandbox_tgid)?;
    }
    // The broker-mediated scheduling, priority, and resource-limit calls are
    // still denied against the trusted leader as defense in depth. Their PID
    // position comes from the shared table, so `setpriority(which, who, nice)`
    // correctly compares argument 1 rather than the `PRIO_*` selector. Without
    // a broker only `pid == 0` passes, and a call that also needs a selector
    // to name the caller is denied outright.
    for mediated in crate::linux::process_sched::MEDIATED_PROCESS_SCHED_SYSCALLS {
        let argument = u32::from(mediated.pid_argument);
        match mediation {
            Mediation::Brokered => {
                append_argument_equal_deny(
                    &mut instructions,
                    mediated.number,
                    argument,
                    sandbox_tgid,
                )?;
            }
            Mediation::Unbrokered if mediated.has_selector() => {
                append_unconditional_errno(&mut instructions, mediated.number, libc::EPERM)?;
            }
            Mediation::Unbrokered => {
                append_argument_nonzero_deny(&mut instructions, mediated.number, argument)?;
            }
        }
    }
    for syscall in [libc::SYS_kill, libc::SYS_rt_sigqueueinfo] {
        // PID zero targets the caller's process group. Deny it even though
        // OpenShell normally gives each workload a dedicated process group:
        // an untrusted child can otherwise rejoin a trusted group first.
        append_argument_equal_deny(&mut instructions, syscall, 0, 0)?;
    }
    // Negative PID arguments target process groups or every signalable
    // process. The workload never needs that authority and must not be able
    // to include the trusted sandbox workers in a broad signal operation.
    append_argument_masked_deny(&mut instructions, libc::SYS_kill, 0, 1 << 31)?;
    append_argument_masked_deny(&mut instructions, libc::SYS_rt_sigqueueinfo, 0, 1 << 31)?;

    // The ordinary workload filter is installed after this program and owns
    // the final ban on further seccomp installation. Blocking it here would
    // prevent the sandbox from completing the prepared filter stack.
    append_argument_masked_deny(
        &mut instructions,
        libc::SYS_close_range,
        2,
        CLOSE_RANGE_UNSHARE_FLAG,
    )?;

    for command in [F_SETOWN_COMMAND, F_SETSIG_COMMAND, F_SETOWN_EX_COMMAND] {
        append_argument_equal_deny(&mut instructions, libc::SYS_fcntl, 1, command)?;
    }
    for request in [FIOSETOWN_REQUEST, SIOCSPGRP_REQUEST] {
        append_argument_equal_deny(&mut instructions, libc::SYS_ioctl, 1, request)?;
    }

    instructions.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    Ok(ChildHardeningProgram { instructions })
}

fn append_identity_preserving_setres(
    instructions: &mut Vec<libc::sock_filter>,
    syscall: i64,
    identity: u32,
) -> io::Result<()> {
    let mut body = Vec::with_capacity(13);
    for argument in 0..3 {
        // Linux consumes uid_t/gid_t as 32-bit values, including (uid_t)-1.
        body.extend([
            stmt(BPF_LD_W_ABS, argument_word_offset(argument)),
            jump(BPF_JMP_JEQ_K, identity, 2, 0),
            jump(BPF_JMP_JEQ_K, u32::MAX, 1, 0),
            errno(libc::EPERM),
        ]);
    }
    body.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    append_syscall_rule(instructions, syscall, &body)
}

fn append_unconditional_errno(
    instructions: &mut Vec<libc::sock_filter>,
    syscall: i64,
    error: i32,
) -> io::Result<()> {
    append_syscall_rule(instructions, syscall, &[errno(error)])
}

fn append_argument_equal_deny(
    instructions: &mut Vec<libc::sock_filter>,
    syscall: i64,
    argument: u32,
    value: u32,
) -> io::Result<()> {
    append_syscall_rule(
        instructions,
        syscall,
        &[
            stmt(BPF_LD_W_ABS, argument_word_offset(argument)),
            jump(BPF_JMP_JEQ_K, value, 0, 1),
            errno(libc::EPERM),
        ],
    )
}

fn append_argument_nonzero_deny(
    instructions: &mut Vec<libc::sock_filter>,
    syscall: i64,
    argument: u32,
) -> io::Result<()> {
    append_syscall_rule(
        instructions,
        syscall,
        &[
            stmt(BPF_LD_W_ABS, argument_word_offset(argument)),
            jump(BPF_JMP_JEQ_K, 0, 1, 0),
            errno(libc::EPERM),
        ],
    )
}

fn append_argument_masked_deny(
    instructions: &mut Vec<libc::sock_filter>,
    syscall: i64,
    argument: u32,
    mask: u32,
) -> io::Result<()> {
    append_syscall_rule(
        instructions,
        syscall,
        &[
            stmt(BPF_LD_W_ABS, argument_word_offset(argument)),
            jump(BPF_JMP_JSET_K, mask, 0, 1),
            errno(libc::EPERM),
        ],
    )
}

/// Append `body` guarded by a syscall-number match. Other syscalls jump past
/// the whole body to the next rule, so `body` must end in a return or fall
/// through to it.
fn append_syscall_rule(
    instructions: &mut Vec<libc::sock_filter>,
    syscall: i64,
    body: &[libc::sock_filter],
) -> io::Result<()> {
    let syscall = syscall_number(syscall)?;
    let skip = u8::try_from(body.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "child seccomp rule is too long",
        )
    })?;
    instructions.extend([
        stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET),
        jump(BPF_JMP_JEQ_K, syscall, 0, skip),
    ]);
    instructions.extend_from_slice(body);
    Ok(())
}

fn syscall_number(syscall: i64) -> io::Result<u32> {
    u32::try_from(syscall)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative syscall number"))
}

const fn argument_word_offset(argument: u32) -> u32 {
    SECCOMP_DATA_ARGS_OFFSET + argument * 8
}

const fn errno(value: i32) -> libc::sock_filter {
    stmt(BPF_RET_K, SECCOMP_RET_ERRNO | value.cast_unsigned())
}

#[cfg(target_arch = "x86_64")]
const fn native_audit_arch() -> u32 {
    0xc000_003e
}

#[cfg(target_arch = "aarch64")]
const fn native_audit_arch() -> u32 {
    0xc000_00b7
}

const fn stmt(code: u16, value: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k: value,
    }
}

const fn jump(code: u16, value: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt,
        jf,
        k: value,
    }
}

fn set_no_new_privileges() -> io::Result<()> {
    // SAFETY: PR_SET_NO_NEW_PRIVS is a one-way scalar transition.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
