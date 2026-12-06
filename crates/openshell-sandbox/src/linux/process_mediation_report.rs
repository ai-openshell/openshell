// SPDX-License-Identifier: Apache-2.0

//! Reports a refused signal or scheduling syscall.
//!
//! The broker mediates these calls next to network ones, but their errors are
//! mostly the errno the kernel would return natively. Only EPERM is a decision
//! about the workload: it warns and emits an OCSF event.

use std::io;

use crate::linux::proc_status::thread_group_id;
use crate::linux::process_sched;
use crate::linux::seccomp_notify::{Notification, scalar_int};

/// Whether the broker decides this syscall as a signal or scheduling call.
pub(crate) fn is_process_syscall(syscall: i64) -> bool {
    matches!(
        syscall,
        libc::SYS_kill
            | libc::SYS_rt_sigqueueinfo
            | libc::SYS_tkill
            | libc::SYS_tgkill
            | libc::SYS_rt_tgsigqueueinfo
    ) || process_sched::is_mediated(syscall)
}

/// Report the error that answered one signal or scheduling notification.
pub(crate) fn report(notification: Notification, error: &io::Error) {
    let syscall = syscall_name(i64::from(notification.syscall));
    let tid = notification.tid;
    match error.raw_os_error() {
        Some(libc::EPERM) => {
            tracing::warn!(
                tid,
                syscall,
                "sandbox process mediation denied (tid={tid}, syscall={syscall})"
            );
            emit_denial(notification, syscall);
        }
        Some(libc::ESRCH | libc::EINVAL | libc::EFAULT) => {
            tracing::debug!(tid, syscall, %error, "sandbox process syscall failed as it would natively");
        }
        _ => {
            tracing::warn!(tid, syscall, %error, "sandbox process mediation failed (tid={tid}, syscall={syscall}): {error}");
        }
    }
}

fn emit_denial(notification: Notification, syscall: &str) {
    let target = target_pid(notification);
    let mut event = openshell_ocsf::ProcessActivityBuilder::new(openshell_ocsf::ctx::ctx())
        .activity(openshell_ocsf::ActivityId::Other)
        .action(openshell_ocsf::ActionId::Denied)
        .disposition(openshell_ocsf::DispositionId::Blocked)
        .severity(openshell_ocsf::SeverityId::Medium)
        .status(openshell_ocsf::StatusId::Failure)
        .actor_process(process(
            thread_group_id(notification.tid).unwrap_or(notification.tid),
        ))
        .message(format!("{syscall} denied for target {target}"));
    if let Ok(target) = u32::try_from(target)
        && target > 0
    {
        event = event.process(process(target));
    }
    openshell_ocsf::ocsf_emit!(event.build());
}

fn process(pid: u32) -> openshell_ocsf::Process {
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map_or_else(|_| "unknown".to_string(), |comm| comm.trim().to_string());
    openshell_ocsf::Process::new(&name, i64::from(pid))
}

fn target_pid(notification: Notification) -> i32 {
    let argument = process_sched::mediated_syscall(i64::from(notification.syscall))
        .map_or(0, |mediated| usize::from(mediated.pid_argument));
    scalar_int(notification.args[argument])
}

fn syscall_name(syscall: i64) -> &'static str {
    match syscall {
        libc::SYS_kill => "kill",
        libc::SYS_rt_sigqueueinfo => "rt_sigqueueinfo",
        libc::SYS_tkill => "tkill",
        libc::SYS_tgkill => "tgkill",
        libc::SYS_rt_tgsigqueueinfo => "rt_tgsigqueueinfo",
        libc::SYS_prlimit64 => "prlimit64",
        libc::SYS_sched_setaffinity => "sched_setaffinity",
        libc::SYS_sched_setattr => "sched_setattr",
        libc::SYS_sched_setparam => "sched_setparam",
        libc::SYS_sched_setscheduler => "sched_setscheduler",
        libc::SYS_setpriority => "setpriority",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notification(syscall: i64, args: [u64; 6]) -> Notification {
        Notification {
            id: 1,
            tid: std::process::id(),
            syscall: i32::try_from(syscall).unwrap(),
            args,
        }
    }

    #[test]
    fn eperm_emits_a_process_event_naming_syscall_caller_and_target() {
        let capture = openshell_ocsf::test_support::OcsfCapture::default();
        let _guard = capture.install();
        let target = u64::from(std::process::id());

        report(
            notification(libc::SYS_setpriority, [0, target, 0, 0, 0, 0]),
            &io::Error::from_raw_os_error(libc::EPERM),
        );

        let events = capture.json_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["class_uid"], 1007);
        assert_eq!(events[0]["severity_id"], 3);
        assert_eq!(events[0]["action_id"], 2);
        assert_eq!(events[0]["actor"]["process"]["pid"], target);
        assert_eq!(events[0]["process"]["pid"], target);
        assert_eq!(
            events[0]["message"],
            format!("setpriority denied for target {target}")
        );
    }

    #[test]
    fn native_errors_emit_no_event() {
        let capture = openshell_ocsf::test_support::OcsfCapture::default();
        let _guard = capture.install();

        for errno in [libc::ESRCH, libc::EINVAL, libc::EFAULT, libc::ENOSYS] {
            report(
                notification(libc::SYS_kill, [4_000_000, 0, 0, 0, 0, 0]),
                &io::Error::from_raw_os_error(errno),
            );
        }

        assert!(capture.events().is_empty());
    }

    #[test]
    fn classifies_signal_and_scheduling_syscalls_only() {
        assert!(is_process_syscall(libc::SYS_kill));
        assert!(is_process_syscall(libc::SYS_prlimit64));
        assert!(!is_process_syscall(libc::SYS_connect));
    }
}
