// SPDX-License-Identifier: Apache-2.0

use nix::unistd::{Gid, ResGid, ResUid, Uid};

use super::*;

/// Run `probe` in a fresh copy of this test binary, for probes that change
/// process-wide state such as descriptors or installed seccomp filters.
fn run_isolated_probe(marker: &str, test_name: &str, probe: impl FnOnce()) {
    if std::env::var_os(marker).is_some() {
        probe();
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            &format!("linux::child_seccomp::tests::{test_name}"),
            "--nocapture",
        ])
        .env(marker, "1")
        .output()
        .expect("run isolated probe");
    assert!(
        output.status.success(),
        "isolated probe {test_name} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed"),
        "isolated probe {test_name} did not run"
    );
}

fn res_uid(real: u32, effective: u32, saved: u32) -> ResUid {
    ResUid {
        real: Uid::from_raw(real),
        effective: Uid::from_raw(effective),
        saved: Uid::from_raw(saved),
    }
}

fn res_gid(real: u32, effective: u32, saved: u32) -> ResGid {
    ResGid {
        real: Gid::from_raw(real),
        effective: Gid::from_raw(effective),
        saved: Gid::from_raw(saved),
    }
}

/// The identity values each `setresuid`/`setresgid` argument check accepts.
fn setres_identities(program: &ChildHardeningProgram, syscall: i64) -> Vec<u32> {
    let syscall = syscall_number(syscall).unwrap();
    let instructions = &program.instructions;
    let start = instructions
        .windows(2)
        .position(|pair| {
            pair[0].code == BPF_LD_W_ABS
                && pair[0].k == SECCOMP_DATA_NR_OFFSET
                && pair[1].code == BPF_JMP_JEQ_K
                && pair[1].k == syscall
        })
        .expect("setres rule");
    let body = &instructions[start + 2..start + 2 + usize::from(instructions[start + 1].jf)];
    body.iter()
        .filter(|instruction| instruction.code == BPF_JMP_JEQ_K && instruction.k != u32::MAX)
        .map(|instruction| instruction.k)
        .collect()
}

#[test]
fn identity_requires_matching_real_effective_and_saved_ids() {
    assert_eq!(
        ProcessIdentity::from_res_ids(res_uid(1000, 1000, 1000), res_gid(2000, 2000, 2000))
            .expect("matching IDs"),
        ProcessIdentity {
            uid: 1000,
            gid: 2000
        }
    );
    for (user, group) in [
        (res_uid(0, 1000, 1000), res_gid(2000, 2000, 2000)),
        (res_uid(1000, 0, 1000), res_gid(2000, 2000, 2000)),
        (res_uid(1000, 1000, 0), res_gid(2000, 2000, 2000)),
        (res_uid(1000, 1000, 1000), res_gid(0, 2000, 2000)),
        (res_uid(1000, 1000, 1000), res_gid(2000, 0, 2000)),
        (res_uid(1000, 1000, 1000), res_gid(2000, 2000, 0)),
    ] {
        assert_eq!(
            ProcessIdentity::from_res_ids(user, group)
                .expect_err("mismatched IDs must fail")
                .kind(),
            io::ErrorKind::InvalidInput,
            "{user:?} {group:?}"
        );
    }
}

#[test]
fn filter_checks_uid_for_setresuid_and_gid_for_setresgid() {
    let identity = ProcessIdentity {
        uid: 1000,
        gid: 2000,
    };
    for mediation in [Mediation::Brokered, Mediation::Unbrokered] {
        let program = build(1, identity, mediation).expect("build child hardening filter");
        assert_eq!(setres_identities(&program, libc::SYS_setresuid), [1000; 3]);
        assert_eq!(setres_identities(&program, libc::SYS_setresgid), [2000; 3]);
    }
}

#[test]
fn syscall_rules_skip_to_the_next_rule() {
    let program = build(
        1,
        ProcessIdentity {
            uid: 1000,
            gid: 1000,
        },
        Mediation::Brokered,
    )
    .expect("build child hardening filter");
    let instructions = &program.instructions;
    let is_rule_start = |index: usize| {
        instructions[index].code == BPF_LD_W_ABS
            && instructions[index].k == SECCOMP_DATA_NR_OFFSET
            && instructions[index + 1].code == BPF_JMP_JEQ_K
    };
    let last = instructions.len() - 1;
    assert_eq!(instructions[last].code, BPF_RET_K);
    assert_eq!(instructions[last].k, SECCOMP_RET_ALLOW);
    let mut rules = 0;
    for index in 0..last {
        if is_rule_start(index) {
            rules += 1;
            let next = index + 2 + usize::from(instructions[index + 1].jf);
            assert!(
                next == last || is_rule_start(next),
                "rule at {index} skips to {next}"
            );
        }
    }
    assert!(rules > 0);
}

#[test]
fn inherited_sockets_are_marked_close_on_exec_but_stdio_is_not() {
    run_isolated_probe(
        "OPENSHELL_CLOEXEC_SWEEP_CHILD",
        "inherited_sockets_are_marked_close_on_exec_but_stdio_is_not",
        || {
            let socket = rustix::net::socket(
                rustix::net::AddressFamily::INET,
                rustix::net::SocketType::STREAM,
                None,
            )
            .expect("inheritable socket");
            assert!(
                !rustix::io::fcntl_getfd(&socket)
                    .unwrap()
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
            mark_inherited_descriptors_close_on_exec().expect("sweep descriptors");
            assert!(
                rustix::io::fcntl_getfd(&socket)
                    .unwrap()
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
            assert!(
                !rustix::io::fcntl_getfd(io::stderr())
                    .unwrap()
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
        },
    );
}

#[test]
fn filter_preserves_identity_but_denies_changes() {
    run_isolated_probe(
        "OPENSHELL_CHILD_SECCOMP_IDENTITY_PROBE",
        "filter_preserves_identity_but_denies_changes",
        || {
            let identity = ProcessIdentity::current().expect("measure test identity");
            let mut filter = prepare(std::process::id().saturating_add(1))
                .expect("prepare child hardening filter");
            filter.install().expect("install child hardening filter");

            for (syscall, id) in [
                (libc::SYS_setresuid, identity.uid),
                (libc::SYS_setresgid, identity.gid),
            ] {
                // Exercise every combination of fixed ID and unchanged ID,
                // including Make's (-1, effective ID, -1) recipe setup.
                for mask in 0..8 {
                    let args: [u32; 3] = std::array::from_fn(|slot| {
                        if mask & (1 << slot) == 0 {
                            id
                        } else {
                            u32::MAX
                        }
                    });
                    assert_eq!(
                        unsafe { libc::syscall(syscall, args[0], args[1], args[2]) },
                        0,
                        "identity-preserving syscall {syscall} with {args:?}"
                    );
                }
                // Root and another identity must fail in every slot, even
                // when the remaining slots use the unchanged sentinel.
                for other in [0, id.wrapping_add(1)] {
                    if other == id || other == u32::MAX {
                        continue;
                    }
                    for slot in 0..3 {
                        let mut args = [u32::MAX; 3];
                        args[slot] = other;
                        assert_eq!(
                            unsafe { libc::syscall(syscall, args[0], args[1], args[2]) },
                            -1,
                            "identity-changing syscall {syscall} with {args:?}"
                        );
                        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
                    }
                }
            }
            assert_eq!(
                ProcessIdentity::current().expect("identity after probe"),
                identity
            );
            assert_eq!(
                unsafe { libc::syscall(libc::SYS_setgroups, 0, std::ptr::null::<libc::gid_t>()) },
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        },
    );
}

#[test]
fn filter_preserves_thread_and_process_creation() {
    run_isolated_probe(
        "OPENSHELL_CHILD_SECCOMP_CREATION_PROBE",
        "filter_preserves_thread_and_process_creation",
        || {
            let mut filter = prepare(std::process::id().saturating_add(1))
                .expect("prepare child hardening filter");
            filter.install().expect("install child hardening filter");

            // A direct clone3 request must report ENOSYS so libc can use its
            // established clone fallback.
            let result =
                unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<libc::c_void>(), 0) };
            assert_eq!(result, -1);
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOSYS)
            );

            // Process launchers such as uv also probe pidfd_open and require
            // ENOSYS to select their non-pidfd fallback.
            let result = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
            assert_eq!(result, -1);
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOSYS)
            );

            let joined = std::thread::spawn(|| 17_u8)
                .join()
                .expect("pthread-style child must start");
            assert_eq!(joined, 17);
            assert!(
                std::process::Command::new("/bin/true")
                    .status()
                    .expect("posix-spawn-style child must start")
                    .success()
            );

            let namespaced = unsafe {
                libc::syscall(
                    libc::SYS_clone,
                    u64::from(CLONE_NAMESPACE_FLAGS & libc::CLONE_NEWUSER as u32)
                        | u64::from(libc::SIGCHLD as u32),
                    0,
                    0,
                    0,
                    0,
                )
            };
            assert_eq!(namespaced, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        },
    );
}

#[test]
fn rejects_zero_sandbox_tgid() {
    assert_eq!(
        prepare(0).err().expect("zero TGID must fail").kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn filter_blocks_same_uid_sandbox_control() {
    // SAFETY: the child uses only raw syscalls after fork and exits with
    // `_exit`, so it does not run copied Rust cleanup state.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", io::Error::last_os_error());
    if child == 0 {
        let sandbox_tgid = unsafe { libc::getppid() };
        let Ok(mut filter) = prepare(u32::try_from(sandbox_tgid).unwrap_or(0)) else {
            unsafe { libc::_exit(1) };
        };
        if filter.install().is_err() {
            unsafe { libc::_exit(2) };
        }
        let mut local = 0_u8;
        let mut remote = 0_u8;
        let local_iov = libc::iovec {
            iov_base: std::ptr::addr_of_mut!(local).cast(),
            iov_len: 1,
        };
        let remote_iov = libc::iovec {
            iov_base: std::ptr::addr_of_mut!(remote).cast(),
            iov_len: 1,
        };
        let process_vm = unsafe {
            libc::process_vm_readv(
                sandbox_tgid,
                std::ptr::addr_of!(local_iov),
                1,
                std::ptr::addr_of!(remote_iov),
                1,
                0,
            )
        };
        if process_vm != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            unsafe { libc::_exit(3) };
        }
        if unsafe { libc::kill(sandbox_tgid, 0) } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
        {
            unsafe { libc::_exit(4) };
        }
        if unsafe { libc::kill(0, 0) } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
        {
            unsafe { libc::_exit(10) };
        }
        let sandbox_group = -unsafe { libc::getpgrp() };
        if unsafe { libc::kill(sandbox_group, 0) } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
        {
            unsafe { libc::_exit(7) };
        }
        if unsafe { libc::syscall(libc::SYS_prlimit64, sandbox_tgid, libc::RLIMIT_CORE, 0, 0) }
            != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
        {
            unsafe { libc::_exit(5) };
        }
        if unsafe {
            libc::syscall(
                libc::SYS_sched_setattr,
                sandbox_tgid,
                std::ptr::null::<libc::c_void>(),
                0,
            )
        } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
        {
            unsafe { libc::_exit(11) };
        }
        // `setpriority` carries its PID in argument 1, so the trusted
        // leader deny is pinned separately from the argument-0 calls.
        if unsafe {
            libc::syscall(
                libc::SYS_setpriority,
                libc::c_long::from(libc::PRIO_PROCESS),
                libc::c_long::from(sandbox_tgid),
                0,
            )
        } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
        {
            unsafe { libc::_exit(12) };
        }
        if unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_SETOWN, sandbox_tgid) } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
        {
            unsafe { libc::_exit(8) };
        }
        let mut owner = sandbox_tgid;
        if unsafe {
            libc::ioctl(
                libc::STDIN_FILENO,
                libc::c_ulong::from(FIOSETOWN_REQUEST),
                &raw mut owner,
            )
        } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
        {
            unsafe { libc::_exit(9) };
        }
        unsafe { libc::_exit(0) };
    }

    let mut status = 0;
    // SAFETY: `child` names our live direct child and status is writable.
    assert_eq!(unsafe { libc::waitpid(child, &raw mut status, 0) }, child);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
}

#[test]
fn filter_allows_own_group_scheduling_and_limit_calls() {
    // SAFETY: the child uses only raw syscalls after fork and exits with
    // `_exit`, so it does not run copied Rust cleanup state.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", io::Error::last_os_error());
    if child == 0 {
        let sandbox_tgid = unsafe { libc::getppid() };
        let Ok(mut filter) = prepare(u32::try_from(sandbox_tgid).unwrap_or(0)) else {
            unsafe { libc::_exit(1) };
        };
        if filter.install().is_err() {
            unsafe { libc::_exit(2) };
        }
        // SAFETY: every call names this child's own thread group or
        // re-applies its current settings, so the kernel performs it.
        unsafe {
            let mut mask: libc::cpu_set_t = std::mem::zeroed();
            let size = size_of::<libc::cpu_set_t>();
            if libc::sched_getaffinity(0, size, &raw mut mask) != 0
                || libc::sched_setaffinity(libc::getpid(), size, &raw const mask) != 0
            {
                libc::_exit(3);
            }
            // `getpriority` returns -1 both for a valid nice value and on
            // error, so a failed read must not be fed back into
            // `setpriority` where it would look like a filter regression.
            *libc::__errno_location() = 0;
            let nice = libc::getpriority(libc::PRIO_PROCESS, 0);
            if nice == -1 && *libc::__errno_location() != 0 {
                libc::_exit(7);
            }
            if libc::setpriority(libc::PRIO_PROCESS, libc::getpid().cast_unsigned(), nice) != 0 {
                libc::_exit(4);
            }
            let mut limits = [0_u64; 2];
            if libc::syscall(
                libc::SYS_prlimit64,
                libc::getpid(),
                libc::c_long::from(libc::RLIMIT_CORE),
                std::ptr::null::<u64>(),
                limits.as_mut_ptr(),
            ) != 0
            {
                libc::_exit(5);
            }
            let mut param: libc::sched_param = std::mem::zeroed();
            if libc::sched_getparam(0, &raw mut param) != 0
                || libc::sched_setparam(libc::getpid(), &raw const param) != 0
            {
                libc::_exit(6);
            }
        }
        unsafe { libc::_exit(0) };
    }

    let mut status = 0;
    // SAFETY: `child` names our live direct child and status is writable.
    assert_eq!(unsafe { libc::waitpid(child, &raw mut status, 0) }, child);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
}

/// Without a broker the program alone narrows the target: only `pid == 0`
/// passes, even for the child's own PID, and `setpriority` is denied.
#[test]
fn filter_without_broker_limits_scheduling_and_limit_calls_to_pid_zero() {
    // SAFETY: the child uses only raw syscalls after fork and exits with
    // `_exit`, so it does not run copied Rust cleanup state.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", io::Error::last_os_error());
    if child == 0 {
        let sandbox_tgid = unsafe { libc::getppid() };
        let Ok(mut filter) = prepare_without_broker(u32::try_from(sandbox_tgid).unwrap_or(0))
        else {
            unsafe { libc::_exit(1) };
        };
        if filter.install().is_err() {
            unsafe { libc::_exit(2) };
        }
        // SAFETY: the mask and limit buffers are live for each call, which
        // re-applies or reads this child's own settings.
        unsafe {
            let mut mask: libc::cpu_set_t = std::mem::zeroed();
            let size = size_of::<libc::cpu_set_t>();
            if libc::sched_getaffinity(0, size, &raw mut mask) != 0
                || libc::sched_setaffinity(0, size, &raw const mask) != 0
            {
                libc::_exit(3);
            }
            if libc::sched_setaffinity(libc::getpid(), size, &raw const mask) != -1
                || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                libc::_exit(4);
            }
            let mut limits = [0_u64; 2];
            if libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::c_long::from(libc::RLIMIT_CORE),
                std::ptr::null::<u64>(),
                limits.as_mut_ptr(),
            ) != 0
            {
                libc::_exit(5);
            }
            if libc::syscall(
                libc::SYS_prlimit64,
                libc::getpid(),
                libc::c_long::from(libc::RLIMIT_CORE),
                std::ptr::null::<u64>(),
                limits.as_mut_ptr(),
            ) != -1
                || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                libc::_exit(6);
            }
            if libc::syscall(libc::SYS_setpriority, 0, 0, 0) != -1
                || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                libc::_exit(7);
            }
        }
        unsafe { libc::_exit(0) };
    }

    let mut status = 0;
    // SAFETY: `child` names our live direct child and status is writable.
    assert_eq!(unsafe { libc::waitpid(child, &raw mut status, 0) }, child);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
}
