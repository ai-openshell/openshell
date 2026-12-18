// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Bounded log of launch and exit events for the workload processes this
//! runtime starts, and of execs in the workload when the supervisor asks for
//! them, read by the supervisor with a sequence cursor.

use std::collections::{HashSet, VecDeque};
use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(test)]
use std::sync::mpsc;
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::linux::seccomp_notify::{Notification, NotificationListener};
use crate::provider_files::WorkloadPath;
use openshell_isolation_interface::contract::ProcessInstance;
use openshell_sandbox_backend::boundary_protocol::{
    ExitStatusWire, ProcessEventKindWire, ProcessEventWire,
};
use openshell_sandbox_backend::protobuf::WireMessage;

const CAPACITY: usize = 4096;
/// Most events in one response.
pub const MAX_READ: usize = 256;
/// Encoded size one response stays under, half the control message limit.
const MAX_READ_BYTES: usize = 512 * 1024;
/// How long a read with nothing to return waits for an event.
pub const READ_WAIT: Duration = Duration::from_secs(30);
/// Execs recorded back to back before the rate applies.
const EXEC_BURST: u64 = 500;
/// Execs recorded per second once the burst is spent.
const EXEC_RATE_PER_SECOND: u64 = 200;
/// Shortest time between two reports of suppressed execs.
const SUPPRESSED_REPORT_INTERVAL: Duration = Duration::from_secs(1);
/// Execs waiting for their files to be looked up.
const EXEC_QUEUE: usize = 256;
/// Worker threads serving exec lookups concurrently. Two keeps a single
/// hot worker on the common path while still letting parallel execs proceed
/// if one worker stalls on a slow mount.
const EXEC_WORKERS: usize = 2;

static LOG: LazyLock<ProcessEventLog> =
    LazyLock::new(|| ProcessEventLog::with_exec_rate(CAPACITY, EXEC_BURST, EXEC_RATE_PER_SECOND));

/// The runtime's process event log.
pub fn log() -> &'static ProcessEventLog {
    &LOG
}

/// A launch recorded in the log, kept until the runtime reaps the process.
pub struct Launched {
    process: ProcessInstance,
    executable: String,
}

/// Record the launch of a process the runtime just spawned from `program`.
/// `None` when procfs no longer reports it.
pub fn record_launch(pid: u32, program: &str) -> Option<Launched> {
    let Some(process) = openshell_binary_identity::observe_process(pid) else {
        tracing::warn!(
            pid,
            "process not visible in procfs; launch and exit not recorded"
        );
        return None;
    };
    // A process that already exited has no readable executable link.
    let executable = readlink_pid_exe(pid).unwrap_or_else(|_| program.to_string());
    log().record(process, &executable, ProcessEventKindWire::Launched);
    Some(Launched {
        process,
        executable,
    })
}

impl Launched {
    /// The executable recorded with the launch.
    pub fn executable(&self) -> &str {
        &self.executable
    }

    pub fn record_exit(&self, status: ExitStatusWire) {
        log().record(
            self.process,
            &self.executable,
            ProcessEventKindWire::Exited(status),
        );
    }
}

/// Record the exec a workload thread is about to make, then let it proceed.
///
/// Recording is best effort and never changes the outcome of the exec. The
/// file lookups run on their own thread so a slow filesystem cannot stall
/// the broker; an exec that finds that thread behind is counted as
/// suppressed.
pub fn observe_exec(
    listener: &Arc<NotificationListener>,
    notification: Notification,
) -> io::Result<()> {
    // A spawn holds the runtime's child registry until its exec completes,
    // so it never waits behind another exec's lookups.
    if is_runtime_spawn(notification.tid) {
        return listener.respond_continue(notification.id);
    }
    let queued = exec_observer()
        .is_some_and(|observer| observer.try_send((Arc::clone(listener), notification)));
    if queued {
        return Ok(());
    }
    log().suppress_exec();
    listener.respond_continue(notification.id)
}

type PendingExec = (Arc<NotificationListener>, Notification);

struct ExecQueue {
    pending: VecDeque<PendingExec>,
    /// Idle worker threads in LIFO order so the most recently active worker
    /// handles sequential execs and `try_send` skips `unpark` when all workers
    /// are already running.
    idle: Vec<(usize, std::thread::Thread)>,
    in_idle: [bool; EXEC_WORKERS],
}

/// Bounded work queue shared by a small pool of exec observer threads so
/// parallel execs do not serialize behind one thread or one slow mount.
struct ExecObserver {
    queue: Arc<Mutex<ExecQueue>>,
}

impl ExecObserver {
    fn try_send(&self, item: PendingExec) -> bool {
        let wake = {
            let mut queue = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if queue.pending.len() >= EXEC_QUEUE {
                return false;
            }
            queue.pending.push_back(item);
            queue.idle.pop().map(|(index, thread)| {
                queue.in_idle[index] = false;
                thread
            })
        };
        if let Some(worker) = wake {
            worker.unpark();
        }
        true
    }
}

/// Held by a test to stall the exec observer.
#[cfg(test)]
static OBSERVER_STALL: Mutex<()> = Mutex::new(());

/// Optional one-shot barrier installed by a test to stall only a single
/// observer worker while verifying that other workers keep making progress.
#[cfg(test)]
static STALL_ONE_WORKER: Mutex<Option<(mpsc::SyncSender<()>, mpsc::Receiver<()>)>> =
    Mutex::new(None);

#[cfg(test)]
fn maybe_stall_one_worker() {
    let barrier = STALL_ONE_WORKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some((entered, release)) = barrier {
        let _ = entered.send(());
        let _ = release.recv();
    }
}

fn exec_observer() -> Option<&'static ExecObserver> {
    static OBSERVER: LazyLock<Option<ExecObserver>> = LazyLock::new(|| {
        let queue = Arc::new(Mutex::new(ExecQueue {
            pending: VecDeque::with_capacity(EXEC_QUEUE),
            idle: Vec::with_capacity(EXEC_WORKERS),
            in_idle: [false; EXEC_WORKERS],
        }));
        let mut started = 0;
        for index in 0..EXEC_WORKERS {
            let worker_queue = Arc::clone(&queue);
            match std::thread::Builder::new()
                .name(format!("openshell-exec-observer-{index}"))
                .spawn(move || {
                    let current = std::thread::current();
                    loop {
                        let item = {
                            let mut queue = worker_queue
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(item) = queue.pending.pop_front() {
                                if queue.in_idle[index] {
                                    queue.in_idle[index] = false;
                                    queue.idle.retain(|(id, _)| *id != index);
                                }
                                Some(item)
                            } else {
                                if !queue.in_idle[index] {
                                    queue.in_idle[index] = true;
                                    queue.idle.push((index, current.clone()));
                                }
                                None
                            }
                        };
                        let Some((listener, notification)) = item else {
                            std::thread::park();
                            continue;
                        };
                        #[cfg(test)]
                        drop(OBSERVER_STALL.lock());
                        #[cfg(test)]
                        maybe_stall_one_worker();
                        handle_exec_notification(&listener, notification);
                    }
                }) {
                Ok(_) => started += 1,
                Err(error) => {
                    tracing::warn!(worker = index, %error, "exec observer worker did not start");
                }
            }
        }
        (started > 0).then_some(ExecObserver { queue })
    });
    OBSERVER.as_ref()
}

/// Capture the event timestamp before continuing the waiting syscall, then run
/// `record` only if the kernel confirmed the notification was still live.
fn finish_exec_notification<T>(
    continue_exec: impl FnOnce() -> io::Result<()>,
    prepared: Option<T>,
    record: impl FnOnce(T, SystemTime),
) {
    let observed_at = prepared.is_some().then(SystemTime::now);
    if continue_exec().is_ok()
        && let (Some(exec), Some(observed_at)) = (prepared, observed_at)
    {
        record(exec, observed_at);
    }
}

fn handle_exec_notification(listener: &NotificationListener, notification: Notification) {
    let mut continued = false;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let prepared = requested_exec(&notification);
        finish_exec_notification(
            || {
                continued = true;
                listener.respond_continue(notification.id)
            },
            prepared,
            |exec, observed_at| {
                let executable = match exec.target {
                    ResolvedTarget::File { fd, fallback } => {
                        fd_target_path(&fd).unwrap_or_else(|| {
                            String::from_utf8_lossy(fallback.as_bytes()).into_owned()
                        })
                    }
                    ResolvedTarget::RawPath(path) => {
                        String::from_utf8_lossy(path.as_bytes()).into_owned()
                    }
                    ResolvedTarget::Unreadable => String::new(),
                };
                let parent_executable = executable_of(exec.process.parent_pid);
                log().record_at(
                    exec.process,
                    &executable,
                    ProcessEventKindWire::Executed {
                        previous_executable: exec.previous_executable,
                        parent_executable,
                    },
                    observed_at,
                );
            },
        );
    }));
    if outcome.is_err() && !continued {
        let _ = listener.respond_continue(notification.id);
    }
}

enum ResolvedTarget {
    File { fd: OwnedFd, fallback: WorkloadPath },
    RawPath(WorkloadPath),
    Unreadable,
}

enum ResolveOutcome {
    Found(OwnedFd, rustix::fs::Stat),
    RawPath,
    NotExecutable,
}

struct RequestedExec {
    process: ProcessInstance,
    target: ResolvedTarget,
    previous_executable: String,
}

/// The process making an exec and the file it names. `None` when the file
/// does not exist or is not executable, so the exec will fail, when the exec
/// is over the log's rate, or when procfs no longer reports the caller. A
/// file that cannot be resolved is named as the caller gave it; an exec whose
/// path cannot be read from caller memory (for example because the caller
/// cleared `PR_SET_DUMPABLE`) is still recorded with an empty executable.
fn requested_exec(notification: &Notification) -> Option<RequestedExec> {
    let tid = notification.tid;
    let (dirfd, path_address, flags) = if i64::from(notification.syscall) == libc::SYS_execveat {
        (
            crate::linux::seccomp_notify::scalar_int(notification.args[0]),
            notification.args[1],
            crate::linux::seccomp_notify::scalar_int(notification.args[4]),
        )
    } else {
        (libc::AT_FDCWD, notification.args[0], 0)
    };
    let mut early = None;
    let target = match crate::provider_files::read_workload_path(tid, path_address) {
        Ok(path) => {
            let at_empty_path = flags & libc::AT_EMPTY_PATH != 0;
            let no_follow = flags & libc::AT_SYMLINK_NOFOLLOW != 0;
            // Only a path through the caller's own procfs entries needs its process
            // before the file is known to exist.
            let own = path.as_bytes().starts_with(b"/proc/self/")
                || path.as_bytes().starts_with(b"/proc/thread-self/");
            if own {
                early = Some(caller_process(tid)?);
            }
            if path.as_bytes().is_empty() && at_empty_path {
                // An exec of an open descriptor, which can name a deleted or memory
                // file that has no path to resolve. Hold our own O_PATH descriptor so
                // its path can be read via `/proc/self/fd/<fd>` after the exec
                // continues, even if the caller's descriptor was `O_CLOEXEC`.
                match open_caller_fd(tid, dirfd) {
                    Ok(fd) => {
                        let stat = rustix::fs::fstat(&fd).ok()?;
                        if !is_executable_stat(&stat) {
                            return None;
                        }
                        ResolvedTarget::File { fd, fallback: path }
                    }
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        ResolvedTarget::Unreadable
                    }
                    Err(_) => return None,
                }
            } else {
                match resolve(
                    tid,
                    early.map_or(tid, |process| process.pid),
                    dirfd,
                    &path,
                    no_follow,
                ) {
                    ResolveOutcome::Found(fd, stat) if is_executable_stat(&stat) => {
                        ResolvedTarget::File { fd, fallback: path }
                    }
                    ResolveOutcome::RawPath => ResolvedTarget::RawPath(path),
                    ResolveOutcome::Found(_, _) | ResolveOutcome::NotExecutable => return None,
                }
            }
        }
        // A workload process that clears `PR_SET_DUMPABLE` blocks
        // `process_vm_readv` and `/proc/<tid>/mem` with `PermissionDenied`.
        // Record the exec as unreadable rather than letting it hide its execs.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => ResolvedTarget::Unreadable,
        Err(_) => return None,
    };
    if !log().admit_exec() {
        return None;
    }
    let process = match early {
        Some(process) => process,
        None => caller_process(tid)?,
    };
    Some(RequestedExec {
        target,
        previous_executable: executable_of(process.pid),
        process,
    })
}

/// The process `tid` belongs to. Only a thread-group leader has a pidfd of
/// its own, so opening one identifies a leader without reading its status.
fn caller_process(tid: u32) -> Option<ProcessInstance> {
    if pidfd_open(tid).is_some() {
        openshell_binary_identity::observe_thread_group_leader(tid)
    } else {
        openshell_binary_identity::observe_process(tid)
    }
}

fn pidfd_open(pid: u32) -> Option<OwnedFd> {
    let pid = rustix::process::Pid::from_raw(pid.cast_signed())?;
    rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()
}

fn proc_fd() -> Option<&'static OwnedFd> {
    static PROC: LazyLock<Option<OwnedFd>> = LazyLock::new(|| {
        rustix::fs::open(
            c"/proc",
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .ok()
    });
    PROC.as_ref()
}

fn root_fd() -> Option<&'static OwnedFd> {
    static ROOT: LazyLock<Option<OwnedFd>> = LazyLock::new(|| {
        rustix::fs::open(
            c"/",
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .ok()
    });
    ROOT.as_ref()
}

fn open_caller_fd(tid: u32, dirfd: i32) -> io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let rel = StackCStr::<40>::format(format_args!("{tid}/fd/{dirfd}"))
        .ok_or_else(|| io::Error::from_raw_os_error(libc::ENAMETOOLONG))?;
    let proc = proc_fd().ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
    rustix::fs::openat(
        proc,
        rel.as_c_str(),
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)
}

/// The file `tid` names, as the caller resolves it, and its `fstat` metadata.
/// Returns `ResolveOutcome::RawPath` when the path passes through a procfs
/// magic link (and `no_follow` is false) or when ptrace access to the caller's
/// procfs links is denied.
fn resolve(tid: u32, pid: u32, dirfd: i32, path: &WorkloadPath, no_follow: bool) -> ResolveOutcome {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    use rustix::io::Errno;
    let open_flags = OFlags::PATH
        | OFlags::CLOEXEC
        | if no_follow {
            OFlags::NOFOLLOW
        } else {
            OFlags::empty()
        };
    let file = if let Some(rel) = own_procfs_rel_path(tid, pid, path.as_bytes()) {
        let Some(proc) = proc_fd() else {
            return ResolveOutcome::NotExecutable;
        };
        match rustix::fs::openat(proc, rel.as_c_str(), open_flags, Mode::empty()) {
            Ok(file) => file,
            Err(Errno::ACCESS | Errno::PERM) => return ResolveOutcome::RawPath,
            Err(Errno::LOOP) if !no_follow => return ResolveOutcome::RawPath,
            Err(_) => return ResolveOutcome::NotExecutable,
        }
    } else if let Some(rest) = path.strip_leading_slash_c_str() {
        // The workload shares the runtime's root (chroot/pivot_root/mount
        // namespace syscalls are blocked by the sandbox seccomp profile), so
        // resolving against our cached `/` handle avoids opening and closing
        // `/proc/<tid>/root` on every absolute exec.
        let Some(root) = root_fd() else {
            return ResolveOutcome::NotExecutable;
        };
        match rustix::fs::openat2(
            root,
            rest,
            open_flags,
            Mode::empty(),
            ResolveFlags::NO_MAGICLINKS | ResolveFlags::IN_ROOT,
        ) {
            Ok(file) => file,
            // `openat2(RESOLVE_NO_MAGICLINKS)` returns ELOOP when a path
            // traverses a procfs magic link (such as `/proc/./self/exe`). Keep
            // those as unresolved raw paths rather than dropping them, except
            // when AT_SYMLINK_NOFOLLOW itself caused ELOOP.
            Err(Errno::LOOP) if !no_follow => return ResolveOutcome::RawPath,
            Err(_) => return ResolveOutcome::NotExecutable,
        }
    } else {
        let Some(proc) = proc_fd() else {
            return ResolveOutcome::NotExecutable;
        };
        let Some(base_rel) = (if dirfd == libc::AT_FDCWD {
            StackCStr::<40>::format(format_args!("{tid}/cwd"))
        } else {
            StackCStr::<40>::format(format_args!("{tid}/fd/{dirfd}"))
        }) else {
            return ResolveOutcome::NotExecutable;
        };
        let base = match rustix::fs::openat(
            proc,
            base_rel.as_c_str(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(base) => base,
            Err(Errno::ACCESS | Errno::PERM) => return ResolveOutcome::RawPath,
            Err(_) => return ResolveOutcome::NotExecutable,
        };
        match rustix::fs::openat2(
            &base,
            path.as_c_str(),
            open_flags,
            Mode::empty(),
            ResolveFlags::NO_MAGICLINKS,
        ) {
            Ok(file) => file,
            Err(Errno::LOOP) if !no_follow => return ResolveOutcome::RawPath,
            Err(_) => return ResolveOutcome::NotExecutable,
        }
    };
    rustix::fs::fstat(&file).map_or(ResolveOutcome::NotExecutable, |stat| {
        ResolveOutcome::Found(file, stat)
    })
}

/// The caller's own executable or descriptor named through `/proc/self` or
/// `/proc/thread-self`, as a path relative to `/proc`, since those links
/// resolve to the runtime when opened directly.
fn own_procfs_rel_path(tid: u32, pid: u32, path: &[u8]) -> Option<StackCStr<64>> {
    let (is_thread_self, rest) = if let Some(rest) = path.strip_prefix(b"/proc/self/") {
        (false, rest)
    } else {
        (true, path.strip_prefix(b"/proc/thread-self/")?)
    };
    let descriptor = rest
        .strip_prefix(b"fd/")
        .is_some_and(|fd| !fd.is_empty() && fd.iter().all(u8::is_ascii_digit));
    if rest != b"exe" && !descriptor {
        return None;
    }
    let rest_str = std::str::from_utf8(rest).ok()?;
    if is_thread_self {
        StackCStr::<64>::format(format_args!("{pid}/task/{tid}/{rest_str}"))
    } else {
        StackCStr::<64>::format(format_args!("{pid}/{rest_str}"))
    }
}

fn readlink_proc(rel_path: &CStr) -> io::Result<String> {
    let proc = proc_fd().ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
    let target = rustix::fs::readlinkat(proc, rel_path, Vec::new())?;
    let bytes = target.into_bytes();
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned()))
}

fn readlink_pid_exe(pid: u32) -> io::Result<String> {
    let rel = StackCStr::<32>::format(format_args!("{pid}/exe"))
        .ok_or_else(|| io::Error::from_raw_os_error(libc::ENAMETOOLONG))?;
    readlink_proc(rel.as_c_str())
}

fn fd_target_path(fd: &OwnedFd) -> Option<String> {
    let rel = StackCStr::<32>::format(format_args!("self/fd/{}", fd.as_raw_fd()))?;
    readlink_proc(rel.as_c_str()).ok()
}

struct StackCStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackCStr<N> {
    fn format(args: std::fmt::Arguments<'_>) -> Option<Self> {
        use std::io::Write as _;
        let mut buf = [0_u8; N];
        let mut cursor = io::Cursor::new(&mut buf[..N - 1]);
        cursor.write_fmt(args).ok()?;
        let len = usize::try_from(cursor.position()).ok()?;
        if buf[..len].contains(&0) {
            return None;
        }
        buf[len] = 0;
        Some(Self { buf, len })
    }

    fn as_c_str(&self) -> &CStr {
        CStr::from_bytes_with_nul(&self.buf[..=self.len])
            .expect("StackCStr guarantees a single trailing NUL")
    }
}

fn is_executable_stat(stat: &rustix::fs::Stat) -> bool {
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return false;
    }
    let (effective_user, effective_group, groups) = current_credentials();
    can_execute_for(
        stat.st_mode,
        stat.st_uid,
        stat.st_gid,
        *effective_user,
        *effective_group,
        groups,
    )
}

fn current_credentials() -> &'static (u32, u32, Vec<u32>) {
    static CREDS: LazyLock<(u32, u32, Vec<u32>)> = LazyLock::new(|| {
        let effective_user = rustix::process::geteuid().as_raw();
        let effective_group = rustix::process::getegid().as_raw();
        let groups = rustix::process::getgroups()
            .map(|list| list.into_iter().map(rustix::process::Gid::as_raw).collect())
            .unwrap_or_default();
        (effective_user, effective_group, groups)
    });
    &CREDS
}

/// Whether a regular file with `(mode, owner_user, owner_group)` has an
/// execute bit matching `(effective_user, effective_group, groups)`.
fn can_execute_for(
    mode: u32,
    owner_user: u32,
    owner_group: u32,
    effective_user: u32,
    effective_group: u32,
    groups: &[u32],
) -> bool {
    if effective_user == 0 {
        return mode & 0o111 != 0;
    }
    if owner_user == effective_user {
        mode & 0o100 != 0
    } else if owner_group == effective_group || groups.contains(&owner_group) {
        mode & 0o010 != 0
    } else {
        mode & 0o001 != 0
    }
}

fn executable_of(pid: u32) -> String {
    readlink_pid_exe(pid).unwrap_or_default()
}

/// This runtime process and its executable.
fn runtime() -> &'static (ProcessInstance, String) {
    static RUNTIME: LazyLock<(ProcessInstance, String)> = LazyLock::new(|| {
        let pid = std::process::id();
        let process = openshell_binary_identity::observe_process(pid).unwrap_or(ProcessInstance {
            pid,
            parent_pid: 0,
            start_time_ms: 0,
        });
        (process, executable_of(pid))
    });
    &RUNTIME
}

static RUNTIME_SPAWNS: AtomicUsize = AtomicUsize::new(0);

/// Run `spawn`, during which the runtime's own children are not recorded
/// as workload execs.
pub fn runtime_spawn<T>(spawn: impl FnOnce() -> T) -> T {
    struct Spawning;
    impl Drop for Spawning {
        fn drop(&mut self) {
            if RUNTIME_SPAWNS.fetch_sub(1, Ordering::AcqRel) == 1
                && let Some(spawns) = spawn_announcements()
            {
                spawns.forget();
            }
        }
    }
    spawn_announcements();
    RUNTIME_SPAWNS.fetch_add(1, Ordering::AcqRel);
    let _spawning = Spawning;
    spawn()
}

/// Mark the calling process, a child of the runtime before its exec, as the
/// runtime's own spawn. Async-signal-safe.
pub fn announce_runtime_spawn() {
    if let Some(Some(spawns)) = SPAWN_ANNOUNCEMENTS.get() {
        let _ = rustix::io::write(&spawns.write, &std::process::id().to_ne_bytes());
    }
}

/// Pids the runtime's children write before their exec. Hardening hides a
/// child's executable from the runtime, and the write end closes at exec,
/// so no workload process can write here.
struct SpawnAnnouncements {
    read: OwnedFd,
    write: OwnedFd,
    pending: Mutex<HashSet<u32>>,
}

static SPAWN_ANNOUNCEMENTS: OnceLock<Option<SpawnAnnouncements>> = OnceLock::new();

fn spawn_announcements() -> Option<&'static SpawnAnnouncements> {
    SPAWN_ANNOUNCEMENTS
        .get_or_init(|| {
            use rustix::pipe::{PipeFlags, pipe_with};
            let (read, write) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)
                .inspect_err(|error| tracing::warn!(%error, "runtime spawns cannot be told apart from workload execs"))
                .ok()?;
            Some(SpawnAnnouncements {
                read,
                write,
                pending: Mutex::new(HashSet::new()),
            })
        })
        .as_ref()
}

impl SpawnAnnouncements {
    fn pending(&self) -> std::sync::MutexGuard<'_, HashSet<u32>> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pid = [0_u8; 4];
        while rustix::io::read(&self.read, &mut pid).is_ok_and(|read| read == pid.len()) {
            pending.insert(u32::from_ne_bytes(pid));
        }
        pending
    }

    /// Drop pids left by children that never reached their exec.
    fn forget(&self) {
        let mut pending = self.pending();
        if RUNTIME_SPAWNS.load(Ordering::Acquire) == 0 {
            pending.clear();
        }
    }
}

fn is_pre_exec_child_exe(exe: io::Result<String>, runtime_exe: &str) -> bool {
    exe.map_or(true, |path| !runtime_exe.is_empty() && path == runtime_exe)
}

/// A child the runtime forked to start a session, before its exec. The
/// session's launch is recorded when the spawn returns. The child's
/// executable is unreadable (or still the runtime's own binary when
/// `CAP_SYS_PTRACE` permits reading it) until one of its execs succeeds.
fn is_runtime_spawn(tid: u32) -> bool {
    if RUNTIME_SPAWNS.load(Ordering::Acquire) == 0 {
        return false;
    }
    spawn_announcements().is_some_and(|spawns| spawns.pending().contains(&tid))
        && is_pre_exec_child_exe(readlink_pid_exe(tid), &runtime().1)
        && openshell_binary_identity::observe_thread_group_leader(tid)
            .is_some_and(|process| process.parent_pid == runtime().0.pid)
}

pub struct ProcessEventLog {
    capacity: usize,
    exec_rate_per_second: u64,
    suppressed_report_interval: Duration,
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    events: VecDeque<ProcessEventWire>,
    next_sequence: u64,
    /// The highest sequence a reader has read past.
    acknowledged: u64,
    /// The highest sequence a read has returned.
    sent: u64,
    closed: bool,
    exec_tokens: ExecTokens,
    suppressed: u64,
    suppressed_reported: Option<Instant>,
}

/// Token bucket bounding how many execs the log records.
struct ExecTokens {
    available: u64,
    burst: u64,
    refilled: Instant,
}

impl ExecTokens {
    fn take(&mut self, rate_per_second: u64) -> bool {
        self.take_at(Instant::now(), rate_per_second)
    }

    fn take_at(&mut self, now: Instant, rate_per_second: u64) -> bool {
        if rate_per_second > 0 {
            let elapsed = now.saturating_duration_since(self.refilled);
            let rate = u128::from(rate_per_second);
            let earned = elapsed
                .as_nanos()
                .checked_mul(rate)
                .map_or(u128::MAX, |scaled| scaled / 1_000_000_000);
            if earned > 0 {
                let headroom = u128::from(self.burst.saturating_sub(self.available));
                if earned >= headroom {
                    self.available = self.burst;
                    self.refilled = now;
                } else {
                    let added = u64::try_from(earned).unwrap_or(u64::MAX);
                    self.available = self.available.saturating_add(added);
                    let consumed_ns = (earned * 1_000_000_000).div_ceil(rate);
                    let advance =
                        Duration::from_nanos(u64::try_from(consumed_ns).unwrap_or(u64::MAX));
                    self.refilled = self
                        .refilled
                        .checked_add(advance)
                        .map_or(now, |refilled| refilled.min(now));
                }
            }
        }
        let available = self.available > 0;
        if available {
            self.available -= 1;
        }
        available
    }
}

impl ProcessEventLog {
    #[cfg(test)]
    pub fn new(capacity: usize) -> Self {
        Self::with_exec_rate(capacity, EXEC_BURST, EXEC_RATE_PER_SECOND)
    }

    fn with_exec_rate(capacity: usize, burst: u64, rate_per_second: u64) -> Self {
        Self {
            capacity,
            exec_rate_per_second: rate_per_second,
            suppressed_report_interval: SUPPRESSED_REPORT_INTERVAL,
            state: Mutex::new(State {
                events: VecDeque::new(),
                next_sequence: 1,
                acknowledged: 0,
                sent: 0,
                closed: false,
                exec_tokens: ExecTokens {
                    available: burst,
                    burst,
                    refilled: Instant::now(),
                },
                suppressed: 0,
                suppressed_reported: None,
            }),
            changed: Condvar::new(),
        }
    }

    #[cfg(test)]
    fn reporting_suppressed_every(mut self, interval: Duration) -> Self {
        self.suppressed_report_interval = interval;
        self
    }

    pub fn record(&self, process: ProcessInstance, executable: &str, kind: ProcessEventKindWire) {
        self.record_at(process, executable, kind, SystemTime::now());
    }

    pub fn record_at(
        &self,
        process: ProcessInstance,
        executable: &str,
        kind: ProcessEventKindWire,
        observed_at: SystemTime,
    ) {
        let Some(event) = prepare_event(process, executable.to_string(), kind, observed_at) else {
            return;
        };
        let mut state = self.lock();
        self.push_prepared(&mut state, event);
        drop(state);
        self.changed.notify_all();
    }

    /// Record an exec unless execs exceed the log's rate. Whether it was
    /// recorded.
    #[cfg(test)]
    fn record_exec(
        &self,
        process: ProcessInstance,
        executable: &str,
        kind: ProcessEventKindWire,
    ) -> bool {
        let admitted = self.admit_exec();
        if admitted {
            self.record(process, executable, kind);
        }
        admitted
    }

    /// Whether an exec is within the log's rate. One that is not is counted
    /// and reported as suppressed on a later read.
    pub fn admit_exec(&self) -> bool {
        let mut state = self.lock();
        let admitted = state.exec_tokens.take(self.exec_rate_per_second);
        if !admitted {
            self.count_suppressed(state);
        }
        admitted
    }

    /// Count an exec that goes unrecorded.
    pub fn suppress_exec(&self) {
        self.count_suppressed(self.lock());
    }

    fn count_suppressed(&self, mut state: std::sync::MutexGuard<'_, State>) {
        state.suppressed = state.suppressed.saturating_add(1);
        let first = state.suppressed == 1;
        drop(state);
        // A waiting read only needs to learn when its report is due.
        if first {
            self.changed.notify_all();
        }
    }

    fn push_prepared(&self, state: &mut State, mut event: ProcessEventWire) {
        event.sequence = state.next_sequence;
        state.next_sequence += 1;
        if state.events.len() == self.capacity {
            state.events.pop_front();
        }
        state.events.push_back(event);
    }

    /// Up to `max` events after `after` that fit the response budget, and how
    /// many events after `after` were evicted. Reading after a sequence
    /// acknowledges it; `None` reads after the last acknowledged sequence and
    /// counts only events no read returned. Waits up to `wait` when there is
    /// nothing to return; a read that does not wait reports suppressed execs
    /// at once.
    pub fn read(
        &self,
        after: Option<u64>,
        max: usize,
        wait: Duration,
    ) -> (Vec<ProcessEventWire>, u64) {
        let started = Instant::now();
        let mut state = self.lock();
        let (after, unsent) = match after {
            Some(after) => {
                let read = after.min(state.next_sequence - 1);
                state.acknowledged = state.acknowledged.max(read);
                (after, after)
            }
            None => (state.acknowledged, state.acknowledged.max(state.sent)),
        };
        loop {
            let now = Instant::now();
            let report_in = self.suppressed_report_in(&state, now);
            let would_evict_unread = state.events.len() == self.capacity
                && state
                    .events
                    .front()
                    .is_some_and(|event| event.sequence > after);
            if !would_evict_unread
                && report_in.is_some_and(|report_in| report_in.is_zero() || wait.is_zero())
            {
                self.report_suppressed(&mut state, now);
            }
            let remaining = wait.saturating_sub(now.duration_since(started));
            if state.closed || state.next_sequence > after.saturating_add(1) || remaining.is_zero()
            {
                break;
            }
            let timeout = report_in
                .filter(|report_in| !report_in.is_zero())
                .map_or(remaining, |report_in| report_in.min(remaining));
            state = self
                .changed
                .wait_timeout(state, timeout)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        let first = state
            .events
            .front()
            .map_or(state.next_sequence, |event| event.sequence);
        let lost = first.saturating_sub(unsent.saturating_add(1));
        let mut budget = MAX_READ_BYTES;
        let events: Vec<ProcessEventWire> = state
            .events
            .iter()
            .filter(|event| event.sequence > after)
            .take(max)
            .enumerate()
            .take_while(|(index, event)| {
                let size = encoded_size(event);
                let fits = *index == 0 || size <= budget;
                budget = budget.saturating_sub(size);
                fits
            })
            .map(|(_, event)| event.clone())
            .collect();
        if let Some(last) = events.last() {
            state.sent = state.sent.max(last.sequence);
        }
        (events, lost)
    }

    /// Wake pending reads and stop later ones from waiting.
    pub fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }

    /// How long until suppressed execs are due to be reported, `None` when
    /// there are none.
    fn suppressed_report_in(&self, state: &State, now: Instant) -> Option<Duration> {
        (state.suppressed > 0).then(|| {
            state
                .suppressed_reported
                .map_or(Duration::ZERO, |reported| {
                    self.suppressed_report_interval
                        .saturating_sub(now.duration_since(reported))
                })
        })
    }

    fn report_suppressed(&self, state: &mut State, now: Instant) {
        let count = std::mem::take(&mut state.suppressed);
        state.suppressed_reported = Some(now);
        let (runtime, executable) = runtime();
        if let Some(event) = prepare_event(
            *runtime,
            executable.clone(),
            ProcessEventKindWire::Suppressed { count },
            SystemTime::now(),
        ) {
            self.push_prepared(state, event);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Build and validate a wire event outside the log mutex.
fn prepare_event(
    process: ProcessInstance,
    executable: String,
    kind: ProcessEventKindWire,
    observed_at: SystemTime,
) -> Option<ProcessEventWire> {
    let time_ms = observed_at
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or_default();
    let event = ProcessEventWire {
        sequence: 0,
        process,
        executable,
        kind,
        time_ms,
    };
    // An event the protocol cannot carry would fail every read after it.
    if let Err(error) = event.to_proto() {
        tracing::warn!(pid = process.pid, %error, "process event not recorded");
        return None;
    }
    Some(event)
}

/// An upper bound on one event's encoded size.
fn encoded_size(event: &ProcessEventWire) -> usize {
    let previous = match &event.kind {
        ProcessEventKindWire::Executed {
            previous_executable,
            parent_executable,
        } => previous_executable.len() + parent_executable.len(),
        _ => 0,
    };
    event.executable.len() + previous + 128
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    fn process(pid: u32) -> ProcessInstance {
        ProcessInstance {
            pid,
            parent_pid: 1,
            start_time_ms: 1_000,
        }
    }

    #[test]
    fn read_returns_events_after_the_cursor_in_order() {
        let log = ProcessEventLog::new(8);
        log.record(process(10), "/bin/sh", ProcessEventKindWire::Launched);
        log.record(
            process(10),
            "/bin/sh",
            ProcessEventKindWire::Exited(ExitStatusWire::Exited(3)),
        );
        log.record(process(11), "/bin/true", ProcessEventKindWire::Launched);

        let (events, lost) = log.read(Some(1), MAX_READ, Duration::ZERO);
        assert_eq!(lost, 0);
        assert_eq!(
            events
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>(),
            [2, 3]
        );
        assert_eq!(
            events[0].kind,
            ProcessEventKindWire::Exited(ExitStatusWire::Exited(3))
        );
        assert_eq!(events[1].process.pid, 11);

        let (events, _) = log.read(Some(0), 1, Duration::ZERO);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].sequence, 1);
    }

    #[test]
    fn evicted_events_after_the_cursor_are_counted_as_lost() {
        let log = ProcessEventLog::new(2);
        for pid in 1..=5 {
            log.record(process(pid), "/bin/true", ProcessEventKindWire::Launched);
        }

        let (events, lost) = log.read(Some(1), MAX_READ, Duration::ZERO);
        assert_eq!(lost, 2);
        assert_eq!(
            events
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>(),
            [4, 5]
        );
        let (_, lost) = log.read(Some(4), MAX_READ, Duration::ZERO);
        assert_eq!(lost, 0);
    }

    #[test]
    fn a_read_stops_before_the_response_byte_budget() {
        let log = ProcessEventLog::new(MAX_READ);
        let path = format!("/{}", "a".repeat(4095));
        for pid in 1..=u32::try_from(MAX_READ).unwrap() {
            log.record(process(pid), &path, ProcessEventKindWire::Launched);
        }

        let (events, _) = log.read(Some(0), MAX_READ, Duration::ZERO);
        assert!(!events.is_empty());
        assert!(events.len() < MAX_READ);
        let bytes: usize = events.iter().map(encoded_size).sum();
        assert!(bytes <= MAX_READ_BYTES);

        let mut read = events.len();
        let mut after = events.last().unwrap().sequence;
        loop {
            let (events, _) = log.read(Some(after), MAX_READ, Duration::ZERO);
            let Some(last) = events.last() else { break };
            after = last.sequence;
            read += events.len();
        }
        assert_eq!(read, MAX_READ);
    }

    #[test]
    fn an_event_records_when_it_happened() {
        let log = ProcessEventLog::new(8);
        let before = now_ms();
        log.record(process(7), "/bin/sh", ProcessEventKindWire::Launched);
        let (events, _) = log.read(Some(0), MAX_READ, Duration::ZERO);
        assert!(events[0].time_ms >= before);
        assert!(events[0].time_ms <= now_ms());
    }

    fn now_ms() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    }

    fn sequences(events: &[ProcessEventWire]) -> Vec<u64> {
        events.iter().map(|event| event.sequence).collect()
    }

    #[test]
    fn a_read_without_a_cursor_resumes_after_the_last_acknowledged_sequence() {
        let log = ProcessEventLog::new(8);
        for pid in 1..=5 {
            log.record(process(pid), "/bin/true", ProcessEventKindWire::Launched);
        }
        let (events, _) = log.read(None, MAX_READ, Duration::ZERO);
        assert_eq!(sequences(&events), [1, 2, 3, 4, 5]);

        log.read(Some(3), MAX_READ, Duration::ZERO);
        let (events, lost) = log.read(None, MAX_READ, Duration::ZERO);
        assert_eq!(lost, 0);
        assert_eq!(sequences(&events), [4, 5]);

        log.read(Some(1), MAX_READ, Duration::ZERO);
        log.read(Some(99), MAX_READ, Duration::ZERO);
        log.record(process(6), "/bin/true", ProcessEventKindWire::Launched);
        let (events, _) = log.read(None, MAX_READ, Duration::ZERO);
        assert_eq!(sequences(&events), [6]);
    }

    /// A read without a cursor counts as lost only the events that were
    /// evicted before any read returned them.
    #[test]
    fn a_read_without_a_cursor_counts_events_never_returned_as_lost() {
        let log = ProcessEventLog::new(2);
        for pid in 1..=2 {
            log.record(process(pid), "/bin/true", ProcessEventKindWire::Launched);
        }
        let (events, _) = log.read(Some(0), MAX_READ, Duration::ZERO);
        assert_eq!(sequences(&events), [1, 2]);
        for pid in 3..=6 {
            log.record(process(pid), "/bin/true", ProcessEventKindWire::Launched);
        }

        let (events, lost) = log.read(None, MAX_READ, Duration::ZERO);
        assert_eq!(sequences(&events), [5, 6]);
        assert_eq!(lost, 2);
    }

    #[test]
    fn closing_the_log_wakes_a_pending_read() {
        let log = Arc::new(ProcessEventLog::new(8));
        let closer = log.clone();
        let closing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            closer.close();
        });
        let started = Instant::now();
        let (events, _) = log.read(Some(0), MAX_READ, Duration::from_secs(10));
        closing.join().unwrap();
        assert!(events.is_empty());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn an_event_that_cannot_be_encoded_is_not_recorded() {
        let log = ProcessEventLog::new(8);
        let mut unencodable = process(9);
        unencodable.start_time_ms = -1;
        log.record(unencodable, "/bin/sh", ProcessEventKindWire::Launched);
        log.record(process(10), "/bin/sh", ProcessEventKindWire::Launched);

        let (events, lost) = log.read(Some(0), MAX_READ, Duration::ZERO);
        assert_eq!(lost, 0);
        assert_eq!(sequences(&events), [1]);
        assert_eq!(events[0].process.pid, 10);
    }

    fn executed() -> ProcessEventKindWire {
        ProcessEventKindWire::Executed {
            previous_executable: "/bin/sh".to_string(),
            parent_executable: "/bin/sh".to_string(),
        }
    }

    #[test]
    fn execs_over_the_rate_are_reported_as_one_suppressed_count() {
        let log = ProcessEventLog::with_exec_rate(8, 2, 1);
        for pid in 1..=5 {
            log.record_exec(process(pid), "/bin/true", executed());
        }
        log.record(process(9), "/bin/sh", ProcessEventKindWire::Launched);

        let (events, _) = log.read(Some(0), MAX_READ, Duration::ZERO);
        let kinds: Vec<_> = events.iter().map(|event| event.kind.clone()).collect();
        assert_eq!(
            kinds,
            [
                executed(),
                executed(),
                ProcessEventKindWire::Launched,
                ProcessEventKindWire::Suppressed { count: 3 },
            ]
        );
        assert_eq!(events[3].process.pid, std::process::id());

        let (events, _) = log.read(Some(events[3].sequence), MAX_READ, Duration::ZERO);
        assert!(events.is_empty());
    }

    #[test]
    fn suppressed_execs_are_reported_at_most_once_per_interval() {
        let log = ProcessEventLog::with_exec_rate(16, 0, 1)
            .reporting_suppressed_every(Duration::from_millis(200));
        log.record_exec(process(1), "/bin/true", executed());
        let (first, _) = log.read(Some(0), MAX_READ, Duration::ZERO);
        assert_eq!(first[0].kind, ProcessEventKindWire::Suppressed { count: 1 });

        for pid in 2..=4 {
            log.record_exec(process(pid), "/bin/true", executed());
        }
        let after = first[0].sequence;
        let (events, _) = log.read(Some(after), MAX_READ, Duration::from_millis(10));
        assert!(events.is_empty(), "{events:?}");

        // A waiting read returns the count once the interval has passed.
        let started = Instant::now();
        let (events, _) = log.read(Some(after), MAX_READ, Duration::from_secs(10));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            events
                .iter()
                .map(|event| event.kind.clone())
                .collect::<Vec<_>>(),
            [ProcessEventKindWire::Suppressed { count: 3 }]
        );

        // A read that does not wait, the last one, reports the count at once.
        log.record_exec(process(5), "/bin/true", executed());
        let (events, _) = log.read(Some(events[0].sequence), MAX_READ, Duration::ZERO);
        assert_eq!(
            events
                .iter()
                .map(|event| event.kind.clone())
                .collect::<Vec<_>>(),
            [ProcessEventKindWire::Suppressed { count: 1 }]
        );
    }

    #[test]
    fn a_waiting_read_wakes_for_suppressed_execs() {
        let log = Arc::new(ProcessEventLog::with_exec_rate(8, 0, 1));
        let writer = log.clone();
        let recorder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            writer.record_exec(process(7), "/bin/true", executed());
        });
        let (events, _) = log.read(Some(0), MAX_READ, Duration::from_secs(10));
        recorder.join().unwrap();
        assert_eq!(
            events
                .iter()
                .map(|event| event.kind.clone())
                .collect::<Vec<_>>(),
            [ProcessEventKindWire::Suppressed { count: 1 }]
        );
    }

    #[test]
    fn an_exec_left_unobserved_is_reported_as_suppressed() {
        let log = ProcessEventLog::new(8);
        log.suppress_exec();
        let (events, _) = log.read(Some(0), MAX_READ, Duration::ZERO);
        assert_eq!(
            events
                .iter()
                .map(|event| event.kind.clone())
                .collect::<Vec<_>>(),
            [ProcessEventKindWire::Suppressed { count: 1 }]
        );
    }

    #[test]
    fn the_exec_rate_refills_over_time() {
        let log = ProcessEventLog::with_exec_rate(8, 1, 1_000);
        log.record_exec(process(1), "/bin/true", executed());
        log.record_exec(process(2), "/bin/true", executed());
        std::thread::sleep(Duration::from_millis(20));
        log.record_exec(process(3), "/bin/true", executed());

        let (events, _) = log.read(Some(0), MAX_READ, Duration::ZERO);
        let pids: Vec<_> = events
            .iter()
            .filter(|event| event.kind == executed())
            .map(|event| event.process.pid)
            .collect();
        assert_eq!(pids, [1, 3]);
    }

    #[test]
    fn exec_tokens_preserve_fractional_refill_time() {
        let start = Instant::now();
        let mut tokens = ExecTokens {
            available: 2,
            burst: 2,
            refilled: start,
        };
        // Spend the initial burst at t=0.
        assert!(tokens.take_at(start, 200));
        assert!(tokens.take_at(start, 200));
        assert!(!tokens.take_at(start, 200));
        // 8ms later (1.6 tokens earned at 200/s): admits 1, preserving 3ms credit.
        assert!(tokens.take_at(start + Duration::from_millis(8), 200));
        // 2ms later (10ms total = 2.0 tokens): must admit without losing the 3ms remainder.
        assert!(tokens.take_at(start + Duration::from_millis(10), 200));
        // Immediately after (10ms total): empty, must reject.
        assert!(!tokens.take_at(start + Duration::from_millis(10), 200));
        // Idle past full burst must clamp to burst without banking extra time.
        let later = start + Duration::from_secs(10);
        assert!(tokens.take_at(later, 200));
        assert!(tokens.take_at(later, 200));
        assert!(!tokens.take_at(later + Duration::from_millis(4), 200));
        assert!(tokens.take_at(later + Duration::from_millis(5), 200));
    }

    /// The workload's execs are recorded under the pid that makes them,
    /// with the parent of that pid, and the runtime's own spawns and execs
    /// that cannot run are not.
    #[test]
    #[allow(unsafe_code)]
    fn workload_execs_are_recorded_with_their_parent() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::process::CommandExt as _;

        const CHILD_MARKER: &str = "OPENSHELL_TEST_EXEC_EVENTS_CHILD";
        if std::env::var_os(CHILD_MARKER).is_some() {
            let dir = tempfile::tempdir().expect("tempdir");
            let link = dir.path().join(std::ffi::OsStr::from_bytes(b"tr\xffue"));
            std::os::unix::fs::symlink("/bin/true", &link).expect("link");
            let status = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(
                    "/nonexistent-exec 2>/dev/null; /etc/passwd 2>/dev/null; \"$1\"; \
                     exec /proc/self/exe -c 'exec /bin/true'",
                )
                .arg("sh")
                .arg(&link)
                .status()
                .expect("run shell");
            assert!(status.success());
            return;
        }

        let _recording = Recording::start();
        let first = log().lock().next_sequence;
        let (launcher, listener) = crate::linux::workload_launcher::start(true).expect("launcher");
        let listener = Arc::new(listener);
        let done = Arc::new(AtomicBool::new(false));
        let broker = {
            let done = done.clone();
            std::thread::spawn(move || serve_notifications(&listener, &done))
        };
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("test executable"));
        command
            .args([
                "--exact",
                "process_events::tests::workload_execs_are_recorded_with_their_parent",
                "--nocapture",
            ])
            .env(CHILD_MARKER, "1");
        // SAFETY: the hook only makes async-signal-safe syscalls.
        unsafe {
            command.pre_exec(crate::process::harden_child_process);
        }
        let mut child = launcher
            .execute(move || command.spawn())
            .expect("launcher result")
            .expect("spawn child");
        let child_pid = child.id();
        assert!(child.wait().expect("wait child").success());
        done.store(true, Ordering::Release);
        broker.join().expect("broker");

        let (events, _) = log().read(Some(first - 1), usize::MAX, Duration::ZERO);
        let execs: Vec<_> = events
            .iter()
            .filter(|event| matches!(event.kind, ProcessEventKindWire::Executed { .. }))
            .collect();
        assert!(
            !events.iter().any(|event| event.process.pid == child_pid),
            "the runtime's own spawn is not an exec event"
        );
        assert_eq!(execs.len(), 4, "{execs:#?}");
        let (shell, linked, reexec, replaced) = (execs[0], execs[1], execs[2], execs[3]);
        let shell_exe = shell.executable.clone();
        assert!(shell_exe.contains("sh"), "{shell_exe}");
        assert_eq!(shell.process.parent_pid, child_pid);
        let test_binary = std::fs::canonicalize(std::env::current_exe().unwrap())
            .unwrap()
            .display()
            .to_string();
        assert_eq!(
            shell.kind,
            ProcessEventKindWire::Executed {
                previous_executable: test_binary.clone(),
                parent_executable: test_binary.clone(),
            }
        );
        // A file named by bytes that are not UTF-8 is still recorded.
        assert!(
            linked.executable.ends_with("/true"),
            "{}",
            linked.executable
        );
        assert_eq!(linked.process.parent_pid, shell.process.pid);
        // `/proc/self` names the caller, not the runtime.
        assert_eq!(reexec.process, shell.process);
        assert_eq!(reexec.executable, shell_exe);
        assert_eq!(replaced.process, shell.process);
        assert!(
            replaced.executable.ends_with("/true"),
            "{}",
            replaced.executable
        );
        assert_eq!(
            replaced.kind,
            ProcessEventKindWire::Executed {
                previous_executable: shell_exe,
                parent_executable: test_binary,
            }
        );
    }

    /// An exec of the caller's own executable through a procfs path that
    /// resolves differently for the runtime names the caller's executable or
    /// the path as given, never the runtime's.
    #[test]
    #[allow(unsafe_code)]
    fn an_indirect_procfs_exec_never_names_the_runtime() {
        use std::os::unix::process::CommandExt as _;

        const CHILD_MARKER: &str = "OPENSHELL_TEST_INDIRECT_PROCFS_CHILD";
        if std::env::var_os(CHILD_MARKER).is_some() {
            let dir = tempfile::tempdir().expect("tempdir");
            std::os::unix::fs::symlink("/proc/self/exe", dir.path().join("me")).expect("link");
            let status = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(
                    "(exec /proc/./self/exe -c :); (cd /proc && exec self/exe -c :); \
                     (exec \"$1/me\" -c :)",
                )
                .arg("sh")
                .arg(dir.path())
                .status()
                .expect("run shell");
            assert!(status.success());
            return;
        }

        let _recording = Recording::start();
        let first = log().lock().next_sequence;
        let (launcher, listener) = crate::linux::workload_launcher::start(true).expect("launcher");
        let listener = Arc::new(listener);
        let done = Arc::new(AtomicBool::new(false));
        let broker = {
            let done = done.clone();
            std::thread::spawn(move || serve_notifications(&listener, &done))
        };
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("test executable"));
        command
            .args([
                "--exact",
                "process_events::tests::an_indirect_procfs_exec_never_names_the_runtime",
                "--nocapture",
            ])
            .env(CHILD_MARKER, "1");
        // SAFETY: the hook only makes async-signal-safe syscalls.
        unsafe {
            command.pre_exec(crate::process::harden_child_process);
        }
        let mut child = launcher
            .execute(move || command.spawn())
            .expect("launcher result")
            .expect("spawn child");
        assert!(child.wait().expect("wait child").success());
        done.store(true, Ordering::Release);
        broker.join().expect("broker");

        let (events, _) = log().read(Some(first - 1), usize::MAX, Duration::ZERO);
        let execs: Vec<_> = events
            .iter()
            .filter(|event| matches!(event.kind, ProcessEventKindWire::Executed { .. }))
            .map(|event| event.executable.as_str())
            .collect();
        assert_eq!(execs.len(), 4, "{execs:#?}");
        let shell = execs[0];
        assert!(shell.contains("sh"), "{shell}");
        for (exec, given) in execs[1..]
            .iter()
            .zip(["/proc/./self/exe", "self/exe", "/me"])
        {
            assert!(
                *exec == shell || exec.ends_with(given),
                "{exec} is neither {shell} nor {given}"
            );
        }
    }

    #[test]
    fn can_execute_checks_owner_group_and_other_bits() {
        // Owner-only 0700: only owner (or root with any +x bit) can execute.
        assert!(!can_execute_for(0o700, 0, 0, 1000, 1000, &[]));
        assert!(can_execute_for(0o700, 1000, 1000, 1000, 1000, &[]));
        assert!(can_execute_for(0o700, 1000, 1000, 0, 0, &[]));
        // Owner explicitly denied (0077) still denies the owner even though group/other allow.
        assert!(!can_execute_for(0o077, 1000, 1000, 1000, 1000, &[]));
        // Group-only 0050: matches egid or supplementary groups.
        assert!(!can_execute_for(0o050, 0, 50, 1000, 1000, &[60]));
        assert!(can_execute_for(0o050, 0, 50, 1000, 50, &[]));
        assert!(can_execute_for(0o050, 0, 50, 1000, 1000, &[50, 60]));
        // Group explicitly denied (0707) denies group member even though other allows.
        assert!(!can_execute_for(0o707, 0, 50, 1000, 50, &[]));
        // World-exec 0001: allows non-owner/non-group.
        assert!(can_execute_for(0o001, 0, 0, 1000, 1000, &[]));
        // No execute bit at all: denied even for root.
        assert!(!can_execute_for(0o666, 0, 0, 0, 0, &[]));
    }

    #[test]
    fn pre_exec_child_exe_recognizes_unreadable_and_runtime_exe() {
        let runtime_exe = "/opt/openshell/bin/openshell-sandbox";
        // Capability-free runtime cannot read a non-dumpable child's exe link.
        assert!(is_pre_exec_child_exe(
            Err(io::Error::from_raw_os_error(libc::EACCES)),
            runtime_exe,
        ));
        // A runtime with CAP_SYS_PTRACE can still read the link; before exec it
        // names the runtime itself.
        assert!(is_pre_exec_child_exe(
            Ok(runtime_exe.to_string()),
            runtime_exe,
        ));
        // Once the child execs a workload binary, it is no longer pre-exec.
        assert!(!is_pre_exec_child_exe(
            Ok("/usr/bin/sh".to_string()),
            runtime_exe,
        ));
        // An unknown runtime executable never matches a readable link.
        assert!(!is_pre_exec_child_exe(Ok(String::new()), ""));
    }

    /// Exec attempts that fail with `EACCES`, `AT_SYMLINK_NOFOLLOW` on a
    /// symlink, or `AT_EMPTY_PATH` on a non-executable descriptor produce no
    /// Launch record; a valid `execveat(AT_EMPTY_PATH)` does.
    #[test]
    #[allow(unsafe_code)]
    fn unexecutable_paths_and_execveat_failures_are_not_recorded() {
        use std::ffi::CString;
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::process::CommandExt as _;

        const CHILD_MARKER: &str = "OPENSHELL_TEST_UNEXECUTABLE_EXEC_CHILD";
        if std::env::var_os(CHILD_MARKER).is_some() {
            let dir = tempfile::tempdir().expect("tempdir");
            let blocked = dir.path().join("blocked");
            std::fs::create_dir(&blocked).expect("create blocked dir");
            std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000))
                .expect("chmod 000");

            let empty_argv: [*const libc::c_char; 1] = [std::ptr::null()];
            let empty_envp: [*const libc::c_char; 1] = [std::ptr::null()];

            // 1. EACCES traversing an unreadable directory.
            let blocked_prog = CString::new(blocked.join("prog").to_str().unwrap()).unwrap();
            // SAFETY: NUL-terminated strings and null-terminated arrays.
            let rc = unsafe {
                libc::execve(
                    blocked_prog.as_ptr(),
                    empty_argv.as_ptr(),
                    empty_envp.as_ptr(),
                )
            };
            assert_eq!(rc, -1);

            // 2. execveat with AT_SYMLINK_NOFOLLOW on a symlink -> ELOOP.
            let link = dir.path().join("true-link");
            std::os::unix::fs::symlink("/bin/true", &link).expect("symlink");
            let link_c = CString::new(link.to_str().unwrap()).unwrap();
            // SAFETY: valid syscall arguments for SYS_execveat.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_execveat,
                    libc::AT_FDCWD,
                    link_c.as_ptr(),
                    empty_argv.as_ptr(),
                    empty_envp.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            assert_eq!(rc, -1);

            // 3. execveat with AT_EMPTY_PATH on a non-executable file -> EACCES.
            let passwd = std::fs::File::open("/etc/passwd").expect("open /etc/passwd");
            let empty = c"";
            // SAFETY: valid syscall arguments for SYS_execveat.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_execveat,
                    passwd.as_raw_fd(),
                    empty.as_ptr(),
                    empty_argv.as_ptr(),
                    empty_envp.as_ptr(),
                    libc::AT_EMPTY_PATH,
                )
            };
            assert_eq!(rc, -1);

            // 4. Valid execveat with AT_EMPTY_PATH on /bin/true in a child.
            let true_fd = rustix::fs::open(
                "/bin/true",
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .expect("open /bin/true");
            // SAFETY: child only invokes execveat and _exit.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                let argv0 = c"true";
                let argv: [*const libc::c_char; 2] = [argv0.as_ptr(), std::ptr::null()];
                // SAFETY: raw syscalls only in forked child.
                unsafe {
                    libc::syscall(
                        libc::SYS_execveat,
                        true_fd.as_raw_fd(),
                        empty.as_ptr(),
                        argv.as_ptr(),
                        empty_envp.as_ptr(),
                        libc::AT_EMPTY_PATH,
                    );
                    libc::_exit(127);
                }
            }
            let mut status = 0;
            // SAFETY: pid is a live child.
            assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);

            std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o700))
                .expect("restore perms");
            return;
        }

        let _recording = Recording::start();
        let first = log().lock().next_sequence;
        let (launcher, listener) = crate::linux::workload_launcher::start(true).expect("launcher");
        let listener = Arc::new(listener);
        let done = Arc::new(AtomicBool::new(false));
        let broker = {
            let done = done.clone();
            std::thread::spawn(move || serve_notifications(&listener, &done))
        };
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("test executable"));
        command
            .args([
                "--exact",
                "process_events::tests::unexecutable_paths_and_execveat_failures_are_not_recorded",
                "--nocapture",
            ])
            .env(CHILD_MARKER, "1");
        // SAFETY: the hook only makes async-signal-safe syscalls.
        unsafe {
            command.pre_exec(crate::process::harden_child_process);
        }
        let mut child = launcher
            .execute(move || command.spawn())
            .expect("launcher result")
            .expect("spawn child");
        assert!(child.wait().expect("wait child").success());
        done.store(true, Ordering::Release);
        broker.join().expect("broker");

        let (events, _) = log().read(Some(first - 1), usize::MAX, Duration::ZERO);
        let execs: Vec<_> = events
            .iter()
            .filter(|event| matches!(event.kind, ProcessEventKindWire::Executed { .. }))
            .map(|event| event.executable.as_str())
            .collect();
        assert!(
            matches!(execs.as_slice(), [exec] if exec.ends_with("/true")),
            "expected only the valid execveat(/bin/true), got: {execs:#?}"
        );
    }

    /// Held by each test that records execs, since they share the log.
    struct Recording(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    impl Recording {
        fn start() -> Self {
            static TURN: Mutex<()> = Mutex::new(());
            Self(
                TURN.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        }
    }

    /// The runtime's own spawns, hardened like every workload child, do not
    /// wait behind a stalled exec observer, including each exec a PATH
    /// search makes.
    #[test]
    #[allow(unsafe_code)]
    fn a_runtime_spawn_does_not_wait_for_the_exec_observer() {
        use std::os::unix::process::CommandExt as _;

        let _recording = Recording::start();
        let (launcher, listener) = crate::linux::workload_launcher::start(true).expect("launcher");
        let listener = Arc::new(listener);
        let done = Arc::new(AtomicBool::new(false));
        let broker = {
            let done = done.clone();
            std::thread::spawn(move || serve_notifications(&listener, &done))
        };
        let stalled = OBSERVER_STALL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let exited = std::thread::scope(|scope| {
            let (spawned, spawn) = mpsc::channel();
            let launcher = &launcher;
            scope.spawn(move || {
                let absolute = std::process::Command::new("/bin/true");
                let mut searched = std::process::Command::new("true");
                searched.env("PATH", "/missing:/usr/bin:/bin");
                for mut command in [absolute, searched] {
                    // SAFETY: the hook only makes async-signal-safe syscalls.
                    unsafe {
                        command.pre_exec(crate::process::harden_child_process);
                    }
                    let exited = launcher
                        .execute(move || command.spawn())
                        .expect("launcher result")
                        .and_then(|mut child| child.wait());
                    let _ = spawned.send(exited);
                }
            });
            let exited: Vec<_> = (0..2)
                .map(|_| spawn.recv_timeout(Duration::from_secs(5)))
                .collect();
            drop(stalled);
            exited
        });
        done.store(true, Ordering::Release);
        broker.join().expect("broker");
        for exited in exited {
            assert!(
                exited
                    .expect("the spawn returned while the observer was stalled")
                    .expect("spawn")
                    .success()
            );
        }
    }

    /// A stalled lookup in one observer worker must not head-of-line block
    /// unrelated parallel workload execs.
    #[test]
    #[allow(unsafe_code)]
    fn a_slow_exec_lookup_does_not_block_parallel_execs() {
        use std::os::unix::process::CommandExt as _;

        const CHILD_MARKER: &str = "OPENSHELL_TEST_PARALLEL_EXEC_CHILD";
        if std::env::var_os(CHILD_MARKER).is_some() {
            // Spawn two concurrent /bin/true processes on separate threads
            // because Command::spawn waits for the child's exec to complete.
            let first = std::thread::spawn(|| {
                std::process::Command::new("/bin/true")
                    .status()
                    .expect("run first")
            });
            // Give the first exec a moment to enter the observer stall barrier
            // before launching the second exec.
            std::thread::sleep(Duration::from_millis(50));
            let second = std::process::Command::new("/bin/true")
                .status()
                .expect("run second");
            assert!(second.success());
            assert!(first.join().expect("join first").success());
            return;
        }

        let _recording = Recording::start();
        let first_seq = log().lock().next_sequence;
        let (launcher, listener) = crate::linux::workload_launcher::start(true).expect("launcher");
        let listener = Arc::new(listener);
        let done = Arc::new(AtomicBool::new(false));
        let broker = {
            let done = done.clone();
            std::thread::spawn(move || serve_notifications(&listener, &done))
        };

        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        *STALL_ONE_WORKER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((entered_tx, release_rx));

        let mut command =
            std::process::Command::new(std::env::current_exe().expect("test executable"));
        command
            .args([
                "--exact",
                "process_events::tests::a_slow_exec_lookup_does_not_block_parallel_execs",
                "--nocapture",
            ])
            .env(CHILD_MARKER, "1");
        // SAFETY: the hook only makes async-signal-safe syscalls.
        unsafe {
            command.pre_exec(crate::process::harden_child_process);
        }
        let mut child = launcher
            .execute(move || command.spawn())
            .expect("launcher result")
            .expect("spawn child");

        // Wait until the first exec is stalled inside one observer worker.
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first exec entered observer");

        // The second exec must be recorded while the first worker is still stalled.
        let (events, _) = log().read(Some(first_seq - 1), usize::MAX, Duration::from_secs(2));
        let recorded_while_stalled = events
            .iter()
            .filter(|event| {
                matches!(event.kind, ProcessEventKindWire::Executed { .. })
                    && event.executable.ends_with("/true")
            })
            .count();

        let _ = release_tx.send(());
        let status = child.wait().expect("wait child");
        done.store(true, Ordering::Release);
        broker.join().expect("broker");

        assert!(status.success());
        assert!(
            recorded_while_stalled >= 1,
            "second exec should be recorded while first observer worker is stalled"
        );
    }

    #[test]
    fn finish_exec_notification_continues_before_recording_and_skips_on_error() {
        let order = std::cell::RefCell::new(Vec::new());
        finish_exec_notification(
            || {
                order.borrow_mut().push("continue");
                Ok(())
            },
            Some("exec"),
            |_, _| order.borrow_mut().push("record"),
        );
        assert_eq!(*order.borrow(), ["continue", "record"]);

        let mut recorded = false;
        finish_exec_notification(
            || Err(io::Error::from_raw_os_error(libc::ENOENT)),
            Some("exec"),
            |_, _| recorded = true,
        );
        assert!(!recorded, "stale notification must not be recorded");

        let mut continued = false;
        finish_exec_notification(
            || {
                continued = true;
                Ok(())
            },
            None::<&str>,
            |_, _| panic!("None must not record"),
        );
        assert!(continued);
    }

    #[test]
    fn finish_exec_notification_captures_timestamp_before_continuing_syscall() {
        let log = ProcessEventLog::new(8);
        let before = now_ms();
        let mut resumed_at = None;
        finish_exec_notification(
            || {
                std::thread::sleep(Duration::from_millis(20));
                resumed_at = Some(now_ms());
                std::thread::sleep(Duration::from_millis(20));
                Ok(())
            },
            Some(process(42)),
            |proc, observed_at| {
                std::thread::sleep(Duration::from_millis(10));
                log.record_at(proc, "/bin/true", executed(), observed_at);
            },
        );

        let (events, _) = log.read(Some(0), MAX_READ, Duration::ZERO);
        assert_eq!(events.len(), 1);
        let resumed_at = resumed_at.unwrap();
        assert!(
            events[0].time_ms >= before,
            "exec timestamp ({}) must not precede start ({before})",
            events[0].time_ms
        );
        assert!(
            events[0].time_ms < resumed_at,
            "exec timestamp ({}) must be captured before continue_exec ({resumed_at})",
            events[0].time_ms
        );
    }

    #[test]
    fn nonblocking_drain_delivers_over_one_batch_and_pending_suppressions() {
        for capacity in [512, 300] {
            // Test both a non-full log (512) and a full ring buffer (300) with
            // 300 unread events plus pending suppressions within the 60s
            // report interval.
            let log = ProcessEventLog::with_exec_rate(capacity, 300, 0)
                .reporting_suppressed_every(Duration::from_mins(1));
            // Seed `suppressed_reported` so the later suppressions fall inside
            // the report interval and rely on nonblocking reads to flush them.
            log.suppress_exec();
            let (initial, lost) = log.read(Some(0), MAX_READ, Duration::ZERO);
            assert_eq!(lost, 0);
            assert_eq!(
                initial
                    .iter()
                    .map(|event| event.kind.clone())
                    .collect::<Vec<_>>(),
                [ProcessEventKindWire::Suppressed { count: 1 }]
            );
            let mut after = Some(initial[0].sequence);

            for pid in 1..=300 {
                assert!(log.record_exec(process(pid), "/bin/true", executed()));
            }
            for pid in 301..=317 {
                assert!(!log.record_exec(process(pid), "/bin/true", executed()));
            }

            let mut drained = Vec::new();
            let mut total_lost = 0;
            let mut batches = 0;
            loop {
                batches += 1;
                let (events, lost) = log.read(after, MAX_READ, Duration::ZERO);
                total_lost += lost;
                if events.is_empty() {
                    break;
                }
                after = events.last().map(|event| event.sequence);
                drained.extend(events);
            }

            assert_eq!(total_lost, 0, "capacity={capacity}");
            assert!(batches >= 3, "expected multiple batches, got {batches}");
            assert_eq!(drained.len(), 301, "capacity={capacity}");
            assert_eq!(
                drained.last().unwrap().kind,
                ProcessEventKindWire::Suppressed { count: 17 }
            );
        }
    }

    /// Once a runtime spawn's exec succeeds, the workload's next exec is
    /// recorded, even before the spawn returns.
    #[test]
    #[allow(unsafe_code)]
    fn an_exec_before_the_runtime_spawn_returns_is_recorded() {
        use std::os::unix::process::CommandExt as _;

        let _recording = Recording::start();
        let first = log().lock().next_sequence;
        let (launcher, listener) = crate::linux::workload_launcher::start(true).expect("launcher");
        let listener = Arc::new(listener);
        let done = Arc::new(AtomicBool::new(false));
        let broker = {
            let done = done.clone();
            std::thread::spawn(move || serve_notifications(&listener, &done))
        };
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "exec /bin/true"]);
        // SAFETY: the hook only makes async-signal-safe syscalls.
        unsafe {
            command.pre_exec(crate::process::harden_child_process);
        }
        let mut child = launcher
            .execute(move || {
                let child = command.spawn();
                std::thread::sleep(Duration::from_millis(500));
                child
            })
            .expect("launcher result")
            .expect("spawn child");
        let child_pid = child.id();
        assert!(child.wait().expect("wait child").success());
        done.store(true, Ordering::Release);
        broker.join().expect("broker");

        let (events, _) = log().read(Some(first - 1), usize::MAX, Duration::ZERO);
        let execs: Vec<_> = events
            .iter()
            .filter(|event| {
                event.process.pid == child_pid
                    && matches!(event.kind, ProcessEventKindWire::Executed { .. })
            })
            .map(|event| event.executable.as_str())
            .collect();
        assert!(
            matches!(execs.as_slice(), [exec] if exec.ends_with("bin/true")),
            "{execs:?}"
        );
    }

    /// An exec from a thread other than the process's first is recorded
    /// under the process, which the exec leaves with only that thread.
    #[test]
    fn an_exec_from_a_secondary_thread_is_recorded_under_its_process() {
        use std::os::unix::process::CommandExt as _;

        const CHILD_MARKER: &str = "OPENSHELL_TEST_THREAD_EXEC_CHILD";
        if std::env::var_os(CHILD_MARKER).is_some() {
            let error = std::thread::spawn(|| std::process::Command::new("/bin/true").exec())
                .join()
                .expect("exec thread");
            panic!("exec failed: {error}");
        }

        let _recording = Recording::start();
        let first = log().lock().next_sequence;
        let (launcher, listener) = crate::linux::workload_launcher::start(true).expect("launcher");
        let listener = Arc::new(listener);
        let done = Arc::new(AtomicBool::new(false));
        let broker = {
            let done = done.clone();
            std::thread::spawn(move || serve_notifications(&listener, &done))
        };
        let executable = std::env::current_exe().expect("test executable");
        let mut child = launcher
            .execute(move || {
                std::process::Command::new(executable)
                    .args([
                        "--exact",
                        "process_events::tests::an_exec_from_a_secondary_thread_is_recorded_under_its_process",
                        "--nocapture",
                    ])
                    .env(CHILD_MARKER, "1")
                    .stdout(std::process::Stdio::null())
                    .spawn()
            })
            .expect("launcher result")
            .expect("spawn child");
        let child_pid = child.id();
        assert!(child.wait().expect("wait child").success());
        done.store(true, Ordering::Release);
        broker.join().expect("broker");

        let (events, _) = log().read(Some(first - 1), usize::MAX, Duration::ZERO);
        let exec = events
            .iter()
            .find(|event| {
                matches!(event.kind, ProcessEventKindWire::Executed { .. })
                    && event.executable.ends_with("/true")
            })
            .unwrap_or_else(|| panic!("no exec of /bin/true: {events:#?}"));
        assert_eq!(exec.process.pid, child_pid);
    }

    /// A workload process that clears `PR_SET_DUMPABLE` blocks `process_vm_readv`
    /// and `/proc/<tid>/mem` from a capability-free runtime, so it must still be
    /// recorded (with an empty/unreadable executable) rather than hiding its exec.
    #[test]
    #[allow(unsafe_code)]
    fn non_dumpable_process_exec_is_still_recorded_as_unreadable() {
        use std::os::unix::process::CommandExt as _;

        const CHILD_MARKER: &str = "OPENSHELL_TEST_NON_DUMPABLE_EXEC_CHILD";
        if std::env::var_os(CHILD_MARKER).is_some() {
            // SAFETY: single-threaded test helper; pre_exec runs only prctl before execve.
            let mut execve_cmd = std::process::Command::new("/bin/true");
            unsafe {
                execve_cmd.pre_exec(|| {
                    if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let execve_child = execve_cmd.spawn().expect("spawn non-dumpable execve");
            let execve_pid = execve_child.id();
            assert!(
                execve_child
                    .wait_with_output()
                    .expect("wait execve")
                    .status
                    .success()
            );

            // Also verify non-dumpable execveat(..., AT_EMPTY_PATH).
            let fd = rustix::fs::open(
                c"/bin/true",
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .expect("open /bin/true");
            let empty_child = unsafe { libc::fork() };
            assert!(empty_child >= 0, "fork failed");
            if empty_child == 0 {
                let empty = c"";
                let argv: [*const libc::c_char; 2] = [c"true".as_ptr(), std::ptr::null()];
                let envp: [*const libc::c_char; 1] = [std::ptr::null()];
                unsafe {
                    if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                        libc::_exit(91);
                    }
                    libc::syscall(
                        libc::SYS_execveat,
                        fd.as_raw_fd(),
                        empty.as_ptr(),
                        argv.as_ptr(),
                        envp.as_ptr(),
                        libc::AT_EMPTY_PATH,
                    );
                    libc::_exit(92);
                }
            }
            let mut status = 0;
            assert_eq!(
                unsafe { libc::waitpid(empty_child, &raw mut status, 0) },
                empty_child
            );
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
            println!("NON_DUMPABLE_PIDS:{execve_pid} {empty_child}");
            return;
        }

        let _recording = Recording::start();
        let (first, _) = log().read(None, 0, Duration::ZERO);
        let first = first.last().map_or(1, |event| event.sequence + 1);
        let (launcher, listener) = crate::linux::workload_launcher::start(true).expect("launcher");
        let listener = Arc::new(listener);
        let done = Arc::new(AtomicBool::new(false));
        let broker = {
            let done = done.clone();
            std::thread::spawn(move || serve_notifications(&listener, &done))
        };
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("test executable"));
        command
            .args([
                "--exact",
                "process_events::tests::non_dumpable_process_exec_is_still_recorded_as_unreadable",
                "--nocapture",
            ])
            .env(CHILD_MARKER, "1")
            .stdout(std::process::Stdio::piped());
        // SAFETY: the hook only makes async-signal-safe syscalls.
        unsafe {
            command.pre_exec(crate::process::harden_child_process);
        }
        let child = launcher
            .execute(move || command.spawn())
            .expect("launcher result")
            .expect("spawn child");
        let output = child.wait_with_output().expect("wait child");
        assert!(output.status.success(), "child failed: {output:?}");
        done.store(true, Ordering::Release);
        broker.join().expect("broker");

        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        let pids: Vec<u32> = stdout
            .lines()
            .find_map(|line| line.strip_prefix("NON_DUMPABLE_PIDS:"))
            .unwrap_or_else(|| panic!("missing pids line in stdout: {stdout:?}"))
            .split_whitespace()
            .map(|token| token.parse::<u32>().expect("pid u32"))
            .collect();
        assert_eq!(pids.len(), 2, "expected 2 grandchild pids, got: {stdout:?}");

        let (events, _) = log().read(Some(first - 1), usize::MAX, Duration::ZERO);
        let capability_free = rustix::process::geteuid().as_raw() != 0;
        for pid in pids {
            let exec = events
                .iter()
                .find(|event| {
                    matches!(event.kind, ProcessEventKindWire::Executed { .. })
                        && event.process.pid == pid
                })
                .unwrap_or_else(|| {
                    panic!("non-dumpable exec for pid {pid} was hidden: {events:#?}")
                });
            if capability_free {
                assert!(
                    exec.executable.is_empty(),
                    "expected empty/unreadable executable without CAP_SYS_PTRACE, got: {exec:#?}"
                );
            }
        }
    }

    #[allow(unsafe_code)]
    fn serve_notifications(listener: &Arc<NotificationListener>, done: &AtomicBool) {
        use std::os::fd::BorrowedFd;
        while !done.load(Ordering::Acquire) {
            // SAFETY: the listener outlives this borrow.
            let fd = unsafe { BorrowedFd::borrow_raw(listener.as_raw_fd()) };
            let mut descriptors = [nix::poll::PollFd::new(fd, nix::poll::PollFlags::POLLIN)];
            if nix::poll::poll(&mut descriptors, nix::poll::PollTimeout::from(50_u16)).unwrap_or(0)
                == 0
            {
                continue;
            }
            let Ok(notification) = listener.receive() else {
                continue;
            };
            let syscall = i64::from(notification.syscall);
            if syscall == libc::SYS_execve || syscall == libc::SYS_execveat {
                observe_exec(listener, notification).expect("continue exec");
            } else {
                let _ = listener.respond_continue(notification.id);
            }
        }
    }

    #[test]
    fn own_procfs_rel_path_matches_only_exe_and_numeric_fds() {
        assert_eq!(
            own_procfs_rel_path(22, 11, b"/proc/self/exe").map(|p| p.as_c_str().to_owned()),
            Some(c"11/exe".to_owned())
        );
        assert_eq!(
            own_procfs_rel_path(22, 11, b"/proc/self/fd/5").map(|p| p.as_c_str().to_owned()),
            Some(c"11/fd/5".to_owned())
        );
        assert_eq!(
            own_procfs_rel_path(22, 11, b"/proc/thread-self/exe").map(|p| p.as_c_str().to_owned()),
            Some(c"11/task/22/exe".to_owned())
        );
        assert_eq!(
            own_procfs_rel_path(22, 11, b"/proc/thread-self/fd/12")
                .map(|p| p.as_c_str().to_owned()),
            Some(c"11/task/22/fd/12".to_owned())
        );
        assert!(own_procfs_rel_path(22, 11, b"/proc/self/cwd").is_none());
        assert!(own_procfs_rel_path(22, 11, b"/proc/self/fd/").is_none());
        assert!(own_procfs_rel_path(22, 11, b"/proc/self/fd/5a").is_none());
        assert!(own_procfs_rel_path(22, 11, b"/bin/true").is_none());
    }

    #[test]
    fn fd_target_path_resolves_opened_executable_after_open() {
        let fd = rustix::fs::open(
            c"/bin/true",
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .expect("open /bin/true");
        let resolved = fd_target_path(&fd).expect("resolve fd path");
        assert!(
            resolved.ends_with("/true"),
            "expected resolved path ending in /true, got {resolved}"
        );
    }

    #[test]
    fn an_empty_read_waits_for_the_next_event() {
        let log = Arc::new(ProcessEventLog::new(8));
        let started = Instant::now();
        let (events, lost) = log.read(Some(0), MAX_READ, Duration::from_millis(50));
        assert!(events.is_empty());
        assert_eq!(lost, 0);
        assert!(started.elapsed() >= Duration::from_millis(50));

        let writer = log.clone();
        let recorder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            writer.record(process(7), "/bin/sh", ProcessEventKindWire::Launched);
        });
        let (events, _) = log.read(Some(0), MAX_READ, Duration::from_secs(10));
        recorder.join().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].process.pid, 7);
    }
}
