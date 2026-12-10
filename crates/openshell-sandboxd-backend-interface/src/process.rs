// SPDX-License-Identifier: Apache-2.0

//! Host-process handles shared by process-based runtime backends.
//!
//! Each running instance is identified by its PID and kernel start time so a
//! recycled PID is never mistaken for the instance after an `openshell-sandboxd`
//! restart. A process whose PID was never recorded (crash between spawn and
//! journal) is found only by exact launch coordinates supplied by the backend.

use std::path::PathBuf;
#[cfg(not(target_os = "linux"))]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

/// A started runtime process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstanceProcess {
    pub pid: i32,
    pub start_ticks: u64,
    pub started_at_ms: i64,
}

#[must_use]
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// Exact launch coordinates a backend supplies for crash-recovery discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchCoordinates {
    /// File the process must be executing (compared by device and inode).
    pub executable: PathBuf,
    /// Real UID the process must run as.
    pub uid: u32,
    /// `(flag, value)` pairs that must each appear exactly once, adjacent,
    /// in the process's argument vector.
    pub arguments: Vec<(String, String)>,
}

/// Outcome of searching for an instance's process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Discovery {
    NotFound,
    Found(InstanceProcess),
    /// Several processes match; none may be adopted or signaled.
    Ambiguous(usize),
}

#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;
    use std::time::Duration;

    use crate::process::{Discovery, InstanceProcess, LaunchCoordinates, now_ms};

    /// The start time of `pid` in clock ticks since boot, if it is a live
    /// (non-zombie) process.
    #[must_use]
    pub fn process_start_ticks(pid: i32) -> Option<u64> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_name = &stat[stat.rfind(')')? + 2..];
        let fields = after_name.split_whitespace().collect::<Vec<_>>();
        if fields.first() == Some(&"Z") || fields.first() == Some(&"X") {
            return None;
        }
        fields.get(19)?.parse().ok()
    }

    /// Whether the process still runs.
    #[must_use]
    pub fn is_alive(process: &InstanceProcess) -> bool {
        process_start_ticks(process.pid) == Some(process.start_ticks)
    }

    fn file_identity(path: &Path) -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(path)
            .ok()
            .map(|metadata| (metadata.dev(), metadata.ino()))
    }

    fn real_uid(pid: u32) -> Option<u32> {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    }

    fn matches_launch(pid: u32, coordinates: &LaunchCoordinates, executable: (u64, u64)) -> bool {
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            return false;
        };
        let arguments = cmdline.split(|byte| *byte == 0).collect::<Vec<_>>();
        let value_of = |flag: &[u8]| {
            let mut values = arguments
                .windows(2)
                .filter(|pair| pair[0] == flag)
                .map(|pair| pair[1]);
            let first = values.next();
            if values.next().is_some() { None } else { first }
        };
        !coordinates.arguments.is_empty()
            && coordinates
                .arguments
                .iter()
                .all(|(flag, value)| value_of(flag.as_bytes()) == Some(value.as_bytes()))
            && file_identity(Path::new(&format!("/proc/{pid}/exe"))) == Some(executable)
            && real_uid(pid) == Some(coordinates.uid)
    }

    /// Find the live process launched at `coordinates`.
    #[must_use]
    pub fn discover(coordinates: &LaunchCoordinates) -> Discovery {
        let Some(executable) = file_identity(&coordinates.executable) else {
            return Discovery::NotFound;
        };
        let own = std::process::id();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Discovery::NotFound;
        };
        let mut found = Vec::new();
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            if pid == own || !matches_launch(pid, coordinates, executable) {
                continue;
            }
            if let Ok(pid) = i32::try_from(pid)
                && let Some(start_ticks) = process_start_ticks(pid)
            {
                found.push(InstanceProcess {
                    pid,
                    start_ticks,
                    started_at_ms: now_ms(),
                });
            }
        }
        match found.len() {
            0 => Discovery::NotFound,
            1 => Discovery::Found(found[0]),
            count => Discovery::Ambiguous(count),
        }
    }

    /// Terminate a process: SIGTERM, then SIGKILL after `grace`.
    pub async fn terminate(process: &InstanceProcess, grace: Duration) {
        use nix::sys::signal::{Signal, kill};
        let pid = nix::unistd::Pid::from_raw(process.pid);
        if !is_alive(process) {
            return;
        }
        let _ = kill(pid, Signal::SIGTERM);
        let deadline = tokio::time::Instant::now() + grace;
        while is_alive(process) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if is_alive(process) {
            let _ = kill(pid, Signal::SIGKILL);
            while is_alive(process) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{discover, is_alive, process_start_ticks, terminate};

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn process_start_ticks(_pid: i32) -> Option<u64> {
    None
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn is_alive(_process: &InstanceProcess) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn discover(_coordinates: &LaunchCoordinates) -> Discovery {
    Discovery::NotFound
}

#[cfg(not(target_os = "linux"))]
pub async fn terminate(_process: &InstanceProcess, _grace: Duration) {}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn start_ticks_identify_live_processes_only() {
        let own = i32::try_from(std::process::id()).unwrap();
        let ticks = process_start_ticks(own).unwrap();
        assert!(is_alive(&InstanceProcess {
            pid: own,
            start_ticks: ticks,
            started_at_ms: 0,
        }));
        assert!(!is_alive(&InstanceProcess {
            pid: own,
            start_ticks: ticks + 1,
            started_at_ms: 0,
        }));
    }

    #[test]
    fn coordinates_without_required_arguments_match_nothing() {
        let coordinates = LaunchCoordinates {
            executable: std::env::current_exe().unwrap(),
            uid: nix::unistd::getuid().as_raw(),
            arguments: Vec::new(),
        };
        assert_eq!(discover(&coordinates), Discovery::NotFound);
    }
}
