// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OCSF `process` and `actor` objects.

use serde::{Deserialize, Serialize};

use super::{File, User};

/// OCSF Process object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    /// Process name (e.g., "python3").
    pub name: String,

    /// Process ID.
    pub pid: i64,

    /// Full command line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmd_line: Option<String>,

    /// Parent process.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_process: Option<Box<Self>>,

    /// Process start time, in milliseconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_time: Option<i64>,

    /// The account the process runs as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,

    /// The executable image the process runs, with its content digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<File>,
}

impl Process {
    /// Create a new process with name and PID.
    #[must_use]
    pub fn new(name: &str, pid: i64) -> Self {
        Self {
            name: name.to_string(),
            pid,
            cmd_line: None,
            parent_process: None,
            created_time: None,
            user: None,
            file: None,
        }
    }

    /// Set the command line.
    #[must_use]
    pub fn with_cmd_line(mut self, cmd_line: &str) -> Self {
        self.cmd_line = Some(cmd_line.to_string());
        self
    }

    /// Set the parent process.
    #[must_use]
    pub fn with_parent(mut self, parent: Self) -> Self {
        self.parent_process = Some(Box::new(parent));
        self
    }

    /// Set the start time and the pid of the direct parent, when one is named.
    #[must_use]
    pub fn with_instance(mut self, parent_pid: u32, created_time: i64) -> Self {
        self.created_time = Some(created_time);
        if let Some(parent) = self.parent_process.as_mut() {
            parent.pid = i64::from(parent_pid);
        }
        self
    }

    /// Record the SHA-256 of this process's executable as `file.hashes`.
    ///
    /// The file is named after `name`, the executable path.
    #[must_use]
    pub fn with_executable_sha256(mut self, sha256: impl Into<String>) -> Self {
        self.file = Some(File::executable_sha256(&self.name, sha256));
        self
    }

    /// Record executable SHA-256 digests along the process chain.
    ///
    /// Each entry pairs the executable path a digest belongs to with the
    /// digest, if known: the first entry is this process, the next its
    /// parent, and so on. The walk stops at the first process whose `name`
    /// differs from the entry's path, so a digest is never attached to a
    /// process other than the one it was computed for. A `None` digest leaves
    /// that process without a `file`; entries past the end of the chain are
    /// ignored.
    #[must_use]
    pub fn with_lineage_sha256<'a, I>(mut self, lineage: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, Option<&'a str>)>,
    {
        let mut current = Some(&mut self);
        for (path, digest) in lineage {
            let Some(process) = current else {
                break;
            };
            if process.name != path {
                break;
            }
            if let Some(digest) = digest {
                process.file = Some(File::executable_sha256(&process.name, digest));
            }
            current = process.parent_process.as_deref_mut();
        }
        self
    }

    /// Build a process chain from bypass detection fields.
    ///
    /// Parses an ancestors string like "bash -> node" into a parent chain.
    #[must_use]
    pub fn from_bypass(binary: &str, pid: &str, ancestors: &str) -> Self {
        let pid = pid.parse::<i64>().unwrap_or(0);
        let mut proc = Self::new(binary, pid);

        // Parse ancestor chain "grandparent -> parent" into nested parent_process
        let parts: Vec<&str> = ancestors.split(" -> ").collect();
        if parts.len() >= 2 {
            let mut parent = Self::new(parts[parts.len() - 1], 0);
            for ancestor in parts[..parts.len() - 1].iter().rev() {
                parent = Self::new(ancestor, 0).with_parent(parent);
            }
            proc.parent_process = Some(Box::new(parent));
        } else if !ancestors.is_empty() && ancestors != binary {
            proc.parent_process = Some(Box::new(Self::new(ancestors, 0)));
        }

        proc
    }
}

/// OCSF Actor object — the entity that initiated the event.
///
/// The schema requires at least one attribute; the constructors set exactly
/// one of `process` or `user`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// The process that performed the action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,

    /// The principal that performed the action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
}

impl Actor {
    /// An actor identified by the process that performed the action.
    #[must_use]
    pub fn process(process: Process) -> Self {
        Self {
            process: Some(process),
            user: None,
        }
    }

    /// An actor identified by an authenticated principal.
    #[must_use]
    pub fn user(user: User) -> Self {
        Self {
            process: None,
            user: Some(user),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_creation() {
        let proc = Process::new("python3", 42).with_cmd_line("python3 /app/main.py");
        assert_eq!(proc.name, "python3");
        assert_eq!(proc.pid, 42);
        assert_eq!(proc.cmd_line.as_deref(), Some("python3 /app/main.py"));
    }

    #[test]
    fn process_instance_sets_start_time_and_parent_pid() {
        let proc = Process::from_bypass("/usr/bin/curl", "57", "/usr/bin/sh")
            .with_instance(42, 1_793_750_400_123);
        let json = serde_json::to_value(&proc).unwrap();
        assert_eq!(json["pid"], 57);
        assert_eq!(json["created_time"], 1_793_750_400_123_i64);
        assert_eq!(json["parent_process"]["name"], "/usr/bin/sh");
        assert_eq!(json["parent_process"]["pid"], 42);

        let orphan = Process::new("/usr/bin/curl", 57).with_instance(42, 1);
        assert!(orphan.parent_process.is_none());
        assert_eq!(orphan.created_time, Some(1));
    }

    #[test]
    fn executable_sha256_sets_file_hashes() {
        let digest = "ab".repeat(32);
        let proc = Process::new("/sandbox/helper", 7).with_executable_sha256(digest.clone());
        let json = serde_json::to_value(&proc).unwrap();
        assert_eq!(json["file"]["name"], "helper");
        assert_eq!(json["file"]["path"], "/sandbox/helper");
        assert_eq!(json["file"]["hashes"][0]["algorithm_id"], 3);
        assert_eq!(json["file"]["hashes"][0]["value"], digest);
    }

    #[test]
    fn lineage_sha256_follows_parent_chain_and_skips_unknown() {
        let leaf = "11".repeat(32);
        let grandparent = "33".repeat(32);
        let proc = Process::from_bypass("/usr/bin/nc", "9", "/bin/sh -> /usr/bin/python3")
            .with_lineage_sha256([
                ("/usr/bin/nc", Some(leaf.as_str())),
                ("/bin/sh", None),
                ("/usr/bin/python3", Some(grandparent.as_str())),
                ("/sbin/init", Some("44".repeat(32).as_str())),
            ]);
        let json = serde_json::to_value(&proc).unwrap();
        assert_eq!(json["file"]["hashes"][0]["value"], leaf);
        assert_eq!(json["parent_process"]["name"], "/bin/sh");
        assert!(json["parent_process"].get("file").is_none());
        assert_eq!(
            json["parent_process"]["parent_process"]["file"]["hashes"][0]["value"],
            grandparent
        );
    }

    #[test]
    fn lineage_sha256_stops_where_chain_and_lineage_disagree() {
        // A path containing the " -> " separator splits into extra parents,
        // so the chain no longer lines up with the lineage it was built from.
        let parent = "22".repeat(32);
        let proc = Process::from_bypass("/usr/bin/nc", "9", "/tmp/a -> b").with_lineage_sha256([
            ("/usr/bin/nc", Some("11".repeat(32).as_str())),
            ("/tmp/a -> b", Some(parent.as_str())),
        ]);
        assert!(proc.file.is_some());
        let first_parent = proc.parent_process.as_ref().unwrap();
        assert_eq!(first_parent.name, "/tmp/a");
        assert!(first_parent.file.is_none());
        assert!(first_parent.parent_process.as_ref().unwrap().file.is_none());
    }

    #[test]
    fn process_without_digest_omits_file() {
        let json = serde_json::to_value(Process::new("/usr/bin/curl", 1)).unwrap();
        assert!(json.get("file").is_none());
    }

    #[test]
    fn test_process_with_parent() {
        let proc = Process::new("python3", 42).with_parent(Process::new("bash", 1));
        let parent = proc.parent_process.as_ref().unwrap();
        assert_eq!(parent.name, "bash");
        assert_eq!(parent.pid, 1);
    }

    #[test]
    fn test_process_from_bypass() {
        let proc = Process::from_bypass("node", "1234", "bash -> node");
        assert_eq!(proc.name, "node");
        assert_eq!(proc.pid, 1234);
        let parent = proc.parent_process.as_ref().unwrap();
        assert_eq!(parent.name, "bash");
    }

    #[test]
    fn test_process_from_bypass_deep_chain() {
        let proc = Process::from_bypass("node", "1234", "init -> bash -> node");
        assert_eq!(proc.name, "node");
        let parent = proc.parent_process.as_ref().unwrap();
        assert_eq!(parent.name, "init");
        let grandparent = parent.parent_process.as_ref().unwrap();
        assert_eq!(grandparent.name, "bash");
    }

    #[test]
    fn test_process_serialization() {
        let proc = Process::new("python3", 42);
        let json = serde_json::to_value(&proc).unwrap();
        assert_eq!(json["name"], "python3");
        assert_eq!(json["pid"], 42);
        assert!(json.get("cmd_line").is_none());
        assert!(json.get("parent_process").is_none());
    }

    #[test]
    fn test_actor_serialization() {
        let actor = Actor::process(Process::new("python3", 42));
        let json = serde_json::to_value(&actor).unwrap();
        assert_eq!(json["process"]["name"], "python3");
        assert!(json.get("user").is_none());
    }

    #[test]
    fn test_user_actor_serialization() {
        let actor = Actor::user(User::new("alice", crate::enums::UserTypeId::User));
        let json = serde_json::to_value(&actor).unwrap();
        assert_eq!(json["user"]["uid"], "alice");
        assert!(json.get("process").is_none());
    }
}
