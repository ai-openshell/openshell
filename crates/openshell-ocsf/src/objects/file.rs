// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OCSF `file` and `fingerprint` objects.

use serde::{Deserialize, Serialize};

/// OCSF `file.type_id` for a regular file.
const REGULAR_FILE_TYPE_ID: u8 = 1;
/// OCSF `fingerprint.algorithm_id` for SHA-256.
const SHA256_ALGORITHM_ID: u8 = 3;

/// OCSF Fingerprint object: a digest of a file's content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    /// Hash algorithm id (3 = SHA-256).
    pub algorithm_id: u8,

    /// Hash algorithm caption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,

    /// Lowercase hexadecimal digest.
    pub value: String,
}

impl Fingerprint {
    /// A SHA-256 fingerprint from its lowercase hexadecimal value.
    #[must_use]
    pub fn sha256(value: impl Into<String>) -> Self {
        Self {
            algorithm_id: SHA256_ALGORITHM_ID,
            algorithm: Some("SHA-256".to_string()),
            value: value.into(),
        }
    }
}

/// OCSF File object, used here for the executable image of a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    /// File name without its directory.
    pub name: String,

    /// Full path, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,

    /// File type id (1 = Regular File).
    pub type_id: u8,

    /// File type caption.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_label: Option<String>,

    /// Digests of the file's content.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<Fingerprint>,
}

impl File {
    /// A regular file identified by `path` with a SHA-256 content digest.
    ///
    /// `name` is the last path component, or the whole value when it has no
    /// separator; `path` is set only for an absolute path.
    #[must_use]
    pub fn executable_sha256(path: &str, sha256: impl Into<String>) -> Self {
        let name = path.rsplit('/').next().unwrap_or(path);
        Self {
            name: if name.is_empty() { path } else { name }.to_string(),
            path: path.starts_with('/').then(|| path.to_string()),
            type_id: REGULAR_FILE_TYPE_ID,
            type_label: Some("Regular File".to_string()),
            hashes: vec![Fingerprint::sha256(sha256)],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_sha256_serializes_ocsf_file_with_fingerprint() {
        let digest = "ab".repeat(32);
        let file = File::executable_sha256("/sandbox/helper", digest.clone());
        let json = serde_json::to_value(&file).unwrap();
        assert_eq!(json["name"], "helper");
        assert_eq!(json["path"], "/sandbox/helper");
        assert_eq!(json["type_id"], 1);
        assert_eq!(json["type"], "Regular File");
        assert_eq!(json["hashes"][0]["algorithm_id"], 3);
        assert_eq!(json["hashes"][0]["algorithm"], "SHA-256");
        assert_eq!(json["hashes"][0]["value"], digest);
    }

    #[test]
    fn executable_sha256_without_directory_keeps_name_and_omits_path() {
        let file = File::executable_sha256("node", "00".repeat(32));
        assert_eq!(file.name, "node");
        assert!(file.path.is_none());
    }
}
