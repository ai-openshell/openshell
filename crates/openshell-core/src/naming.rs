// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha256};

/// Stable 80-bit DNS naming digest over NUL-separated name components.
/// Callers supply components without embedded NULs.
pub fn dns_name_hash(components: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for (index, component) in components.iter().enumerate() {
        if index != 0 {
            hasher.update([0]);
        }
        hasher.update(component.as_bytes());
    }
    let digest = hasher.finalize();
    base32_lower_no_padding(&digest[..10])
}

fn base32_lower_no_padding(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut output = String::with_capacity(16);
    let mut accumulator = 0_u32;
    let mut bits = 0_u8;
    for byte in bytes {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(char::from(
                ALPHABET[((accumulator >> bits) & 0x1f) as usize],
            ));
        }
    }
    if bits > 0 {
        output.push(char::from(
            ALPHABET[((accumulator << (5 - bits)) & 0x1f) as usize],
        ));
    }
    output
}

/// Namespace name for a newly created managed workspace namespace.
///
/// The name is hashed so long workspace and gateway names still fit the
/// DNS-1123 label limit.
#[must_use]
pub fn managed_workspace_namespace(gateway_id: &str, workspace: &str) -> String {
    let digest = dns_name_hash(&["kubernetes-managed-namespace-v1", gateway_id, workspace]);
    format!("os-ws-v1-{digest}")
}

/// Readable managed workspace namespace name used by earlier versions.
///
/// Existing namespaces keep this name until the workspace is deleted, so
/// lookups and identity checks must accept it alongside
/// [`managed_workspace_namespace`].
#[must_use]
pub fn legacy_managed_workspace_namespace(gateway_id: &str, workspace: &str) -> String {
    format!("openshell-{gateway_id}-{workspace}")
}

/// Whether `name` is a managed workspace namespace name for this gateway and
/// workspace, in either the current hashed form or the legacy readable form.
#[must_use]
pub fn is_managed_workspace_namespace(name: &str, gateway_id: &str, workspace: &str) -> bool {
    name == managed_workspace_namespace(gateway_id, workspace)
        || name == legacy_managed_workspace_namespace(gateway_id, workspace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_workspace_namespace_accepts_hashed_and_legacy_names() {
        let hashed = managed_workspace_namespace("gw1", "team-a");
        assert!(hashed.starts_with("os-ws-v1-"));
        assert!(is_managed_workspace_namespace(&hashed, "gw1", "team-a"));
        assert!(is_managed_workspace_namespace(
            "openshell-gw1-team-a",
            "gw1",
            "team-a"
        ));
        assert!(!is_managed_workspace_namespace(&hashed, "gw1", "team-b"));
        assert!(!is_managed_workspace_namespace(
            "openshell-gw1-team-b",
            "gw1",
            "team-a"
        ));
        assert!(!is_managed_workspace_namespace(
            "openshell-other-team-a",
            "gw1",
            "team-a"
        ));
    }
}
