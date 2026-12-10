// SPDX-License-Identifier: Apache-2.0

//! Identifiers of node-local sandbox instance resources.

/// Length of an instance ID: lowercase hexadecimal, unique per generation on a node.
pub const INSTANCE_ID_LEN: usize = 10;
/// Prefix of every TAP device `openshell-sandboxd` owns. Kernel interface names
/// are at most 15 bytes: 4 + [`INSTANCE_ID_LEN`] = 14.
pub const TAP_PREFIX: &str = "osnd";

/// Whether `instance_id` is a well-formed instance ID. Instance IDs name host
/// paths and network interfaces, so nothing else is accepted.
#[must_use]
pub fn is_valid_instance_id(instance_id: &str) -> bool {
    instance_id.len() == INSTANCE_ID_LEN
        && instance_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The TAP device of an instance.
#[must_use]
pub fn tap_name(instance_id: &str) -> String {
    format!("{TAP_PREFIX}{instance_id}")
}

/// Sandbox IDs come from the gateway; they name host directories, so reject
/// anything that is not a conservative identifier.
#[must_use]
pub fn is_valid_sandbox_id(sandbox_id: &str) -> bool {
    !sandbox_id.is_empty()
        && sandbox_id.len() <= 128
        && sandbox_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && !sandbox_id.starts_with('.')
}

/// Runtime generations are gateway-issued UUIDs; accept the same conservative
/// alphabet as sandbox IDs.
#[must_use]
pub fn is_valid_generation(generation: &str) -> bool {
    is_valid_sandbox_id(generation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_conservative() {
        assert!(is_valid_instance_id("0123abcdef"));
        assert!(!is_valid_instance_id("0123ABCDEF"));
        assert!(!is_valid_instance_id("0123abcde"));
        assert!(!is_valid_instance_id("../../etc0"));
        assert_eq!(tap_name("0123abcdef").len(), 14);
        assert!(is_valid_sandbox_id("3f1c2a9e-1111-4c2b-9a2f-0f2b8f7f2a11"));
        assert!(!is_valid_sandbox_id("../x"));
        assert!(!is_valid_sandbox_id(".hidden"));
        assert!(!is_valid_sandbox_id("a/b"));
        assert!(!is_valid_sandbox_id(""));
    }
}
