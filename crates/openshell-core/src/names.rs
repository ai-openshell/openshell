// SPDX-License-Identifier: Apache-2.0

//! Shared name limits and validation contracts.

/// Maximum byte length for names that participate in DNS routing.
///
/// Three routed name segments and their separators must fit in one DNS label:
/// `19 + 2 + 19 + 2 + 19 = 61` bytes.
pub const MAX_ROUTABLE_NAME_LEN: usize = 19;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkspaceNameError {
    #[error("workspace name is required")]
    Required,
    #[error("workspace name exceeds maximum length ({actual} > {maximum})")]
    TooLong { actual: usize, maximum: usize },
    #[error("workspace name must contain only lowercase alphanumeric characters or hyphens")]
    InvalidCharacters,
    #[error("workspace name must not start or end with a hyphen")]
    HyphenAtBoundary,
    #[error("workspace name must not contain consecutive hyphens")]
    ConsecutiveHyphens,
}

/// Validate the canonical workspace-name contract used by the gateway and
/// workspace-scoped operator configuration.
pub fn validate_workspace_name(value: &str) -> Result<(), WorkspaceNameError> {
    if value.is_empty() {
        return Err(WorkspaceNameError::Required);
    }
    if value.len() > MAX_ROUTABLE_NAME_LEN {
        return Err(WorkspaceNameError::TooLong {
            actual: value.len(),
            maximum: MAX_ROUTABLE_NAME_LEN,
        });
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(WorkspaceNameError::InvalidCharacters);
    }
    if value.starts_with('-') || value.ends_with('-') {
        return Err(WorkspaceNameError::HyphenAtBoundary);
    }
    if value.contains("--") {
        return Err(WorkspaceNameError::ConsecutiveHyphens);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_name_validation_uses_the_routing_contract() {
        assert!(validate_workspace_name("default").is_ok());
        assert!(validate_workspace_name("my-workspace").is_ok());
        assert!(validate_workspace_name(&"a".repeat(MAX_ROUTABLE_NAME_LEN)).is_ok());

        assert_eq!(
            validate_workspace_name(&"a".repeat(MAX_ROUTABLE_NAME_LEN + 1)),
            Err(WorkspaceNameError::TooLong {
                actual: MAX_ROUTABLE_NAME_LEN + 1,
                maximum: MAX_ROUTABLE_NAME_LEN,
            })
        );
        for invalid in ["", "MyWorkspace", "-workspace", "workspace-", "team--ml"] {
            assert!(
                validate_workspace_name(invalid).is_err(),
                "{invalid:?} should be rejected"
            );
        }
    }
}
