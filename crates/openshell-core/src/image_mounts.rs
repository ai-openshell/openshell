// SPDX-License-Identifier: Apache-2.0

//! Shared syntax, identity, and target validation for first-class image mounts.

use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::driver_mounts;
use crate::proto::datamodel::v1::ImageMount;

pub const MAX_IMAGE_MOUNTS: usize = 16;
pub const MAX_IMAGE_REFERENCE_BYTES: usize = 2048;
pub const MAX_IMAGE_MOUNT_TARGET_BYTES: usize = 4096;

const IMAGE_MOUNT_PROTECTED_PATHS: &[&str] = &["/.openshell", "/run"];

/// Canonical repository and digest identity, independent of an optional tag.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImageIdentity {
    /// Lowercase DNS host or canonical bracketed IPv6 address, with a canonical
    /// decimal port when one was supplied.
    pub registry: String,
    /// Lowercase OCI repository path below the registry.
    pub repository: String,
    /// Lowercase `sha256:<hex>` digest.
    pub digest: String,
}

/// Canonical registry/repository identity without a selected digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRepositoryIdentity {
    pub registry: String,
    pub repository: String,
}

/// Parse and normalize an operator-configured registry/repository pair.
///
/// This uses the same reference grammar and registry normalization as sandbox
/// image mounts. Repository rules therefore compare parsed components rather
/// than pullspec prefixes.
pub fn parse_image_repository(
    registry: &str,
    repository: &str,
) -> Result<ImageRepositoryIdentity, String> {
    if registry.contains('/')
        || registry.contains('@')
        || repository.starts_with('/')
        || repository.contains('@')
    {
        return Err("registry and repository must be separate OCI identity components".into());
    }
    let reference = format!("{registry}/{repository}@sha256:{}", "0".repeat(64));
    let parsed = parse_image_mount_reference(&reference)?;
    if parsed.tag.is_some() {
        return Err("repository must not include a tag".into());
    }
    Ok(ImageRepositoryIdentity {
        registry: parsed.identity.registry,
        repository: parsed.identity.repository,
    })
}

/// Parsed image reference retained for later admission and rendering stages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedImageReference {
    pub identity: ImageIdentity,
    /// Optional tag. It is descriptive and is not part of `identity`.
    pub tag: Option<String>,
}

/// A validated attachment. `target` is normalized for comparisons; the
/// protobuf request remains untouched for round trips.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedImageMount {
    pub image: ParsedImageReference,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ImageMountValidationError {
    message: String,
}

impl ImageMountValidationError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    fn field(index: usize, field: &str, message: impl std::fmt::Display) -> Self {
        Self::new(format!("image_mounts[{index}].{field}: {message}"))
    }
}

/// Validate a container image reference using the distribution-reference
/// syntax shared with Kubernetes workload-image updates. This accepts the
/// broader workload-image forms; first-class image mounts apply the additional
/// explicit-registry and SHA-256 requirements in `validate_image_mounts`.
pub fn validate_container_image_reference(image: &str) -> Result<(), String> {
    static REFERENCE: LazyLock<regex::Regex> = LazyLock::new(|| {
        let host_component = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?";
        let host = format!(r"(?:{host_component}(?:\.{host_component})*|\[[a-fA-F0-9:]+\])");
        let path = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*";
        regex::Regex::new(&format!(
            r"^(?:{host}(?::[0-9]+)?/)?{path}(?:/{path})*(?::[a-zA-Z0-9_][a-zA-Z0-9_.-]{{0,127}})?(?:@[a-zA-Z][a-zA-Z0-9]*(?:[-_+.][a-zA-Z][a-zA-Z0-9]*)*:[a-fA-F0-9]{{32,}})?$"
        ))
        .expect("valid distribution reference grammar")
    });

    let named = image.split('@').next().unwrap_or_default();
    let repository =
        named.rsplit_once(':').map_or(
            named,
            |(prefix, suffix)| {
                if suffix.contains('/') { named } else { prefix }
            },
        );
    let digest_length_valid = image.rsplit_once('@').is_none_or(|(_, digest)| {
        digest
            .split_once(':')
            .is_some_and(|(algorithm, encoded)| match algorithm {
                "sha256" => encoded.len() == 64,
                "sha384" => encoded.len() == 96,
                "sha512" => encoded.len() == 128,
                _ => true,
            })
    });

    if image.len() > MAX_IMAGE_REFERENCE_BYTES
        || repository.len() > 255
        || !digest_length_valid
        || !REFERENCE.is_match(image)
    {
        return Err(format!(
            "image must be a valid container image reference of at most {MAX_IMAGE_REFERENCE_BYTES} bytes"
        ));
    }
    Ok(())
}

/// Validate image references, targets, and overlaps, returning parsed
/// identities for later admission. Empty lists are valid and preserve the
/// existing no-mount behavior.
pub fn validate_image_mounts(
    mounts: &[ImageMount],
) -> Result<Vec<ValidatedImageMount>, ImageMountValidationError> {
    validate_image_mounts_with_context(mounts, None, &[], &[])
}

/// Validate mounts with runtime-specific workspace, protected-path, and
/// existing-mount constraints. Drivers call this after parsing their own
/// configuration; gateway callers use `validate_image_mounts` before driver
/// selection or provisioning.
pub fn validate_image_mounts_with_context(
    mounts: &[ImageMount],
    workspace_root: Option<&str>,
    additional_protected_paths: &[&str],
    existing_mount_targets: &[&str],
) -> Result<Vec<ValidatedImageMount>, ImageMountValidationError> {
    if mounts.len() > MAX_IMAGE_MOUNTS {
        return Err(ImageMountValidationError::new(format!(
            "image_mounts supports at most {MAX_IMAGE_MOUNTS} entries (received {})",
            mounts.len()
        )));
    }

    let mut validated: Vec<ValidatedImageMount> = Vec::with_capacity(mounts.len());
    for (index, mount) in mounts.iter().enumerate() {
        let image = parse_image_mount_reference(&mount.image)
            .map_err(|error| ImageMountValidationError::field(index, "image", error))?;
        let target = validate_target(
            index,
            &mount.target,
            workspace_root,
            additional_protected_paths,
        )?;

        for (other_index, other) in validated.iter().enumerate() {
            if paths_overlap(&target, &other.target) {
                return Err(ImageMountValidationError::new(format!(
                    "image_mounts[{index}].target overlaps image_mounts[{other_index}].target"
                )));
            }
        }
        for existing_target in existing_mount_targets {
            let existing_target = driver_mounts::normalize_mount_target(existing_target);
            if paths_overlap(&target, &existing_target) {
                return Err(ImageMountValidationError::field(
                    index,
                    "target",
                    format!("overlaps existing mount target '{existing_target}'"),
                ));
            }
        }

        validated.push(ValidatedImageMount { image, target });
    }
    Ok(validated)
}

fn parse_image_mount_reference(image: &str) -> Result<ParsedImageReference, String> {
    validate_container_image_reference(image)?;

    let Some((name, digest)) = image.split_once('@') else {
        return Err("image reference must include a SHA-256 digest".to_string());
    };
    if digest.contains('@') {
        return Err("image reference must contain exactly one digest separator".to_string());
    }
    let Some((algorithm, encoded_digest)) = digest.split_once(':') else {
        return Err("image reference digest must use sha256:<hex>".to_string());
    };
    if algorithm != "sha256" {
        return Err("image reference digest algorithm must be sha256".to_string());
    }
    if encoded_digest.len() != 64 || !encoded_digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("SHA-256 digest must contain exactly 64 hexadecimal characters".to_string());
    }

    let (name, tag) = split_tag(name);
    let Some((registry, repository)) = name.split_once('/') else {
        return Err("image reference must include an explicit registry".to_string());
    };
    if repository.is_empty() {
        return Err("image reference must include a repository".to_string());
    }
    let registry = canonical_registry(registry)?;

    Ok(ParsedImageReference {
        identity: ImageIdentity {
            registry,
            repository: repository.to_string(),
            digest: format!("sha256:{}", encoded_digest.to_ascii_lowercase()),
        },
        tag: tag.map(str::to_string),
    })
}

fn split_tag(name: &str) -> (&str, Option<&str>) {
    let last_slash = name.rfind('/').unwrap_or(0);
    match name.rfind(':') {
        Some(colon) if colon > last_slash => (&name[..colon], Some(&name[colon + 1..])),
        _ => (name, None),
    }
}

fn canonical_registry(registry: &str) -> Result<String, String> {
    if let Some(bracketed) = registry.strip_prefix('[') {
        let Some((address, suffix)) = bracketed.split_once(']') else {
            return Err("registry IPv6 address must be bracketed".to_string());
        };
        let address = address
            .parse::<Ipv6Addr>()
            .map_err(|_| "registry IPv6 address is invalid".to_string())?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(parse_registry_port(suffix.strip_prefix(':').ok_or_else(
                || "registry IPv6 address has an invalid suffix".to_string(),
            )?)?)
        };
        return Ok(match port {
            Some(port) => format!("[{address}]:{port}"),
            None => format!("[{address}]"),
        });
    }

    if registry.matches(':').count() > 1 {
        return Err("IPv6 registry addresses must be bracketed".to_string());
    }
    let (host, port) = match registry.rsplit_once(':') {
        Some((host, port)) => (host, Some(parse_registry_port(port)?)),
        None => (registry, None),
    };
    if !valid_registry_host(host) {
        return Err("registry host is invalid".to_string());
    }
    if !host.contains('.') && port.is_none() && !host.eq_ignore_ascii_case("localhost") {
        return Err("image reference must include an explicit registry".to_string());
    }

    Ok(match port {
        Some(port) => format!("{}:{port}", host.to_ascii_lowercase()),
        None => host.to_ascii_lowercase(),
    })
}

fn parse_registry_port(port: &str) -> Result<u16, String> {
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| "registry port must be between 1 and 65535".to_string())?;
    Ok(port)
}

fn valid_registry_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn validate_target(
    index: usize,
    target: &str,
    workspace_root: Option<&str>,
    additional_protected_paths: &[&str],
) -> Result<String, ImageMountValidationError> {
    if target.len() > MAX_IMAGE_MOUNT_TARGET_BYTES {
        return Err(ImageMountValidationError::field(
            index,
            "target",
            format!("must be at most {MAX_IMAGE_MOUNT_TARGET_BYTES} bytes"),
        ));
    }
    driver_mounts::validate_container_mount_target(target)
        .map_err(|error| ImageMountValidationError::field(index, "target", error))?;
    for protected_path in IMAGE_MOUNT_PROTECTED_PATHS
        .iter()
        .chain(additional_protected_paths.iter())
    {
        driver_mounts::validate_mount_control_path(target, protected_path)
            .map_err(|error| ImageMountValidationError::field(index, "target", error))?;
    }
    for runtime_root in crate::container_paths::OCI_RUNTIME_MOUNT_ROOTS {
        driver_mounts::validate_mount_control_path(target, runtime_root).map_err(|_| {
            ImageMountValidationError::field(
                index,
                "target",
                format!("must not overlap OCI runtime mount root '{runtime_root}'"),
            )
        })?;
    }
    if let Some(workspace_root) = workspace_root {
        driver_mounts::validate_workspace_mount_target(target, workspace_root)
            .map_err(|error| ImageMountValidationError::field(index, "target", error))?;
    }
    Ok(driver_mounts::normalize_mount_target(target))
}

fn paths_overlap(left: &str, right: &str) -> bool {
    driver_mounts::paths_overlap(Path::new(left), Path::new(right))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(hex: &str) -> String {
        format!("sha256:{hex}")
    }

    fn image_reference(registry: &str, repository: &str, tag: Option<&str>, hex: &str) -> String {
        let tag = tag.map_or_else(String::new, |tag| format!(":{tag}"));
        format!("{registry}/{repository}{tag}@{}", digest(hex))
    }

    fn mount(image: &str, target: &str) -> ImageMount {
        ImageMount {
            image: image.to_string(),
            target: target.to_string(),
        }
    }

    fn valid_image() -> String {
        image_reference(
            "registry.example.com",
            "team/harness",
            None,
            &"a".repeat(64),
        )
    }

    #[test]
    fn parses_registry_port_optional_tag_and_sha256_identity() {
        let image = image_reference(
            "Registry.Example.COM:05000",
            "team/harness",
            Some("Build_7"),
            &"A".repeat(64),
        );
        let parsed = validate_image_mounts(&[mount(&image, "/opt/tools")]).unwrap();

        assert_eq!(parsed[0].image.tag.as_deref(), Some("Build_7"));
        assert_eq!(
            parsed[0].image.identity,
            ImageIdentity {
                registry: "registry.example.com:5000".into(),
                repository: "team/harness".into(),
                digest: digest(&"a".repeat(64)),
            }
        );
        assert_eq!(parsed[0].target, "/opt/tools");
    }

    #[test]
    fn parses_repository_rules_with_the_mount_identity_normalization() {
        assert_eq!(
            parse_image_repository("Registry.Example.COM:05000", "team/harness").unwrap(),
            ImageRepositoryIdentity {
                registry: "registry.example.com:5000".into(),
                repository: "team/harness".into(),
            }
        );
        for (registry, repository) in [
            ("registry.example.com/team", "harness"),
            ("registry.example.com", "team/harness:tag"),
            ("registry.example.com", "team/*"),
            ("https://registry.example.com", "team/harness"),
        ] {
            assert!(
                parse_image_repository(registry, repository).is_err(),
                "{registry}/{repository}"
            );
        }
    }

    #[test]
    fn optional_tag_does_not_change_image_identity() {
        let digest_hex = "a".repeat(64);
        let plain = image_reference("registry.example.com", "team/harness", None, &digest_hex);
        let tagged = image_reference(
            "registry.example.com",
            "team/harness",
            Some("stable"),
            &digest_hex,
        );
        let parsed = validate_image_mounts(&[
            mount(&plain, "/opt/tools-a"),
            mount(&tagged, "/opt/tools-b"),
        ])
        .unwrap();

        assert_eq!(parsed[0].image.identity, parsed[1].image.identity);
        assert_ne!(parsed[0].image.tag, parsed[1].image.tag);
    }

    #[test]
    fn allows_one_image_at_disjoint_targets_and_empty_lists() {
        let image = valid_image();
        let parsed =
            validate_image_mounts(&[mount(&image, "/opt/tools-a"), mount(&image, "/opt/tools-b")])
                .unwrap();

        assert_eq!(parsed.len(), 2);
        assert!(validate_image_mounts(&[]).unwrap().is_empty());
    }

    #[test]
    fn requires_qualified_registry_and_sha256_digest() {
        let digest_hex = "a".repeat(64);
        let invalid = [
            format!("agent@{}", digest(&digest_hex)),
            format!("team/agent@{}", digest(&digest_hex)),
            "registry.example.com/team/agent:stable".to_string(),
            format!("registry.example.com/team/agent@sha1:{}", "a".repeat(40)),
            format!("registry.example.com/team/agent@sha256:{}", "a".repeat(63)),
            format!("registry.example.com/team/agent@sha256:{}g", "a".repeat(63)),
            format!(
                "https://registry.example.com/team/agent@{}",
                digest(&digest_hex)
            ),
            format!(
                "user:password@registry.example.com/team/agent@{}",
                digest(&digest_hex)
            ),
            format!(
                "registry.example.com/team/agent?tag=x@{}",
                digest(&digest_hex)
            ),
            format!("registry.example.com/team/agent@{}\n", digest(&digest_hex)),
        ];

        for image in invalid {
            assert!(
                validate_image_mounts(&[mount(&image, "/opt/tools")]).is_err(),
                "{image:?}"
            );
        }
    }

    #[test]
    fn validates_ipv6_registry_and_rejects_invalid_ports() {
        let image = image_reference("[2001:0DB8::1]:5000", "team/harness", None, &"b".repeat(64));
        let parsed = validate_image_mounts(&[mount(&image, "/opt/tools")]).unwrap();
        assert_eq!(parsed[0].image.identity.registry, "[2001:db8::1]:5000");

        for registry in [
            "registry.example.com:0",
            "registry.example.com:65536",
            "registry.example.com:",
        ] {
            let image = image_reference(registry, "team/harness", None, &"b".repeat(64));
            assert!(validate_image_mounts(&[mount(&image, "/opt/tools")]).is_err());
        }
    }

    #[test]
    fn enforces_count_and_reference_and_target_limits() {
        let image = valid_image();
        let at_limit = (0..MAX_IMAGE_MOUNTS)
            .map(|index| mount(&image, &format!("/opt/tools/{index}")))
            .collect::<Vec<_>>();
        assert_eq!(
            validate_image_mounts(&at_limit).unwrap().len(),
            MAX_IMAGE_MOUNTS
        );

        let too_many = (0..=MAX_IMAGE_MOUNTS)
            .map(|index| mount(&image, &format!("/opt/tools/{index}")))
            .collect::<Vec<_>>();
        assert!(
            validate_image_mounts(&too_many)
                .unwrap_err()
                .to_string()
                .contains("at most 16")
        );

        let oversized_image = format!(
            "registry.example.com/{}@{}",
            "a".repeat(2050),
            digest(&"c".repeat(64))
        );
        assert!(validate_image_mounts(&[mount(&oversized_image, "/opt/tools")]).is_err());

        let oversized_target = format!("/{}", "a".repeat(MAX_IMAGE_MOUNT_TARGET_BYTES));
        assert!(
            validate_image_mounts(&[mount(&image, &oversized_target)])
                .unwrap_err()
                .to_string()
                .contains("target")
        );
    }

    #[test]
    fn rejects_invalid_and_protected_targets() {
        let image = valid_image();
        for target in [
            "relative/path",
            "/",
            "/opt/../etc",
            "/opt//tools",
            "/opt/./tools",
            "/.openshell",
            "/.openshell/runtime/tools",
            "/run",
            "/run/cache",
            "/proc",
            "/proc/self",
            "/sys",
            "/sys/fs/cgroup",
            "/dev",
            "/dev/pts",
            "/dev/shm",
        ] {
            assert!(
                validate_image_mounts(&[mount(&image, target)]).is_err(),
                "{target:?}"
            );
        }

        for target in ["/procfs", "/sysroot", "/devtools"] {
            assert!(
                validate_image_mounts(&[mount(&image, target)]).is_ok(),
                "{target:?} should not overlap a runtime mount root"
            );
        }
    }

    #[test]
    fn normalizes_trailing_slashes_and_checks_path_components_and_overlaps() {
        let image = valid_image();
        let trailing = validate_image_mounts(&[mount(&image, "/opt/tools/")]).unwrap();
        assert_eq!(trailing[0].target, "/opt/tools");

        for targets in [
            ["/opt/tools", "/opt/tools/"],
            ["/opt/tools", "/opt/tools/cache"],
            ["/opt", "/opt/tools"],
        ] {
            let mounts = targets.map(|target| mount(&image, target));
            assert!(validate_image_mounts(&mounts).is_err(), "{targets:?}");
        }

        validate_image_mounts(&[mount(&image, "/a"), mount(&image, "/ab")]).unwrap();
    }

    #[test]
    fn rejects_workspace_protected_and_existing_mount_conflicts() {
        let image = valid_image();
        let mounts = [mount(&image, "/sandbox")];
        assert!(
            validate_image_mounts_with_context(&mounts, Some("/sandbox/work"), &[], &[])
                .unwrap_err()
                .to_string()
                .contains("workspace")
        );

        let mounts = [mount(&image, "/custom/runtime")];
        assert!(validate_image_mounts_with_context(&mounts, None, &["/custom"], &[],).is_err());

        let mounts = [mount(&image, "/opt/legacy/tools")];
        assert!(
            validate_image_mounts_with_context(&mounts, None, &[], &["/opt/legacy"],)
                .unwrap_err()
                .to_string()
                .contains("existing mount target")
        );
    }
}
