// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OIDC token storage.
//!
//! Stores OIDC token bundles (access token, refresh token, metadata) at
//! `$XDG_CONFIG_HOME/openshell/gateways/<name>/oidc_token.json`.
//! File permissions are `0600` (owner-only).

use crate::paths::user_gateway_dir;
use miette::{IntoDiagnostic, Result, WrapErr};
use openshell_core::paths::{ensure_parent_dir_restricted, set_file_owner_only};
use serde::{Deserialize, Serialize};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::NamedTempFile;

/// OIDC token bundle persisted to disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcTokenBundle {
    /// `OAuth2` access token (JWT).
    pub access_token: String,

    /// `OAuth2` refresh token. `None` for `client_credentials` grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,

    /// Unix timestamp when the access token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,

    /// OIDC issuer URL.
    pub issuer: String,

    /// OIDC client ID used to obtain the token.
    pub client_id: String,

    /// Whether the token came from the `client_credentials` grant, so it can
    /// be renewed by repeating that grant. Absent in older bundles.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub client_credentials: bool,
}

/// Path to the stored OIDC token bundle for a gateway.
pub fn oidc_token_path(gateway_name: &str) -> Result<PathBuf> {
    Ok(user_gateway_dir(gateway_name)?.join("oidc_token.json"))
}

/// Path to the one-shot marker that asks the next browser login to prompt.
pub fn oidc_login_prompt_required_path(gateway_name: &str) -> Result<PathBuf> {
    Ok(user_gateway_dir(gateway_name)?.join("oidc_login_prompt_required"))
}

/// Store an OIDC token bundle for a gateway.
///
/// The bundle is written to a temporary file in the gateway directory and
/// renamed over `oidc_token.json`. The temporary file is set to mode `0600`
/// before writing on Unix. A concurrent reader, such as another CLI process or an
/// SDK refreshing the same token, reads either the complete old file or the
/// complete new one.
pub fn store_oidc_token(gateway_name: &str, bundle: &OidcTokenBundle) -> Result<()> {
    let path = oidc_token_path(gateway_name)?;
    ensure_parent_dir_restricted(&path)?;
    let json = serde_json::to_string_pretty(bundle)
        .into_diagnostic()
        .wrap_err("failed to serialize OIDC token bundle")?;
    let dir = path
        .parent()
        .ok_or_else(|| miette::miette!("OIDC token path {} has no parent", path.display()))?;
    let mut temp = tempfile::Builder::new()
        .prefix(".oidc_token.")
        .tempfile_in(dir)
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to create a temporary file in {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .into_diagnostic()
            .wrap_err("failed to set permissions on temporary OIDC token file")?;
    }
    temp.write_all(json.as_bytes())
        .and_then(|()| temp.as_file().sync_all())
        .into_diagnostic()
        .wrap_err_with(|| {
            format!(
                "failed to write OIDC token to temporary file {}",
                temp.path().display()
            )
        })?;
    persist_replacing(temp, &path)
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to write OIDC token to {}", path.display()))?;
    // Persist the rename itself. The new token is already in place, so a
    // filesystem that cannot sync directories does not fail the store.
    // Windows cannot open directories through File::open; the file data is
    // already synced there.
    #[cfg(unix)]
    if let Err(err) = std::fs::File::open(dir).and_then(|handle| handle.sync_all()) {
        tracing::debug!(dir = %dir.display(), error = %err, "could not sync OIDC token directory");
    }
    clear_oidc_login_prompt(gateway_name)?;
    Ok(())
}

/// Windows replace retry timings, the same as `_atomic_replace` in the
/// Python SDK and `writeToken` in the Go SDK.
const REPLACE_RETRY_TIMEOUT: Duration = Duration::from_millis(250);
const REPLACE_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(5);
const REPLACE_RETRY_MAX_DELAY: Duration = Duration::from_millis(50);

/// Rename `temp` over `path`.
///
/// On Windows the replace can fail with access denied or a sharing
/// violation while another process, such as an SDK or a filesystem
/// scanner, has `path` open. By then the token may already have been
/// rotated, and giving up would lose it, so those errors are retried. The
/// retry sleeps on the calling thread, only on Windows, for about 250 ms in
/// total. The temporary file is deleted if the rename still fails.
fn persist_replacing(temp: NamedTempFile, path: &Path) -> io::Result<()> {
    let mut temp = Some(temp);
    retry_replace(
        || match temp.take().map(|file| file.persist(path)) {
            Some(Ok(_)) => Ok(()),
            Some(Err(err)) => {
                temp = Some(err.file);
                Err(err.error)
            }
            None => Err(io::Error::other("temporary token file already consumed")),
        },
        |err| is_transient_replace_error(std::env::consts::OS, err),
        std::thread::sleep,
    )
}

/// Call `rename` until it succeeds, fails with an error that `transient`
/// rejects, or the delays between attempts add up to
/// [`REPLACE_RETRY_TIMEOUT`]. The delay starts at
/// [`REPLACE_RETRY_INITIAL_DELAY`] and doubles up to
/// [`REPLACE_RETRY_MAX_DELAY`].
fn retry_replace(
    mut rename: impl FnMut() -> io::Result<()>,
    transient: impl Fn(&io::Error) -> bool,
    mut sleep: impl FnMut(Duration),
) -> io::Result<()> {
    let mut delay = REPLACE_RETRY_INITIAL_DELAY;
    let mut waited = Duration::ZERO;
    loop {
        match rename() {
            Ok(()) => return Ok(()),
            Err(err) if transient(&err) && waited < REPLACE_RETRY_TIMEOUT => {
                sleep(delay);
                waited += delay;
                delay = (delay * 2).min(REPLACE_RETRY_MAX_DELAY);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Whether a failed rename on `os` may succeed if tried again: access
/// denied or a sharing violation on Windows.
fn is_transient_replace_error(os: &str, err: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    os == "windows"
        && matches!(
            err.raw_os_error(),
            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
        )
}

/// Load a stored OIDC token bundle for a gateway.
///
/// Returns `None` if the token file does not exist or cannot be parsed.
pub fn load_oidc_token(gateway_name: &str) -> Option<OidcTokenBundle> {
    let path = oidc_token_path(gateway_name).ok()?;
    if !path.exists() {
        return None;
    }
    let contents = std::fs::read_to_string(&path).ok()?;
    serde_json::from_str(&contents).ok()
}

/// Remove a stored OIDC token.
pub fn remove_oidc_token(gateway_name: &str) -> Result<()> {
    let path = oidc_token_path(gateway_name)?;
    if path.exists() {
        std::fs::remove_file(&path)
            .into_diagnostic()
            .wrap_err_with(|| format!("failed to remove {}", path.display()))?;
    }
    Ok(())
}

/// Mark the next interactive OIDC login as requiring a fresh `IdP` prompt.
pub fn request_oidc_login_prompt(gateway_name: &str) -> Result<()> {
    let path = oidc_login_prompt_required_path(gateway_name)?;
    ensure_parent_dir_restricted(&path)?;
    std::fs::write(&path, b"1\n")
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to write {}", path.display()))?;
    set_file_owner_only(&path)?;
    Ok(())
}

/// Return whether the next interactive OIDC login should request a fresh prompt.
pub fn oidc_login_prompt_required(gateway_name: &str) -> bool {
    oidc_login_prompt_required_path(gateway_name).is_ok_and(|path| path.exists())
}

/// Clear the one-shot fresh-login marker for a gateway.
pub fn clear_oidc_login_prompt(gateway_name: &str) -> Result<()> {
    let path = oidc_login_prompt_required_path(gateway_name)?;
    if path.exists() {
        std::fs::remove_file(&path)
            .into_diagnostic()
            .wrap_err_with(|| format!("failed to remove {}", path.display()))?;
    }
    Ok(())
}

/// Check if the stored access token is expired or near expiry.
///
/// Returns `true` if the token expires within the next 30 seconds.
pub fn is_token_expired(bundle: &OidcTokenBundle) -> bool {
    let Some(expires_at) = bundle.expires_at else {
        // No expiry info — assume valid.
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    now + 30 >= expires_at
}

/// Check whether the stored access token has actually expired.
///
/// Unlike [`is_token_expired`], this does not include the 30-second refresh
/// window. Tokens without expiry metadata are treated as valid.
pub fn is_token_actually_expired(bundle: &OidcTokenBundle) -> bool {
    let Some(expires_at) = bundle.expires_at else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    now >= expires_at
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_tmp_xdg(tmp: &Path, f: impl FnOnce(&Path)) {
        crate::test_environment::Environment::new()
            .set("XDG_CONFIG_HOME", tmp)
            .run(|| {
                let root = PathBuf::from(std::env::var_os("XDG_CONFIG_HOME").unwrap());
                f(&root);
            });
    }

    #[test]
    fn oidc_token_paths_reject_multi_component_gateway_names() {
        let tmp = tempfile::tempdir().unwrap();
        with_tmp_xdg(tmp.path(), |_| {
            let bundle = OidcTokenBundle {
                access_token: "token".to_string(),
                refresh_token: None,
                expires_at: None,
                issuer: "https://issuer.example.com".to_string(),
                client_id: "openshell-cli".to_string(),
                client_credentials: false,
            };
            assert!(store_oidc_token("../escape", &bundle).is_err());
            assert!(load_oidc_token("../escape").is_none());
            assert!(remove_oidc_token("../escape").is_err());
        });
    }

    #[test]
    fn client_credentials_marker_is_optional_on_disk() {
        let old: OidcTokenBundle = serde_json::from_str(
            r#"{"access_token":"t","issuer":"https://issuer","client_id":"c"}"#,
        )
        .unwrap();
        assert!(!old.client_credentials);
        assert!(
            !serde_json::to_string(&old)
                .unwrap()
                .contains("client_credentials")
        );

        let marked = OidcTokenBundle {
            client_credentials: true,
            ..old
        };
        let json = serde_json::to_string(&marked).unwrap();
        assert!(
            serde_json::from_str::<OidcTokenBundle>(&json)
                .unwrap()
                .client_credentials
        );
    }

    #[test]
    fn expiry_checks_distinguish_refresh_window_from_actual_expiry() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let bundle = OidcTokenBundle {
            access_token: "token".to_string(),
            refresh_token: None,
            expires_at: Some(now + 10),
            issuer: "https://issuer.example.com".to_string(),
            client_id: "openshell-cli".to_string(),
            client_credentials: false,
        };

        assert!(is_token_expired(&bundle));
        assert!(!is_token_actually_expired(&bundle));

        let expired = OidcTokenBundle {
            expires_at: Some(now.saturating_sub(1)),
            ..bundle
        };
        assert!(is_token_actually_expired(&expired));
    }

    #[test]
    fn conformance_fixture_matches_cli_serialization() {
        const FIXTURE: &str = include_str!("../../../sdk/conformance/oidc-token-bundle.json");
        let bundle: OidcTokenBundle = serde_json::from_str(FIXTURE).unwrap();
        assert!(bundle.refresh_token.is_some() && bundle.expires_at.is_some());
        assert_eq!(
            serde_json::to_value(&bundle).unwrap(),
            serde_json::from_str::<serde_json::Value>(FIXTURE).unwrap()
        );
    }

    fn bundle_with_token(access_token: &str) -> OidcTokenBundle {
        OidcTokenBundle {
            access_token: access_token.to_string(),
            refresh_token: Some("refresh".to_string()),
            expires_at: Some(4_102_444_800),
            issuer: "https://issuer.example.com".to_string(),
            client_id: "openshell-cli".to_string(),
            client_credentials: false,
        }
    }

    /// Sorted names of the entries in the gateway directory of `path`.
    fn gateway_dir_entries(path: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn store_oidc_token_replaces_file_and_leaves_no_temporary_files() {
        let tmp = tempfile::tempdir().unwrap();
        with_tmp_xdg(tmp.path(), |_| {
            let path = oidc_token_path("alpha").unwrap();
            ensure_parent_dir_restricted(&path).unwrap();
            std::fs::write(&path, "old").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }

            store_oidc_token("alpha", &bundle_with_token("new")).unwrap();

            assert_eq!(load_oidc_token("alpha").unwrap().access_token, "new");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
            assert_eq!(gateway_dir_entries(&path), ["oidc_token.json"]);
        });
    }

    #[test]
    fn failed_store_leaves_no_temporary_file() {
        let tmp = tempfile::tempdir().unwrap();
        with_tmp_xdg(tmp.path(), |_| {
            let path = oidc_token_path("alpha").unwrap();
            // A directory in place of the token file makes the rename fail
            // after the temporary file has been written. On Windows this
            // reports access denied, so the store first retries for about
            // 250 ms.
            std::fs::create_dir_all(&path).unwrap();

            let err = store_oidc_token("alpha", &bundle_with_token("new")).unwrap_err();

            assert!(
                format!("{err:?}").contains("failed to write OIDC token to"),
                "{err:?}"
            );
            assert_eq!(gateway_dir_entries(&path), ["oidc_token.json"]);
        });
    }

    #[cfg(unix)]
    #[test]
    fn reader_keeps_old_contents_across_a_store() {
        use std::io::Read;
        let tmp = tempfile::tempdir().unwrap();
        with_tmp_xdg(tmp.path(), |_| {
            let path = oidc_token_path("alpha").unwrap();
            store_oidc_token("alpha", &bundle_with_token("old")).unwrap();
            let mut held = std::fs::File::open(&path).unwrap();

            store_oidc_token("alpha", &bundle_with_token("new")).unwrap();

            // A reader that opened the file before the store keeps the old
            // contents. An in-place write changes the contents under it, which
            // is how a concurrent reader saw an empty or partial file.
            let mut contents = String::new();
            held.read_to_string(&mut contents).unwrap();
            let seen: OidcTokenBundle = serde_json::from_str(&contents).unwrap();
            assert_eq!(seen.access_token, "old");
            assert_eq!(load_oidc_token("alpha").unwrap().access_token, "new");
        });
    }

    #[test]
    fn retry_replace_retries_transient_errors_with_doubling_delays() {
        let transient = |err: &io::Error| err.kind() == io::ErrorKind::WouldBlock;
        let ms = Duration::from_millis;

        let mut calls = 0;
        let mut slept = Vec::new();
        retry_replace(
            || {
                calls += 1;
                if calls < 3 {
                    Err(io::ErrorKind::WouldBlock.into())
                } else {
                    Ok(())
                }
            },
            transient,
            |delay| slept.push(delay),
        )
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(slept, [ms(5), ms(10)]);

        let mut calls = 0;
        let mut slept = Vec::new();
        let err = retry_replace(
            || {
                calls += 1;
                Err(io::ErrorKind::WouldBlock.into())
            },
            transient,
            |delay| slept.push(delay),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(
            slept,
            [
                ms(5),
                ms(10),
                ms(20),
                ms(40),
                ms(50),
                ms(50),
                ms(50),
                ms(50)
            ]
        );
        assert_eq!(calls, slept.len() + 1);

        let mut slept = Vec::new();
        let err = retry_replace(
            || Err(io::ErrorKind::NotFound.into()),
            transient,
            |delay| slept.push(delay),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(slept.is_empty());
    }

    #[test]
    fn only_windows_access_denied_and_sharing_violation_are_transient() {
        let os_error = io::Error::from_raw_os_error;
        assert!(is_transient_replace_error("windows", &os_error(5)));
        assert!(is_transient_replace_error("windows", &os_error(32)));
        assert!(!is_transient_replace_error("windows", &os_error(2)));
        assert!(!is_transient_replace_error(
            "windows",
            &io::Error::other("rename failed")
        ));
        assert!(!is_transient_replace_error("linux", &os_error(5)));
        assert!(!is_transient_replace_error("macos", &os_error(32)));
    }

    #[test]
    fn oidc_login_prompt_marker_is_per_gateway() {
        let tmp = tempfile::tempdir().unwrap();
        with_tmp_xdg(tmp.path(), |_| {
            assert!(!oidc_login_prompt_required("alpha"));
            assert!(!oidc_login_prompt_required("beta"));

            request_oidc_login_prompt("alpha").unwrap();

            assert!(oidc_login_prompt_required("alpha"));
            assert!(!oidc_login_prompt_required("beta"));

            let bundle = OidcTokenBundle {
                access_token: "token".to_string(),
                refresh_token: None,
                expires_at: None,
                issuer: "https://issuer.example.com".to_string(),
                client_id: "openshell-cli".to_string(),
                client_credentials: false,
            };
            store_oidc_token("alpha", &bundle).unwrap();

            assert!(!oidc_login_prompt_required("alpha"));

            request_oidc_login_prompt("alpha").unwrap();
            assert!(oidc_login_prompt_required("alpha"));

            clear_oidc_login_prompt("alpha").unwrap();

            assert!(!oidc_login_prompt_required("alpha"));
        });
    }
}
