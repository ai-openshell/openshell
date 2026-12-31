// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::path::Path;

use openshell_core::sandbox_env::{
    OTEL_EXPORTER_OTLP_COMPRESSION, OTEL_EXPORTER_OTLP_ENDPOINT,
    OTEL_EXPORTER_OTLP_LOGS_COMPRESSION, OTEL_EXPORTER_OTLP_LOGS_ENDPOINT,
    OTEL_EXPORTER_OTLP_LOGS_PROTOCOL, OTEL_EXPORTER_OTLP_METRICS_COMPRESSION,
    OTEL_EXPORTER_OTLP_METRICS_ENDPOINT, OTEL_EXPORTER_OTLP_METRICS_PROTOCOL,
    OTEL_EXPORTER_OTLP_PROTOCOL, OTEL_EXPORTER_OTLP_TRACES_COMPRESSION,
    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, OTEL_EXPORTER_OTLP_TRACES_PROTOCOL, OTLP_RELAY_ENDPOINT,
};

const OTLP_RELAY_PROTOCOL: &str = "http/protobuf";
const OTLP_RELAY_COMPRESSION: &str = "none";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsEnvironmentMode {
    /// `OpenShell`'s generated trust files are authoritative for mediated traffic.
    Override,
    /// Preserve caller-provided TLS variables and fill only missing values.
    FillMissing,
}

const TLS_ENVIRONMENT_VARIABLES: [&str; 6] = [
    "NODE_EXTRA_CA_CERTS",
    "DENO_CERT",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
];

#[must_use]
pub fn is_tls_environment_variable(key: &str) -> bool {
    TLS_ENVIRONMENT_VARIABLES.contains(&key)
}

pub fn tls_env_vars_for_mode<S: BuildHasher>(
    ca_cert_path: &Path,
    combined_bundle_path: &Path,
    mode: TlsEnvironmentMode,
    user_environment: &HashMap<String, String, S>,
) -> Vec<(&'static str, String)> {
    tls_env_vars(ca_cert_path, combined_bundle_path)
        .into_iter()
        .filter(|(key, _)| {
            matches!(mode, TlsEnvironmentMode::Override) || !user_environment.contains_key(*key)
        })
        .collect()
}

/// Endpoint, protocol, and compression variables of each OTLP signal.
const OTLP_SIGNAL_VARS: [(&str, &str, &str); 3] = [
    (
        OTEL_EXPORTER_OTLP_TRACES_ENDPOINT,
        OTEL_EXPORTER_OTLP_TRACES_PROTOCOL,
        OTEL_EXPORTER_OTLP_TRACES_COMPRESSION,
    ),
    (
        OTEL_EXPORTER_OTLP_LOGS_ENDPOINT,
        OTEL_EXPORTER_OTLP_LOGS_PROTOCOL,
        OTEL_EXPORTER_OTLP_LOGS_COMPRESSION,
    ),
    (
        OTEL_EXPORTER_OTLP_METRICS_ENDPOINT,
        OTEL_EXPORTER_OTLP_METRICS_PROTOCOL,
        OTEL_EXPORTER_OTLP_METRICS_COMPRESSION,
    ),
];

/// Whether a child process starts from the sandbox's own environment, which
/// carries the image `ENV`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildEnvironment {
    /// The child inherits the sandbox environment, like the main process.
    Inherited,
    /// The child starts from a cleared environment, like a boundary exec, so
    /// an endpoint in the image `ENV` never reaches it.
    Cleared,
}

/// Applies the relay default to `cmd` after every other layer except a
/// per-exec environment.
///
/// Nothing is injected while the relay is inactive, or when the creation
/// request (`user_environment`), the image, or `exec_environment` names the
/// generic endpoint: the agent then exports where it was told to, subject to
/// the sandbox's network policy and outside relay attribution. A
/// signal-specific endpoint from those layers leaves out the default for that
/// signal only; the other signals still go to the relay. The image only counts
/// for a child that inherits the sandbox environment; a child started from a
/// cleared environment never sees the image's endpoint, so the relay default
/// still applies to it.
///
/// For each relayed signal, an endpoint can only have come from a provider and
/// is removed. Its protocol defaults to `http/protobuf` unless one of those
/// layers names one, since the relay also takes gRPC, and its compression is
/// set to `none`, because the relay refuses compressed bodies. SDKs prefer the
/// signal variables over the generic ones. When every signal is relayed, the
/// generic protocol and compression are set too.
pub fn apply_otlp_relay_env<S: BuildHasher>(
    cmd: &mut impl EnvTarget,
    relay_active: bool,
    child_environment: ChildEnvironment,
    user_environment: &HashMap<String, String, S>,
    exec_environment: &[(String, String)],
) {
    apply_relay_env(
        cmd,
        relay_active,
        user_environment,
        exec_environment,
        |key| child_environment == ChildEnvironment::Inherited && std::env::var_os(key).is_some(),
    );
}

/// [`apply_otlp_relay_env`], where `inherited` reports whether the sandbox's
/// own environment, which carries the image `ENV`, sets a variable.
fn apply_relay_env<S: BuildHasher>(
    cmd: &mut impl EnvTarget,
    relay_active: bool,
    user_environment: &HashMap<String, String, S>,
    exec_environment: &[(String, String)],
    inherited: impl Fn(&str) -> bool,
) {
    let caller_has = |key: &str| {
        user_environment.contains_key(key)
            || exec_environment.iter().any(|(name, _)| name == key)
            || inherited(key)
    };
    if !relay_active || caller_has(OTEL_EXPORTER_OTLP_ENDPOINT) {
        return;
    }
    let relayed: Vec<_> = OTLP_SIGNAL_VARS
        .iter()
        .filter(|(endpoint, ..)| !caller_has(endpoint))
        .collect();
    if relayed.is_empty() {
        return;
    }
    cmd.set_var(OTEL_EXPORTER_OTLP_ENDPOINT, OTLP_RELAY_ENDPOINT);
    if relayed.len() == OTLP_SIGNAL_VARS.len() {
        cmd.set_var(OTEL_EXPORTER_OTLP_PROTOCOL, OTLP_RELAY_PROTOCOL);
        cmd.set_var(OTEL_EXPORTER_OTLP_COMPRESSION, OTLP_RELAY_COMPRESSION);
    }
    for (endpoint, protocol, compression) in relayed {
        cmd.remove_var(endpoint);
        if !caller_has(protocol) {
            cmd.set_var(protocol, OTLP_RELAY_PROTOCOL);
        }
        cmd.set_var(compression, OTLP_RELAY_COMPRESSION);
    }
}

/// The environment-editing surface shared by `std` and `tokio` commands.
pub trait EnvTarget {
    fn set_var(&mut self, key: &str, value: &str);
    fn remove_var(&mut self, key: &str);
}

impl EnvTarget for std::process::Command {
    fn set_var(&mut self, key: &str, value: &str) {
        self.env(key, value);
    }

    fn remove_var(&mut self, key: &str) {
        self.env_remove(key);
    }
}

impl EnvTarget for tokio::process::Command {
    fn set_var(&mut self, key: &str, value: &str) {
        self.env(key, value);
    }

    fn remove_var(&mut self, key: &str) {
        self.env_remove(key);
    }
}

pub fn tls_env_vars(
    ca_cert_path: &Path,
    combined_bundle_path: &Path,
) -> [(&'static str, String); 6] {
    let ca_cert_path = ca_cert_path.display().to_string();
    let combined_bundle_path = combined_bundle_path.display().to_string();
    [
        ("NODE_EXTRA_CA_CERTS", ca_cert_path.clone()),
        ("DENO_CERT", ca_cert_path),
        ("SSL_CERT_FILE", combined_bundle_path.clone()),
        ("REQUESTS_CA_BUNDLE", combined_bundle_path.clone()),
        ("CURL_CA_BUNDLE", combined_bundle_path.clone()),
        // Ubuntu Noble's git links against libcurl-gnutls, which ignores SSL_CERT_FILE.
        // git reads GIT_SSL_CAINFO (or http.sslCAInfo) to locate the CA bundle.
        ("GIT_SSL_CAINFO", combined_bundle_path),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::process::Stdio;

    #[test]
    fn apply_tls_env_sets_node_and_bundle_paths() {
        let mut cmd = Command::new("/usr/bin/env");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let ca_cert_path = Path::new("/etc/openshell-tls/openshell-ca.pem");
        let combined_bundle_path = Path::new("/etc/openshell-tls/ca-bundle.pem");
        for (key, value) in tls_env_vars(ca_cert_path, combined_bundle_path) {
            cmd.env(key, value);
        }

        let output = cmd.output().expect("spawn env");
        let stdout = String::from_utf8(output.stdout).expect("utf8");

        assert!(stdout.contains("NODE_EXTRA_CA_CERTS=/etc/openshell-tls/openshell-ca.pem"));
        assert!(stdout.contains("DENO_CERT=/etc/openshell-tls/openshell-ca.pem"));
        assert!(stdout.contains("SSL_CERT_FILE=/etc/openshell-tls/ca-bundle.pem"));
        assert!(stdout.contains("REQUESTS_CA_BUNDLE=/etc/openshell-tls/ca-bundle.pem"));
        assert!(stdout.contains("CURL_CA_BUNDLE=/etc/openshell-tls/ca-bundle.pem"));
        assert!(stdout.contains("GIT_SSL_CAINFO=/etc/openshell-tls/ca-bundle.pem"));

        let keys = tls_env_vars(ca_cert_path, combined_bundle_path).map(|(key, _)| key);
        assert!(
            !keys.contains(&openshell_core::sandbox_env::TLS_CA),
            "destination/child trust must not overwrite gateway mTLS trust"
        );
        assert_ne!(
            ca_cert_path,
            Path::new(openshell_core::container_paths::TLS_CA_MOUNT_PATH)
        );
    }

    #[derive(Default)]
    struct RecordedEnv {
        set: HashMap<String, String>,
        removed: Vec<String>,
    }

    impl EnvTarget for RecordedEnv {
        fn set_var(&mut self, key: &str, value: &str) {
            self.set.insert(key.to_string(), value.to_string());
        }

        fn remove_var(&mut self, key: &str) {
            self.removed.push(key.to_string());
        }
    }

    /// A child started from a cleared environment never sees the image
    /// `ENV`, so only the creation request and the exec environment can
    /// suppress the default, independent of the harness environment.
    #[test]
    fn cleared_child_ignores_the_inherited_environment() {
        let none: HashMap<String, String> = HashMap::new();
        let mut env = RecordedEnv::default();
        apply_otlp_relay_env(&mut env, true, ChildEnvironment::Cleared, &none, &[]);
        assert_eq!(
            env.set
                .get("OTEL_EXPORTER_OTLP_ENDPOINT")
                .map(String::as_str),
            Some("http://192.0.0.8:4318")
        );
        assert_eq!(
            env.removed,
            [
                "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
                "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
                "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"
            ]
        );

        let mut env = RecordedEnv::default();
        apply_otlp_relay_env(
            &mut env,
            true,
            ChildEnvironment::Cleared,
            &none,
            &[(
                "OTEL_EXPORTER_OTLP_ENDPOINT".to_string(),
                "http://collector.example:4318".to_string(),
            )],
        );
        assert!(
            env.set.is_empty() && env.removed.is_empty(),
            "an exec endpoint still suppresses the default"
        );
    }

    const COLLECTOR: &str = "http://collector.example:4318";

    fn relay_env(user: &[(&str, &str)], inherited: &[&str]) -> RecordedEnv {
        let user: HashMap<String, String> = user
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        let mut env = RecordedEnv::default();
        apply_relay_env(&mut env, true, &user, &[], |key| inherited.contains(&key));
        env
    }

    #[test]
    fn relay_default_applies_only_while_active_and_unconfigured() {
        let none: HashMap<String, String> = HashMap::new();
        let mut env = RecordedEnv::default();
        apply_relay_env(&mut env, false, &none, &[], |_| false);
        assert!(
            env.set.is_empty() && env.removed.is_empty(),
            "an inactive relay gets no default"
        );

        // Protocol or compression alone do not name a destination.
        let env = relay_env(&[("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")], &[]);
        assert_eq!(
            env.set
                .get("OTEL_EXPORTER_OTLP_ENDPOINT")
                .map(String::as_str),
            Some("http://192.0.0.8:4318")
        );
        assert_eq!(
            env.set
                .get("OTEL_EXPORTER_OTLP_PROTOCOL")
                .map(String::as_str),
            Some("http/protobuf")
        );
        assert_eq!(
            env.set
                .get("OTEL_EXPORTER_OTLP_COMPRESSION")
                .map(String::as_str),
            Some("none")
        );

        // A generic endpoint, from any layer, leaves every signal alone.
        let key = "OTEL_EXPORTER_OTLP_ENDPOINT";
        for env in [relay_env(&[(key, COLLECTOR)], &[]), relay_env(&[], &[key])] {
            assert!(env.set.is_empty() && env.removed.is_empty());
        }
        let mut env = RecordedEnv::default();
        let exec = [(key.to_string(), COLLECTOR.to_string())];
        apply_relay_env(&mut env, true, &none, &exec, |_| false);
        assert!(env.set.is_empty() && env.removed.is_empty());
    }

    /// A sandbox that sends logs straight to its own collector still gets
    /// attributed traces and metrics through the relay, and keeps its logs
    /// protocol and compression.
    #[test]
    fn signal_endpoint_leaves_out_only_that_signal() {
        for (layer, env) in [
            (
                "creation request",
                relay_env(&[("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", COLLECTOR)], &[]),
            ),
            (
                "image",
                relay_env(&[], &["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"]),
            ),
        ] {
            assert_eq!(
                env.set
                    .get("OTEL_EXPORTER_OTLP_ENDPOINT")
                    .map(String::as_str),
                Some("http://192.0.0.8:4318"),
                "{layer}"
            );
            assert_eq!(
                env.removed,
                [
                    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
                    "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"
                ],
                "{layer}"
            );
            for signal in ["TRACES", "METRICS"] {
                for (suffix, want) in [("PROTOCOL", "http/protobuf"), ("COMPRESSION", "none")] {
                    assert_eq!(
                        env.set
                            .get(&format!("OTEL_EXPORTER_OTLP_{signal}_{suffix}"))
                            .map(String::as_str),
                        Some(want),
                        "{layer}"
                    );
                }
            }
            for key in [
                "OTEL_EXPORTER_OTLP_PROTOCOL",
                "OTEL_EXPORTER_OTLP_COMPRESSION",
                "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
                "OTEL_EXPORTER_OTLP_LOGS_COMPRESSION",
            ] {
                assert!(!env.set.contains_key(key), "{layer}: {key}");
            }
        }

        let all = relay_env(
            &[
                ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", COLLECTOR),
                ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", COLLECTOR),
                ("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", COLLECTOR),
            ],
            &[],
        );
        assert!(all.set.is_empty() && all.removed.is_empty());
    }

    #[test]
    fn caller_signal_protocol_is_kept() {
        let key = "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL";
        for (layer, env) in [
            ("creation request", relay_env(&[(key, "grpc")], &[])),
            ("image", relay_env(&[], &[key])),
        ] {
            assert!(!env.set.contains_key(key), "{layer}");
            for (key, want) in [
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://192.0.0.8:4318"),
                ("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION", "none"),
                ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/protobuf"),
            ] {
                assert_eq!(
                    env.set.get(key).map(String::as_str),
                    Some(want),
                    "{layer}: {key}"
                );
            }
        }
    }
}
