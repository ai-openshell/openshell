// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! VM e2e coverage for the global network-supervisor additional CA. The
//! trust checks and the Docker, Podman and Kubernetes delivery checks moved to
//! `tests/suites/features/additional-ca` and `tests/suites/drivers`.

use std::io::Write;
use std::process::Command;
use std::time::Duration;

use openshell_e2e::harness::cli::{run_cli, wait_for_healthy, wait_for_sandbox_phase};
use openshell_e2e::harness::gateway::ManagedGateway;
use openshell_e2e::harness::sandbox::SandboxGuard;
use serde_json::Value;
use tempfile::NamedTempFile;

const ADDITIONAL_CA_MOUNT_PATH: &str = "/etc/openshell/tls/additional/ca-bundle.pem";
const READY_MARKER: &str = "additional-ca-e2e-ready";
const LIFECYCLE_READY_MARKER: &str = "additional-ca-lifecycle-ready";
const LIFECYCLE_DURABLE_MARKER: &str = "additional-ca-lifecycle-durable";
const LIFECYCLE_DURABLE_PATH: &str = "/sandbox/additional-ca-lifecycle-marker";

fn driver() -> Result<&'static str, String> {
    match std::env::var("OPENSHELL_E2E_DRIVER").as_deref() {
        Ok("vm") => Ok("vm"),
        Ok(other) => Err(format!("unsupported additional CA e2e driver: {other}")),
        Err(error) => Err(format!("OPENSHELL_E2E_DRIVER must be set: {error}")),
    }
}

const MISMATCH_HOST: &str = "mismatch.openshell.internal";

fn write_policy(port: u16) -> Result<NamedTempFile, String> {
    let mut file = NamedTempFile::new().map_err(|error| format!("create policy: {error}"))?;
    let policy = format!(
        r#"version: 1

filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /proc, /dev/urandom, /app, /etc, /var/log]
  read_write: [/sandbox, /tmp, /dev/null]

landlock:
  compatibility: best_effort

process:
  run_as_user: sandbox
  run_as_group: sandbox

network_policies:
  additional_ca_e2e:
    name: additional_ca_e2e
    endpoints:
      - host: host.openshell.internal
        port: {port}
        path: /**
        protocol: rest
        access: full
        enforcement: enforce
        allowed_ips: ["10.0.0.0/8", "172.0.0.0/8", "192.168.0.0/16", "fc00::/7"]
      - host: {MISMATCH_HOST}
        port: {port}
        path: /**
        protocol: rest
        access: full
        enforcement: enforce
        allowed_ips: ["10.0.0.0/8", "172.0.0.0/8", "192.168.0.0/16", "fc00::/7"]
      - host: example.com
        port: 443
        path: /**
        protocol: rest
        access: full
        enforcement: enforce
    binaries:
      # The network-policy binary identity is the resolved /proc/<pid>/exe
      # target, so the versioned real binaries must be allowlisted rather
      # than the unversioned symlinks: python3.12 on the Noble fixture image
      # (/usr/bin/python3 -> python3.12) and on the uv-based Kubernetes/VM
      # workload image (/usr/local/bin/python3 -> python3.12).
      - path: /usr/bin/python3.12
      - path: /usr/local/bin/python3.12
"#
    );
    file.write_all(policy.as_bytes())
        .map_err(|error| format!("write policy: {error}"))?;
    file.flush()
        .map_err(|error| format!("flush policy: {error}"))?;
    Ok(file)
}

fn inspect_vm_overlay() -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;

    let state_dir = PathBuf::from(
        std::env::var("OPENSHELL_E2E_VM_STATE_DIR")
            .map_err(|error| format!("VM state directory missing: {error}"))?,
    );
    let source_ca = PathBuf::from(
        std::env::var("OPENSHELL_E2E_ADDITIONAL_CA_CERT")
            .map_err(|error| format!("additional CA source path missing: {error}"))?,
    );
    let mut sandboxes = std::fs::read_dir(state_dir.join("sandboxes"))
        .map_err(|error| format!("read VM sandbox state: {error}"))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.join("overlay.ext4").is_file())
        .collect::<Vec<_>>();
    sandboxes.sort();
    let [sandbox_state] = sandboxes.as_slice() else {
        return Err(format!(
            "expected one VM sandbox overlay, found {sandboxes:?}"
        ));
    };
    let overlay = sandbox_state.join("overlay.ext4");

    // Host-only delivery: the driver stages the normalized destination CA as
    // a driver-owned artifact beside the sandbox state, where the host
    // supervisor consumes it. The guest never receives CA material through
    // its overlay, rootfs, argv, or console.
    let staged = std::fs::read(sandbox_state.join("additional-ca.crt"))
        .map_err(|error| format!("read host-staged VM destination CA: {error}"))?;
    let source = std::fs::read(&source_ca)
        .map_err(|error| format!("read additional CA source for digest comparison: {error}"))?;
    if Sha256::digest(&staged) != Sha256::digest(&source) {
        return Err(
            "host-staged VM destination CA digest does not match normalized source".to_string(),
        );
    }

    // debugfs exits successfully even for missing inodes, so presence is
    // detected from the "Inode:" stat header rather than the exit status.
    let overlay_has = |guest_path: &str| -> Result<bool, String> {
        let output = Command::new("debugfs")
            .args(["-R", &format!("stat {guest_path}")])
            .arg(&overlay)
            .output()
            .map_err(|error| format!("run debugfs overlay inspection: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "debugfs overlay inspection failed for {guest_path}: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout.contains("Inode:"))
    };
    for guest_path in [
        "/upper/etc/openshell-tls/additional-ca.crt",
        "/etc/openshell-tls/additional-ca.crt",
    ] {
        if overlay_has(guest_path)? {
            return Err(format!(
                "VM guest overlay received CA material at {guest_path}; the \
                 destination CA must stay host-only"
            ));
        }
    }

    let console = sandbox_state.join("rootfs-console.log");
    let console = std::fs::read_to_string(&console)
        .map_err(|error| format!("read VM serial log: {error}"))?;
    if console.contains("-----BEGIN CERTIFICATE-----") {
        return Err("VM serial log disclosed certificate material".to_string());
    }
    Ok(())
}

fn local_staged_artifact() -> Result<std::path::PathBuf, String> {
    let configured = std::path::PathBuf::from(
        std::env::var("OPENSHELL_E2E_ADDITIONAL_CA_ARTIFACT")
            .map_err(|error| format!("gateway-owned CA artifact location missing: {error}"))?,
    );
    if configured.is_file() {
        return Ok(configured);
    }
    if !configured.is_dir() {
        return Err(format!(
            "gateway-owned CA artifact location does not exist: {}",
            configured.display()
        ));
    }

    let mut artifacts = std::fs::read_dir(&configured)
        .map_err(|error| {
            format!(
                "read gateway-owned CA artifact directory {}: {error}",
                configured.display()
            )
        })?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path.file_name().is_some_and(|name| {
                    let name = name.to_string_lossy();
                    name.starts_with("additional-ca-") && name.ends_with(".crt")
                })
        })
        .collect::<Vec<_>>();
    artifacts.sort();
    let [artifact] = artifacts.as_slice() else {
        return Err(format!(
            "expected exactly one content-addressed CA artifact in {}, found {artifacts:?}",
            configured.display()
        ));
    };
    Ok(artifact.clone())
}

#[cfg(unix)]
fn set_staged_artifact_mode(path: &std::path::Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|error| format!("set gateway-owned CA artifact permissions: {error}"))
}

#[cfg(not(unix))]
fn set_staged_artifact_mode(path: &std::path::Path, mode: u32) -> Result<(), String> {
    let mut permissions = std::fs::metadata(path)
        .map_err(|error| format!("read gateway-owned CA artifact permissions: {error}"))?
        .permissions();
    permissions.set_readonly(mode & 0o222 == 0);
    std::fs::set_permissions(path, permissions)
        .map_err(|error| format!("set gateway-owned CA artifact permissions: {error}"))
}

fn replace_staged_material() -> Result<(), String> {
    let artifact = local_staged_artifact()?;
    set_staged_artifact_mode(&artifact, 0o644)?;
    std::fs::write(&artifact, b"not-a-certificate\n")
        .map_err(|error| format!("replace gateway-owned CA artifact: {error}"))?;
    set_staged_artifact_mode(&artifact, 0o444)
}

fn restore_staged_material() -> Result<(), String> {
    let source = std::env::var("OPENSHELL_E2E_ADDITIONAL_CA_CERT")
        .map_err(|error| format!("additional CA source path missing: {error}"))?;
    let artifact = local_staged_artifact()?;
    if !std::path::Path::new(&source).is_file() {
        return Err(format!("additional CA source does not exist: {source}"));
    }
    set_staged_artifact_mode(&artifact, 0o644)?;
    std::fs::copy(&source, &artifact)
        .map_err(|error| format!("restore gateway-owned CA artifact from {source}: {error}"))?;
    set_staged_artifact_mode(&artifact, 0o444)
}

async fn sandbox_id(sandbox_name: &str) -> String {
    let (output, code) = run_cli(&["sandbox", "get", sandbox_name, "--output", "json"]).await;
    assert_eq!(
        code, 0,
        "get lifecycle sandbox identity should succeed:\n{output}"
    );
    let sandbox: Value = serde_json::from_str(&output).unwrap_or_else(|error| {
        panic!("parse lifecycle sandbox identity JSON: {error}; output={output}")
    });
    assert_eq!(
        sandbox["name"].as_str(),
        Some(sandbox_name),
        "lifecycle sandbox name changed: {sandbox:#?}"
    );
    sandbox["id"]
        .as_str()
        .unwrap_or_else(|| panic!("lifecycle sandbox identity is missing: {sandbox:#?}"))
        .to_string()
}

fn remove_additional_ca_section(config: &str) -> Result<String, String> {
    const SECTION: &str = "[openshell.supervisor.network]";
    let mut found = false;
    let mut skipping = false;
    let mut output = Vec::new();

    for line in config.lines() {
        let trimmed = line.trim();
        if trimmed == SECTION {
            if found {
                return Err("gateway config contains duplicate supervisor network sections".into());
            }
            found = true;
            skipping = true;
            continue;
        }
        if skipping && trimmed.starts_with('[') {
            skipping = false;
        }
        if !skipping {
            output.push(line);
        }
    }
    if !found {
        return Err("gateway config does not contain the additional CA section".into());
    }
    Ok(format!("{}\n", output.join("\n")))
}

async fn remove_configuration_and_restart() -> Result<(), String> {
    let config_path = std::env::var("OPENSHELL_E2E_GATEWAY_CONFIG")
        .map_err(|error| format!("gateway config path missing: {error}"))?;
    let config = std::fs::read_to_string(&config_path)
        .map_err(|error| format!("read gateway config: {error}"))?;
    let without_additional_ca = remove_additional_ca_section(&config)?;
    std::fs::write(&config_path, without_additional_ca)
        .map_err(|error| format!("write gateway config without additional CA: {error}"))?;

    let gateway = ManagedGateway::from_env()?
        .ok_or_else(|| "managed gateway metadata disappeared".to_string())?;
    gateway.stop()?;
    gateway.start()?;
    wait_for_healthy(Duration::from_secs(180)).await?;
    Ok(())
}

/// Exec argv that fetches `url` with the workload's default TLS verification
/// and prints the body. Exits nonzero when validation fails, so a failed exec
/// surfaces the verification error. Uses python3 because the VM workload
/// image does not ship curl.
fn python_fetch_argv(driver: &str, url: &str) -> Vec<String> {
    let script = format!(
        "import sys, urllib.request\ntry:\n    with urllib.request.urlopen({url:?}, timeout=30) as response:\n        sys.stdout.write(response.read().decode())\nexcept Exception as error:\n    sys.exit(str(error))\n"
    );
    vec![
        python_binary_for_driver(driver).to_string(),
        "-c".to_string(),
        script,
    ]
}

// The VM lane runs the uv-based workload image, where python3 lives under
// /usr/local/bin and curl is not present.
fn python_binary_for_driver(_driver: &str) -> &'static str {
    "/usr/local/bin/python3"
}

fn hostname_validation_script(matching_host: &str, port: u16) -> String {
    format!(
        r#"
import json
import socket
import ssl
import sys
import time
import urllib.request

port = {port}
matching_host = {matching_host:?}
mismatch_host = {MISMATCH_HOST:?}

# 1. The matching destination must validate through the workload trust
#    store (system roots plus the provisioned destination CA).
with urllib.request.urlopen("https://" + matching_host + ":%d/" % port, timeout=30) as response:
    body = response.read()
if json.loads(body) != {{"additional_ca": "trusted"}}:
    sys.exit("unexpected matching-host body: %r" % (body,))
print("matching-host-trusted", flush=True)

# 2. Hostname mismatch against the same reachable fixture: connect to the
# matching host's address while presenting the mismatch hostname as TLS
# SNI. The fixture's private CA is trusted, so the failure must be the
# hostname check itself, not an untrusted issuer or a routing error.
address = socket.getaddrinfo(matching_host, port, proto=socket.IPPROTO_TCP)[0][4]
sock = socket.create_connection(address, timeout=15)
try:
    context = ssl.create_default_context()
    try:
        context.wrap_socket(sock, server_hostname=mismatch_host)
    except ssl.SSLCertVerificationError as error:
        message = str(error).lower()
        if "mismatch" not in message and "doesn't match" not in message:
            sys.exit("unexpected hostname verification error: %s" % error)
    else:
        sys.exit("hostname mismatch was accepted by the destination trust")
finally:
    sock.close()
print("hostname-mismatch-rejected", flush=True)

# 3. Public roots must keep validating alongside the destination CA.
with urllib.request.urlopen("https://example.com/", timeout=30) as response:
    response.read()
print("public-root-trusted", flush=True)

print({READY_MARKER:?}, flush=True)
while True:
    time.sleep(1)
"#,
    )
}

#[tokio::test]
async fn additional_ca_trusts_matching_and_public_hosts_and_rejects_mismatch() {
    let driver = driver().expect("select compute driver");
    let port = std::env::var("OPENSHELL_E2E_ADDITIONAL_CA_PORT")
        .expect("wrapper must export OPENSHELL_E2E_ADDITIONAL_CA_PORT")
        .parse::<u16>()
        .expect("additional CA fixture port must be numeric");
    let policy = write_policy(port).expect("write additional CA e2e policy");
    let policy_path = policy.path().to_str().expect("policy path must be UTF-8");
    let matching_url = format!("https://host.openshell.internal:{port}/");
    let script = hostname_validation_script("host.openshell.internal", port);

    let mut sandbox = SandboxGuard::create_keep_with_args(
        &["--policy", policy_path],
        &[python_binary_for_driver(driver), "-c", script.as_str()],
        READY_MARKER,
    )
    .await
    .expect("create sandbox using configured destination CA");
    assert!(sandbox.create_output.contains("matching-host-trusted"));
    assert!(sandbox.create_output.contains("hostname-mismatch-rejected"));
    assert!(sandbox.create_output.contains("public-root-trusted"));
    // Reaching the workload command and then using sandbox exec below requires
    // the supervisor's independently configured gateway callback mTLS path.

    inspect_vm_overlay().expect("inspect VM overlay and guest-init delivery");

    replace_staged_material().expect("replace staged destination trust with invalid material");
    {
        let fetch_argv = python_fetch_argv(driver, &matching_url);
        let fetch_argv = fetch_argv.iter().map(String::as_str).collect::<Vec<_>>();
        let output = sandbox
            .exec(&fetch_argv)
            .await
            .expect("running supervisor retains startup trust after staged material changes");
        assert!(
            output.contains(r#"{"additional_ca":"trusted"}"#),
            "running supervisor lost startup trust after staged material changed: {output}"
        );
    }

    let mut retained_snapshot_sandbox = SandboxGuard::create_keep_with_args(
        &["--policy", policy_path],
        &[python_binary_for_driver(driver), "-c", script.as_str()],
        READY_MARKER,
    )
    .await
    .expect("VM child uses its retained startup trust snapshot for later launches");
    assert!(
        retained_snapshot_sandbox
            .create_output
            .contains("matching-host-trusted")
    );
    retained_snapshot_sandbox.cleanup().await;

    // Remove the sandbox whose startup trust and staged material were mutated
    // before restoring delivery.
    sandbox.cleanup().await;
    restore_staged_material().expect("restore destination trust after invalid-material check");

    // Use a neutral, long-running main process so stop/start is the only
    // lifecycle transition. The exec calls below prove both destination trust
    // and gateway-authenticated control traffic independently of that process.
    let lifecycle_script = format!("echo {LIFECYCLE_READY_MARKER}; while true; do sleep 1; done");
    let mut lifecycle_sandbox = SandboxGuard::create_keep_with_args(
        &["--policy", policy_path],
        &["sh", "-lc", &lifecycle_script],
        LIFECYCLE_READY_MARKER,
    )
    .await
    .expect("create lifecycle sandbox using restored destination CA");
    let lifecycle_fetch_argv = python_fetch_argv(driver, &matching_url);
    let lifecycle_fetch_argv = lifecycle_fetch_argv
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let private_ca_output = lifecycle_sandbox
        .exec(&lifecycle_fetch_argv)
        .await
        .expect("lifecycle sandbox trusts the private CA before removal");
    assert!(
        private_ca_output.contains(r#"{"additional_ca":"trusted"}"#),
        "lifecycle sandbox did not trust private CA before removal: {private_ca_output}"
    );
    let durable_marker_output = lifecycle_sandbox
        .exec(&[
            "sh",
            "-lc",
            &format!(
                "printf '%s\\n' '{LIFECYCLE_DURABLE_MARKER}' > {LIFECYCLE_DURABLE_PATH}; sync; cat {LIFECYCLE_DURABLE_PATH}"
            ),
        ])
        .await
        .expect("write durable lifecycle marker");
    assert!(
        durable_marker_output.contains(LIFECYCLE_DURABLE_MARKER),
        "lifecycle sandbox did not write durable marker: {durable_marker_output}"
    );
    let lifecycle_id_before_removal = sandbox_id(&lifecycle_sandbox.name).await;

    let (stop_output, stop_code) = run_cli(&["sandbox", "stop", &lifecycle_sandbox.name]).await;
    assert_eq!(
        stop_code, 0,
        "stop lifecycle sandbox should succeed:\n{stop_output}"
    );
    wait_for_sandbox_phase(&lifecycle_sandbox.name, "Stopped", Duration::from_secs(180))
        .await
        .expect("lifecycle sandbox should be stopped before removing configuration");

    remove_configuration_and_restart()
        .await
        .expect("remove additional CA configuration and restart gateway");

    let (start_output, start_code) = run_cli(&["sandbox", "start", &lifecycle_sandbox.name]).await;
    assert_eq!(
        start_code, 0,
        "start the same lifecycle sandbox should succeed:\n{start_output}"
    );
    wait_for_sandbox_phase(&lifecycle_sandbox.name, "Ready", Duration::from_secs(180))
        .await
        .expect("same lifecycle sandbox should become ready after configuration removal");
    assert_eq!(
        sandbox_id(&lifecycle_sandbox.name).await,
        lifecycle_id_before_removal,
        "stop/start after configuration removal must retain sandbox identity"
    );

    let removed_validation_script = format!(
        r#"import os
import sys
import urllib.request

marker = open({LIFECYCLE_DURABLE_PATH:?}).read().strip()
if marker != {LIFECYCLE_DURABLE_MARKER:?}:
    sys.exit("lifecycle durable marker was lost across the restart")
if os.path.exists({ADDITIONAL_CA_MOUNT_PATH:?}):
    sys.exit("destination CA mount path survived configuration removal")
try:
    urllib.request.urlopen({matching_url:?}, timeout=30).read()
except Exception:
    print("same-sandbox-private-ca-rejected", flush=True)
else:
    sys.exit("private CA remained trusted after configuration removal")
print("gateway-authenticated-exec-works", flush=True)"#
    );
    let removed_validation_argv = [
        python_binary_for_driver(driver).to_string(),
        "-c".to_string(),
        removed_validation_script,
    ];
    let removed_validation_argv = removed_validation_argv
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let removed_validation_output = lifecycle_sandbox
        .exec(&removed_validation_argv)
        .await
        .expect("gateway-authenticated exec should work after lifecycle restart");
    assert!(
        removed_validation_output.contains("gateway-authenticated-exec-works"),
        "gateway-authenticated exec was not confirmed: {removed_validation_output}"
    );
    assert!(
        removed_validation_output.contains("same-sandbox-private-ca-rejected"),
        "same sandbox retained private CA after configuration removal: {removed_validation_output}"
    );

    lifecycle_sandbox.cleanup().await;
}
