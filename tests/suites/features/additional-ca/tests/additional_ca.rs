// SPDX-License-Identifier: Apache-2.0

//! Sandbox egress trusts the gateway's additional destination CA
//! (`openshell.supervisor.network.additional_ca_bundle`).
//!
//! The environment configures the gateway with a CA and publishes its
//! certificate and key (see `TestCa::from_env` in `host-server-support`). The
//! test signs a certificate for its own TLS server with it.
//!
//! Ported from `e2e/rust/tests/additional_ca.rs`. The checks that tamper with
//! the gateway's staged CA or remove it and restart the gateway were dropped
//! (#5917). The driver suites check how the CA reaches the supervisor.

use host_server_support::{HttpRecorder, TEST_HOST, TestCa};
use testkit::policy::{self, Access, Endpoint as _};
use testkit::{Context, PYTHON_BINARIES, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// A name the server's certificate doesn't cover.
const MISMATCH_HOST: &str = "mismatch.openshell.internal";
/// A public host whose certificate chains to a system root.
const PUBLIC_HOST: &str = "example.com";
const BODY: &str = r#"{"additional_ca":"trusted"}"#;

/// The address ranges a sandbox may reach `host.openshell.internal` at,
/// across drivers.
const HOST_RANGES: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];

/// With the workload's default trust, prints one JSON object with:
///
/// - `matching`: the body of `https://<argv[1]>:<argv[3]>/`, or the error.
/// - `mismatch`: the error from a TLS handshake with the same server that
///   presents `argv[2]` as the server name, or `null` if it succeeded.
/// - `public`: the status of `https://<argv[4]>/`, or the error.
///
/// A failed request is retried, since a policy reload while the sandbox
/// starts can deny it once.
const CLIENT: &str = r#"
import json, socket, ssl, sys, time, urllib.request

host, mismatch_host, port, public_host = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]

def retry(attempt):
    result = None
    for n in range(6):
        if n:
            time.sleep(1)
        try:
            return attempt()
        except Exception as error:
            result = {"error": f"{type(error).__name__}: {error}"}
    return result

def matching():
    with urllib.request.urlopen(f"https://{host}:{port}/", timeout=30) as response:
        return {"body": response.read().decode()}

def mismatch():
    address = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)[0][4]
    with socket.create_connection(address, timeout=15) as sock:
        try:
            ssl.create_default_context().wrap_socket(sock, server_hostname=mismatch_host).close()
        except ssl.SSLCertVerificationError as error:
            return {"rejected": str(error)}
    return {"rejected": None}

def public():
    with urllib.request.urlopen(f"https://{public_host}/", timeout=30) as response:
        return {"status": response.status}

results = {"matching": retry(matching), "mismatch": mismatch(), "public": retry(public)}
print(json.dumps(results))
"#;

/// The workload trusts a server whose certificate the additional CA signed,
/// still rejects that server under a name its certificate doesn't cover, and
/// still trusts public hosts through the system roots.
#[testkit::test]
async fn additional_ca_trusts_matching_and_public_hosts_and_rejects_mismatch(
    cx: &mut Context,
) -> testkit::Result {
    let identity = TestCa::from_env()?.leaf(&[TEST_HOST])?;
    let server = HttpRecorder::start_tls(&identity, BODY).await?;

    let mut policy = policy::base();
    for host in [TEST_HOST, MISMATCH_HOST] {
        let endpoint = policy::allow(
            &mut policy,
            "additional_ca",
            host,
            server.port,
            PYTHON_BINARIES,
        );
        endpoint.rest(Access::Full).enforce().path("/**");
        endpoint.allowed_ips = HOST_RANGES.iter().map(ToString::to_string).collect();
    }
    policy::allow(&mut policy, "public", PUBLIC_HOST, 443, PYTHON_BINARIES)
        .rest(Access::Full)
        .enforce()
        .path("/**");

    let sandbox = cx.python_sandbox("aca", policy).create_ready().await?;
    let port = server.port.to_string();
    let results = sandbox
        .run_python(CLIENT, &[TEST_HOST, MISMATCH_HOST, &port, PUBLIC_HOST])
        .await?
        .last_json()
        .context("run the TLS client")?;

    testkit::ensure!(
        results["matching"]["body"] == BODY,
        "the workload should trust {TEST_HOST}, whose certificate the additional CA signed: {}",
        results["matching"]
    );
    let rejected = results["mismatch"]["rejected"].as_str().unwrap_or_default();
    testkit::ensure!(
        ["mismatch", "doesn't match"]
            .iter()
            .any(|reason| rejected.to_lowercase().contains(reason)),
        "a handshake with {TEST_HOST}'s server as {MISMATCH_HOST} should fail the hostname \
         check: {}",
        results["mismatch"]
    );
    testkit::ensure!(
        results["public"]["status"] == 200,
        "the workload should still trust {PUBLIC_HOST} through the system roots: {}",
        results["public"]
    );
    Ok(())
}
