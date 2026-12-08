// SPDX-License-Identifier: Apache-2.0

//! A GitHub App installation token reaches `gh` and Git in a sandbox.
//!
//! The test fakes GitHub on the test host: an installation-token endpoint the
//! gateway calls on `127.0.0.1`, and an HTTPS REST API and smart-HTTP Git
//! remote that the sandbox reaches through `host.openshell.internal`. The
//! HTTPS server's certificate comes from the environment's additional CA,
//! which the supervisor trusts for sandbox egress, so the environment must
//! publish one (`OPENSHELL_TEST_ADDITIONAL_CA_CERT`) and the gateway must run
//! on the machine that runs the tests. The test host needs `git`, whose
//! `http-backend` serves the repository.
//!
//! Ported from `e2e/rust/tests/provider_github_app.rs`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use host_server_support::{HttpRecorder, Request, Response, TEST_HOST, TestCa};
use provider_refresh::{main_process, trigger_probe, wait_for_fresh_probe, wait_for_probe};
use serde_json::json;
use testkit::policy::{self, Access, Endpoint as _};
use testkit::sdk::raw::proto;
use testkit::{Context, Credential, Error, Profile, Result, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The variable `gh` reads a GitHub Enterprise host's token from.
const TOKEN_ENV: &str = "GH_ENTERPRISE_TOKEN";
const BOOTSTRAP_TOKEN: &str = "bootstrap-token";
const INSTALLATION_ID: &str = "123";
const REPOSITORY_IDS: &str = "[42]";
const PERMISSIONS: &str = r#"{"contents":"read"}"#;
const README: &str = "GitHub App installation token E2E";
const BINARIES: &[&str] = &["/usr/bin/gh", "/usr/bin/git"];
const ROTATIONS: usize = 2;

/// A shell command that reads a file through the REST API with `gh` and clones
/// or fetches the repository with Git, each with the token from the
/// environment. Prints `ok` if both succeed, `failed` if both fail, and
/// `mixed` otherwise.
fn probe(port: u16) -> String {
    let base = format!("https://{TEST_HOST}:{port}");
    format!(
        r#"export GIT_TERMINAL_PROMPT=0
api=0
git=0
if [ "$(timeout 15s gh api --hostname {TEST_HOST} {base}/repos/e2e/repo/contents/README.md --jq .name)" = README.md ]; then api=1; fi
auth="Authorization: Basic $(printf 'x-access-token:%s' "${TOKEN_ENV}" | base64 -w0)"
if [ -d /sandbox/repo/.git ]; then
  timeout 15s git -c protocol.version=0 -c http.extraHeader="$auth" -C /sandbox/repo fetch --quiet origin && git=1
else
  timeout 15s git -c protocol.version=0 -c http.extraHeader="$auth" clone --quiet {base}/repo.git /sandbox/repo && git=1
fi
if [ "$git" = 1 ] && [ "$(cat /sandbox/repo/README.md)" != '{README}' ]; then git=0; fi
case "$api:$git" in
  1:1) echo ok ;;
  0:0) echo failed ;;
  *) echo mixed ;;
esac"#
    )
}

/// One long-running process keeps its original environment while the
/// gateway mints two more installation tokens, each invalidating the last.
/// `gh` and Git in that process still reach GitHub with the newest token.
/// Reconfiguring the refresh revokes the process's handle, and a new process
/// gets a working one. The App's private key never reaches the sandbox.
#[testkit::test]
async fn github_app_tokens_reach_gh_and_git_across_rotations_and_reconfigure_revokes(
    cx: &mut Context,
) -> testkit::Result {
    let identity = TestCa::from_env()?.leaf(&[TEST_HOST])?;
    let github = FakeGitHub::start(&identity).await?;
    let private_key = rsa_private_key()?;

    let provider = cx.name("github-app");
    let profile = profile(&provider, github.issuer_port(), github.port()).to_yaml()?;
    cx.install_provider(&provider, &profile, &[(TOKEN_ENV, BOOTSTRAP_TOKEN)])
        .await?;
    let refresh = cx.provider_refresh(&provider, TOKEN_ENV);
    let configure = async || {
        refresh
            .configure(
                "github-app-installation",
                &[
                    ("client_id", "e2e-client"),
                    ("installation_id", INSTALLATION_ID),
                    ("repository_ids", REPOSITORY_IDS),
                    ("permissions", PERMISSIONS),
                ],
                &[("private_key", &private_key)],
            )
            .await?
            .success()
    };
    configure().await?;
    // Start the sandbox with a minted token. GitHub then rejects the
    // bootstrap token, so the first probe can only pass with the mint.
    let rotate = async || {
        let before = github.mints();
        refresh.rotate().await?.success()?;
        let after = github.mints();
        testkit::ensure!(
            after > before,
            "a rotation left the installation token count at {after}; GitHub saw {}",
            github.summary()
        );
        Ok(())
    };
    rotate().await?;

    let probe = probe(github.port());
    let sandbox = cx
        .sandbox("gha")
        .image(testkit::python_image())
        .providers([provider.as_str()])
        .policy(probe_policy(github.port()))
        .command(["sh", "-c", &main_process(TOKEN_ENV, &probe)])
        .create_ready()
        .await?;

    let env = sandbox.exec(["env"]).await?.success()?;
    testkit::ensure!(
        !env.stdout.contains("PRIVATE KEY"),
        "the GitHub App's private key reached the sandbox environment"
    );

    let first = trigger_probe(&sandbox).await?;
    testkit::ensure!(
        first == "ok",
        "the first probe from the long-running process returned {first:?}; GitHub saw {}",
        github.summary()
    );

    for _ in 0..ROTATIONS {
        rotate().await?;
        wait_for_probe(
            &sandbox,
            "ok",
            "the long-running process to use the latest installation token",
        )
        .await
        .map_err(|error| error.context(format!("GitHub saw {}", github.summary())))?;
    }

    configure().await?;
    wait_for_probe(
        &sandbox,
        "failed",
        "reconfiguring the refresh to revoke the long-running process's handle",
    )
    .await?;

    rotate().await?;
    wait_for_fresh_probe(
        &sandbox,
        &probe,
        "a new process to reach GitHub after reconfiguring",
    )
    .await
    .map_err(|error| error.context(format!("GitHub saw {}", github.summary())))?;
    let old = trigger_probe(&sandbox).await?;
    testkit::ensure!(
        old == "failed",
        "the long-running process's revoked handle worked again after a new token was issued: {old:?}"
    );
    Ok(())
}

/// GitHub, faked on the test host. Over plain HTTP, `POST
/// /app/installations/123/access_tokens` with an App JWT and the configured
/// scope mints an installation token and invalidates the last. Over HTTPS,
/// the REST API answers the current token as `Bearer` or `token`, and the Git
/// remote `/repo.git` answers it as the password of HTTP Basic
/// `x-access-token`. Anything else gets `401`.
struct FakeGitHub {
    issuer: HttpRecorder,
    server: HttpRecorder,
    /// The number of tokens minted so far, and the current token.
    state: Arc<Mutex<(u32, String)>>,
    _repository: Repository,
}

impl FakeGitHub {
    async fn start(identity: &host_server_support::Identity) -> Result<Self> {
        let repository = Repository::create()?;
        let state = Arc::new(Mutex::new((0_u32, BOOTSTRAP_TOKEN.to_string())));
        let issuer_state = Arc::clone(&state);
        let issuer = HttpRecorder::serve(move |request: &Request| {
            mint(
                request,
                &mut issuer_state.lock().unwrap_or_else(PoisonError::into_inner),
            )
        })
        .await?;
        let server_state = Arc::clone(&state);
        let root = repository.root().to_path_buf();
        let server = HttpRecorder::serve_tls(identity, move |request: &Request| {
            let token = server_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .1
                .clone();
            serve(request, &token, &root)
        })
        .await?;
        Ok(Self {
            issuer,
            server,
            state,
            _repository: repository,
        })
    }

    fn issuer_port(&self) -> u16 {
        self.issuer.port
    }

    fn port(&self) -> u16 {
        self.server.port
    }

    fn mints(&self) -> u32 {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).0
    }

    /// The requests so far, without their headers, for a failure report.
    fn summary(&self) -> String {
        let requests: Vec<String> = self
            .issuer
            .requests()
            .iter()
            .chain(&self.server.requests())
            .map(|request| format!("{} {}", request.method(), request.path()))
            .collect();
        format!("{requests:?}")
    }
}

fn mint(request: &Request, state: &mut (u32, String)) -> Response {
    let path = format!("/app/installations/{INSTALLATION_ID}/access_tokens");
    if (request.method(), request.path()) != ("POST", path.as_str()) {
        return Response::new(401);
    }
    let scope: serde_json::Value = serde_json::from_str(&request.body).unwrap_or_default();
    let app_jwt = request
        .header("authorization")
        .is_some_and(|auth| auth.starts_with("Bearer ey"));
    if !app_jwt || scope != json!({"repository_ids": [42], "permissions": {"contents": "read"}}) {
        return Response::new(422);
    }
    state.0 += 1;
    state.1 = format!("installation-token-{}", state.0);
    // The gateway caps the lifetime at the profile's maximum.
    Response::json(&json!({"token": state.1, "expires_at": "2099-01-01T00:00:00Z"})).status(201)
}

fn serve(request: &Request, token: &str, root: &Path) -> Response {
    let auth = request.header("authorization").unwrap_or_default();
    let basic = format!("Basic {}", BASE64.encode(format!("x-access-token:{token}")));
    if request.path().starts_with("/repo.git/") {
        if auth != basic {
            return Response::new(401);
        }
        return git_http_backend(request, root)
            .unwrap_or_else(|error| Response::text(error.to_string()).status(500));
    }
    if auth != format!("Bearer {token}") && auth != format!("token {token}") {
        return Response::new(401);
    }
    match (request.method(), request.path()) {
        ("GET", "/repos/e2e/repo/contents/README.md") => {
            Response::json(&json!({"name": "README.md", "private": true}))
        }
        _ => Response::new(404),
    }
}

/// Answer a smart-HTTP Git request with the host's `git http-backend`. It
/// blocks the test's runtime while it runs, which takes milliseconds for this
/// one-commit repository.
fn git_http_backend(request: &Request, root: &Path) -> Result<Response> {
    let (path, query) = request
        .path()
        .split_once('?')
        .unwrap_or((request.path(), ""));
    let mut child = Command::new("git")
        .arg("http-backend")
        .env("GIT_PROJECT_ROOT", root)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("PATH_INFO", path)
        .env("QUERY_STRING", query)
        .env("REQUEST_METHOD", request.method())
        .env(
            "CONTENT_TYPE",
            request.header("content-type").unwrap_or_default(),
        )
        .env("CONTENT_LENGTH", request.body.len().to_string())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .context("run git http-backend")?;
    {
        use std::io::Write as _;
        let mut stdin = child.stdin.take().expect("stdin is piped");
        stdin
            .write_all(request.body.as_bytes())
            .context("write the request to git http-backend")?;
    }
    let output = child
        .wait_with_output()
        .context("wait for git http-backend")?;
    testkit::ensure!(
        output.status.success(),
        "git http-backend exited {}",
        output.status
    );
    let split = output
        .stdout
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| Error::msg("git http-backend printed no CGI headers"))?;
    let head = String::from_utf8_lossy(&output.stdout[..split]).into_owned();
    let mut response = Response::new(200);
    for line in head.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("status") {
            let code = value.split(' ').next().unwrap_or_default();
            response = response.status(code.parse().unwrap_or(500));
        } else {
            response = response.header(name.trim(), value);
        }
    }
    Ok(response.body(output.stdout[split + 4..].to_vec()))
}

/// A bare repository `repo.git` with one commit holding [`README`], in a
/// directory removed on drop.
struct Repository {
    root: PathBuf,
}

impl Repository {
    fn create() -> Result<Self> {
        let root = std::env::temp_dir().join(format!(
            "openshell-github-app-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let repository = Self { root };
        let seed = repository.root.join("seed");
        std::fs::create_dir_all(&seed).context("create the seed repository directory")?;
        std::fs::write(seed.join("README.md"), format!("{README}\n"))
            .context("write the seed README")?;
        git(&seed, &["init", "--quiet", "--initial-branch=main"])?;
        git(&seed, &["add", "README.md"])?;
        git(
            &seed,
            &[
                "-c",
                "user.name=E2E",
                "-c",
                "user.email=e2e@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "Initial fixture",
            ],
        )?;
        git(
            &repository.root,
            &["clone", "--quiet", "--bare", "seed", "repo.git"],
        )?;
        Ok(repository)
    }

    fn root(&self) -> &Path {
        &self.root
    }
}

impl Drop for Repository {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn git(dir: &Path, args: &[&str]) -> Result {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .context("run git on the test host")?;
    testkit::ensure!(
        output.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// A new RSA private key in PEM, for the App to sign its JWTs with.
fn rsa_private_key() -> Result<String> {
    let output = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .context("run openssl to generate the App key")?;
    testkit::ensure!(
        output.status.success(),
        "openssl could not generate the App key: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    String::from_utf8(output.stdout)
        .map_err(|error| Error::msg(format!("read the App key: {error}")))
}

/// A profile whose credential is a GitHub App installation token minted at
/// `issuer_port`, and is bound to GitHub at `port`.
fn profile(id: &str, issuer_port: u16, port: u16) -> Profile {
    let material = |name: &str, secret: bool| proto::ProviderCredentialRefreshMaterial {
        name: name.to_string(),
        required: true,
        secret,
        ..proto::ProviderCredentialRefreshMaterial::default()
    };
    let seconds = |seconds| Some(prost_types::Duration { seconds, nanos: 0 });
    Profile::new(id)
        .display_name("GitHub App refresh test")
        .credential(
            Credential::new("access_token")
                .env_var(TOKEN_ENV)
                .required()
                .auth_style("bearer")
                .header_name("authorization")
                .refresh(proto::ProviderCredentialRefresh {
                    strategy: proto::ProviderCredentialRefreshStrategy::GithubAppInstallation
                        as i32,
                    token_url: format!(
                        "http://127.0.0.1:{issuer_port}/app/installations/{{installation_id}}/access_tokens"
                    ),
                    refresh_before: seconds(30),
                    max_lifetime: seconds(300),
                    material: vec![material("client_id", false), material("private_key", true)],
                    ..proto::ProviderCredentialRefresh::default()
                }),
        )
        .endpoint(TEST_HOST, port, |ep| {
            ep.rest(Access::Full).enforce().path("/**");
        })
        .binaries(BINARIES.iter().copied())
}

fn probe_policy(port: u16) -> proto::SandboxPolicy {
    let mut policy = policy::base();
    policy::allow(&mut policy, "github", TEST_HOST, port, BINARIES)
        .rest(Access::Full)
        .enforce()
        .path("/**");
    policy
}
