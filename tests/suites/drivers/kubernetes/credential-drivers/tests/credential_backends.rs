// SPDX-License-Identifier: Apache-2.0

//! The gateway's credential driver keeps a provider's credential in its
//! backend: a Kubernetes Secret in the release's namespace with
//! `kubernetes-secrets`, or a KV entry in OpenBao with `vault`. The
//! environment names the driver in `OPENSHELL_TEST_CREDENTIAL_DRIVER`; with
//! `vault` it also publishes the OpenBao pod, whose KV API the test reads
//! through the API server's pod proxy:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `OPENSHELL_TEST_VAULT_NAMESPACE` | The namespace of the OpenBao pod |
//! | `OPENSHELL_TEST_VAULT_POD` | The OpenBao pod |
//! | `OPENSHELL_TEST_VAULT_TOKEN` | A token that may read the gateway's KV entries |

use k8s_openapi::api::core::v1::Secret;
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi};
use testkit::{Context, Credential, Error, Profile, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The port OpenBao serves its API on, over TLS.
const OPENBAO_PORT: u16 = 8200;
const DRIVER_ENV: &str = "OPENSHELL_TEST_CREDENTIAL_DRIVER";
const VAULT_NAMESPACE_ENV: &str = "OPENSHELL_TEST_VAULT_NAMESPACE";
const VAULT_POD_ENV: &str = "OPENSHELL_TEST_VAULT_POD";
const VAULT_TOKEN_ENV: &str = "OPENSHELL_TEST_VAULT_TOKEN";
const CREDENTIAL_KEY: &str = "E2E_BACKEND_API_KEY";

/// Where the provider's ordinary credential is stored. Its storage object
/// is the provider itself, so both drivers name it from these fields.
struct StoredCredential {
    workspace: String,
    provider_id: String,
    provider_name: String,
}

impl StoredCredential {
    /// The first 40 hex digits of the SHA-256 of the workspace, provider ID,
    /// provider name and credential key, separated by NUL bytes.
    fn hash(&self) -> testkit::Result<String> {
        let input = [
            self.workspace.as_str(),
            &self.provider_id,
            &self.provider_name,
            CREDENTIAL_KEY,
        ]
        .join("\0");
        let digest = openshell_crypto::sha256(input.as_bytes())
            .map_err(|error| Error::msg(format!("hash the credential identity: {error}")))?;
        Ok(digest
            .iter()
            .take(20)
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }
}

/// The credential driver the gateway runs, and how to read its backend.
struct Backend {
    cluster: Cluster,
    store: Store,
}

/// Where the driver keeps credentials.
enum Store {
    KubernetesSecrets,
    Vault {
        namespace: String,
        pod: String,
        token: String,
    },
}

impl Backend {
    async fn from_env() -> testkit::Result<Self> {
        let driver = testkit::required_env(DRIVER_ENV, "the gateway's credential driver")?;
        let store = match driver.as_str() {
            "kubernetes-secrets" => Store::KubernetesSecrets,
            "vault" => Store::Vault {
                namespace: testkit::required_env(
                    VAULT_NAMESPACE_ENV,
                    "the namespace of the OpenBao pod",
                )?,
                pod: testkit::required_env(VAULT_POD_ENV, "the OpenBao pod")?,
                token: testkit::required_env(VAULT_TOKEN_ENV, "an OpenBao token")?,
            },
            other => {
                return Err(Error::msg(format!(
                    "{DRIVER_ENV} is {other}; expected kubernetes-secrets or vault"
                )));
            }
        };
        Ok(Self {
            cluster: Cluster::from_env().await?,
            store,
        })
    }

    /// The stored credential value, or `None` if the backend has none.
    async fn read(&self, credential: &StoredCredential) -> testkit::Result<Option<String>> {
        let hash = credential.hash()?;
        match &self.store {
            Store::KubernetesSecrets => {
                let name = format!("openshell-cred-{hash}");
                let Some(secret) = self
                    .cluster
                    .api::<Secret>()
                    .get_opt(&name)
                    .await
                    .kube_context(format!("get Secret {name}"))?
                else {
                    return Ok(None);
                };
                let value = secret
                    .data
                    .unwrap_or_default()
                    .remove(CREDENTIAL_KEY)
                    .ok_or_else(|| Error::msg(format!("Secret {name} has no {CREDENTIAL_KEY}")))?;
                String::from_utf8(value.0)
                    .map(Some)
                    .map_err(|error| Error::msg(format!("Secret {name} is not UTF-8: {error}")))
            }
            Store::Vault {
                namespace,
                pod,
                token,
            } => {
                let path = format!("v1/secret/data/openshell/provider-credentials/{hash}");
                let Some(body) = self
                    .cluster
                    .pod_proxy_get(
                        namespace,
                        pod,
                        "https",
                        OPENBAO_PORT,
                        &path,
                        &[("X-Vault-Token", token)],
                    )
                    .await?
                else {
                    return Ok(None);
                };
                let entry: serde_json::Value = serde_json::from_str(&body)
                    .map_err(|error| Error::msg(format!("OpenBao {path}: {error}: {body}")))?;
                entry["data"]["data"]["value"]
                    .as_str()
                    .map(|value| Some(value.to_string()))
                    .ok_or_else(|| Error::msg(format!("OpenBao {path} has no value: {body}")))
            }
        }
    }
}

/// A provider's credential is stored in the configured backend, `provider
/// get` does not show it, and deleting the provider deletes it from the
/// backend.
#[testkit::test]
async fn provider_credential_is_stored_in_backend(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let backend = Backend::from_env().await?;
    let provider = cx.name("cred");
    let value = format!("example-e2e-{}", cx.run_id());

    let profile = Profile::new(&provider)
        .credential(
            Credential::new("api_key")
                .env_var(CREDENTIAL_KEY)
                .required(),
        )
        .to_yaml()?;
    cx.install_provider(&provider, &profile, &[(CREDENTIAL_KEY, &value)])
        .await?;
    let shown = cx.cli(["provider", "get", &provider]).await?.success()?;
    testkit::ensure!(
        !shown.stdout.contains(&value) && !shown.stderr.contains(&value),
        "provider get {provider} exposed the credential value"
    );
    let listed = cx
        .cli_find_listed(&["provider", "list"], "providers", &provider)
        .await?
        .ok_or_else(|| Error::msg(format!("provider list does not list {provider}")))?;
    let field = |key: &str| {
        listed[key]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| Error::msg(format!("provider {provider} is listed without a {key}")))
    };
    let credential = StoredCredential {
        workspace: field("workspace")?,
        provider_id: field("id")?,
        provider_name: provider.clone(),
    };
    testkit::ensure!(
        !credential.provider_id.is_empty(),
        "provider {provider} is listed with an empty ID"
    );

    let stored = backend.read(&credential).await?;
    testkit::ensure!(
        stored.is_some(),
        "the backend has no credential for provider {provider}"
    );
    testkit::ensure!(
        stored.as_deref() == Some(value.as_str()),
        "the backend stored an unexpected value for provider {provider}"
    );

    cx.cli(["provider", "delete", &provider])
        .await?
        .success()
        .context(format!("delete provider {provider}"))?;
    testkit::ensure!(
        backend.read(&credential).await?.is_none(),
        "the backend still has the credential of deleted provider {provider}"
    );
    Ok(())
}
