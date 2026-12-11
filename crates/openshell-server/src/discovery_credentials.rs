// SPDX-License-Identifier: Apache-2.0

//! One-shot maintenance entrypoint for a deployment-owned issuer Job/CronJob.
//! The data-plane proxy never receives the issuer key or Kubernetes API access.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Args as ClapArgs;
use k8s_openapi::{ByteString, api::core::v1::Secret};
use kube::{
    Api, Client,
    api::{ObjectMeta, PostParams},
};
use miette::{IntoDiagnostic, Result, WrapErr, miette};
use openshell_crypto::pki::{KeyPair, issuer_from_der, signed_by_issuer};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use x509_parser::prelude::{FromDer as _, X509Certificate};

const OWNER: &str = "openshell.ai/discovery-grants-secret";
const MAX_PEM_BYTES: usize = 64 * 1024;

#[derive(ClapArgs, Debug)]
pub struct Args {
    #[arg(long, env = "POD_NAMESPACE")]
    namespace: String,
    /// TLS Secret read by the proxy. Owned by cert-manager in external mode.
    #[arg(long)]
    credential_secret_name: String,
    /// Public-only Secret containing grants.json and the gateway client CA bundle.
    #[arg(long)]
    grants_secret_name: String,
    /// Private issuer Secret for built-in PKI; never mounted into the proxy.
    #[arg(
        long,
        required_unless_present = "external_certificate",
        conflicts_with = "external_certificate"
    )]
    issuer_secret_name: Option<String>,
    /// Read externally renewed credentials instead of issuing certificates.
    #[arg(long)]
    external_certificate: bool,
    /// Existing gateway client CA Secret; preserve its trust in the combined bundle.
    #[arg(long)]
    client_ca_source_secret: String,
    #[arg(long, default_value = "ca.crt")]
    client_ca_source_key: String,
    #[arg(
        long,
        required_unless_present = "all_workspaces",
        conflicts_with = "all_workspaces"
    )]
    workspace: Vec<String>,
    #[arg(long)]
    all_workspaces: bool,
    #[arg(long, default_value_t = 604_800)]
    certificate_duration_secs: u64,
    #[arg(long, default_value_t = 172_800)]
    renew_before_secs: u64,
}

impl Args {
    fn validate(&self) -> Result<()> {
        if !(3_600..=2_592_000).contains(&self.certificate_duration_secs)
            || self.renew_before_secs < 300
            || self.renew_before_secs >= self.certificate_duration_secs
        {
            return Err(miette!(
                "certificate duration must be 1h–30d and renewal must be at least 5m before expiry"
            ));
        }
        if self.all_workspaces != self.workspace.is_empty() || self.workspace.len() > 64 {
            return Err(miette!("select all workspaces or 1–64 distinct workspaces"));
        }
        let mut workspaces = BTreeSet::new();
        for workspace in &self.workspace {
            crate::grpc::workspace::validate_workspace_name(workspace)
                .map_err(|_| miette!("invalid workspace name"))?;
            if !workspaces.insert(workspace) {
                return Err(miette!("duplicate workspace"));
            }
        }
        let mut names = BTreeSet::new();
        for name in [
            Some(&self.credential_secret_name),
            Some(&self.grants_secret_name),
            self.issuer_secret_name.as_ref(),
            Some(&self.client_ca_source_secret),
        ]
        .into_iter()
        .flatten()
        {
            if name.is_empty() || !names.insert(name) {
                return Err(miette!(
                    "issuer, credential, grants, and source Secrets must have distinct nonempty names"
                ));
            }
        }
        Ok(())
    }
}

fn data<'a>(secret: &'a Secret, key: &str) -> Result<&'a [u8]> {
    let bytes = secret
        .data
        .as_ref()
        .and_then(|data| data.get(key))
        .ok_or_else(|| miette!("required Secret field {key} is missing"))?;
    if bytes.0.is_empty() || bytes.0.len() > MAX_PEM_BYTES {
        return Err(miette!("Secret field {key} is empty or exceeds 64 KiB"));
    }
    Ok(&bytes.0)
}

struct Certificate {
    der: CertificateDer<'static>,
    expires: i64,
    is_ca: bool,
}

fn certificate(bytes: &[u8], reader: bool) -> Result<Certificate> {
    let der = CertificateDer::pem_slice_iter(bytes)
        .next()
        .transpose()
        .into_diagnostic()
        .wrap_err("invalid certificate PEM")?
        .ok_or_else(|| miette!("certificate PEM is empty"))?;
    let (_, parsed) = X509Certificate::from_der(&der)
        .into_diagnostic()
        .wrap_err("invalid certificate DER")?;
    if parsed.validity().not_before.timestamp() > now_secs()? {
        return Err(miette!("certificate is not valid yet"));
    }
    let is_ca = parsed
        .basic_constraints()
        .into_diagnostic()?
        .is_some_and(|c| c.value.ca);
    if reader {
        let units: Vec<_> = parsed
            .subject()
            .iter_organizational_unit()
            .map(x509_parser::prelude::AttributeTypeAndValue::as_str)
            .collect::<std::result::Result<_, _>>()
            .into_diagnostic()?;
        if is_ca
            || units != ["discovery"]
            || !parsed
                .extended_key_usage()
                .into_diagnostic()?
                .is_some_and(|u| u.value.client_auth)
        {
            return Err(miette!(
                "reader must be a client-authentication leaf with only OU=discovery"
            ));
        }
    }
    let expires = parsed.validity().not_after.timestamp();
    Ok(Certificate {
        der,
        expires,
        is_ca,
    })
}

fn now_secs() -> Result<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .into_diagnostic()?
            .as_secs(),
    )
    .into_diagnostic()
}

fn matches_key(cert: &Certificate, key: &[u8]) -> Result<()> {
    let key = PrivateKeyDer::from_pem_slice(key)
        .into_diagnostic()
        .wrap_err("invalid private key PEM")?;
    let signer = openshell_crypto::tls::any_supported_signing_key(&key)
        .into_diagnostic()
        .wrap_err("unsupported private key")?;
    rustls::sign::CertifiedKey::new(vec![cert.der.clone()], signer)
        .keys_match()
        .into_diagnostic()
        .wrap_err("certificate and key do not match")
}

fn public_bundle(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut bundle = Vec::new();
    for cert in CertificateDer::pem_slice_iter(bytes) {
        let cert = cert.into_diagnostic().wrap_err("invalid CA bundle")?;
        bundle.extend_from_slice(
            pem::encode(&pem::Pem::new("CERTIFICATE", cert.as_ref())).as_bytes(),
        );
    }
    if bundle.is_empty() {
        return Err(miette!("CA bundle is empty"));
    }
    Ok(bundle)
}

fn owned(secret: &Secret, owner: &str) -> bool {
    secret
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(OWNER))
        .is_some_and(|value| value == owner)
}

fn secret(name: &str, owner: &str, fields: BTreeMap<String, ByteString>, tls: bool) -> Secret {
    Secret {
        metadata: ObjectMeta {
            name: Some(name.into()),
            annotations: Some(BTreeMap::from([(OWNER.into(), owner.into())])),
            ..Default::default()
        },
        type_: Some(if tls { "kubernetes.io/tls" } else { "Opaque" }.into()),
        data: Some(fields),
        ..Default::default()
    }
}

async fn write(
    api: &Api<Secret>,
    previous: Option<&Secret>,
    mut next: Secret,
    owner: &str,
) -> Result<()> {
    let name = next
        .metadata
        .name
        .clone()
        .ok_or_else(|| miette!("Secret name missing"))?;
    if let Some(previous) = previous {
        if !owned(previous, owner) {
            return Err(miette!("refusing to overwrite unmanaged Secret {name}"));
        }
        if previous.data == next.data {
            return Ok(());
        }
        // Resource-version preconditions prevent a concurrent bootstrap/renewal
        // from overwriting credentials published by another successful writer.
        next.metadata = previous.metadata.clone();
        api.replace(&name, &PostParams::default(), &next)
            .await
            .into_diagnostic()
            .wrap_err("discovery Secret changed concurrently or could not be updated")?;
    } else {
        api.create(&PostParams::default(), &next)
            .await
            .into_diagnostic()
            .wrap_err("discovery Secret already exists or could not be created")?;
    }
    Ok(())
}

fn new_ca(name: &str, owner: &str, previous: Option<&Secret>) -> Result<Secret> {
    let mut params = CertificateParams::new(Vec::<String>::new()).into_diagnostic()?;
    params
        .distinguished_name
        .push(DnType::CommonName, "openshell-discovery-ca");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = (SystemTime::now() - Duration::from_mins(1)).into();
    params.not_after = (SystemTime::now() + Duration::from_hours(87_600)).into();
    let key = openshell_crypto::pki::generate_keypair().into_diagnostic()?;
    let cert = openshell_crypto::pki::self_signed(params, &key).into_diagnostic()?;
    let mut fields = BTreeMap::from([
        ("tls.crt".into(), ByteString(cert.pem().into_bytes())),
        (
            "tls.key".into(),
            ByteString(key.serialize_pem().into_diagnostic()?.into_bytes()),
        ),
    ]);
    if let Some(previous) = previous {
        fields.insert(
            "previous.crt".into(),
            ByteString(data(previous, "tls.crt")?.to_vec()),
        );
    }
    Ok(secret(name, owner, fields, true))
}

fn issue(args: &Args, ca: &Secret) -> Result<Secret> {
    let root = certificate(data(ca, "tls.crt")?, false)?;
    if !root.is_ca
        || root.expires
            <= now_secs()? + i64::try_from(args.certificate_duration_secs).into_diagnostic()?
    {
        return Err(miette!(
            "discovery issuer cannot cover the requested certificate lifetime"
        ));
    }
    matches_key(&root, data(ca, "tls.key")?)?;
    let key_pem = std::str::from_utf8(data(ca, "tls.key")?).into_diagnostic()?;
    let issuer = issuer_from_der(&root.der, KeyPair::from_pem(key_pem).into_diagnostic()?)
        .into_diagnostic()?;
    let key = openshell_crypto::pki::generate_keypair().into_diagnostic()?;
    let mut params = CertificateParams::new(Vec::<String>::new()).into_diagnostic()?;
    params
        .distinguished_name
        .push(DnType::CommonName, "openshell-discovery-proxy");
    params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, "discovery");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.not_before = (SystemTime::now() - Duration::from_mins(1)).into();
    params.not_after =
        (SystemTime::now() + Duration::from_secs(args.certificate_duration_secs)).into();
    let cert = signed_by_issuer(params, &key, &issuer).into_diagnostic()?;
    let mut roots = public_bundle(data(ca, "tls.crt")?)?;
    if ca
        .data
        .as_ref()
        .is_some_and(|d| d.contains_key("previous.crt"))
    {
        let previous = data(ca, "previous.crt")?;
        if certificate(previous, false)?.expires > now_secs()? {
            roots.extend(public_bundle(previous)?);
        }
    }
    Ok(secret(
        &args.credential_secret_name,
        &args.grants_secret_name,
        BTreeMap::from([
            ("tls.crt".into(), ByteString(cert.pem().into_bytes())),
            (
                "tls.key".into(),
                ByteString(key.serialize_pem().into_diagnostic()?.into_bytes()),
            ),
            ("ca.crt".into(), ByteString(roots)),
        ]),
        true,
    ))
}

fn grants(
    args: &Args,
    credential: &Secret,
    previous: Option<&Secret>,
    active: Option<&Secret>,
    client_ca: &[u8],
) -> Result<Secret> {
    let current = data(credential, "tls.crt")?;
    let cert = certificate(current, true)?;
    if cert.expires <= now_secs()? {
        return Err(miette!("discovery certificate expired"));
    }
    matches_key(&cert, data(credential, "tls.key")?)?;
    let mut retained = None;
    if let Some(active) = active {
        let bytes = data(active, "tls.crt")?;
        let old = certificate(bytes, true)?;
        if old.der != cert.der && old.expires > now_secs()? {
            retained = Some(bytes.to_vec());
        }
    }
    if let Some(previous) = previous {
        if !owned(previous, &args.grants_secret_name) {
            return Err(miette!("refusing to adopt unmanaged grants Secret"));
        }
        for field in ["active.crt", "current.crt", "previous.crt"] {
            if retained.is_some() {
                break;
            }
            if let Some(bytes) = previous.data.as_ref().and_then(|d| d.get(field)) {
                let old = certificate(&bytes.0, true)?;
                if old.der != cert.der && old.expires > now_secs()? {
                    retained = Some(bytes.0.clone());
                    break;
                }
            }
        }
    }
    let mut readers = Vec::new();
    for bytes in std::iter::once(current).chain(retained.as_deref()) {
        let info = certificate(bytes, true)?;
        let fingerprint = hex::encode(openshell_crypto::sha256(&info.der).into_diagnostic()?);
        readers.push(serde_json::json!({
            "certificate_sha256": fingerprint,
            "workspaces": args.workspace,
            "all_workspaces": args.all_workspaces,
        }));
    }
    let mut roots = public_bundle(client_ca)?;
    roots.extend(public_bundle(data(credential, "ca.crt")?)?);
    let mut fields = BTreeMap::from([
        (
            "grants.json".into(),
            ByteString(
                serde_json::to_vec(&serde_json::json!({"readers": readers})).into_diagnostic()?,
            ),
        ),
        ("ca.crt".into(), ByteString(roots)),
        ("current.crt".into(), ByteString(current.to_vec())),
        // Record the observed private Secret separately from a candidate. A
        // concurrent writer may publish a candidate that never wins the
        // private Secret CAS; recovery must retain the real active identity.
        (
            "active.crt".into(),
            ByteString(
                active
                    .map(|s| data(s, "tls.crt"))
                    .transpose()?
                    .unwrap_or(current)
                    .to_vec(),
            ),
        ),
    ]);
    if let Some(retained) = retained {
        fields.insert("previous.crt".into(), ByteString(retained));
    }
    Ok(secret(
        &args.grants_secret_name,
        &args.grants_secret_name,
        fields,
        false,
    ))
}

pub async fn run(args: Args) -> Result<()> {
    args.validate()?;
    let client = Client::try_default().await.into_diagnostic()?;
    reconcile(&Api::namespaced(client, &args.namespace), &args).await
}

async fn reconcile(api: &Api<Secret>, args: &Args) -> Result<()> {
    let original = api
        .get(&args.client_ca_source_secret)
        .await
        .into_diagnostic()
        .wrap_err("gateway client CA Secret unavailable")?;
    let existing = api
        .get_opt(&args.credential_secret_name)
        .await
        .into_diagnostic()?;
    let previous_grants = api
        .get_opt(&args.grants_secret_name)
        .await
        .into_diagnostic()?;
    if args.issuer_secret_name.is_some()
        && existing
            .as_ref()
            .is_some_and(|s| !owned(s, &args.grants_secret_name))
    {
        return Err(miette!("refusing to overwrite unmanaged credential Secret"));
    }
    let mut replacement = None;
    if let Some(name) = &args.issuer_secret_name {
        let previous_ca = api.get_opt(name).await.into_diagnostic()?;
        if previous_ca
            .as_ref()
            .is_some_and(|ca| !owned(ca, &args.grants_secret_name))
        {
            return Err(miette!("refusing to use an unmanaged issuer Secret"));
        }
        let rotate_ca = match &previous_ca {
            None => true,
            Some(ca) => {
                certificate(data(ca, "tls.crt")?, false)?.expires
                    <= now_secs()?
                        + i64::try_from(2 * args.certificate_duration_secs).into_diagnostic()?
            }
        };
        let ca = if rotate_ca {
            let next = new_ca(name, &args.grants_secret_name, previous_ca.as_ref())?;
            write(
                api,
                previous_ca.as_ref(),
                next.clone(),
                &args.grants_secret_name,
            )
            .await?;
            next
        } else {
            previous_ca.ok_or_else(|| miette!("issuer disappeared"))?
        };
        let root = certificate(data(&ca, "tls.crt")?, false)?;
        if !root.is_ca {
            return Err(miette!("discovery issuer must be a CA"));
        }
        matches_key(&root, data(&ca, "tls.key")?)?;
        let renew = match &existing {
            None => true,
            Some(current) => {
                rotate_ca
                    || certificate(data(current, "tls.crt")?, true)?.expires
                        <= now_secs()? + i64::try_from(args.renew_before_secs).into_diagnostic()?
            }
        };
        if renew {
            replacement = Some(issue(args, &ca)?);
        }
    }
    let credential = replacement
        .as_ref()
        .or(existing.as_ref())
        .ok_or_else(|| miette!("external discovery certificate Secret is not available yet"))?;
    let next_grants = grants(
        args,
        credential,
        previous_grants.as_ref(),
        existing.as_ref(),
        data(&original, &args.client_ca_source_key)?,
    )?;
    // Publish authorization before the new private credential. Consumers warm
    // the replacement watch to accommodate independent Secret projection timing.
    write(
        api,
        previous_grants.as_ref(),
        next_grants,
        &args.grants_secret_name,
    )
    .await?;
    if let Some(next) = replacement {
        write(api, existing.as_ref(), next, &args.grants_secret_name).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> Args {
        Args {
            namespace: "test".into(),
            credential_secret_name: "proxy-client".into(),
            grants_secret_name: "proxy-grants".into(),
            issuer_secret_name: Some("proxy-ca".into()),
            external_certificate: false,
            client_ca_source_secret: "gateway-ca".into(),
            client_ca_source_key: "ca.crt".into(),
            workspace: vec!["team-a".into()],
            all_workspaces: false,
            certificate_duration_secs: 604_800,
            renew_before_secs: 172_800,
        }
    }

    fn fingerprint(secret: &Secret) -> String {
        let cert = certificate(data(secret, "tls.crt").unwrap(), true).unwrap();
        hex::encode(openshell_crypto::sha256(&cert.der).unwrap())
    }

    #[test]
    fn persisted_issuer_signs_rotated_client_keys_and_public_grants_contain_no_keys() {
        let args = args();
        args.validate().unwrap();
        let ca = new_ca("proxy-ca", &args.grants_secret_name, None).unwrap();
        let first = issue(&args, &ca).unwrap();
        let second = issue(&args, &ca).unwrap();
        assert_ne!(
            data(&first, "tls.key").unwrap(),
            data(&second, "tls.key").unwrap()
        );

        let root = certificate(data(&ca, "tls.crt").unwrap(), false).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.der).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            openshell_crypto::tls::configuration_provider(),
        )
        .build()
        .unwrap();
        for leaf in [&first, &second] {
            let cert = certificate(data(leaf, "tls.crt").unwrap(), true).unwrap();
            verifier
                .verify_client_cert(&cert.der, &[], rustls::pki_types::UnixTime::now())
                .unwrap();
        }

        let public = grants(
            &args,
            &second,
            None,
            Some(&first),
            data(&ca, "tls.crt").unwrap(),
        )
        .unwrap();
        assert_eq!(public.data.as_ref().unwrap().len(), 5);
        for value in public.data.as_ref().unwrap().values() {
            assert!(!String::from_utf8_lossy(&value.0).contains("PRIVATE KEY"));
        }
        let document: serde_json::Value =
            serde_json::from_slice(data(&public, "grants.json").unwrap()).unwrap();
        let readers = document["readers"].as_array().unwrap();
        assert_eq!(readers.len(), 2);
        assert_eq!(readers[0]["certificate_sha256"], fingerprint(&second));
        assert_eq!(readers[1]["certificate_sha256"], fingerprint(&first));
        assert_eq!(readers[0]["workspaces"], serde_json::json!(["team-a"]));
    }

    #[test]
    fn interrupted_publication_preserves_the_actual_active_identity_on_retry() {
        let args = args();
        let ca = new_ca("proxy-ca", &args.grants_secret_name, None).unwrap();
        let active = issue(&args, &ca).unwrap();
        let unpublished = issue(&args, &ca).unwrap();
        let initial = grants(&args, &active, None, None, data(&ca, "tls.crt").unwrap()).unwrap();
        let pending = grants(
            &args,
            &unpublished,
            Some(&initial),
            Some(&active),
            data(&ca, "tls.crt").unwrap(),
        )
        .unwrap();
        // Authorization was published, but the private Secret update failed.
        let retried = issue(&args, &ca).unwrap();
        let recovered = grants(
            &args,
            &retried,
            Some(&pending),
            Some(&active),
            data(&ca, "tls.crt").unwrap(),
        )
        .unwrap();
        let document: serde_json::Value =
            serde_json::from_slice(data(&recovered, "grants.json").unwrap()).unwrap();
        assert_eq!(document["readers"].as_array().unwrap().len(), 2);
        assert_eq!(
            document["readers"][1]["certificate_sha256"],
            fingerprint(&active)
        );
        assert_ne!(
            document["readers"][1]["certificate_sha256"],
            fingerprint(&unpublished)
        );

        // Another candidate can win public publication while the first writer
        // wins the private Secret CAS. Recover without dropping the old client.
        let competing = grants(
            &args,
            &retried,
            Some(&pending),
            Some(&active),
            data(&ca, "tls.crt").unwrap(),
        )
        .unwrap();
        let actual = grants(
            &args,
            &unpublished,
            Some(&competing),
            Some(&unpublished),
            data(&ca, "tls.crt").unwrap(),
        )
        .unwrap();
        let document: serde_json::Value =
            serde_json::from_slice(data(&actual, "grants.json").unwrap()).unwrap();
        assert_eq!(
            document["readers"][0]["certificate_sha256"],
            fingerprint(&unpublished)
        );
        assert_eq!(
            document["readers"][1]["certificate_sha256"],
            fingerprint(&active)
        );
    }

    #[test]
    fn expired_and_mismatched_credentials_cannot_be_published() {
        let mut args = args();
        let ca = new_ca("proxy-ca", &args.grants_secret_name, None).unwrap();
        args.certificate_duration_secs = 0;
        let expired = issue(&args, &ca).unwrap();
        assert!(grants(&args, &expired, None, None, data(&ca, "tls.crt").unwrap()).is_err());
        args.certificate_duration_secs = 604_800;
        let mut valid = issue(&args, &ca).unwrap();
        let public = grants(
            &args,
            &valid,
            None,
            Some(&expired),
            data(&ca, "tls.crt").unwrap(),
        )
        .unwrap();
        let document: serde_json::Value =
            serde_json::from_slice(data(&public, "grants.json").unwrap()).unwrap();
        assert_eq!(document["readers"].as_array().unwrap().len(), 1);
        let unrelated = issue(&args, &ca).unwrap();
        valid.data.as_mut().unwrap().insert(
            "tls.key".into(),
            ByteString(data(&unrelated, "tls.key").unwrap().to_vec()),
        );
        assert!(grants(&args, &valid, None, None, data(&ca, "tls.crt").unwrap()).is_err());
    }

    #[test]
    fn maintenance_cli_accepts_both_issuers_without_gateway_arguments() {
        let common = [
            "openshell-gateway",
            "reconcile-discovery-credentials",
            "--namespace",
            "openshell",
            "--credential-secret-name",
            "proxy-client",
            "--grants-secret-name",
            "proxy-grants",
            "--client-ca-source-secret",
            "gateway-tls",
            "--workspace",
            "default",
        ];
        let mut builtin = common.to_vec();
        builtin.extend(["--issuer-secret-name", "proxy-ca"]);
        assert!(crate::cli::command().try_get_matches_from(builtin).is_ok());
        let mut external = common.to_vec();
        external.push("--external-certificate");
        assert!(crate::cli::command().try_get_matches_from(external).is_ok());
        assert!(crate::cli::command().try_get_matches_from(common).is_err());
    }

    #[tokio::test]
    async fn generated_grants_preserve_workspace_authorization_expiry_and_revocation() {
        let args = args();
        let ca = new_ca("proxy-ca", &args.grants_secret_name, None).unwrap();
        let first = issue(&args, &ca).unwrap();
        let second = issue(&args, &ca).unwrap();
        let public = grants(
            &args,
            &second,
            None,
            Some(&first),
            data(&ca, "tls.crt").unwrap(),
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        std::fs::write(&path, data(&public, "grants.json").unwrap()).unwrap();
        crate::auth::discovery::validate_configured(Some(&path))
            .await
            .unwrap();
        for leaf in [&first, &second] {
            let mut principal = crate::auth::principal::DiscoveryPrincipal {
                certificate_sha256: fingerprint(leaf),
                expires_at_ms: i64::MAX,
            };
            let grant = crate::auth::discovery::grant(Some(&path), &principal)
                .await
                .unwrap();
            assert_eq!(grant.workspaces, ["team-a"]);
            assert!(!grant.all_workspaces);
            principal.expires_at_ms = 0;
            assert_eq!(
                crate::auth::discovery::grant(Some(&path), &principal)
                    .await
                    .err()
                    .unwrap()
                    .code(),
                tonic::Code::Unauthenticated
            );
        }
        std::fs::write(&path, b"{\"readers\":[]}").unwrap();
        let principal = crate::auth::principal::DiscoveryPrincipal {
            certificate_sha256: fingerprint(&second),
            expires_at_ms: i64::MAX,
        };
        assert_eq!(
            crate::auth::discovery::grant(Some(&path), &principal)
                .await
                .err()
                .unwrap()
                .code(),
            tonic::Code::PermissionDenied
        );
    }
}
