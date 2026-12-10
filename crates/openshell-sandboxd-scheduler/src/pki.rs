// SPDX-License-Identifier: Apache-2.0

//! Per-generation proxy interception CA generated through `openshell-crypto`.

use rcgen::{CertificateParams, DnType, IsCa, KeyUsagePurpose};

/// Generate `(certificate PEM, private key PEM)` for one sandbox generation.
pub fn generate_proxy_ca() -> Result<(String, String), String> {
    let key = openshell_crypto::pki::generate_keypair()
        .map_err(|error| format!("generate proxy CA key: {error}"))?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "OpenShell Sandbox CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "OpenShell");
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = openshell_crypto::pki::self_signed(params, &key)
        .map_err(|error| format!("generate proxy CA certificate: {error}"))?;
    Ok((
        certificate.pem(),
        key.serialize_pem()
            .map_err(|error| format!("export proxy CA key: {error}"))?,
    ))
}
