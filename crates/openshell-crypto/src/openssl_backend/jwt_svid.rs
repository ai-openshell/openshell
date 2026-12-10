// SPDX-License-Identifier: Apache-2.0

//! JWT-SVID signature verification through the system OpenSSL.
//!
//! spiffe's `jwt-verify` path delegates the signature operation to a
//! caller-supplied verifier; this module provides one built on the OpenSSL
//! loaded by the embedding process, so selecting the OpenSSL backend routes
//! JWT-SVID validation through the same FIPS-capable module as every other
//! operation. Claims and header validation stay in spiffe.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcKey, EcPoint},
    ecdsa::EcdsaSig,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Public},
    rsa::{Padding, Rsa},
    sign::{RsaPssSaltlen, Verifier as Evp},
};
use serde::Deserialize;
use spiffe::{
    bundle::jwt::JwtAuthority,
    svid::jwt::{JwtAlg, JwtSignatureError, JwtSignatureVerifier},
};

#[derive(Debug, thiserror::Error)]
enum KeyRejected {
    #[error("the authority key encoding is malformed")]
    Encoding,
    #[error("the authority key does not match the token's algorithm")]
    Mismatch,
}

#[derive(Debug, thiserror::Error)]
#[error("the signature does not verify with the authority key")]
struct VerificationFailed;

#[derive(Debug, thiserror::Error)]
#[error("the algorithm has no implementation in this verifier")]
struct UnsupportedAlgorithm;

/// JWT-SVID signature verifier running the operation through the system OpenSSL.
///
/// The shared authority policy has already checked the token header and the
/// JWK shape by the time spiffe calls [`verify_signature`](JwtSignatureVerifier::verify_signature);
/// this verifier additionally parses the key itself, so it cannot be aimed at
/// a key the compiled-in verification paths would refuse.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct OpenSslVerifier;

impl JwtSignatureVerifier for OpenSslVerifier {
    fn verify_signature(
        &self,
        algorithm: JwtAlg,
        authority: &JwtAuthority,
        signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), JwtSignatureError> {
        let jwk: Jwk<'_> = serde_json::from_slice(authority.jwk_json())
            .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
        match algorithm {
            JwtAlg::ES256 | JwtAlg::ES384 => verify_ecdsa(algorithm, &jwk, signed_bytes, signature),
            JwtAlg::RS256
            | JwtAlg::RS384
            | JwtAlg::RS512
            | JwtAlg::PS256
            | JwtAlg::PS384
            | JwtAlg::PS512 => verify_rsa(algorithm, &jwk, signed_bytes, signature),
            // P-521 keys are rejected by the shared authority policy before a
            // verifier runs; reject the algorithm here as well so this
            // verifier stays fail-closed against future JwtAlg additions.
            _ => Err(JwtSignatureError::unsupported_algorithm(
                UnsupportedAlgorithm,
            )),
        }
    }
}

/// The JWK members this verifier reads; unknown members are ignored, as RFC 7517 allows.
#[derive(Deserialize)]
struct Jwk<'a> {
    kty: &'a str,
    crv: Option<&'a str>,
    x: Option<&'a str>,
    y: Option<&'a str>,
    n: Option<&'a str>,
    e: Option<&'a str>,
}

fn verify_ecdsa(
    algorithm: JwtAlg,
    jwk: &Jwk<'_>,
    signed_bytes: &[u8],
    signature: &[u8],
) -> Result<(), JwtSignatureError> {
    if jwk.kty != "EC" {
        return Err(JwtSignatureError::invalid_key(KeyRejected::Mismatch));
    }
    let (curve, width, digest) = match (algorithm, jwk.crv) {
        (JwtAlg::ES256, Some("P-256")) => (Nid::X9_62_PRIME256V1, 32, MessageDigest::sha256()),
        (JwtAlg::ES384, Some("P-384")) => (Nid::SECP384R1, 48, MessageDigest::sha384()),
        // The shared policy already rejects a curve the algorithm does not
        // name; keep the check so the verifier alone cannot be mismatched.
        _ => return Err(JwtSignatureError::invalid_key(KeyRejected::Mismatch)),
    };
    // RFC 7518 6.2.1 fixes the coordinate width, leading zeros included.
    let x = coordinate(jwk.x, width)?;
    let y = coordinate(jwk.y, width)?;
    let mut sec1 = Vec::with_capacity(1 + 2 * width);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    let group = EcGroup::from_curve_name(curve)
        .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    let mut context =
        BigNumContext::new().map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    // Decoding validates that the point lies on the named curve.
    let point = EcPoint::from_bytes(&group, &sec1, &mut context)
        .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    let ec = EcKey::from_public_key(&group, &point)
        .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    ec.check_key()
        .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    let key =
        PKey::from_ec_key(ec).map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    // JOSE carries r and s zero-padded to the coordinate width; EVP wants an
    // ASN.1 sequence instead.
    if signature.len() != 2 * width {
        return Err(JwtSignatureError::invalid_signature(VerificationFailed));
    }
    let r = BigNum::from_slice(&signature[..width])
        .map_err(|_| JwtSignatureError::invalid_signature(VerificationFailed))?;
    let s = BigNum::from_slice(&signature[width..])
        .map_err(|_| JwtSignatureError::invalid_signature(VerificationFailed))?;
    let signature = EcdsaSig::from_private_components(r, s)
        .and_then(|signature| signature.to_der())
        .map_err(|_| JwtSignatureError::invalid_signature(VerificationFailed))?;
    evp_verify(digest, &key, None, &signature, signed_bytes)
}

fn verify_rsa(
    algorithm: JwtAlg,
    jwk: &Jwk<'_>,
    signed_bytes: &[u8],
    signature: &[u8],
) -> Result<(), JwtSignatureError> {
    if jwk.kty != "RSA" {
        return Err(JwtSignatureError::invalid_key(KeyRejected::Mismatch));
    }
    // RS* is RSASSA-PKCS1-v1_5 and PS* is RSASSA-PSS over the hash named by
    // the algorithm (RFC 7518 3.3, 3.5).
    let (digest, padding) = match algorithm {
        JwtAlg::RS256 => (MessageDigest::sha256(), Padding::PKCS1),
        JwtAlg::RS384 => (MessageDigest::sha384(), Padding::PKCS1),
        JwtAlg::RS512 => (MessageDigest::sha512(), Padding::PKCS1),
        JwtAlg::PS256 => (MessageDigest::sha256(), Padding::PKCS1_PSS),
        JwtAlg::PS384 => (MessageDigest::sha384(), Padding::PKCS1_PSS),
        _ => (MessageDigest::sha512(), Padding::PKCS1_PSS),
    };
    let modulus = integer(jwk.n)?;
    let exponent = integer(jwk.e)?;
    let rsa = Rsa::from_public_components(modulus, exponent)
        .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    let key =
        PKey::from_rsa(rsa).map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    // Same component bounds as the jsonwebtoken adapter and the compiled-in
    // paths, so both verifications accept exactly the same keys.
    if super::jwt::check_rsa_key(&key).is_err() {
        return Err(JwtSignatureError::invalid_key(KeyRejected::Mismatch));
    }
    evp_verify(digest, &key, Some(padding), signature, signed_bytes)
}

fn coordinate(field: Option<&str>, width: usize) -> Result<Vec<u8>, JwtSignatureError> {
    let raw = field.ok_or_else(|| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    let decoded = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    if decoded.len() != width {
        return Err(JwtSignatureError::invalid_key(KeyRejected::Mismatch));
    }
    Ok(decoded)
}

fn integer(field: Option<&str>) -> Result<BigNum, JwtSignatureError> {
    let raw = field.ok_or_else(|| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    let decoded = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    BigNum::from_slice(&decoded).map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))
}

fn evp_verify(
    digest: MessageDigest,
    key: &PKey<Public>,
    padding: Option<Padding>,
    signature: &[u8],
    signed_bytes: &[u8],
) -> Result<(), JwtSignatureError> {
    let mut verifier =
        Evp::new(digest, key).map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
    if let Some(padding) = padding {
        verifier
            .set_rsa_padding(padding)
            .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
        if padding == Padding::PKCS1_PSS {
            verifier
                .set_rsa_mgf1_md(digest)
                .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
            // JOSE requires the salt length to equal the digest length (RFC 7518 3.5).
            verifier
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .map_err(|_| JwtSignatureError::invalid_key(KeyRejected::Encoding))?;
        }
    }
    match verifier.verify_oneshot(signature, signed_bytes) {
        Ok(true) => Ok(()),
        Ok(false) => Err(JwtSignatureError::invalid_signature(VerificationFailed)),
        // Operational failures classify as a failed verification: the
        // contract never reports a success the library did not attest.
        Err(source) => Err(JwtSignatureError::invalid_signature(source)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{ec::EcKey, pkey::Private, rsa::Rsa, sign::Signer as EvpSigner};
    use spiffe::{JwtBundle, JwtBundleSet, JwtSvid, TrustDomain, svid::jwt::JwtSignatureErrorKind};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn b64(data: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    fn claims() -> serde_json::Value {
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        serde_json::json!({"sub": "spiffe://example.org/supervisor", "aud": ["openshell"], "exp": exp})
    }

    fn header(alg: &str) -> serde_json::Value {
        serde_json::json!({"alg": alg, "kid": "verifier-test"})
    }

    fn signed_bytes(header: &serde_json::Value, claims: &serde_json::Value) -> Vec<u8> {
        format!(
            "{}.{}",
            b64(&serde_json::to_vec(header).unwrap()),
            b64(&serde_json::to_vec(claims).unwrap())
        )
        .into_bytes()
    }

    fn bundle_for(jwk: &serde_json::Value) -> JwtBundleSet {
        let jwks = serde_json::json!({"keys": [jwk]});
        let bundle = JwtBundle::from_jwt_authorities(
            TrustDomain::new("example.org").unwrap(),
            &serde_json::to_vec(&jwks).unwrap(),
        )
        .unwrap();
        let mut set = JwtBundleSet::new();
        set.add_bundle(bundle);
        set
    }

    fn authority(jwk: &serde_json::Value) -> JwtAuthority {
        JwtAuthority::from_jwk_json(&serde_json::to_vec(jwk).unwrap()).unwrap()
    }

    fn token(header: &serde_json::Value, claims: &serde_json::Value, signature: &[u8]) -> String {
        format!(
            "{}.{}",
            String::from_utf8(signed_bytes(header, claims)).unwrap(),
            b64(signature)
        )
    }

    fn ec_key_jwk(curve: Nid, crv: &str, width: usize) -> (EcKey<Private>, serde_json::Value) {
        let group = EcGroup::from_curve_name(curve).unwrap();
        let key = EcKey::generate(&group).unwrap();
        let mut x = BigNum::new().unwrap();
        let mut y = BigNum::new().unwrap();
        let mut context = BigNumContext::new().unwrap();
        key.public_key()
            .affine_coordinates_gfp(&group, &mut x, &mut y, &mut context)
            .unwrap();
        let jwk = serde_json::json!({
            "kty": "EC",
            "kid": "verifier-test",
            "crv": crv,
            "x": b64(&x.to_vec_padded(width as i32).unwrap()),
            "y": b64(&y.to_vec_padded(width as i32).unwrap()),
        });
        (key, jwk)
    }

    fn raw_ecdsa_signature(
        key: &EcKey<Private>,
        digest: MessageDigest,
        width: usize,
        signed_bytes: &[u8],
    ) -> Vec<u8> {
        let pkey = PKey::from_ec_key(key.clone()).unwrap();
        let mut signer = EvpSigner::new(digest, &pkey).unwrap();
        let der = signer.sign_oneshot_to_vec(signed_bytes).unwrap();
        let signature = EcdsaSig::from_der(&der).unwrap();
        let mut raw = signature.r().to_vec_padded(width as i32).unwrap();
        raw.extend(signature.s().to_vec_padded(width as i32).unwrap());
        raw
    }

    fn rsa_key_jwk(bits: u32) -> (Rsa<Private>, serde_json::Value) {
        let key = Rsa::generate(bits).unwrap();
        // to_vec is minimal big-endian, which is the canonical JWK form.
        let jwk = serde_json::json!({
            "kty": "RSA",
            "kid": "verifier-test",
            "n": b64(&key.n().to_vec()),
            "e": b64(&key.e().to_vec()),
        });
        (key, jwk)
    }

    fn rsa_signature(
        key: &Rsa<Private>,
        digest: MessageDigest,
        padding: Padding,
        signed_bytes: &[u8],
    ) -> Vec<u8> {
        let pkey = PKey::from_rsa(key.clone()).unwrap();
        let mut signer = EvpSigner::new(digest, &pkey).unwrap();
        signer.set_rsa_padding(padding).unwrap();
        if padding == Padding::PKCS1_PSS {
            signer.set_rsa_mgf1_md(digest).unwrap();
            signer
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .unwrap();
        }
        signer.sign_oneshot_to_vec(signed_bytes).unwrap()
    }

    fn validate(token: &str, bundle: &JwtBundleSet) -> Result<JwtSvid, spiffe::JwtSvidError> {
        JwtSvid::parse_and_validate_with_verifier(token, bundle, &["openshell"], &OpenSslVerifier)
    }

    #[test]
    fn verifies_es256_svids() {
        let (key, jwk) = ec_key_jwk(Nid::X9_62_PRIME256V1, "P-256", 32);
        let bytes = signed_bytes(&header("ES256"), &claims());
        let signature = raw_ecdsa_signature(&key, MessageDigest::sha256(), 32, &bytes);
        let svid = validate(
            &token(&header("ES256"), &claims(), &signature),
            &bundle_for(&jwk),
        )
        .unwrap();
        assert_eq!(
            svid.spiffe_id().to_string(),
            "spiffe://example.org/supervisor"
        );
    }

    #[test]
    fn verifies_es384_svids() {
        let (key, jwk) = ec_key_jwk(Nid::SECP384R1, "P-384", 48);
        let bytes = signed_bytes(&header("ES384"), &claims());
        let signature = raw_ecdsa_signature(&key, MessageDigest::sha384(), 48, &bytes);
        assert!(
            validate(
                &token(&header("ES384"), &claims(), &signature),
                &bundle_for(&jwk)
            )
            .is_ok()
        );
    }

    #[test]
    fn verifies_rs256_svids() {
        let (key, jwk) = rsa_key_jwk(2048);
        let bytes = signed_bytes(&header("RS256"), &claims());
        let signature = rsa_signature(&key, MessageDigest::sha256(), Padding::PKCS1, &bytes);
        assert!(
            validate(
                &token(&header("RS256"), &claims(), &signature),
                &bundle_for(&jwk)
            )
            .is_ok()
        );
    }

    #[test]
    fn verifies_ps256_svids() {
        let (key, jwk) = rsa_key_jwk(2048);
        let bytes = signed_bytes(&header("PS256"), &claims());
        let signature = rsa_signature(&key, MessageDigest::sha256(), Padding::PKCS1_PSS, &bytes);
        assert!(
            validate(
                &token(&header("PS256"), &claims(), &signature),
                &bundle_for(&jwk)
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_svids_signed_by_another_key() {
        let (_, jwk) = ec_key_jwk(Nid::X9_62_PRIME256V1, "P-256", 32);
        let (forge, _) = ec_key_jwk(Nid::X9_62_PRIME256V1, "P-256", 32);
        let bytes = signed_bytes(&header("ES256"), &claims());
        let signature = raw_ecdsa_signature(&forge, MessageDigest::sha256(), 32, &bytes);
        assert!(
            validate(
                &token(&header("ES256"), &claims(), &signature),
                &bundle_for(&jwk)
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_tampered_signatures() {
        let (key, jwk) = ec_key_jwk(Nid::X9_62_PRIME256V1, "P-256", 32);
        let bytes = signed_bytes(&header("ES256"), &claims());
        let mut signature = raw_ecdsa_signature(&key, MessageDigest::sha256(), 32, &bytes);
        signature[0] ^= 0x01;
        assert!(
            validate(
                &token(&header("ES256"), &claims(), &signature),
                &bundle_for(&jwk)
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_a_wrong_audience() {
        let (key, jwk) = ec_key_jwk(Nid::X9_62_PRIME256V1, "P-256", 32);
        let bytes = signed_bytes(&header("ES256"), &claims());
        let signature = raw_ecdsa_signature(&key, MessageDigest::sha256(), 32, &bytes);
        let token = token(&header("ES256"), &claims(), &signature);
        let result = JwtSvid::parse_and_validate_with_verifier(
            &token,
            &bundle_for(&jwk),
            &["another-audience"],
            &OpenSslVerifier,
        );
        // Audience is a claims-policy failure, reported before the verifier runs.
        assert!(result.is_err());
    }

    #[test]
    fn rejects_es512_directly() {
        let (_, jwk) = ec_key_jwk(Nid::X9_62_PRIME256V1, "P-256", 32);
        let error = OpenSslVerifier
            .verify_signature(JwtAlg::ES512, &authority(&jwk), b"signed", &[0; 64])
            .unwrap_err();
        assert_eq!(error.kind(), JwtSignatureErrorKind::UnsupportedAlgorithm);
    }

    #[test]
    fn rejects_malformed_jwk_directly() {
        let jwk = serde_json::json!({"kty": "EC", "kid": "verifier-test", "crv": "P-256", "x": "not base64url!", "y": "AAAA"});
        let error = OpenSslVerifier
            .verify_signature(JwtAlg::ES256, &authority(&jwk), b"signed", &[0; 64])
            .unwrap_err();
        assert_eq!(error.kind(), JwtSignatureErrorKind::InvalidKey);
    }

    #[test]
    fn rejects_key_type_mismatch_directly() {
        let (_, jwk) = rsa_key_jwk(2048);
        let error = OpenSslVerifier
            .verify_signature(JwtAlg::ES256, &authority(&jwk), b"signed", &[0; 64])
            .unwrap_err();
        assert_eq!(error.kind(), JwtSignatureErrorKind::InvalidKey);
    }

    #[test]
    fn rejects_curve_mismatch_directly() {
        let (_, jwk) = ec_key_jwk(Nid::SECP384R1, "P-384", 48);
        let error = OpenSslVerifier
            .verify_signature(JwtAlg::ES256, &authority(&jwk), b"signed", &[0; 64])
            .unwrap_err();
        assert_eq!(error.kind(), JwtSignatureErrorKind::InvalidKey);
    }
}
