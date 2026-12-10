// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! JWT adapter preserving jsonwebtoken's algorithm binding and claims validation.
//! Existing process defaults are retained for compatibility with embedded users.

/// Sign claims without changing the caller's algorithm, headers, or key format.
pub fn encode<T: serde::Serialize>(
    header: &jsonwebtoken::Header,
    claims: &T,
    key: &jsonwebtoken::EncodingKey,
) -> jsonwebtoken::errors::Result<String> {
    crate::install_jwt_provider();
    jsonwebtoken::encode(header, claims, key)
}

/// Verify a token and all caller-specified claims constraints.
pub fn decode<T: serde::de::DeserializeOwned>(
    token: impl AsRef<[u8]>,
    key: &jsonwebtoken::DecodingKey,
    validation: &jsonwebtoken::Validation,
) -> jsonwebtoken::errors::Result<jsonwebtoken::TokenData<T>> {
    crate::install_jwt_provider();
    jsonwebtoken::decode(token, key, validation)
}

/// Validate a JWT-SVID against a bundle source with the selected backend's
/// signature verification.
///
/// A backend that implements JWT-SVID verification itself runs the signature
/// operation through its module, per the spiffe verifier contract. Other
/// backends keep spiffe's compiled-in path with the process jsonwebtoken
/// provider installed by [`crate::install_jwt_provider`]. Claims validation
/// and trust-domain checks stay in spiffe either way.
pub fn validate_svid<B, T>(
    token: &str,
    bundle_source: &B,
    expected_audience: &[T],
) -> Result<spiffe::JwtSvid, spiffe::JwtSvidError>
where
    B: spiffe::BundleSource<Item = spiffe::JwtBundle>,
    B::Error: std::error::Error + Send + Sync + 'static,
    T: AsRef<str> + std::fmt::Debug,
{
    match crate::default_context().backend().jwt_svid_verifier() {
        Some(verifier) => spiffe::JwtSvid::parse_and_validate_with_verifier(
            token,
            bundle_source,
            expected_audience,
            verifier,
        ),
        None => {
            crate::install_jwt_provider();
            spiffe::JwtSvid::parse_and_validate(token, bundle_source, expected_audience)
        }
    }
}
