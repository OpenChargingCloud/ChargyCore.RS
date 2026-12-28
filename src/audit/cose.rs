/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Signed documents of evidence: `COSE_Sign1` with a protected header that
//! holds exactly the algorithm, the content type and the thumbprint of the key.

use vanaheimr_cose::{header_label, int_label, CoseHeaders, CoseKey, CoseSign1, DigestAlgorithm, Sign1Options, VerifyOptions};

use crate::bytes::to_hex;
use crate::error::{Error, Result};
use metrological_cbor::CborValue;

/// How keys are pinned: the hexadecimal SHA-256 thumbprint of the public key
/// (RFC 9679), never a name the signer states about itself.
pub fn key_id(key: &CoseKey) -> Result<String> {
    Ok(to_hex(&key.public_key()?.thumbprint(DigestAlgorithm::Sha256)?))
}

fn headers(key: &CoseKey, content_type: &str) -> Result<CoseHeaders> {
    let algorithm = key.algorithm.ok_or_else(|| Error::new("Signing keys require an explicit COSE algorithm"))?;
    let thumbprint = key.public_key()?.thumbprint(DigestAlgorithm::Sha256)?;
    Ok(CoseHeaders::create(Some(algorithm), None)
        .set(int_label(header_label::CONTENT_TYPE), CborValue::Text(content_type.into()))?
        .set(int_label(header_label::KEY_IDENTIFIER), CborValue::Bytes(thumbprint))?)
}

pub(crate) fn sign(payload: &[u8], key: &CoseKey, content_type: &str) -> Result<Vec<u8>> {
    let options = Sign1Options { canonicalize_payload: false, ..Sign1Options::default() };
    Ok(CoseSign1::sign_with_headers(payload, key, &headers(key, content_type)?, None, &options, None)?.to_bytes()?)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verified {
    pub payload: Vec<u8>,
    pub algorithm: &'static str,
}

/// `None` when the envelope is not exactly what [`sign`] writes for this key,
/// or when the signature is invalid.
pub(crate) fn verify(bytes: &[u8], public_key: &CoseKey, content_type: &str) -> Option<Verified> {
    let envelope = CoseSign1::parse_bytes(bytes).ok()?;
    let algorithm = public_key.algorithm?;
    let expected = headers(public_key, content_type).and_then(|h| Ok(h.to_protected_bytes()?)).ok()?;
    if !envelope.is_tagged || !envelope.unprotected_header.is_empty() || envelope.protected_header_bytes != expected {
        return None;
    }
    let options = VerifyOptions { expected_algorithm: Some(algorithm), ..VerifyOptions::default() };
    let verified = envelope.verify(public_key, &options).is_verified();
    envelope.payload.filter(|_| verified).map(|payload| Verified { payload, algorithm: algorithm.name() })
}

/// An envelope whose signature nobody has checked yet.
pub(crate) struct Unverified {
    pub payload: Vec<u8>,
    /// See [`key_id`]. Only a claim until the signature is verified.
    pub key_id: String,
}

pub(crate) fn open(bytes: &[u8], content_type: &str) -> Option<Unverified> {
    let envelope = CoseSign1::parse_bytes(bytes).ok()?;
    let expected = matches!(envelope.protected_header.content_type(), Some(CborValue::Text(text)) if text == content_type);
    let key_id = envelope.protected_header.key_identifier().filter(|id| !id.is_empty()).map(to_hex)?;
    (expected && envelope.is_tagged && envelope.unprotected_header.is_empty()).then_some(())?;
    Some(Unverified { payload: envelope.payload?, key_id })
}
