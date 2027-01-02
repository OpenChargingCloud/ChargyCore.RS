/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The signature of a single OCMF document.

use super::document::Document;
use super::keys::{composite_key, elliptic_curve_key, is_missing, leading_hex, raw_key, Unusable};
use crate::bytes::{from_base64, sha256, sha384, sha512, to_base64, to_hex};
use crate::crypto::{Composite, Curve, PublicKey, RawAlgorithm, Signature};
use crate::error::{bail, Result};
use crate::i18n::I18n;
use crate::json::{json, JsonExt, Value};
use crate::model::VerificationResult;

type Hash = fn(&[u8]) -> Vec<u8>;

/// The field `SA`.
#[derive(Debug, Clone, Copy)]
pub(super) enum Algorithm {
    /// The curve is missing when it is part of OCMF, but not supported.
    Ecdsa { name: &'static str, curve: Option<Curve>, hash: Hash, hash_name: &'static str },
    Raw(RawAlgorithm),
    Composite(Composite),
}

const SHA256: &str = "SHA256, 256 Bits, hex";
const SHA384: &str = "SHA384, 384 Bits, hex";

/// SHA-256 is too weak for the curves with 384 bits, but part of OCMF. The
/// combinations with SHA-384 and SHA-512 are extensions of Chargy.
const ECDSA: [(&str, Option<Curve>, Hash, &str); 10] = [
    ("ECDSA-secp256r1-SHA256", Some(Curve::Secp256r1), sha256, "SHA256"),
    ("ECDSA-secp192k1-SHA256", Some(Curve::Secp192k1), sha256, "SHA256"),
    ("ECDSA-secp192r1-SHA256", Some(Curve::Secp192r1), sha256, SHA256),
    ("ECDSA-secp256k1-SHA256", Some(Curve::Secp256k1), sha256, SHA256),
    ("ECDSA-secp384r1-SHA256", Some(Curve::Secp384r1), sha256, SHA256),
    ("ECDSA-secp384r1-SHA384", Some(Curve::Secp384r1), sha384, SHA384),
    ("ECDSA-secp521r1-SHA512", Some(Curve::Secp521r1), sha512, "SHA512, 512 Bits, hex"),
    ("ECDSA-brainpool256r1-SHA256", None, sha256, SHA256),
    ("ECDSA-brainpool384r1-SHA256", None, sha256, SHA256),
    ("ECDSA-brainpool384r1-SHA384", None, sha384, SHA384),
];

impl Algorithm {
    pub fn of(signature: &Value) -> Option<Self> {
        let name = match signature.get("SA") {
            // The default since OCMF 0.4.
            None => ECDSA[0].0,
            Some(name) => name.as_str()?,
        };
        if let Some((name, curve, hash, hash_name)) = ECDSA.into_iter().find(|(known, ..)| *known == name) {
            return Some(Self::Ecdsa { name, curve, hash, hash_name });
        }
        let raw = match name {
            "EdDSA-Ed25519" => RawAlgorithm::Ed25519,
            "EdDSA-Ed448" => RawAlgorithm::Ed448,
            "ML-DSA-44" => RawAlgorithm::MlDsa44,
            "ML-DSA-65" => RawAlgorithm::MlDsa65,
            "ML-DSA-87" => RawAlgorithm::MlDsa87,
            _ => return Composite::from_name(name).map(Self::Composite),
        };
        Some(Self::Raw(raw))
    }

    pub fn hash_name(self) -> &'static str {
        match self {
            Self::Ecdsa { hash_name, .. } => hash_name,
            Self::Raw(_) => "none; message signed directly",
            Self::Composite(composite) => if composite.uses_shake() { "SHAKE256/64" } else { "SHA-512" },
        }
    }

    pub fn hash(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Ecdsa { hash, .. } => hash(message),
            Self::Raw(_) => Vec::new(),
            Self::Composite(composite) => composite.prehash(message),
        }
    }
}

/// The field `SD`.
#[derive(Debug)]
pub(super) enum Decoded {
    Ecdsa(Signature),
    Raw(Vec<u8>),
}

impl Decoded {
    /// Also returns whether the encoding is a known one.
    pub fn read(signature: &Value, algorithm: Option<Algorithm>) -> Result<(Option<Self>, bool)> {
        let encoding = match signature.get("SE") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(encoding)) => encoding.to_lowercase(),
            Some(_) => bail!("Invalid signature encoding"),
        };
        let known = matches!(encoding.as_str(), "" | "hex" | "base64");
        if !known && !matches!(algorithm, Some(Algorithm::Composite(_))) {
            return Ok((None, false));
        }
        let Some(text) = signature.str_at("SD") else { bail!("Missing signature") };
        let is_base64 = encoding == "base64";
        let bytes = if is_base64 { from_base64(text) } else { leading_hex(text) };
        match algorithm {
            Some(Algorithm::Raw(_)) => Ok((Some(Self::Raw(bytes)), true)),
            Some(Algorithm::Composite(_)) => {
                let canonical = if is_base64 { to_base64(&bytes) == text } else { to_hex(&bytes) == text.to_lowercase() };
                if !known || !canonical {
                    bail!("Non-canonical composite signature encoding");
                }
                Ok((Some(Self::Raw(bytes)), true))
            }
            _ => Ok((Some(Self::Ecdsa(Signature::from_der(&bytes)?)), true)),
        }
    }

    pub fn components(&self, text: &Value) -> Option<Value> {
        let Self::Ecdsa(Signature { r, s }) = self else { return None };
        Some(json!({ "value": text, "r": r.to_str_radix(16), "s": s.to_str_radix(16) }))
    }
}

/// A key to try: a text, or an object with the coordinates of a point.
#[derive(Debug, Clone, Copy)]
pub(super) struct Candidate<'a> {
    pub key: &'a Value,
    pub encoding: Option<&'a str>,
}

/// Verifies a document with one key. Overwrites the status, the errors and the
/// key of the document.
pub(super) fn check(i18n: &I18n, document: &mut Document, Candidate { key, encoding }: Candidate<'_>) {
    use VerificationResult::{InvalidPublicKey, PublicKeyNotFound, UnknownPublicKeyFormat, UnknownSignatureFormat};
    // A refused key is kept as well, or the record could not be checked again.
    document.public_key = Some(key.clone()).filter(|key| !is_missing(key));
    document.public_key_encoding = encoding.map(Into::into);
    document.errors.clear();
    let unsupported = "Verification_UnknownSignatureFormat";
    let fail = |document: &mut Document, status, code: &str, details: String| {
        document.status = status;
        document.errors.push(i18n.error(code, Some(details)));
    };
    let valid = match document.algorithm {
        None => return fail(document, UnknownSignatureFormat, unsupported, "Unsupported signature algorithm.".into()),
        Some(Algorithm::Ecdsa { name, curve: None, .. }) =>
            return fail(document, UnknownSignatureFormat, unsupported, format!("Unsupported ECC curve '{name}'!")),
        Some(Algorithm::Ecdsa { name, curve: Some(curve), .. }) => {
            elliptic_curve_key(name, curve, key, encoding).map(|(point, shown)| {
                document.public_key = Some(shown);
                verify_ecdsa(document, &point)
            })
        }
        Some(Algorithm::Raw(algorithm)) => raw_key(algorithm, key, encoding).map(|key| {
            let signature = raw_signature(document)?;
            if signature.len() != algorithm.signature_size() {
                bail!("\"signature\" expected Uint8Array of length {}, got length={}", algorithm.signature_size(), signature.len());
            }
            Ok(algorithm.verify(document.raw_payload.as_bytes(), signature, &key))
        }),
        Some(Algorithm::Composite(composite)) => composite_key(composite, key, encoding)
            .map(|key| composite.verify(document.raw_payload.as_bytes(), raw_signature(document)?, &key)),
    };
    // A key that cannot be used says nothing about the signature.
    let valid = match valid {
        Ok(valid) => valid,
        Err(Unusable::Missing) => {
            document.status = PublicKeyNotFound;
            return;
        }
        Err(Unusable::Unreadable(reason)) => return fail(document, UnknownPublicKeyFormat, "Verification_PublicKeyDecodingFailed", reason),
        Err(Unusable::Invalid(reason)) => return fail(document, InvalidPublicKey, "Verification_PublicKeyDecodingFailed", reason),
    };
    match valid {
        Ok(true) => document.status = VerificationResult::ValidSignature,
        Ok(false) => {
            document.status = VerificationResult::InvalidSignature;
            document.errors.push(i18n.error("Verification_SignatureMismatch", None));
        }
        Err(e) => fail(document, VerificationResult::InvalidSignature, "Verification_SignatureMalformed", e.to_string()),
    }
}

/// The keys of a document.
#[derive(Debug, Clone, Copy)]
pub(super) enum Keys<'a> {
    None,
    /// The one that is stated for it.
    One(Candidate<'a>),
    /// All that are available, and how they are encoded.
    AnyOf(&'a [Value], Option<&'a str>),
}

/// Verifies a document with the first key that fits. Some meters sign the
/// values at the start and at the end with another key than those in between,
/// and an operator can have several keys while it replaces one.
///
/// When none fits, the result of the first key stays. A key that could be used
/// and was refused says more than one that could not.
pub(super) fn check_any(i18n: &I18n, document: &mut Document, keys: Keys<'_>) {
    if let Some((code, details)) = document.refusal.take() {
        document.errors.push(i18n.error(code, Some(details)));
        // No key is tried, but the document keeps the first one.
        (document.public_key, document.public_key_encoding) = match keys {
            Keys::None => return,
            Keys::One(Candidate { key, encoding }) => (Some(key.clone()), encoding.map(Into::into)),
            Keys::AnyOf(keys, encoding) => (keys.first().cloned(), encoding.map(Into::into)),
        };
        return;
    }
    let (keys, encoding) = match keys {
        Keys::None => return,
        Keys::One(candidate) => return check(i18n, document, candidate),
        Keys::AnyOf(keys, encoding) => (keys, encoding),
    };
    let mut best = None;
    for (index, key) in keys.iter().enumerate() {
        check(i18n, document, Candidate { key, encoding });
        match document.status {
            VerificationResult::ValidSignature => return,
            VerificationResult::InvalidSignature if !matches!(best, Some((_, VerificationResult::InvalidSignature))) =>
                best = Some((index, VerificationResult::InvalidSignature)),
            status => best = best.or(Some((index, status))),
        }
    }
    let Some((best, _)) = best else { return };
    if best + 1 < keys.len() {
        check(i18n, document, Candidate { key: &keys[best], encoding });
    }
    // Nobody can tell a missing key from changed data.
    let code = document.errors.first().and_then(|error| error.code.as_deref());
    if matches!(code, Some("Verification_SignatureMismatch" | "Verification_PublicKeyDecodingFailed")) {
        document.errors.push(i18n.error("Verification_NoSuppliedKeyFits", Some(keys.len().to_string())));
    }
}

fn verify_ecdsa(document: &Document, key: &PublicKey) -> Result<bool> {
    let Some(Decoded::Ecdsa(signature)) = &document.decoded else { bail!("Missing signature.") };
    if signature.r.bits().max(signature.s.bits()) > 8 * key.curve().order_size() as u64 {
        bail!("Integer does not fit the selected curve.");
    }
    Ok(key.verify(&document.hash, signature))
}

fn raw_signature(document: &Document) -> Result<&[u8]> {
    match &document.decoded {
        Some(Decoded::Raw(signature)) => Ok(signature),
        _ => bail!("Missing raw signature bytes."),
    }
}
