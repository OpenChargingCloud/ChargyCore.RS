/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Public keys as documents list them: a value and its `encodings`, the steps
//! that turned the key into text, for example
//! `["SubjectPublicKeyInfo", "DER", "hex"]`, `["raw", "hex"]` or
//! `["COSE_Key", "CBOR", "base64url"]`.
//!
//! A key that cannot be read is something else than a signature that does not
//! match. Leaving such a key out would turn one into the other, so it is
//! reported with a reason.

use std::fmt::Display;

use vanaheimr_cose::curve::{KEY_TYPE_AKP, KEY_TYPE_EC2, KEY_TYPE_OKP};
use vanaheimr_cose::CoseKey;

use crate::bytes::{from_base64, from_hex, to_hex};
use crate::crypto::der::{encode_ec_public_key_info, raw_key_material};
use crate::error::{bail, Result};
use crate::json::{JsonExt, Value};
use crate::model::VerificationResult;

const NOT_EXPRESSIBLE: &str = "Verification_COSEKeyCurveNotExpressible";
const UNSUPPORTED: &str = "UnknownOrInvalidPublicKeyFormat";
const DECODING_FAILED: &str = "Verification_PublicKeyDecodingFailed";

/// Curves with a smaller COSE identifier are private use, so only the author
/// of the key knows what they mean.
const LOWEST_REGISTERED_CURVE: i64 = -65536;

/// Why a key cannot be used.
#[derive(Debug, Clone, PartialEq)]
pub struct UnusableKey {
    /// What a reading comes to that only this key could have verified.
    pub status: VerificationResult,
    /// The key of the message, which also is the error code.
    pub reason: &'static str,
    /// Technical detail, not translated.
    pub details: String,
}

impl UnusableKey {
    fn unknown_format(reason: &'static str, details: String) -> Self {
        Self { status: VerificationResult::UnknownPublicKeyFormat, reason, details }
    }
    fn invalid(details: impl Display) -> Self {
        Self { status: VerificationResult::InvalidPublicKey, reason: DECODING_FAILED, details: details.to_string() }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LiveLinkPublicKey {
    pub value: String,
    pub encodings: Vec<String>,
    pub algorithm: Option<String>,
    /// The form the verifiers take, as hex: a SubjectPublicKeyInfo for elliptic
    /// curves, the plain key for EdDSA and ML-DSA.
    pub hex: std::result::Result<String, UnusableKey>,
}

/// The bytes of a key and the structure they are in. COSE keys and bare points
/// already are the SubjectPublicKeyInfo or the raw key they stand for.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DecodedKey {
    pub structure: Option<String>,
    pub bytes: Vec<u8>,
}

/// The curves a bare point can be given on. OCMF writes `brainpool256r1` where
/// RFC 5639 writes `brainpoolP256r1`.
fn curve_oid(algorithm: &str) -> Option<&'static str> {
    let name = algorithm.to_lowercase();
    Some(match name.strip_prefix("ecdsa-").unwrap_or(&name) {
        "secp192r1" | "p-192" | "prime192v1" => "1.2.840.10045.3.1.1",
        "secp192k1" => "1.3.132.0.31",
        "secp224k1" => "1.3.132.0.32",
        "secp256k1" => "1.3.132.0.10",
        "secp256r1" | "p-256" | "prime256v1" => "1.2.840.10045.3.1.7",
        "secp384r1" | "p-384" => "1.3.132.0.34",
        "secp521r1" | "p-521" => "1.3.132.0.35",
        "brainpool256r1" | "brainpoolp256r1" => "1.3.36.3.3.2.8.1.1.7",
        "brainpool384r1" | "brainpoolp384r1" => "1.3.36.3.3.2.8.1.1.11",
        _ => return None,
    })
}

fn strict_base64(text: &str, special: [char; 2]) -> Result<Vec<u8>> {
    let text: String = text.split_whitespace().collect();
    let digits = text.trim_end_matches('=');
    if text.len() - digits.len() > 2 || !digits.chars().all(|c| c.is_ascii_alphanumeric() || special.contains(&c)) {
        bail!("Invalid base64 string!");
    }
    Ok(from_base64(digits))
}

/// `None` for a text encoding this library does not read.
fn decode_text(value: &str, encoding: &str) -> Option<Result<Vec<u8>>> {
    Some(match encoding {
        "hex" => from_hex(value),
        "base64" => strict_base64(value, ['+', '/']),
        "base64url" => strict_base64(value, ['-', '_']),
        "PEM" => strict_base64(&value.lines().map(str::trim).filter(|line| !line.starts_with("-----")).collect::<String>(), ['+', '/']),
        _ => return None,
    })
}

/// COSE names a curve by its number in a registry which does not have
/// secp192r1, secp192k1 and secp224k1. Keys of meters on these curves have no
/// COSE form.
fn from_cose_key(cbor: &[u8]) -> std::result::Result<DecodedKey, UnusableKey> {
    let key = CoseKey::parse_bytes(cbor).map_err(UnusableKey::invalid)?;
    let raw = |bytes| DecodedKey { structure: Some("raw".into()), bytes };
    if key.key_type == KEY_TYPE_AKP {
        return key.public_key_bytes().map(raw).map_err(UnusableKey::invalid);
    }
    if key.key_type != KEY_TYPE_EC2 && key.key_type != KEY_TYPE_OKP {
        return Err(UnusableKey::unknown_format(UNSUPPORTED,
            format!("A COSE key of key type {} is not a signature key this library verifies with.", key.key_type)));
    }
    let Some(curve) = key.curve() else {
        return Err(UnusableKey::unknown_format(NOT_EXPRESSIBLE, match key.curve_id {
            None => "The COSE key names no curve (crv). Give the key as a SubjectPublicKeyInfo, which names every curve by its object identifier.".into(),
            Some(id) if id < LOWEST_REGISTERED_CURVE => format!("crv {id} is a private-use value of the IANA \"COSE Elliptic Curves\" registry, \
                which only its author can interpret. Give the key as a SubjectPublicKeyInfo."),
            Some(id) => format!("crv {id} is not registered in the IANA \"COSE Elliptic Curves\" registry. Give the key as a SubjectPublicKeyInfo."),
        }));
    };
    if curve.key_type() != key.key_type {
        return Err(UnusableKey::invalid(format!("The curve '{}' does not belong to a COSE key of key type {}.", curve.name(), key.key_type)));
    }
    let bytes = key.public_key_bytes().map_err(UnusableKey::invalid)?;
    match curve.oid() {
        Some(oid) => Ok(DecodedKey { structure: Some("SubjectPublicKeyInfo".into()), bytes: encode_ec_public_key_info(oid, &bytes) }),
        None if curve.is_eddsa() => Ok(raw(bytes)),
        None => Err(UnusableKey::invalid(format!("The curve '{}' is not an EdDSA signature curve.", curve.name()))),
    }
}

/// The key in the structure its encodings name. The verifiers judge the bytes
/// of a SubjectPublicKeyInfo, a raw key or an unknown structure themselves.
pub(crate) fn decode_public_key(value: &str, encodings: &[String], algorithm: Option<&str>) -> std::result::Result<DecodedKey, UnusableKey> {
    let (text, structure) = encodings.split_last().map_or(("", &[][..]), |(text, structure)| (text.as_str(), structure));
    // PEM is base64 with a frame, and the encodings may name both.
    let structure = match structure {
        [inner @ .., base64] if text == "PEM" && base64 == "base64" => inner,
        _ => structure,
    };
    let bytes = decode_text(value, text)
        .ok_or_else(|| UnusableKey::unknown_format(UNSUPPORTED,
            format!("The encodings [ {} ] end in a text encoding this library does not read.", encodings.join(", "))))?
        .map_err(|e| UnusableKey::invalid(format!("The value is not valid {text}: {e}")))?;

    match structure.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["COSE_Key"] | ["COSE_Key", "CBOR"] => from_cose_key(&bytes),
        ["ECPoint"] => {
            let algorithm = algorithm.unwrap_or_default();
            let oid = curve_oid(algorithm).ok_or_else(|| UnusableKey::unknown_format(UNSUPPORTED,
                format!("An ECPoint does not name its curve, and the algorithm '{algorithm}' names none this library knows.")))?;
            Ok(DecodedKey { structure: Some("SubjectPublicKeyInfo".into()), bytes: encode_ec_public_key_info(oid, &bytes) })
        }
        _ => Ok(DecodedKey { structure: structure.first().cloned(), bytes }),
    }
}

/// Reads a key for the verifiers. A key in hexadecimal notation, or without
/// any encodings, stays exactly as it is.
pub fn read_public_key(value: &str, encodings: &[String], algorithm: Option<&str>) -> LiveLinkPublicKey {
    let hex = if encodings.is_empty() {
        Ok(value.to_string())
    } else {
        decode_public_key(value, encodings, algorithm).map(|key| {
            let is_info = key.structure.as_deref() == Some("SubjectPublicKeyInfo");
            let is_text = || encodings.last().is_some_and(|text| text == "hex") && from_hex(value).is_ok_and(|bytes| bytes == key.bytes);
            match raw_key_material(&key.bytes).filter(|_| is_info) {
                Some(raw) => to_hex(&raw).to_uppercase(),
                None if is_text() => value.to_string(),
                None => to_hex(&key.bytes).to_uppercase(),
            }
        })
    };
    LiveLinkPublicKey { value: value.into(), encodings: encodings.to_vec(), algorithm: algorithm.map(Into::into), hex }
}

impl LiveLinkPublicKey {
    /// `None` when the entry has no value.
    pub fn from_json(entry: &Value) -> Option<Self> {
        let value = entry.str_at("value").filter(|value| !value.is_empty())?;
        let encodings: Vec<String> = entry.items("encodings").map(|step| step.as_str().unwrap_or_default().into()).collect();
        Some(read_public_key(value, &encodings, entry.str_at("algorithm")))
    }
}
