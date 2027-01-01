/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The encodings of public keys next to OCMF documents.

use crate::bytes::{from_base32, from_base64, from_hex, is_hex, to_base64, to_hex};
use crate::crypto::der::{encode_ec_public_key_info, encode_public_key_info, subject_public_key_info};
use crate::crypto::{Composite, Curve, PublicKey, RawAlgorithm};
use crate::error::{bail, Result};
use crate::json::{json, JsonExt, Value};
use crate::live_link::decode_public_key;
use crate::model::is_public_key_xy;

/// The bytes up to the first character that is no hexadecimal digit.
pub(super) fn leading_hex(text: &str) -> Vec<u8> {
    let digits = text.bytes().take_while(u8::is_ascii_hexdigit).count() & !1;
    from_hex(&text[..digits]).unwrap_or_default()
}

/// Whether the text has whole blocks of an encoding, the last one padded.
fn is_padded(text: &str, block: usize, last_block: &[usize], is_digit: impl Fn(u8) -> bool) -> bool {
    let digits = text.trim_end_matches('=');
    let last = digits.len() % block;
    digits.bytes().all(is_digit) && if last == 0 {
        digits.len() == text.len()
    } else {
        last_block.contains(&last) && text.len() == digits.len() - last + block
    }
}

/// Hexadecimal text or Base64 of plain bytes.
pub(super) fn raw_bytes(text: &str, encoding: Option<&str>) -> Result<Vec<u8>> {
    match encoding.map(str::to_lowercase).as_deref() {
        Some("hex") => {}
        None if is_hex(text) => {}
        None | Some("base64") => return Ok(from_base64(text)),
        Some(other) => bail!("Unsupported raw key encoding '{other}'."),
    }
    if !is_hex(text) || !text.len().is_multiple_of(2) {
        bail!("Raw hexadecimal key data is malformed.");
    }
    from_hex(text)
}

/// The key itself, or the key in the only DER form its algorithm allows.
fn unwrapped(bytes: Vec<u8>, oid: &str, size: usize) -> Result<Vec<u8>> {
    if bytes.len() == size {
        return Ok(bytes);
    }
    match bytes.len().checked_sub(size).map(|at| &bytes[at..]) {
        Some(key) if encode_public_key_info(oid, None, key) == bytes => Ok(key.to_vec()),
        _ => bail!("Invalid OCMF key length or algorithm"),
    }
}

pub(super) fn raw_key(algorithm: RawAlgorithm, key: &Value, encoding: Option<&str>) -> Result<Vec<u8>> {
    let bytes = unwrapped(raw_bytes(key_text(key)?, encoding)?, algorithm.oid(), algorithm.public_key_size())?;
    if !algorithm.is_valid_public_key(&bytes) {
        bail!("Public key is invalid for the selected signature algorithm.");
    }
    Ok(bytes)
}

pub(super) fn composite_key(composite: Composite, key: &Value, encoding: Option<&str>) -> Result<Vec<u8>> {
    let text = key_text(key)?;
    let bytes = raw_bytes(text, encoding)?;
    let is_base64 = encoding.map_or(!is_hex(text), |encoding| encoding.eq_ignore_ascii_case("base64"));
    if is_base64 && to_base64(&bytes) != text {
        bail!("Non-canonical composite public key encoding");
    }
    let bytes = unwrapped(bytes, composite.oid, composite.public_key_size())?;
    if !composite.is_valid_public_key(&bytes) {
        bail!("Public key is invalid for the selected signature algorithm.");
    }
    Ok(bytes)
}

fn key_text(key: &Value) -> Result<&str> {
    key.as_str().ok_or_else(|| crate::Error::new("EdDSA and ML-DSA public keys must use a raw string encoding."))
}

/// Whether an encoded key, as SPKI or as a point, ends with these coordinates.
fn shows_coordinates(value: Option<&Value>, coordinates: &str) -> bool {
    let Some(value) = value.filter(|value| !value.is_null()) else { return true };
    let Some(text) = value.as_str().map(|text| text.split_whitespace().collect::<String>()) else { return false };
    text.is_empty()
        || is_hex(&text) && text.to_lowercase().ends_with(coordinates)
        || from_base32(&text).is_ok_and(|key| to_hex(&key).ends_with(coordinates))
        || to_hex(&from_base64(&text)).ends_with(coordinates)
}

pub(super) enum EllipticCurveKey {
    /// The point, and how the document shows it.
    Point(PublicKey, Value),
    /// A text in no known encoding.
    Unreadable,
    Missing,
}

/// A key as DER SubjectPublicKeyInfo, or as an object with the coordinates.
pub(super) fn elliptic_curve_key(algorithm: &str, curve: Curve, key: &Value, encoding: Option<&str>) -> Result<EllipticCurveKey> {
    let Some(text) = key.as_str() else {
        return Ok(match (key.str_at("x"), key.str_at("y")) {
            (Some(x), Some(y)) if is_public_key_xy(key) => {
                let point = PublicKey::from_coordinates(curve, x, y)?;
                // The coordinates verify the signature, but the value is what is shown.
                if !shows_coordinates(key.get("value"), &format!("{x}{y}").to_lowercase()) {
                    bail!("The public key value differs from its coordinates.");
                }
                EllipticCurveKey::Point(point.validated()?, key.clone())
            }
            _ => EllipticCurveKey::Missing,
        });
    };
    let encoding = encoding.unwrap_or_default();
    let (encoding, der) = match encoding.to_lowercase().as_str() {
        "hex" => (encoding, leading_hex(text)),
        "base32" => (encoding, from_base32(text)?),
        "base64" => (encoding, from_base64(text)),
        _ if is_hex(text) => ("hex", leading_hex(text)),
        _ if is_padded(text, 8, &[2, 4, 5, 7], |b| matches!(b, b'A'..=b'Z' | b'2'..=b'7')) => ("base32", from_base32(text)?),
        _ if is_padded(text, 4, &[2, 3], |b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')) => ("base64", from_base64(text)),
        _ => return Ok(EllipticCurveKey::Unreadable),
    };
    let info = subject_public_key_info(&der)?;
    if info.algorithm_oid != "1.2.840.10045.2.1" {
        bail!("Unexpected SPKI algorithm OID '{}' (expected id-ecPublicKey 1.2.840.10045.2.1).", info.algorithm_oid);
    }
    let oid = info.parameter_oid.unwrap_or_default();
    if Curve::from_oid(&oid) != Some(curve) {
        bail!("SPKI curve OID '{oid}' does not match the curve {} of the signature algorithm.", curve.as_str());
    }
    let [4, coordinates @ ..] = info.public_key.as_slice() else {
        bail!("Expected an uncompressed EC public key point (leading 0x04 byte).");
    };
    if coordinates.len() != 2 * curve.field_size() {
        bail!("Invalid EC public key coordinate length ({} bytes).", coordinates.len());
    }
    let (x, y) = coordinates.split_at(curve.field_size());
    let shown = json!({
        "algorithm": algorithm.split('-').nth(1),
        "encoding": encoding,
        "format": "XY",
        "value": text,
        "x": to_hex(x),
        "y": to_hex(y),
    });
    Ok(EllipticCurveKey::Point(PublicKey::from_bytes(curve, &info.public_key)?.validated()?, shown))
}

/// The key of a meter in the forms that a comparison and a verification need.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ProfileKey {
    /// The SubjectPublicKeyInfo as hexadecimal text, equal for equal keys.
    pub spki: String,
    /// The hexadecimal text the verification of an OCMF document takes.
    pub verification_hex: String,
    /// The value of `SA` in documents that this key verifies.
    pub signature_algorithm: String,
}

/// Reads a key for an algorithm such as `ECDSA-secp256r1`, `EdDSA-Ed25519` or
/// `ML-DSA-65`. A SubjectPublicKeyInfo has to name exactly this algorithm, so
/// that nobody can pass a key off as one of another kind.
pub(crate) fn profile_key(value: &str, encodings: &[String], algorithm: &str) -> Option<ProfileKey> {
    let elliptic = |oid, curve: Curve, hash| (Some(curve), oid, 1 + 2 * curve.field_size(), hash);
    let raw = |algorithm: RawAlgorithm| (None, algorithm.oid(), algorithm.public_key_size(), "");
    let (curve, oid, size, hash) = match algorithm {
        "ECDSA-secp192k1" => elliptic("1.3.132.0.31", Curve::Secp192k1, "-SHA256"),
        "ECDSA-secp192r1" => elliptic("1.2.840.10045.3.1.1", Curve::Secp192r1, "-SHA256"),
        "ECDSA-secp256r1" => elliptic("1.2.840.10045.3.1.7", Curve::Secp256r1, "-SHA256"),
        "ECDSA-secp256k1" => elliptic("1.3.132.0.10", Curve::Secp256k1, "-SHA256"),
        "ECDSA-secp384r1" => elliptic("1.3.132.0.34", Curve::Secp384r1, "-SHA384"),
        "ECDSA-secp521r1" => elliptic("1.3.132.0.35", Curve::Secp521r1, "-SHA512"),
        "EdDSA-Ed25519" => raw(RawAlgorithm::Ed25519),
        "EdDSA-Ed448" => raw(RawAlgorithm::Ed448),
        "ML-DSA-44" => raw(RawAlgorithm::MlDsa44),
        "ML-DSA-65" => raw(RawAlgorithm::MlDsa65),
        "ML-DSA-87" => raw(RawAlgorithm::MlDsa87),
        _ => Composite::from_name(algorithm).map(|composite| (None, composite.oid, composite.public_key_size(), ""))?,
    };
    let (structure, bytes) = if encodings.is_empty() {
        (None, from_hex(value).ok().filter(|_| is_hex(value))?)
    } else {
        let key = decode_public_key(value, encodings, Some(algorithm)).ok()?;
        (key.structure, key.bytes)
    };
    let info = |key: &[u8]| if curve.is_some() { encode_ec_public_key_info(oid, key) } else { encode_public_key_info(oid, None, key) };
    let wrapped = bytes.len().checked_sub(size).map(|at| &bytes[at..]).filter(|key| info(key) == bytes);
    let key = match (structure.as_deref(), wrapped) {
        (None | Some("SubjectPublicKeyInfo"), Some(key)) => key,
        // A bare point does not name its curve.
        (None | Some("raw"), None) if curve.is_none() && bytes.len() == size => &bytes,
        _ => return None,
    };
    if curve.is_some() && key.first() != Some(&4) {
        return None;
    }
    let spki = to_hex(&info(key));
    Some(ProfileKey {
        verification_hex: if curve.is_some() { spki.clone() } else { to_hex(key) },
        spki,
        signature_algorithm: format!("{algorithm}{hash}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32() {
        for (text, bytes) in [("MZXW6===", "foo"), ("MZXW6YTB", "fooba"), ("MZXW6YTBOI======", "foobar"), ("", "")] {
            assert_eq!(from_base32(text).unwrap(), bytes.as_bytes());
            assert!(is_padded(text, 8, &[2, 4, 5, 7], |b| b != b'='));
        }
        assert!(from_base32("mzxw6").is_err());
        for text in ["MZXW6", "MZXW6==", "MZXW6====", "MZX=====", "========", "MZXW6YTB========"] {
            assert!(!is_padded(text, 8, &[2, 4, 5, 7], |b| b != b'='), "{text}");
        }
    }

    #[test]
    fn keys_of_meters() {
        let key = "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1";
        let spki = format!("302a300506032b6570032100{key}");
        let encodings = |steps: &[&str]| steps.iter().map(|step| step.to_string()).collect::<Vec<_>>();
        let expected = Some(ProfileKey { spki: spki.clone(), verification_hex: key.into(), signature_algorithm: "EdDSA-Ed25519".into() });
        for (value, steps) in [(key, &[][..]), (&spki, &[]), (key, &["raw", "hex"]), (key, &["hex"]),
                               (&spki, &["SubjectPublicKeyInfo", "DER", "hex"])] {
            assert_eq!(profile_key(value, &encodings(steps), "EdDSA-Ed25519"), expected, "{steps:?}");
        }
        for (value, steps, algorithm) in [
            (&spki[..], &["raw", "hex"][..], "EdDSA-Ed25519"), (key, &["SubjectPublicKeyInfo", "DER", "hex"], "EdDSA-Ed25519"),
            (&spki, &[], "EdDSA-Ed448"), (&spki, &[], "ECDSA-secp256r1"), (key, &[], "RSA"), (&key[2..], &[], "EdDSA-Ed25519"),
        ] {
            assert_eq!(profile_key(value, &encodings(steps), algorithm), None, "{steps:?} {algorithm}");
        }
        let point = format!("04{}", "11".repeat(64));
        let spki = format!("3059301306072a8648ce3d020106082a8648ce3d030107034200{point}");
        let key = profile_key(&spki, &[], "ECDSA-secp256r1").unwrap();
        assert_eq!((key.verification_hex, key.signature_algorithm.as_str()), (spki.clone(), "ECDSA-secp256r1-SHA256"));
        assert_eq!(profile_key(&point, &encodings(&["ECPoint", "hex"]), "ECDSA-secp256r1").unwrap().spki, spki);
        assert_eq!(profile_key(&point, &[], "ECDSA-secp256r1"), None);
        assert_eq!(profile_key(&spki.replace("034200041", "034200021"), &[], "ECDSA-secp256r1"), None);
    }

    #[test]
    fn keys_of_two_curves_with_the_same_size() {
        for (size, k1, r1) in [
            (192, "3046301006072a8648ce3d020106052b8104001f033200", "3049301306072a8648ce3d020106082a8648ce3d030101033200"),
            (256, "3056301006072a8648ce3d020106052b8104000a034200", "3059301306072a8648ce3d020106082a8648ce3d030107034200"),
        ] {
            let point = format!("04{}", "11".repeat(size / 4));
            let [k1, r1] = [(k1, "k1"), (r1, "r1")].map(|(prefix, kind)| (format!("{prefix}{point}"), format!("ECDSA-secp{size}{kind}")));
            for ((spki, curve), (_, other)) in [(&k1, &r1), (&r1, &k1)] {
                assert_eq!(profile_key(spki, &[], curve), Some(ProfileKey {
                    spki: spki.clone(), verification_hex: spki.clone(), signature_algorithm: format!("{curve}-SHA256"),
                }));
                assert_eq!(profile_key(spki, &[], other), None);
                // A bare point does not name its curve.
                assert_eq!(profile_key(&point, &[], curve), None);
            }
        }
    }

    #[test]
    fn the_value_of_a_key_with_coordinates() {
        let (x, y) = ("0a".repeat(24), "ff".repeat(24));
        let point = from_hex(&format!("04{x}{y}")).unwrap();
        let shows = |value: Value| shows_coordinates(Some(&value), &format!("{x}{y}"));
        assert!(shows_coordinates(None, "00"));
        for value in [json!(null), json!(""), json!(to_hex(&point).to_uppercase()), json!(to_base64(&point)), json!(format!(" {x} {y}"))] {
            assert!(shows(value.clone()), "{value}");
        }
        for value in [json!(5), json!("?"), json!(format!("{y}{x}")), json!(to_base64(&point[..48]))] {
            assert!(!shows(value.clone()), "{value}");
        }
    }
}
