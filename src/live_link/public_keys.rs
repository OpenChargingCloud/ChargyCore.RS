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

use metrological_cbor::CborValue;
use vanaheimr_cose::cbor_bridge::cbor_as_i64;
use vanaheimr_cose::{decode_lenient, key_label, CoseKey, CoseParseLimits, KEY_TYPE_AKP, KEY_TYPE_EC2, KEY_TYPE_OKP};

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
    let mut cbor = decode_lenient(cbor, &CoseParseLimits::DEFAULT).map_err(UnusableKey::invalid)?;
    if let CborValue::Map(entries) = &mut cbor {
        // The document states the algorithm, so one that is not registered is
        // no reason to refuse the key.
        entries.retain(|(label, value)| cbor_as_i64(label) != Some(key_label::ALGORITHM) || !matches!(value, CborValue::Int(_)));
    }
    let key = CoseKey::parse_cbor(&cbor).map_err(UnusableKey::invalid)?;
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
            None => "The COSE key names no curve (crv). Give the key as a SubjectPublicKeyInfo, \
                which names every curve by its object identifier.".into(),
            Some(id) if id < LOWEST_REGISTERED_CURVE => format!("crv {id} is a private-use value of \
                the IANA \"COSE Elliptic Curves\" registry, \
                which only its author can interpret. Give the key as a SubjectPublicKeyInfo."),
            Some(id) => format!("crv {id} is not registered in the IANA \"COSE Elliptic Curves\" registry. \
                Give the key as a SubjectPublicKeyInfo."),
        }));
    };
    if curve.key_type() != key.key_type {
        return Err(UnusableKey::invalid(format!("The curve '{}' does not belong to a COSE key of key type {}.",
            curve.name(), key.key_type)));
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
pub(crate) fn decode_public_key(value: &str, encodings: &[String], algorithm: Option<&str>)
    -> std::result::Result<DecodedKey, UnusableKey> {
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

#[cfg(test)]
mod tests {
    use vanaheimr_cose::{CoseAlgorithm, CoseCurve, CoseKeyParts, KEY_TYPE_SYMMETRIC};

    use super::*;
    use crate::crypto::der::{encode_public_key_info, subject_public_key_info};
    use crate::testing::TestKey;

    const INFO: &str = "3059301306072A8648CE3D020106082A8648CE3D030107034200\
        04DE3FF5C28F12D79B0273E600113499285A0BCB1DBB31C32FF1618760B58F8B02\
        7F457EF35A37BC48E0CD96ED806760D0CE42818E04D6DA33F44CCA67055E811D";

    fn read(value: &str, encodings: &str, algorithm: Option<&str>) -> std::result::Result<String, UnusableKey> {
        read_public_key(value, &encodings.split(' ').filter(|step| !step.is_empty()).map(str::to_string).collect::<Vec<_>>(), algorithm).hex
    }

    /// A COSE key on P-256 with this encoded `crv`, or without one.
    fn cose_key(curve: Option<&str>) -> String {
        let (x, y) = INFO[54..].split_at(64);
        let (size, curve) = curve.map_or(("A3", String::new()), |curve| ("A4", format!("20{curve}")));
        format!("{size}0102{curve}215820{x}225820{y}")
    }

    #[test]
    fn the_same_key_in_many_forms() {
        let base64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3j/1wo8S15sCc+YAETSZKFoLyx27McMv8WGHYLWPiwJ/RX7zWje8SODNlu2AZ2DQzkKBjgTW2jP0TMpnBV6BHQ==";
        let pem = format!("-----BEGIN PUBLIC KEY-----\r\n{}\n{}\n-----END PUBLIC KEY-----\n", &base64[..64], &base64[64..]);
        for (value, encodings) in [
            (INFO, ""), (INFO, "SubjectPublicKeyInfo DER hex"), (base64, "SubjectPublicKeyInfo DER base64"),
            (&base64.replace('+', "-").replace('/', "_").replace('=', ""), "SubjectPublicKeyInfo DER base64url"),
            (&pem, "SubjectPublicKeyInfo DER base64 PEM"), (&INFO[52..], "ECPoint hex"), (&cose_key(Some("01")), "COSE_Key CBOR hex"),
        ] {
            assert_eq!(read(value, encodings, Some("ECDSA-secp256r1")).unwrap(), INFO, "{encodings}");
        }
    }

    #[test]
    fn unusable_keys_have_a_reason() {
        let status = VerificationResult::UnknownPublicKeyFormat;
        for (value, encodings, expected) in [
            // Private use, not registered, and missing.
            (&*cose_key(Some("3A00010000")), "COSE_Key CBOR hex", (status, NOT_EXPRESSIBLE)),
            (&cose_key(Some("09")), "COSE_Key CBOR hex", (status, NOT_EXPRESSIBLE)),
            (&cose_key(None), "COSE_Key CBOR hex", (status, NOT_EXPRESSIBLE)),
            // An RSA key.
            ("A1010320", "COSE_Key CBOR hex", (VerificationResult::InvalidPublicKey, DECODING_FAILED)),
            ("FF", "COSE_Key CBOR hex", (VerificationResult::InvalidPublicKey, DECODING_FAILED)),
            ("{}", "JWK", (status, UNSUPPORTED)),
            (&INFO[52..], "ECPoint hex", (status, UNSUPPORTED)),
            ("not hex", "SubjectPublicKeyInfo DER hex", (VerificationResult::InvalidPublicKey, DECODING_FAILED)),
            ("a*b", "raw base64", (VerificationResult::InvalidPublicKey, DECODING_FAILED)),
        ] {
            let e = read(value, encodings, Some("ECDSA")).unwrap_err();
            assert_eq!((e.status, e.reason), expected, "{value} {encodings}");
        }
    }

    fn read_cose(key: &CoseKey) -> std::result::Result<String, UnusableKey> {
        read(&to_hex(&key.to_bytes().unwrap()), "COSE_Key CBOR hex", None)
    }

    #[test]
    fn every_registered_curve() {
        for curve in [CoseCurve::P256, CoseCurve::P384, CoseCurve::P521, CoseCurve::Secp256k1, CoseCurve::BrainpoolP256r1,
                      CoseCurve::BrainpoolP320r1, CoseCurve::BrainpoolP384r1, CoseCurve::BrainpoolP512r1] {
            let mut scalar = vec![0; curve.order_size()];
            *scalar.last_mut().unwrap() = 7;
            let key = CoseKey::from_private_scalar(curve, &scalar, CoseKeyParts::default()).unwrap().public_key().unwrap();
            let info = subject_public_key_info(&from_hex(&read_cose(&key).unwrap()).unwrap()).unwrap();
            assert_eq!((info.algorithm_oid.as_str(), info.parameter_oid.as_deref()), ("1.2.840.10045.2.1", curve.oid()), "{}", curve.name());
            assert_eq!(info.public_key, key.public_key_bytes().unwrap(), "{}", curve.name());
        }
        // The curves of some meters have no number there, but an object identifier.
        for name in ["secp192r1", "secp192k1", "secp224k1"] {
            assert!(curve_oid(name).is_some() && curve_oid(&format!("ECDSA-{name}")) == curve_oid(name), "{name}");
        }
        let info = format!("3049301306072A8648CE3D020106082A8648CE3D03010103320004{}", "AB".repeat(48));
        assert_eq!(read(&info, "SubjectPublicKeyInfo DER hex", None).unwrap(), info);
        assert_eq!(read(&info[52..], "ECPoint hex", Some("ECDSA-secp192r1")).unwrap(), info);
    }

    #[test]
    fn keys_without_a_curve_of_weierstrass() {
        for (algorithm, curve, oid) in [("EdDSA-Ed25519", CoseCurve::Ed25519, "1.3.101.112"), ("EdDSA-Ed448", CoseCurve::Ed448, "1.3.101.113")] {
            let public = TestKey::of(algorithm, 1).public();
            let expected = to_hex(&public).to_uppercase();
            assert_eq!(read_cose(&CoseKey::from_okp_public_key(curve, &public, CoseKeyParts::default()).unwrap()).unwrap(), expected);
            let info = to_hex(&encode_public_key_info(oid, None, &public));
            assert_eq!(read(&info, "SubjectPublicKeyInfo DER hex", None).unwrap(), expected, "{algorithm}");
            // The same number of a curve, but a key with two coordinates.
            let mut wrong = CoseKey::from_okp_public_key(curve, &public, CoseKeyParts::default()).unwrap();
            wrong.key_type = KEY_TYPE_EC2;
            wrong.y = Some(public.clone());
            assert_eq!(read_cose(&wrong).unwrap_err().status, VerificationResult::InvalidPublicKey, "{algorithm}");
        }
        let public = TestKey::of("ML-DSA-65", 1).public();
        let key = CoseKey::from_akp_public_key(CoseAlgorithm::from_name("ML-DSA-65").unwrap(), &public, CoseKeyParts::default()).unwrap();
        assert_eq!(read_cose(&key).unwrap(), to_hex(&public).to_uppercase());
    }

    #[test]
    fn cose_keys_that_sign_nothing() {
        let symmetric = CoseKey::from_symmetric_key(&[1; 32], CoseKeyParts::default()).unwrap();
        assert_eq!(symmetric.key_type, KEY_TYPE_SYMMETRIC);
        let e = read_cose(&symmetric).unwrap_err();
        assert_eq!((e.status, e.reason), (VerificationResult::UnknownPublicKeyFormat, UNSUPPORTED));
        // A key for the exchange of keys.
        let exchange = CoseKey::from_okp_public_key(CoseCurve::X25519, &[9; 32], CoseKeyParts::default()).unwrap();
        assert_eq!(read_cose(&exchange).unwrap_err().status, VerificationResult::InvalidPublicKey);
        // An OKP key with the number of P-256.
        let wrong = format!("A301012001215820{}", &INFO[54..118]);
        assert_eq!(read(&wrong, "COSE_Key CBOR hex", None).unwrap_err().status, VerificationResult::InvalidPublicKey);

        let point = |y: &str| {
            let key = format!("A401022001215820{}22{y}", &INFO[54..118]);
            read(&key, "COSE_Key CBOR hex", None)
        };
        assert_eq!(point(&format!("5820{}", &INFO[118..])).unwrap(), INFO);
        // Only the sign of y, then the right and the wrong one.
        assert_eq!(point("F5").unwrap(), INFO);
        assert_ne!(point("F4").unwrap(), INFO);
        // Not on the curve. The verifier refuses such a key, if not the reader.
        let off_curve = point(&format!("5820{}", "11".repeat(32)));
        assert!(off_curve.map_or(true, |hex| {
            let info = subject_public_key_info(&from_hex(&hex).unwrap()).unwrap();
            !crate::crypto::PublicKey::from_bytes(crate::crypto::Curve::Secp256r1, &info.public_key).unwrap().is_valid()
        }));
    }

    #[test]
    fn a_key_in_hex_stays_as_it_is() {
        for (value, encodings) in [(INFO.to_string(), ""), (INFO.to_lowercase(), ""), (INFO.to_lowercase(), "raw hex"), (INFO.into(), "SubjectPublicKeyInfo DER hex")] {
            assert_eq!(read(&value, encodings, None).unwrap(), value, "{encodings}");
        }
        assert!(LiveLinkPublicKey::from_json(&crate::json::json!({ "value": "" })).is_none());
    }
}
