/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Signatures over JSON documents and parts of them: canonical JSON (RFC 8785)
//! without the signatures themselves.

use crate::bytes::{from_base64, from_hex, sha256, sha384, sha512, to_base64, to_hex};
use crate::crypto::der::{encode_ec_public_key_info, encode_public_key_info, subject_public_key_info};
use crate::crypto::{Curve, PublicKey, RawAlgorithm, Signature};
use crate::error::{bail, Error, Result};
use crate::json::{canonical, JsonExt, Object, ObjectBuilder, Value};
use crate::live_link::decode_public_key;
use crate::model::{text_enum, SignatureMaterial};

text_enum! {
    DocumentSignatureStatus {
        ValidSignature = "validSignature",
        InvalidSignature = "invalidSignature",
        /// The document has no public key with the stated identifier.
        UnknownPublicKey = "unknownPublicKey",
        AmbiguousPublicKey = "ambiguousPublicKey",
        UnsupportedAlgorithm = "unsupportedAlgorithm",
        Malformed = "malformed",
    }
}

text_enum! {
    DocumentSignaturesStatus {
        Unsigned = "unsigned",
        AllValid = "allValid",
        SomeValid = "someValid",
        NoneValid = "noneValid",
    }
}

/// The outcome of one signature.
#[derive(Debug, Clone, PartialEq)]
pub struct DocumentSignatureResult {
    pub index: usize,
    pub key_id: Option<String>,
    pub algorithm: Option<String>,
    /// Members the signature does not cover.
    pub excluded_properties: Option<Vec<String>>,
    pub status: DocumentSignatureStatus,
    /// Technical detail, not translated.
    pub details: Option<String>,
    /// Set when the signature was compared with a key, also when it is wrong.
    pub(crate) material: Option<SignatureMaterial>,
}

impl DocumentSignatureResult {
    pub fn to_json(&self) -> Value {
        ObjectBuilder::new()
            .set("index", self.index)
            .opt("keyId", self.key_id.clone())
            .opt("algorithm", self.algorithm.clone())
            .opt("excludedProperties", self.excluded_properties.clone())
            .set("status", self.status)
            .opt("details", self.details.clone())
            .build()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DocumentSignaturesResult {
    pub status: DocumentSignaturesStatus,
    pub signatures: Vec<DocumentSignatureResult>,
}

impl DocumentSignaturesResult {
    pub fn valid_count(&self) -> usize {
        self.signatures.iter().filter(|s| s.status == DocumentSignatureStatus::ValidSignature).count()
    }

    pub fn to_json(&self) -> Value {
        ObjectBuilder::new()
            .set("status", self.status)
            .set("signatures", self.signatures.iter().map(DocumentSignatureResult::to_json).collect::<Value>())
            .set("validCount", self.valid_count())
            .build()
    }
}

/// A public key as a document lists it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DocumentPublicKey {
    pub id: Option<String>,
    pub subject: Option<String>,
    /// Where in the document the key is.
    pub source: Option<String>,
    /// Restricts a key an application trusts to some meters of vehicles.
    pub energy_meter_ids: Option<Vec<String>>,
    pub certificate_role: Option<String>,
    pub algorithm: String,
    pub encodings: Vec<String>,
    pub value: String,
    pub key_usage: Vec<String>,
}

/// How keys are identified when a document does not say.
const KEY_ID_GENERATION: [&str; 4] = ["SubjectPublicKeyInfo", "DER", "SHA-256", "hex"];
/// The only way from JSON to signed bytes: RFC 8785.
const SIGNED_ENCODINGS: [&str; 3] = ["JSON", "JCS", "UTF-8"];
/// Members a verifier adds, which are no part of a hash chain.
pub const DERIVED_MEMBERS: [&str; 4] = ["result", "errors", "warnings", "verificationResult"];

/// `None` unless the member is a list of nothing but texts.
fn strings_at(object: &Value, key: &str) -> Option<Vec<String>> {
    object.arr_at(key)?.iter().map(|item| item.as_str().map(Into::into)).collect()
}

fn owned(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| text.to_string()).collect()
}

/// A key identifier always covers the SubjectPublicKeyInfo, also when the
/// document has the plain key.
fn wrap(key: &[u8], algorithm: &str) -> Result<Vec<u8>> {
    Ok(match (algorithm, key.len()) {
        ("EdDSA-Ed25519", 32) => encode_public_key_info("1.3.101.112", None, key),
        ("EdDSA-Ed448", 57) => encode_public_key_info("1.3.101.113", None, key),
        ("ECDSA-secp256r1", 65) => encode_ec_public_key_info("1.2.840.10045.3.1.7", key),
        ("ECDSA-secp384r1", 97) => encode_ec_public_key_info("1.3.132.0.34", key),
        ("ECDSA-secp521r1", 133) => encode_ec_public_key_info("1.3.132.0.35", key),
        _ => bail!("Cannot wrap a raw {algorithm} key into a SubjectPublicKeyInfo!"),
    })
}

impl DocumentPublicKey {
    /// `None` when the entry lacks something that is needed to use the key.
    fn from_json(entry: &Value, source: String) -> Option<Self> {
        let text = |key: &str| entry.str_at(key).filter(|text| !text.is_empty()).map(str::to_string);
        Some(Self {
            id: text("@id"),
            subject: entry.str_at("subject").map(Into::into),
            source: Some(source),
            energy_meter_ids: None,
            certificate_role: text("certificateRole"),
            algorithm: text("algorithm")?,
            encodings: strings_at(entry, "encodings").filter(|encodings| !encodings.is_empty())?,
            value: text("value")?,
            key_usage: strings_at(entry, "keyUsage").unwrap_or_default(),
        })
    }

    /// The key as `raw` or as `SubjectPublicKeyInfo`.
    fn bytes(&self, structure: &str) -> Result<Vec<u8>> {
        let key = decode_public_key(&self.value, &self.encodings, Some(&self.algorithm)).map_err(|e| Error::new(e.details))?;
        match (key.structure.as_deref(), structure) {
            (Some(stored), wanted) if stored == wanted => Ok(key.bytes),
            (Some("SubjectPublicKeyInfo"), "raw") => Ok(subject_public_key_info(&key.bytes)?.public_key),
            (Some("raw"), "SubjectPublicKeyInfo") => wrap(&key.bytes, &self.algorithm),
            (stored, _) => bail!("Cannot represent a {} key as {structure}!", stored.unwrap_or("nameless")),
        }
    }

    /// Derives the identifier in the steps of a document.
    fn derived_id(&self, generation: &[&str]) -> Option<String> {
        let (structure, steps) = generation.split_first()?;
        let steps = match steps {
            ["DER", steps @ ..] if *structure == "SubjectPublicKeyInfo" => steps,
            _ => steps,
        };
        let (text, hashes) = steps.split_last()?;
        let mut bytes = self.bytes(structure).ok()?;
        for hash in hashes {
            bytes = match *hash {
                "SHA-256" => sha256(&bytes),
                "SHA-384" => sha384(&bytes),
                "SHA-512" => sha512(&bytes),
                _ => return None,
            };
        }
        match *text {
            "hex" => Some(to_hex(&bytes).to_uppercase()),
            "base64" => Some(to_base64(&bytes)),
            _ => None,
        }
    }
}

/// SHA-256 of the raw key. `None` when the key cannot be decoded.
pub fn key_fingerprint(key: &DocumentPublicKey) -> Option<String> {
    key.derived_id(&["raw", "SHA-256", "hex"])
}

/// How the document derives the identifiers of its keys.
pub fn key_id_generation(document: &Value) -> Vec<String> {
    match document.get("keyIdGeneration") {
        None => owned(&KEY_ID_GENERATION),
        Some(_) => strings_at(document, "keyIdGeneration").unwrap_or_default(),
    }
}

/// Whether `id` names the key. Only hexadecimal hashes ignore the case, names
/// and Base64 do not.
pub fn matches_key(key: &DocumentPublicKey, id: Option<&Value>, generation: &[String]) -> bool {
    let Some(id) = id.and_then(Value::as_str).filter(|id| !id.is_empty()) else { return false };
    let is_hex = crate::bytes::is_hex(id);
    let equal = |candidate: &str, hex: bool| candidate == id || (hex && is_hex && candidate.eq_ignore_ascii_case(id));
    key.id.as_deref().is_some_and(|known| equal(known, id.len() >= 64)) || {
        let generation: Vec<&str> = generation.iter().map(String::as_str).collect();
        key.derived_id(&generation).is_some_and(|derived| equal(&derived, generation.last() == Some(&"hex")))
    }
}

/// All public keys a document lists, wherever they are.
pub fn collect_public_keys(document: &Value) -> Vec<DocumentPublicKey> {
    fn collect(keys: &mut Vec<DocumentPublicKey>, owner: &Value, path: &str) {
        for (index, entry) in owner.items("publicKeys").enumerate() {
            keys.extend(DocumentPublicKey::from_json(entry, format!("{path}publicKeys[{index}]")));
        }
    }
    let mut keys = Vec::new();
    collect(&mut keys, document, "");
    for path in ["chargingStationOperator", "chargingStation", "chargingStation.EVSE.energyMeter", "gridOperator", "electricVehicle"] {
        if let Some(owner) = path.split('.').try_fold(document, |value, key| value.get(key)) {
            collect(&mut keys, owner, &format!("{path}."));
        }
    }
    for list in ["electricVehicles", "chargingStations", "chargingStationOperators"] {
        for (index, entity) in document.items(list).enumerate() {
            let path = format!("{list}[{index}].");
            collect(&mut keys, entity, &path);
            for (index, evse) in entity.items("EVSEs").enumerate() {
                let path = format!("{path}EVSEs[{index}].");
                collect(&mut keys, evse, &path);
                collect(&mut keys, &evse["energyMeter"], &format!("{path}energyMeter."));
            }
        }
    }
    keys
}

/// Verifies `signatures` with the keys of the document itself.
///
/// The document has to be as it was read. Whatever somebody adds before, for
/// example a result, changes the signed bytes.
pub fn verify_document(document: &Value) -> DocumentSignaturesResult {
    verify_document_with_keys(document, &collect_public_keys(document))
}

/// Verifies `signatures` with keys the caller trusts. Those of the document do
/// not count.
pub fn verify_document_with_keys(document: &Value, keys: &[DocumentPublicKey]) -> DocumentSignaturesResult {
    verify_embedded(document, document, "signatures", Some(keys))
}

/// Verifies the signatures of a part of a document. Without `keys` those of
/// the enclosing document count.
pub fn verify_embedded(embedded: &Value, enclosing: &Value, property: &str,
                       keys: Option<&[DocumentPublicKey]>) -> DocumentSignaturesResult {
    let entries = embedded.items(property);
    if entries.len() == 0 {
        return DocumentSignaturesResult { status: DocumentSignaturesStatus::Unsigned, signatures: Vec::new() };
    }
    let collected = if keys.is_none() { collect_public_keys(enclosing) } else { Vec::new() };
    let (keys, generation) = (keys.unwrap_or(&collected), key_id_generation(enclosing));
    let signatures = entries.enumerate()
        .map(|(index, entry)| verify_signature(embedded, entry, index, keys, &generation, property)).collect();
    let mut result = DocumentSignaturesResult { status: DocumentSignaturesStatus::NoneValid, signatures };
    result.status = match result.valid_count() {
        0 => DocumentSignaturesStatus::NoneValid,
        count if count == result.signatures.len() => DocumentSignaturesStatus::AllValid,
        _ => DocumentSignaturesStatus::SomeValid,
    };
    result
}

/// Verifies one entry of the list of signatures `property`.
pub fn verify_signature(document: &Value, entry: &Value, index: usize, keys: &[DocumentPublicKey],
                        generation: &[String], property: &str) -> DocumentSignatureResult {
    let mut result = DocumentSignatureResult {
        index,
        key_id: entry.str_at("keyId").map(Into::into),
        algorithm: entry.str_at("algorithm").map(Into::into),
        excluded_properties: None,
        status: DocumentSignatureStatus::Malformed,
        details: None,
        material: None,
    };
    match check_signature(document, entry, keys, generation, property, &mut result.excluded_properties) {
        Ok((valid, material)) => {
            result.status = if valid { DocumentSignatureStatus::ValidSignature } else { DocumentSignatureStatus::InvalidSignature };
            result.material = Some(material);
        }
        Err((status, details)) => {
            result.status = status;
            result.details = Some(details);
        }
    }
    result
}

fn check_signature(document: &Value, entry: &Value, keys: &[DocumentPublicKey], generation: &[String], property: &str,
                   covered: &mut Option<Vec<String>>)
                   -> std::result::Result<(bool, SignatureMaterial), (DocumentSignatureStatus, String)> {
    use DocumentSignatureStatus::{AmbiguousPublicKey, Malformed, UnknownPublicKey, UnsupportedAlgorithm};
    if !entry.is_object() {
        return Err((Malformed, "The signature is not a JSON object.".into()));
    }
    let text = |key: &str| entry.str_at(key).filter(|text| !text.is_empty());
    let encodings = strings_at(entry, "encodings").unwrap_or_default();
    let (Some(key_id), Some(algorithm), Some(value), Some(encoding)) =
        (text("keyId"), text("algorithm"), text("value"), encodings.last()) else {
        return Err((Malformed, "A signature needs a keyId, an algorithm, encodings and a value.".into()));
    };
    let signed_data = |key: &str| entry.get("signedData").and_then(|signed| strings_at(signed, key));
    if signed_data("encodings").is_some_and(|encodings| encodings != SIGNED_ENCODINGS) {
        return Err((UnsupportedAlgorithm, format!("Only [ {} ] signed data is understood here.", SIGNED_ENCODINGS.join(", "))));
    }
    // A signature can never cover itself, even if the document forgot to say so.
    let mut excluded = signed_data("excludedProperties").unwrap_or_default();
    if !excluded.iter().any(|name| name == property) {
        excluded.push(property.into());
    }
    let excluded = &*covered.insert(excluded);
    let message = without(document, |name| excluded.iter().any(|excluded| excluded == name));
    let scheme = Scheme::from_name(algorithm)
        .ok_or_else(|| (UnsupportedAlgorithm, format!("Unsupported signature algorithm: {algorithm}")))?;

    let candidates: Vec<_> = keys.iter().filter(|key| matches_key(key, entry.get("keyId"), generation)).collect();
    let Some(key) = candidates.first() else {
        return Err((UnknownPublicKey, format!("No public key of this document has the key id {key_id}.")));
    };
    let identity = |key: &DocumentPublicKey| (key.algorithm.clone(), key_fingerprint(key));
    if candidates[1..].iter().any(|other| identity(other) != identity(key)) {
        return Err((AmbiguousPublicKey, format!("Conflicting public keys for {key_id}.")));
    }
    let malformed = |e: Error| (Malformed, e.to_string());
    let key = key.bytes("raw").map_err(malformed)?;
    let valid = scheme.verify(algorithm, &key, message.as_bytes(), value, encoding).map_err(malformed)?;
    Ok((valid, SignatureMaterial::new("JCS", algorithm, &key, message.as_bytes())))
}

enum Scheme {
    Ecdsa(Curve, fn(&[u8]) -> Vec<u8>),
    Raw(RawAlgorithm),
}

impl Scheme {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "ECDSA-secp256r1-SHA256" => Self::Ecdsa(Curve::Secp256r1, sha256),
            "ECDSA-secp384r1-SHA384" => Self::Ecdsa(Curve::Secp384r1, sha384),
            "ECDSA-secp521r1-SHA512" => Self::Ecdsa(Curve::Secp521r1, sha512),
            "EdDSA-Ed25519" => Self::Raw(RawAlgorithm::Ed25519),
            "EdDSA-Ed448" => Self::Raw(RawAlgorithm::Ed448),
            "ML-DSA-44" => Self::Raw(RawAlgorithm::MlDsa44),
            "ML-DSA-65" => Self::Raw(RawAlgorithm::MlDsa65),
            "ML-DSA-87" => Self::Raw(RawAlgorithm::MlDsa87),
            _ => return None,
        })
    }

    /// An error means that the key or the signature is none, not that the
    /// signature is wrong.
    fn verify(&self, name: &str, key: &[u8], message: &[u8], signature: &str, encoding: &str) -> Result<bool> {
        let signature = match encoding {
            "hex" => from_hex(signature)?,
            "base64" => from_base64(signature),
            _ => bail!("Unsupported text encoding: {encoding}"),
        };
        let invalid_key = || Error::new(format!("The public key is not valid for {name}."));
        match self {
            Self::Ecdsa(curve, hash) => {
                // Coordinates without a prefix are no SEC 1 point.
                let key = PublicKey::from_bytes(*curve, key).ok().filter(|point| point.as_bytes() == key && point.is_valid())
                    .ok_or_else(invalid_key)?;
                let signature = match Signature::from_bytes(*curve, &signature) {
                    Ok(signature) => signature,
                    // Broken DER is a wrong signature, a wrong length is none at all.
                    Err(_) if signature.first() == Some(&0x30) && !matches!(signature.len(), 48 | 64 | 96 | 132) => return Ok(false),
                    Err(e) => return Err(e),
                };
                Ok(key.verify(&hash(message), &signature))
            }
            Self::Raw(algorithm) => {
                if !algorithm.is_valid_public_key(key) {
                    return Err(invalid_key());
                }
                if signature.len() != algorithm.signature_size() {
                    bail!("An {name} signature cannot have {} bytes.", signature.len());
                }
                Ok(algorithm.verify(message, &signature, key))
            }
        }
    }
}

/// The canonical JSON without some of the members.
fn without(value: &Value, excluded: impl Fn(&str) -> bool) -> String {
    let members: Object = value.as_object().into_iter().flatten()
        .filter(|(name, _)| !excluded(name)).map(|(name, value)| (name.clone(), value.clone())).collect();
    canonical(&Value::Object(members))
}

/// `sha256:` and the hash of the canonical JSON without the excluded members,
/// usually [`DERIVED_MEMBERS`]. Signatures are part of it, so that a chain of
/// hashes commits to them.
pub fn canonical_object_hash(value: &Value, excluded: &[&str]) -> String {
    format!("sha256:{}", to_hex(&sha256(without(value, |name| excluded.contains(&name)).as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::DocumentSignatureStatus::*;
    use super::*;
    use crate::json::{json, parse};
    use crate::testing::TestKey;
    use vanaheimr_cose::{CoseAlgorithm, CoseCurve, CoseKey};

    fn live_link() -> Value {
        parse(include_str!("../tests/fixtures/live-link.json")).unwrap()
    }

    fn statuses(result: &DocumentSignaturesResult) -> Vec<DocumentSignatureStatus> {
        result.signatures.iter().map(|signature| signature.status).collect()
    }

    /// Applies a change to the document and to every signature.
    fn verify_changed(change: impl Fn(&mut Value), each: impl Fn(usize, &mut Value)) -> DocumentSignaturesResult {
        let mut document = live_link();
        change(&mut document);
        for (index, signature) in document["signatures"].as_array_mut().unwrap().iter_mut().enumerate() {
            each(index, signature);
        }
        verify_document(&document)
    }

    #[test]
    fn signed_document() {
        let result = verify_changed(|_| {}, |_, _| {});
        assert_eq!((result.status, result.valid_count()), (DocumentSignaturesStatus::AllValid, 2));
        let algorithms: Vec<_> = result.signatures.iter().filter_map(|s| s.algorithm.as_deref()).collect();
        assert_eq!(algorithms, ["ECDSA-secp256r1-SHA256", "EdDSA-Ed25519"]);
        assert_eq!(result.to_json()["signatures"][0]["excludedProperties"], json!(["signatures"]));

        let reversed = verify_changed(|d| d["signatures"].as_array_mut().unwrap().reverse(), |_, _| {});
        assert_eq!(reversed.status, DocumentSignaturesStatus::AllValid);
        assert_eq!(verify_document(&json!({ "signatures": "none" })).status, DocumentSignaturesStatus::Unsigned);
    }

    #[test]
    fn every_failure_has_its_own_status() {
        let changed = verify_changed(|d| d["description"] = json!({ "en": "Something else" }), |_, _| {});
        assert_eq!((changed.status, statuses(&changed)), (DocumentSignaturesStatus::NoneValid, vec![InvalidSignature; 2]));
        for (key, value, expected) in [
            ("keyId", json!("00".repeat(32)), UnknownPublicKey),
            ("algorithm", json!("ECDSA-brainpoolP256r1-SHA256"), UnsupportedAlgorithm),
            ("signedData", json!({ "encodings": ["JSON", "UTF-8"] }), UnsupportedAlgorithm),
            ("signedData", json!({ "excludedProperties": ["signatures", "description"] }), InvalidSignature),
            ("value", json!("00".repeat(7)), Malformed),
            ("encodings", json!(["base58"]), Malformed),
            ("encodings", json!([]), Malformed),
        ] {
            let result = verify_changed(|_| {}, |index, signature| if index == 0 { signature[key] = value.clone() });
            assert_eq!(statuses(&result), [expected, ValidSignature], "{key}");
            assert_eq!(result.status, DocumentSignaturesStatus::SomeValid);
        }
        let entries = json!([42, {}, null]);
        assert_eq!(statuses(&verify_document(&json!({ "signatures": entries }))), [Malformed; 3]);
    }

    #[test]
    fn a_key_identifier_must_be_unique() {
        let document = json!({ "publicKeys": [
            { "@id": "Key", "algorithm": "EdDSA-Ed25519", "encodings": ["raw", "hex"], "value": "11".repeat(32) },
            { "@id": "Key", "algorithm": "EdDSA-Ed25519", "encodings": ["raw", "hex"], "value": "22".repeat(32) },
        ], "signatures": [{ "keyId": "Key", "algorithm": "EdDSA-Ed25519", "encodings": ["hex"], "value": "00".repeat(64) }] });
        assert_eq!(statuses(&verify_document(&document)), [AmbiguousPublicKey]);

        let key = &collect_public_keys(&document)[0];
        let generation = key_id_generation(&document);
        assert!(matches_key(key, Some(&json!("Key")), &generation) && !matches_key(key, Some(&json!("key")), &generation));
        let derived = key.derived_id(&KEY_ID_GENERATION).unwrap().to_lowercase();
        assert!(matches_key(key, Some(&json!(derived)), &generation) && !matches_key(key, Some(&json!("")), &generation));
        assert_eq!(key_id_generation(&json!({ "keyIdGeneration": 1 })), Vec::<String>::new());
    }

    #[test]
    fn signatures_of_a_part() {
        let document = live_link();
        let keys = collect_public_keys(&document);
        assert_eq!(keys.len(), 6);
        assert_eq!(keys.iter().filter(|key| key.key_usage.iter().any(|usage| usage == "signGridPowerConstraints")).count(), 2);

        let mut message = document["legallyRelevantLogMessages"][0].clone();
        let verify = |message: &Value, enclosing: &Value| verify_embedded(message, enclosing, "signatures", None);
        assert_eq!(verify(&message, &document).status, DocumentSignaturesStatus::AllValid);
        assert_eq!(statuses(&verify(&message, &json!({}))), [UnknownPublicKey; 2]);
        // Somebody could sign the document again around a forged message.
        message["data"] = json!({ "maxPower": "60 kW" });
        assert_eq!(statuses(&verify(&message, &document)), [InvalidSignature; 2]);
    }

    #[test]
    fn hashes_of_objects() {
        let entry = json!({ "b": 1, "a": "x", "signatures": [], "result": { "status": "ok" } });
        let hash = format!("sha256:{}", to_hex(&sha256(br#"{"a":"x","b":1,"signatures":[]}"#)));
        assert_eq!(canonical_object_hash(&entry, &DERIVED_MEMBERS), hash);
        assert_ne!(canonical_object_hash(&entry, &[]), hash);
    }

    /// A document with one key, signed by it. `generation` tells how the key
    /// identifier is made of the key, which is `hash` in the notation of the document.
    fn signed_by(key: &TestKey, entry: Value, generation: Option<Value>, key_id: &str) -> Value {
        let mut document = json!({ "@id": "document", "text": "a", "publicKeys": [entry] });
        document["publicKeys"][0]["algorithm"] = key.algorithm.into();
        if let Some(generation) = generation {
            document["keyIdGeneration"] = generation;
        }
        document["signatures"] = json!([key.sign_object(&document, key_id, &["signatures"])]);
        document
    }

    #[test]
    fn every_algorithm() {
        for algorithm in ["ECDSA-secp256r1", "ECDSA-secp384r1", "ECDSA-secp521r1", "EdDSA-Ed25519", "EdDSA-Ed448", "ML-DSA-44",
                          "ML-DSA-65", "ML-DSA-87"] {
            let key = TestKey::of(algorithm, 1);
            let entry = json!({ "@id": "key", "encodings": ["raw", "hex"], "value": to_hex(&key.public()) });
            let document = signed_by(&key, entry, None, "key");
            assert_eq!(statuses(&verify_document(&document)), [ValidSignature], "{algorithm}");
            let with = |pointer: &str, value: Value| {
                let mut changed = document.clone();
                *changed.pointer_mut(pointer).unwrap() = value;
                statuses(&verify_document(&changed))
            };
            assert_eq!(with("/text", json!("b")), [InvalidSignature], "{algorithm}");
            let other = TestKey::of(algorithm, 2);
            assert_eq!(with("/publicKeys/0/value", json!(to_hex(&other.public()))), [InvalidSignature], "{algorithm}");
            // A key that is too short is no key.
            assert_eq!(with("/publicKeys/0/value", json!(to_hex(&key.public()[1..]))), [Malformed], "{algorithm}");
            assert_eq!(with("/publicKeys/0/value", json!("")), [UnknownPublicKey], "{algorithm}");
            // Neither does the name of another algorithm help.
            for name in ["ECDSA-secp256r1-SHA256", "ECDSA-secp384r1-SHA384", "EdDSA-Ed25519", "ML-DSA-65"] {
                let result = with("/signatures/0/algorithm", json!(name));
                assert_eq!(result == [ValidSignature], document["signatures"][0]["algorithm"] == name, "{algorithm} {name}");
            }
        }
        // The hash belongs to the curve.
        let key = TestKey::new(1);
        let entry = json!({ "@id": "key", "encodings": ["raw", "hex"], "value": to_hex(&key.public()) });
        let mut document = signed_by(&key, entry, None, "key");
        document["signatures"][0]["algorithm"] = "ECDSA-secp256r1-SHA384".into();
        assert_eq!(statuses(&verify_document(&document)), [UnsupportedAlgorithm]);
    }

    #[test]
    fn notations_of_a_signature() {
        let key = TestKey::new(1);
        let entry = json!({ "@id": "key", "encodings": ["raw", "hex"], "value": to_hex(&key.public()) });
        let document = signed_by(&key, entry, None, "key");
        let der = from_base64(document["signatures"][0]["value"].as_str().unwrap());
        let plain = {
            let signature = Signature::from_bytes(Curve::Secp256r1, &der).unwrap();
            [signature.r.clone(), signature.s.clone()].map(|number| {
                let bytes = number.to_bytes_be();
                [vec![0; 32 - bytes.len()], bytes].concat()
            }).concat()
        };
        let verify = |encoding: &str, value: String| {
            let mut document = document.clone();
            document["signatures"][0]["encodings"] = json!([encoding]);
            document["signatures"][0]["value"] = value.into();
            statuses(&verify_document(&document))[0]
        };
        for (encoding, value) in [("base64", to_base64(&der)), ("hex", to_hex(&der)), ("hex", to_hex(&plain)), ("base64", to_base64(&plain))] {
            assert_eq!(verify(encoding, value), ValidSignature, "{encoding}");
        }
        assert_eq!(verify("hex", to_hex(&plain[1..])), Malformed);
        assert_eq!(verify("hex", to_hex(&[&der[..], &[0]].concat())), InvalidSignature);
        assert_eq!(verify("hex", "00".repeat(64)), InvalidSignature);
    }

    #[test]
    fn identifiers_from_the_key() {
        for algorithm in ["ECDSA-secp256r1", "ECDSA-secp384r1", "ECDSA-secp521r1", "EdDSA-Ed25519", "EdDSA-Ed448"] {
            let key = TestKey::of(algorithm, 3);
            let raw = key.public();
            let info = wrap(&raw, algorithm).unwrap();
            let entry = || json!({ "encodings": ["raw", "base64"], "value": to_base64(&raw) });
            let stored = json!({ "encodings": ["SubjectPublicKeyInfo", "DER", "base64"], "value": to_base64(&info) });
            for (generation, id) in [
                (None, to_hex(&sha256(&info))), (None, to_hex(&sha256(&info)).to_uppercase()),
                (Some(json!(["SubjectPublicKeyInfo", "DER", "SHA-384", "hex"])), to_hex(&sha384(&info))),
                (Some(json!(["SubjectPublicKeyInfo", "DER", "SHA-512", "base64"])), to_base64(&sha512(&info))),
                (Some(json!(["raw", "SHA-256", "base64"])), to_base64(&sha256(&raw))), (Some(json!(["raw", "base64"])), to_base64(&raw)),
                (Some(json!(["raw", "SHA-256", "SHA-512", "hex"])), to_hex(&sha512(&sha256(&raw)))),
            ] {
                for entry in [entry(), stored.clone()] {
                    let result = verify_document(&signed_by(&key, entry, generation.clone(), &id));
                    assert_eq!(statuses(&result), [ValidSignature], "{algorithm} {generation:?}");
                }
            }
            for (generation, id) in [
                // Base64 is case sensitive, and a hash nobody knows is none.
                (Some(json!(["raw", "SHA-256", "base64"])), to_base64(&sha256(&raw)).to_lowercase()),
                (Some(json!(["raw", "MD5", "hex"])), to_hex(&sha256(&raw))), (Some(json!(["raw", "SHA-256", "base58"])), to_hex(&sha256(&raw))),
                (Some(json!([])), to_hex(&raw)), (None, to_hex(&sha256(&raw))),
            ] {
                let result = verify_document(&signed_by(&key, entry(), generation.clone(), &id));
                assert_eq!(statuses(&result), [UnknownPublicKey], "{algorithm} {generation:?}");
            }
        }
    }

    /// The identifier is the hash of the SubjectPublicKeyInfo, however the key is stored.
    #[test]
    fn keys_in_cose_notation() {
        for (algorithm, curve) in [("ECDSA-secp256r1", CoseCurve::P256), ("ECDSA-secp521r1", CoseCurve::P521),
                                   ("EdDSA-Ed25519", CoseCurve::Ed25519)] {
            let key = TestKey::of(algorithm, 5);
            let public = key.public();
            let cose = if curve == CoseCurve::Ed25519 {
                CoseKey::from_okp_public_key(curve, &public, Default::default())
            } else {
                let (x, y) = public[1..].split_at(public.len() / 2);
                CoseKey::from_coordinates(curve, x, y, Default::default())
            }.unwrap();
            let id = to_hex(&sha256(&wrap(&public, algorithm).unwrap()));
            let entry = json!({ "encodings": ["COSE_Key", "CBOR", "hex"], "value": to_hex(&cose.to_bytes().unwrap()) });
            assert_eq!(statuses(&verify_document(&signed_by(&key, entry, None, &id))), [ValidSignature], "{algorithm}");
        }
        let key = TestKey::of("ML-DSA-44", 5);
        let cose = CoseKey::from_akp_public_key(CoseAlgorithm::from_name("ML-DSA-44").unwrap(), &key.public(), Default::default()).unwrap();
        let entry = json!({ "@id": "key", "encodings": ["COSE_Key", "CBOR", "hex"], "value": to_hex(&cose.to_bytes().unwrap()) });
        assert_eq!(statuses(&verify_document(&signed_by(&key, entry, None, "key"))), [ValidSignature]);
    }

    #[test]
    fn without_signatures() {
        for signatures in [None, Some(json!([])), Some(Value::Null), Some(json!({}))] {
            let mut document = live_link();
            document.as_object_mut().unwrap().remove("signatures");
            if let Some(signatures) = signatures {
                document["signatures"] = signatures;
            }
            let result = verify_document(&document);
            assert_eq!((result.status, result.signatures.len()), (DocumentSignaturesStatus::Unsigned, 0));
            let mut message = document["legallyRelevantLogMessages"][0].clone();
            message.as_object_mut().unwrap().remove("signatures");
            assert_eq!(verify_embedded(&message, &document, "signatures", None).status, DocumentSignaturesStatus::Unsigned);
        }
    }
}
