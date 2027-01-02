/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Public key files that come with a document: each one is tried, and the
//! signature decides. Based on `CompanionKeys.tests.ts` of ChargyCore.TS.

use super::MAX_KEY_ATTEMPTS;
use crate::bytes::{from_base64, to_hex};
use crate::crypto::der::{encode_ec_public_key_info, encode_public_key_info};
use crate::json::{json, parse, stringify, JsonExt, Value};
use crate::model::SessionVerificationResult as Session;
use crate::testing::{fixture, fixture_text, gzip, tar, TestKey};
use crate::{Chargy, InputFile, Outcome, Record};

const MISMATCH: &str = "Verification_SignatureMismatch";
const DECODING: &str = "Verification_PublicKeyDecodingFailed";
const NO_KEY_FITS: &str = "Verification_NoSuppliedKeyFits";

/// A meter with its own key.
struct Meter(&'static str, TestKey);

impl Meter {
    fn key_hex(&self) -> String {
        to_hex(&match self.1.algorithm {
            "ECDSA-secp256r1" => encode_ec_public_key_info("1.2.840.10045.3.1.7", &self.1.public()),
            "ECDSA-secp384r1" => encode_ec_public_key_info("1.3.132.0.34", &self.1.public()),
            _ => encode_public_key_info("1.3.101.112", None, &self.1.public()),
        })
    }
    fn key(&self, name: &str) -> InputFile {
        InputFile::new(name, self.key_hex())
    }
    /// A document that shows one value at the end, but signs another one.
    fn forged(&self, stop: u32, signed_stop: u32) -> String {
        let reading = |time: &str, code: &str, value: u32| json!({
            "TM": format!("2026-01-01T{time}:00,000+0100 S"), "TX": code, "RV": value, "RI": "01-00:01.08.00*FF", "RU": "kWh", "ST": "G",
        });
        let payload = |stop| stringify(&json!({
            "FV": "1.0", "GI": "GW", "GS": "GW-1", "GV": "1.0", "PG": "T1", "MV": "Test", "MM": "Meter", "MS": self.0, "MF": "1.0",
            "IS": true, "IT": "NONE", "ID": "", "RD": [reading("10:00", "B", 1), reading("10:30", "E", stop)],
        }));
        let algorithm = match self.1.algorithm {
            "ECDSA-secp256r1" => "ECDSA-secp256r1-SHA256",
            "ECDSA-secp384r1" => "ECDSA-secp384r1-SHA384",
            other => other,
        };
        let signature = json!({ "SA": algorithm, "SD": to_hex(&self.1.sign(payload(signed_stop).as_bytes())) });
        format!("OCMF|{}|{}", payload(stop), stringify(&signature))
    }
    fn file(&self, name: &str) -> InputFile {
        InputFile::new(name, self.forged(2, 2))
    }
}

/// On P-256, P-384, Ed25519, and another one on P-256.
fn meters() -> [Meter; 4] {
    [
        Meter("A", TestKey::new(11)), Meter("B", TestKey::of("ECDSA-secp384r1", 12)),
        Meter("C", TestKey::of("EdDSA-Ed25519", 13)), Meter("D", TestKey::new(14)),
    ]
}

fn verify(files: &[&InputFile]) -> Record {
    match Chargy::new(["en"]).verify(&files.iter().copied().cloned().collect::<Vec<_>>()) {
        Outcome::Record(record) => record,
        other => panic!("{other:?}"),
    }
}

fn signatures(files: &[&InputFile]) -> String {
    let record = verify(files);
    let signatures: Vec<_> = record.json.items("chargingSessions")
        .map(|session| session["verificationResult"]["dimensions"].str_at("signature").unwrap_or("-").to_string()).collect();
    signatures.join(" ")
}

fn status_and_codes(result: &Value) -> (String, String) {
    let codes: Vec<_> = result.items("errors").map(|error| error.str_at("code").unwrap_or("-")).collect();
    (result.str_at("status").unwrap_or("-").to_string(), codes.join(","))
}

/// The first reading of the first session.
fn reading(files: &[&InputFile]) -> (String, String) {
    status_and_codes(&verify(files).json["chargingSessions"][0]["measurements"][0]["values"][0]["result"])
}

fn session(files: &[&InputFile]) -> (String, String) {
    status_and_codes(&verify(files).json["chargingSessions"][0]["verificationResult"])
}

fn is(status: &str, codes: &[&str]) -> (String, String) {
    (status.into(), codes.join(","))
}

#[test]
fn every_document_finds_its_key_by_the_signature() {
    let [a, b, c, d] = meters();
    let documents = [a.file("one.ocmf"), b.file("two.ocmf"), c.file("three.ocmf")];
    let keys = [c.key("publicKey.txt"), a.key("two_publicKey.txt"), b.key("x-public-key.hex"), d.key("one_publicKey.txt")];
    let files: Vec<_> = documents.iter().chain(&keys).collect();
    assert_eq!(signatures(&files), "valid valid valid");
    assert_eq!(signatures(&keys.iter().chain(&documents).collect::<Vec<_>>()), "valid valid valid");
    assert_eq!(signatures(&keys.iter().rev().chain(&documents).collect::<Vec<_>>()), "valid valid valid");
    // The shown key is the one that fits.
    let record = stringify(&verify(&[&a.file("a.ocmf"), &b.key("a_publicKey.txt"), &a.key("b_publicKey.txt")]).json["chargingSessions"]);
    assert!(record.contains(&a.key_hex()) && !record.contains(&b.key_hex()));
}

#[test]
fn one_key_verifies_all_documents_of_its_meter() {
    let [a, ..] = meters();
    for name in ["publicKey.txt", "a_publicKey.txt", "meter_publicKey.txt"] {
        assert_eq!(signatures(&[&a.file("a.ocmf"), &a.key(name)]), "valid", "{name}");
        assert_eq!(signatures(&[&a.file("a.ocmf"), &InputFile::new("b.ocmf", a.forged(3, 3)), &a.key(name)]), "valid valid", "{name}");
    }
}

#[test]
fn a_changed_document_stays_invalid_and_names_both_reasons() {
    let [a, b, c, d] = meters();
    let changed = InputFile::new("a.ocmf", a.forged(9, 2));
    for keys in [
        vec![a.key("a_publicKey.txt")], vec![a.key("publicKey.txt")], vec![d.key("d_publicKey.txt"), a.key("a_publicKey.txt")],
        vec![d.key("d_publicKey.txt")],
    ] {
        let files: Vec<_> = std::iter::once(&changed).chain(&keys).collect();
        assert_eq!(signatures(&files), "invalid");
        assert_eq!(reading(&files), is("InvalidSignature", &[MISMATCH, NO_KEY_FITS]));
    }
    // A key for another algorithm does not hide that a fitting one was refused,
    // and all that is said is about one key.
    for (key_a, key_b) in [("1_publicKey.txt", "2_publicKey.txt"), ("2_publicKey.txt", "1_publicKey.txt"), ("1_publicKey.txt", "a_publicKey.txt")] {
        let record = verify(&[&changed, &a.key(key_a), &b.key(key_b)]);
        let session = &record.json["chargingSessions"][0];
        let result = &session["measurements"][0]["values"][0]["result"];
        assert_eq!(status_and_codes(result), is("InvalidSignature", &[MISMATCH, NO_KEY_FITS]), "{key_a} {key_b}");
        assert_eq!(result["errors"][1]["details"], "2");
        let shown = stringify(session);
        assert!(shown.contains(&a.key_hex()) && !shown.contains(&b.key_hex()), "{key_a} {key_b}");
    }
    assert_eq!(reading(&[&a.file("a.ocmf"), &b.key("b_publicKey.txt")]), is("InvalidPublicKey", &[DECODING, NO_KEY_FITS]));
    assert_eq!(reading(&[&a.file("a.ocmf"), &b.file("b.ocmf")]), is("PublicKeyNotFound", &[]));
    // A malformed signature is no question of the key.
    let malformed = InputFile::new("c.ocmf", format!("{}00\"}}", c.forged(2, 2).strip_suffix("\"}").unwrap()));
    assert_eq!(reading(&[&malformed, &c.key("c_publicKey.txt")]), is("InvalidSignature", &["Verification_SignatureMalformed"]));
}

/// A document with a signature that nobody made.
fn signed_by(signature: &Value) -> InputFile {
    let [a, ..] = meters();
    InputFile::new("a.ocmf", format!("OCMF|{}|{}", a.forged(2, 2).split('|').nth(1).unwrap(), stringify(signature)))
}

/// An exported record gives the same reason again.
#[test]
fn a_refused_key_is_kept() {
    let [_, b, ..] = meters();
    let (unknown, malformed) = ("Verification_UnknownSignatureFormat", "Verification_SignatureMalformed");
    for (algorithm, signature, status, code) in [
        ("EdDSA-Ed25519", "3006020101020101", "InvalidPublicKey", DECODING),
        ("ML-DSA-44", "3006020101020101", "InvalidPublicKey", DECODING),
        ("ECDSA-secp256r1-SHA256", "3006020101020101", "InvalidPublicKey", DECODING),
        ("ECDSA-brainpool256r1-SHA256", "3006020101020101", "UnknownSignatureFormat", unknown),
        ("RSA-PSS-2048", "3006020101020101", "UnknownSignatureFormat", unknown),
        ("ECDSA-secp256r1-SHA256", "aabb", "InvalidSignature", malformed),
    ] {
        let document = signed_by(&json!({ "SA": algorithm, "SD": signature }));
        let record = verify(&[&document, &b.key("publicKey.txt")]);
        let codes = if code == DECODING { vec![code, NO_KEY_FITS] } else { vec![code] };
        let result = &record.json["chargingSessions"][0]["measurements"][0]["values"][0]["result"];
        assert_eq!(status_and_codes(result), is(status, &codes), "{algorithm}");
        assert!(stringify(&record.json).contains(&b.key_hex()), "{algorithm}");
        assert_eq!(reading(&[&InputFile::new("record.chargy", stringify(&record.json))]), is(status, &[code]), "{algorithm}");
    }
}

#[test]
fn a_signature_that_cannot_be_checked_states_why() {
    let [a, ..] = meters();
    let key = a.key("publicKey.txt");
    let (ecdsa, der) = ("ECDSA-secp256r1-SHA256", "3006020101020101");
    let unknown = is("UnknownSignatureFormat", &["Verification_UnknownSignatureFormat"]);
    let malformed = is("InvalidSignature", &["Verification_SignatureMalformed"]);
    for (signature, expected) in [
        (json!({ "SA": "RSA-PSS-2048", "SD": "aabb" }), &unknown),
        (json!({ "SA": "RSA-PSS-2048", "SD": der }), &unknown),
        (json!({ "SA": null, "SD": der }), &unknown),
        (json!({ "SA": ecdsa, "SD": "aabb", "SE": "rot13" }), &unknown),
        (json!({ "SA": ecdsa, "SD": der, "SE": "rot13" }), &unknown),
        (json!({ "SA": "EdDSA-Ed25519", "SD": "aabb", "SE": "rot13" }), &unknown),
        (json!({ "SA": ecdsa, "SD": "aabb" }), &malformed),
        (json!({ "SA": ecdsa, "SD": 5 }), &malformed),
        (json!({ "SA": ecdsa, "SD": der, "SE": 5 }), &malformed),
        (json!({ "SA": "MLDSA44-Ed25519-SHA512", "SD": "aabb", "SE": "rot13" }), &malformed),
    ] {
        let document = signed_by(&signature);
        assert_eq!(&reading(&[&document]), expected, "{signature}");
        assert_eq!(&reading(&[&document, &key]), expected, "{signature}");
    }
}

#[test]
fn keys_are_only_tried_within_their_archive() {
    let [a, b, ..] = meters();
    let archive = |name: &str, files: [InputFile; 2]| InputFile::new(name, gzip(&tar(&files.each_ref().map(|file| (file.name.as_str(), file.data.as_slice())))));
    let second = archive("second.tar.gz", [b.file("b.ocmf"), a.key("a_publicKey.txt")]);
    let invalid = signatures(&[&archive("first.tar.gz", [a.file("a.ocmf"), b.key("b_publicKey.txt")]), &second]);
    assert!(invalid.split(' ').all(|signature| signature != "valid"), "{invalid}");
    assert!(signatures(&[&archive("first.tar.gz", [a.file("a.ocmf"), a.key("b_publicKey.txt")]), &second]).starts_with("valid "));
}

#[test]
fn too_many_combinations_need_the_name_of_the_document() {
    let [a, b, _, d] = meters();
    let document = a.file("a.ocmf");
    let foreign = b.key("x_publicKey.txt");
    // Two keys on one document and on those of the other file.
    let many = |documents: usize| InputFile::new("c.ocmf", "OCMF|".repeat(documents));
    let full = many(MAX_KEY_ATTEMPTS / 2);
    assert_eq!(reading(&[&document, &full, &foreign, &a.key("other_publicKey.txt")]), is("PublicKeyNotFound", &[]));
    assert_eq!(reading(&[&document, &full, &foreign, &a.key("a_publicKey.txt")]), is("ValidSignature", &[]));
    assert_eq!(reading(&[&document, &full, &foreign, &a.key("a_publicKey.txt"), &d.key("a_publicKey.txt")]), is("PublicKeyNotFound", &[]));
    assert_eq!(reading(&[&document, &many(MAX_KEY_ATTEMPTS / 2 - 1), &foreign, &a.key("other_publicKey.txt")]), is("ValidSignature", &[]));
}

#[test]
fn only_the_key_of_a_pcdf_document_is_compared() {
    let [_, b, c, d] = meters();
    let text = fixture_text("pcdf/pcdf-valid-session-01.pcdf");
    let point = text.split("(PK:").nth(1).unwrap().split(')').next().unwrap();
    let own = |name: &str| InputFile::new(name, format!("3059301306072a8648ce3d020106082a8648ce3d030107034200{point}"));
    let document = InputFile::new("a.pcdf", text.clone());
    for key in [d.key("d_publicKey.txt"), own("a_publicKey.txt"), own("publicKey.txt")] {
        assert_eq!(signatures(&[&document, &key]), "valid", "{}", key.name);
    }
    for other in [&b, &c, &d] {
        assert_eq!(signatures(&[&document, &other.key("a_publicKey.txt"), &own("a_publicKey.txt")]), "valid");
    }
    // A key without a name of its own belongs to the only document.
    for key in [d.key("a_publicKey.txt"), b.key("a_publicKey.txt"), d.key("publicKey.txt")] {
        let outcome = Chargy::new(["en"]).verify(&[document.clone(), key.clone()]);
        assert!(!matches!(outcome, Outcome::Record(record) if record.sessions().len() > 0), "{}", key.name);
    }
    assert_eq!(signatures(&[&document, &d.file("d.ocmf"), &d.key("publicKey.txt")]), "valid valid");
}

/// The key of the charging station as JSON, which can state an EVSE.
fn stated(evse: Option<Value>, value: Option<&str>) -> InputFile {
    let pem: String = fixture_text("ChargePoint/0024b1000002e300_2.pem").lines().filter(|line| !line.starts_with('-')).collect();
    let der = from_base64(&pem);
    let point = to_hex(&der[der.len() - 57..]);
    let mut key = json!({
        "@id": "key", "@context": "https://open.charging.cloud/contexts/publicKey+json", "algorithm": "secp224k1",
        "value": value.map_or(point.clone(), |start| if start.len() < 20 { start.into() } else { format!("{start}{}", &point[start.len()..]) }),
    });
    if let Some(evse) = evse {
        key["subject"] = json!({ "EVSEId": evse });
    }
    InputFile::new("key.chargy", stringify(&key))
}

#[test]
fn a_charge_point_session_finds_its_key_by_the_signature() {
    let [_, b, c, d] = meters();
    let payload = InputFile::new("payload.tar.bz2", fixture("ChargePoint/0024b1000002e300_2_123017065_payload.tar.bz2"));
    let right = InputFile::new("key.pem", fixture("ChargePoint/0024b1000002e300_2.pem"));
    let valid = is(Session::ValidSignature.as_str(), &[]);
    let others = [d.key("0024b1000002e300_2-publicKey.txt"), c.key("c_publicKey.txt"), b.key("b_publicKey.txt")];
    let [first, second, third] = &others;
    for files in [vec![&payload, &right], vec![&payload, first, second, third, &right], vec![&right, first, second, third, &payload]] {
        assert_eq!(session(&files), valid);
    }
    // A key that cannot be read, or whose coordinates are no point of the curve.
    for (value, codes) in [("aabb", &[][..]), ("0400000000000000000000", &[NO_KEY_FITS])] {
        let broken = stated(None, Some(value));
        assert_eq!(session(&[&payload, &broken, &right]), valid, "{value}");
        assert_eq!(session(&[&payload, &broken]), is("InvalidSignature", codes), "{value}");
    }
    assert_eq!(session(&[&payload, first]), is("InvalidSignature", &[NO_KEY_FITS]));
    let refused = verify(&[&payload, first, second, third]);
    assert_eq!(refused.json["chargingSessions"][0]["verificationResult"]["errors"][0]["details"], "2");
    // A key that states another EVSE itself is not tried, and one for another
    // algorithm only means that the key is missing.
    assert_eq!(session(&[&payload, &stated(Some("0024b1000002e300_2".into()), None)]), valid);
    assert_eq!(session(&[&payload, &stated(None, None)]), valid);
    for key in [stated(Some("0024b1000002e300_1".into()), None), stated(Some(Value::Null), None), c.key("c_publicKey.txt")] {
        assert_eq!(session(&[&payload, &key]), is("PublicKeyNotFound", &[]));
    }
}

/// A record can state several keys for a document. They are supplied ones as well.
#[test]
fn several_stored_keys_are_tried_like_key_files() {
    let [a, b, ..] = meters();
    let stored = |document: String, keys: &[&Meter]| {
        let mut record = verify(&[&InputFile::new("a.ocmf", document), &a.key("a_publicKey.txt")]).json;
        for reading in record["chargingSessions"][0]["measurements"][0]["values"].as_array_mut().unwrap() {
            reading["ocmfDocument"]["publicKey"] = keys.iter().map(|meter| meter.key_hex()).collect::<Vec<_>>().into();
            reading["ocmfDocument"]["publicKeyEncoding"] = "hex".into();
        }
        reading(&[&InputFile::new("record.chargy", stringify(&parse(&stringify(&record)).unwrap()))])
    };
    assert_eq!(stored(a.forged(2, 2), &[&b, &a]), is("ValidSignature", &[]));
    assert_eq!(stored(a.forged(9, 2), &[&b, &a]), is("InvalidSignature", &[MISMATCH, NO_KEY_FITS]));
    assert_eq!(stored(a.forged(2, 2), &[&b]), is("InvalidPublicKey", &[DECODING, NO_KEY_FITS]));
}
