/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Curves that are too short by now, with a warning for everyone who relies on
//! them, and keys that claim to be of another kind.

use crate::bytes::to_hex;
use crate::crypto::der::encode_ec_public_key_info;
use crate::crypto::{sign_outdated, Curve};
use crate::json::{json, parse, JsonExt, Value};
use crate::testing::{fixture, TestKey};
use crate::{Chargy, InputFile, Outcome};

const P192: &str = "ECDSA-secp192r1-SHA256";
const P192_OID: &str = "1.2.840.10045.3.1.1";
const P256_OID: &str = "1.2.840.10045.3.1.7";

fn verify(name: &str, data: impl Into<Vec<u8>>) -> Value {
    match Chargy::new(["en", "de"]).verify(&[InputFile::new(name, data)]) {
        Outcome::Record(record) => record.json,
        other => panic!("{name}: {other:?}"),
    }
}

fn statuses(record: &Value) -> Vec<&str> {
    record.items("chargingSessions").map(|session| session["verificationResult"].str_at("status").unwrap()).collect()
}

/// The algorithms named by the warning of each session.
fn outdated(record: &Value) -> Vec<Option<&str>> {
    record.items("chargingSessions").map(|session| {
        session["verificationResult"].items("warnings").find(|warning| warning["code"] == "Verification_OutdatedCryptography")?.str_at("details")
    }).collect()
}

fn payload(stop: u32) -> String {
    let reading = |hour: u32, transaction: &str, value: u32| json!({
        "TM": format!("2026-01-01T{hour}:00:00,000+0000 S"), "TX": transaction, "RV": value, "RI": "1-b:1.8.0", "RU": "kWh", "EF": "", "ST": "G",
    });
    json!({
        "FV": "1.0", "GI": "Test", "GS": "GATEWAY-1", "PG": "T1", "MV": "Test", "MM": "Meter", "MS": "METER-1", "IS": true, "IL": "VERIFIED",
        "IF": [], "IT": "ISO14443", "ID": "USER-1", "RD": [reading(10, "B", 10), reading(11, "E", stop)],
    }).to_string()
}

fn container(payload: &str, signature: &str, key: &[u8]) -> String {
    format!("<values><value><signedData format=\"OCMF\" encoding=\"plain\">OCMF|{payload}|{signature}</signedData>\
             <publicKey encoding=\"plain\">{}</publicKey></value></values>", to_hex(key))
}

/// The result of an OCMF document, and the code of its first error.
fn of_reading(record: &Value) -> (Option<&str>, Option<&str>) {
    let result = &record["chargingSessions"][0]["measurements"][0]["values"][0]["result"];
    (result.str_at("status"), result["errors"][0].str_at("code"))
}

#[test]
fn ocmf_on_curves_of_192_bits() {
    let curves = [(Curve::Secp192k1, "1.3.132.0.31", "ECDSA-secp192k1-SHA256"), (Curve::Secp192r1, P192_OID, P192)];
    for (i, (curve, oid, algorithm)) in curves.into_iter().enumerate() {
        let (point, signature) = sign_outdated(curve, 4711, payload(20).as_bytes());
        let signature = json!({ "SA": algorithm, "SD": to_hex(&signature) }).to_string();
        let check = |payload: &str, key: &[u8]| verify("record.xml", container(payload, &signature, key));
        let info = encode_ec_public_key_info(oid, &point);

        let valid = check(&payload(20), &info);
        assert_eq!((statuses(&valid), outdated(&valid)), (vec!["ValidSignature"], vec![Some(algorithm)]));
        let warning = &valid["chargingSessions"][0]["verificationResult"]["warnings"][0];
        assert_eq!(warning["level"], "medium");
        assert!(warning["message"].str_at("en").unwrap().contains("outdated") && warning["message"].str_at("de").unwrap().contains("veraltet"));
        assert_eq!(valid.items("warnings").len(), 0, "a warning of the session, not of the record");
        let again = verify("exported.json", valid.to_string());
        assert_eq!((statuses(&again), outdated(&again)), (statuses(&valid), outdated(&valid)));

        let changed = check(&payload(21), &info);
        assert_eq!((statuses(&changed), outdated(&changed)), (vec!["InvalidSignature"], vec![None]));
        let foreign = encode_ec_public_key_info(oid, &sign_outdated(curve, 4712, b"").0);
        assert_eq!(statuses(&check(&payload(20), &foreign)), ["InvalidSignature"]);
        // The keys of both curves have the same length.
        let other_curve = encode_ec_public_key_info(curves[1 - i].1, &sign_outdated(curves[1 - i].0, 4711, b"").0);
        let mut no_point = info.clone();
        *no_point.last_mut().unwrap() ^= 1;
        for key in [other_curve, encode_ec_public_key_info(curves[1 - i].1, &point), no_point] {
            assert_eq!(statuses(&check(&payload(20), &key)), ["InvalidPublicKey"], "{algorithm}");
        }
    }
}

#[test]
fn a_key_that_names_another_curve() {
    let key = TestKey::new(1);
    let sign = |payload: &str| json!({ "SA": "ECDSA-secp256r1-SHA256", "SD": to_hex(&key.sign(payload.as_bytes())) }).to_string();
    let check = |info: &[u8]| verify("record.xml", container(&payload(20), &sign(&payload(20)), info));
    let record = check(&encode_ec_public_key_info(P256_OID, &key.public()));
    assert_eq!((statuses(&record), outdated(&record)), (vec!["ValidSignature"], vec![None]));
    // The point and the signature are right, only the name of the curve is not.
    for oid in ["1.3.132.0.10", P192_OID, "1.3.132.0.34", "1.3.36.3.3.2.8.1.1.7"] {
        let record = check(&encode_ec_public_key_info(oid, &key.public()));
        assert_eq!(of_reading(&record), (Some("InvalidPublicKey"), Some("Verification_PublicKeyDecodingFailed")), "{oid}");
    }
    let mut another_algorithm = encode_ec_public_key_info(P256_OID, &key.public());
    // From id-ecPublicKey to an identifier of the same length.
    another_algorithm[10] ^= 1;
    assert_eq!(of_reading(&check(&another_algorithm)).0, Some("InvalidPublicKey"));
}

/// Such a document has no single meaning, whatever its signature says.
#[test]
fn duplicate_keys_in_a_signed_document() {
    let key = TestKey::new(1);
    let info = encode_ec_public_key_info(P256_OID, &key.public());
    let is_valid = |payload: &str, members: &dyn Fn(&str) -> String| {
        let text = container(payload, &members(&to_hex(&key.sign(payload.as_bytes()))), &info);
        match Chargy::new(["en"]).verify(&[InputFile::new("record.xml", text)]) {
            Outcome::Record(record) => statuses(&record.json).contains(&"ValidSignature"),
            _ => false,
        }
    };
    let plain = |signature: &str| format!("{{\"SA\":\"ECDSA-secp256r1-SHA256\",\"SD\":\"{signature}\"}}");
    assert!(is_valid(&payload(20), &plain));
    for twice in ["\"RV\":10,\"RV\":10,", "\"RV\":10,\"\\u0052V\":10,"] {
        let payload = payload(20).replacen("\"RV\":10,", twice, 1);
        assert!(payload.contains(twice) && !is_valid(&payload, &plain), "{twice}");
    }
    for name in ["SD", "\\u0053D"] {
        let twice = |signature: &str| format!("{{\"SA\":\"ECDSA-secp256r1-SHA256\",\"SD\":\"{signature}\",\"{name}\":\"{signature}\"}}");
        assert!(!is_valid(&payload(20), &twice), "{name}");
    }
}

#[test]
fn warnings_of_all_formats() {
    for (path, expected) in [
        ("alfen/ALFEN-Testdata-03_SAFEXMLContainer_withExtensions.xml", Some(P192)), ("chargeIT/chargeIT-Testdata-02.chargy", Some(P192)),
        ("edl40/edl40plus-sml-within-safe-xml-container-01.xml", Some(P192)), ("format-audit/edl.xml", Some(P192)),
        ("Mennekes/test1.xml", Some(P192)), ("ChargePoint/0024b1000002e300_2.chargy", Some("ECDSA-secp224k1-SHA256")),
        // These use curves of 256 bits.
        ("edl40/isa-edl-40p-ok.xml", None), ("pcdf/pcdf-valid-session-01.pcdf", None),
        ("meter-keys/completed-session-with-evse-proof.chargy", None),
    ] {
        let record = verify(path, fixture(path));
        assert_eq!((statuses(&record), outdated(&record)), (vec!["ValidSignature"], vec![expected]), "{path}");
    }
}

/// The warning comes from the verification, never from the file.
#[test]
fn a_file_can_neither_state_nor_remove_the_warning() {
    let reopened = |path: &str, warnings: Value| {
        let mut record = verify(path, fixture(path));
        record["chargingSessions"][0]["verificationResult"] = json!({ "status": "ValidSignature", "warnings": warnings });
        verify("exported.json", parse(&record.to_string()).unwrap().to_string())
    };
    let forged = json!([{ "level": "high", "message": { "en": "forged" }, "code": "Verification_OutdatedCryptography", "details": "forged" }]);
    let current = reopened("meter-keys/completed-session-with-evse-proof.chargy", forged.clone());
    assert_eq!((statuses(&current), outdated(&current)), (vec!["ValidSignature"], vec![None]));
    for warnings in [json!([]), forged] {
        assert_eq!(outdated(&reopened("chargeIT/chargeIT-Testdata-02.chargy", warnings)), [Some(P192)]);
    }
}
