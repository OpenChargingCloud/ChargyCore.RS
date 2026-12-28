/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use vanaheimr_cose::ecdsa::{ec2_public_key_for, ecdsa_sign};
use vanaheimr_cose::eddsa::{eddsa_public_key_for, eddsa_sign};
use vanaheimr_cose::mldsa::{mldsa_public_key_for, mldsa_sign, MldsaParam};
use vanaheimr_cose::CoseCurve;

use super::*;
use crate::bytes::{sha256, sha384, sha512, to_base64, to_hex};
use crate::crypto::composite::tests::{der, sign as sign_composite};
use crate::crypto::der::encode_ec_public_key_info;
use crate::json::{parse as json_of, ObjectBuilder};
use crate::{Chargy, InputFile, Outcome, Record};

const P256: &str = "1.2.840.10045.3.1.7";

type Reading<'a> = (&'a str, &'a str, f64, &'a str);

fn key() -> String {
    to_hex(&encode_ec_public_key_info(P256, &ec2_public_key_for(CoseCurve::P256, &[7; 32]).unwrap()))
}

fn payload(counter: &str, readings: &[Reading<'_>], fields: Value) -> String {
    let readings: Vec<Value> = readings.iter().map(|(time, transaction, value, obis)| ObjectBuilder::new()
        .set("TM", format!("2026-01-01T{time}:00,000+0000 S"))
        .opt("TX", (!transaction.is_empty()).then_some(*transaction))
        .set("RV", crate::json::number(*value)).set("RI", *obis).set("RU", "kWh").set("EF", "").set("ST", "G").build()).collect();
    let mut payload = json!({
        "FV": "1.0", "GI": "Test", "GS": "GATEWAY-1", "PG": counter, "MV": "Test", "MM": "Meter", "MS": "METER-1",
        "IS": true, "IL": "VERIFIED", "IF": [], "IT": "ISO14443", "ID": "USER-1", "RD": readings,
    });
    for (name, value) in fields.as_object().into_iter().flatten() {
        payload[name] = value.clone();
    }
    stringify(&payload)
}

fn sign(payload: &str) -> String {
    let signature = der(&ecdsa_sign(CoseCurve::P256, &sha256(payload.as_bytes()), &[7; 32]).unwrap());
    format!("OCMF|{payload}|{}", json!({ "SA": "ECDSA-secp256r1-SHA256", "SD": to_hex(&signature) }))
}

/// What a meter signs with this counter. All times are of one day.
fn signed(counter: &str, readings: &[(&str, &str, f64)]) -> String {
    let readings: Vec<Reading<'_>> = readings.iter().map(|(time, code, value)| (*time, *code, *value, "1-b:1.8.0")).collect();
    sign(&payload(counter, &readings, json!({})))
}

fn parse_with(documents: &[&str], keys: &[&str], encoding: Option<&str>, container: Value) -> Parsed {
    let keys: Vec<_> = keys.iter().map(|key| ExternalKey { value: Some(*key), encoding }).collect();
    parse_all(&I18n::new(["en"]), documents, &keys, &container)
}

fn read(documents: &[&str]) -> Record {
    match parse_with(documents, &[&key()], Some("hex"), Value::Null) {
        Parsed::Record(record) => record,
        _ => panic!("expected a record"),
    }
}

fn failure(documents: &[&str]) -> String {
    match parse_with(documents, &[&key()], Some("hex"), Value::Null) {
        Parsed::Failed(failure) => failure.message.map_or("-".into(), |message| message["en"].as_str().unwrap().into()),
        _ => panic!("expected a failure"),
    }
}

fn verified(documents: &[&str]) -> Value {
    Chargy::new(["en"]).verify_record(&read(documents)).unwrap().json
}

/// As if the record was stored as a file and opened again.
fn reopened(record: &Value) -> Value {
    match Chargy::new(["en"]).verify(&[InputFile::new("record.json", stringify(record))]) {
        Outcome::Record(record) => record.json,
        _ => panic!("expected a record"),
    }
}

fn shown(record: &Value) -> Vec<Vec<String>> {
    record.items("chargingSessions").map(|session| session.items("measurements").flat_map(|series| series.items("values"))
        .map(|reading| format!("{} {}", reading.str_at("transaction").unwrap_or("-"), reading.str_at("value").unwrap())).collect()).collect()
}

fn of_sessions<'a>(record: &'a Value, path: &str) -> Vec<&'a str> {
    record.items("chargingSessions").map(|session| session.pointer(path).and_then(Value::as_str).unwrap_or("-")).collect()
}

fn statuses(record: &Value) -> Vec<&str> {
    of_sessions(record, "/verificationResult/status")
}

fn completeness(record: &Value) -> Vec<&str> {
    of_sessions(record, "/verificationResult/dimensions/completeness")
}

fn result(parsed: &Parsed) -> (&str, &str) {
    let Parsed::Record(record) = parsed else { panic!("expected a record") };
    let result = &record.json["chargingSessions"][0]["measurements"][0]["values"][0]["result"];
    (result["status"].as_str().unwrap(), result["errors"][0]["code"].as_str().unwrap_or("-"))
}

#[test]
fn sessions_of_one_file() {
    let one = signed("T1", &[("10:00", "B", 10.0), ("11:00", "E", 20.0)]);
    let two = signed("T2", &[("12:00", "B", 50.0), ("13:00", "E", 55.0)]);
    let record = verified(&[&one, &two]);
    assert_eq!(shown(&record), [["B 10", "E 20"], ["B 50", "E 55"]]);
    assert_eq!(statuses(&record), ["ValidSignature"; 2]);
    assert_eq!(completeness(&record), ["complete"; 2]);
    assert_eq!((&record["begin"], &record["end"]), (&json!("2026-01-01T10:00:00.000+00:00"), &json!("2026-01-01T13:00:00.000+00:00")));
    assert_eq!(record["contract"]["@id"], "USER-1");
    assert!(record.get("contracts").is_none());
    let ids = of_sessions(&record, "/@id");
    assert_eq!(ids, [read(&[&one]).json["chargingSessions"][0]["@id"].as_str().unwrap(), read(&[&two]).json["@id"].as_str().unwrap()]);
    let again = reopened(&record);
    assert_eq!((shown(&again), statuses(&again)), (shown(&record), statuses(&record)));

    // Each session is verified on its own.
    let forged = verified(&[&one, &two.replace("\"RV\":55", "\"RV\":95")]);
    assert_eq!(statuses(&forged), ["ValidSignature", "InvalidSignature"]);

    // No contract and no tariff describes the sessions of another user.
    let of = |counter: &str, times: [&str; 2], fields| sign(&payload(counter, &[(times[0], "B", 1.0, "1-b:1.8.0"), (times[1], "E", 2.0, "1-b:1.8.0")], fields));
    let record = read(&[&of("T2", ["12:00", "13:00"], json!({ "ID": "USER-2", "TT": "two" })), &of("T1", ["10:00", "11:00"], json!({ "TT": "one" }))]).json;
    assert!(record.get("contract").is_none() && record["ocmf"].get("tariffText").is_none());
    assert_eq!(record["contracts"].as_array().unwrap().iter().map(|contract| &contract["@id"]).collect::<Vec<_>>(), ["USER-2", "USER-1"]);
    assert_eq!(record["chargingTariffs"], json!([{ "@id": "two" }, { "@id": "one" }]));
    assert_eq!((&record["ocmf"]["meterSerial"], &record["begin"]), (&json!("METER-1"), &json!("2026-01-01T10:00:00.000+00:00")));
}

#[test]
fn documents_of_a_transaction() {
    let sessions = |documents: &[String]| shown(&read(&documents.iter().map(String::as_str).collect::<Vec<_>>()).json);
    let doc = |counter: &str, time, code, value| signed(counter, &[(time, code, value)]);
    let (b1, e1) = (doc("T9", "10:00", "B", 10.0), doc("T10", "11:00", "E", 20.0));
    let (b2, e2) = (doc("T11", "12:00", "B", 50.0), doc("T12", "13:00", "R", 55.0));
    assert_eq!(sessions(&[b1.clone(), e1.clone(), b2.clone(), e2.clone()]), [["B 10", "E 20"], ["B 50", "R 55"]]);
    assert_eq!(sessions(&[b2.clone(), b1.clone(), e2.clone(), e1.clone()]), [["B 50", "R 55"], ["B 10", "E 20"]]);
    assert_eq!(sessions(&[e2, b1.clone(), e1, b2]), [["R 55", "B 50"], ["B 10", "E 20"]]);
    // A clock that was never set.
    let at = |counter, code, value| doc(counter, "00:00", code, value);
    assert_eq!(sessions(&[at("T1", "B", 10.0), at("T2", "E", 20.0), at("T3", "B", 50.0), at("T4", "E", 55.0)]), [["B 10", "E 20"], ["B 50", "E 55"]]);
    // The start reading is signed again together with the end.
    let whole = |counter| signed(counter, &[("10:00", "B", 10.0), ("11:00", "E", 20.0)]);
    assert_eq!(sessions(&[b1.clone(), whole("T10")]), [["B 10", "B 10", "E 20"]]);
    assert_eq!(sessions(&[doc("T1", "10:00", "B", 10.0), doc("T2", "11:00", "E", 20.0), whole("T3")]).len(), 1);
    // The begin of the second session is missing.
    let rest = signed("T3", &[("12:30", "C", 52.0), ("13:00", "E", 55.0)]);
    assert_eq!(completeness(&verified(&[&whole("T1"), &rest])), ["complete", "incomplete"]);
    // Some vendors repeat the counter.
    let same = [("10:00", "B", 10.0), ("11:00", "E", 20.0), ("12:00", "B", 50.0), ("13:00", "E", 55.0)].map(|(time, code, value)| doc("T7", time, code, value));
    assert_eq!(sessions(&same), [["B 10", "E 20"], ["B 50", "E 55"]]);
    let fiscal = signed("F1", &[("11:30", "", 30.0)]);
    assert_eq!(sessions(&[whole("T1"), fiscal.clone()]), [["B 10", "E 20", "- 30"]]);
    assert_eq!(sessions(&[whole("T1"), fiscal, rest]), [vec!["B 10", "E 20"], vec!["- 30"], vec!["C 52", "E 55"]]);
}

#[test]
fn unreadable_data_is_reported() {
    let good = signed("T1", &[("10:00", "B", 10.0), ("11:00", "E", 20.0)]);
    let next = signed("T2", &[("12:00", "B", 50.0), ("13:00", "E", 55.0)]);
    let unsigned = &next[..next.rfind('|').unwrap()];
    let codes = |documents: &[&str]| read(documents).json.items("errors").map(|error| error["code"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    let unread = ["OCMF_RECORDS_UNREADABLE"];
    let old = sign(&payload("T2", &[("12:00", "B", 50.0, "1-b:1.8.0")], json!({ "FV": "9.9" })));
    for documents in [&[&good[..], &old][..], &[&good, unsigned], &[&good, "garbage"], &[&format!("{good}\n{unsigned}")]] {
        assert_eq!(codes(documents), unread);
        assert_eq!(shown(&read(documents).json), [["B 10", "E 20"]]);
    }
    let (first, second) = good.split_at(good.find("}|{").unwrap() + 1);
    for documents in [&[&good[..]][..], &[&format!("{good}\n{next}")], &[&format!("Your receipt:\n{good}\n"), " "], &[first, second]] {
        assert!(codes(documents).is_empty(), "{documents:?}");
    }
}

#[test]
fn pagination_shows_missing_documents() {
    let (begin, end) = (signed("T4", &[("10:00", "B", 10.0)]), signed("T6", &[("11:00", "E", 20.0)]));
    let between = |counter, code| signed(counter, &[("10:30", code, 15.0)]);
    for (between, expected) in [(between("T5", "C"), "complete"), (between("T5", ""), "not-evaluated"), (between("F5", ""), "incomplete")] {
        assert_eq!(completeness(&verified(&[&begin, &between, &end])), [expected]);
    }
    let gap = verified(&[&begin, &end]);
    assert_eq!((statuses(&gap), completeness(&gap)), (vec!["ValidSignature"], vec!["incomplete"]));
}

#[test]
fn single_reading_of_a_further_register() {
    let further = "1-b:1.9.0";
    let session = |readings: &[Reading<'_>]| sign(&payload("T1", readings, json!({})));
    let (begin, end) = (("10:00", "B", 10.0, "1-b:1.8.0"), ("11:00", "E", 20.0, "1-b:1.8.0"));
    let document = session(&[begin, end, ("11:00", "E", 0.5, further)]);
    assert_eq!(statuses(&verified(&[&document])), ["ValidSignature"]);
    assert_eq!(statuses(&verified(&[&document.replace("\"RV\":0.5", "\"RV\":7")])), ["InvalidSignature"]);
    assert_eq!(statuses(&verified(&[&session(&[begin, ("11:00", "E", 0.0, further)])])), ["AtLeastTwoMeasurementsRequired"]);

    // A reading that was removed from the file, also from the copy of the
    // payload in it.
    let mut stored = verified(&[&session(&[begin, end, ("10:00", "B", 1.0, further), ("11:00", "E", 2.0, further)])]);
    assert_eq!(statuses(&stored), ["ValidSignature"]);
    let values = stored["chargingSessions"][0]["measurements"][1]["values"].as_array_mut().unwrap();
    values.remove(0);
    values[0]["ocmfDocument"]["payload"]["RD"].as_array_mut().unwrap().remove(2);
    let again = reopened(&stored);
    assert_eq!((statuses(&again), completeness(&again)), (vec!["AtLeastTwoMeasurementsRequired"], vec!["incomplete"]));
}

#[test]
fn stored_records_are_verified_against_their_documents() {
    let record = verified(&[&signed("T1", &[("10:00", "B", 10.0), ("11:00", "E", 20.0)])]);
    let changed = |path: &str, value: Value| {
        let mut record = record.clone();
        *record.pointer_mut(&format!("/chargingSessions/0/measurements/0/values/1/{path}")).unwrap() = value;
        statuses(&reopened(&record))[0].to_string()
    };
    assert_eq!(changed("value", json!("20.0")), "ValidSignature");
    assert_eq!(changed("result", json!({ "status": "InvalidSignature" })), "ValidSignature");
    for (path, value) in [("value", json!("30")), ("timestamp", json!("2026-01-01T12:00:00.000+00:00")), ("transaction", json!("L")), ("status", json!("X"))] {
        assert_eq!(changed(path, value), "InvalidMeasurement", "{path}");
    }
    let raw = record["chargingSessions"][0]["measurements"][0]["values"][1]["ocmfDocument"]["raw"].as_str().unwrap();
    assert_eq!(changed("ocmfDocument/raw", raw.replace("20", "30").into()), "InvalidSignature");
    assert_eq!(changed("ocmfDocument/raw", "OCMF|".into()), "InvalidSignature");
    assert_eq!(changed("ocmfDocument/publicKey", "00".into()), "InvalidPublicKey");

    // The status that the record states is not shown when there is no key.
    let mut without_key = record.clone();
    for reading in without_key["chargingSessions"][0]["measurements"][0]["values"].as_array_mut().unwrap() {
        assert_eq!(reading["ocmfDocument"]["validationStatus"], "ValidSignature");
        reading["ocmfDocument"]["publicKey"] = json!([]);
    }
    let again = reopened(&without_key);
    assert_eq!(statuses(&again), ["Unvalidated"]);
    assert_eq!(again["chargingSessions"][0]["measurements"][0]["values"][0]["ocmfDocument"]["validationStatus"], "Unvalidated");
}

#[test]
fn payloads_with_errors() {
    let good = payload("T1", &[("10:00", "B", 10.0, "1-b:1.8.0")], json!({}));
    let mut good = json_of(&good).unwrap();
    good["RD"][0]["CL"] = json!(0);
    assert_eq!(read(&[&sign(&stringify(&good))]).json["chargingSessions"].as_array().unwrap().len(), 1);
    for (path, value, message) in [
        ("/FV", json!("2.0"), "Unknown OCMF version!"),
        ("/PG", json!("X1"), "The given OCMF data does not have a valid transaction type!"),
        ("/PG", json!("Tx"), "The given OCMF data does not have a valid pagination counter!"),
        ("/PG", json!(1), "-"), ("/IS", json!(1), "-"), ("/IF", json!([1]), "-"), ("/MS", json!(5), "-"),
        ("/RD", json!([]), "Each OCMF data set must have at least one meter reading!"),
        ("/RD/0/TM", json!("2026-01-01T10:00:00,000+0000"), "The given OCMF meter value does not have a valid time format!"),
        ("/RD/0/TM", json!("2026-01-01T10:00:00,000+0000 X"), "The given OCMF meter value does not have a valid time sync format!"),
        ("/RD/0/TX", json!("Q"), "The given OCMF meter value does not have a valid transaction type!"),
        ("/RD/0/RU", json!("Joule"), "The given OCMF meter value does not have a valid current type!"),
    ] {
        let mut payload = good.clone();
        *payload.pointer_mut(path).unwrap() = value;
        assert_eq!(failure(&[&sign(&stringify(&payload))]), message, "{path}");
    }
    assert!(failure(&[]).starts_with("The given OCMF data could not be parsed"));
    let many = format!("OCMF|{{\"RD\":[{}0]}}|{{}}", "0,".repeat(20_000));
    assert!(failure(&[&many]).contains("Too many meter readings"));
}

#[test]
fn versions_and_the_place_of_the_session() {
    let readings = [("10:00", "B", 10.0, "1-b:1.8.0"), ("11:00", "E", 20.0, "1-b:1.8.0")];
    let old = json!({ "FV": "0.1", "GI": null, "VI": "ABL", "VV": "1.4p3", "IS": "VERIFIED" });
    assert_eq!(read(&[&sign(&payload("T1", &readings, old))]).json["ocmf"]["gatewayInformation"], "ABL");

    let container = json!({ "chargingStations": [
        { "@id": "BOX1", "address": { "city": "Jena" }, "firmware": { "version": "old" }, "EVSEs": [{
            "@id": "DE*GEF*E1*1",
            "energyMeters": [{ "@id": "?", "manufacturer": { "name": "?", "url": "https://example.org" }, "hardware": { "revision": "r1" } }],
            "connectors": [{ "@id": "2", "type": "CCS", "cable": { "length": 5, "resistance": 1 } }],
        }] },
        { "@id": "BOX2" },
    ] });
    let fields = json!({ "FV": "1.4", "CF": "F42", "CT": "CBIDC", "CI": "BOX1 2", "LC": { "LN": "cable", "LI": 7, "LR": 12, "LU": "mOhm" } });
    let documents = [sign(&payload("T1", &readings, fields))];
    let Parsed::Record(record) = parse_with(&[&documents[0]], &[&key()], None, container) else { panic!("expected a record") };
    let session = &record.json["chargingSessions"][0];
    assert_eq!(session["chargingStation"]["firmware"], json!({ "version": "F42" }));
    assert_eq!((&session["chargingStationId"], &session["EVSEId"], &session["ConnectorId"]), (&json!("BOX1"), &json!("DE*GEF*E1*1"), &json!("2")));
    assert_eq!(session["EVSE"]["energyMeters"][0], json!({
        "@id": "METER-1", "manufacturer": { "name": "Test", "url": "https://example.org" }, "hardware": { "revision": "r1" },
        "model": { "name": "Meter" }, "firmware": {},
    }));
    assert_eq!(session["Connector"], json!({ "@id": "2", "type": "CCS", "cable": {
        "length": 5, "resistance": 12, "lossCompensation": "cable", "lossCompensationId": "7", "resistanceUnit": "mOhm",
    } }));
    assert_eq!(record.json["chargingStations"].as_array().unwrap().len(), 2);
}

#[test]
fn signature_algorithms() {
    let message = payload("T1", &[("10:00", "B", 10.0, "1-b:1.8.0"), ("11:00", "E", 20.0, "1-b:1.8.0")], json!({}));
    let bytes = message.as_bytes();
    let ecdsa = |curve, oid, hash: Vec<u8>, seed: &[u8]| (
        der(&ecdsa_sign(curve, &hash, seed).unwrap()),
        encode_ec_public_key_info(oid, &ec2_public_key_for(curve, seed).unwrap()),
    );
    let (p384, p521) = ("1.3.132.0.34", "1.3.132.0.35");
    let mut cases = vec![
        ("ECDSA-secp256r1-SHA256", ecdsa(CoseCurve::P256, P256, sha256(bytes), &[7; 32])),
        ("ECDSA-secp256k1-SHA256", ecdsa(CoseCurve::Secp256k1, "1.3.132.0.10", sha256(bytes), &[7; 32])),
        ("ECDSA-secp384r1-SHA256", ecdsa(CoseCurve::P384, p384, sha256(bytes), &[7; 48])),
        ("ECDSA-secp384r1-SHA384", ecdsa(CoseCurve::P384, p384, sha384(bytes), &[7; 48])),
        ("ECDSA-secp521r1-SHA512", ecdsa(CoseCurve::P521, p521, sha512(bytes), &[1; 66])),
        ("EdDSA-Ed25519", (eddsa_sign(CoseCurve::Ed25519, bytes, &[7; 32]).unwrap(), eddsa_public_key_for(CoseCurve::Ed25519, &[7; 32]).unwrap())),
        ("EdDSA-Ed448", (eddsa_sign(CoseCurve::Ed448, bytes, &[7; 57]).unwrap(), eddsa_public_key_for(CoseCurve::Ed448, &[7; 57]).unwrap())),
        ("ML-DSA-44", (mldsa_sign(MldsaParam::MlDsa44, bytes, &[7; 32], &[]).unwrap(), mldsa_public_key_for(MldsaParam::MlDsa44, &[7; 32]).unwrap())),
    ];
    for name in ["MLDSA44-Ed25519-SHA512", "MLDSA65-Ed25519-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA87-ECDSA-P384-SHA512", "MLDSA87-Ed448-SHAKE256"] {
        cases.push((name, sign_composite(name, bytes)));
    }
    for (name, (signature, key)) in cases {
        let document = |message: &str, signature: Value| format!("OCMF|{message}|{signature}");
        let hex = document(&message, json!({ "SA": name, "SD": to_hex(&signature) }));
        let base64 = document(&message, json!({ "SA": name, "SE": "base64", "SD": to_base64(&signature) }));
        for (document, key, encoding) in [(&hex, to_hex(&key), Some("hex")), (&hex, to_hex(&key), None), (&base64, to_base64(&key), Some("base64")),
                                          (&base64, to_base64(&key), None)] {
            assert_eq!(result(&parse_with(&[document], &[&key], encoding, Value::Null)), ("ValidSignature", "-"), "{name} {encoding:?}");
        }
        let changed = hex.replace("\"RV\":20", "\"RV\":21");
        assert_eq!(result(&parse_with(&[&changed], &[&to_hex(&key)], None, Value::Null)), ("InvalidSignature", "Verification_SignatureMismatch"), "{name}");
        // The key of another algorithm.
        let foreign = parse_with(&[&hex], &["302a300506032b656e032100"], Some("hex"), Value::Null);
        assert!(matches!(result(&foreign).0, "InvalidPublicKey" | "InvalidSignature"), "{name}");
        // Several keys.
        let keys = [&super::tests::key()[..], &to_hex(&key)];
        assert_eq!(result(&parse_with(&[&hex], &keys, Some("hex"), Value::Null)).0, "ValidSignature", "{name}");
    }
    for (signature, status) in [
        (json!({ "SA": "RSA", "SD": "3006020101020101" }), "UnknownSignatureFormat"),
        (json!({ "SA": "ECDSA-brainpool256r1-SHA256", "SD": "3006020101020101" }), "UnknownSignatureFormat"),
        (json!({ "SE": "rot13", "SD": "3006020101020101" }), "UnknownSignatureFormat"),
        (json!({ "SD": "3006" }), "InvalidSignature"), (json!({}), "InvalidSignature"),
        (json!({ "SD": "3006020101020101" }), "InvalidSignature"),
    ] {
        assert_eq!(result(&parse_with(&[&format!("OCMF|{message}|{signature}")], &[&key()], None, Value::Null)).0, status, "{signature}");
    }
    assert_eq!(result(&parse_with(&[&sign(&message)], &[], None, Value::Null)).0, "PublicKeyNotFound");
}

fn documents(xml: &str) -> Vec<&str> {
    xml.split("OCMF|").skip(1).map(|text| {
        let end = text.find('<').unwrap();
        &xml[text.as_ptr() as usize - xml.as_ptr() as usize - 5..][..end + 5]
    }).collect()
}

fn key_of(xml: &str) -> String {
    let (_, rest) = xml.split_once("<publicKey").unwrap();
    rest.split_once('>').unwrap().1.split_once('<').unwrap().0.replace(' ', "")
}

#[test]
fn outdated_curves_get_a_warning() {
    let xml = include_str!("../../../tests/fixtures/SAFE/SAFE-Testdata-04.xml");
    let key = key_of(xml);
    let documents = documents(xml);
    let Parsed::Record(record) = parse_with(&documents, &[&key], None, Value::Null) else { panic!("expected a record") };
    let record = Chargy::new(["en"]).verify_record(&record).unwrap().json;
    let warning = "/verificationResult/warnings/0/details";
    assert_eq!(statuses(&record), ["ValidSignature"; 2]);
    assert_eq!(of_sessions(&record, warning), ["ECDSA-secp192k1-SHA256"; 2]);
    let again = reopened(&record);
    assert_eq!((statuses(&again), of_sessions(&again, warning)), (statuses(&record), of_sessions(&record, warning)));
    assert_eq!(of_sessions(&verified(&[&signed("T1", &[("10:00", "B", 1.0), ("11:00", "E", 2.0)])]), warning), ["-"]);

    // A key as coordinates, without its curve.
    let shown = &record["chargingSessions"][0]["measurements"][0]["values"][0]["ocmfDocument"]["publicKey"];
    let status = |x: &Value, y: &Value| {
        let mut document = document::read(documents[0]).unwrap().remove(0);
        let key = json!({ "algorithm": "secp192k1", "format": "XY", "encoding": "hex", "value": "", "x": x, "y": y });
        signature::check(&I18n::new(["en"]), &mut document, Candidate { key: &key, encoding: None });
        document.status
    };
    assert_eq!(status(&shown["x"], &shown["y"]), crate::model::VerificationResult::ValidSignature);
    assert_eq!(status(&shown["y"], &shown["x"]), crate::model::VerificationResult::InvalidPublicKey);
}

#[test]
fn details_of_a_reading() {
    let text = include_str!("../../../tests/fixtures/OCMF/OCMF-Testdata-01.ocmf");
    let key = include_str!("../../../tests/fixtures/OCMF/OCMF-Testdata-01_publicKey.txt").trim();
    let details = |keys: &[&str]| {
        let Parsed::Record(record) = parse_with(&[text], keys, None, Value::Null) else { panic!("expected a record") };
        Chargy::new(["en"]).reading_details(&record, 0, 0, 0).unwrap()
    };
    let valid = details(&[key]);
    assert_eq!(valid["signatureCheck"], json!({ "valid": true, "text": "Valid signature" }));
    assert_eq!((&valid["plainText"]["kind"], &valid["plainText"]["raw"]), (&json!("ocmf"), &json!(text.trim())));
    assert_eq!((&valid["publicKey"]["kind"], &valid["expectedSignature"]["kind"]), (&json!("derXY"), &json!("derRS")));
    let unknown = details(&[]);
    assert_eq!(unknown["signatureCheck"], json!({ "valid": false, "text": "Public key not found" }));
    assert!(unknown.get("publicKey").is_none());
}

#[test]
fn a_keba_record_on_its_own() {
    let xml = include_str!("../../../tests/fixtures/KEBA/KEBA_container.xml");
    let document = documents(xml)[0].replace("&quot;", "\"");
    let key = key_of(xml);
    let Parsed::Record(record) = parse_with(&[&document], &[&key], None, Value::Null) else { panic!("expected a record") };
    let record = Chargy::new(["en"]).verify_record(&record).unwrap().json;
    assert_eq!(shown(&record), [["B 1234.56", "E 1234.56", "E 0"]]);
    assert_eq!((statuses(&record), completeness(&record)), (vec!["ValidSignature"], vec!["complete"]));
}
