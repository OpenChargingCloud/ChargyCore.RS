/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
    let i18n = I18n::new(["en"]);
    match keys {
        [] => parse_all(&i18n, documents, ExternalKey { value: None, encoding }, &container),
        [key] => parse_all(&i18n, documents, ExternalKey { value: Some(key), encoding }, &container),
        keys => parse_with_any(&i18n, documents, keys),
    }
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

/// The tariff text stays when the key of the meter is a file of its own.
#[test]
fn record_details_beside_a_key_file() {
    let document = InputFile::new("a.ocmf", include_str!("../../../tests/fixtures/OCMF/BET_TariffTextExtension/001/001-01.ocmf"));
    let key = InputFile::new("publicKey.txt", include_str!("../../../tests/fixtures/OCMF/BET_TariffTextExtension/publicKey.txt"));
    let ocmf = |files: &[InputFile]| {
        let Outcome::Record(record) = Chargy::new(["en"]).verify(files) else { panic!("expected a record") };
        record.json["ocmf"].clone()
    };
    let alone = ocmf(std::slice::from_ref(&document));
    assert!(alone["tariffText"].is_string());
    assert_eq!(ocmf(&[document.clone(), key.clone()]), alone);
    assert_eq!(ocmf(&[key, document]), alone);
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

/// A document with these fields of the signature.
fn with_signature(payload: &str, signature: Value) -> String {
    format!("OCMF|{payload}|{signature}")
}

fn two_readings() -> String {
    payload("T1", &[("10:00", "B", 10.0, "1-b:1.8.0"), ("11:00", "E", 20.0, "1-b:1.8.0")], json!({}))
}

#[test]
fn malformed_keys_never_verify() {
    let message = two_readings();
    let bytes = message.as_bytes();
    let of = |document: &str, key: &str, encoding| {
        let parsed = parse_with(&[document], &[key], encoding, Value::Null);
        let Parsed::Record(record) = &parsed else { panic!("expected a record") };
        let session = statuses(&Chargy::new(["en"]).verify_record(record).unwrap().json)[0].to_string();
        (result(&parsed).0.to_string(), session)
    };
    // Raw keys: what is wrong with the key is no wrong signature, for the reading and the session.
    let ed25519 = eddsa_public_key_for(CoseCurve::Ed25519, &[7; 32]).unwrap();
    let signature = to_hex(&eddsa_sign(CoseCurve::Ed25519, bytes, &[7; 32]).unwrap());
    let document = with_signature(&message, json!({ "SA": "EdDSA-Ed25519", "SD": signature }));
    let (hex, twice) = (to_hex(&ed25519), |status: &str| (status.to_string(), status.to_string()));
    assert_eq!(of(&document, &hex, Some("hex")).0, "ValidSignature");
    for (key, encoding) in [("abc", Some("hex")), (&hex[1..], Some("hex")), (&hex, Some("rot13"))] {
        assert_eq!(of(&document, key, encoding), twice("UnknownPublicKeyFormat"), "{key} {encoding:?}");
    }
    for (key, encoding) in [("01020304", Some("hex")), ("01020304", None), (&hex[2..], Some("hex")), (&format!("{hex}00"), Some("hex"))] {
        assert_eq!(of(&document, key, encoding), twice("InvalidPublicKey"), "{key} {encoding:?}");
    }
    assert_eq!(of(&document, "", Some("hex")), twice("PublicKeyNotFound"));
    let truncated = with_signature(&message, json!({ "SA": "EdDSA-Ed25519", "SD": signature[2..] }));
    assert_eq!(of(&truncated, &hex, Some("hex")), twice("InvalidSignature"));
    // An object with coordinates is no key of this algorithm.
    let mut read = document::read(&document).unwrap().remove(0);
    let coordinates = json!({ "algorithm": "secp256r1", "format": "XY", "encoding": "hex", "value": "", "x": "11", "y": "22" });
    signature::check(&I18n::new(["en"]), &mut read, Candidate { key: &coordinates, encoding: None });
    assert_eq!(read.status, crate::model::VerificationResult::InvalidPublicKey);

    // Keys with a structure have to name the curve of the document.
    let document = sign(&message);
    let point = ec2_public_key_for(CoseCurve::P256, &[7; 32]).unwrap();
    let p384 = ec2_public_key_for(CoseCurve::P384, &[7; 48]).unwrap();
    let edwards = crate::crypto::der::encode_public_key_info(crate::crypto::RawAlgorithm::Ed25519.oid(), None, &ed25519);
    for (key, name) in [
        (edwards, "the kind of another algorithm"),
        (encode_ec_public_key_info("1.3.132.0.34", &p384), "another curve"),
        (encode_ec_public_key_info("1.3.132.0.10", &point), "the same point on another curve"),
        (encode_ec_public_key_info(P256, &[&[2 + (point[64] & 1)], &point[1..33]].concat()), "one coordinate"),
        (encode_ec_public_key_info(P256, &point[..63]), "short coordinates"),
        (encode_ec_public_key_info(P256, &[&point[..64], &[point[64] ^ 1]].concat()), "no point of the curve"),
    ] {
        assert_eq!(of(&document, &to_hex(&key), Some("hex")), ("InvalidPublicKey".into(), "InvalidPublicKey".into()), "{name}");
    }
    assert_eq!(of(&document, "!!!not-a-valid-encoding!!!", None), ("UnknownPublicKeyFormat".into(), "UnknownPublicKeyFormat".into()));
}

/// "An unusable OCMF key" of `CompanionKeys.tests.ts`, for more algorithms.
#[test]
fn unusable_keys_are_named_as_such() {
    use crate::model::VerificationResult::{self as Status, InvalidPublicKey, InvalidSignature, PublicKeyNotFound, UnknownPublicKeyFormat, ValidSignature};
    const DECODING: &str = "Verification_PublicKeyDecodingFailed";
    let message = two_readings();
    let check = |document: &str, key: &Value, encoding: Option<&str>| {
        let mut read = document::read(document).unwrap().remove(0);
        signature::check(&I18n::new(["en"]), &mut read, Candidate { key, encoding });
        (read.status, read.errors.iter().filter_map(|error| error.code.clone()).collect::<Vec<_>>().join(","))
    };
    let raw = |name: &str, signature: &[u8]| with_signature(&message, json!({ "SA": name, "SD": to_hex(signature) }));
    let edwards = |curve, name: &str, size| {
        let secret = vec![7; size];
        (raw(name, &eddsa_sign(curve, message.as_bytes(), &secret).unwrap()), to_hex(&eddsa_public_key_for(curve, &secret).unwrap()))
    };
    let composite = |name: &str| {
        let (signature, key) = sign_composite(name, message.as_bytes());
        (raw(name, &signature), to_hex(&key))
    };
    let (ed25519, ed448) = (edwards(CoseCurve::Ed25519, "EdDSA-Ed25519", 32), edwards(CoseCurve::Ed448, "EdDSA-Ed448", 57));
    for (document, valid) in [&(sign(&message), key()), &ed25519, &ed448, &composite("MLDSA44-Ed25519-SHA512")] {
        for (key, encoding, status, code) in [
            (valid.as_str(), Some("hex"), ValidSignature, ""),
            ("aabb", Some("hex"), InvalidPublicKey, DECODING),
            ("aabb", None, InvalidPublicKey, DECODING),
            ("qrs=", Some("base64"), InvalidPublicKey, DECODING),
            ("?!", Some("hex"), UnknownPublicKeyFormat, DECODING),
            ("?!", Some("base64"), UnknownPublicKeyFormat, DECODING),
            ("?!", None, UnknownPublicKeyFormat, DECODING),
            (&format!("{valid}zz"), Some("hex"), UnknownPublicKeyFormat, DECODING),
            ("a", Some("hex"), UnknownPublicKeyFormat, DECODING),
            ("", Some("hex"), PublicKeyNotFound, ""),
            ("  ", None, PublicKeyNotFound, ""),
            ("\u{feff}", Some("hex"), PublicKeyNotFound, ""),
            ("\u{85}", Some("hex"), UnknownPublicKeyFormat, DECODING),
        ] {
            assert_eq!(check(document, &key.into(), encoding), (status, code.to_string()), "{key:.20} {encoding:?} {document:.20}");
        }
        for (key, status, code) in [
            (json!({ "value": valid }), InvalidPublicKey, DECODING),
            (json!({ "algorithm": "secp256r1", "value": "aabb" }), InvalidPublicKey, DECODING),
            (json!({ "algorithm": "secp256r1", "value": " " }), PublicKeyNotFound, ""),
            (json!({}), InvalidPublicKey, DECODING),
            (json!(5), InvalidPublicKey, DECODING),
        ] {
            assert_eq!(check(document, &key, Some("hex")), (status, code.to_string()), "{key}");
        }
    }
    // Only a point is a key, also one of a small order. No signature is ever valid for it.
    for ((document, _), size, name) in [(&ed25519, 32, "EdDSA-Ed25519"), (&ed448, 57, "EdDSA-Ed448")] {
        let filled = |first: u8, rest: u8| { let mut key = vec![rest; size]; key[0] = first; json!(to_hex(&key)) };
        let mut neutral = vec![0; 2 * size];
        neutral[0] = 1;
        for document in [document, &raw(name, &neutral)] {
            for key in [filled(0, 0), filled(1, 0)] {
                assert_eq!(check(document, &key, Some("hex")), (InvalidSignature, "Verification_SignatureMismatch".into()), "{name} {key}");
            }
            for key in [filled(2, 0), filled(255, 255)] {
                assert_eq!(check(document, &key, Some("hex")), (InvalidPublicKey, DECODING.into()), "{name} {key}");
            }
        }
    }
    // The text beside the coordinates is shown, so it must be the same key.
    let document = sign(&message);
    let with = |value: &str| {
        let key = key();
        let (x, y) = key[key.len() - 128..].split_at(64);
        json!({ "algorithm": "secp256r1", "encoding": "hex", "format": "XY", "value": value, "x": x, "y": y })
    };
    let status = |value: &str| -> Status { check(&document, &with(value), Some("hex")).0 };
    assert_eq!([status(&key()), status(""), status(" "), status("aabb")], [ValidSignature, ValidSignature, InvalidPublicKey, InvalidPublicKey]);
}

/// RFC 4648, with padding.
fn to_base32(bytes: &[u8]) -> String {
    bytes.chunks(5).map(|chunk| {
        let bits = chunk.iter().fold(0_u64, |bits, byte| bits << 8 | u64::from(*byte)) << (8 * (5 - chunk.len()));
        let digits = (8 * chunk.len()).div_ceil(5);
        (0..8).map(|i| if i < digits { b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[(bits >> (35 - 5 * i)) as usize & 31] as char } else { '=' }).collect::<String>()
    }).collect()
}

#[test]
fn keys_in_base32() {
    let document = signed("T1", &[("10:00", "B", 10.0), ("11:00", "E", 20.0)]);
    let text = to_base32(&crate::bytes::from_hex(&key()).unwrap());
    for encoding in [Some("base32"), Some("BASE32"), None] {
        let parsed = parse_with(&[&document], &[&text], encoding, Value::Null);
        assert_eq!(result(&parsed), ("ValidSignature", "-"), "{encoding:?}");
    }
    assert_eq!(result(&parse_with(&[&document], &[&text], Some("hex"), Value::Null)).0, "UnknownPublicKeyFormat");
}

#[test]
fn algorithms_without_support() {
    let message = two_readings();
    for name in ["ECDSA-brainpool256r1-SHA256", "ECDSA-brainpool384r1-SHA256", "ECDSA-brainpool384r1-SHA384", "RSA-PSS-2048", "", "ecdsa-secp256r1-sha256"] {
        let document = with_signature(&message, json!({ "SA": name, "SD": "3006020101020101" }));
        let parsed = parse_with(&[&document], &[&key()], Some("hex"), Value::Null);
        assert_eq!(result(&parsed).0, "UnknownSignatureFormat", "{name}");
        let Parsed::Record(record) = &parsed else { panic!("expected a record") };
        assert_eq!(statuses(&Chargy::new(["en"]).verify_record(record).unwrap().json), ["UnknownSignatureFormat"]);
    }
}

#[test]
fn half_of_a_composite_is_not_enough() {
    let message = two_readings();
    for name in ["MLDSA44-Ed25519-SHA512", "MLDSA65-Ed25519-SHA512"] {
        let (signature, key) = sign_composite(name, message.as_bytes());
        let status = |algorithm: &str, signature: &[u8], key: &[u8]| {
            let document = with_signature(&message, json!({ "SA": algorithm, "SD": to_hex(signature) }));
            result(&parse_with(&[&document], &[&to_hex(key)], Some("hex"), Value::Null)).0.to_string()
        };
        assert_eq!(status(name, &signature, &key), "ValidSignature");
        // Each half signs what names the whole algorithm.
        let (lattice, lattice_key) = (signature.len() - 64, key.len() - 32);
        assert_eq!(status("EdDSA-Ed25519", &signature[lattice..], &key[lattice_key..]), "InvalidSignature", "{name}");
        assert_eq!(status(&format!("ML-DSA-{}", &name[5..7]), &signature[..lattice], &key[..lattice_key]), "InvalidSignature", "{name}");
        // Nor does the whole count without one of its halves.
        for changed in [&signature[..lattice], &signature[lattice..], &signature[..signature.len() - 1], &signature[1..]] {
            assert_eq!(status(name, changed, &key), "InvalidSignature", "{name}");
        }
        for changed in [&key[1..], &key[lattice_key..], &key[..lattice_key]] {
            assert_eq!(status(name, &signature, changed), "InvalidPublicKey", "{name}");
        }
        for at in [0, lattice, signature.len() - 1] {
            let mut changed = signature.clone();
            changed[at] ^= 1;
            assert_eq!(status(name, &changed, &key), "InvalidSignature", "{name} {at}");
        }
    }
}

#[test]
fn versions_with_and_without_their_number() {
    let readings = [("10:00", "B", 10.0, "1-b:1.8.0"), ("11:00", "E", 20.0, "1-b:1.8.0")];
    for version in ["0.1", "1.0", "1.1", "1.2", "1.3", "1.4"] {
        let mut content = json_of(&payload("T1", &readings, json!({ "FV": version }))).unwrap();
        if version == "0.1" {
            content["VI"] = content["GI"].take();
            content.as_object_mut().unwrap().shift_remove("GI");
        }
        let record = verified(&[&sign(&stringify(&content))]);
        assert_eq!((statuses(&record), &record["ocmf"]["formatVersion"]), (vec!["ValidSignature"], &json!(version)));
        content.as_object_mut().unwrap().shift_remove("FV");
        let record = verified(&[&sign(&stringify(&content))]);
        assert_eq!(statuses(&record), ["ValidSignature"], "{version}");
        assert!(record["ocmf"].get("formatVersion").is_none());
        assert_eq!(record["ocmf"]["gatewayInformation"], "Test", "{version}");
    }
}

#[test]
fn every_field_of_a_document() {
    let mut content = json_of(&payload("T1", &[], json!({
        "FV": "1.4", "CT": "CBIDC", "CI": "BOX1 2", "CF": "F42", "LC": { "LN": "cable", "LI": 7, "LR": 12.5, "LU": "mOhm" },
    }))).unwrap();
    content["RD"] = ["U", "I", "R", "S"].iter().zip(["B", "C", "C", "E"]).enumerate().map(|(i, (clock, code))| json!({
        "TM": format!("2026-01-01T1{i}:00:00,000+0000 {clock}"), "TX": code, "RV": 10 + i, "RI": "1-b:1.8.0", "RU": "kWh", "RT": "AC",
        "EF": "t", "EI": 3, "CL": 0.5, "ST": "G",
    })).collect();
    let container = json!({
        "warnings": [{ "message": { "en": "note" } }],
        "chargingStations": [{ "@id": "BOX1", "EVSEs": [{ "@id": "DE*GEF*E1*1", "connectors": [{ "@id": "2" }] }] }, { "@id": "BOX2" }],
    });
    let read = |content: &Value, container: Value| match parse_with(&[&sign(&stringify(content))], &[&key()], Some("hex"), container) {
        Parsed::Record(record) => Ok(record.json),
        Parsed::Failed(failure) => Err(failure.status),
    };
    let record = read(&content, container.clone()).unwrap();
    assert_eq!((record["warnings"].as_array().unwrap().len(), record["chargingStations"].as_array().unwrap().len()), (1, 2));
    let session = &record["chargingSessions"][0];
    assert_eq!(session["Connector"]["cable"]["resistance"], 12.5);
    let values = session["measurements"][0]["values"].as_array().unwrap();
    assert_eq!(values.iter().map(|value| value["timeSync"].as_str().unwrap()).collect::<Vec<_>>(), ["unknown", "informative", "relative", "syncronized"]);
    for value in values {
        assert_eq!(value["result"]["status"], "ValidSignature");
        assert_eq!((&value["errorIndex"], &value["errorFlags"], value["cumulatedLoss"].as_str()), (&json!(3), &json!("t"), Some("0.5")));
    }
    // A document without a place may still come with stations.
    let mut without_place = content.clone();
    ["CT", "CI"].iter().for_each(|name| { without_place.as_object_mut().unwrap().shift_remove(*name); });
    assert_eq!(read(&without_place, container).unwrap()["chargingStations"].as_array().unwrap().len(), 2);
    for (field, value) in [("RT", "3P"), ("RU", "MW")] {
        let mut content = content.clone();
        content["RD"][0][field] = value.into();
        assert_eq!(read(&content, Value::Null), Err(SessionVerificationResult::InvalidSessionFormat), "{value}");
    }
}

#[test]
fn ids_of_sessions() {
    let text = include_str!("../../../tests/fixtures/OCMF/OCMF-DZG-01.ocmf");
    let id = |text: &str| match Chargy::new(["en"]).verify(&[InputFile::new("a.ocmf", text)]) {
        Outcome::Record(record) => {
            let id = record.json["chargingSessions"][0]["@id"].as_str().unwrap().to_string();
            assert!(id.strip_prefix("OCMF-").is_some_and(|hash| hash.len() == 64 && crate::bytes::is_hex(hash)), "{id}");
            id
        }
        other => panic!("{other:?}"),
    };
    let lines = text.replace("\r\n", "\n");
    assert_eq!(id(&lines), id(&lines.replace('\n', "\r\n")));
    assert_eq!(id(&lines), id(&lines));
    assert_ne!(id(&lines), id(include_str!("../../../tests/fixtures/OCMF/OCMF-Testdata-01.ocmf")));
    assert_ne!(id(&signed("T1", &[("10:00", "B", 1.0), ("11:00", "E", 2.0)])), id(&signed("T1", &[("10:00", "B", 1.0), ("11:00", "E", 3.0)])));
}

#[test]
fn the_first_problem_of_a_reading_decides() {
    let record = read(&[&signed("T1", &[("10:00", "B", 10.0), ("11:00", "E", 20.0)])]);
    let status = |first: &str, second: &str| {
        let mut record = record.clone();
        for (i, status) in [first, second].iter().enumerate() {
            record.json["chargingSessions"][0]["measurements"][0]["values"][i]["result"]["status"] = (*status).into();
        }
        statuses(&Chargy::new(["en"]).verify_record(&record).unwrap().json)[0].to_string()
    };
    assert_eq!(status("ValidSignature", "ValidSignature"), "ValidSignature");
    for problem in ["EnergyMeterNotFound", "UnknownSignatureFormat", "PublicKeyNotFound", "UnknownPublicKeyFormat", "InvalidPublicKey",
                    "InvalidSignature", "InvalidMeasurement"] {
        assert_eq!(status("ValidSignature", problem), problem);
        assert_eq!(status(problem, "ValidSignature"), problem);
        assert_eq!(status(problem, if problem == "InvalidSignature" { "InvalidPublicKey" } else { "InvalidSignature" }), problem);
    }
    for unknown in ["Unvalidated", "ValidationError", "NoOperation", "something else"] {
        assert_eq!(status("ValidSignature", unknown), "Unvalidated", "{unknown}");
    }
}

/// The details of the first reading of a document with this signature.
fn details_with(signature: Value, key: &str) -> Value {
    let document = with_signature(&two_readings(), signature);
    let Parsed::Record(record) = parse_with(&[&document], &[key], Some("hex"), Value::Null) else { panic!("expected a record") };
    Chargy::new(["en"]).reading_details(&record, 0, 0, 0).unwrap()
}

#[test]
fn signatures_as_the_details_show_them() {
    let message = two_readings();
    let shown = |signature: Value, key: &str| details_with(signature, key)["expectedSignature"].clone();
    let edwards = |curve, seed: &[u8]| to_hex(&eddsa_sign(curve, message.as_bytes(), seed).unwrap());
    for (name, curve, seed) in [("EdDSA-Ed25519", CoseCurve::Ed25519, &[7; 32][..]), ("EdDSA-Ed448", CoseCurve::Ed448, &[7; 57])] {
        let signature = edwards(curve, seed);
        let found = shown(json!({ "SA": name, "SD": signature }), &to_hex(&eddsa_public_key_for(curve, seed).unwrap()));
        let text = |part: &str| found[part].as_str().unwrap().replace(' ', "").to_lowercase();
        let (r, s) = signature.split_at(signature.len() / 2);
        assert_eq!((&found["kind"], text("r").as_str(), text("s").as_str()), (&json!("derRS"), r, s), "{name}");
        assert!(found["header"].as_str().unwrap().ends_with("(RS, hex)"), "{name}");
    }
    // Without the right length there are no halves.
    let broken = details_with(json!({ "SA": "EdDSA-Ed25519", "SD": "deadbeef" }), "01020304");
    assert_eq!(broken["expectedSignature"]["kind"], "plain");
    assert!(broken["expectedSignature"].get("r").is_none());
    assert_eq!(broken["signatureCheck"], json!({ "valid": false, "text": "Invalid public key" }));
    for name in ["ML-DSA-65", "MLDSA65-Ed25519-SHA512"] {
        let found = shown(json!({ "SA": name, "SD": "deadbeef" }), "01020304");
        assert_eq!(found["kind"], "plain", "{name}");
        assert!(found["header"].as_str().unwrap().ends_with("(raw, hex)"), "{name}");
    }
    let wrong = details_with(json!({ "SD": "3006020101020101" }), &key());
    assert_eq!(wrong["signatureCheck"], json!({ "valid": false, "text": "Invalid signature" }));
    let unusable = details_with(json!({ "SD": "3006020101020101" }), "302a300506032b6570032100");
    assert_eq!(unusable["signatureCheck"], json!({ "valid": false, "text": "Invalid public key" }));
}

const TARIFFS: [(&str, &str, &str); 9] = {
    macro_rules! tariff {
        ($folder:literal, $name:literal) => {
            ($name,
             include_str!(concat!("../../../tests/fixtures/OCMF/BET_TariffTextExtension/", $folder, "/", $name, ".ocmf")),
             include_str!(concat!("../../../tests/fixtures/OCMF/BET_TariffTextExtension/", $folder, "/", $name, ".expected.json")))
        };
    }
    [
        tariff!("001", "001-01"), tariff!("001", "001-02"), tariff!("001", "001-03"),
        tariff!("002", "002-01"), tariff!("002", "002-02"), tariff!("002", "002-03"),
        tariff!("003", "003-01"), tariff!("003", "003-02"), tariff!("003", "003-03"),
    ]
};

/// Numbers of a record can be texts, which the expected files write as numbers.
fn plain(value: &Value) -> Value {
    match value {
        Value::Array(items) => items.iter().map(plain).collect(),
        Value::Object(members) => members.iter().map(|(name, value)| (name.clone(), match value.as_str() {
            Some(text) if ["price", "value", "resistance"].contains(&name.as_str()) => json!(text.parse::<f64>().unwrap()),
            _ => plain(value),
        })).collect::<crate::json::Object>().into(),
        Value::Number(number) => json!(number.as_f64().unwrap()),
        _ => value.clone(),
    }
}

#[test]
fn tariff_texts_of_all_kinds() {
    let public_key = include_str!("../../../tests/fixtures/OCMF/BET_TariffTextExtension/publicKey.txt").trim();
    for (name, document, expected) in TARIFFS {
        let (document, expected) = (document.trim(), json_of(expected).unwrap());
        let Parsed::Record(signed) = parse_with(&[document], &[public_key], Some("hex"), Value::Null) else { panic!("{name}") };
        assert_eq!(statuses(&Chargy::new(["en"]).verify_record(&signed).unwrap().json), ["ValidSignature"], "{name}");

        // The expected files describe the document without a key.
        let record = match Chargy::new(["en"]).verify(&[InputFile::new("a.ocmf", document)]) {
            Outcome::Record(record) => record.json,
            other => panic!("{name}: {other:?}"),
        };
        let (session, ocmf) = (&record["chargingSessions"][0], &record["ocmf"]);
        let measurement = &session["measurements"][0];
        let or_null = |value: Option<&Value>| value.cloned().unwrap_or(Value::Null);
        let tariff = |owner: &Value| {
            let mut tariff = or_null(owner.pointer("/chargingTariffs/0"));
            for element in tariff["elements"].as_array_mut().into_iter().flatten() {
                for component in element["price_components"].as_array_mut().unwrap() {
                    component.as_object_mut().unwrap().retain(|name, _| ["type", "price", "step_size"].contains(&name.as_str()));
                }
            }
            tariff
        };
        let found = json!({
            "ocmf": {
                "formatVersion": ocmf["formatVersion"], "tariffText": ocmf["tariffText"], "tariffTextInterpretation": ocmf["tariffTextInterpretation"],
            },
            "chargingTariff": tariff(&record),
            "session": {
                "chargingStationId": or_null(session.get("chargingStationId")),
                "EVSEId": or_null(session.get("EVSEId")),
                "ConnectorId": or_null(session.get("ConnectorId")),
                "chargingStationFirmware": or_null(session.pointer("/chargingStation/firmware/version")),
                "cable": or_null(session.pointer("/Connector/cable")),
                "tariffId": session["tariffId"],
                "chargingTariff": tariff(session),
            },
            "measurement": {
                "energyMeterId": measurement["energyMeterId"], "obis": measurement["obis"], "unit": measurement["unit"],
                "values": measurement["values"].as_array().unwrap().iter().map(|value| json!({
                    "timestamp": value["timestamp"], "value": value["value"], "status": value["result"]["status"],
                })).collect::<Value>(),
            },
        });
        assert_eq!(plain(&found), plain(&expected), "{name}");
    }
}

#[test]
fn files_with_modern_signatures() {
    macro_rules! files {
        ($name:literal) => {
            ($name,
             include_str!(concat!("../../../tests/fixtures/OCMF/BET_TariffTextExtension/001/001-01_", $name, ".ocmf")),
             include_str!(concat!("../../../tests/fixtures/OCMF/BET_TariffTextExtension/001/001-01_", $name, ".publicKey.pem")),
             include_str!(concat!("../../../tests/fixtures/OCMF/BET_TariffTextExtension/001/001-01_", $name, ".publicKey.hex")))
        };
    }
    for (name, document, pem, hex) in [files!("Ed25519"), files!("Ed448"), files!("ML-DSA-44"), files!("ML-DSA-65"), files!("ML-DSA-87")] {
        let files = [InputFile::new("a.ocmf", document), InputFile::new("a.pem", pem)];
        for files in [files.clone(), { let [document, pem] = files; [pem, document] }] {
            let Outcome::Record(record) = Chargy::new(["en"]).verify(&files) else { panic!("{name}") };
            assert_eq!(statuses(&record.json), ["ValidSignature"], "{name}");
        }
        let Parsed::Record(record) = parse_with(&[document.trim()], &[hex.trim()], Some("hex"), Value::Null) else { panic!("{name}") };
        let record = Chargy::new(["en"]).verify_record(&record).unwrap().json;
        assert_eq!((statuses(&record), &record["ocmf"]["tariffText"]), (vec!["ValidSignature"], &json!("001;EUR;0;35;5;30")), "{name}");
        assert_eq!(shown(&record)[0].len(), 2, "{name}");
    }
}

/// How many readings are valid, invalid and not evaluated, and what that says
/// about the signature of the session.
fn verdict(record: &Value) -> (&str, Value) {
    let dimensions = &record["chargingSessions"][0]["verificationResult"]["dimensions"];
    let readings = &dimensions["readings"];
    (dimensions["signature"].as_str().unwrap(), json!([readings["valid"], readings["invalid"], readings["notEvaluated"]]))
}

#[test]
fn a_reading_that_was_not_checked_is_not_valid() {
    let record = verified(&[&signed("T1", &[("10:00", "B", 10.0), ("11:00", "E", 20.0)])]);
    assert_eq!(verdict(&reopened(&record)), ("valid", json!([2, 0, 0])));
    let changed = |change: &dyn Fn(&mut Vec<Value>)| {
        let mut record = record.clone();
        change(record["chargingSessions"][0]["measurements"][0]["values"].as_array_mut().unwrap());
        reopened(&record)
    };
    let without = |reading: &mut Value| { reading.as_object_mut().unwrap().remove("ocmfDocument").unwrap(); };
    // What is shown is not what was signed: nothing was found out about the signature.
    let other_value = changed(&|readings| readings[1]["value"] = "25".into());
    assert_eq!((statuses(&other_value), verdict(&other_value)), (vec!["InvalidMeasurement"], ("partial", json!([1, 0, 1]))));
    for index in [0, 1] {
        let one = changed(&|readings| without(&mut readings[index]));
        assert_ne!(statuses(&one), ["ValidSignature"], "{index}");
        assert_eq!(verdict(&one), ("partial", json!([1, 0, 1])), "{index}");
    }
    let none = changed(&|readings| readings.iter_mut().for_each(without));
    assert_eq!((statuses(&none), verdict(&none)), (vec!["Unvalidated"], ("not-evaluated", json!([0, 0, 2]))));
}

#[test]
fn each_reading_has_the_counter_of_its_document() {
    let Outcome::Record(record) = Chargy::new(["en"]).verify(&[InputFile::new("keba.xml", include_str!("../../../tests/fixtures/KEBA/KEBA_container.xml"))])
        else { panic!("no record") };
    let record = record.json;
    for record in [&record, &reopened(&record)] {
        assert!(statuses(record).iter().all(|status| *status == "ValidSignature"));
        let mut counters = std::collections::BTreeSet::new();
        for reading in record.items("chargingSessions").flat_map(|session| session.items("measurements")).flat_map(|series| series.items("values")) {
            let counter = &reading["pagination"];
            let counter = counter.as_str().map_or_else(|| counter.to_string(), str::to_string);
            assert_eq!(reading["ocmfDocument"]["payload"]["PG"], format!("T{counter}"));
            counters.insert(counter);
        }
        assert_eq!(counters.len(), record["chargingSessions"].as_array().unwrap().len());
    }
}

#[test]
fn counters_of_documents_and_registers() {
    let (energy, other) = ("1-b:1.8.0", "1-b:2.8.0");
    let document = |counter: &str, readings: &[Reading<'_>]| sign(&payload(counter, readings, json!({})));
    let complete = |documents: &[&str]| {
        let record = verified(documents);
        assert_eq!(statuses(&record), ["ValidSignature"]);
        completeness(&record)[0].to_string()
    };
    // The further register has no reading in the second document.
    let (begin, end) = (document("T4", &[("10:00", "B", 10.0, energy), ("10:00", "B", 1.0, other)]),
                        document("T6", &[("11:00", "E", 20.0, energy), ("11:00", "E", 2.0, other)]));
    assert_eq!(complete(&[&begin, &document("T5", &[("10:30", "C", 15.0, energy)]), &end]), "complete");
    assert_eq!(complete(&[&begin, &end]), "incomplete");
    assert_eq!(complete(&[&signed("T42", &[("10:00", "B", 10.0)]), &signed("T42", &[("11:00", "E", 20.0)])]), "complete");

    // Without a valid counter the order of the documents is unknown.
    let first = signed("T1", &[("10:00", "B", 10.0), ("11:00", "E", 20.0)]);
    assert_eq!(read(&[&first, &signed("T2", &[("12:00", "B", 50.0), ("13:00", "E", 55.0)])]).json.items("chargingSessions").len(), 2);
    failure(&[&first, &signed("X2", &[("12:00", "B", 50.0), ("13:00", "E", 55.0)])]);

    // A single further reading needs the start and the end beside it.
    let separate = verified(&[&signed("T1", &[("10:00", "B", 10.0)]),
                              &document("T2", &[("11:00", "E", 20.0, energy), ("11:00", "E", 0.0, "1-b:1.9.0")])]);
    assert_eq!((statuses(&separate), completeness(&separate)), (vec!["AtLeastTwoMeasurementsRequired"], vec!["incomplete"]));
}

#[test]
fn flags_of_the_identification() {
    for (xml, flags) in [
        (include_str!("../../../tests/fixtures/chargeIT/bsm/ocmf.xml"), json!([])),
        (include_str!("../../../tests/fixtures/chargeIT/bsm/ocmf_withIF.xml"), json!(["RFID_PLAIN", "OCPP_AUTH"])),
    ] {
        let Outcome::Record(record) = Chargy::new(["en"]).verify(&[InputFile::new("ocmf.xml", xml)]) else { panic!("no record") };
        assert_eq!(record.json["chargingSessions"][0]["authorizationStart"]["identificationFlags"], flags);
    }
}
