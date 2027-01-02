/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Complete imports: files that belong together, and files that must not
//! influence each other.

use super::MAX_ARCHIVE_NESTING_DEPTH;
use crate::audit::{create_report, ReportOptions};
use crate::bytes::{sha256, to_base64, to_hex};
use crate::crypto::der::encode_ec_public_key_info;
use crate::json::{canonical, json, parse, JsonExt, Value};
use crate::model::SessionVerificationResult;
use crate::testing::{fixture, fixture_text, gzip, tar, zip, Random, TestKey, ZipFile};
use crate::{Chargy, InputFile, Outcome, Record, ValidationRules};

const RECORD: &str = "https://open.charging.cloud/contexts/CTR+json";
const RECORD_EV: &str = "https://open.charging.cloud/contexts/CTR-EV/v1+json";
const RECEIPT: &str = include_str!("../../tests/fixtures/ev/signed-reading.json");

fn verify(files: &[InputFile]) -> Outcome {
    Chargy::new(["en"]).verify(files)
}

fn record(files: &[InputFile]) -> Record {
    match verify(files) {
        Outcome::Record(record) => record,
        other => panic!("{other:?}"),
    }
}

fn verify_text(text: impl Into<Vec<u8>>) -> Outcome {
    verify(&[InputFile::new("session.json", text)])
}

fn failure(outcome: Outcome) -> SessionVerificationResult {
    if let Outcome::Failed(reason) = outcome { reason.status } else { panic!("{outcome:?}") }
}

fn file(record: &Value) -> InputFile {
    InputFile::new(format!("{}.json", record["@id"].as_str().unwrap()), record.to_string())
}

fn sessions_of_report(files: &[InputFile]) -> Vec<Value> {
    create_report(files, &ReportOptions::default()).unwrap().report().sessions().cloned().collect()
}

/// A record with one signed reading of a vehicle. All of them have the same
/// vehicle, meter and key identifier.
fn receipt(id: &str, key: u32, energy: i64, generation: Option<&str>) -> Value {
    let mut record = parse(RECEIPT).unwrap();
    let signer = TestKey::new(key);
    record["@id"] = id.into();
    record["chargingSessions"][0]["@id"] = id.into();
    let public = &mut record["electricVehicles"][0]["publicKeys"][0];
    public["value"] = to_hex(&signer.public()).into();
    let mut key_id = public["@id"].clone();
    if let Some(text) = generation {
        public.as_object_mut().unwrap().remove("@id");
        let hash = sha256(&signer.public());
        key_id = if text == "hex" { to_hex(&hash) } else { to_base64(&hash) }.into();
        record["keyIdGeneration"] = json!(["raw", "SHA-256", text]);
    }
    let reading = reading(&mut record);
    reading["value"] = format!("{energy} Wh").into();
    let message = canonical(&json!({ "timestamp": reading["timestamp"], "value": reading["value"] }));
    reading["signatures"][0]["keyId"] = key_id;
    reading["signatures"][0]["value"] = to_base64(&signer.sign(message.as_bytes())).into();
    record
}

fn reading(record: &mut Value) -> &mut Value {
    &mut record["chargingSessions"][0]["evMeasurements"][0]["values"][0]
}

/// The verification of the signatures of the reading in each session.
fn verdicts(records: &[&Value]) -> Vec<(String, Value)> {
    let files: Vec<_> = records.iter().map(|record| file(record)).collect();
    let merged = record(&files);
    assert_eq!(merged.sessions().len(), records.len());
    let mut verdicts: Vec<_> = merged.sessions().map(|session| {
        let result = &session.json["evVerificationResult"]["evMeasurementResults"][0]["valueResults"][0]["signatureVerification"];
        (session.id().to_string(), result.clone())
    }).collect();
    verdicts.sort_by(|(a, _), (b, _)| a.cmp(b));
    verdicts
}

fn without_vehicles(mut record: Value) -> Value {
    record["electricVehicles"] = json!([]);
    record
}

#[test]
fn hostile_files() {
    let svg = |content: &str| {
        format!(r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 9 9">{content}</svg>"#)
    };
    let bytes = |text: &str| text.as_bytes().to_vec();
    let traversal = zip(&[ZipFile::new("../../evil.txt", b"nope")]);
    for (name, media_type, data) in [
        ("empty.json", "application/json", Vec::new()),
        ("trunc.zip", "application/zip", b"PK\x03\x04\x14\0".to_vec()),
        ("traversal.zip", "application/zip", traversal),
        ("trunc.gz", "application/gzip", vec![0x1f, 0x8b, 8, 0]),
        ("trunc.bz2", "application/x-bzip2", bytes("BZh9")),
        ("trunc.tar", "application/x-tar", vec![0; 1024]),
        ("trunc.pdf", "application/pdf", bytes("%PDF-1.7\n1 0 obj\n<<")),
        ("no.pdf", "application/pdf", vec![0xff; 64]),
        ("corrupt.png", "image/png", b"\x89PNG\r\n\x1a\n\0".to_vec()),
        // 65535 × 65535 pixels.
        ("huge.gif", "image/gif", [&b"GIF89a"[..], &[0xff; 4], &[0; 20]].concat()),
        ("corrupt.svg", "image/svg+xml", bytes("<svg><unclosed")),
        ("loop.svg", "image/svg+xml", bytes(&svg(r##"<g id="a"><use xlink:href="#a"/></g>"##))),
        ("local.svg", "image/svg+xml", bytes(&svg(r#"<image width="9" height="9" xlink:href="file:///c:/windows/win.ini"/>"#))),
        ("huge.svg", "image/svg+xml", bytes(r#"<svg xmlns="http://www.w3.org/2000/svg" width="1e30" height="1"/>"#)),
        ("deep.xml", "application/xml", bytes(&format!("<values>{}\0</values>", "<a/>".repeat(200)))),
        ("entities.xml", "application/xml", bytes(r#"<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]><values>&b;</values>"#)),
        ("nul.json", "application/json", b"{\0}".to_vec()),
        ("deep.json", "application/json", bytes(&"[{\"a\":".repeat(100_000))),
        ("prototype.json", "application/json", bytes(r#"{"__proto__":{"a":1},"constructor":{"prototype":{"a":1}}}"#)),
        ("words.txt", "text/plain", vec![0xff, 0xfe, 0xfd]),
    ] {
        let hostile = InputFile::new(name, data).with_media_type(media_type);
        assert!(!matches!(verify(std::slice::from_ref(&hostile)), Outcome::Record(_)), "{name}");
        // It does not stop the import of its neighbour either.
        let receipt = receipt("a", 1, 5, None);
        let both = [hostile, file(&receipt)];
        if let Outcome::Record(merged) = verify(&both) {
            assert_eq!(merged.sessions().map(|session| session.id()).collect::<Vec<_>>(), ["a"], "{name}");
        } else {
            panic!("{name}");
        }
    }
    assert_eq!(failure(verify(&[])), SessionVerificationResult::NoChargeTransparencyRecordsFound);
}

#[test]
fn the_original_file_at_the_deepest_level() {
    let plain = InputFile::new("signed-negative-scale.alfen", fixture("alfen/signed-negative-scale.alfen"));
    let pack = |file: InputFile| InputFile::new(format!("{}.gz", file.name), gzip(&file.data));
    let nested = (0..MAX_ARCHIVE_NESTING_DEPTH).fold(plain.clone(), |file, _| pack(file));
    let verified = record(std::slice::from_ref(&nested));
    let source = verified.origins[0].file.as_ref().unwrap();
    assert_eq!((&source.name, &source.data), (&plain.name, &plain.data));
    assert_eq!(verified.sessions().next().unwrap().status(), SessionVerificationResult::ValidSignature);
    assert_eq!(sessions_of_report(std::slice::from_ref(&nested)), sessions_of_report(&[plain]));
    assert!(!matches!(verify(&[pack(nested)]), Outcome::Record(_)));
}

#[test]
fn an_evidence_package_is_no_ordinary_import() {
    let package = fixture("report-flow/step1-export.vep");
    let archive = fixture("report-flow/step2-endorsed.vepl");
    // Under another name the base of the archive is refused, and the rounds are unknown files.
    for (name, data, refused) in [("a.vep", &package, 1), ("a.zip", &package, 1), ("a.vepl", &archive, 1), ("a.zip", &archive, 2)] {
        assert!(!matches!(verify(&[InputFile::new(name, data.clone())]), Outcome::Record(_)), "{name}");
        // Nothing of it appears next to another record.
        let merged = record(&[InputFile::new(name, data.clone()), file(&receipt("a", 1, 5, None))]);
        assert_eq!((merged.sessions().len(), merged.json.items("invalidDataSets").len()), (1, refused), "{name}");
        let reason = merged.json["invalidDataSets"][0].str_at("exception").unwrap();
        assert!(reason.contains("Open verification evidence packages"), "{reason}");
    }
}

#[test]
fn detached_keys_stay_in_their_archive() {
    let document = ("meter.ocmf", fixture("OCMF/OCMF-Testdata-01.ocmf"));
    let key = ("meter_publicKey.txt", fixture("OCMF/OCMF-Testdata-01_publicKey.txt"));
    let wrong = ("meter_publicKey.txt", to_hex(&encode_ec_public_key_info("1.2.840.10045.3.1.7", &TestKey::new(7).public())).into_bytes());
    let files = |files: &[&(&str, Vec<u8>)]| files.iter().map(|(name, data)| InputFile::new(*name, data.clone())).collect::<Vec<_>>();
    let archive = |name: &str, files: [&(&str, Vec<u8>); 2]| {
        InputFile::new(name, gzip(&tar(&files.map(|(name, data)| (*name, data.as_slice())))))
    };
    let good = sessions_of_report(&files(&[&document, &key])).remove(0);
    let bad = sessions_of_report(&files(&[&document, &wrong])).remove(0);
    assert_eq!((&good["dimensions"]["signature"], &bad["dimensions"]["signature"]), (&json!("valid"), &json!("invalid")));
    let (a, b) = (archive("a.tar.gz", [&document, &key]), archive("b.tar.gz", [&document, &wrong]));
    assert_eq!(sessions_of_report(&[a.clone(), b.clone()]), [good.clone(), bad.clone()]);
    assert_eq!(sessions_of_report(&[b, a.clone()]), [bad, good]);

    // A key outside of the archive is no key for a document within.
    let keyless = InputFile::new("c.tar.gz", gzip(&tar(&[(document.0, &document.1), ("note.txt", b"no key")])));
    let outside = record(&[keyless, InputFile::new(key.0, key.1.clone())]);
    assert_ne!(outside.sessions().next().unwrap().status(), SessionVerificationResult::ValidSignature);

    // Of two keys with the same name the fitting one is taken.
    for pair in [[&document, &key, &wrong], [&document, &wrong, &key], [&key, &wrong, &document]] {
        let session = sessions_of_report(&files(&pair)).remove(0);
        assert_eq!((&session["dimensions"]["signature"], session.items("errorCodes").len()), (&json!("valid"), 0), "{session}");
    }
    // The same key twice is no contradiction.
    let twice = sessions_of_report(&files(&[&document, &key, &key])).remove(0);
    assert_eq!(twice["dimensions"]["signature"], "valid");
}

#[test]
fn every_session_keeps_its_source() {
    let (a, b) = (receipt("a", 1, 5, Some("base64")), receipt("b", 2, 6, Some("hex")));
    let merged = record(&[file(&a), file(&b)]);
    assert!(merged.json.get("keyIdGeneration").is_none());
    for (origin, source) in merged.origins.iter().zip([&a, &b]) {
        let original = origin.file.as_ref().unwrap();
        assert_eq!((&original.name, original.data.as_slice()), (&file(source).name, source.to_string().as_bytes()));
        assert_eq!(origin.document.as_ref().unwrap()["keyIdGeneration"], source["keyIdGeneration"]);
    }
    // Verified again, each session still has the keys of its own record.
    let again = Chargy::new(["en"]).verify_record(&merged).unwrap();
    let results = |record: &Record| record.sessions().map(|session| session.json["evVerificationResult"].clone()).collect::<Vec<_>>();
    assert_eq!(results(&again), results(&merged));
    assert!(results(&again).iter().all(|result| {
        result["evMeasurementResults"][0]["valueResults"][0]["signatureVerification"]["status"] == "allValid"
    }));
}

/// The invariant CHARGY-INV-001 of ChargyCore.TS.
#[test]
fn a_changed_reading_is_never_valid() {
    let mut random = Random::new(0x001);
    for _ in 0..12 {
        let (key, energy) = (random.between(1, 65_535) as u32, random.between(0, 99_999_999));
        let mut record = receipt("a", key, energy, *random.pick(&[None, Some("hex"), Some("base64")]));
        assert_eq!(verdicts(&[&record])[0].1["status"], "allValid", "{key} {energy}");
        reading(&mut record)["value"] = format!("{} Wh", energy + 1).into();
        assert_eq!(verdicts(&[&record])[0].1["status"], "noneValid", "{key} {energy}");
    }
}

/// The invariant CHARGY-INV-003 of ChargyCore.TS.
#[test]
fn records_do_not_influence_each_other() {
    let encodings = [None, Some("hex"), Some("base64")];
    let mut random = Random::new(0x003);
    for first in encodings {
        for second in encodings {
            let energy = random.between(0, 99_999_999);
            let (left, mut right) = (receipt("a", 1, energy, first), receipt("b", 2, energy, second));
            let changed = random.flag();
            if changed {
                reading(&mut right)["value"] = format!("{} Wh", energy + 1).into();
            }
            let expected = [verdicts(&[&left]), verdicts(&[&right])].concat();
            assert_eq!(expected[0].1["status"], "allValid");
            assert_eq!(expected[1].1["status"], if changed { "noneValid" } else { "allValid" });
            assert_eq!(verdicts(&[&left, &right]), expected, "{first:?} {second:?} {changed}");
            assert_eq!(verdicts(&[&right, &left]), expected, "{first:?} {second:?} {changed}");
        }
    }
    let (a, b) = (receipt("a", 1, 5, Some("hex")), receipt("b", 1, 5, None));
    let alone = sessions_of_report(&[file(&a)]);
    let of_a = |files: &[InputFile]| sessions_of_report(files).into_iter().filter(|session| session["id"] == "a").collect::<Vec<_>>();
    assert_eq!((of_a(&[file(&a), file(&b)]), of_a(&[file(&b), file(&a)])), (alone.clone(), alone));
}

/// The invariant CHARGY-INV-004 of ChargyCore.TS.
#[test]
fn another_record_cannot_supply_a_missing_key() {
    let mut random = Random::new(0x004);
    for _ in 0..6 {
        let (key, energy) = (random.between(1, 65_535) as u32, random.between(0, 99_999_999));
        let generation = *random.pick(&[None, Some("hex"), Some("base64")]);
        let missing = without_vehicles(receipt("a", key, energy, generation));
        let donor = receipt("b", key, energy, generation);
        let alone = verdicts(&[&missing]);
        assert_eq!(alone[0].1["signatures"][0]["status"], "unknownPublicKey");
        for pair in [[&donor, &missing], [&missing, &donor]] {
            let together = verdicts(&pair);
            assert_eq!(together[1].1["status"], "allValid");
            assert_eq!(together[0], alone[0]);
        }
    }
    // A detached key with the right identifier is no key of the vehicle.
    let missing = without_vehicles(receipt("a", 1, 5, None));
    let mut key = receipt("b", 1, 5, None)["electricVehicles"][0]["publicKeys"][0].take();
    key["@context"] = "https://open.charging.cloud/contexts/publicKey+json".into();
    let merged = record(&[file(&missing), InputFile::new("key.json", key.to_string())]);
    let result = &merged.json["chargingSessions"][0]["evVerificationResult"]["evMeasurementResults"][0]["valueResults"][0];
    assert_eq!(result["signatureVerification"]["signatures"][0]["status"], "unknownPublicKey");
}

#[test]
fn records_may_use_the_same_name_for_different_keys() {
    let (a, b) = (receipt("a", 1, 5, None), receipt("b", 2, 6, None));
    assert_eq!(a["electricVehicles"][0]["publicKeys"][0]["@id"], b["electricVehicles"][0]["publicKeys"][0]["@id"]);
    for pair in [[&a, &b], [&b, &a]] {
        let merged = record(&pair.map(file));
        assert!(!merged.json.to_string().contains("EV_SIGNATURE_AMBIGUOUS_KEY"));
        assert!(verdicts(&pair).iter().all(|(_, verdict)| verdict["status"] == "allValid"));
    }
}

#[test]
fn broken_neighbours() {
    let good = receipt("a", 1, 5, None);
    let alone = sessions_of_report(&[file(&good)]);
    let mut broken = receipt("broken", 2, 6, None);
    broken["chargingSessions"][0]["measurements"] = json!([{ "values": [{ "value": "invalid" }] }]);
    let list = json!({ "@id": "list", "@context": RECORD, "chargingSessions": "invalid" });
    for bad in [file(&broken), file(&list), InputFile::new("broken.json", r#"{"@context":}"#)] {
        for pair in [[file(&good), bad.clone()], [bad.clone(), file(&good)]] {
            let report = create_report(&pair, &ReportOptions::default()).unwrap();
            assert_eq!(report.report().sessions().cloned().collect::<Vec<_>>(), alone, "{}", bad.name);
            assert_eq!(report.report().as_json()["invalidDataSetCount"], 1);
            let invalid = &report.record().unwrap().json["invalidDataSets"][0];
            assert_eq!((&invalid["name"], &invalid["result"]["status"]), (&json!(bad.name), &json!("InvalidSessionFormat")));
        }
    }
}

#[test]
fn contexts_of_a_record() {
    let original = parse(RECEIPT).unwrap();
    let with_context = |context: Value| {
        let mut record = original.clone();
        record["@context"] = context;
        verify_text(record.to_string())
    };
    let results: Vec<_> = [json!(RECORD), json!([RECORD, RECORD_EV]), json!([RECORD_EV, RECORD])].into_iter().map(|context| {
        let Outcome::Record(record) = with_context(context) else { panic!() };
        record.json["chargingSessions"][0]["evVerificationResult"].clone()
    }).collect();
    assert_eq!(results[0]["status"], "warning");
    assert_eq!(results[0]["evMeasurementResults"][0]["valueResults"][0]["signatureVerification"]["status"], "allValid");
    assert!(results[1] == results[0] && results[2] == results[0]);
    for context in [json!([RECORD_EV]), json!(["urn:test:other"]), json!([]), json!(5)] {
        assert!(!matches!(with_context(context.clone()), Outcome::Record(_)), "{context}");
    }

    let mut without_begin = original.clone();
    without_begin.as_object_mut().unwrap().remove("begin");
    let Outcome::Record(record) = verify_text(without_begin.to_string()) else { panic!() };
    assert!(record.json.get("begin").is_none());
}

#[test]
fn malformed_records() {
    for context in [json!(RECORD), json!([RECORD, RECORD_EV])] {
        for members in [
            json!({}), json!({ "chargingSessions": null }), json!({ "chargingSessions": {} }), json!({ "chargingSessions": "session" }),
            json!({ "chargingSessions": [null] }), json!({ "chargingSessions": [{}] }), json!({ "chargingSessions": [{ "@id": 1 }] }),
            json!({ "chargingSessions": [], "begin": null }), json!({ "chargingSessions": [], "begin": 1 }),
            json!({ "chargingSessions": [], "end": {} }),
        ] {
            let mut record = members.clone();
            record["@context"] = context.clone();
            let Outcome::Failed(reason) = verify_text(record.to_string()) else { panic!("{record}") };
            assert_eq!((reason.status, reason.certainty), (SessionVerificationResult::InvalidSessionFormat, 0.0), "{record}");
        }
    }
    assert!(matches!(verify_text(json!({ "@context": RECORD, "chargingSessions": [] }).to_string()), Outcome::Record(_)));
}

#[test]
fn a_file_cannot_bring_its_own_results() {
    let ocmf = "https://open.charging.cloud/contexts/SessionSignatureFormats/OCMFv1.0+json";
    let claimed = |count: usize| -> Value {
        (0..count).map(|i| json!({
            "timestamp": format!("2026-12-01T1{i}:00:00Z"), "value": (1000 + 40 * i).to_string(), "result": { "status": "ValidSignature" },
        })).collect()
    };
    let verify = |mut session: Value| {
        session["@id"] = "session".into();
        let Outcome::Record(record) = verify_text(json!({ "@context": RECORD, "chargingSessions": [session] }).to_string()) else { panic!() };
        record.json["chargingSessions"][0].clone()
    };
    let session = verify(json!({
        "@context": ocmf,
        "verificationResult": { "status": "ValidSignature", "dimensions": {
            "signature": "valid", "keyTrust": "trusted", "completeness": "complete", "ev": "valid",
        } },
        "measurements": [{
            "energyMeterId": "M1", "name": "ENERGY", "obis": "1-b:1.8.0", "unit": "kWh", "scale": 0, "values": claimed(2),
            "verificationResult": { "status": "ValidSignature" },
        }],
    }));
    assert!(!session.to_string().contains("ValidSignature"), "{session}");
    let dimensions = &session["verificationResult"]["dimensions"];
    assert_eq!(session["verificationResult"]["status"], "Unvalidated");
    assert_eq!(dimensions["readings"], json!({ "valid": 0, "invalid": 0, "notEvaluated": 2 }));
    for dimension in ["signature", "keyTrust", "completeness", "ev"] {
        assert_eq!(dimensions[dimension], "not-evaluated", "{dimension}");
    }

    let short = verify(json!({ "@context": ocmf, "measurements": [{ "obis": "1-b:1.8.0", "unit": "kWh", "values": claimed(1) }] }));
    assert!(!short.to_string().contains("ValidSignature"), "{short}");
    assert_eq!(short["verificationResult"]["dimensions"]["completeness"], "incomplete");
    assert_eq!(short["verificationResult"]["dimensions"]["timestampOrder"], "not-evaluated");

    assert!(verify(json!({ "evVerificationResult": { "status": "valid" } })).get("evVerificationResult").is_none());

    // The signature covers the reading as it was in the file.
    let mut stored = parse(RECEIPT).unwrap();
    reading(&mut stored)["result"] = json!({ "status": "valid" });
    let Outcome::Record(record) = verify_text(stored.to_string()) else { panic!() };
    let session = &record.json["chargingSessions"][0];
    assert_eq!((&session["evVerificationResult"]["status"], &session["verificationResult"]["dimensions"]["ev"]),
               (&json!("invalid"), &json!("invalid")));
    assert!(session["evMeasurements"][0]["values"][0].get("result").is_none());

    // Nobody checked the readings of this station.
    let Outcome::Record(record) = verify_text(fixture("ev/full-session-ctr-ev.json")) else { panic!() };
    let session = record.sessions().next().unwrap();
    assert_eq!(session.status(), SessionVerificationResult::UnknownSessionFormat);
    let readings: Vec<_> = session.measurements().flat_map(|series| series.readings()).collect();
    assert!(!readings.is_empty() && readings.iter().all(|reading| reading.json.get("result").is_none()));
}

/// The invariant CHARGY-INV-002 of ChargyCore.TS.
#[test]
fn a_file_cannot_vouch_for_its_key() {
    let original = parse(&fixture_text("PTBContainer/ptb-ocmf-testdata-01.json")).unwrap();
    for claim in ["verified", "current-only", "revoked"] {
        let mut container = original.clone();
        container["keyTrust"] = claim.into();
        container["verificationResult"] = json!({ "dimensions": { "keyTrust": claim } });
        container["keyEvidence"] = json!({ "status": claim });
        container["meterKeyTrust"] = json!({ "bindings": [] });
        let Outcome::Record(record) = verify_text(container.to_string()) else { panic!() };
        let dimensions = &record.json["chargingSessions"][0]["verificationResult"]["dimensions"];
        assert_eq!((&dimensions["signature"], &dimensions["keyTrust"]), (&json!("valid"), &json!("not-evaluated")));
        assert!(dimensions.get("keyEvidence").is_none());
    }
}

#[test]
fn different_keys_for_the_same_meter() {
    let first = fixture_text("chargeIT/chargeIT-Testdata-02.chargy");
    let mut second = parse(&first).unwrap();
    for reading in second["signedMeterValues"].as_array_mut().unwrap() {
        reading["meterInfo"]["publicKey"] = format!("04{}", "ff".repeat(48)).into();
    }
    let merged = record(&[InputFile::new("first.chargy", first), InputFile::new("second.chargy", second.to_string())]);
    assert!(merged.errors().iter().any(|error| error.str_at("code") == Some("AMBIGUOUS_METER_KEY")), "{:?}", merged.errors());
    let sessions: Vec<_> = merged.sessions().collect();
    let meter = sessions[0].measurements().next().unwrap().meter_id().unwrap();
    assert!(merged.devices.meter(meter).is_none());
    // Each session still counts with the key of its own file.
    assert_eq!(sessions[0].status(), SessionVerificationResult::ValidSignature);
    assert_ne!(sessions[1].status(), SessionVerificationResult::ValidSignature);
}

#[test]
fn a_meter_that_counts_backwards() {
    let verified = record(&[InputFile::new("a.alfen", fixture("alfen/signed-negative-scale.alfen"))]);
    assert_eq!(verified.sessions().next().unwrap().status(), SessionVerificationResult::ValidSignature);
    let mut reversed = verified.json.clone();
    reversed["chargingSessions"][0]["measurements"][0]["values"].as_array_mut().unwrap().reverse();
    let Outcome::Record(reversed) = verify_text(reversed.to_string()) else { panic!() };
    let session = reversed.sessions().next().unwrap();
    assert_eq!(session.status(), SessionVerificationResult::InplausibleMeasurement);
    assert_eq!(session.json["verificationResult"]["dimensions"]["totalEnergyPlausibility"], "implausible");
}

#[test]
fn rules_for_the_energy_of_a_session() {
    let verify = |path: &str, threshold: Option<&str>| {
        let rule = |threshold| json!({ "chargingSession": { "totalEnergy": { "rule": [">", threshold, "Wh"], "level": "low" } } });
        let rules = threshold.map_or_else(ValidationRules::default, |threshold| ValidationRules::new(rule(threshold)));
        let Outcome::Record(record) = Chargy::new(["en"]).with_validation_rules(rules).verify(&[InputFile::new("a.json", fixture(path))])
            else { panic!() };
        let status = record.sessions().next().unwrap().status();
        (status, record.warnings().len())
    };
    assert_eq!(ValidationRules::default().total_energy_rule(), Some(&json!([">", "1500", "kWh"])));
    let (valid, implausible) = (SessionVerificationResult::ValidSignature, SessionVerificationResult::InplausibleMeasurement);
    for path in ["chargeIT/bsm/bsm-ws36a-good.json", "chargeIT/chargeIT-Testdata-02.chargy"] {
        assert_eq!(verify(path, None), (valid, 0), "{path}");
        assert_eq!(verify(path, Some("1")), (implausible, 1), "{path}");
    }
    assert_eq!(verify("chargeIT/chargeIT-Testdata-02.chargy", Some("0")).0, implausible);
    let report = sessions_of_report(&[InputFile::new("a.chargy", fixture("chargeIT/chargeIT-Testdata-02.chargy"))]);
    assert_eq!(report[0]["measurements"][0]["energyDelta"], "2334240 J");
}

#[test]
fn a_live_link_among_other_files() {
    let link = InputFile::new("live.json", fixture("live-link.json"));
    assert!(matches!(verify(std::slice::from_ref(&link)), Outcome::LiveLink(_)));
    let receipt = receipt("a", 1, 5, None);
    for files in [[link.clone(), file(&receipt)], [file(&receipt), link.clone()]] {
        let merged = record(&files);
        assert_eq!(merged.sessions().map(|session| session.id()).collect::<Vec<_>>(), ["a"]);
        let invalid = merged.json.items("invalidDataSets").next().unwrap();
        assert_eq!((&invalid["name"], &invalid["result"]["@context"]), (&json!("live.json"), &json!(crate::live_link::CONTEXT)));
    }
}

#[test]
fn links() {
    for (text, expected) in [
        ("https://chargy.charging.cloud/charging-session?id=123#details", true), ("http://example.com/path", true),
        (" https://example.com \r\n", true), ("chargy.charging.cloud", false), ("javascript:alert(1)", false),
        ("file:///etc/passwd", false), ("ftp://example.com", false), ("https://example.com/a b", false), ("ordinary text", false),
    ] {
        match verify_text(text) {
            Outcome::Url(url) => assert!(expected && url == json!({ "@context": crate::URL_CONTEXT, "url": text.trim() }), "{text}"),
            other => assert!(!expected, "{text} {other:?}"),
        }
    }
    let resolve = |url: Value| match url.str_at("url") {
        Some("https://chargy.charging.cloud/service") => {
            json!({ "url": url["url"], "@context": url["@context"], "serviceTypes": ["chargy"], "serviceData": { "source": "lookup" } })
        }
        _ => url,
    };
    let chargy = Chargy::new(["en"]).with_url_resolver(resolve);
    let of = |chargy: &Chargy, text: &str| match chargy.verify(&[InputFile::new("url.txt", text)]) {
        Outcome::Url(url) => url,
        other => panic!("{other:?}"),
    };
    assert_eq!(of(&chargy, "https://chargy.charging.cloud/service")["serviceData"]["source"], "lookup");
    for (chargy, text) in [(&chargy, "https://example.com/"), (&Chargy::new(["en"]), "https://chargy.charging.cloud/service")] {
        assert_eq!(of(chargy, text), json!({ "@context": crate::URL_CONTEXT, "url": text }));
    }
}

#[test]
fn qr_codes() {
    for extension in ["png", "svg"] {
        let data = fixture(&format!("simple-urls/chargy.charging.cloud_QRCode.{extension}"));
        let outcome = verify(&[InputFile::new(format!("code.{extension}"), data)]);
        if cfg!(feature = "qr-codes") {
            let Outcome::Url(url) = outcome else { panic!("{extension} {outcome:?}") };
            assert_eq!(url["url"], "https://chargy.charging.cloud/");
        } else {
            assert!(!matches!(outcome, Outcome::Url(_)));
        }
    }
}

#[test]
fn records_within_a_pdf_file() {
    let data = fixture("SAFE/SAFE-Testdata-02_withXMLNamespace.pdf");
    let outcome = verify(&[InputFile::new("invoice.pdf", data.clone())]);
    if cfg!(feature = "pdf") {
        let Outcome::Record(record) = outcome else { panic!("{outcome:?}") };
        assert!(record.sessions().len() > 0);
        assert!(record.sessions().all(|session| session.status() == SessionVerificationResult::ValidSignature));
        let mut random = Random::new(0x9df);
        for _ in 0..30 {
            verify(&[InputFile::new("invoice.pdf", random.damage(&data, 20))]);
        }
    } else {
        assert!(!matches!(outcome, Outcome::Record(_)));
    }
}

#[test]
fn merged_records_keep_all_parties() {
    let records = ["2026-10-15T12:00:00+02:00", "2026-10-15T11:00:00Z"].iter().enumerate().map(|(i, time)| json!({
        "@id": format!("{i}"), "@context": RECORD, "begin": time, "end": time, "description": { "en": format!("{i}") },
        "chargingSessions": [{ "@id": format!("session-{i}") }], "contracts": [{ "@id": format!("contract-{i}") }],
        "publicKeys": [{ "subject": "meter", "algorithm": "test", "value": format!("{i}") }],
    })).collect::<Vec<_>>();
    let merged = crate::merge_records(&records.iter().map(|json| Record::new(json.clone()).unwrap()).collect::<Vec<_>>());
    let imported = record(&records.iter().map(file).collect::<Vec<_>>());
    for result in [&merged.json, &imported.json] {
        let all = |list: &str, member: &str| result.items(list).map(|item| item.str_at(member).unwrap()).collect::<Vec<_>>();
        assert_eq!((&result["begin"], &result["end"]), (&records[0]["begin"], &records[1]["end"]));
        assert_eq!(result["description"], json!({ "en": "0" }));
        assert_eq!(all("publicKeys", "value"), ["0", "1"]);
        assert_eq!(all("contracts", "@id"), ["contract-0", "contract-1"]);
        assert_eq!(all("chargingSessions", "@id"), ["session-0", "session-1"]);
    }

    let parties = |lists: Value| {
        let mut record = lists;
        record["@context"] = RECORD.into();
        record["chargingSessions"] = json!([]);
        Record::new(record).unwrap()
    };
    let first = parties(json!({ "gridOperators": [{ "@id": "DE*VEN" }], "eMobilityProviders": [{ "@id": "DE*GDF" }] }));
    let second = parties(json!({ "gridOperators": [{ "@id": "DE*50H" }], "mediationServices": [{ "@id": "DE*MED" }] }));
    let merged = crate::merge_records([&first, &second]).json;
    assert_eq!(merged["gridOperators"], json!([{ "@id": "DE*VEN" }, { "@id": "DE*50H" }]));
    assert_eq!((merged.items("eMobilityProviders").len(), merged.items("mediationServices").len()), (1, 1));
    assert_eq!(crate::merge_records([&parties(json!({})), &first]).json["gridOperators"], json!([{ "@id": "DE*VEN" }]));
}

#[test]
fn only_a_common_way_to_name_keys_is_kept() {
    let partial = Record::new(json!({ "@context": RECORD, "chargingSessions": [] })).unwrap();
    let mut explicit = partial.clone();
    explicit.json["keyIdGeneration"] = json!(["raw", "SHA-256", "base64"]);
    let merged = |records: &[&Record]| crate::merge_records(records.iter().copied()).json.get("keyIdGeneration").cloned();
    assert_eq!(merged(&[&explicit, &explicit]), Some(explicit.json["keyIdGeneration"].clone()));
    assert_eq!(merged(&[&partial, &explicit]), None);
    assert_eq!(merged(&[&explicit, &partial, &explicit]), None);
}

/// One `Chargy` serves many threads.
#[test]
fn parallel_imports() {
    let chargy = Chargy::new(["en"]);
    let verify = |path: &str| {
        let Outcome::Record(record) = chargy.verify(&[InputFile::new("a.chargy", fixture(path))]) else { panic!() };
        let session = record.sessions().next().unwrap();
        let meter = session.measurements().next().unwrap().meter_id().unwrap().to_string();
        (session.status(), meter)
    };
    std::thread::scope(|scope| {
        for (path, meter) in [
            ("chargeIT/chargeIT-Testdata-02.chargy", "0901454D4800007F9F3E"), ("chargeIT/bsm/bsm-ws36a-good.json", "001BZR1521070003"),
        ].repeat(4) {
            let verify = &verify;
            scope.spawn(move || assert_eq!(verify(path), (SessionVerificationResult::ValidSignature, meter.to_string())));
        }
    });
}
