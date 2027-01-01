/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Receipts signed by keys of the tests. So everything about them can be
//! changed before they are signed, not only afterwards.

use super::dual_record::reconcile;
use super::*;
use crate::bytes::{sha256, to_hex};
use crate::document_signatures::{canonical_object_hash, collect_public_keys, DERIVED_MEMBERS};
use crate::json::parse;
use crate::model::Record;
use crate::testing::TestKey;

const FULL: &str = include_str!("../../tests/fixtures/ev/full-session-ctr-ev.json");
const VEHICLE_KEY: &str = "urn:key:ev:fixture:1";
const STATION_KEY: &str = "urn:key:station:fixture:1";
const NOT_SIGNED: [&str; 3] = ["signatures", "stationCountersignatures", "result"];
const NOT_COUNTERSIGNED: [&str; 2] = ["stationCountersignatures", "result"];

struct Signed {
    record: Value,
    vehicle: TestKey,
    station: TestKey,
}

impl Signed {
    /// The fixture with the keys of the tests.
    fn new(vehicle: TestKey, station: TestKey) -> Self {
        let mut record = parse(FULL).unwrap();
        for (pointer, key, usage) in [
            ("/electricVehicles/0/publicKeys/0", &vehicle, "scheduleReadings"), ("/chargingStations/0/publicKeys/0", &station, "signCPEvents"),
        ] {
            let entry = record.pointer_mut(pointer).unwrap();
            entry["algorithm"] = key.algorithm.into();
            entry["value"] = to_hex(&key.public()).into();
            entry["keyUsage"].as_array_mut().unwrap().extend([json!("signCPEvents"), json!(usage)]);
        }
        let mut signed = Self { record, vehicle, station };
        signed.sign();
        signed
    }

    fn session(&mut self) -> &mut Value {
        &mut self.record["chargingSessions"][0]
    }

    fn at(&mut self, pointer: &str) -> &mut Value {
        self.session().pointer_mut(pointer).unwrap_or_else(|| panic!("{pointer}"))
    }

    /// The first reading of the vehicle.
    fn reading(&mut self) -> &mut Value {
        self.at("/evMeasurements/0/values/0")
    }

    fn sign_by(&self, receipt: &mut Value, by_vehicle: bool, excluded: &[&str]) {
        let (key, id) = if by_vehicle { (&self.vehicle, VEHICLE_KEY) } else { (&self.station, STATION_KEY) };
        receipt["signatures"] = json!([key.sign_object(receipt, id, excluded)]);
    }

    fn countersign(&self, receipt: &mut Value) {
        receipt["stationCountersignatures"] = json!([self.station.sign_object(receipt, STATION_KEY, &NOT_COUNTERSIGNED)]);
    }

    /// Signs all receipts again, with the right context and the right hashes.
    fn sign(&mut self) {
        let mut session = self.session().clone();
        let original = session.clone();
        for (list, kind) in [("clockComparisons", ReceiptKind::ClockComparison), ("evMeasurements", ReceiptKind::Measurement)] {
            for series in session[list].as_array_mut().unwrap() {
                let context = signature_context(kind, &original, Some(series));
                let mut previous = Value::Null;
                for entry in series["values"].as_array_mut().unwrap() {
                    entry["signatureContext"] = context.clone();
                    entry["previousValueHash"] = previous;
                    self.sign_by(entry, true, &NOT_SIGNED);
                    if entry.get("stationCountersignatures").is_some() {
                        self.countersign(entry);
                    }
                    previous = canonical_object_hash(entry, &DERIVED_MEMBERS).into();
                }
            }
        }
        let mut previous = Value::Null;
        for (index, entry) in session["evConfirmations"].as_array_mut().unwrap().iter_mut().enumerate() {
            entry["signatureContext"] = signature_context(ReceiptKind::Confirmation, &original, None);
            entry["sequenceNumber"] = (index + 1).into();
            entry["previousConfirmationHash"] = previous;
            self.sign_by(entry, true, &NOT_SIGNED);
            self.countersign(entry);
            previous = canonical_object_hash(entry, &["stationCountersignatures"]).into();
        }
        for entry in session["scheduledReadingRequests"].as_array_mut().unwrap() {
            entry["signatureContext"] = signature_context(ReceiptKind::ScheduledReading, &original, None);
            let by_vehicle = entry["issuerRole"] == "electricVehicle";
            self.sign_by(entry, by_vehicle, &["signatures", "acknowledgement", "fulfillment"]);
        }
        for entry in session.get_mut("legallyRelevantLogMessages").and_then(Value::as_array_mut).into_iter().flatten() {
            entry["signatureContext"] = signature_context(ReceiptKind::ControlPilot, &original, None);
            let by_vehicle = entry["data"]["issuerRole"] == "electricVehicle";
            self.sign_by(entry, by_vehicle, &["signatures"]);
        }
        *self.session() = session;
    }

    fn keys(&self) -> Vec<DocumentPublicKey> {
        collect_public_keys(&self.record)
    }

    fn verify(&self) -> Value {
        verify(&self.record, &self.keys())
    }
}

fn signed() -> Signed {
    Signed::new(TestKey::new(1), TestKey::new(2))
}

fn verify(record: &Value, keys: &[DocumentPublicKey]) -> Value {
    verify_with(record, keys, None)
}

fn verify_with(record: &Value, keys: &[DocumentPublicKey], energy_balance: Option<&Value>) -> Value {
    let options = Options { public_keys: keys, energy_balance, certificates: None };
    verify_session(&record["chargingSessions"][0], record, &mut SessionOrigin::default(), &options).unwrap()
}

/// A session without signatures.
fn verify_unsigned(session: Value) -> Value {
    verify(&json!({ "chargingSessions": [session] }), &[])
}

fn codes(result: &Value) -> Vec<String> {
    session_summary(result, None).items("findingCodes").filter_map(|code| code.as_str().map(Into::into)).collect()
}

fn has(result: &Value, code: &str) -> bool {
    codes(result).iter().any(|found| found == code)
}

#[test]
fn every_algorithm_signs_every_receipt() {
    for algorithm in ["ECDSA-secp256r1", "ECDSA-secp384r1", "ECDSA-secp521r1", "EdDSA-Ed25519", "EdDSA-Ed448", "ML-DSA-65"] {
        let mut signed = Signed::new(TestKey::of(algorithm, 1), TestKey::new(2));
        let result = signed.verify();
        for list in ["clockComparisonResults", "evMeasurementResults", "evConfirmationResults", "scheduledReadingResults"] {
            assert_eq!(result[list][0]["status"], "valid", "{algorithm} {list}");
        }
        assert_eq!(result["evMeasurementResults"][0]["delta"], "24.9 kWh");
        signed.reading()["uptime"] = "10001 s".into();
        let value = &signed.verify()["evMeasurementResults"][0]["valueResults"][0];
        assert_eq!((&value["status"], &value["signatureVerification"]["status"]), (&json!("invalid"), &json!("noneValid")), "{algorithm}");
    }
}

#[test]
fn who_may_sign_a_reading() {
    type Change = fn(&mut Signed, &mut Vec<DocumentPublicKey>);
    let cases: [(&str, &str, &str, Change); 21] = [
        ("authorized", "authorized", "", |_, _| {}),
        ("contract of ISO 15118-2", "authorized", "", |_, keys| keys[0].certificate_role = Some("iso15118-2-contract".into())),
        ("its meter", "authorized", "", |_, keys| keys[0].energy_meter_ids = Some(vec!["urn:meter:ev:fixture:1".into()])),
        ("short role", "authorized", "", |s, _| s.reading()["signatures"][0]["signerRole"] = "vehicle".into()),
        ("no trusted keys", "unproven", "EV_SIGNATURE_ISSUER_UNBOUND", |_, keys| keys.clear()),
        ("no context", "unproven", "EV_SIGNATURE_CONTEXT_UNBOUND", |s, _| {
            let mut reading = s.reading().clone();
            reading.as_object_mut().unwrap().remove("signatureContext");
            s.sign_by(&mut reading, true, &NOT_SIGNED);
            *s.reading() = reading;
        }),
        ("role of a station", "rejected", "EV_SIGNATURE_KEY_NOT_AUTHORIZED", |_, keys| {
            keys[0].certificate_role = Some("station".into());
        }),
        ("other usage", "rejected", "EV_SIGNATURE_KEY_NOT_AUTHORIZED", |_, keys| keys[0].key_usage = vec!["scheduleReadings".into()]),
        ("other meter", "rejected", "EV_SIGNATURE_KEY_NOT_AUTHORIZED", |_, keys| keys[0].energy_meter_ids = Some(vec!["other".into()])),
        ("other curve", "rejected", "EV_SIGNATURE_KEY_NOT_AUTHORIZED", |_, keys| keys[0].algorithm = "ECDSA-secp384r1".into()),
        ("meter with another key", "rejected", "EV_SIGNATURE_KEY_NOT_AUTHORIZED", |s, _| {
            s.record["electricVehicles"][0]["energyMeters"][0]["publicKeyIds"] = json!(["other"]);
        }),
        ("signed as station", "rejected", "EV_SIGNATURE_KEY_NOT_AUTHORIZED", |s, _| {
            s.reading()["signatures"][0]["signerRole"] = "chargingStation".into();
        }),
        ("other certificate", "rejected", "EV_SIGNATURE_KEY_NOT_AUTHORIZED", |s, _| {
            s.reading()["signatures"][0]["certificateRole"] = "iso15118-20-vehicle".into();
        }),
        ("key of another vehicle", "rejected", "EV_SIGNATURE_ISSUER_UNBOUND", |_, keys| keys[0].subject = Some("urn:ev:other".into())),
        ("other direction", "rejected", "EV_SIGNATURE_CONTEXT_UNBOUND", |s, _| *s.at("/evMeasurements/0/direction") = "discharge".into()),
        ("vehicle listed twice", "rejected", "EV_SIGNATURE_AMBIGUOUS_ISSUER", |s, _| {
            let twice = s.record["electricVehicles"][0].clone();
            s.record["electricVehicles"].as_array_mut().unwrap().push(twice);
        }),
        ("series of another vehicle", "rejected", "EV_SIGNATURE_REFERENCE_CONFLICT", |s, _| {
            *s.at("/evMeasurements/0/electricVehicleId") = "urn:ev:other".into();
        }),
        ("key trusted twice", "rejected", "EV_SIGNATURE_AMBIGUOUS_KEY", |_, keys| keys.push(keys[0].clone())),
        ("value not signed", "rejected", "EV_SIGNATURE_INCOMPLETE_COVERAGE", |s, _| {
            let mut reading = s.reading().clone();
            s.sign_by(&mut reading, true, &["signatures", "stationCountersignatures", "value"]);
            *s.reading() = reading;
        }),
        ("absent member not signed", "rejected", "EV_SIGNATURE_INCOMPLETE_COVERAGE", |s, _| {
            let mut reading = s.reading().clone();
            s.sign_by(&mut reading, true, &["signatures", "stationCountersignatures", "warnings"]);
            *s.reading() = reading;
        }),
        // No other trusted key is tried.
        ("unknown key", "rejected", "EV_SIGNATURE_ISSUER_UNBOUND", |s, _| s.reading()["signatures"][0]["keyId"] = "unknown".into()),
    ];
    for (name, authorization, code, change) in cases {
        let mut signed = signed();
        let mut keys = signed.keys();
        keys.sort_by_key(|key| key.subject.as_deref() != Some("urn:ev:fixture:1"));
        if name != "no trusted keys" {
            // Otherwise a changed key would contradict the one of the document.
            signed.record["electricVehicles"][0]["publicKeys"] = json!([]);
            signed.record["chargingStations"][0]["publicKeys"] = json!([]);
        }
        change(&mut signed, &mut keys);
        let result = verify(&signed.record, &keys);
        let signatures = &result["evMeasurementResults"][0]["valueResults"][0]["signatureVerification"];
        let assessment = &signatures["assessments"][0];
        assert_eq!(assessment["authorization"], authorization, "{name} {assessment}");
        assert!(if code.is_empty() {
            assessment.items("findings").len() == 0
        } else {
            assessment.items("findings").any(|finding| finding["code"] == code)
        }, "{name} {assessment}");
        // The signature itself is valid in each case but the last one.
        assert_eq!(signatures["status"], if name == "unknown key" { "noneValid" } else { "allValid" }, "{name}");
    }
}

#[test]
fn countersignatures_of_the_station() {
    let of = |signed: &Signed, keys: &[DocumentPublicKey]| {
        let value = &verify(&signed.record, keys)["evMeasurementResults"][0]["valueResults"][0];
        (value["status"].clone(), value["countersignatureVerification"]["assessments"][0].clone())
    };
    let original = signed();
    let (status, assessment) = of(&original, &original.keys());
    assert_eq!((status, &assessment["authorization"]), (json!("valid"), &json!("authorized")));
    assert_eq!((&assessment["issuerBound"], &assessment["contextBound"]), (&json!(true), &json!(true)));
    assert!(assessment.items("coveredProperties").any(|name| name == "signatures"));

    // Without the signature of the vehicle the station only says that there was a reading.
    let mut signed = signed();
    let mut reading = signed.reading().clone();
    reading["stationCountersignatures"] = json!([signed.station.sign_object(&reading, STATION_KEY, &NOT_SIGNED)]);
    *signed.reading() = reading;
    let result = signed.verify();
    let value = &result["evMeasurementResults"][0]["valueResults"][0];
    assert_eq!(value["countersignatureVerification"]["status"], "allValid");
    assert_eq!(value["countersignatureVerification"]["assessments"][0]["authorization"], "rejected");
    assert_eq!(value["signatureVerification"]["assessments"][0]["authorization"], "authorized");

    let finds = |assessment: &Value, code: &str| assessment.items("findings").any(|finding| finding["code"] == code);
    // The station signed a receipt of somebody nobody knows.
    let only_station: Vec<_> = original.keys().into_iter().filter(|key| key.certificate_role.as_deref() == Some("station")).collect();
    assert!(finds(&of(&original, &only_station).1, "EV_COUNTERSIGNATURE_PRIMARY_INVALID"));
    let mut unnamed = original.keys();
    unnamed.iter_mut().filter(|key| key.certificate_role.as_deref() != Some("station")).for_each(|key| key.subject = None);
    let (_, assessment) = of(&original, &unnamed);
    assert!(finds(&assessment, "EV_COUNTERSIGNATURE_PRIMARY_UNAUTHORIZED"), "{assessment}");
    assert_ne!(assessment["authorization"], "authorized");
}

#[test]
fn changed_receipts_of_every_kind() {
    let cases = [
        ("/clockComparisons/0/values/0/phase", "CLOCK_SIGNATURE_INVALID"),
        ("/clockComparisons/0/values/0/stationCountersignatures/0/value", "CLOCK_COUNTERSIGNATURE_INVALID"),
        ("/evMeasurements/0/values/0/statusMeter", "EV_VALUE_SIGNATURE_INVALID"),
        ("/evMeasurements/0/values/0/stationCountersignatures/0/value", "EV_VALUE_COUNTERSIGNATURE_INVALID"),
        ("/evConfirmations/0/protocol", "EV_CONFIRMATION_SIGNATURE_INVALID"),
        ("/evConfirmations/0/stationCountersignatures/0/value", "EV_CONFIRMATION_COUNTERSIGNATURE_INVALID"),
        ("/scheduledReadingRequests/0/reason", "SCHEDULED_READING_SIGNATURE_INVALID"),
        ("/legallyRelevantLogMessages/0/data/milestone", "CP_EVENT_SIGNATURE_INVALID"),
    ];
    let mut original = signed();
    original.session()["legallyRelevantLogMessages"] = json!([{
        "@id": "cp", "code": "CP_STATE_CHANGED", "timestamp": "2026-12-03T10:00:00.000Z",
        "data": { "issuerRole": "electricVehicle", "milestone": "plugIn" },
    }]);
    original.at("/clockComparisons/0/values/0")["stationCountersignatures"] = json!([]);
    original.sign();
    let result = original.verify();
    for (_, code) in cases {
        assert!(!has(&result, code), "{code}");
    }
    assert_eq!(result["controlPilotResult"]["events"][0]["signatureVerification"]["assessments"][0]["authorization"], "authorized");
    for (pointer, code) in cases {
        let mut changed = signed();
        changed.record = original.record.clone();
        *changed.at(pointer) = "MAYCAQECAQE=".into();
        let result = changed.verify();
        assert!(has(&result, code), "{pointer} {:?}", codes(&result));
        assert_eq!(result["status"], "invalid", "{pointer}");
    }
}

#[test]
fn chains_of_receipts() {
    for (list, prefix) in [("clockComparisons", "CLOCK"), ("evMeasurements", "EV")] {
        let results = if prefix == "EV" { "evMeasurementResults" } else { "clockComparisonResults" };
        let mut original = signed();
        assert_eq!(original.verify()[results][0]["chainValid"], true);
        // One left out at the beginning.
        original.at(&format!("/{list}/0/values")).as_array_mut().unwrap().remove(0);
        let result = original.verify();
        assert!(has(&result, &format!("{prefix}_CHAIN_INVALID_GENESIS")), "{list}");
        assert_eq!((&result[results][0]["chainValid"], &result[results][0]["status"]), (&json!(false), &json!("invalid")));
        // One left out in the middle.
        let mut original = signed();
        let values = original.at(&format!("/{list}/0/values")).as_array_mut().unwrap();
        values.push(values[1].clone());
        original.sign();
        original.at(&format!("/{list}/0/values")).as_array_mut().unwrap().remove(1);
        let result = original.verify();
        assert!(has(&result, &format!("{prefix}_CHAIN_BROKEN")), "{list}");
        // Nobody asked for a chain.
        original.at(&format!("/{list}/0"))["verifyChain"] = false.into();
        assert!(!has(&original.verify(), &format!("{prefix}_CHAIN_BROKEN")));
    }
}

/// The fixture with a second confirmation, a rejection.
fn with_rejection() -> Signed {
    let mut signed = signed();
    let mut rejection = signed.at("/evConfirmations/0").clone();
    rejection["@id"] = "rejection".into();
    rejection["decision"] = "rejected".into();
    rejection["errorCode"] = "METERING_DEVIATION_EXCEEDED".into();
    rejection["description"] = json!({ "en": "Too much energy" });
    signed.at("/evConfirmations").as_array_mut().unwrap().push(rejection);
    signed.sign();
    signed
}

#[test]
fn a_sequence_of_confirmations() {
    let result = with_rejection().verify();
    let confirmations = &result["evConfirmationResults"];
    for (index, decision) in ["accepted", "rejected"].iter().enumerate() {
        let confirmation = &confirmations[index];
        assert_eq!((&confirmation["decision"], &confirmation["status"], &confirmation["chainValid"]), (&json!(decision), &json!("valid"), &json!(true)));
        assert_eq!((&confirmation["stationReadingMatched"], &confirmation["evReadingMatched"]), (&json!(true), &json!(true)));
        assert_eq!(confirmation["countersignatureVerification"]["status"], "allValid");
    }
    assert_eq!(confirmations[1]["errorCode"], "METERING_DEVIATION_EXCEEDED");
    assert_eq!(confirmations[1]["description"], json!({ "en": "Too much energy" }));
    let summary = session_summary(&result, None);
    assert_eq!((&summary["acceptedConfirmations"], &summary["rejectedConfirmations"]), (&json!(1), &json!(1)));

    type Change = fn(&mut Signed);
    let cases: [(&str, usize, &str, Change); 10] = [
        ("EV_CONFIRMATION_MISSING_ERROR_CODE", 1, "invalid", |s| { s.at("/evConfirmations/1")["errorCode"] = " ".into(); s.sign() }),
        ("EV_CONFIRMATION_RECEIPT_ONLY", 0, "valid", |s| { *s.at("/evConfirmations/0/decision") = "acknowledged".into(); s.sign() }),
        ("EV_CONFIRMATION_CHAIN_BROKEN", 1, "invalid", |s| {
            *s.at("/evConfirmations/1/previousConfirmationHash") = format!("sha256:{}", "00".repeat(32)).into();
        }),
        // Somebody removed the one before.
        ("EV_CONFIRMATION_CHAIN_TRUNCATED_HEAD", 0, "warning", |s| { s.at("/evConfirmations").as_array_mut().unwrap().remove(0); }),
        ("EV_CONFIRMATION_SEQUENCE_GAP", 1, "invalid", |s| *s.at("/evConfirmations/1/sequenceNumber") = 3.into()),
        ("EV_CONFIRMATION_COUNTERSIGNATURE_ABSENT", 0, "invalid", |s| {
            s.at("/evConfirmations/0")["countersignatureStatus"] = "countersigned".into();
            s.sign();
            s.at("/evConfirmations/0").as_object_mut().unwrap().remove("stationCountersignatures");
        }),
        ("EV_CONFIRMATION_COUNTERSIGNATURE_MISSING", 0, "warning", |s| {
            s.at("/evConfirmations/0")["countersignatureStatus"] = "refused".into();
            s.sign();
        }),
        ("EV_CONFIRMATION_EV_READING_NOT_FOUND", 0, "warning", |s| {
            *s.at("/evConfirmations/0/evReadingRef/paginationId") = "EV1".into();
            s.sign();
        }),
        ("EV_CONFIRMATION_CLOCK_UNRESOLVED", 0, "warning", |s| {
            s.at("/evConfirmations/0")["clockComparisonSeriesId"] = "other".into();
            s.sign();
        }),
        ("EV_SIGNATURE_REFERENCE_CONFLICT", 0, "invalid", |s| {
            s.at("/evConfirmations/0")["electricVehicleId"] = "urn:ev:other".into();
            s.sign();
        }),
    ];
    for (code, index, status, change) in cases {
        let mut signed = with_rejection();
        change(&mut signed);
        let result = &signed.verify()["evConfirmationResults"][index];
        let found = |list: &Value| list.items("findings").any(|finding| finding["code"] == code);
        assert!(found(result), "{code} {result}");
        assert_eq!(result["status"], status, "{code}");
    }
}

#[test]
fn a_confirmation_names_one_reading_of_an_ocmf_document() {
    let (time, obis) = ("2026-12-01T22:00:00.005Z", "1-0:1.8.0*255");
    for (name, member, value, matched, code) in [
        ("original", "", "", Some(true), ""), ("payload", "", "", Some(true), ""),
        ("wrong hash", "rawPayloadHash", "sha256:0000", Some(false), "EV_CONFIRMATION_HASH_MISMATCH"),
        ("unknown algorithm", "rawPayloadHash", "md5:0000", None, "EV_CONFIRMATION_HASH_UNSUPPORTED"),
        ("unknown format", "rawPayloadFormat", "text", None, "EV_CONFIRMATION_FORMAT_UNSUPPORTED"),
        ("no original", "", "", None, "EV_CONFIRMATION_ORIGINAL_UNAVAILABLE"),
        ("wrong register", "obis", "2.8.0", Some(false), "EV_CONFIRMATION_STATION_READING_NOT_FOUND"),
        ("wrong time", "timestamp", "2026-12-01T22:00:00.006Z", Some(false), "EV_CONFIRMATION_STATION_READING_NOT_FOUND"),
        ("wrong trigger", "trigger", "E", Some(false), "EV_CONFIRMATION_STATION_READING_NOT_FOUND"),
        ("wrong page", "paginationId", "T1", Some(false), "EV_CONFIRMATION_STATION_READING_NOT_FOUND"),
        ("wrong meter", "energyMeterId", "other", Some(false), "EV_CONFIRMATION_STATION_READING_NOT_FOUND"),
        // The meter signed another value than the one shown.
        ("other projection", "", "", Some(false), "EV_CONFIRMATION_STATION_READING_NOT_FOUND"),
        ("duplicate", "", "", Some(false), "EV_CONFIRMATION_STATION_READING_NOT_FOUND"),
    ] {
        let signed_value = if name == "other projection" { 11 } else { 10 };
        let payload = json!({ "MS": "meter", "PG": "T2", "RD": [
            { "TM": "2026-12-01T22:00:00,005+0000 S", "TX": "T", "RI": obis, "RV": signed_value, "RU": "Wh" },
        ] }).to_string();
        let raw = format!("OCMF|{payload}|{{\"SD\":\"01\"}}");
        let mut reading = json!({ "timestamp": time, "value": "10", "paginationId": "T2", "trigger": "T" });
        if name != "no original" {
            reading["ocmfDocument"] = json!({ "raw": raw, "rawPayload": payload });
        }
        let (format, hashed) = if name == "payload" { ("OCMF-PAYLOAD", &payload) } else { ("OCMF", &raw) };
        let mut reference = json!({
            "timestamp": time, "energyMeterId": "meter", "reading": "0.010 kWh", "trigger": "T", "obis": obis, "paginationId": "T2",
            "rawPayloadFormat": format, "rawPayloadHash": format!("sha256:{}", to_hex(&sha256(hashed.as_bytes()))),
        });
        if !member.is_empty() {
            reference[member] = value.into();
        }
        let result = verify_unsigned(json!({
            "@id": "session",
            "measurements": [{
                "energyMeterId": "meter", "obis": obis, "name": "ENERGY_TOTAL", "unit": "Wh", "scale": 0,
                "values": if name == "duplicate" { vec![reading.clone(), reading] } else { vec![reading] },
            }],
            "evConfirmations": [{ "@id": "receipt", "decision": "accepted", "timestamp": time, "stationReadingRef": reference }],
        }));
        assert_eq!(result["evConfirmationResults"][0].get("stationReadingMatched"), matched.map(Value::from).as_ref(), "{name}");
        assert!(code.is_empty() || has(&result, code), "{name} {:?}", codes(&result));
    }
}

fn at(milliseconds: i64) -> String {
    crate::time::to_iso_string(1_796_083_200_000 + milliseconds)
}

/// A comparison of `clock:ev` with a clock of the station: pairs of a time in
/// milliseconds and an offset.
fn clock(id: &str, role: &str, peer: &str, samples: &[(i64, &str)]) -> Value {
    json!({
        "@id": id, "name": "offset", "method": "four-timestamp-exchange", "evClock": { "clockId": "clock:ev" },
        "peerRole": role, "peerClockId": peer,
        "values": samples.iter().map(|(time, offset)| json!({ "timestamp": at(*time), "offset": offset, "phase": "session" })).collect::<Value>(),
    })
}

fn series_of_vehicle(values: &[(i64, &str)]) -> Value {
    json!({
        "energyMeterId": "EV", "clockId": "clock:ev", "name": "EV_ENERGY_CHARGED", "obis": "1-0:1.8.0*255", "direction": "charge",
        "measuringPoint": "inlet", "independentOfEVSE": true, "valueType": "counter",
        "values": values.iter().map(|(time, value)| json!({ "timestamp": at(*time), "value": value })).collect::<Value>(),
    })
}

fn series_of_station(values: &[(i64, &str)]) -> Value {
    json!({
        "energyMeterId": "ST", "clockId": "clock:meter", "name": "ENERGY_TOTAL", "obis": "1-b:1.8.0", "unit": "kWh", "scale": 0,
        "values": values.iter().map(|(time, value)| json!({ "timestamp": at(*time), "value": value })).collect::<Value>(),
    })
}

#[test]
fn registers_of_the_vehicle() {
    let verify = |changes: Value, values: &[&str]| {
        let mut series = series_of_vehicle(&values.iter().enumerate().map(|(i, value)| (i as i64, *value)).collect::<Vec<_>>());
        for (name, value) in changes.as_object().unwrap() {
            series[name] = value.clone();
        }
        let meter = json!({ "@id": "EV" });
        let record = json!({
            "electricVehicles": [{ "@id": "ev", "energyMeters": [meter] }],
            "chargingSessions": [{ "@id": "session", "electricVehicleId": "ev", "evMeasurements": [series] }],
        });
        let result = verify(&record, &[]);
        let series = result["evMeasurementResults"][0].clone();
        (series.str_at("status").unwrap().to_string(), series.str_at("delta").map(str::to_string), series.bool_at("monotonicValid"), codes(&result))
    };
    let none = || json!({});
    let big = ["123456789012345678901234567890 Wh", "123456789012345678901234567891 Wh"];
    for (values, delta) in [(["1 Wh", "7200 J"], "0.001 kWh"), (big, "0.001 kWh"), (["0 Wh", "0.620 kWh"], "0.62 kWh")] {
        assert_eq!(verify(none(), &values), ("unsigned".into(), Some(delta.into()), Some(true), vec![]), "{values:?}");
    }
    for values in [["1 kWh", "2 kW"], ["2 W", "3 W"]] {
        let (status, delta, _, codes) = verify(none(), &values);
        assert!(status == "invalid" && delta.is_none() && codes.contains(&"EV_VALUE_DIMENSION_MISMATCH".into()), "{values:?}");
    }
    // Power may have both signs, and may decrease.
    let power = json!({ "name": "EV_POWER_ACTIVE", "obis": "1-0:1.7.0*255", "direction": "bidirectional", "valueType": "gauge" });
    assert_eq!(verify(power.clone(), &["11.0 kW", "-10.5 kW"]), ("unsigned".into(), None, None, vec![]));
    assert!(verify(power, &["11.0 kWh"]).3.contains(&"EV_VALUE_DIMENSION_MISMATCH".into()));
    let auxiliary = json!({ "name": "EV_ENERGY_AUXILIARY", "direction": "auxiliary", "measuringPoint": "auxiliary" });
    assert_eq!(verify(auxiliary, &["0 Wh", "0.620 kWh"]).1.as_deref(), Some("0.62 kWh"));
    let reactive = json!({ "name": "EV_REACTIVE", "obis": "1-0:5.8.0*255", "direction": "reactiveInductive" });
    assert_eq!(verify(reactive, &["1 varh", "3 varh"]).1.as_deref(), Some("2 varh"));

    let (status, delta, monotonic, codes) =
        verify(json!({ "direction": "discharge", "name": "EV_ENERGY_DISCHARGED", "obis": "1-0:2.8.0*255", "independentOfEVSE": false }),
               &["20.000 kWh", "19.500 kWh"]);
    assert_eq!((status.as_str(), delta, monotonic), ("invalid", None, Some(false)));
    assert!(["EV_MEASUREMENT_NOT_INDEPENDENT", "EV_COUNTER_NON_MONOTONIC"].iter().all(|code| codes.iter().any(|found| found == code)));
    assert!(verify(none(), &["-1 kWh", "1 kWh"]).3.contains(&"EV_COUNTER_NEGATIVE".into()));
}

#[test]
fn comparisons_of_clocks() {
    let verify = |series: Value| {
        let result = verify_unsigned(json!({ "@id": "session", "clockComparisons": [series] }));
        (result["clockComparisonResults"][0].clone(), codes(&result))
    };
    // Four timestamps, drift, and no step.
    let mut series = clock("c", "stationController", "controller", &[(58_420, "(120 ±25) ms"), (2_652_100, "(124 ±24) ms")]);
    series["tolerance"] = "2 s".into();
    for (sample, uptimes) in series["values"].as_array_mut().unwrap().iter_mut()
        .zip([["187872.340 s", "1488991.540 s"], ["190466.020 s", "1491585.224 s"]]) {
        sample["evSystemUptime"] = uptimes[0].into();
        sample["peerSystemUptime"] = uptimes[1].into();
        sample["withinTolerance"] = true.into();
    }
    series["values"][0]["roundTripDelay"] = "50 ms".into();
    series["values"][0]["timestamps"] = json!({
        "t1_evRequestSentAt": at(58_100), "t2_stationRequestReceivedAt": at(58_245),
        "t3_stationResponseSentAt": at(58_255), "t4_evResponseReceivedAt": at(58_160),
    });
    let (result, found) = verify(series.clone());
    assert_eq!((result.str_at("status"), found), (Some("unsigned"), vec![]));
    for (member, value) in [("initialOffset", "120 ms"), ("finalOffset", "124 ms"), ("observedDrift", "4 ms"), ("driftRate", "1.542 ppm")] {
        assert_eq!(result[member], value, "{member}");
    }
    assert_eq!(result["clockStepsDetected"], json!([]));
    let sample = &result["valueResults"][0];
    assert_eq!((&sample["computedOffset"], &sample["computedRoundTripDelay"]), (&json!("120 ms"), &json!("50 ms")));
    assert_eq!(sample["withinTolerance"], true);

    for (pointer, value, code, status) in [
        ("/values/0/offset", json!("123 ms"), "CLOCK_OFFSET_ARITHMETIC_MISMATCH", "invalid"),
        ("/values/0/roundTripDelay", json!("53 ms"), "CLOCK_RTT_ARITHMETIC_MISMATCH", "invalid"),
        ("/values/0/withinTolerance", json!(false), "CLOCK_TOLERANCE_CLAIM_MISMATCH", "invalid"),
        ("/values/0/offset", json!("soon"), "CLOCK_SAMPLE_INVALID_OFFSET", "invalid"),
        ("/values/0/timestamp", json!("soon"), "CLOCK_SAMPLE_INVALID_TIMESTAMP", "invalid"),
        ("/values/1/timestamp", json!(at(0)), "CLOCK_SAMPLE_NON_MONOTONIC_TIMESTAMP", "warning"),
        ("/tolerance", json!("-1 ms"), "CLOCK_SERIES_INVALID_TOLERANCE", "warning"),
        ("/tolerance", json!("130 ms"), "CLOCK_TOLERANCE_UNRESOLVED", "warning"),
        ("/values/1/evSystemUptime", json!("190467.020 s"), "CLOCK_STEP_DETECTED", "warning"),
    ] {
        let mut changed = series.clone();
        *changed.pointer_mut(pointer).unwrap() = value.clone();
        let (result, found) = verify(changed);
        assert!(found.iter().any(|found| found == code), "{pointer} {value} {found:?}");
        assert_eq!(result["status"], status, "{pointer} {value}");
    }
    // Two ms of rounding are no contradiction.
    series["values"][0]["offset"] = "122 ms".into();
    assert!(verify(series.clone()).1.is_empty());

    let mut peer = clock("c", "energyMeter", "meter", &[(310, "-310 ms")]);
    peer["values"][0]["peerTimestamp"] = at(0).into();
    assert!(verify(peer.clone()).1.is_empty());
    peer["values"][0]["peerTimestamp"] = at(3).into();
    assert_eq!(verify(peer).1, ["CLOCK_OFFSET_ARITHMETIC_MISMATCH"]);

    // The offset jumps, but the uptimes do not.
    let mut step = clock("c", "energyMeter", "meter", &[(0, "100 ms"), (900_000, "-1.6 s")]);
    for (sample, [vehicle, peer]) in step["values"].as_array_mut().unwrap().iter_mut().zip([["3600 s", "36000 s"], ["4500 s", "36900 s"]]) {
        sample["evSystemUptime"] = vehicle.into();
        sample["peerSystemUptime"] = peer.into();
    }
    let (result, found) = verify(step);
    assert_eq!((found, result["clockStepsDetected"].as_array().unwrap().len()), (vec!["CLOCK_STEP_DETECTED".to_string()], 1));
    assert_eq!(result["clockStepsDetected"][0]["uptimeDiscrepancy"], "-1700 ms");
    assert_eq!(result["clockStepsDetected"][0]["offsetDelta"], "-1700 ms");
}

#[test]
fn the_controller_and_the_meter_of_a_station() {
    let offset = |meter: &[(i64, &str)]| {
        let controller = clock("a", "stationController", "controller", &[(0, "120 ms"), (1000, "124 ms")]);
        verify_unsigned(json!({ "@id": "s", "clockComparisons": [controller, clock("b", "energyMeter", "meter", meter)] }))
            .get("stationToMeterOffset").cloned()
    };
    assert_eq!(offset(&[(0, "-310 ms")]), Some(json!("430 ms")));
    assert_eq!(offset(&[(-1000, "-310 ms"), (1000, "-300 ms")]), Some(json!("425 ms")));
    // The comparison with the meter ended before.
    assert_eq!(offset(&[(-110, "-310 ms")]), None);
}

#[test]
fn scheduled_readings() {
    let cases = [
        ("below", true, None), ("boundary", true, None), ("above", false, Some("SCHEDULED_READING_TIME_UNRESOLVED")),
        ("too late", false, Some("SCHEDULED_READING_UNFULFILLED")),
        ("wrong page", false, None), ("wrong request", false, None), ("wrong trigger", false, None),
        ("wrong series", false, Some("SCHEDULED_READING_TIME_UNRESOLVED")), ("wrong clock", false, Some("SCHEDULED_READING_TIME_UNRESOLVED")),
        ("no coverage", false, Some("SCHEDULED_READING_TIME_UNRESOLVED")), ("clock step", false, Some("SCHEDULED_READING_TIME_UNRESOLVED")),
        ("overlap", false, Some("SCHEDULED_READING_AMBIGUOUS")), ("same identifier", false, Some("SCHEDULED_READING_REQUEST_ID_AMBIGUOUS")),
        ("invalid target", false, Some("SCHEDULED_READING_INVALID_TARGET_TIMESTAMP")),
        ("invalid tolerance", false, Some("SCHEDULED_READING_INVALID_TOLERANCE")),
    ];
    for (name, fulfilled, code) in cases {
        let is = |other: &str| name == other;
        let mut request = json!({
            "@id": "r", "issuedAt": at(0), "targetTimestamp": if is("invalid target") { "soon".into() } else { at(5000) },
            "reason": "TariffChange", "clockReference": "meter", "maxTimeDeviation": if is("invalid tolerance") { "-1 ms" } else { "100 ms" },
            "issuerRole": "chargingStation", "targetRole": "electricVehicle",
            "clockComparisonSeriesId": if is("wrong series") { "missing" } else { "clocks" },
        });
        if is("wrong page") {
            request["fulfillment"] = json!({ "evMeasurementPaginationId": "other" });
        }
        if is("wrong trigger") {
            request["triggerCode"] = "T".into();
        }
        let mut requests = vec![request.clone()];
        if is("overlap") || is("same identifier") {
            request["@id"] = if is("overlap") { "other" } else { "r" }.into();
            requests.push(request);
        }
        let (end, offset) = (if is("no coverage") { 4000 } else { 10_000 }, if is("clock step") { "1 s" } else { "(0 ±10) ms" });
        let mut clocks = clock("clocks", "energyMeter", "clock:meter", &[(0, "(0 ±10) ms"), (end, offset)]);
        for (sample, uptime) in clocks["values"].as_array_mut().unwrap().iter_mut().zip(["0 s", "10 s"]) {
            sample["evSystemUptime"] = uptime.into();
            sample["peerSystemUptime"] = uptime.into();
        }
        let time = match name { "below" => 5089, "above" => 5091, "too late" => 5200, _ => 5090 };
        let mut series = series_of_vehicle(&[(time, "1 Wh")]);
        series["values"][0]["paginationId"] = "v".into();
        series["values"][0]["trigger"] = "E".into();
        if is("wrong request") {
            series["values"][0]["scheduledRequestId"] = "other".into();
        }
        if is("wrong clock") {
            series["clockId"] = "other".into();
        }
        let result = verify_unsigned(json!({
            "@id": "session", "clockComparisons": [clocks], "evMeasurements": [series], "scheduledReadingRequests": requests,
            // This one does not say which reading was missed.
            "legallyRelevantLogMessages": [{ "code": "SCHEDULED_READING_MISSED", "timestamp": at(6000), "data": {} }],
        }));
        for result in result.items("scheduledReadingResults") {
            assert_eq!((result.bool_at("evFulfilled"), result.bool_at("missedLogEventFound")), (Some(fulfilled), Some(false)), "{name}");
            assert!(code.is_none_or(|code| result.items("findings").any(|finding| finding["code"] == code)), "{name} {result}");
        }
    }
}

#[test]
fn the_clock_of_a_scheduled_reading() {
    for (reference, target, synchronized, fulfilled) in [
        ("ev", 1000, true, true), ("evse", 1100, true, true), ("meter", 1000, true, false), ("utc", 1000, true, true),
        ("utc", 1000, false, false), ("sundial", 1000, true, false),
    ] {
        let mut clocks = clock("link", "stationController", "controller", &[(0, "(100 ±2) ms"), (2000, "(100 ±2) ms")]);
        clocks["evClock"] = json!({ "clockId": "clock:ev", "synchronized": synchronized, "estimatedUncertainty": "2 ms" });
        let mut station = series_of_station(&[(1100, "1")]);
        station["clockId"] = "controller".into();
        let result = verify_unsigned(json!({
            "@id": "s", "clockComparisons": [clocks], "measurements": [station], "evMeasurements": [series_of_vehicle(&[(1000, "1 Wh")])],
            "scheduledReadingRequests": [{
                "@id": "request", "issuedAt": at(0), "targetTimestamp": at(target), "clockReference": reference, "reason": "TariffChange",
                "clockComparisonSeriesId": "link", "issuerRole": "electricVehicle", "targetRole": "chargingStation", "maxTimeDeviation": "5 ms",
            }],
        }));
        let result = &result["scheduledReadingResults"][0];
        assert_eq!((&result["stationFulfilled"], &result["evFulfilled"]), (&json!(fulfilled), &json!(fulfilled)), "{reference} {synchronized}");
    }
}

#[test]
fn a_documented_miss() {
    let mut signed = signed();
    let result = signed.verify();
    let fulfilled = &result["scheduledReadingResults"][0];
    assert_eq!((&fulfilled["stationFulfilled"], &fulfilled["evFulfilled"]), (&json!(true), &json!(true)));
    assert_eq!((&fulfilled["stationObservedDeviation"], &fulfilled["evObservedDeviation"]), (&json!("0 ms"), &json!("0 ms")));

    // The answer comes later than the signature.
    signed.at("/scheduledReadingRequests/0")["fulfillment"] = json!({ "status": "Fulfilled", "evMeasurementPaginationId": "EV2" });
    signed.at("/scheduledReadingRequests/0")["acknowledgement"] = json!({ "status": "Scheduled" });
    signed.sign();
    *signed.at("/scheduledReadingRequests/0/fulfillment/status") = "Done".into();
    let result = signed.verify();
    assert_eq!(result["scheduledReadingResults"][0]["status"], "valid");
    let covered = &result["scheduledReadingResults"][0]["signatureVerification"]["assessments"][0];
    assert!(covered.items("coveredProperties").all(|name| name != "fulfillment") && covered.items("coveredProperties").len() > 5);

    *signed.at("/scheduledReadingRequests/0/fulfillment/evMeasurementPaginationId") = "EV9".into();
    let id = signed.at("/scheduledReadingRequests/0/@id").clone();
    let result = signed.verify();
    assert_eq!(result["scheduledReadingResults"][0]["evFulfilled"], false);
    assert!(has(&result, "SCHEDULED_READING_UNFULFILLED"));
    signed.session()["legallyRelevantLogMessages"] = json!([{ "code": "SCHEDULED_READING_MISSED", "timestamp": at(0), "data": { "requestId": id } }]);
    let result = signed.verify();
    assert_eq!(result["scheduledReadingResults"][0]["missedLogEventFound"], true);
    assert!(has(&result, "SCHEDULED_READING_MISSED_DOCUMENTED") && !has(&result, "SCHEDULED_READING_UNFULFILLED"));
    // Nobody promised this reading.
    *signed.at("/scheduledReadingRequests/0/acknowledgement/status") = "Rejected".into();
    assert!(!has(&signed.verify(), "SCHEDULED_READING_MISSED_DOCUMENTED"));
}

#[test]
fn events_of_the_control_pilot() {
    let event = |role: &str, time: i64, clock: &str| json!({
        "@id": role, "code": "CP_STATE_CHANGED", "timestamp": at(time),
        "data": { "issuerRole": role, "clockId": clock, "previousState": "A", "currentState": "B", "milestone": "plugIn" },
    });
    let clocks = clock("c", "stationController", "controller", &[(0, "100 ms"), (4000, "104 ms")]);
    let verify = |events: Vec<Value>| {
        verify_unsigned(json!({ "@id": "s", "clockComparisons": [clocks], "legallyRelevantLogMessages": events }))["controlPilotResult"].clone()
    };
    let (vehicle, station) = (event("electricVehicle", 2000, "clock:ev"), event("chargingStation", 2152, "controller"));
    let result = verify(vec![station.clone(), vehicle.clone()]);
    assert_eq!((result["events"].as_array().unwrap().len(), &result["status"]), (2, &json!("unsigned")));
    // Halfway between 100 and 104 ms.
    assert_eq!(result["events"][1]["alignedTimestamp"], at(2102));
    assert_eq!(result["milestoneComparisons"], json!([{
        "milestone": "plugIn", "stationTimestamp": at(2152), "evTimestamp": at(2000), "evAlignedTimestamp": at(2102), "difference": "50 ms",
    }]));
    for events in [
        vec![station.clone(), event("electricVehicle", 5000, "clock:ev")], vec![station.clone(), event("electricVehicle", 2000, "other")],
        vec![event("chargingStation", 2152, "other"), vehicle],
    ] {
        let result = verify(events);
        assert!(result.items("findings").any(|finding| finding["code"] == "CP_CLOCK_UNRESOLVED"), "{result}");
        assert!(result["milestoneComparisons"][0].get("difference").is_none());
    }
    // A single event is compared with nothing.
    assert!(verify(vec![station])["milestoneComparisons"][0].get("evTimestamp").is_none());
}

fn session_to_compare(measuring_point: &str) -> Value {
    let uncertain = |mut series: Value| {
        series["values"].as_array_mut().unwrap().iter_mut().for_each(|value| value["measurementUncertainty"] = "0.050 kWh".into());
        series
    };
    let mut vehicle = series_of_vehicle(&[(0, "(10.000 ±0.050) kWh, k=2"), (1_800_000, "(19.000 ±0.050) kWh, k=2")]);
    vehicle["measuringPoint"] = measuring_point.into();
    json!({
        "@id": "s", "clockComparisons": [clock("c", "energyMeter", "clock:meter", &[(0, "(100 ±15) ms"), (1_800_000, "(100 ±15) ms")])],
        "measurements": [uncertain(series_of_station(&[(105, "100.000"), (1_800_095, "110.000")]))],
        "evMeasurements": [vehicle],
        "evReconciliation": {
            "stationEnergyMeterId": "ST", "evPrimaryEnergyMeterId": "EV", "clockComparisonSeriesIds": ["c"],
            // A declared loss that would hide exactly the energy that is missing.
            "directions": { "charge": {
                "stationEnergy": "10.000 kWh", "evEnergy": "9.000 kWh", "estimatedCableLoss": "(1.000 ±0.050) kWh, k=2", "verdict": "withinTolerance",
            } },
        },
    })
}

fn compare(session: &Value, direction: &str, policy: Option<&Value>) -> Value {
    verify_with(&json!({ "chargingSessions": [session] }), &[], policy)["reconciliationResult"][direction].clone()
}

#[test]
fn declared_losses_explain_nothing() {
    let policy = json!({ "tolerance": "250 Wh", "coverageFactor": "2", "unlistedCorrelations": "independent", "alignmentUncertainty": "1 Wh" });
    // No energy gets lost on the way to a reference meter.
    let charge = compare(&session_to_compare("referenceMeter"), "charge", Some(&policy));
    assert_eq!((&charge["residual"], &charge["verdict"], &charge["declaredVerdict"]), (&json!("1 kWh"), &json!("unknown"), &json!("withinTolerance")));
    let budget = &charge["metrology"]["budget"];
    assert_eq!((&budget["residual"], &budget["decision"], &budget["reason"]),
               (&json!("3600000 J"), &json!("notEvaluated"), &json!("UNCERTAINTY_UNAVAILABLE")));
    let terms: Vec<_> = budget.items("terms").map(|term| term.str_at("id").unwrap()).collect();
    assert_eq!(terms, ["station.begin", "station.end", "vehicle.begin", "vehicle.end", "alignment"]);
    assert!(budget.items("terms").take(2).all(|term| term["uncertainty"].is_null() && term["source"].is_null()));
    let mut unaligned = policy.clone();
    unaligned["alignmentUncertainty"] = Value::Null;
    let charge = compare(&session_to_compare("referenceMeter"), "charge", Some(&unaligned));
    assert_eq!(charge["metrology"]["budget"]["reason"], "ALIGNMENT_UNCERTAINTY_UNAVAILABLE");

    let charge = compare(&session_to_compare("inlet"), "charge", Some(&policy));
    assert_eq!((&charge["difference"], charge.get("residual")), (&json!("1 kWh"), None));
    assert!(charge.items("findings").any(|finding| finding["details"] == "Unsigned interval estimate: estimatedCableLoss"));
    assert!(charge.items("findings").any(|finding| finding["code"] == "RECONCILIATION_VERDICT_MISMATCH"));
    let budget = &charge["metrology"]["budget"];
    assert_eq!((&budget["terms"], &budget["residual"], &budget["reason"]), (&json!([]), &Value::Null, &json!("BALANCE_UNAVAILABLE")));
}

#[test]
fn a_battery_with_an_auxiliary_load() {
    let mut session = session_to_compare("bms");
    let declared = session["evReconciliation"]["directions"]["charge"].as_object_mut().unwrap();
    declared.insert("estimatedObcLoss".into(), "0.3 kWh".into());
    session["evReconciliation"]["evAuxiliaryEnergyMeterId"] = "AUX".into();
    session["evReconciliation"]["directions"]["discharge"] = json!({ "estimatedCableLoss": "0.05 kWh", "verdict": "withinTolerance" });
    let mut auxiliary = series_of_vehicle(&[(0, "(0.000 ±0.020) kWh, k=2"), (1_800_000, "(0.500 ±0.020) kWh, k=2")]);
    let mut discharge = series_of_vehicle(&[(0, "20.000 kWh"), (1_800_000, "25.000 kWh")]);
    let mut second = series_of_vehicle(&[(0, "0 kWh"), (1_800_000, "1 kWh")]);
    for (series, meter, direction, name) in [
        (&mut auxiliary, "AUX", "auxiliary", "EV_ENERGY_AUXILIARY"), (&mut discharge, "EV", "discharge", "EV_ENERGY_DISCHARGED"),
        (&mut second, "EV2", "charge", "EV_ENERGY_CHARGED"),
    ] {
        series["energyMeterId"] = meter.into();
        series["direction"] = direction.into();
        series["name"] = name.into();
    }
    discharge["obis"] = "1-0:2.8.0*255".into();
    session["evMeasurements"].as_array_mut().unwrap().extend([auxiliary, discharge, second]);
    // The export register of the same meter, and another meter.
    let mut export = series_of_station(&[(105, "50.000"), (1_800_095, "54.500")]);
    export["obis"] = "1-b:2.8.0".into();
    let mut other = series_of_station(&[(105, "0"), (1_800_095, "1")]);
    other["energyMeterId"] = "ST2".into();
    session["measurements"].as_array_mut().unwrap().extend([export, other]);

    let charge = compare(&session, "charge", None);
    assert_eq!((&charge["difference"], &charge["evAuxiliaryEnergy"], charge.get("residual")), (&json!("1 kWh"), &json!("0.5 kWh"), None));
    assert!(charge.items("findings").any(|finding| finding["code"] == "RECONCILIATION_STATION_UNCERTAINTY_UNSIGNED"));
    for loss in ["estimatedCableLoss", "estimatedObcLoss"] {
        assert!(charge.items("findings").any(|finding| finding["details"] == format!("Unsigned interval estimate: {loss}")), "{loss}");
    }
    let discharge = compare(&session, "discharge", None);
    assert_eq!((&discharge["stationEnergy"], &discharge["evEnergy"]), (&json!("4.5 kWh"), &json!("5 kWh")));
    assert_eq!((&discharge["verdict"], &discharge["status"]), (&json!("unknown"), &json!("warning")));

    // The comparison of the clocks contradicts itself.
    let mut contradiction = session.clone();
    for sample in contradiction["clockComparisons"][0]["values"].as_array_mut().unwrap() {
        sample["peerTimestamp"] = sample["timestamp"].clone();
    }
    let charge = compare(&contradiction, "charge", None);
    assert_eq!((&charge["status"], charge.get("difference")), (&json!("invalid"), None));
    assert!(charge.items("findings").any(|finding| finding["code"] == "RECONCILIATION_CLOCK_INVALID"));
    // Nobody says which of the two meters counts.
    session.as_object_mut().unwrap().remove("evReconciliation");
    let charge = compare(&session, "charge", None);
    assert_eq!((&charge["verdict"], charge.get("difference")), (&json!("unknown"), None));
    assert!(charge.items("findings").any(|finding| finding["code"] == "RECONCILIATION_UNRESOLVED"));
}

#[test]
fn notations_of_the_station() {
    let context = |format: &str| json!(format!("https://open.charging.cloud/contexts/SessionSignatureFormats/{format}+json"));
    for (name, changes, session_context, energy) in [
        ("scale", json!({ "scale": 2 }), None, Some("0.1 kWh")), ("negative scale", json!({ "scale": -1 }), None, Some("0.0001 kWh")),
        ("scaled before", json!({ "scale": 2, "alreadyScaled": true }), None, Some("0.001 kWh")),
        ("encoded unit", json!({ "unit": null, "unitEncoded": 30 }), None, Some("0.001 kWh")),
        ("power", json!({ "unit": "W", "unitEncoded": 30 }), None, None),
        ("EDL40", json!({ "scale": 2 }), Some("EDL40"), Some("0.001 kWh")), ("PCDF", json!({ "scale": 2 }), Some("PCDF"), Some("0.001 kWh")),
        ("raw PCDF", json!({ "scale": 2, "alreadyScaled": false }), Some("PCDF"), Some("0.1 kWh")),
    ] {
        let mut station = series_of_station(&[(0, "10"), (1000, "11")]);
        station["unit"] = "Wh".into();
        for (member, value) in changes.as_object().unwrap() {
            if value.is_null() {
                station.as_object_mut().unwrap().remove(member);
            } else {
                station[member] = value.clone();
            }
        }
        let mut session = json!({ "@id": "s", "measurements": [station], "evMeasurements": [series_of_vehicle(&[])] });
        if let Some(format) = session_context {
            session["@context"] = context(format);
        }
        assert_eq!(compare(&session, "charge", None).str_at("stationEnergy"), energy, "{name}");
    }
}

/// Both amounts look the same in kWh.
#[test]
fn differences_are_exact() {
    let big = |last: &str| format!("1{}{last}", "0".repeat(39));
    let (by_station, by_vehicle) = (big("2"), format!("{} J", big("1")));
    let mut station = series_of_station(&[(0, "0"), (1000, &by_station)]);
    station["unit"] = "J".into();
    station["clockId"] = "clock:ev".into();
    let session = json!({ "@id": "s", "measurements": [station], "evMeasurements": [series_of_vehicle(&[(0, "0 J"), (1000, &by_vehicle)])] });
    let charge = compare(&session, "charge", None);
    assert_eq!(charge["stationEnergy"], charge["evEnergy"]);
    assert_eq!(charge["difference"], "0.0000002777777777777777777777777777777778 kWh");
}

/// The same session as both sides wrote it down, signed by each of them.
struct Both {
    station: Signed,
    vehicle: Signed,
}

impl Both {
    fn new(change_station: fn(&mut Signed), change_vehicle: fn(&mut Signed)) -> Self {
        let (mut station, mut vehicle) = (signed(), signed());
        change_station(&mut station);
        change_vehicle(&mut vehicle);
        station.record["signatures"] = json!([station.station.sign_object(&station.record, STATION_KEY, &["signatures"])]);
        vehicle.record["signatures"] = json!([vehicle.vehicle.sign_object(&vehicle.record, VEHICLE_KEY, &["signatures"])]);
        Self { station, vehicle }
    }

    fn compare(&self) -> dual_record::DualRecord {
        let record = |signed: &Signed| Record::new(signed.record.clone()).unwrap();
        reconcile(&record(&self.station), &record(&self.vehicle), &signed().keys()).unwrap()
    }
}

fn found(comparison: &Value) -> Vec<&str> {
    comparison["sessionComparisons"][0].items("findings").filter_map(|finding| finding.str_at("code")).collect()
}

#[test]
fn two_signed_records_that_disagree() {
    let same = Both::new(|_| {}, |_| {}).compare();
    assert_eq!((found(&same.comparison), same.comparison["sessionComparisons"][0].bool_at("matchedInBoth")), (vec![], Some(true)));
    for side in ["station", "vehicle"] {
        assert_eq!(same.comparison["originals"][side]["document"]["status"], "allValid", "{side}");
    }
    // The merged record is none of the two signed ones.
    assert!(same.record.json.get("signatures").is_none());

    let reject = |s: &mut Signed| {
        s.at("/evConfirmations/0")["decision"] = "rejected".into();
        s.at("/evConfirmations/0")["errorCode"] = "ENERGY_MISMATCH".into();
        s.sign();
    };
    let conflict = Both::new(|_| {}, reject).compare();
    assert_eq!((found(&conflict.comparison), &conflict.comparison["status"]), (vec!["DUAL_CTR_CONFIRMATION_CONFLICT"], &json!("invalid")));
    let conflicts = &conflict.comparison["sessionComparisons"][0]["confirmationConflicts"];
    assert_eq!((&conflicts[0]["station"][0]["decision"], &conflicts[0]["vehicle"][0]["decision"]), (&json!("accepted"), &json!("rejected")));
    for side in ["station", "vehicle"] {
        let original = &conflict.comparison["originals"][side]["sessions"][0]["verification"]["evConfirmationResults"][0];
        assert_eq!(original["signatureVerification"]["status"], "allValid", "{side}");
    }

    // Only the vehicle got the countersignature.
    let without = |s: &mut Signed| {
        s.at("/evConfirmations/0").as_object_mut().unwrap().remove("stationCountersignatures");
    };
    let merged = Both::new(without, |_| {}).compare();
    assert!(found(&merged.comparison).is_empty());
    assert_eq!(merged.record.json["chargingSessions"][0]["evConfirmations"][0].items("stationCountersignatures").len(), 1);
    let confirmation = &merged.record.json["chargingSessions"][0]["evVerificationResult"]["evConfirmationResults"][0];
    assert_eq!(confirmation["countersignatureVerification"]["assessments"][0]["authorization"], "authorized");

    let omit = |s: &mut Signed| *s.at("/evConfirmations") = json!([]);
    let omitted = Both::new(omit, |_| {}).compare();
    assert_eq!(found(&omitted.comparison), ["DUAL_CTR_OMITTED_CONFIRMATION"]);
    let omitted = Both::new(omit, reject).compare();
    assert_eq!((found(&omitted.comparison), &omitted.comparison["status"]), (vec!["DUAL_CTR_OMITTED_REJECTION"], &json!("invalid")));

    // The station shows another reading than the one the vehicle saw.
    let other = Both::new(|s| *s.at("/measurements/0/values/1/value") = "1026.000".into(), |_| {}).compare();
    assert!(found(&other.comparison).contains(&"DUAL_CTR_STATION_READING_CONFLICT"));
    assert_eq!(other.comparison["sessionComparisons"][0]["conflictingStationReadings"], json!(["urn:meter:station:fixture:1"]));
    assert_eq!(other.comparison["status"], "invalid");
}

#[test]
fn records_without_signatures() {
    let record = |id: &str, sessions: Value| Record::new(json!({
        "@id": id, "@context": "https://open.charging.cloud/contexts/CTR+json", "chargingSessions": sessions,
    })).unwrap();
    let compare = |station: Value, vehicle: Value| reconcile(&record("a", station), &record("b", vehicle), &[]).unwrap().comparison;
    let session = |id: &str, evse: &str, begin: i64, end: i64| json!({ "@id": id, "EVSEId": evse, "begin": at(begin), "end": at(end) });

    let one = json!([session("s", "E1", 0, 9)]);
    let unsigned = compare(one.clone(), one.clone());
    assert_eq!((&unsigned["status"], &unsigned["sessionComparisons"][0]["status"]), (&json!("unsigned"), &json!("unsigned")));
    // The same EVSE at the same time.
    let renamed = compare(one.clone(), json!([session("other", "E1", 5, 20)]));
    assert_eq!(renamed["sessionComparisons"][0]["matchedInBoth"], true);
    let ambiguous = compare(json!([session("a", "E1", 0, 6), session("b", "E1", 4, 9)]), json!([session("other", "E1", 5, 7)]));
    assert_eq!((found(&ambiguous), &ambiguous["status"]), (vec!["DUAL_CTR_SESSION_AMBIGUOUS"], &json!("warning")));
    assert_eq!(ambiguous["sessionComparisons"][0]["matchedInBoth"], false);
    let conflict = compare(one.clone(), json!([session("s", "E2", 0, 9)]));
    assert_eq!((found(&conflict), &conflict["status"]), (vec!["DUAL_CTR_SESSION_IDENTITY_CONFLICT"], &json!("invalid")));
    let missing = compare(one.clone(), json!([session("other", "E1", 10, 20)]));
    assert_eq!(found(&missing), ["DUAL_CTR_SESSION_MISSING_IN_STATION_CTR"]);
    assert_eq!(missing["findings"][0]["code"], "DUAL_CTR_SESSION_MISSING_IN_VEHICLE_CTR");
    assert_eq!(compare(json!([]), json!([]))["status"], "warning");

    let mut signed = record("b", one.clone());
    signed.json["signatures"] = json!([{ "keyId": "missing", "value": "invalid" }]);
    let invalid = reconcile(&record("a", one), &signed, &[]).unwrap().comparison;
    assert_eq!((&invalid["originals"]["vehicle"]["document"]["status"], &invalid["status"]), (&json!("noneValid"), &json!("invalid")));
}
