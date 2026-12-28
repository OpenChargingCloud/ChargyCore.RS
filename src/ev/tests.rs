/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use vanaheimr_cose::{CoseAlgorithm, CoseCurve, CoseKey, Sign1Options, VerifyOptions};

use super::dual_record::{reconcile, DualRecord};
use super::mcbor::{self, JsonSignatures};
use super::*;
use crate::bytes::{from_hex, sha256, to_hex};
use crate::document_signatures::collect_public_keys;
use crate::json::parse;
use crate::model::Record;
use crate::Chargy;

const FULL: &str = include_str!("../../tests/fixtures/ev/full-session-ctr-ev.json");
const STATION: &str = include_str!("../../tests/fixtures/ev/dual-ctr-station.json");
const VEHICLE: &str = include_str!("../../tests/fixtures/ev/dual-ctr-vehicle.json");
const PCDF: &str = include_str!("../../tests/fixtures/pcdf/pcdf-valid-session-01.pcdf");
const COSE: &[u8] = include_bytes!("../../tests/fixtures/ev/confirmation-countersigned.cose");
const COSE_KEYS: &str = include_str!("../../tests/fixtures/ev/confirmation-countersigned.keys.json");

fn verify(record: &Value, keys: &[DocumentPublicKey]) -> (Value, SessionOrigin) {
    let mut origin = SessionOrigin::default();
    let options = Options { public_keys: keys, energy_balance: None, certificates: None };
    let result = verify_session(&record["chargingSessions"][0], record, &mut origin, &options);
    (result.unwrap_or_default(), origin)
}

fn codes(result: &Value) -> Vec<String> {
    session_summary(result, None).items("findingCodes").filter_map(|code| code.as_str().map(Into::into)).collect()
}

/// Replaces something within the session.
fn change(record: &mut Value, pointer: &str, value: Value) {
    *record["chargingSessions"][0].pointer_mut(pointer).unwrap_or_else(|| panic!("{pointer}")) = value;
}

#[test]
fn a_session_with_all_kinds_of_receipts() {
    let record = parse(FULL).unwrap();
    let keys = collect_public_keys(&record);
    let (result, origin) = verify(&record, &keys);
    let unsigned_uncertainty =
        ["RECONCILIATION_STATION_UNCERTAINTY_UNSIGNED", "RECONCILIATION_UNRESOLVED", "RECONCILIATION_VERDICT_MISMATCH"];
    assert_eq!((result.str_at("status"), codes(&result)), (Some("warning"), unsigned_uncertainty.map(String::from).to_vec()));
    let parts = ["clockComparisonResults", "evMeasurementResults", "evConfirmationResults", "scheduledReadingResults"];
    for part in parts {
        assert_eq!(result[part][0].str_at("status"), Some("valid"), "{part}");
    }
    assert_eq!(result["evConfirmationResults"][0]["stationReadingMatched"], true);

    // Who signed what, for the history of the signatures.
    assert_eq!(origin.receipt_scopes.len(), 9);
    let scope = &origin.receipt_scopes["/evMeasurements/0/values/1/stationCountersignatures/0"];
    assert_eq!((scope.role, scope.subject.as_deref()), ("stationCountersignature", Some("urn:evse:fixture:1")));
    let scope = &origin.receipt_scopes["/scheduledReadingRequests/0/signatures/0"];
    assert_eq!((scope.role, scope.profile.as_str(), scope.timestamp.as_deref()),
               ("chargingStation", "scheduledReading", Some("2026-12-03T10:25:00.000Z")));
    assert_eq!(scope.material.as_ref().map(|material| material.algorithm.as_str()), Some("ECDSA-secp256r1-SHA256"));

    // The file cannot vouch for its own keys.
    let (result, _) = verify(&record, &[]);
    assert!(codes(&result).contains(&"EV_SIGNATURE_ISSUER_UNBOUND".into()));
}

#[test]
fn tampering_is_found() {
    let original = parse(FULL).unwrap();
    let keys = collect_public_keys(&original);
    let reading = "/evMeasurements/0/values/1";
    let cases = [
        (format!("{reading}/value"), json!("(48025.900 ±0.100) kWh, k=2"), "EV_VALUE_SIGNATURE_INVALID"),
        (format!("{reading}/value"), json!("(47000.000 ±0.100) kWh, k=2"), "EV_COUNTER_NON_MONOTONIC"),
        (format!("{reading}/value"), json!("48025 kW"), "EV_VALUE_DIMENSION_MISMATCH"),
        (format!("{reading}/previousValueHash"), json!("sha256:00"), "EV_CHAIN_BROKEN"),
        (format!("{reading}/signatures/0/signedData/excludedProperties"), json!(["signatures", "value"]),
         "EV_SIGNATURE_INCOMPLETE_COVERAGE"),
        ("/evMeasurements/0/clockId".into(), json!("urn:other"), "EV_SIGNATURE_CONTEXT_UNBOUND"),
        ("/@id".into(), json!("urn:session:other"), "EV_SIGNATURE_CONTEXT_UNBOUND"),
        ("/clockComparisons/0/values/1/offset".into(), json!("(9000 ±10) ms"), "CLOCK_OFFSET_EXCEEDED"),
        ("/evConfirmations/0/stationReadingRef/reading".into(), json!("1026.000 kWh"), "EV_CONFIRMATION_STATION_READING_NOT_FOUND"),
        ("/evConfirmations/0/stationReadingRef/rawPayloadHash".into(), json!("sha256:00"), "EV_CONFIRMATION_HASH_MISMATCH"),
        ("/measurements/0/values/1/value".into(), json!("1026.000"), "EV_CONFIRMATION_STATION_READING_NOT_FOUND"),
    ];
    let mut missed = Vec::new();
    for (pointer, value, code) in cases {
        let mut record = original.clone();
        change(&mut record, &pointer, value);
        let (result, _) = verify(&record, &keys);
        let codes = codes(&result);
        if !codes.iter().any(|found| found == code) || result.str_at("status") != Some("invalid") {
            missed.push(format!("{pointer}: {code} {codes:?}"));
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
}

#[test]
fn a_confirmation_refers_to_the_original_data() {
    let signed = PCDF.split("(SG:").next().unwrap();
    let time = "2025-04-15T09:17:45.000Z";
    let record = |raw: &str, reading: &str| json!({ "@id": "r", "chargingSessions": [{
        "@id": "s",
        "measurements": [{
            "energyMeterId": "98765432109", "obis": "128.8.0", "unit": "kWh", "scale": 0,
            "values": [{ "timestamp": time, "value": reading, "pcdfDocument": { "raw": raw } }],
        }],
        "evConfirmations": [{
            "@id": "c", "timestamp": time, "decision": "accepted", "sequenceNumber": 1,
            "stationReadingRef": {
                "energyMeterId": "98765432109", "timestamp": time, "reading": format!("{reading} kWh"),
                "rawPayloadHash": format!("sha256:{}", to_hex(&sha256(signed.as_bytes()))),
            },
        }],
    }] });
    let matched = |record: Value| verify(&record, &[]).0["evConfirmationResults"][0]["stationReadingMatched"].clone();
    assert_eq!(matched(record(PCDF, "12.345")), true);
    // The session and the confirmation agree, but the meter signed something else.
    assert_eq!(matched(record(PCDF, "13.345")), false);
    assert_eq!(matched(record(&PCDF.replace("0012.345", "0013.345"), "13.345")), false);
}

#[test]
fn trusted_keys_decide() {
    let mut record = parse(FULL).unwrap();
    let mut keys = collect_public_keys(&record);
    // The file claims that the key of the station is the one of the vehicle.
    let vehicle_key = record["electricVehicles"][0]["publicKeys"][0]["value"].clone();
    let station_key = record["chargingStations"][0]["publicKeys"][0]["value"].clone();
    record["electricVehicles"][0]["publicKeys"][0]["value"] = station_key;
    let result = verify(&record, &keys).0;
    assert!(codes(&result).contains(&"EV_SIGNATURE_AMBIGUOUS_KEY".into()));
    assert_eq!(result["evMeasurementResults"][0]["status"], "invalid");
    // A trusted key that must not sign readings.
    record["electricVehicles"][0]["publicKeys"][0]["value"] = vehicle_key;
    keys.iter_mut().for_each(|key| key.key_usage.retain(|usage| usage != "signEVMeasurements"));
    let result = verify(&record, &keys).0;
    assert!(codes(&result).contains(&"EV_SIGNATURE_KEY_NOT_AUTHORIZED".into()));
    assert_eq!(result["evMeasurementResults"][0]["status"], "invalid");
}

#[test]
fn broken_structures_are_no_panic() {
    let original = parse(FULL).unwrap();
    let chargy = Chargy::new(["en"]);
    for pointer in ["/evMeasurements", "/evMeasurements/0/values", "/clockComparisons/0/evClock", "/evConfirmations/0/stationReadingRef",
                    "/evReconciliation/directions", "/scheduledReadingRequests/0", "/evConfirmations/0/signatures/0",
                    "/evMeasurements/0/values/0/value", "/clockComparisons/0/values/0/offset", "/legallyRelevantLogMessages"] {
        for value in [Value::Null, json!(5), json!("x"), json!([]), json!({}), json!([[null]]), json!("1e999999999999 kWh")] {
            let mut record = original.clone();
            if record["chargingSessions"][0].pointer(pointer).is_some() {
                change(&mut record, pointer, value);
            }
            let _ = Record::new(record).map(|record| chargy.verify_record(&record));
        }
    }
}

fn dual(station: &Value, vehicle: &Value) -> DualRecord {
    let keys = collect_public_keys(&parse(VEHICLE).unwrap());
    reconcile(&Record::new(station.clone()).unwrap(), &Record::new(vehicle.clone()).unwrap(), &keys).unwrap()
}

#[test]
fn two_records_of_a_session() {
    let (station, vehicle) = (parse(STATION).unwrap(), parse(VEHICLE).unwrap());
    let merged = dual(&station, &vehicle);
    let session = &merged.record.json["chargingSessions"][0];
    assert_eq!(merged.comparison["sessionComparisons"][0]["matchedInBoth"], true);
    assert_eq!(session["evMeasurements"], vehicle["chargingSessions"][0]["evMeasurements"]);
    let original = |session: &Value| session["measurements"][0]["values"][1]["ocmfDocument"].clone();
    assert_eq!(original(session), original(&station["chargingSessions"][0]));
    // Each receipt keeps the keys of the record it came from.
    let sources = &merged.record.origins[0].receipt_documents;
    assert_eq!(*sources["/evMeasurements/0"], vehicle);
    assert!(merged.record.origins[0].document.as_deref() == Some(&station));

    // The conflicting confirmations are both kept.
    let conflicts: Vec<&Value> = merged.comparison.items("sessionComparisons").flat_map(|c| c.items("confirmationConflicts")).collect();
    assert_eq!(conflicts.len(), 1);
    assert_eq!((&conflicts[0]["station"][0]["decision"], &conflicts[0]["vehicle"][0]["decision"]),
               (&json!("accepted"), &json!("rejected")));
    assert_eq!(merged.comparison["status"], "invalid");
}

#[test]
fn an_omitted_rejection() {
    let (mut station, mut vehicle) = (parse(STATION).unwrap(), parse(VEHICLE).unwrap());
    for session in station["chargingSessions"].as_array_mut().unwrap() {
        session["evConfirmations"] = json!([]);
    }
    let findings = |station: &Value, vehicle: &Value| -> Vec<String> {
        dual(station, vehicle).comparison.items("sessionComparisons").flat_map(|c| c.items("findings"))
            .filter_map(|finding| finding.str_at("code").map(Into::into)).collect()
    };
    assert!(findings(&station, &vehicle).contains(&"DUAL_CTR_OMITTED_REJECTION".into()));
    // Anybody can write down a rejection.
    for session in vehicle["chargingSessions"].as_array_mut().unwrap() {
        for confirmation in session["evConfirmations"].as_array_mut().unwrap() {
            confirmation["errorCode"] = json!("OTHER");
        }
    }
    let codes = findings(&station, &vehicle);
    assert!(codes.contains(&"DUAL_CTR_OMITTED_REJECTION_UNPROVEN".into()) && !codes.contains(&"DUAL_CTR_OMITTED_REJECTION".into()));

    // Two sessions that claim to be the same one are not merged.
    let twice = vehicle["chargingSessions"][0].clone();
    vehicle["chargingSessions"].as_array_mut().unwrap().push(twice);
    assert!(findings(&station, &vehicle).contains(&"DUAL_CTR_SESSION_AMBIGUOUS".into()));
}

fn cose_keys() -> (CoseKey, CoseKey) {
    let keys = parse(COSE_KEYS).unwrap();
    let key = |name: &str| CoseKey::parse_bytes(&from_hex(keys.str_at(name).unwrap()).unwrap()).unwrap();
    (key("evPublicKeyCborHex"), key("stationPublicKeyCborHex"))
}

#[test]
fn a_countersigned_confirmation() {
    let (vehicle, station) = cose_keys();
    let verify = |message: &[u8], station: Option<&CoseKey>| mcbor::verify(message, &vehicle, station, &VerifyOptions::default(), true);
    let result = verify(COSE, Some(&station));
    assert_eq!((result.is_verified(), result.algorithm, result.countersigned), (true, Some("ES256"), Some(true)));
    assert_eq!(result.payload.unwrap()["stationReadingRef"]["reading"], "(1025.000 ±0.250) kWh, k=2");

    let result = verify(COSE, None);
    assert_eq!((result.is_verified(), result.countersigned, result.countersignatures.len()), (true, None, 1));
    assert_eq!(verify(COSE, Some(&vehicle)).countersigned, Some(false));
    assert!(!mcbor::verify(COSE, &station, None, &VerifyOptions::default(), true).is_verified());

    // No changed byte survives unnoticed, and none is a panic.
    for index in 0..COSE.len() {
        let mut message = COSE.to_vec();
        message[index] ^= 1;
        let result = verify(&message, Some(&station));
        assert!(!result.is_verified() || result.countersigned != Some(true), "{index}");
        assert!(!verify(&COSE[..index], None).is_verified());
    }
}

#[test]
fn quantities_in_cbor() {
    let reading = json!({
        "@id": "5 kWh", "value": "(48210.000 ±0.190) kWh, k=2", "uptime": "P2DT4H11M12.340S", "description": { "value": "5 kWh" },
        "contextTelemetry": { "voltage": "400.0 V" }, "comparisonSummary": { "anything": "3 ms" }, "interval": "5 min",
        "recurrence": { "interval": "15 min" },
    });
    let encoded = mcbor::encode(&reading, JsonSignatures::Preserve).unwrap();
    assert_eq!(mcbor::decode(&encoded, true).unwrap(), reading);
    assert_eq!(encoded.windows(3).filter(|bytes| *bytes == [0xd9, 0xac, 0xdc]).count(), 4);

    let error = mcbor::encode(&json!({ "values": [{ "value": "a lot" }, { "value": 5 }] }), JsonSignatures::Ignore).unwrap_err();
    assert!(error.message().contains("/values/0/value") && error.message().contains("/values/1/value"), "{error}");
    // {"value": "5 kWh"} without the tag
    assert!(mcbor::decode(b"\xa1\x65value\x655 kWh", true).is_err());
    assert!(mcbor::decode(b"\xa1\x65value\x655 kWh", false).is_ok());
}

#[test]
fn json_signatures_do_not_survive_a_new_notation() {
    let mut reading = json!({ "value": "5.0 kWh", "signatures": [{ "keyId": "a" }] });
    assert!(mcbor::encode(&reading, JsonSignatures::Preserve).is_ok());
    reading["value"] = json!("5.0  kWh, k=2");
    reading["uptime"] = json!("+5 s");
    assert!(mcbor::encode(&reading, JsonSignatures::Preserve).is_err());
}

#[test]
fn signing_and_countersigning() {
    let key = |scalar: u8| CoseKey::from_private_scalar(CoseCurve::P256, &[scalar; 32], Default::default()).unwrap()
        .with_algorithm(CoseAlgorithm::from_name("ES256").unwrap());
    let (vehicle, station) = (key(1), key(2));
    let reading = json!({ "value": "5.0 kWh", "signatures": [{ "keyId": "a" }] });
    let message = mcbor::sign(&reading, &vehicle, &Sign1Options::default(), JsonSignatures::Remove).unwrap();
    let message = mcbor::countersign(&message, &station, &Sign1Options::default(), None).unwrap();
    let result = mcbor::verify(&message, &vehicle, Some(&station), &VerifyOptions::default(), true);
    assert_eq!((result.payload, result.countersigned), (Some(json!({ "value": "5.0 kWh" })), Some(true)));
}
