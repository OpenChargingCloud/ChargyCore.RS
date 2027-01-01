/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use metrological_cbor::CborValue;
use vanaheimr_cose::{CoseAlgorithm, CoseCurve, CoseHeaders, CoseKey, CoseSign1, Sign1Options, VerifyOptions};

use super::dual_record::{reconcile, DualRecord};
use super::mcbor::{self, JsonSignatures};
use super::*;
use crate::bytes::{from_hex, sha256, to_hex};
use crate::decimal::Decimal;
use crate::document_signatures::collect_public_keys;
use crate::json::parse;
use crate::model::Record;
use crate::testing::fixture_text;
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

fn cose_key(curve: CoseCurve, algorithm: &str, scalar: u8) -> CoseKey {
    let size = if curve == CoseCurve::P521 { 66 } else { 32 };
    let mut private = vec![0; size];
    private[size - 1] = scalar;
    CoseKey::from_private_scalar(curve, &private, Default::default()).unwrap().with_algorithm(CoseAlgorithm::from_name(algorithm).unwrap())
}

#[test]
fn a_vehicle_with_p521_and_two_countersignatures() {
    let vehicle = cose_key(CoseCurve::P521, "ES512", 17);
    let (station, stranger) = (cose_key(CoseCurve::P256, "ES256", 18), cose_key(CoseCurve::P256, "ES256", 19));
    let confirmation = json!({
        "sequenceNumber": 1, "decision": "rejected", "description": { "en": "3.85 kWh too much" },
        "stationReadingRef": { "reading": "(1307.620 ±0.350) kWh, k=2" }, "comparisonSummary": { "residual": "3.740 kWh" },
    });
    let sign = |key| mcbor::sign(&confirmation, key, &Sign1Options::default(), JsonSignatures::Preserve).unwrap();
    let countersign = |message: &[u8], key| mcbor::countersign(message, key, &Sign1Options::default(), None).unwrap();
    let verify = |message: &[u8]| mcbor::verify(
        message, &vehicle.public_key().unwrap(), Some(&station.public_key().unwrap()), &VerifyOptions::default(), true);

    let both = countersign(&countersign(&sign(&vehicle), &stranger), &station);
    let result = verify(&both);
    assert_eq!((result.primary_verified, result.algorithm, result.payload.as_ref()), (true, Some("ES512"), Some(&confirmation)));
    let failed: Vec<_> = result.countersignatures.iter().map(|counter| counter.failure.is_some()).collect();
    assert_eq!((failed, result.countersigned), (vec![true, false], Some(true)));
    assert_eq!(verify(&countersign(&sign(&vehicle), &stranger)).countersigned, Some(false));

    // A signature of another vehicle does not become valid by a countersignature.
    let result = verify(&countersign(&sign(&cose_key(CoseCurve::P521, "ES512", 20)), &station));
    assert_eq!((result.primary_verified, result.payload, result.countersigned), (false, None, Some(true)));
}

#[test]
fn a_payload_next_to_its_signature() {
    let (vehicle, station) = (cose_key(CoseCurve::P256, "ES256", 17), cose_key(CoseCurve::P256, "ES256", 18));
    let reading = json!({ "timestamp": "2026-12-03T12:10:00Z", "value": "25.000 kWh", "uptime": "1200 s" });
    let payload = mcbor::encode(&reading, JsonSignatures::Preserve).unwrap();
    let detached = Sign1Options { detach_payload: true, ..Sign1Options::default() };
    let message = mcbor::sign(&reading, &vehicle, &detached, JsonSignatures::Preserve).unwrap();
    let message = mcbor::countersign(&message, &station, &Sign1Options::default(), Some(&payload)).unwrap();
    let verify = |message: &[u8], payload: Option<&[u8]>| {
        let options = VerifyOptions { detached_payload: payload, ..VerifyOptions::default() };
        mcbor::verify(message, &vehicle, Some(&station), &options, true)
    };
    let result = verify(&message, Some(&payload));
    assert_eq!((result.payload, result.countersigned), (Some(reading), Some(true)));
    let changed = mcbor::encode(&json!({ "value": "26.000 kWh" }), JsonSignatures::Preserve).unwrap();
    for payload in [None, Some(&changed[..])] {
        let result = verify(&message, payload);
        assert_eq!((result.primary_verified, result.payload), (false, None));
    }

    // {"value": "25 kWh"} without the tag is signed, but no quantity.
    let plain = b"\xa1\x65value\x6625 kWh";
    let message = CoseSign1::sign(plain, &vehicle, &detached).unwrap().to_bytes().unwrap();
    let result = verify(&message, Some(plain));
    assert_eq!((result.primary_verified, result.is_verified()), (true, false));
    assert!(result.failure.unwrap().contains("44252"));
}

#[test]
fn malformed_messages() {
    let vehicle = cose_key(CoseCurve::P256, "ES256", 17);
    let verify = |message: &[u8]| mcbor::verify(message, &vehicle, None, &VerifyOptions::default(), true);
    let result = verify(&[0xff, 0, 1]);
    assert!(!result.primary_verified && result.failure.is_some());

    let payload = mcbor::encode(&json!({ "value": "1.500 kWh" }), JsonSignatures::Preserve).unwrap();
    let signed = CoseSign1::sign(&payload, &vehicle, &Sign1Options::default()).unwrap();
    // Label 11 is for countersignatures, not for a number.
    let header = CoseHeaders::new(vec![(CborValue::Int(11.into()), CborValue::Int(42.into()))]).unwrap();
    let message = CoseSign1 { unprotected_header: header, ..signed.clone() }.to_bytes().unwrap();
    let result = verify(&message);
    assert_eq!((result.primary_verified, result.is_verified()), (true, false));
    assert!(result.failure.unwrap().to_lowercase().contains("countersignature"));

    // {1: true} names no algorithm.
    let message = CoseSign1 { protected_header_bytes: vec![0xa1, 1, 0xf5], ..signed }.to_bytes().unwrap();
    let result = verify(&message);
    assert!(!result.primary_verified && !result.is_verified() && result.failure.is_some());
}

#[test]
fn which_members_are_quantities() {
    for (pointer, expected) in [
        ("/energyMeters/0/estimatedRelativeUncertainty", true), ("/sampleMerkleRoot/sampleInterval", true), ("/values/0/value", true),
        ("/values/0/contextTelemetry/socPercent", true), ("/clockSample/peerSystemUptime", true), ("/request/maxTimeDeviation", true),
        ("/recurrence/interval", true), ("/comparisonSummary/anything", true), ("/charge/interval", false), ("/description/value", false),
        ("/name", false), ("/values/0/errors/0/value", false), ("/publicKeys/0/value", false), ("/values/0/signatures/0/value", false),
        ("/comparisonSummary", false), ("/values/0", false), ("value", false), ("", false),
    ] {
        assert_eq!(mcbor::is_quantity(pointer), expected, "{pointer}");
    }
}

/// INV-006: the energy of a station is exact, whatever its unit and scale.
#[test]
fn the_energy_of_a_station_is_exact() {
    const UNITS: [(&str, i64, i64); 9] = [
        ("Wh", 3600, 0), ("WATT_HOUR", 3600, 0), ("kWh", 3_600_000, 0), ("MWh", 3_600_000_000, 0), ("mWh", 36, -1),
        ("J", 1, 0), ("kJ", 1000, 0), ("MJ", 1_000_000, 0), ("mJ", 1, -3),
    ];
    let mut random = crate::testing::Random::new(6);
    for _ in 0..500 {
        let (unit, factor, power) = *random.pick(&UNITS);
        let start: String = (0..random.between(1, 70)).map(|_| char::from(b'0' + random.below(10) as u8)).collect();
        let start = Decimal::parse(&format!("9{start}")).unwrap();
        let (delta, scale, scaled) = (random.between(-1_000_000, 1_000_000), random.between(-18, 18), random.flag());
        let expected = Decimal::new(i128::from(delta) * i128::from(factor), power + if scaled { 0 } else { scale });
        let series = json!({
            "energyMeterId": "test", "obis": "1-0:1.8.0", "unit": unit, "unitEncoded": if unit.ends_with('J') { 25 } else { 30 },
            "scale": scale, "alreadyScaled": scaled, "values": [
                { "timestamp": "2026-01-01T00:00:00Z", "value": start.to_fixed() },
                { "timestamp": "2026-01-01T00:00:01Z", "value": start.add(&delta.into()).to_fixed() },
            ]
        });
        let energy = crate::energy::delta_energy(&json!({ "@id": "test" }), &series);
        assert_eq!(energy.map(|joules| joules.to_fixed()).ok(), Some(expected.to_fixed()), "{series}");
    }
}

/// Forty minutes with a reading every two minutes, countersigned confirmations
/// for all of them, and a vehicle that heats while it is charged.
#[test]
fn long_sessions() {
    for (file, rejected, difference) in [("winter-heating", 0, "2.114 kWh"), ("station-deviation", 8, "7.314 kWh")] {
        let record = parse(&fixture_text(&format!("ev/dc-session-40min-{file}.json"))).unwrap();
        let keys = collect_public_keys(&record);
        let (result, _) = verify(&record, &keys);
        let clocks: Vec<_> = result.items("clockComparisonResults").collect();
        assert_eq!(clocks.len(), 1);
        let expected = [("status", json!("valid")), ("sampleCount", json!(5)), ("chainValid", json!(true)),
                        ("initialOffset", json!("18 ms")), ("finalOffset", json!("34 ms"))];
        for (name, value) in expected {
            assert_eq!(clocks[0][name], value, "{name}");
        }
        let series: Vec<_> = result.items("evMeasurementResults").map(|series| json!([
            series["measuringPoint"], series["status"], series["sampleCount"], series["chainValid"], series["monotonicValid"],
        ])).collect();
        assert_eq!(series, ["bms", "auxiliary"].map(|point| json!([point, "valid", 20, true, true])), "{file}");

        let confirmations: Vec<_> = result.items("evConfirmationResults").collect();
        assert_eq!(confirmations.len(), 20);
        assert!(confirmations.iter().all(|c| c["status"] == "valid" && c["stationReadingMatched"] == true && c["chainValid"] == true));
        let refusals: Vec<_> = confirmations.iter().filter(|c| c["decision"] == "rejected").collect();
        assert_eq!(refusals.len(), rejected);
        assert!(refusals.iter().all(|c| c["errorCode"] == "METERING_DEVIATION_EXCEEDED"));

        // Nobody signed the losses, so that the difference stays unexplained.
        let charge = &result["reconciliationResult"]["charge"];
        assert_eq!((&charge["verdict"], &charge["difference"], charge.get("residual")), (&json!("unknown"), &json!(difference), None), "{file}");

        // Neither a large uncertainty nor a suitable loss can hide it.
        let mut excused = record.clone();
        for reading in excused["chargingSessions"][0]["measurements"][0]["values"].as_array_mut().unwrap() {
            reading["measurementUncertainty"] = "10000 kWh".into();
        }
        change(&mut excused, "/evReconciliation/directions/charge/estimatedCableLoss", json!("(5.200 ±0.001) kWh, k=2"));
        let charge = &verify(&excused, &keys).0["reconciliationResult"]["charge"];
        assert_eq!((&charge["verdict"], &charge["difference"], charge.get("residual")), (&json!("unknown"), &json!(difference), None), "{file}");
    }
}
