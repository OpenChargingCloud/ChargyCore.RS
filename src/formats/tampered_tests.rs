/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! An application exports a verified record, someone edits what it shows, and
//! another application opens it. The signatures still hold, because they cover
//! the original bytes, so the verifiers must compare what is shown.

use super::contexts;
use super::testing::{record, session, session_status, statuses};
use crate::json::{json, number_to_string, JsonExt, Value};
use crate::model::VerificationResult as Reading;
use crate::time::{format_timestamp, parse_date};
use crate::Record;

const ALFEN: &str = include_str!("../../tests/fixtures/alfen/ALFEN-Testdata-03_SAFEXMLContainer_withExtensions.xml");
const BSM: &str = include_str!("../../tests/fixtures/chargeIT/bsm/bsm-ws36a-good.json");
const CHARGE_POINT: &str = include_str!("../../tests/fixtures/ChargePoint/0024b1000002e300_2.chargy");
const EDL: &str = include_str!("../../tests/fixtures/format-audit/edl.xml");
const EDL40: &str = include_str!("../../tests/fixtures/edl40/isa-edl-40p-ok.xml");
const EMH: &str = include_str!("../../tests/fixtures/chargeIT/chargeIT-Testdata-02.chargy");
const GDF: &str = include_str!("../../tests/fixtures/format-audit/gdf.json");
const MENNEKES: &str = include_str!("../../tests/fixtures/Mennekes/test1.xml");
const OCMF: &str = include_str!("../../tests/fixtures/SAFE/SAFE-Testdata-04.xml");
const PCDF: &str = include_str!("../../tests/fixtures/pcdf/pcdf-valid-session-01.pcdf");

const YEARS_136: f64 = 4_294_967_296.0;

/// What happens to a field of a record.
#[derive(Clone)]
enum Edit {
    Set(Value),
    Add(f64),
    Append(&'static str),
    Remove,
    /// The time shown, some seconds later.
    Later(f64),
}
use Edit::{Add, Append, Later, Remove, Set};

/// `last/value` is a field of the last reading. The other places are `first`,
/// `each`, `series` and `session`.
type Change = (&'static str, Edit);

fn change(record: &mut Value, (path, edit): &Change) {
    let (place, path) = path.split_once('/').unwrap();
    let (parent, field) = path.rsplit_once('/').map_or((String::new(), path), |(parent, field)| (format!("/{parent}"), field));
    let session = &mut record["chargingSessions"][0];
    let targets: Vec<&mut Value> = match place {
        "session" => vec![session],
        "series" => vec![&mut session["measurements"][0]],
        _ => {
            let readings = session["measurements"][0]["values"].as_array_mut().unwrap();
            let last = readings.len() - 1;
            readings.iter_mut().enumerate().filter(|(i, _)| match place {
                "first" => *i == 0,
                "last" => *i == last,
                _ => place == "each",
            }).map(|(_, reading)| reading).collect()
        }
    };
    for target in targets {
        let parent = target.pointer_mut(&parent).unwrap();
        let old = parent.pointer(&format!("/{field}")).cloned().unwrap_or(Value::Null);
        let new = match (edit, old.as_str()) {
            (Remove, _) => {
                parent.as_object_mut().unwrap().shift_remove(field).unwrap();
                continue;
            }
            (Set(value), _) => value.clone(),
            (Append(text), _) => format!("{}{text}", old.as_str().unwrap()).into(),
            (Later(seconds), _) => {
                let time = parse_date(old.as_str().unwrap()).unwrap() as f64 / 1000.0;
                format_timestamp(Some(time + seconds), 0.0).into()
            }
            (Add(amount), Some(text)) => number_to_string(text.parse::<f64>().unwrap() + amount).into(),
            (Add(amount), None) => json!(old.as_f64().unwrap() + amount),
        };
        assert_ne!(old, new, "{path}");
        match parent {
            Value::Array(items) => items[field.parse::<usize>().unwrap()] = new,
            parent => parent[field] = new,
        }
    }
}

/// Renames the meter wherever the record names it, so that its key is found.
fn rename_meter(value: &mut Value, from: &str, to: &str) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(|item| rename_meter(item, from, to)),
        Value::Object(members) => for (_, member) in members.iter_mut().filter(|(key, _)| !key.ends_with("Document")) {
            rename_meter(member, from, to);
        },
        Value::String(text) if text == from => *text = to.into(),
        _ => {}
    }
}

/// A verified record as an application exports it.
fn exported(text: &str) -> Value {
    let record = record(text);
    assert_eq!(session_status(&record), "ValidSignature");
    record.json
}

fn opened(record_json: &Value) -> Record {
    record(&record_json.to_string())
}

fn changed(original: &Value, changes: &[Change]) -> Record {
    let mut copy = original.clone();
    changes.iter().for_each(|edit| change(&mut copy, edit));
    opened(&copy)
}

fn error_codes(result: &Value) -> Vec<&str> {
    result.items("errors").filter_map(|error| error.str_at("code")).collect()
}

/// Whether neither the session nor all of its readings count as signed.
fn is_refused(record: &Record) -> bool {
    let is_valid = |status: &Reading| *status == Reading::ValidSignature;
    let readings = session(record)["measurements"][0].items("values").len();
    !["ValidSignature", ""].contains(&session_status(record)) && statuses(record).iter().filter(|s| is_valid(s)).count() < readings
}

/// Every one of the changes, on its own, must be noticed.
fn refuses(original: &Value, groups: &[&[&[Change]]]) {
    let accepted: Vec<String> = groups.iter().copied().flatten().filter(|changes| !is_refused(&changed(original, changes)))
        .map(|changes| changes.iter().map(|(path, edit)| match edit {
            Set(value) => format!("{path} = {value}"),
            Add(amount) => format!("{path} + {amount}"),
            Append(text) => format!("{path} + {text:?}"),
            Remove => format!("no {path}"),
            Later(seconds) => format!("{path} + {seconds} s"),
        }).collect::<Vec<_>>().join(", ")).collect();
    assert!(accepted.is_empty(), "still valid: {accepted:#?}");
}

/// Checks what every format has in common, and the given changes.
fn check(original: &Value, groups: &[&[&[Change]]]) {
    assert_eq!(session_status(&opened(original)), "ValidSignature");
    let meter = original.pointer("/chargingSessions/0/measurements/0/energyMeterId").unwrap();
    let mut named = original.clone();
    named["chargingSessions"][0]["meterId"] = meter.clone();
    assert_eq!(session_status(&opened(&named)), "ValidSignature");
    // The result that the record claims for the series is not kept.
    let claimed = changed(original, &[("last/value", Add(100.0)), ("series/verificationResult", Set(json!({ "status": "ValidSignature", "claimed": true })))]);
    assert_ne!(session(&claimed)["measurements"][0]["verificationResult"]["status"], "ValidSignature");
    let meter = original.pointer("/chargingSessions/0/measurements/0/energyMeterId").and_then(Value::as_str).unwrap();
    let other = format!("{}{}", if meter.starts_with('1') { '2' } else { '1' }, &meter[1..]);
    let mut renamed = original.clone();
    rename_meter(&mut renamed, meter, &other);
    assert!(is_refused(&opened(&renamed)), "another meter");

    let unit = original.pointer("/chargingSessions/0/measurements/0/unit").and_then(Value::as_str);
    let common: &[&[Change]] = &[
        &[("last/value", Add(100.0))],
        &[("last/timestamp", Set("2035-01-01T00:00:00Z".into()))],
        &[("series/scale", Set(3.into()))],
        &[("series/obis", Set("1-0:2.8.0*255".into()))],
        &[("series/unit", Set(if unit == Some("kWh") { "Wh" } else { "kWh" }.into()))],
        &[("series/phenomena", Set(json!({ "0": { "unit": "kWh" }, "length": 1 })))],
        &[("session/meterId", Set("00000000000000000000".into()))],
    ];
    refuses(original, &[&[common], groups].concat());
}

/// Changes that replace the signed unit and scale by those of another field.
fn replaced_units() -> [[Change; 1]; 2] {
    [
        [("series/phenomena", Set(json!([{ "value": "value", "unit": "kWh", "scale": 3 }])))],
        [("series/alreadyScaled", Set(true.into()))],
    ]
}

#[test]
fn alfen() {
    let original = exported(ALFEN);
    let [phenomenon, scaled] = replaced_units();
    check(&original, &[&[
        &phenomenon, &scaled,
        &[("last/secondsIndex", Add(YEARS_136))],
        &[("last/paginationId", Add(YEARS_136))],
        &[("last/timestamp", Later(YEARS_136))],
        &[("series/unitEncoded", Add(256.0))],
        // The code is signed as the same byte when it is a text.
        &[("series/unitEncoded", Set("30".into())), ("series/unit", Set("MW".into()))],
        &[("series/scale", Add(256.0))],
        &[("series/obis", Append("x"))],
        &[("series/adapterFWVersion", Append("x"))],
        &[("series/adapterId", Append("00"))],
        &[("last/statusMeter", Set("1".into()))],
        &[("session/internalSessionId", Add(YEARS_136))],
        &[("session/internalSessionId", Append("x"))],
    ]]);
    for suffix in ["FF", "x"] {
        let mut renamed = original.clone();
        let meter = original["chargingSessions"][0]["measurements"][0]["energyMeterId"].as_str().unwrap();
        rename_meter(&mut renamed, meter, &format!("{meter}{suffix}"));
        assert!(is_refused(&opened(&renamed)), "{suffix}");
    }
}

#[test]
fn bsm() {
    let original = exported(BSM);
    let wide: Vec<[Change; 1]> = [
        "last/Typ", "last/RCR", "last/TotWhImp", "last/RCnt", "last/OS", "last/Epoch", "last/EpochSetCnt", "last/EpochSetOS",
        "last/DI", "last/DO", "last/Evt", "last/W", "last/TZO",
    ].into_iter().map(|field| [(field, Add(YEARS_136))]).collect();
    let wide: Vec<&[Change]> = wide.iter().map(<[Change; 1]>::as_slice).collect();
    let [_, scaled] = replaced_units();
    check(&original, &[&wide, &[
        &scaled,
        &[("last/timestamp", Later(YEARS_136))],
        &[("last/RCR", Add(YEARS_136)), ("last/value", Add(YEARS_136))],
        &[("last/Epoch", Add(YEARS_136)), ("last/timestamp", Later(YEARS_136))],
        &[("series/phenomena/0/unit", Set("kWh".into()))],
        &[("series/phenomena/0/unitEncoded", Set(22.into()))],
        &[("series/phenomena/0/scale", Add(1.0))],
        &[("series/phenomena/0/obis", Set("1-0:2.8.0*255".into()))],
        &[("series/phenomena/0/value", Set("TotWhImp".into()))],
        &[("series/phenomena/0", Set(Value::Null))],
        &[("series/phenomena/1/value", Set("Evt".into()))],
        &[("series/phenomena/1/unit", Set("kWh".into()))],
        &[("series/phenomena/1/scale", Set(3.into()))],
        &[("last/RCR_SF", Add(256.0))],
        &[("last/RCR_Unit", Set("kWh".into()))],
        &[("last/W_Unit", Set("kW".into()))],
    ]]);

    let mut reversed = original.clone();
    reversed["chargingSessions"][0]["measurements"][0]["phenomena"].as_array_mut().unwrap().reverse();
    assert!(is_refused(&opened(&reversed)));

    // The signed meter id is MA1. All other places, the key included, can be renamed together.
    let mut renamed = original.clone();
    let meter = original["chargingSessions"][0]["measurements"][0]["energyMeterId"].as_str().unwrap();
    rename_meter(&mut renamed, meter, "another meter");
    for reading in renamed["chargingSessions"][0]["measurements"][0]["values"].as_array_mut().unwrap() {
        reading["MA1"] = meter.into();
    }
    assert!(is_refused(&opened(&renamed)));

    // An application may copy the first phenomenon to the series, and write
    // the time in another time zone.
    let mut copied = original.clone();
    let phenomenon = copied.pointer("/chargingSessions/0/measurements/0/phenomena/0").unwrap().clone();
    for name in ["name", "obis", "unit", "unitEncoded", "valueType", "scale"] {
        copied["chargingSessions"][0]["measurements"][0][name] = phenomenon[name].clone();
    }
    assert_eq!(session_status(&opened(&copied)), "ValidSignature");
    assert_eq!(session_status(&changed(&original, &[("each/timestamp", Later(0.0))])), "ValidSignature");
}

#[test]
fn charge_point() {
    let original = exported(CHARGE_POINT);
    let [phenomenon, scaled] = replaced_units();
    check(&original, &[&[
        &phenomenon, &scaled,
        &[("last/timestamp", Later(YEARS_136))],
        &[("first/value", Add(-10.0))],
        &[("series/unit", Remove)],
    ]]);
    for edit in [|readings: &mut Vec<Value>| readings.push(readings[1].clone()), |readings: &mut Vec<Value>| readings.reverse()] {
        let mut edited = original.clone();
        edit(edited["chargingSessions"][0]["measurements"][0]["values"].as_array_mut().unwrap());
        assert!(is_refused(&opened(&edited)));
    }

    // Only the reading that is not signed is marked.
    let record = changed(&original, &[("last/value", Add(100.0))]);
    let result = &session(&record)["verificationResult"];
    assert_eq!((session_status(&record), error_codes(result)), ("InvalidMeasurement", vec!["Verification_SignatureMismatch"]));
    assert_eq!(result["dimensions"]["signature"], "not-evaluated");
    assert_eq!(statuses(&record), [Reading::StartValue, Reading::InvalidMeasurement]);
    assert_eq!(error_codes(&session(&record)["measurements"][0]["values"][1]["result"]), ["Verification_SignatureMismatch"]);
}

#[test]
fn edl() {
    let [phenomenon, scaled] = replaced_units();
    check(&exported(EDL), &[&[
        &phenomenon, &scaled, &[("last/secondsIndex", Add(YEARS_136))], &[("last/timestamp", Later(YEARS_136))],
    ]]);
}

#[test]
fn edl40() {
    let [phenomenon, _] = replaced_units();
    let original = exported(EDL40);
    check(&original, &[&[
        &phenomenon,
        &[("series/unitEncoded", Set(22.into()))],
        &[("series/serverId", Set("00000000000000000000".into()))],
        &[("series/alreadyScaled", Remove)],
    ]]);
    without_a_document(&original, "each/edl40Document/raw", "each/edl40Document/validationStatus");

    // The contract is read from the signed data as well.
    let contract = &original["chargingSessions"][0]["measurements"][0]["values"][0]["edl40Document"]["contractId"];
    let record = changed(&original, &[("each/edl40Document/contractId", Set("00".into()))]);
    assert_eq!(&session(&record)["measurements"][0]["values"][0]["edl40Document"]["contractId"], contract);
}

#[test]
fn emh() {
    let [phenomenon, scaled] = replaced_units();
    let original = exported(EMH);
    check(&original, &[&[
        &phenomenon, &scaled,
        &[("last/secondsIndex", Add(YEARS_136))],
        &[("last/timestamp", Later(YEARS_136))],
        &[("series/unit", Set("xyz".into()))],
        &[("series/unit", Set(5.into()))],
        &[("last/emhUnit/unit", Set("kWh".into()))],
        &[("series/obis", Append("x"))],
        &[("last/paginationId", Append("F"))],
        &[("last/infoStatus", Append("F"))],
        &[("last/logBookIndex", Append("F"))],
        &[("session/authorizationStart/timestamp", Later(YEARS_136))],
    ]]);
    let mut renamed = original.clone();
    let meter = original["chargingSessions"][0]["measurements"][0]["energyMeterId"].as_str().unwrap();
    rename_meter(&mut renamed, meter, &format!("{meter}FF"));
    assert!(is_refused(&opened(&renamed)));
}

/// A session with the signed readings of the vector, which were calculated
/// without this library.
pub(super) fn gdf_record() -> Value {
    let vector = crate::json::parse(GDF).unwrap();
    let key = json!({ "algorithm": "secp256r1", "format": "SEC1", "value": vector["publicKey"] });
    let evse = json!({ "@id": "e", "energyMeters": [{ "@id": "METER12345", "publicKeys": [key] }] });
    let readings: Value = vector.items("readings").map(|reading| json!({
        "timestamp": reading["timestamp"], "value": reading["value"], "signatures": [{ "r": reading["r"], "s": reading["s"] }],
    })).collect();
    json!({
        "@id": "test", "@context": contexts::RECORD,
        "chargingStationOperators": [{ "@id": "o", "chargingStations": [{ "@id": "s", "EVSEs": [evse] }] }],
        "chargingSessions": [{
            "@id": "test", "@context": contexts::GDF, "EVSEId": "e",
            "authorizationStart": { "@id": "ab12", "timestamp": "2023-11-14T22:13:20+00:00" },
            "measurements": [{
                "name": "ENERGY_TOTAL", "energyMeterId": "METER12345", "obis": "0100010800ff", "unitEncoded": 30, "scale": -1,
                "values": readings,
            }],
        }],
    })
}

#[test]
fn gdf() {
    let original = gdf_record();
    let [phenomenon, scaled] = replaced_units();
    check(&exported(&original.to_string()), &[&[
        &phenomenon, &scaled,
        &[("last/timestamp", Later(YEARS_136))],
        &[("session/authorizationStart/timestamp", Later(YEARS_136))],
    ]]);
}

#[test]
fn mennekes() {
    let [phenomenon, scaled] = replaced_units();
    let original = exported(MENNEKES);
    check(&original, &[&[
        &phenomenon, &scaled,
        &[("last/secondsIndex", Add(YEARS_136))],
        &[("last/paginationId", Add(YEARS_136))],
        &[("last/timestamp", Later(YEARS_136))],
        &[("series/unitEncoded", Set(22.into()))],
        &[("series/scale", Add(256.0))],
        &[("last/statusMeter", Set("1".into()))],
        &[("last/logBookIndex", Set("1".into()))],
        &[("each/eventCounter", Add(65536.0)), ("each/logBookIndex", Add(65536.0))],
    ]]);

    let record = changed(&original, &[("series/unit", Set("kWh".into()))]);
    let result = &session(&record)["measurements"][0]["values"][0]["result"];
    assert_eq!((result.str_at("status"), error_codes(result)), (Some("InvalidMeasurement"), vec!["Verification_UnitDescriptorMismatch"]));

    // The station states 32 bits, but the format signs the lowest byte only.
    let mut status = original.pointer("/chargingSessions/0/measurements/0/values/1/meterStatusNumber").unwrap().as_f64().unwrap();
    status += 256.0;
    let record = changed(&original, &[
        ("last/meterStatusNumber", Set(json!(status))), ("last/statusMeter", Set(number_to_string(status).into())),
    ]);
    assert_eq!(session_status(&record), "ValidSignature");
}

#[test]
fn ocmf() {
    let [phenomenon, _] = replaced_units();
    let original = exported(OCMF);
    let key = original.pointer("/chargingSessions/0/measurements/0/values/1/ocmfDocument/publicKey/value").and_then(Value::as_str).unwrap();
    let (start, end) = key.split_at(key.len() - 4);
    let other_key = format!("{start}{}", if end == "AAAA" { "BBBB" } else { "AAAA" });
    check(&original, &[&[
        &phenomenon,
        // A reading without a result must not get the one of the reading before.
        &[("last/value", Add(500.0)), ("last/ocmfDocument", Remove)],
        &[("last/value", Add(500.0)), ("last/ocmfDocument/raw", Remove)],
        &[("last/ocmfDocument/publicKey/value", Set(other_key.into()))],
        &[("last/ocmfDocument/publicKey/value", Set(5.into()))],
    ]]);
    without_a_document(&original, "each/ocmfDocument/publicKey", "each/ocmfDocument/validationStatus");

    // The payload shown is the signed one, not the one the record states.
    let record = changed(&original, &[
        ("last/value", Add(100.0)), ("last/ocmfDocument/payload/RD/0/RV", Set(9999.into())),
    ]);
    assert_eq!(session_status(&record), "InvalidMeasurement");
    assert!(!session(&record).to_string().contains("9999,"));
}

#[test]
fn pcdf() {
    let [phenomenon, _] = replaced_units();
    let original = exported(PCDF);
    check(&original, &[&[&phenomenon]]);
    without_a_document(&original, "each/pcdfDocument/raw", "each/pcdfDocument/validationStatus");
}

/// The error codes of the last reading.
fn reason(record: &Record) -> Vec<&str> {
    error_codes(&session(record)["measurements"][0].items("values").last().unwrap()["result"])
}

const UNIT: &str = "Verification_UnitDescriptorMismatch";
const OTHER: &str = "Verification_SignatureMismatch";

#[test]
fn every_format_names_the_reason_of_a_changed_value() {
    let originals = [ALFEN, BSM, CHARGE_POINT, EDL, EDL40, EMH, MENNEKES, OCMF, PCDF].map(exported);
    for original in originals.into_iter().chain([exported(&gdf_record().to_string())]) {
        let record = changed(&original, &[("last/value", Add(100.0))]);
        assert_eq!(reason(&record), [OTHER], "{}", session(&record)["@context"]);
    }
}

/// The signature of these documents is valid, but they sign another reading.
/// The unit and the scale are named first, even beside a changed value.
#[test]
fn documents_name_the_reason_of_a_changed_reading() {
    let [[phenomenon], _] = replaced_units();
    for (format, text) in [("OCMF", OCMF), ("EDL40", EDL40), ("PCDF", PCDF)] {
        let original = exported(text);
        assert_eq!(reason(&opened(&original)), Vec::<&str>::new(), "{format}");
        let is_kilo = original.pointer("/chargingSessions/0/measurements/0/unit") == Some(&"kWh".into());
        let unit: Change = ("series/unit", Set(if is_kilo { "Wh" } else { "kWh" }.into()));
        for (code, changes) in [
            (UNIT, vec![unit.clone()]),
            (UNIT, vec![("series/scale", Set(5.into()))]),
            (UNIT, vec![phenomenon.clone()]),
            (UNIT, vec![unit, ("last/value", Add(100.0))]),
            (OTHER, vec![("last/timestamp", Set("2035-01-01T00:00:00Z".into()))]),
            (OTHER, vec![("series/obis", Set("1-0:2.8.0*255".into()))]),
            (OTHER, vec![("session/meterId", Set("00000000000000000000".into()))]),
        ] {
            let record = changed(&original, &changes);
            let context = format!("{format}: {}", changes[0].0);
            assert_eq!(statuses(&record).last(), Some(&Reading::InvalidMeasurement), "{context}");
            assert_eq!(reason(&record), [code], "{context}");
        }
    }
}

/// Without the signed data nothing is verified, whatever the document claims.
fn without_a_document(original: &Value, needed: &'static str, status: &'static str) {
    let record = changed(original, &[(needed, Remove)]);
    let document = status.split('/').nth(1).unwrap();
    assert_ne!(session_status(&record), "ValidSignature");
    for reading in session(&record)["measurements"][0].items("values") {
        assert_eq!(reading[document]["validationStatus"], "Unvalidated", "{document}");
    }
}

#[test]
fn transactions_without_their_end() {
    let begin = include_str!("../../tests/fixtures/edl40/isa-edl-40p-begin-fail.xml");
    let update = include_str!("../../tests/fixtures/edl40/isa-edl-40p-update-fail.xml");
    let warnings = |record: &Record| -> Vec<Value> {
        session(record)["verificationResult"].items("warnings")
            .map(|warning| json!([warning["level"], warning["code"], warning["details"]])).collect()
    };
    for (text, name) in [(begin, "START"), (update, "UPDATE")] {
        let expected = [json!(["medium", "Verification_TransactionNotCompleted", name])];
        let original = exported(text);
        assert_eq!(warnings(&record(text)), expected);
        // The signed name decides, not the one the record states.
        let again = changed(&original, &[("each/edl40Document/listNameContext", Set("STOP".into()))]);
        assert_eq!((session_status(&again), warnings(&again)), ("ValidSignature", expected.to_vec()));
        for reading in session(&again)["measurements"][0].items("values") {
            assert_eq!(reading["edl40Document"]["listNameContext"], name);
        }
    }

    assert_eq!(warnings(&record(EDL40)), Vec::<Value>::new());
    let value = &begin[begin.find("<value ").unwrap()..begin.rfind("</value>").unwrap() + 8];
    let both = record(&EDL40.replacen("<value ", &format!("{value}<value "), 1));
    assert_eq!((session_status(&both), statuses(&both).len(), warnings(&both)), ("ValidSignature", 4, Vec::new()));
    let invalid = record(include_str!("../../tests/fixtures/edl40/isa-edl-40p-data-fail.xml"));
    assert_eq!((session_status(&invalid), warnings(&invalid)), ("InvalidSignature", Vec::new()));
}
