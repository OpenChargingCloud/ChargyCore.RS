/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Independent observations about a verified session. There is deliberately no
//! combined verdict: a valid signature does not make a session complete.

use std::collections::{BTreeSet, HashSet};

use crate::formats::{contexts, reading_status};
use crate::json::{json, JsonExt, Value};
use crate::model::{SessionOrigin, SessionVerificationResult as Session, TotalEnergyPlausibility, VerificationResult as Reading};
use crate::time::{is_calendar_date, parse_instant, Offset};

/// Codes that end an OCMF transaction.
pub(crate) const OCMF_STOP_CODES: [&str; 5] = ["E", "L", "R", "A", "P"];

/// A complete timestamp: with seconds, an offset and at most milliseconds. No
/// other one can be compared.
fn instant(timestamp: &str) -> Option<i64> {
    let b = timestamp.as_bytes();
    let time_of_day = b.get(10) == Some(&b'T') && b.get(11..19).is_some_and(|t| t[2] == b':' && t[5] == b':' && &t[..2] != b"24");
    let fraction = b.get(19).filter(|c| matches!(c, b'.' | b',')).map(|_| b[20..].iter().take_while(|c| c.is_ascii_digit()).count());
    if !time_of_day || fraction.is_some_and(|digits| digits > 3) || !is_calendar_date(timestamp) {
        return None;
    }
    let instant = parse_instant(&timestamp.replace(',', "."))?;
    (instant.offset != Offset::Missing).then_some(instant.unix_milliseconds)
}

fn timestamp_order(readings: &[Value]) -> &'static str {
    let mut previous = None;
    let mut comparable = readings.len() >= 2;
    for reading in readings {
        match instant(reading.str_at("timestamp").unwrap_or_default()) {
            None => comparable = false,
            Some(time) => {
                if previous.is_some_and(|previous| time <= previous) {
                    return "non-increasing";
                }
                previous = Some(time);
            }
        }
    }
    if comparable { "increasing" } else { "not-evaluated" }
}

fn is_stop(code: Option<&str>) -> bool {
    code.is_some_and(|code| OCMF_STOP_CODES.contains(&code))
}

fn ocmf_boundaries(readings: &[Value]) -> &'static str {
    let codes: Vec<Option<&str>> = readings.iter().map(|reading| reading.str_at("transaction")).collect();
    let [first, inner @ .., last] = codes.as_slice() else { return "incomplete" };
    if codes.iter().all(Option::is_none) {
        return "not-evaluated";
    }
    if *first != Some("B") || !is_stop(*last) || inner.iter().any(|code| *code == Some("B") || is_stop(*code)) {
        return "incomplete";
    }
    if inner.iter().any(Option::is_none) { "not-evaluated" } else { "complete" }
}

fn raw_document(reading: &Value) -> Option<&str> {
    reading.get("ocmfDocument")?.str_at("raw")
}

/// OCMF documents may state further registers once, for example the energy
/// without losses. Such a series has a single reading and is still complete,
/// when its document describes a whole transaction. Returns their indices.
pub(crate) fn ocmf_supplementary_series(measurements: &[Value]) -> HashSet<usize> {
    let stated_once = |reading: &Value, obis: Option<&str>| {
        let readings = reading.get("ocmfDocument").and_then(|d| d.get("payload")).and_then(|p| p.arr_at("RD"));
        // An omitted register is the one of the reading before.
        let mut register = None;
        readings.is_some_and(|readings| readings.iter().filter(|r| {
            register = r.str_at("RI").or(register);
            register == obis
        }).count() == 1)
    };
    let mut whole = HashSet::new();
    for measurement in measurements {
        let mut begun = HashSet::new();
        for reading in measurement.items("values") {
            let Some(raw) = raw_document(reading) else { continue };
            let code = reading.str_at("transaction");
            if code == Some("B") {
                begun.insert(raw);
            } else if is_stop(code) && begun.contains(raw) {
                whole.insert(raw);
            }
        }
    }
    measurements.iter().enumerate().filter(|(_, measurement)| match measurement.arr_at("values").map(Vec::as_slice) {
        Some([reading]) => raw_document(reading).is_some_and(|raw| whole.contains(raw)) && stated_once(reading, measurement.str_at("obis")),
        _ => false,
    }).map(|(index, _)| index).collect()
}

/// OCMF numbers all documents of a transaction without a gap. Some vendors
/// repeat the number, which is no gap.
fn ocmf_pagination_gap(measurements: &[Value]) -> bool {
    let counters: BTreeSet<i64> = measurements.iter().flat_map(|m| m.items("values"))
        // Fiscal readings have a counter of their own.
        .filter(|reading| reading.str_at("transactionType") != Some("fiscal"))
        .filter_map(|reading| reading.num_at("pagination").filter(|n| n.fract() == 0.0))
        .map(|n| n as i64).collect();
    counters.iter().zip(counters.iter().skip(1)).any(|(a, b)| b - a != 1)
}

/// Algorithms with less than 112 bits of security that made a valid signature
/// of this session.
pub(crate) fn outdated_algorithms(session: &Value, origin: &SessionOrigin) -> Vec<String> {
    let mut algorithms = BTreeSet::new();
    let mut add = |algorithm: Option<&str>| {
        if let Some(name) = algorithm.filter(|a| a.starts_with("ECDSA-secp192") || a.starts_with("ECDSA-secp224")) {
            algorithms.insert(name.to_string());
        }
    };
    add(origin.signature.as_ref().map(|material| material.algorithm.as_str()));
    for (m, measurement) in session.items("measurements").enumerate() {
        for (v, reading) in measurement.items("values").enumerate() {
            if reading_status(reading) == Some(Reading::ValidSignature) {
                add(origin.reading_signatures.get(&(m, v)).map(|material| material.algorithm.as_str())
                    .or_else(|| reading.get("ocmfDocument")?.get("signature")?.str_at("SA")));
            }
        }
    }
    algorithms.into_iter().collect()
}

/// The part of a transaction that an ISA-EDL40 session is about when its end is
/// missing. Such readings are correctly signed, but no finished session. The
/// list name within the signed data decides, not what the record states.
pub(crate) fn unfinished_transaction(session: &Value) -> Option<&'static str> {
    if session.str_at("@context") != Some(contexts::EDL40) {
        return None;
    }
    let mut unfinished = None;
    for reading in session.items("measurements").flat_map(|measurement| measurement.items("values")) {
        let document = reading.get("edl40Document").filter(|document| document.str_at("variant") == Some("ISA_EDL_40_P"))?;
        if reading_status(reading) != Some(Reading::ValidSignature) {
            return None;
        }
        match document.str_at("signedData")?.get(2 * 268..2 * 274)? {
            "8180816201ff" => unfinished = Some("UPDATE"),
            "8180816200ff" => unfinished = unfinished.or(Some("START")),
            _ => return None,
        }
    }
    unfinished
}

/// What the status of a reading says about its signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ReadingOutcome {
    Valid,
    Invalid,
    NotEvaluated,
}

impl ReadingOutcome {
    pub fn of(status: Option<Reading>) -> Self {
        use Reading::*;
        match status {
            Some(ValidSignature | ValidStartValue | ValidIntermediateValue | ValidStopValue) => Self::Valid,
            Some(InvalidSignature | InvalidStartValue | InvalidIntermediateValue | InvalidStopValue) => Self::Invalid,
            _ => Self::NotEvaluated,
        }
    }
}

#[derive(Default)]
struct Readings {
    valid: usize,
    invalid: usize,
    not_evaluated: usize,
}

fn public_key_status(status: Session, statuses: &HashSet<Reading>, conflict: bool, valid_readings: usize) -> &'static str {
    let any = |reading, session| statuses.contains(&reading) || status == session;
    if conflict { "conflict" }
    else if any(Reading::InvalidPublicKey, Session::InvalidPublicKey) { "invalid" }
    else if any(Reading::UnknownPublicKeyFormat, Session::UnknownPublicKeyFormat) { "unsupported" }
    else if any(Reading::PublicKeyNotFound, Session::PublicKeyNotFound) { "missing" }
    else if valid_readings > 0 || status == Session::ValidSignature { "used" }
    else { "not-evaluated" }
}

fn signature_status(status: Session, scope: &str, readings: &Readings) -> &'static str {
    match (scope, status) {
        ("session", Session::ValidSignature) => "valid",
        ("session", Session::InvalidSignature) => "invalid",
        ("session" | "unknown", _) => "not-evaluated",
        _ if readings.invalid > 0 => "invalid",
        _ if readings.valid == 0 => "not-evaluated",
        _ if readings.not_evaluated > 0 || status == Session::InvalidSignature => "partial",
        _ => "valid",
    }
}

fn or_not_evaluated(value: Option<&Value>) -> Value {
    value.filter(|v| !v.is_null()).cloned().unwrap_or_else(|| "not-evaluated".into())
}

/// Whether the result about the vehicle is nothing but certificates nobody
/// asked to check.
fn only_unevaluated_certificates(ev: &Value) -> bool {
    ev.get("dccVerification").and_then(|dcc| dcc.str_at("status")) == Some("not-evaluated")
        && ["clockComparisonResults", "evMeasurementResults", "evConfirmationResults", "scheduledReadingResults"]
            .iter().all(|list| ev.items(list).len() == 0)
        && !ev.has("controlPilotResult") && !ev.has("reconciliationResult")
}

pub(crate) fn dimensions(session: &Value, status: Session, energy: TotalEnergyPlausibility,
                         conflicting_meters: &HashSet<&str>, ev: Option<&Value>) -> Value {
    let measurements = session.arr_at("measurements").map_or(&[][..], Vec::as_slice);
    let context = session.str_at("@context");
    let ocmf = context == Some(contexts::OCMF);
    let format = match status {
        Session::UnknownSessionFormat => "unknown",
        Session::InvalidSessionFormat => "invalid",
        _ => "recognized",
    };
    let scope = if context == Some(contexts::CHARGE_POINT) { "session" } else if format == "unknown" { "unknown" } else { "readings" };
    let mut completeness = match status {
        Session::AtLeastTwoMeasurementsRequired => "incomplete",
        _ if ocmf && !measurements.is_empty() => "complete",
        _ => "not-evaluated",
    };
    let mut order = if measurements.is_empty() { "not-evaluated" } else { "increasing" };
    let supplementary = if ocmf { ocmf_supplementary_series(measurements) } else { HashSet::new() };
    let (mut readings, mut statuses, mut conflict) = (Readings::default(), HashSet::new(), false);
    for (index, measurement) in measurements.iter().enumerate() {
        let single = supplementary.contains(&index);
        let values = measurement.arr_at("values").map_or(&[][..], Vec::as_slice);
        conflict |= measurement.str_at("energyMeterId").is_some_and(|id| conflicting_meters.contains(id));
        if ocmf && !single && completeness != "incomplete" {
            let series = ocmf_boundaries(values);
            if series != "complete" {
                completeness = series;
            }
        }
        let sequence = if single { "increasing" } else { timestamp_order(values) };
        if sequence == "non-increasing" || order == "increasing" {
            order = sequence;
        }
        for reading in values {
            let status = reading_status(reading);
            statuses.extend(status);
            match ReadingOutcome::of(status) {
                ReadingOutcome::Valid => readings.valid += 1,
                ReadingOutcome::Invalid => readings.invalid += 1,
                ReadingOutcome::NotEvaluated => readings.not_evaluated += 1,
            }
        }
    }
    if ocmf && ocmf_pagination_gap(measurements) {
        completeness = "incomplete";
    }
    let verdict = |direction: &str| or_not_evaluated(ev.and_then(|ev| ev.get("reconciliationResult"))
        .and_then(|r| r.get(direction)).and_then(|d| d.get("verdict")));
    json!({
        "verifierStatus": status.as_str(),
        "format": format,
        "signatureScope": scope,
        "signature": signature_status(status, scope, &readings),
        "readings": { "valid": readings.valid, "invalid": readings.invalid, "notEvaluated": readings.not_evaluated },
        "publicKey": public_key_status(status, &statuses, conflict, readings.valid),
        // A key a record states about itself proves nothing about its meter.
        "keyTrust": "not-evaluated",
        "completeness": completeness,
        "timestampOrder": order,
        "totalEnergyPlausibility": energy.as_str(),
        "ev": or_not_evaluated(ev.filter(|ev| !only_unevaluated_certificates(ev)).and_then(|ev| ev.get("status"))),
        "evReconciliation": { "charge": verdict("charge"), "discharge": verdict("discharge") },
    })
}

/// Billing data of a session: where it comes from, and whether the signature
/// of the meter covers it. It never is verified.
pub fn cost_evidence(session: &Value, origin: &SessionOrigin) -> Vec<Value> {
    ["chargingTariffs", "chargingPeriods", "totalCosts"].into_iter().filter(|field| session.has(field)).map(|field| {
        let container = origin.unsigned_costs.contains(field);
        json!({
            "field": field,
            "source": if container { "alfen-container" } else { "session" },
            "meterSignature": if container { "not-covered" } else { "not-evaluated" },
            "verification": "not-evaluated",
        })
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_timestamps_are_compared() {
        let order = |times: &[&str]| timestamp_order(&times.iter().map(|t| json!({ "timestamp": t })).collect::<Vec<_>>());
        assert_eq!(order(&["2020-01-01T00:00:00Z", "2020-01-01T01:30:00,5+0100"]), "increasing");
        assert_eq!(order(&["2020-01-01T00:00:00Z", "2020-01-01T01:00:00+01:00"]), "non-increasing");
        assert_eq!(order(&["2020-01-01T00:00:00Z", "2020-01-01T01:00:00"]), "not-evaluated");
        assert_eq!(order(&["2020-02-28T00:00:00Z", "2020-02-30T01:00:00Z"]), "not-evaluated");
        assert_eq!(order(&["2020-01-01T00:00:00Z", "2020-01-01T01:00:00.1234Z"]), "not-evaluated");
    }

    #[test]
    fn ocmf_transactions() {
        let codes = |codes: &[&str]| ocmf_boundaries(&codes.iter().map(|c| if c.is_empty() { json!({}) } else { json!({ "transaction": c }) }).collect::<Vec<_>>());
        assert_eq!(codes(&["B", "C", "E"]), "complete");
        assert_eq!(codes(&["B", "", "E"]), "not-evaluated");
        assert_eq!(codes(&["B", "B", "E"]), "incomplete");
        assert_eq!(codes(&["B"]), "incomplete");
        assert_eq!(codes(&["", ""]), "not-evaluated");
        let pages = |pages: &[i64]| ocmf_pagination_gap(&[json!({ "values": pages.iter().map(|p| json!({ "pagination": p })).collect::<Vec<_>>() })]);
        assert!(!pages(&[1, 2, 2, 3]) && pages(&[1, 3]));
    }

    /// What is told about a session with these series, none of which is signed.
    fn observed(context: &str, series: &[Value]) -> Value {
        let record = json!({
            "@id": "test", "@context": contexts::RECORD, "chargingSessions": [{ "@id": "1", "@context": context, "measurements": series }],
        });
        match crate::Chargy::new(["en"]).verify(&[crate::InputFile::new("session.json", record.to_string())]) {
            crate::Outcome::Record(record) => record.json["chargingSessions"][0]["verificationResult"]["dimensions"].clone(),
            other => panic!("{other:?}"),
        }
    }

    fn series(readings: &[(&str, &str)]) -> Value {
        json!({
            "energyMeterId": "M1", "name": "ENERGY_TOTAL", "obis": "1.8.0", "unit": "Wh", "scale": 0,
            "values": readings.iter().enumerate()
                .map(|(i, (code, time))| json!({ "transaction": code, "timestamp": time, "value": i })).collect::<Value>(),
        })
    }

    const START: &str = "2026-01-01T10:00:00.001+01:00";
    const END: &str = "2026-01-01T09:00:00.002Z";

    #[test]
    fn a_rejected_format_is_not_an_unknown_one() {
        let found = |context| observed(context, &[]);
        let edl40 = found(contexts::EDL40);
        assert_eq!((&edl40["format"], &edl40["signature"]), (&json!("invalid"), &json!("not-evaluated")));
        assert_eq!(found("https://example.org/other")["format"], "unknown");
    }

    #[test]
    fn every_end_code_completes_a_session_without_a_signature() {
        for code in OCMF_STOP_CODES {
            let found = observed(contexts::OCMF, &[series(&[("B", START), (code, END)])]);
            assert_eq!((&found["completeness"], &found["timestampOrder"]), (&json!("complete"), &json!("increasing")), "{code}");
            assert_eq!(found["signature"], "not-evaluated", "{code}");
        }
    }

    #[test]
    fn a_failure_is_kept_in_any_order() {
        let good = series(&[("B", START), ("E", END)]);
        let skipped = series(&[("B", START)]);
        let bad = series(&[("E", END), ("B", START)]);
        for order in [[&good, &skipped, &bad], [&bad, &skipped, &good]] {
            let found = observed(contexts::OCMF, &order.map(Clone::clone));
            assert_eq!((&found["completeness"], &found["timestampOrder"]), (&json!("incomplete"), &json!("non-increasing")));
            assert_eq!(found["readings"], json!({ "valid": 0, "invalid": 0, "notEvaluated": 5 }));
        }
    }
}
