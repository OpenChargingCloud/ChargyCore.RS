/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What the vehicle says about the readings of the station.
//!
//! A confirmation refers to a reading by its meter, time and value, and by the
//! hash of the original data. The referenced reading must be found again in
//! exactly these original bytes.

use std::collections::HashMap;

use super::quantities::joules;
use super::signatures::{signature_context, Party, Policy, ReceiptKind};
use super::{same_time, stated, unique, Findings, Session};
use crate::bytes::{sha256, sha384, sha512, to_hex};
use crate::decimal::Decimal;
use crate::document_signatures::canonical_object_hash;
use crate::energy::{energy_in_joules, reading_energy};
use crate::formats::{edl40, pcdf};
use crate::json::{parse_without_duplicate_keys, raw_children, JsonExt, ObjectBuilder, Value};

/// What is added to a confirmation later on, and thus not part of its hash.
const UNHASHED: [&str; 5] = ["stationCountersignatures", "verificationResult", "result", "errors", "warnings"];

pub(super) fn verify(session: &Session<'_>) -> Value {
    let context = signature_context(ReceiptKind::Confirmation, session.json, None);
    let mut previous_hash: Option<String> = None;
    let mut previous_number: Option<f64> = None;
    session.json.items("evConfirmations").enumerate().map(|(index, confirmation)| {
        let mut findings = Findings::default();
        let id = stated(confirmation, "@id");
        match confirmation.str_at("decision") {
            Some("rejected") if confirmation.str_at("errorCode").is_none_or(|code| code.trim().is_empty()) =>
                findings.error("EV_CONFIRMATION_MISSING_ERROR_CODE",
                               format!("Rejected EV confirmation '{id}' must carry a non-empty errorCode.")),
            Some("acknowledged") => findings.information("EV_CONFIRMATION_RECEIPT_ONLY", format!(
                "EV confirmation '{id}' is receipt-only ('acknowledged') and does not confirm measurement correctness.")),
            _ => {}
        }

        // A gap means that somebody removed a confirmation, probably a rejection.
        if let Some(number) = confirmation.get("sequenceNumber") {
            let number_value = number.as_f64().unwrap_or(f64::NAN);
            if previous_number.is_some_and(|previous| previous + 1.0 != number_value) {
                findings.error("EV_CONFIRMATION_SEQUENCE_GAP", format!(
                    "Confirmation sequence jumped from {} to {number} at '{id}'.", previous_number.unwrap_or(f64::NAN)));
            }
            previous_number = Some(number_value);
        }
        let chain_valid = check_chain(confirmation, index, previous_hash.as_deref(), &mut findings);
        previous_hash = Some(canonical_object_hash(confirmation, &UNHASHED));

        if let Some(series) = confirmation.get("clockComparisonSeriesId") {
            let clock_id = confirmation.get("clockId");
            let clocks = session.clocks.iter()
                .filter(|clock| clock.id() == Some(series) && (clock_id.is_none() || clock.vehicle_clock_id() == clock_id));
            if unique(clocks).is_none() {
                findings.warning("EV_CONFIRMATION_CLOCK_UNRESOLVED",
                                 "Referenced clock comparison does not uniquely identify the confirmation clock.");
            }
        }
        let reference = &confirmation["stationReadingRef"];
        let station_matched = match_station_reading(session.json, reference, &mut findings);
        if station_matched == Some(false) {
            findings.error("EV_CONFIRMATION_STATION_READING_NOT_FOUND", format!(
                "stationReadingRef (meter '{}', reading '{}') was not found in session.measurements[].",
                stated(reference, "energyMeterId"), stated(reference, "reading")));
        }
        let vehicle_matched = confirmation.get("evReadingRef")
            .map(|reference| match_vehicle_reading(session.json, confirmation, reference));
        if vehicle_matched == Some(false) {
            findings.warning("EV_CONFIRMATION_EV_READING_NOT_FOUND", format!(
                "evReadingRef (meter '{}') was not found in session.evMeasurements[].",
                confirmation["evReadingRef"].str_at("energyMeterId").unwrap_or_default()));
        }

        let (vehicle, session_vehicle) = (confirmation.get("electricVehicleId"), session.json.get("electricVehicleId"));
        let policy = Policy {
            references_valid: vehicle.is_none() || session_vehicle.is_none() || vehicle == session_vehicle,
            ..Policy::new(ReceiptKind::Confirmation, Party::ElectricVehicle, context.clone())
        };
        let check = session.check_receipt(confirmation, &format!("/evConfirmations/{index}"), &policy);
        if check.signatures.is_invalid() {
            findings.error("EV_CONFIRMATION_SIGNATURE_INVALID",
                           format!("EV confirmation '{id}' signature verification returned '{}'.", check.signatures.status()));
        }
        if let Some(counter) = check.countersignatures.as_ref().filter(|counter| counter.is_invalid()) {
            findings.warning("EV_CONFIRMATION_COUNTERSIGNATURE_INVALID",
                             format!("Station countersignature on '{id}' returned '{}'.", counter.status()));
        }
        match confirmation.str_at("countersignatureStatus") {
            Some("countersigned") if check.countersignatures.is_none() => findings.error("EV_CONFIRMATION_COUNTERSIGNATURE_ABSENT",
                "The confirmation claims a station countersignature but contains none."),
            Some(status @ ("refused" | "timeout")) => findings.warning("EV_CONFIRMATION_COUNTERSIGNATURE_MISSING",
                format!("Station countersignature status is '{status}' on '{id}'.")),
            _ => {}
        }
        let status = check.conclude(&mut findings);
        let mut result = ObjectBuilder::new().opt("confirmationId", confirmation.get("@id").cloned()).set("index", index);
        for member in ["sequenceNumber", "decision", "errorCode", "errorUrn", "description"] {
            result = result.opt(member, confirmation.get(member).cloned());
        }
        check.write(result
            .set("status", status)
            .opt("stationReadingMatched", station_matched)
            .opt("evReadingMatched", vehicle_matched)
            .opt("chainValid", chain_valid))
            .set("findings", findings.to_json())
            .build()
    }).collect()
}

/// A confirmation may state the hash of the one before.
fn check_chain(confirmation: &Value, index: usize, previous: Option<&str>, findings: &mut Findings) -> Option<bool> {
    let hash = confirmation.get("previousConfirmationHash")?;
    let (id, hash) = (stated(confirmation, "@id"), hash.as_str());
    if index > 0 {
        let valid = hash.is_some_and(|hash| Some(hash.to_lowercase().as_str()) == previous);
        if !valid {
            findings.error("EV_CONFIRMATION_CHAIN_BROKEN", format!(
                "Confirmation '{id}' previousConfirmationHash '{}' does not match preceding hash '{}'.",
                stated(confirmation, "previousConfirmationHash"), previous.unwrap_or("null")));
        }
        return Some(valid);
    }
    match hash {
        None => confirmation["previousConfirmationHash"].is_null().then_some(true),
        Some("") => None,
        Some(hash) => {
            findings.warning("EV_CONFIRMATION_CHAIN_TRUNCATED_HEAD", format!(
                "First EV confirmation '{id}' references an earlier confirmation hash '{hash}' that is not present in this CTR."));
            Some(false)
        }
    }
}

fn energy_of(reference: &Value) -> Option<Decimal> {
    reference.str_at("reading").and_then(joules)
}

fn at_same_time(reference: &Value, reading: &Value) -> bool {
    reference.str_at("timestamp").zip(reading.str_at("timestamp")).is_some_and(|(left, right)| same_time(left, right))
}

/// Whether a reference names no page, or this one. It may be a number or a text.
fn same_page(reference: &Value, page: Option<&Value>) -> bool {
    reference.get("paginationId").is_none() || Some(stated(reference, "paginationId")) == crate::json::text_of(page)
}

fn match_vehicle_reading(session: &Value, confirmation: &Value, reference: &Value) -> bool {
    let Some(expected) = energy_of(reference) else { return false };
    let vehicle = confirmation.get("electricVehicleId");
    let readings = session.items("evMeasurements")
        .filter(|series| series.get("energyMeterId") == reference.get("energyMeterId"))
        .filter(|series| series.get("electricVehicleId").is_none_or(|id| vehicle.is_none_or(|vehicle| vehicle == id)))
        .flat_map(|series| series.items("values"));
    unique(readings.filter(|reading| {
        at_same_time(reference, reading) && same_page(reference, reading.get("paginationId"))
            && reading.str_at("value").and_then(joules).as_ref() == Some(&expected)
    })).is_some()
}

/// `None` when the original data is not available or not supported.
pub(super) fn match_station_reading(session: &Value, reference: &Value, findings: &mut Findings) -> Option<bool> {
    if session.items("measurements").len() == 0 {
        findings.warning("EV_CONFIRMATION_ORIGINAL_UNAVAILABLE", "This original contains no station readings.");
        return None;
    }
    let expected = energy_of(reference);
    let mut matches = Vec::new();
    for measurement in session.items("measurements") {
        if measurement.get("energyMeterId") != reference.get("energyMeterId")
            || reference.get("obis").is_some_and(|obis| measurement.get("obis") != Some(obis))
        {
            continue;
        }
        for reading in measurement.items("values").filter(|reading| at_same_time(reference, reading)) {
            let energy = reading_energy(session, measurement, reading);
            if let Err(issue) = &energy {
                findings.error(issue.as_str(), "Cannot interpret the referenced station register.");
            }
            let either = |keys: [Option<&'_ Value>; 3]| keys.into_iter().flatten().find(|value| !value.is_null()).cloned();
            let ocmf_page = reading.pointer("/ocmfDocument/payload/PG").filter(|page| page.is_string());
            let page = either([reading.get("paginationId"), ocmf_page, reading.get("pagination")]);
            let trigger = either([reading.get("trigger"), reading.get("transaction"), None]);
            if expected.is_some() && energy.ok() == expected && same_page(reference, page.as_ref())
                && reference.get("trigger").is_none_or(|expected| trigger.as_ref() == Some(expected))
            {
                matches.push((measurement, reading));
            }
        }
    }
    let (Some((measurement, reading)), Some(expected)) = (unique(matches.into_iter()), expected) else { return Some(false) };

    let stated_hash = reference.str_at("rawPayloadHash").unwrap_or_default().to_lowercase();
    let (algorithm, digest) = stated_hash.split_once(':').unwrap_or((&stated_hash, ""));
    let hash: fn(&[u8]) -> Vec<u8> = match algorithm {
        "sha256" => sha256,
        "sha384" => sha384,
        "sha512" => sha512,
        _ => {
            findings.warning("EV_CONFIRMATION_HASH_UNSUPPORTED", "Unsupported original-payload hash algorithm.");
            return None;
        }
    };
    let documents = [("OCMF", "ocmfDocument"), ("EDL40", "edl40Document"), ("PCDF", "pcdfDocument")];
    let format = reference.str_at("rawPayloadFormat").map(str::to_uppercase)
        .or_else(|| unique(documents.iter().filter(|(_, key)| reading.has(key))).map(|(format, _)| format.to_string()));
    let original = Original { reference, measurement, expected, hash, digest };
    let raw = |key: &str| reading.get(key).and_then(|document| document.str_at("raw"));
    let bytes_and_check = match format.as_deref() {
        Some("EDL40") => raw("edl40Document").map(|raw| original.find_in_edl40(raw)),
        Some("PCDF") => raw("pcdfDocument").map(|raw| original.find_in_pcdf(raw)),
        Some("OCMF" | "OCMF-PAYLOAD") => raw("ocmfDocument").and_then(|raw| {
            let payload = reading["ocmfDocument"].str_at("rawPayload")?;
            raw.strip_prefix("OCMF|")?.strip_prefix(payload)?.strip_prefix('|')?;
            Some(original.find_in_ocmf(payload, if format.as_deref() == Some("OCMF") { raw } else { payload }))
        }),
        Some(format) => {
            findings.warning("EV_CONFIRMATION_FORMAT_UNSUPPORTED", format!("Unsupported original-payload format '{format}'."));
            return None;
        }
        None => None,
    };
    let Some(found) = bytes_and_check else {
        findings.warning("EV_CONFIRMATION_ORIGINAL_UNAVAILABLE", "Original bytes for the referenced format are unavailable.");
        return None;
    };
    if found == Match::OtherBytes {
        findings.error("EV_CONFIRMATION_HASH_MISMATCH", "The original bytes disagree with rawPayloadHash.");
    }
    Some(found == Match::Found)
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Match {
    Found,
    NotFound,
    /// The original data has another hash.
    OtherBytes,
}

impl Match {
    fn when(found: bool) -> Self {
        if found { Self::Found } else { Self::NotFound }
    }
}

/// The reading a confirmation refers to, to be found in the original data.
struct Original<'a> {
    reference: &'a Value,
    measurement: &'a Value,
    expected: Decimal,
    hash: fn(&[u8]) -> Vec<u8>,
    digest: &'a str,
}

impl Original<'_> {
    fn has_hash(&self, bytes: &[u8]) -> bool {
        to_hex(&(self.hash)(bytes)) == self.digest
    }

    fn is_reading(&self, timestamp: &str, value: Option<&Value>, unit: Option<&str>, scale: i64) -> bool {
        self.reference.str_at("timestamp").is_some_and(|expected| same_time(timestamp, expected))
            && value.is_some_and(|value| energy_in_joules(value, unit, scale).as_ref() == Ok(&self.expected))
    }

    fn find_in_edl40(&self, raw: &str) -> Match {
        let Ok(data) = edl40::parse_data_set(raw) else { return Match::NotFound };
        let signed = data.str_at("signedData").and_then(|hex| crate::bytes::from_hex(hex).ok());
        if !signed.is_some_and(|signed| self.has_hash(&signed)) {
            return Match::OtherBytes;
        }
        let readings: &[[&str; 3]] = if data.str_at("variant") == Some("ISA_EDL_40_P") {
            &[["startEcDate", "startEcValue", "startEcScaler"], ["actualEcDate", "actualEcValue", "actualEcScaler"]]
        } else {
            &[["meterDate", "meterValue", "scaler"]]
        };
        Match::when(
            data.get("serverId") == self.reference.get("energyMeterId")
                && self.measurement.str_at("obis") == Some(edl40::OBIS)
                && self.reference.get("trigger").is_none()
                && same_page(self.reference, data.get("pagination"))
                && unique(readings.iter().filter(|[date, value, scale]| self.is_reading(
                    data.str_at(date).unwrap_or_default(), data.get(*value), Some("Wh"), data.num_at(scale).unwrap_or_default() as i64
                ))).is_some()
        )
    }

    fn find_in_pcdf(&self, raw: &str) -> Match {
        let Ok(data) = pcdf::parse_data_set(raw) else { return Match::NotFound };
        if !self.has_hash(data.str_at("signedPayload").unwrap_or_default().as_bytes()) {
            return Match::OtherBytes;
        }
        let data = &data["data"];
        Match::when(
            data.is_object()
                && data.get("hardwareSerial") == self.reference.get("energyMeterId")
                && self.measurement.str_at("obis") == Some(pcdf::PREFIX)
                && self.reference.get("trigger").is_none() && self.reference.get("paginationId").is_none()
                && self.is_reading(data.str_at("stopTime").unwrap_or_default(), data.get("readingValue"), data.str_at("readingUnit"), 0)
        )
    }

    fn find_in_ocmf(&self, payload: &str, hashed: &str) -> Match {
        if self.has_hash(hashed.as_bytes()) {
            Match::when(self.is_in_ocmf(payload).unwrap_or(false))
        } else {
            Match::OtherBytes
        }
    }

    fn is_in_ocmf(&self, payload: &str) -> Option<bool> {
        let document = parse_without_duplicate_keys(payload).ok()?;
        // The numbers as they were written, because they can have more digits than a double.
        let raw_member = |text, name: &str| raw_children(text).into_iter()
            .find(|(key, _)| serde_json::from_str::<String>(key).is_ok_and(|key| key == name)).map(|(_, value)| value);
        let readings = raw_children(raw_member(payload, "RD")?);
        let meter = ["MS", "GS"].iter().filter_map(|key| document.get(*key)).find(|meter| !meter.is_null());
        if meter != self.reference.get("energyMeterId") || !same_page(self.reference, document.get("PG")) {
            return None;
        }
        // Readings only state what changed since the reading before.
        let mut current: HashMap<&str, &Value> = HashMap::new();
        let mut value = None;
        let mut count = 0;
        for (reading, (_, raw)) in document.items("RD").zip(readings) {
            if let Some(reading) = reading.as_object() {
                current.extend(reading.iter().map(|(key, value)| (key.as_str(), value)));
                value = reading.get("RV").map(|value| match raw_member(raw, "RV") {
                    Some(number) if value.is_number() => Value::from(number),
                    _ => value.clone(),
                }).or(value);
            }
            let text = |key: &str| current.get(key).and_then(|value| value.as_str());
            // `2026-12-01T12:00:00,000+0100 S`
            let time = text("TM").unwrap_or_default().split(' ').next().unwrap_or_default().replacen(',', ".", 1);
            let same_register = self.measurement.str_at("obis") == Some(text("RI").unwrap_or("?"));
            let same_trigger = self.reference.str_at("trigger").is_none_or(|trigger| text("TX") == Some(trigger));
            if same_register && same_trigger && text("RU").is_some() && self.is_reading(&time, value.as_ref(), text("RU"), 0) {
                count += 1;
            }
        }
        Some(count == 1)
    }
}
