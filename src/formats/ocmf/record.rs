/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Turns the documents of one charging session into a charge transparency
//! record.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::document::Document;
use super::place::Place;
use super::tariff;
use super::transactions::{effective_readings, Reading};
use crate::bytes::{sha256, to_hex};
use crate::decimal::Decimal;
use crate::formats::contexts;
use crate::i18n::I18n;
use crate::json::{canonical, json, number, stringify, JsonExt, ObjectBuilder, Value};
use crate::model::{Issue, SessionCryptoResult, SessionVerificationResult, VerificationResult};
use crate::obis::measurement_name;
use crate::time::parse_date;

const METER_CONTEXT: &str = "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/OCMFv1.0+json";

type Result<T> = std::result::Result<T, SessionCryptoResult>;

fn is_optional_string(value: Option<&Value>) -> bool {
    value.is_none_or(|value| value.is_string() || value.is_null())
}

/// `Number(text)` of JavaScript, when the result is finite.
fn javascript_number(text: &str) -> Option<f64> {
    let text = crate::import::trim(text);
    let radix = match text.get(..2).unwrap_or_default() {
        "0x" | "0X" => 16,
        "0o" | "0O" => 8,
        "0b" | "0B" => 2,
        _ => 10,
    };
    if radix != 10 {
        return text[2..].chars().try_fold(0.0, |n, c| Some(n * f64::from(radix) + f64::from(c.to_digit(radix)?)))
            .filter(|n: &f64| text.len() > 2 && n.is_finite());
    }
    // Rust also reads `inf` and `nan`.
    text.parse().ok().filter(|n: &f64| n.is_finite())
}

/// The kind of a document and its number: `T12` or `F12`.
fn pagination(payload: &Value) -> std::result::Result<(&'static str, f64), &'static str> {
    let paging = payload.str_at("PG").unwrap_or_default();
    let kind = match paging.bytes().next() {
        Some(b'T' | b't') => "transaction",
        Some(b'F' | b'f') => "fiscal",
        _ => return Err("The given OCMF data does not have a valid transaction type!"),
    };
    javascript_number(&paging[1..]).map(|counter| (kind, counter)).ok_or("The given OCMF data does not have a valid pagination counter!")
}

/// The timestamp in ISO 8601 and what is known about the clock.
fn time(text: &str) -> std::result::Result<(String, &'static str), &'static str> {
    static TIME: LazyLock<Regex> = LazyLock::new(||
        Regex::new(r"^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}),([0-9]{3}[+-][0-9]{2})([0-9]{2})$").expect("valid pattern"));
    let [timestamp, clock] = text.split(' ').collect::<Vec<_>>()[..] else {
        return Err("The given OCMF meter value does not have a valid time format!");
    };
    let clock = match clock {
        "U" => "unknown",
        "I" => "informative",
        // The spelling is part of the public data format.
        "S" => "syncronized",
        "R" => "relative",
        _ => return Err("The given OCMF meter value does not have a valid time sync format!"),
    };
    match TIME.captures(timestamp) {
        Some(part) => Ok((format!("{}.{}:{}", &part[1], &part[2], &part[3]), clock)),
        None => Err("The given OCMF meter value does not have a valid time sync format!"),
    }
}

/// The readings of one register.
struct Series {
    register: Value,
    readings: Vec<Value>,
}

/// The readings of a session by register.
#[derive(Default)]
struct Measurements {
    series: Vec<Series>,
    known: HashMap<String, usize>,
    /// The first and the last timestamp in the order of the documents.
    order: Option<(String, String)>,
}

impl Measurements {
    /// Ignores a reading whose fields have the wrong types.
    fn add(&mut self, meter_id: &Value, reading: &Reading<'_>, (kind, counter): (&str, f64), document: (usize, &Document))
        -> std::result::Result<(), String>
    {
        let (Some(at), Some(unit), Some(status)) = (reading.str("TM"), reading.str("RU"), reading.str("ST")) else { return Ok(()) };
        let Some(value) = reading.get("RV").and_then(|value| Decimal::from_json(value).ok()) else { return Ok(()) };
        if !["TX", "RI", "RT", "EF"].iter().all(|field| is_optional_string(reading.get(field)))
            || !reading.get("EI").is_none_or(|index| index.is_number() || index.is_null())
        {
            return Ok(());
        }
        let (timestamp, clock) = time(at)?;
        let or_empty = |field| reading.str(field).unwrap_or_default();
        if !["", "B", "C", "X", "E", "L", "R", "A", "P", "S", "T"].contains(&or_empty("TX")) {
            return Err("The given OCMF meter value does not have a valid transaction type!".into());
        }
        if !["kWh", "Wh", "mOhm", "uOhm"].contains(&unit) || !["", "AC", "DC"].contains(&or_empty("RT")) {
            return Err("The given OCMF meter value does not have a valid current type!".into());
        }
        let loss = reading.get("CL").filter(|loss| !loss.is_null() && loss.as_f64() != Some(0.0)).map(Decimal::from_json).transpose()
            .map_err(|e| format!("Invalid OCMF data: {e}"))?;

        self.order = Some((self.order.take().map_or_else(|| timestamp.clone(), |(first, _)| first), timestamp.clone()));
        let obis = reading.str("RI");
        let index = *self.known.entry(format!("{}|{unit}|{}", obis.unwrap_or("?"), or_empty("RT"))).or_insert(self.series.len());
        if index == self.series.len() {
            self.series.push(Series {
                register: ObjectBuilder::new()
                    .set("name", measurement_name(obis.unwrap_or_default()))
                    .set("scale", 0)
                    .set("energyMeterId", meter_id.clone())
                    .set("@context", METER_CONTEXT)
                    .set("obis", obis.unwrap_or("?"))
                    .set("unit", unit)
                    .opt("currentType", reading.get("RT").cloned())
                    .build(),
                readings: Vec::new(),
            });
        }
        let (document_index, document) = document;
        let errors = &document.errors;
        self.series[index].readings.push(ObjectBuilder::new()
            .set("timestamp", timestamp)
            .set("timeSync", clock)
            .opt("transaction", reading.get("TX").cloned())
            .set("value", value)
            .set("transactionType", kind)
            .set("pagination", number(counter))
            .opt("errorIndex", reading.get("EI").cloned())
            .opt("errorFlags", reading.get("EF").cloned())
            .opt("cumulatedLoss", loss)
            .set("status", status)
            .set("result", ObjectBuilder::new()
                .set("status", document.status)
                .opt("errors", (!errors.is_empty()).then(|| errors.iter().map(Issue::to_json).collect::<Vec<_>>()))
                .build())
            .set("ocmfDocument", document_index)
            .build());
        Ok(())
    }

    /// OCMF states no begin and no end of a session, so the earliest and the
    /// latest reading count. Meters may change the offset of their local time,
    /// so the texts cannot be compared.
    fn begin_and_end(&self) -> (String, String) {
        let times = || self.series.iter().flat_map(|series| &series.readings)
            .filter_map(|reading| reading.str_at("timestamp")).filter_map(|text| Some((parse_date(text)?, text)));
        match (times().min_by_key(|(at, _)| *at), times().max_by_key(|(at, _)| *at)) {
            (Some((_, first)), Some((_, last))) => (first.into(), last.into()),
            _ => self.order.clone().unwrap_or_else(|| ("?".into(), "?".into())),
        }
    }

    fn into_json(self) -> Value {
        self.series.into_iter().map(|Series { mut register, readings }| {
            register["values"] = readings.into();
            register
        }).collect()
    }
}

/// OCMF has no identification of a session, so it follows from the documents:
/// the same for the same documents, whatever white space a copy of the file
/// has, and another one for others.
fn session_id<'a>(documents: impl Iterator<Item = &'a Document>) -> String {
    let texts: Vec<String> = documents
        .map(|document| format!("{{\"payload\":{},\"signature\":{}}}", canonical(&document.payload), canonical(&document.signature)))
        .collect();
    format!("OCMF-{}", to_hex(&sha256(texts.join("\n").as_bytes())))
}

/// The status of all documents together.
fn status(valid: bool) -> SessionVerificationResult {
    if valid { SessionVerificationResult::ValidSignature } else { SessionVerificationResult::InvalidSignature }
}

/// One session from the documents with these indices. The first one describes
/// the station, the meter and the user.
pub(super) fn build(i18n: &I18n, documents: &[Document], session: &[usize], container: &Value) -> Result<Value> {
    let invalid = |message: &str| super::invalid(i18n, message);
    let broken = |reason: &str| invalid(&format!("Invalid OCMF data: {reason}"));
    let first = session.first().and_then(|first| documents.get(*first));
    let payload = &first.ok_or_else(|| broken("Missing first OCMF JSON document"))?.payload;
    let field = |name: &str| payload.get(name);
    let present = |name: &str| field(name).filter(|value| !value.is_null());
    // OCMF 0.1 has other names for some fields.
    let gateway = present("GI").or_else(|| field("VI"));
    let gateway_version = present("GV").or_else(|| field("VV"));
    // Some gateways only state their own serial number.
    let meter_id = present("MS").or_else(|| field("GS"));

    let has_place = payload.str_at("CI").is_some_and(|id| !crate::import::trim(id).is_empty());
    if field("LC") == Some(&Value::Null) || (has_place && !is_optional_string(field("CT"))) {
        return Err(broken("Unexpected type of a field"));
    }
    let texts = ["FV", "GS", "MV", "MM", "MF", "IL", "IT", "ID", "TT", "CF", "CT", "CI"].map(field);
    let valid = texts.into_iter().chain([gateway, gateway_version]).all(is_optional_string)
        && payload.str_at("PG").is_some()
        && meter_id.is_some_and(Value::is_string)
        // OCMF 0.1 has texts like `VERIFIED` instead of a truth value.
        && field("IS").is_some_and(|status| status.is_boolean() || status.is_string())
        // Some vendors omit the mandatory flags, or the type of the
        // identification when nobody was identified.
        && present("IF").is_none_or(|flags| flags.as_array().is_some_and(|flags| flags.iter().all(Value::is_string)))
        && field("LC").is_none_or(Value::is_object);
    let Some(meter_id) = meter_id.filter(|_| valid) else {
        return Err(SessionCryptoResult::new(SessionVerificationResult::InvalidSessionFormat));
    };
    pagination(payload).map_err(invalid)?;
    if [json!([]), json!("")].iter().any(|empty| field("RD") == Some(empty)) {
        return Err(invalid("Each OCMF data set must have at least one meter reading!"));
    }

    let mut measurements = Measurements::default();
    for &index in session {
        let document = &documents[index];
        // Every document has a number of its own.
        let page = pagination(&document.payload).map_err(invalid)?;
        let readings = match document.payload.get("RD") {
            Some(Value::Array(readings)) => readings.as_slice(),
            // A text has no readings, but does not make the others unreadable.
            Some(Value::String(_)) => &[],
            _ => return Err(broken("RD is not iterable")),
        };
        for reading in effective_readings(readings) {
            measurements.add(meter_id, &reading, page, (index, document)).map_err(|message| invalid(&message))?;
        }
    }

    let tariff_text = payload.str_at("TT").filter(|text| !text.is_empty());
    let tariff = tariff_text.and_then(tariff::parse);
    let (interpretation, charging_tariff) = match tariff {
        Some(tariff) => (Some(tariff.interpretation), Some(tariff.charging_tariff)),
        None => (None, tariff_text.map(|text| json!({ "@id": text }))),
    };
    let charging_tariffs = charging_tariff.map(|tariff| json!([tariff]));
    let place = Place::new(payload, payload.str_at("CT"), payload.str_at("CI"), container);
    let id = session_id(session.iter().map(|index| &documents[*index]));
    let (begin, end) = measurements.begin_and_end();
    let user = present("ID").cloned().unwrap_or_else(|| "?".into());
    let user_type = present("IT").cloned().unwrap_or_else(|| "?".into());
    let all_valid = session.iter().all(|index| documents[*index].status == VerificationResult::ValidSignature);

    let charging_session = ObjectBuilder::new()
        .set("@id", id.as_str())
        .set("@context", contexts::OCMF)
        .set("begin", begin.as_str())
        .set("end", end.as_str())
        .opt("chargingStationId", place.station_id)
        .opt("EVSEId", place.evse_id)
        .opt("ConnectorId", place.connector_id)
        .opt("tariffId", tariff_text)
        .opt("chargingTariffs", charging_tariffs.clone())
        .set("authorizationStart", ObjectBuilder::new()
            .set("@id", user.clone())
            .set("type", user_type.clone())
            .opt("identificationStatus", field("IS").cloned())
            .opt("identificationLevel", field("IL").cloned())
            .set("identificationFlags", present("IF").cloned().unwrap_or_else(|| json!([])))
            .build())
        .set("measurements", measurements.into_json())
        .opt("chargingStation", place.station)
        .opt("EVSE", place.evse)
        .opt("Connector", place.connector)
        .build();
    let ocmf = [
        ("formatVersion", field("FV")), ("gatewayInformation", gateway), ("gatewaySerial", field("GS")),
        ("gatewayVersion", gateway_version),
        ("meterVendor", field("MV")), ("meterModel", field("MM")), ("meterSerial", field("MS")), ("meterFirmware", field("MF")),
        ("tariffText", field("TT")), ("tariffTextInterpretation", interpretation.as_ref()), ("controllerFirmwareVersion", field("CF")),
        ("lossCompensation", field("LC")), ("chargePointIdentificationType", field("CT")), ("chargePointIdentification", field("CI")),
    ].into_iter().fold(ObjectBuilder::new(), |members, (name, value)| members.opt(name, value.cloned()));
    Ok(ObjectBuilder::new()
        .set("@id", id.as_str())
        .set("@context", contexts::RECORD)
        .set("begin", begin)
        .set("end", end)
        .set("description", json!({ "de": "Alle OCMF-Ladevorgänge" }))
        .set("contract", json!({ "@id": user, "type": user_type }))
        .opt("chargingTariffs", charging_tariffs)
        .set("ocmf", ocmf.build())
        .set("chargingSessions", json!([charging_session]))
        .set("certainty", 1)
        .opt("chargingStations", place.stations)
        .opt("warnings", container.arr_at("warnings").cloned())
        .set("status", status(all_valid))
        .build())
}

/// Every value once, in the order of their first occurrence.
fn distinct<'a>(values: impl Iterator<Item = &'a Value>) -> Vec<Value> {
    let mut known = HashSet::new();
    values.filter(|value| known.insert(stringify(value))).cloned().collect()
}

/// One record for all sessions of a file. It only keeps statements that hold
/// for each session, so that the contract of one does not seem to describe
/// another one.
pub(super) fn combine(records: &[Value]) -> Value {
    let sessions: Vec<Value> = records.iter().flat_map(|record| record.items("chargingSessions")).cloned().collect();
    let times = |key: &'static str| sessions.iter().filter_map(move |session| session.str_at(key)).map(|text| (parse_date(text), text));
    let ids: Vec<&str> = sessions.iter().filter_map(|session| session.str_at("@id")).collect();
    let mut combined = records.first().cloned().unwrap_or_default();
    combined["@id"] = format!("OCMF-{}", to_hex(&sha256(ids.join("\n").as_bytes()))).into();
    combined["begin"] = times("begin").min_by_key(|(at, _)| at.unwrap_or(i64::MAX)).map_or("?", |(_, text)| text).into();
    combined["end"] = times("end").max_by_key(|(at, _)| at.unwrap_or(i64::MIN)).map_or("?", |(_, text)| text).into();
    combined["status"] = status(records.iter().all(|record| record.str_at("status") == Some("ValidSignature"))).into();
    if let Some(members) = combined.as_object_mut() {
        for list in ["chargingTariffs", "chargingStations", "warnings"] {
            let values = distinct(records.iter().flat_map(|record| record.items(list)));
            if values.is_empty() {
                members.shift_remove(list);
            } else {
                members.insert(list.into(), values.into());
            }
        }
        let contracts = distinct(records.iter().filter_map(|record| record.get("contract")));
        if contracts.len() > 1 {
            members.shift_remove("contract");
            members.insert("contracts".into(), contracts.into());
        }
        if let Some(fields) = members.get_mut("ocmf").and_then(Value::as_object_mut) {
            fields.retain(|name, value| records.iter().all(|record| record.get("ocmf").and_then(|ocmf| ocmf.get(name)) == Some(value)));
        }
        members.insert("chargingSessions".into(), sessions.into());
    }
    combined
}
