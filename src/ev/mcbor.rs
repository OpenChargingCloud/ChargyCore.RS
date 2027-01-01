/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Data of the vehicle as metrological CBOR, signed with COSE.
//!
//! Quantities are not text there, but numbers with a unit (CBOR tag 44252).
//! Which members are quantities follows from their name and their place.

use metrological_cbor::{
    decode_with_options, from_json_with_policy, parse_json_pointer, to_json, to_json_pointer, CborValue, DecodeLimits, JsonPathSegment,
    Measurement, ReadingPolicy, UnitRegistry, METROLOGICAL_TAG,
};
use vanaheimr_cose::{CoseKey, CoseSign1, Sign1Options, Verification, VerifyOptions};

use super::quantities::is_iso_duration;
use super::signatures::{COUNTERSIGNATURES, SIGNATURES};
use crate::error::{Error, Result};
use crate::json::{self, canonical, JsonExt, ObjectBuilder, Value};

const QUANTITIES: [&str; 50] = [
    "offset", "computedOffset", "initialOffset", "finalOffset", "observedDrift", "driftRate", "stationToMeterOffset",
    "offsetDelta", "uptimeDiscrepancy", "roundTripDelay", "computedRoundTripDelay", "measurementUncertainty",
    "estimatedUncertainty", "estimatedRelativeUncertainty", "tolerance", "peerTimestampResolution", "maxTimeDeviation",
    "observedDeviation", "stationObservedDeviation", "evObservedDeviation", "sampleInterval", "interval", "difference",
    "duration", "uptime", "evSystemUptime", "peerSystemUptime", "value", "reading", "energy", "stationEnergy", "evEnergy",
    "evAuxiliaryEnergy", "auxiliaryEnergy", "estimatedCableLoss", "estimatedObcLoss", "residual", "declaredResidual",
    "combinedUncertainty", "stationDelta", "evDelta", "expectedLoss", "uncertaintyBound", "estimatedContactAndCableResistance",
    "maxCurrentObserved", "voltage", "current", "power", "socPercent", "batteryTemperature",
];

/// Whatever is below these is text, even when it is called `value`.
const NO_QUANTITIES_BELOW: [&str; 14] = [
    "signatures", "stationCountersignatures", "publicKeys", "description", "manufacturer", "model", "software", "triggerEventRef",
    "errors", "warnings", "phenomena", "acknowledgement", "signatureContext", "signatureInfos",
];

/// These may also be ISO 8601 durations, which remain text.
const DURATIONS: [&str; 3] = ["uptime", "evSystemUptime", "peerSystemUptime"];

/// Whether the member at a JSON pointer is a quantity.
pub fn is_quantity(pointer: &str) -> bool {
    parse_json_pointer(pointer).is_ok_and(|path| is_quantity_at(&path))
}

fn is_quantity_at(path: &[String]) -> bool {
    let Some((name, ancestors)) = path.split_last() else { return false };
    let parent = ancestors.last().map(String::as_str);
    let is_list_element = name.bytes().all(|b| b.is_ascii_digit());
    if is_list_element || ancestors.iter().any(|ancestor| NO_QUANTITIES_BELOW.contains(&ancestor.as_str())) {
        return false;
    }
    match (parent, name.as_str()) {
        (Some("comparisonSummary"), _) => true,
        // Everywhere else it is a pair of times.
        (_, "interval") => parent == Some("recurrence"),
        (_, name) => QUANTITIES.contains(&name),
    }
}

fn is_duration(path: &[String], text: &str) -> bool {
    path.last().is_some_and(|name| DURATIONS.contains(&name.as_str())) && is_iso_duration(text)
}

/// What to do with JSON signatures. They cover a text, which may be written
/// differently after it was converted to numbers and back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JsonSignatures {
    /// Fails when they would no longer be valid.
    #[default]
    Preserve,
    /// Removes them, for example because the data gets signed with COSE.
    Remove,
    /// Keeps them, valid or not.
    Ignore,
}

/// Data of the vehicle as deterministic metrological CBOR. Fails when a
/// quantity is invalid, and names its JSON pointer.
pub fn encode(value: &Value, signatures: JsonSignatures) -> Result<Vec<u8>> {
    let mut value = value.clone();
    if signatures == JsonSignatures::Remove {
        remove_signatures(&mut value);
    }
    let mut issues = Vec::new();
    check_json(&value, &mut Vec::new(), &mut issues);
    fail_with(&issues)?;
    let is_reading = |text: &str, pointer: &str| {
        parse_json_pointer(pointer).is_ok_and(|path| is_quantity_at(&path) && !is_duration(&path, text))
    };
    let encoded = from_json_with_policy(
        &json::stringify(&value), ReadingPolicy::Predicate(&is_reading), &DecodeLimits::DEFAULT, &UnitRegistry::new())?;
    if signatures == JsonSignatures::Preserve && has_signatures(&value) && canonical(&value) != canonical(&decode(&encoded, false)?) {
        return Err(Error::new("Metrological CBOR would change the text covered by the JSON signatures. Sign it with COSE instead."));
    }
    Ok(encoded)
}

/// The JSON form of metrological CBOR. A `strict` one must be deterministic,
/// and its quantities must not be plain texts or numbers.
pub fn decode(data: &[u8], strict: bool) -> Result<Value> {
    let cbor = decode_with_options(data, &DecodeLimits::DEFAULT, strict)?;
    if strict {
        let mut issues = Vec::new();
        check_cbor(&cbor, &mut Vec::new(), &mut issues);
        fail_with(&issues)?;
    }
    json::parse(&to_json(&cbor)?)
}

fn fail_with(issues: &[String]) -> Result<()> {
    if issues.is_empty() { Ok(()) } else { Err(Error::new(issues.join("; "))) }
}

fn pointer(path: &[String]) -> String {
    to_json_pointer(&path.iter().cloned().map(JsonPathSegment::Key).collect::<Vec<_>>())
}

fn check_json(value: &Value, path: &mut Vec<String>, issues: &mut Vec<String>) {
    let mut check = |name: String, value: &Value, issues: &mut Vec<String>| {
        path.push(name);
        check_json(value, path, issues);
        path.pop();
    };
    match value {
        Value::Array(items) => items.iter().enumerate().for_each(|(index, item)| check(index.to_string(), item, issues)),
        Value::Object(members) => members.iter().for_each(|(name, member)| check(name.clone(), member, issues)),
        Value::Null => {}
        _ if !is_quantity_at(path) => {}
        Value::String(text) if is_duration(path, text) => {}
        Value::String(text) => if let Err(error) = Measurement::parse(text) {
            issues.push(format!("Invalid quantity at \"{}\": {error}", pointer(path)));
        },
        _ => issues.push(format!("The quantity at \"{}\" must be a text", pointer(path))),
    }
}

fn check_cbor(value: &CborValue, path: &mut Vec<String>, issues: &mut Vec<String>) {
    let mut check = |name: String, value: &CborValue, issues: &mut Vec<String>| {
        path.push(name);
        check_cbor(value, path, issues);
        path.pop();
    };
    match value {
        CborValue::Array(items) => items.iter().enumerate().for_each(|(index, item)| check(index.to_string(), item, issues)),
        CborValue::Map(members) => for (name, member) in members {
            if let CborValue::Text(name) = name {
                check(name.clone(), member, issues);
            }
        },
        CborValue::Null | CborValue::Undefined | CborValue::Tag(METROLOGICAL_TAG, _) => {}
        CborValue::Text(text) if is_duration(path, text) => {}
        _ if is_quantity_at(path) => issues.push(format!("The quantity at \"{}\" must have the CBOR tag 44252", pointer(path))),
        _ => {}
    }
}

fn has_signatures(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(has_signatures),
        Value::Object(members) =>
            [SIGNATURES, COUNTERSIGNATURES].iter().any(|list| value.items(list).len() > 0) || members.values().any(has_signatures),
        _ => false,
    }
}

fn remove_signatures(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(remove_signatures),
        Value::Object(members) => {
            members.shift_remove(SIGNATURES);
            members.shift_remove(COUNTERSIGNATURES);
            members.values_mut().for_each(remove_signatures);
        }
        _ => {}
    }
}

/// Encodes data of the vehicle and signs it as `COSE_Sign1`.
pub fn sign(value: &Value, key: &CoseKey, options: &Sign1Options<'_>, signatures: JsonSignatures) -> Result<Vec<u8>> {
    Ok(CoseSign1::sign(&encode(value, signatures)?, key, options)?.to_bytes()?)
}

/// Adds a countersignature (RFC 9338) of the station, which covers the
/// signature of the vehicle.
pub fn countersign(message: &[u8], key: &CoseKey, options: &Sign1Options<'_>, detached_payload: Option<&[u8]>) -> Result<Vec<u8>> {
    Ok(CoseSign1::parse_bytes(message)?.add_countersignature(key, options, detached_payload)?.to_bytes()?)
}

/// The result about one countersignature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Countersignature {
    pub algorithm: Option<&'static str>,
    /// Why it is not valid.
    pub failure: Option<String>,
}

/// The result about a signed message.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SignedData {
    /// Whether the signature of the vehicle is valid.
    pub primary_verified: bool,
    pub algorithm: Option<&'static str>,
    /// The signed data. Only present when it is valid and signed.
    pub payload: Option<Value>,
    pub failure: Option<String>,
    pub countersignatures: Vec<Countersignature>,
    /// Whether one of them is by the station. `None` when its key is unknown.
    pub countersigned: Option<bool>,
}

impl SignedData {
    pub fn is_verified(&self) -> bool {
        self.payload.is_some()
    }

    pub fn to_json(&self) -> Value {
        let countersignatures: Value = self.countersignatures.iter().enumerate().map(|(index, counter)| ObjectBuilder::new()
            .set("index", index)
            .opt("algorithm", counter.algorithm)
            .set("verified", counter.failure.is_none())
            .opt("reason", counter.failure.clone())
            .build()).collect();
        ObjectBuilder::new()
            .set("verified", self.is_verified())
            .set("primaryVerified", self.primary_verified)
            .opt("algorithm", self.algorithm)
            .opt("payload", self.payload.clone())
            .opt("failureReason", self.failure.clone())
            .set("countersignatureCount", self.countersignatures.len())
            .opt("countersignatureVerified", self.countersigned)
            .set("countersignatures", countersignatures)
            .build()
    }
}

fn failure(verification: Verification) -> Option<String> {
    match verification {
        Verification::Verified => None,
        Verification::NotVerified { reason } => Some(reason),
    }
}

/// Verifies data signed by the vehicle, and the countersignatures when the key
/// of the station is known. See [`decode`] for `strict`.
pub fn verify(message: &[u8], vehicle: &CoseKey, station: Option<&CoseKey>, options: &VerifyOptions<'_>, strict: bool) -> SignedData {
    let mut result = SignedData::default();
    if let Err(error) = verify_message(&mut result, message, vehicle, station, options, strict) {
        result.failure = Some(error.message().into());
    }
    result
}

fn verify_message(result: &mut SignedData, message: &[u8], vehicle: &CoseKey, station: Option<&CoseKey>,
                  options: &VerifyOptions<'_>, strict: bool) -> Result<()> {
    let message = CoseSign1::parse_bytes(message)?;
    result.algorithm = message.algorithm().map(|algorithm| algorithm.name());
    let primary_failure = failure(message.verify(vehicle, options));
    result.primary_verified = primary_failure.is_none();
    result.countersignatures = message.countersignatures()?.iter().map(|counter| Countersignature {
        algorithm: counter.algorithm().map(|algorithm| algorithm.name()),
        failure: match station {
            None => Some("No station public key provided".into()),
            Some(station) => failure(message.verify_countersignature(counter, station, options)),
        },
    }).collect();
    result.countersigned = station.filter(|_| !result.countersignatures.is_empty())
        .map(|_| result.countersignatures.iter().any(|counter| counter.failure.is_none()));
    if let Some(reason) = primary_failure {
        return Err(Error::new(reason));
    }
    let payload = message.payload.as_deref().or(options.detached_payload)
        .ok_or_else(|| Error::new("The payload of the message is detached and was not provided"))?;
    result.payload = Some(decode(payload, strict)?);
    Ok(())
}
