/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Verifies the signed OCMF documents of a session again, with a key from
//! outside of the record.

use std::collections::HashSet;

use super::policy::{Association, MeterKeyBinding};
use super::trust::MeterKeyTrustStatus;
use crate::bytes::from_hex;
use crate::error::{bail, Error, Result};
use crate::formats::{ocmf, reading_status};
use crate::i18n::I18n;
use crate::import::trim;
use crate::json::{canonical, json, JsonExt, Value};
use crate::model::{text_enum, Parsed, Record, VerificationResult};
use crate::time::parse_date;

text_enum! {
    BoundStatus {
        Verified = "verified",
        /// The record itself names another key.
        KeyConflict = "key-conflict",
        /// The readings are from another meter, EVSE or time than the binding.
        IdentityConflict = "identity-conflict",
        /// The record shows other values than its signed documents.
        RecordConflict = "record-conflict",
        InvalidSignature = "invalid-signature",
        Unsupported = "unsupported",
        EvidenceExpired = "evidence-expired",
    }
}

impl From<BoundStatus> for MeterKeyTrustStatus {
    fn from(status: BoundStatus) -> Self {
        match status {
            BoundStatus::Verified => Self::Verified,
            BoundStatus::KeyConflict => Self::KeyConflict,
            BoundStatus::IdentityConflict => Self::IdentityConflict,
            BoundStatus::RecordConflict => Self::RecordConflict,
            BoundStatus::InvalidSignature => Self::InvalidSignature,
            BoundStatus::Unsupported => Self::Unsupported,
            BoundStatus::EvidenceExpired => Self::EvidenceExpired,
        }
    }
}

text_enum! {
    /// Which part of the session the readings describe.
    ReadingPhase {
        StartOnly = "start-only",
        Complete = "complete",
        Partial = "partial",
    }
}

/// The outcome of a session with the key of a binding.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BoundResult {
    pub status: BoundStatus,
    pub detail: String,
    pub signatures_valid: bool,
    pub signature_count: usize,
    pub measurement_count: usize,
    pub reading_phase: ReadingPhase,
    /// Whether an operator attested the key for the times of the readings, and
    /// the signatures are valid with it.
    pub historically_attested: bool,
    /// The record as its signed documents alone describe it.
    pub record: Option<Record>,
}

/// The outcome of a session whose documents can have different keys.
#[derive(Debug, Clone)]
pub struct HistoricalResult {
    /// One per signed document.
    pub checks: Vec<BoundResult>,
}

impl HistoricalResult {
    pub fn is_verified(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|check| check.status == BoundStatus::Verified)
    }
    pub fn signatures_valid(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|check| check.signatures_valid)
    }
    pub fn signature_count(&self) -> usize {
        self.checks.iter().map(|check| check.signature_count).sum()
    }
    pub fn measurement_count(&self) -> usize {
        self.checks.iter().map(|check| check.measurement_count).sum()
    }
}

/// The SubjectPublicKeyInfo of the key, however it was written.
pub(super) fn binding_spki(binding: &MeterKeyBinding) -> Option<Vec<u8>> {
    let key = &binding.key;
    match binding.signature_method.as_deref() {
        None | Some("OCMF") => ocmf::profile_key(&key.value, &key.encodings, &key.algorithm).and_then(|key| from_hex(&key.spki).ok()),
        Some(_) => None,
    }
}

pub(crate) struct Material<'a> {
    pub documents: Vec<&'a str>,
    /// The keys the record names, with their encodings.
    keys: Vec<(&'a str, Vec<String>)>,
}

/// What was signed. The outcome of an earlier verification is not used.
pub(crate) fn material(measurements: &[Value]) -> Result<Material<'_>> {
    let (mut documents, mut keys, mut known) = (Vec::new(), Vec::new(), HashSet::new());
    for reading in measurements.iter().flat_map(|measurement| measurement.items("values")) {
        let document = reading.get("ocmfDocument").unwrap_or(&Value::Null);
        let raw = document.str_at("raw").ok_or_else(|| Error::new("Original OCMF documents are required for proven-key verification"))?;
        if known.insert(raw) {
            documents.push(raw);
        }
        let Some(key) = document.get("publicKey") else { continue };
        let (value, encoding) = match key {
            Value::String(value) => (Some(value.as_str()), document.str_at("publicKeyEncoding")),
            key => (key.str_at("value"), key.str_at("encoding")),
        };
        let value = value.ok_or_else(|| Error::new("An explicitly encoded container key is required"))?;
        let Some(encoding @ ("hex" | "base64")) = encoding else {
            bail!("An explicit hex/base64 SPKI or raw container key is required");
        };
        let is_ec = !key.is_string() || document.get("signature").and_then(|s| s.str_at("SA")).is_some_and(|sa| sa.starts_with("ECDSA"));
        let steps: &[&str] = if is_ec { &["SubjectPublicKeyInfo", "DER", encoding] } else { &[encoding] };
        keys.push((value, steps.iter().map(|step| step.to_string()).collect()));
    }
    if documents.is_empty() {
        bail!("Exactly one meter and original signed OCMF data are required");
    }
    Ok(Material { documents, keys })
}

/// All readings with what their series says about them.
fn readings(measurements: &[Value]) -> impl Iterator<Item = (String, &Value)> {
    measurements.iter().flat_map(|measurement| {
        let series: Value = ["energyMeterId", "unit", "scale", "obis", "currentType"].iter()
            .map(|key| measurement.get(key).cloned().unwrap_or(Value::Null)).collect();
        let series = canonical(&series);
        measurement.items("values").map(move |reading| (series.clone(), reading))
    })
}

/// Whether the record shows exactly what its documents say.
fn same_readings(shown: &[Value], signed: &[Value]) -> bool {
    let raw = |reading: &Value| reading.get("ocmfDocument").and_then(|document| document.get("raw")).cloned();
    let mut signed = readings(signed);
    readings(shown).all(|(series, reading)| signed.next().is_some_and(|(signed_series, signed)| {
        series == signed_series && raw(reading) == raw(signed) && ocmf::same_signed_reading(reading, signed)
    })) && signed.next().is_none()
}

/// Verifies all signed documents of an OCMF session with the key of the
/// binding only. `now` in Unix milliseconds.
pub fn verify_session_with_meter_key(i18n: &I18n, session: &Value, binding: &MeterKeyBinding, now: i64) -> BoundResult {
    let measurements = session.arr_at("measurements").map_or(&[][..], Vec::as_slice);
    verify_measurements(i18n, session.str_at("EVSEId"), measurements, binding, now)
}

pub(super) fn verify_measurements(i18n: &I18n, evse_id: Option<&str>, measurements: &[Value],
                                  binding: &MeterKeyBinding, now: i64) -> BoundResult {
    let mut result = BoundResult {
        status: BoundStatus::Unsupported, detail: String::new(), signatures_valid: false, signature_count: 0, measurement_count: 0,
        reading_phase: ReadingPhase::Partial, historically_attested: false, record: None,
    };
    let (status, detail) = check(i18n, evse_id, measurements, binding, now, &mut result);
    result.historically_attested = binding.evidence.association == Association::HistoricalAttestation && result.signatures_valid
        && matches!(status, BoundStatus::Verified | BoundStatus::KeyConflict);
    BoundResult { status, detail, ..result }
}

fn check(i18n: &I18n, evse_id: Option<&str>, measurements: &[Value], binding: &MeterKeyBinding, now: i64,
         result: &mut BoundResult) -> (BoundStatus, String) {
    use BoundStatus::*;
    let (evidence, bound_key) = (&binding.evidence, &binding.key);
    if evidence.verified_at > now || evidence.valid_until < now {
        return (EvidenceExpired, "The supplied observation is not current; reconstruct authorization and verify its proof again".into());
    }
    if evse_id != Some(binding.evse_id.as_str()) || binding.meter_serial_number.is_empty() {
        return (IdentityConflict, "The requested session EVSE differs from the authorized key binding".into());
    }
    if binding.signature_method.as_deref().is_some_and(|method| method != "OCMF") {
        return (Unsupported, "The binding does not authorize OCMF".into());
    }
    let material = match material(measurements) {
        Ok(material) => material,
        Err(e) => return (Unsupported, e.to_string()),
    };
    let meter = measurements.first().and_then(|first| first.get("energyMeterId"));
    if measurements.iter().any(|measurement| measurement.get("energyMeterId") != meter) {
        return (Unsupported, "Exactly one meter and original signed OCMF data are required".into());
    }
    if meter.and_then(Value::as_str) != Some(&binding.meter_serial_number) {
        return (IdentityConflict, "The session meter differs from the explicitly associated EVSE meter".into());
    }
    let Some(key) = ocmf::profile_key(&bound_key.value, &bound_key.encodings, &bound_key.algorithm) else {
        return (Unsupported, "Unsupported OCMF algorithm or invalid authorized key encoding".into());
    };
    let mut conflict = false;
    for (value, encodings) in &material.keys {
        match ocmf::profile_key(value, encodings, &bound_key.algorithm) {
            Some(supplied) => conflict |= supplied.spki != key.spki,
            None => return (Unsupported, "The supplied key cannot be decoded for the authorized algorithm".into()),
        }
    }

    let external = ocmf::ExternalKey { value: Some(&key.verification_hex), encoding: Some("hex") };
    let Parsed::Record(record) = ocmf::parse_all(i18n, &material.documents, &[external], &Value::Null) else {
        return (Unsupported, "The original OCMF documents could not be parsed with the authorized key".into());
    };
    let Some([session]) = record.json.arr_at("chargingSessions").map(Vec::as_slice) else {
        return (IdentityConflict, "The original readings do not describe exactly one charging session".into());
    };
    let signed = session.arr_at("measurements").map_or(&[][..], Vec::as_slice);
    let (mut documents, mut transactions, mut valid) = (HashSet::new(), HashSet::new(), true);
    let mut count = 0;
    for reading in signed.iter().flat_map(|measurement| measurement.items("values")) {
        let document = reading.get("ocmfDocument").unwrap_or(&Value::Null);
        let Some(raw) = document.str_at("raw") else { return (Unsupported, "Missing original parsed OCMF document".into()) };
        let payload = |key| document["payload"].str_at(key);
        if payload("MS") != Some(&binding.meter_serial_number) || payload("CT").is_none_or(|kind| kind.to_uppercase() != "EVSEID")
            || payload("CI").map(trim) != Some(&binding.evse_id)
        {
            return (IdentityConflict, "The signed OCMF meter/EVSE identification does not match the proven association".into());
        }
        if document["signature"].str_at("SA").unwrap_or("ECDSA-secp256r1-SHA256") != key.signature_algorithm {
            return (Unsupported, "The signature algorithm does not match the authorized key".into());
        }
        let time = reading.str_at("timestamp").and_then(parse_date);
        if evidence.association == Association::HistoricalAttestation
            && time.is_none_or(|time| !evidence.measurement_times.contains(&time)) {
            return (IdentityConflict, "The original reading timestamp is outside the explicitly proven historical coverage".into());
        }
        documents.insert(raw);
        valid &= reading_status(reading) == Some(VerificationResult::ValidSignature);
        transactions.extend(reading.str_at("transaction"));
        count += 1;
    }
    let has = |code| transactions.contains(code);
    result.reading_phase = if has("B") && has("E") {
        ReadingPhase::Complete
    } else if count == 1 && has("B") {
        ReadingPhase::StartOnly
    } else {
        ReadingPhase::Partial
    };
    if count == 0 || documents.len() != material.documents.len() {
        return (Unsupported, "Not every original document yielded readings".into());
    }
    if !same_readings(measurements, signed) {
        return (RecordConflict, "Displayed measurement fields differ from the original signed documents".into());
    }
    result.signatures_valid = valid;
    result.signature_count = documents.len();
    result.measurement_count = count;
    result.record = Some(record);
    if conflict {
        (KeyConflict, "The container key conflicts with the authorized EVSE key; no silent replacement".into())
    } else if valid {
        (Verified, "Original reading signatures verified with the explicitly associated key; \
            see the separate historical association result".into())
    } else {
        (InvalidSignature, "An original reading signature does not match the authorized key".into())
    }
}

/// Verifies every signed document with the one key that is attested for the
/// times of its readings, so a meter may have got another key in between.
/// Fails when a reading has no such key or several.
pub fn verify_historical_session(i18n: &I18n, session: &Value, bindings: &[MeterKeyBinding], now: i64) -> Result<HistoricalResult> {
    let measurements = session.arr_at("measurements").map_or(&[][..], Vec::as_slice);
    let mut checks = Vec::new();
    for raw in material(measurements)?.documents {
        let part: Vec<Value> = measurements.iter().filter_map(|measurement| {
            let values: Vec<&Value> = measurement.items("values")
                .filter(|reading| reading["ocmfDocument"].str_at("raw") == Some(raw)).collect();
            (!values.is_empty()).then(|| {
                let mut measurement = measurement.clone();
                measurement["values"] = json!(values);
                measurement
            })
        }).collect();
        let times: Vec<i64> = part.iter().flat_map(|measurement| measurement.items("values"))
            .map(|reading| reading.str_at("timestamp").and_then(parse_date).unwrap_or(-1)).collect();
        let selected = times.iter().map(|time| {
            let mut candidates = bindings.iter().filter(|b| b.evidence.association == Association::HistoricalAttestation
                && b.evidence.measurement_times.contains(time));
            candidates.next().filter(|_| candidates.next().is_none())
                .ok_or_else(|| Error::new("Each original reading needs exactly one explicitly authorized historical binding"))
        }).collect::<Result<Vec<_>>>()?;
        let Some((first, others)) = selected.split_first() else { bail!("Missing historical binding") };
        let mut binding = (*first).clone();
        for other in others {
            if other.key.canonical_id != first.key.canonical_id || binding_spki(other) != binding_spki(first)
                || other.evse_id != first.evse_id || other.meter_serial_number != first.meter_serial_number
            {
                bail!("One original signed document cannot silently switch meter keys between readings");
            }
            binding.evidence.verified_at = binding.evidence.verified_at.max(other.evidence.verified_at);
            binding.evidence.valid_until = binding.evidence.valid_until.min(other.evidence.valid_until);
        }
        binding.evidence.measurement_times = times;
        checks.push(verify_measurements(i18n, session.str_at("EVSEId"), &part, &binding, now));
    }
    Ok(HistoricalResult { checks })
}
