/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Meters that answer in the Smart Message Language, EDL40 and ISA-EDL40. They
//! sign 320 bytes that are assembled from the fields of their answer.

mod sml;

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use self::sml::{Entry, GetListResponse, Sml};
use super::signed_readings::{is_missing_or, is_signed_meter, states_phenomena};
use super::{contexts, ecdsa_profile, parsed, reading_status, verify_readings, Checked, Details, ReadingContext, Verifier};
use crate::bytes::{from_hex, sha256, to_hex, to_int32};
use crate::crypto::{Curve, PublicKey, Signature};
use crate::decimal::{same_decimal, Decimal};
use crate::display::groups;
use crate::error::{bail, Error, Result};
use crate::i18n::I18n;
use crate::json::{json, number, number_to_string, text_of, JsonExt, ObjectBuilder, Value};
use crate::model::{
    CryptoResult, Parsed, SessionCryptoResult, SessionOrigin, SessionVerificationResult, SignatureMaterial, VerificationResult,
};
use crate::obis::measurement_name;
use crate::time::to_iso_string;

pub(crate) const OBIS: &str = "1-0:1.8.0*255";
const SIGNATURE_FORMAT: &str = "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/EDL40+json";
const WATT_HOURS: f64 = 30.0;
const SCALE: f64 = -3.0;

mod names {
    pub const CONTRACT: [u8; 6] = [0x81, 0x82, 0x81, 0x54, 0x01, 0xff];
    pub const SIGNED_VALUE: [u8; 6] = [0x01, 0x00, 0x01, 0x11, 0x00, 0xff];
    pub const ACTUAL_VALUE: [u8; 6] = [0x01, 0x00, 0x01, 0x08, 0x00, 0xff];
    pub const START_VALUE: [u8; 6] = [0x01, 0x00, 0x01, 0x08, 0x00, 0x80];
    pub const PAGINATION: [u8; 6] = [0x81, 0x80, 0x81, 0x71, 0x01, 0xff];
    pub const ISA_PAGINATION: [u8; 6] = [0x81, 0x80, 0xc7, 0xf0, 0x40, 0xff];
    pub const SECONDS_INDEX: [u8; 6] = [0x81, 0x00, 0x60, 0x08, 0x00, 0x01];
    pub const SIGNATURE_VERSION: [u8; 6] = [0x00, 0xaf, 0x73, 0x76, 0x72, 0xff];
    pub const ESTH: [u8; 6] = [0x81, 0x80, 0x81, 0x61, 0x01, 0xff];
    pub const UPDATE: [u8; 6] = [0x81, 0x80, 0x81, 0x62, 0x01, 0xff];
    pub const STOP: [u8; 6] = [0x81, 0x80, 0x81, 0x62, 0x02, 0xff];
}

#[derive(Clone, Copy, PartialEq)]
enum Variant {
    Edl,
    Isa,
}

impl Variant {
    fn as_str(self) -> &'static str {
        match self {
            Self::Edl => "EDL_40_P",
            Self::Isa => "ISA_EDL_40_P",
        }
    }
}

/// A reading as the meter signed it.
struct SignedReading {
    /// Unix time.
    time: f64,
    value: BigInt,
    scaler: f64,
    status: String,
}

impl SignedReading {
    fn new(entry: &Entry, time: f64, status: String) -> Self {
        Self { time, value: integer(&entry.value), scaler: entry.scaler, status }
    }

    fn timestamp(&self) -> Result<String> {
        let milliseconds = self.time * 1_000.0;
        if milliseconds.abs() > 8.64e15 {
            bail!("Invalid time value");
        }
        Ok(to_iso_string(milliseconds as i64))
    }

    fn kilowatt_hours(&self) -> Result<Decimal> {
        let factor = Decimal::parse(&format!("1e{}", self.scaler as i64))?;
        Decimal::new(self.value.clone(), 0).times(&factor).divided_by(&Decimal::from(1_000i64))
    }
}

struct DataSet {
    variant: Variant,
    signed: [u8; 320],
    signature: Vec<u8>,
    server_id: Vec<u8>,
    list_name: Option<Vec<u8>>,
    contract_id: Vec<u8>,
    pagination: f64,
    /// One reading, or the first and the current one of ISA-EDL40.
    readings: Vec<SignedReading>,
}

impl DataSet {
    fn decode(text: &str) -> Result<Self> {
        let answer = sml::decode(text)?;
        isa(&answer).or_else(|_| edl(&answer))
    }
}

/// The signed bytes. Fields that are too short are filled with zeros.
struct Layout([u8; 320]);

impl Layout {
    fn set(&mut self, offset: usize, length: usize, bytes: &[u8]) {
        for (target, byte) in self.0[offset..offset + length].iter_mut().zip(bytes) {
            *target = *byte;
        }
    }

    fn set_u32(&mut self, offset: usize, value: f64) {
        self.set(offset, 4, &to_int32(value).to_le_bytes());
    }

    /// The local time of the meter. Returns the unix time.
    fn set_time(&mut self, offset: usize, entry: &Entry) -> Result<f64> {
        let Some(time) = &entry.time else { bail!("EDL40/ISA: missing valTime") };
        self.set_u32(offset, time.timestamp + time.offset_minutes * 60.0);
        Ok(time.timestamp)
    }

    /// Its name, unit, scaler and value.
    fn set_value(&mut self, offset: usize, name: [u8; 6], entry: &Entry) {
        self.set(offset, 6, &name);
        self.0[offset + 6] = entry.unit as u8;
        self.0[offset + 7] = to_int32(entry.scaler) as u8;
        self.set(offset + 8, 8, &low_bits(&integer(&entry.value)).to_le_bytes());
    }
}

fn low_bits(value: &BigInt) -> u64 {
    (value & BigInt::from(u64::MAX)).to_u64().unwrap_or_default()
}

fn integer(value: &Sml) -> BigInt {
    match value {
        Sml::Integer(value) => value.clone(),
        Sml::Octets(bytes) => BigInt::from_signed_bytes_be(bytes),
        _ => BigInt::default(),
    }
}

/// At most 128 bytes, without the zeros at the end.
fn contract_id(entry: Option<&Entry>) -> Vec<u8> {
    let id = entry.and_then(|e| e.value.octets()).unwrap_or_default();
    let id = &id[..id.len().min(128)];
    id[..id.iter().rposition(|b| *b != 0).map_or(0, |last| last + 1)].to_vec()
}

/// The two bytes at the end belong to the log book of the meter.
fn split_signature(signature: &[u8]) -> (&[u8], &[u8]) {
    signature.split_at(signature.len().saturating_sub(2))
}

fn edl(answer: &GetListResponse) -> Result<DataSet> {
    let (name, entry) = [names::SIGNED_VALUE, names::ACTUAL_VALUE].into_iter().find_map(|name| Some((name, answer.entry(name)?)))
        .ok_or_else(|| Error::new("EDL40: missing signed value entry"))?;
    if entry.unit != WATT_HOURS {
        bail!("EDL40: unit must be 30 (Wh)");
    }
    let contract = answer.entry(names::CONTRACT);
    let number = |name| answer.entry(name).and_then(|e| e.value.last_integer()?.to_f64()).unwrap_or(0.0);
    let (pagination, contract_id) = (number(names::PAGINATION), contract_id(contract));
    let status = entry.status.as_ref().map_or(0, |status| {
        let status = low_bits(status) as u32;
        if answer.signature.len() == 66 { emoc_status(status) } else { status as u8 }
    });
    let (signature, log_book) = split_signature(&answer.signature);

    let mut out = Layout([0; 320]);
    out.set(0, 10, &answer.server_id);
    let time = out.set_time(10, entry)?;
    out.0[14] = status;
    out.set_u32(15, number(names::SECONDS_INDEX));
    out.set_u32(19, pagination);
    out.set_value(23, name, entry);
    out.set(39, 2, log_book);
    out.set(41, 128, &contract_id);
    if let Some(contract) = contract {
        out.set_time(169, contract)?;
    }
    let has_log_book = number(names::SIGNATURE_VERSION) == 4.0 || answer.signature.len() == 50;
    Ok(DataSet {
        variant: Variant::Edl,
        signed: out.0,
        signature: if has_log_book { signature } else { &answer.signature }.to_vec(),
        server_id: answer.server_id.clone(),
        list_name: None,
        contract_id,
        pagination,
        readings: vec![SignedReading::new(entry, time, format!("{status:02x}"))],
    })
}

/// The status byte that electric mobility meters sign is made of some bits of
/// the status they send.
fn emoc_status(status: u32) -> u8 {
    [(0, 17), (3, 31), (4, 16), (5, 11), (6, 9), (7, 8)].into_iter()
        .fold(0, |byte, (to, from)| byte | ((status >> from & 1) as u8) << to)
}

fn isa(answer: &GetListResponse) -> Result<DataSet> {
    let entry = |name| answer.entry(name).ok_or_else(|| Error::new(format!("ISA: missing entry (OBIS {})", to_hex(&name))));
    let contract_id = contract_id(Some(entry(names::CONTRACT)?));
    let (start, actual, esth) = (entry(names::START_VALUE)?, entry(names::ACTUAL_VALUE)?, entry(names::ESTH)?);
    let pagination = entry(names::ISA_PAGINATION)?.value.number().ok_or_else(|| Error::new("ISA: pagination is not an unsigned integer"))?;
    if start.unit != WATT_HOURS || actual.unit != WATT_HOURS {
        bail!("ISA: unit must be 30 (Wh)");
    }
    let status = |entry: &Entry| entry.status.as_ref().map_or(0, low_bits);
    let (signature, log_book) = split_signature(&answer.signature);

    let mut out = Layout([0; 320]);
    out.set(0, 10, &answer.server_id);
    let actual_time = out.set_time(10, actual)?;
    out.0[14] = status(actual) as u8;
    out.set_value(15, names::ACTUAL_VALUE, actual);
    out.set(31, 2, log_book);
    out.set(33, 66, &actual.signature);
    out.set(99, 128, &contract_id);
    let start_time = out.set_time(227, start)?;
    out.set(231, 20, esth.value.octets().unwrap_or_default());
    out.0[251] = status(start) as u8;
    out.set_value(252, names::START_VALUE, start);
    out.set(268, 6, answer.list_name.as_deref().unwrap_or_default());
    out.set_u32(274, pagination);
    Ok(DataSet {
        variant: Variant::Isa,
        signed: out.0,
        signature: signature.to_vec(),
        server_id: answer.server_id.clone(),
        list_name: answer.list_name.clone(),
        contract_id,
        pagination,
        readings: vec![
            SignedReading::new(start, start_time, format!("{:016x}", status(start))),
            SignedReading::new(actual, actual_time, format!("{:016x}", status(actual))),
        ],
    })
}

fn without_spaces(hex: &str) -> String {
    hex.split_whitespace().collect()
}

struct Verification {
    status: VerificationResult,
    curve: Curve,
    hash: String,
    signature: Value,
}

/// Verifies the signature with the coordinates of a public key.
fn verify_data_set(data: &DataSet, public_key: &str) -> Verification {
    let key = without_spaces(public_key);
    let is_isa = data.variant == Variant::Isa;
    let curve = if is_isa || key.len() == 128 { Curve::Secp256r1 } else { Curve::Secp192r1 };
    let (key_length, hash_length) = if curve == Curve::Secp256r1 { (128, 32) } else { (96, 24) };
    let mut hash = sha256(&data.signed);
    hash.truncate(hash_length);

    let hex = to_hex(&data.signature);
    let (r, s) = hex.split_at(data.signature.len());
    let status = if key.len() != key_length || (is_isa && data.signature.len() != 64) {
        VerificationResult::InvalidPublicKey
    } else {
        let valid = PublicKey::from_hex(curve, &format!("04{key}"))
            .and_then(|key| Ok(key.is_valid() && key.verify(&hash, &Signature::from_components(r, s)?)));
        // The lengths of key and signature belong together.
        if hex.len() == key_length && valid.unwrap_or(false) {
            VerificationResult::ValidSignature
        } else {
            VerificationResult::InvalidSignature
        }
    };
    let signature = json!({ "algorithm": "ECC", "format": "RS", "value": hex, "r": r, "s": s });
    Verification { status, curve, hash: to_hex(&hash), signature }
}

/// `container` holds what a surrounding format knows.
pub(crate) fn parse(i18n: &I18n, data_sets: &[String], public_key: Option<&str>, container: &Value) -> Parsed {
    let read = || -> Result<Value> {
        let decoded = data_sets.iter().map(|text| DataSet::decode(text)).collect::<Result<Vec<_>>>()?;
        if decoded.windows(2).any(|pair| pair[0].variant != pair[1].variant) {
            bail!("Invalid mixture of different signed data formats within the given XML container!");
        }
        record(data_sets, &decoded, public_key.unwrap_or_default(), container)
    };
    match read() {
        Ok(json) => parsed(i18n, json),
        Err(e) => Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, e.message())),
    }
}

fn record(texts: &[String], data_sets: &[DataSet], public_key: &str, container: &Value) -> Result<Value> {
    let (Some(first), Some(last)) = (data_sets.first(), data_sets.last()) else { bail!("The given EDL40 data could not be parsed!") };
    let key = without_spaces(public_key);
    let curve = verify_data_set(first, public_key).curve.as_str();
    let mut readings = Vec::new();
    for (text, data) in texts.iter().zip(data_sets) {
        let document = document(text, data, &key);
        for reading in &data.readings {
            readings.push(json!({
                "timestamp": reading.timestamp()?,
                "value": Value::from(reading.kilowatt_hours()?),
                "statusMeter": reading.status,
                "paginationId": number(data.pagination),
                "signatures": [document["signature"]],
                "edl40Document": document,
                "result": { "status": document["validationStatus"] },
            }));
        }
    }
    readings.sort_by(|a, b| a.str_at("timestamp").cmp(&b.str_at("timestamp")));
    let (begin, end) = (readings.first().map(|r| r["timestamp"].clone()), readings.last().map(|r| r["timestamp"].clone()));

    let variant = first.variant.as_str();
    let meter_id = to_hex(&first.server_id);
    let session_id = format!("{meter_id}-{}-{}", number_to_string(first.pagination), number_to_string(last.pagination));
    let mut station = container.items("chargingStations").next().cloned()
        .unwrap_or_else(|| json!({ "@id": "DE*GEF*STATION*EDL40*1", "description": { "en": "EDL40 charging station" } }));
    let evse_id = station.items("EVSEs").next().and_then(|evse| evse.str_at("@id")).unwrap_or("DE*GEF*EVSE*EDL40*1").to_string();
    if station.items("EVSEs").len() == 0 {
        station["EVSEs"] = json!([{ "@id": evse_id }]);
    }
    station["EVSEs"][0]["energyMeters"] = json!([{
        "@id": meter_id,
        "manufacturer": { "name": if first.variant == Variant::Isa { "ISA" } else { "EDL40" } },
        "signatureFormat": SIGNATURE_FORMAT,
        "publicKeys": [{ "value": key, "algorithm": curve, "format": "XY", "encoding": "hex" }],
    }]);

    let session = ObjectBuilder::new()
        .set("@id", session_id.clone())
        .set("@context", contexts::EDL40)
        .opt("begin", begin.clone())
        .opt("end", end.clone())
        .set("internalSessionId", session_id.clone())
        .set("EVSEId", evse_id)
        .set("meterId", meter_id.clone())
        .opt("authorizationStart", (!first.contract_id.is_empty()).then(|| json!({ "@id": to_hex(&first.contract_id) })))
        .set("measurements", json!([{
            "energyMeterId": meter_id,
            "@context": SIGNATURE_FORMAT,
            "name": measurement_name(OBIS),
            "obis": OBIS,
            "unit": "kWh",
            "unitEncoded": 30,
            "scale": -3,
            "alreadyScaled": true,
            "serverId": meter_id,
            "publicKey": key,
            "variant": variant,
            "curve": curve,
            "signatureInfos": {
                "hash": "SHA256",
                "hashTruncation": if curve == "secp192r1" { 24 } else { 32 },
                "algorithm": "ECC",
                "curve": curve,
                "format": "RS",
                "encoding": "hex",
            },
            "values": readings,
        }]));
    Ok(ObjectBuilder::new()
        .set("@id", session_id)
        .set("@context", contexts::RECORD)
        .opt("begin", begin)
        .opt("end", end)
        .set("description", json!({ "de": "EDL40/ISA-EDL40 Ladevorgang", "en": "EDL40/ISA-EDL40 charging session" }))
        .set("chargingStations", json!([station]))
        .set("chargingSessions", json!([session.build()]))
        .set("publicKeys", json!([{
            "@context": "https://open.charging.cloud/contexts/publicKey+json",
            "subject": meter_id,
            "algorithm": curve,
            "encoding": "hex",
            "format": "XY",
            "value": key,
            "certainty": 1,
        }]))
        .opt("warnings", container.get("warnings").cloned())
        .set("edl40", json!({
            "variant": variant, "serverId": meter_id,
            "paginationStart": number(first.pagination), "paginationEnd": number(last.pagination),
        }))
        .set("certainty", 1)
        .set("status", SessionVerificationResult::Unvalidated)
        .build())
}

/// The original data of a reading and how it was verified.
fn document(text: &str, data: &DataSet, key: &str) -> Value {
    let mut document = json!({
        "@context": "EDL40",
        "raw": text,
        "variant": null,
        "curve": null,
        "encoding": "guessed",
        "serverId": null,
        "contractId": null,
        "publicKey": key,
        "publicKeyFormat": "XY",
        "signedData": null,
        "hashAlgorithm": "SHA256",
    });
    update(&mut document, data, &verify_data_set(data, key));
    document
}

/// Replaces everything the document states about its content and verification.
fn update(document: &mut Value, data: &DataSet, verification: &Verification) {
    document["variant"] = data.variant.as_str().into();
    document["curve"] = verification.curve.as_str().into();
    document["serverId"] = to_hex(&data.server_id).into();
    document["contractId"] = to_hex(&data.contract_id).into();
    document["signedData"] = to_hex(&data.signed).into();
    document["hashValue"] = verification.hash.clone().into();
    document["signatureHex"] = verification.signature["value"].clone();
    document["signature"] = verification.signature.clone();
    document["pagination"] = number(data.pagination);
    document["validationStatus"] = verification.status.as_str().into();
    if data.variant == Variant::Isa {
        document["listNameContext"] = match &data.list_name {
            Some(name) if *name == names::UPDATE => "UPDATE",
            Some(name) if *name == names::STOP => "STOP",
            _ => "START",
        }.into();
    } else if let Some(members) = document.as_object_mut() {
        members.shift_remove("listNameContext");
    }
}

pub(crate) fn verify(verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin) -> SessionCryptoResult {
    let mut documents = Vec::new();
    verify_readings(session, origin, |context| {
        let mut document = context.reading.get("edl40Document").filter(|d| d.is_object()).cloned().unwrap_or_else(|| json!({}));
        let checked = verify_reading(verifier, context, &mut document);
        if context.reading.has("edl40Document") {
            documents.push((context.measurement_index, context.index, document));
        }
        checked
    });
    for (measurement, index, document) in documents {
        session["measurements"][measurement]["values"][index]["edl40Document"] = document;
    }
    let mut status = None;
    for measurement in session.get_mut("measurements").and_then(Value::as_array_mut).into_iter().flatten().filter(|m| m.is_object()) {
        let mut readings = measurement.items("values").map(reading_status);
        let count = readings.len();
        let valid = count > 0 && readings.all(|status| status == Some(VerificationResult::ValidSignature));
        if count > 0 {
            let result = if valid { SessionVerificationResult::ValidSignature } else { SessionVerificationResult::InvalidSignature };
            status = super::combine(status, result);
        }
        let result = if valid { VerificationResult::ValidSignature } else { VerificationResult::InvalidSignature };
        measurement["verificationResult"] = CryptoResult::new(result).to_json();
    }
    SessionCryptoResult::new(status.unwrap_or(SessionVerificationResult::InvalidSessionFormat)).with_certainty(0.9)
}

/// Verifies the original data and whether they contain the reading. Whatever
/// the record claims about its document is replaced.
fn verify_reading(verifier: &Verifier<'_>, context: ReadingContext<'_>, document: &mut Value) -> Checked {
    let ReadingContext { measurement, reading, .. } = context;
    let mut material = None;
    let mut same_reading = false;
    let status = match (document.str_at("raw").filter(|raw| !raw.is_empty()), document.str_at("publicKey").map(without_spaces)) {
        (Some(raw), Some(key)) => match DataSet::decode(raw) {
            Err(_) => {
                document["validationStatus"] = VerificationResult::InvalidSignature.as_str().into();
                VerificationResult::InvalidSignature
            }
            Ok(data) => {
                let verification = verify_data_set(&data, &key);
                update(document, &data, &verification);
                if verification.status == VerificationResult::ValidSignature {
                    same_reading = is_signed(context, &data, &key);
                    material = Some(SignatureMaterial::new(data.variant.as_str(), ecdsa_profile(verification.curve.as_str()),
                                                           &from_hex(&format!("04{key}")).unwrap_or_default(), &data.signed));
                }
                verification.status
            }
        },
        _ => {
            document["validationStatus"] = VerificationResult::Unvalidated.as_str().into();
            VerificationResult::Unvalidated
        }
    };
    let mut result = CryptoResult::new(status);
    for key in ["hashValue", "signedData", "publicKey", "publicKeyFormat", "signature", "serverId", "variant", "curve"] {
        if let Some(value) = document.get(key) {
            result = result.with(key, value.clone());
        }
    }
    let text = |value: Option<&Value>| text_of(value).unwrap_or_default();
    if let Some(pagination) = text_of(document.get("pagination")) {
        result = result.with("pagination", pagination);
    }
    if let Some(obis) = measurement.get("obis") {
        result = result.with("obis", obis.clone());
    }
    let result = result
        .with("unitEncoded", text(measurement.get("unitEncoded")))
        .with("scaler", text(measurement.get("scale")))
        .with("value", text(reading.get("value")));
    Checked { material, ..result.into() }.signed_by(document.str_at("serverId"), None)
        .compared(verifier.i18n, has_signed_unit(measurement), same_reading)
}

/// Whether the unit and scale shown are the signed ones. The value is in kWh,
/// `unitEncoded` and `scale` describe the signed one.
fn has_signed_unit(measurement: &Value) -> bool {
    measurement.str_at("unit") == Some("kWh")
        && measurement.bool_at("alreadyScaled") == Some(true)
        && is_missing_or(measurement.get("unitEncoded"), WATT_HOURS)
        && is_missing_or(measurement.get("scale"), SCALE)
        && !states_phenomena(measurement)
}

/// Whether the other fields of the reading and its description are those the meter signed.
fn is_signed(context: ReadingContext<'_>, data: &DataSet, key: &str) -> bool {
    let ReadingContext { measurement, reading, .. } = context;
    let meter = to_hex(&data.server_id);
    measurement.str_at("obis") == Some(OBIS)
        && is_signed_meter(context.session, measurement, &meter)
        && measurement.get("serverId").is_none_or(|shown| shown == meter.as_str())
        && measurement.get("publicKey").is_none_or(|shown| shown.as_str().is_some_and(|shown| without_spaces(shown) == key))
        && data.readings.iter().any(|signed| {
            signed.timestamp().is_ok_and(|timestamp| reading.str_at("timestamp") == Some(&timestamp))
                && reading.str_at("statusMeter") == Some(&signed.status)
                && reading.num_at("paginationId") == Some(data.pagination)
                && signed.kilowatt_hours().is_ok_and(|value| same_decimal(reading.get("value"), Some(&value.into())))
        })
}

pub(crate) fn details(d: &Details<'_>, context: ReadingContext<'_>) -> Result<Value> {
    let result = &context.reading["result"];
    let text = |value: &Value, key: &str| value.str_at(key).map(groups).unwrap_or_default();
    let signature = result.get("signature").filter(|signature| !signature.is_null());
    let valid = reading_status(context.reading) == Some(VerificationResult::ValidSignature);
    Ok(json!({
        "intro": d.intro("EDL40/ISA-EDL40", result.str_at("curve").unwrap_or_default()),
        "plainText": { "kind": "text", "text": text(result, "signedData") },
        "hashedPlainText": { "value": text(result, "hashValue") },
        "publicKey": { "kind": "plain", "value": text(result, "publicKey") },
        "expectedSignature": match signature {
            Some(signature) => json!({ "kind": "rs", "r": text(signature, "r"), "s": text(signature, "s") }),
            None => json!({ "kind": "plain", "value": "" }),
        },
        "signatureCheck": d.badge(valid, &d.i18n.localized(if valid { "Valid signature" } else { "Invalid signature" })),
    }))
}

/// The decoded fields of a single data set. The confirmations of vehicles
/// refer to them. Values are decimal texts in Wh before they are scaled.
pub(crate) fn parse_data_set(data: &str) -> Result<Value> {
    let data = DataSet::decode(data)?;
    let mut json = json!({
        "variant": data.variant.as_str(),
        "signedData": to_hex(&data.signed),
        "serverId": to_hex(&data.server_id),
        "contractId": to_hex(&data.contract_id),
        "pagination": number(data.pagination),
    });
    let fields: &[[&str; 4]] = match data.variant {
        Variant::Edl => &[["meterDate", "meterValue", "scaler", "status"]],
        Variant::Isa => &[["startEcDate", "startEcValue", "startEcScaler", "startEcStatus"],
                          ["actualEcDate", "actualEcValue", "actualEcScaler", "actualEcStatus"]],
    };
    for ([date, value, scaler, status], reading) in fields.iter().zip(&data.readings) {
        json[date] = reading.timestamp().ok().into();
        json[value] = reading.value.to_string().into();
        json[scaler] = number(reading.scaler);
        json[status] = reading.status.clone().into();
    }
    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::super::testing::{failure, record, session, session_status, statuses};
    use super::*;
    use VerificationResult::{InvalidMeasurement, InvalidSignature, Unvalidated, ValidSignature};

    const EDL: &str = include_str!("../../tests/fixtures/edl40/edl-40-01.xml");
    const ISA: &str = include_str!("../../tests/fixtures/edl40/isa-edl-40p-ok.xml");
    const TWO: &str = include_str!("../../tests/fixtures/edl40/edl40plus-sml-within-safe-xml-container-01.xml");

    fn data(container: &str) -> &str {
        container.split("<signedData").nth(1).and_then(|text| text.split_once('>')).unwrap().1.split('<').next().unwrap()
    }

    /// The data as a container that names its format.
    fn container(data: &str) -> String {
        let key = EDL.split("<publicKey>").nth(1).unwrap().split('<').next().unwrap();
        format!("<values><value><signedData format='EDL_40_P'>{data}</signedData><publicKey>{key}</publicKey></value></values>")
    }

    #[test]
    fn edl40() {
        let decoded = parse_data_set(data(EDL)).unwrap();
        assert_eq!((&decoded["variant"], &decoded["pagination"], &decoded["meterValue"]), (&json!("EDL_40_P"), &json!(33), &json!("3275")));
        assert_eq!(decoded["serverId"], "09014553591103956940");
        let record = record(&container(data(EDL)));
        assert_eq!(statuses(&record), [ValidSignature]);
        assert_eq!(session(&record)["measurements"][0]["values"][0]["value"], "0.3275");
    }

    #[test]
    fn isa_edl40_signs_two_readings() {
        let decoded = parse_data_set(data(ISA)).unwrap();
        assert_eq!((&decoded["startEcValue"], &decoded["actualEcValue"]), (&json!("256959316"), &json!("257182610")));
        let record = record(ISA);
        assert_eq!(statuses(&record), [ValidSignature, ValidSignature]);
        let values = &session(&record)["measurements"][0]["values"];
        assert_eq!((&values[0]["value"], &values[1]["value"]), (&json!("25695.9316"), &json!("25718.261")));
        assert_eq!(values[0]["edl40Document"]["listNameContext"], "STOP");
        assert_eq!(record.origins[0].reading_signatures.len(), 2);
    }

    #[test]
    fn two_answers_in_one_container() {
        let record = record(TWO);
        assert_eq!(session_status(&record), "ValidSignature");
        assert_eq!(statuses(&record), [ValidSignature, ValidSignature]);
    }

    #[test]
    fn tampered_data() {
        // The value, the pagination and the signature.
        for (from, to) in [("0c cb", "0c cc"), ("00 00 00 21", "00 00 00 22"), ("3d 22 c9", "3d 22 c8")] {
            assert!(data(EDL).contains(from));
            assert_eq!(statuses(&record(&container(&data(EDL).replacen(from, to, 1)))), [InvalidSignature], "{from}");
        }
        assert_eq!(failure(&container("1b1b1b1b01010101 7605")).1, "No verifiable SML data found");
        assert_eq!(failure(&container(&data(EDL).replace("62 1e 52", "62 1d 52"))).1, "EDL40: unit must be 30 (Wh)");
    }

    #[test]
    fn tampered_records() {
        let original = record(ISA).json;
        let changed = |change: &dyn Fn(&mut Value)| {
            let mut json = original.clone();
            change(&mut json["chargingSessions"][0]["measurements"][0]);
            statuses(&record(&json.to_string()))
        };
        assert_eq!(changed(&|_| ()), [ValidSignature, ValidSignature]);
        assert_eq!(changed(&|series| series["values"][1]["value"] = "1".into()), [ValidSignature, InvalidMeasurement]);
        assert_eq!(changed(&|series| series["values"][0]["paginationId"] = 1.into()), [InvalidMeasurement, ValidSignature]);
        assert_eq!(changed(&|series| series["unit"] = "Wh".into()), [InvalidMeasurement, InvalidMeasurement]);
        assert_eq!(changed(&|series| series["publicKey"] = "00".into()), [InvalidMeasurement, InvalidMeasurement]);
        assert_eq!(changed(&|series| series["values"][1]["edl40Document"] = Value::Null), [ValidSignature, Unvalidated]);
        assert_eq!(changed(&|series| series["values"][1]["edl40Document"]["raw"] = "1b".into()), [ValidSignature, InvalidSignature]);
    }

    #[test]
    fn status_bits_of_electric_mobility_meters() {
        assert_eq!(emoc_status(1 << 17 | 1 << 31), 0b1001);
        assert_eq!(emoc_status(1 << 16 | 1 << 11 | 1 << 9 | 1 << 8), 0b1111_0000);
        assert_eq!(emoc_status(0xff), 0);
    }

    #[test]
    fn a_rule_in_another_unit_than_the_readings() {
        use crate::{Chargy, InputFile, Outcome, ValidationRules};
        // The readings are in kWh already, 22.3294 kWh in all.
        for (limit, unit, expected) in [
            ("22", "kWh", "InplausibleMeasurement"), ("23", "kWh", "ValidSignature"),
            ("22329.3", "Wh", "InplausibleMeasurement"), ("22329.4", "Wh", "ValidSignature"),
        ] {
            let rules = json!({ "chargingSession": { "totalEnergy": { "rule": [">", limit, unit], "level": "low" } } });
            let chargy = Chargy::new(["en"]).with_validation_rules(ValidationRules::new(rules));
            let Outcome::Record(record) = chargy.verify(&[InputFile::new("isa.xml", ISA)]) else { panic!("no record") };
            assert_eq!(session_status(&record), expected, "{limit} {unit}");
            assert_eq!(statuses(&record), [ValidSignature, ValidSignature]);
        }
    }

    #[test]
    fn a_stored_verdict_is_not_trusted() {
        let original = record(ISA).json;
        let changed = |name: &str, change: &dyn Fn(&str) -> Value| {
            let mut json = original.clone();
            for index in 0..2 {
                let document = &mut json["chargingSessions"][0]["measurements"][0]["values"][index]["edl40Document"];
                let value = change(document[name].as_str().unwrap());
                document[name] = value;
                document["validationStatus"] = "ValidSignature".into();
            }
            record(&json.to_string())
        };
        assert_eq!(session_status(&changed("raw", &|raw| raw.into())), "ValidSignature");
        // Another key of the right length, and no original at all.
        let other_key = changed("publicKey", &|key| format!("{}{}", &key[..key.len() - 2], if key.ends_with("00") { "01" } else { "00" }).into());
        for record in [other_key, changed("raw", &|_| Value::Null)] {
            assert_ne!(session_status(&record), "ValidSignature");
            assert!(!statuses(&record).contains(&ValidSignature));
        }
    }
}
