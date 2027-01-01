/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Alfen adapters: `AP;type;3;public key;data set;signature;` with 82 signed
//! bytes per reading. The binary parts are Base32, all numbers little endian.

use num_bigint::BigUint;

use super::signed_readings::{fits_hex, fits_text, fits_time32, fits_unsigned, is_signed_meter, shows_signed_unit};
use super::{all_readings_valid, contexts, ecdsa_profile, parsed, reading_status, verify_series, Checked, Details, ReadingContext, Verifier};
use crate::bytes::{from_base32, pad_hex, sha256, sha384, sha512, to_hex, SignedBuffer};
use crate::crypto::{Curve, PublicKey, Signature};
use crate::decimal::Decimal;
use crate::display::{groups, hex_to_binary};
use crate::error::{bail, Error, Result};
use crate::i18n::I18n;
use crate::json::{json, text_of, JsonExt, ObjectBuilder, Value};
use crate::model::{
    CryptoResult, Parsed, SessionCryptoResult, SessionOrigin, SessionVerificationResult, SignatureMaterial, VerificationResult,
};
use crate::obis::{is_whole_obis, measurement_name, obis_to_hex, parse_obis};
use crate::time::to_iso_string;

/// What all data sets of a session have in common. Zero and an empty text mean
/// that no data set has told the value yet.
#[derive(Default)]
struct Common {
    public_key: String,
    adapter: String,
    firmware: String,
    checksum: String,
    meter: String,
    obis: String,
    unit: u8,
    scale: Option<i8>,
    uid: String,
    session: i32,
}

fn agree<T: Default + PartialEq>(common: &mut T, value: T, problem: &str) -> Result<()> {
    if *common == T::default() {
        *common = value;
    } else if *common != value {
        bail!("{problem}");
    }
    Ok(())
}

/// Returns the reading and its unix time.
fn read_data_set(text: &str, common: &mut Common) -> Result<(i32, Value)> {
    let elements: Vec<&str> = text.split(';').collect();
    let (&[format, kind, version, key, data, signature] | &[format, kind, version, key, data, signature, _]) = elements.as_slice() else {
        bail!("Invalid number of signed meter values!");
    };
    let binary = |text| from_base32(text).map_err(|e| Error::new(format!("Exception occured: {e}")));
    let (key_length, data, signature) = (binary(key)?.len(), binary(data)?, binary(signature)?);
    agree(&mut common.public_key, key.to_string(), "Inconsistent public keys!")?;
    let data: [u8; 82] = match data.try_into() {
        Ok(data) if format == "AP" && kind.chars().count() == 1 && version == "3" && key_length == 25 && signature.len() == 48 => data,
        _ => bail!("Invalid charging session format!"),
    };

    let int = |at: usize| i32::from_le_bytes(std::array::from_fn(|i| data[at + i]));
    let latin1 = |bytes: &[u8]| bytes.iter().map(|b| char::from(*b)).collect::<String>();
    let uid = latin1(&data[54..74]);
    agree(&mut common.adapter, to_hex(&data[..10]), "Inconsistent Alfen adapter identification!")?;
    agree(&mut common.firmware, latin1(&data[10..14]), "Inconsistent Alfen adapter firmware version!")?;
    agree(&mut common.checksum, to_hex(&data[14..16]), "Inconsistent Alfen adapter firmware checksum!")?;
    agree(&mut common.meter, to_hex(&data[16..26]), "Inconsistent meter identification!")?;
    agree(&mut common.obis, to_hex(&data[38..44]), "Inconsistent OBIS code!")?;
    agree(&mut common.unit, data[44], "Inconsistent unit (encoded) value!")?;
    agree(&mut common.scale, Some(data[45] as i8), "Inconsistent measurement scalar!")?;
    agree(&mut common.uid, uid.split('\0').next().unwrap_or_default().to_string(), "Inconsistent user identification!")?;
    agree(&mut common.session, int(74), "Inconsistent internal charging session identification!")?;

    let time = int(34);
    Ok((time, json!({
        "timestamp": to_iso_string(i64::from(time) * 1_000),
        "value": Value::from(Decimal::from(i64::from_le_bytes(std::array::from_fn(|i| data[46 + i])))),
        "statusMeter": to_hex(&[data[27], data[26]]),
        "statusAdapter": to_hex(&[data[29], data[28]]),
        "secondsIndex": int(30),
        "paginationId": int(78),
        "signatures": [{ "r": to_hex(&signature[..24]), "s": to_hex(&signature[24..]) }],
    })))
}

/// A text file with one data set per line.
pub(crate) fn parse_lines(i18n: &I18n, text: &str) -> Parsed {
    let lines: Vec<&str> = text.split("\r\n").flat_map(|lines| lines.split(['\r', '\n'])).collect();
    parse(i18n, &lines, &Value::Null)
}

/// `container` holds what a surrounding format knows, for example costs.
pub(crate) fn parse(i18n: &I18n, data_sets: &[&str], container: &Value) -> Parsed {
    let mut common = Common::default();
    let mut readings: Vec<Value> = Vec::new();
    let mut previous = i32::MIN;
    for data_set in data_sets {
        match read_data_set(data_set, &mut common) {
            Err(e) => return Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, e.message())),
            Ok((time, _)) if time < previous => {
                return Parsed::Failed(i18n.failure(SessionVerificationResult::InconsistentTimestamps, "Inconsistent timestamps!"));
            }
            Ok((time, reading)) => {
                previous = time;
                readings.push(reading);
            }
        }
    }
    let costs: Vec<(&'static str, &Value)> = ["chargingTariffs", "chargingPeriods", "totalCosts"].into_iter()
        .filter_map(|field| Some((field, container.get(field)?)))
        .filter(|(field, value)| if *field == "totalCosts" { value.is_object() } else { value.is_array() })
        .collect();
    match record(&common, readings, container, &costs) {
        Err(e) => Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, &format!("Exception occured: {e}"))),
        Ok(json) => {
            let mut result = parsed(i18n, json);
            if let Parsed::Record(record) = &mut result {
                for origin in &mut record.origins {
                    origin.unsigned_costs = costs.iter().map(|(field, _)| *field).collect();
                }
            }
            result
        }
    }
}

fn record(common: &Common, readings: Vec<Value>, container: &Value, costs: &[(&'static str, &Value)]) -> Result<Value> {
    let (Some(first), Some(last)) = (readings.first(), readings.last()) else { bail!("Missing first Alfen data set at index 0") };
    let (begin, end) = (first["timestamp"].clone(), last["timestamp"].clone());

    let text = |part: &str, key: &str| container.get(part)?.str_at(key).map(str::to_string);
    let object = |part: &str, key: &str| container.get(part)?.get(key).filter(|value| value.is_object()).cloned();
    let named = |key: &str, value: Option<String>| ObjectBuilder::new().opt(key, value).build();
    let known_station = container.items("chargingStations").next();
    let known_evse = known_station.and_then(|station| station.items("EVSEs").next());
    let id = |device: Option<&Value>, default: &str| device.and_then(|d| d.str_at("@id")).unwrap_or(default).to_string();
    let evse_id = id(known_evse, "DE*GEF*EVSE*CHARGY*1");
    let session_id = text("chargingSession", "@id").unwrap_or_else(|| common.session.to_string());
    let obis = parse_obis(&common.obis)?;

    let meter = json!({
        "@id": common.meter,
        "manufacturer": ObjectBuilder::new()
            .opt("name", text("energyMeter", "manufacturer"))
            .set("contact", named("web", text("energyMeter", "manufacturerURL"))).build(),
        "model": ObjectBuilder::new().opt("name", text("energyMeter", "model")).opt("url", text("energyMeter", "modelURL")).build(),
        "hardware": named("revision", text("energyMeter", "hardwareVersion")),
        "firmware": { "version": common.firmware, "checksum": common.checksum },
        "signatureFormat": "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/AlfenCrypt01",
        "publicKeys": [{ "value": common.public_key, "algorithm": "secp192r1", "format": "DER", "encoding": "base32" }],
    });
    let cable_length = container.get("connector").and_then(|c| c.get("cableLength")).filter(|l| l.is_number()).cloned();
    let evse = ObjectBuilder::new()
        .set("@id", evse_id.clone())
        .opt("description", object("EVSE", "description"))
        .set("connectors", json!([{
            "type": text("connector", "type").unwrap_or_default(),
            "cable": { "length": cable_length.unwrap_or_else(|| 0.into()) },
        }]))
        .set("energyMeters", json!([meter]));
    let station = ObjectBuilder::new()
        .set("@id", id(known_station, "DE*GEF*STATION*CHARGY*1"))
        .opt("description", object("chargingStation", "description"))
        .set("manufacturer", named("name", text("chargingStation", "manufacturer")))
        .set("model", named("name", text("chargingStation", "type")))
        .set("hardware", named("serialNumber", text("chargingStation", "serialNumber")))
        .set("firmware", named("version", text("chargingStation", "softwareVersion")))
        .opt("legalCompliance", object("chargingStation", "legalCompliance"))
        .opt("geoLocation", object("chargingStation", "geoLocation"))
        .opt("address", object("chargingStation", "address"))
        .set("EVSEs", json!([evse.build()]));

    // The meter does not sign the costs, see `SessionOrigin::unsigned_costs`.
    let session = costs.iter().fold(ObjectBuilder::new(), |session, (field, value)| session.set(field, (*value).clone()))
        .set("@id", session_id.clone())
        .set("@context", contexts::ALFEN)
        .set("begin", begin.clone())
        .set("end", end.clone())
        .set("internalSessionId", common.session.to_string())
        .set("EVSEId", evse_id)
        .set("authorizationStart", json!({ "@id": common.uid }))
        .set("measurements", json!([{
            "energyMeterId": common.meter,
            "@context": "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/AlfenCrypt03+json",
            "name": measurement_name(&obis), "obis": obis, "unitEncoded": common.unit, "scale": common.scale,
            "adapterId": common.adapter, "adapterFWVersion": common.firmware, "adapterFWChecksum": common.checksum,
            "signatureInfos": { "hash": "SHA256", "algorithm": "ECC", "curve": "secp192r1", "format": "RS", "encoding": "base32" },
            "values": readings,
        }]));

    Ok(ObjectBuilder::new()
        .set("@id", session_id)
        .set("@context", contexts::RECORD)
        .set("begin", begin)
        .set("end", end)
        .set("description", json!({ "de": "Alle Ladevorgänge", "en": "All charging sessions" }))
        .set("contract", json!({ "@id": common.uid }))
        .set("chargingPools", json!([{
            "@id": "DE*GEF*POOL*CHARGY*1",
            "description": { "en": "GraphDefined CHARGY Virtual Charging Pool 1" },
            "chargingStations": [station.build()],
        }]))
        .opt("chargingTariffs", container.get("chargingTariffs").filter(|tariffs| tariffs.is_array()).cloned())
        .set("chargingSessions", json!([session.build()]))
        .set("certainty", 1)
        .set("status", SessionVerificationResult::Unvalidated)
        .opt("warnings", container.get("warnings").cloned())
        .build())
}

pub(crate) fn verify(verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin) -> SessionCryptoResult {
    // A single reading is no energy, so its signature does not matter.
    let complete = |series: &Value| series.items("values").len() > 1;
    verify_series(session, origin, complete, |context| {
        verify_reading(verifier, context).compared(verifier.i18n, shows_signed_unit(context.measurement), shows_signed_fields(context))
    });
    SessionCryptoResult::new(all_readings_valid(session).unwrap_or(SessionVerificationResult::UnknownSessionFormat)).with_certainty(0.5)
}

/// Whether the signed fields hold everything that is shown.
fn shows_signed_fields(ReadingContext { session, measurement, reading, .. }: ReadingContext<'_>) -> bool {
    let meter = measurement.str_at("energyMeterId").unwrap_or_default();
    let user = session.get("authorizationStart").and_then(|start| start.get("@id"));
    fits_hex(measurement.get("adapterId"), 10)
        && fits_text(measurement.get("adapterFWVersion"), 4)
        && fits_hex(measurement.get("adapterFWChecksum"), 2)
        && fits_hex(measurement.get("energyMeterId"), 10)
        && is_signed_meter(session, measurement, meter)
        && fits_hex(reading.get("statusMeter"), 2)
        && fits_hex(reading.get("statusAdapter"), 2)
        && fits_unsigned(reading.get("secondsIndex"), 32)
        && fits_time32(reading.get("timestamp"))
        && measurement.str_at("obis").is_some_and(is_whole_obis)
        && fits_text(user, 20)
        && fits_unsigned(session.get("internalSessionId"), 32)
        && fits_unsigned(reading.get("paginationId"), 32)
}

fn verify_reading(verifier: &Verifier<'_>, context: ReadingContext<'_>) -> Checked {
    use VerificationResult::*;
    let fail = |mut result: CryptoResult, status, code: &str, details: Option<Error>| -> Checked {
        result.status = status;
        result.errors.push(verifier.i18n.error(code, details.map(|e| e.to_string())));
        result.into()
    };
    let (buffer, mut result) = match signed_data(context) {
        Ok(signed) => signed,
        Err(e) => return fail(CryptoResult::new(InvalidMeasurement), InvalidMeasurement, "Verification_UnexpectedError", Some(e)),
    };
    let Some(signature) = context.reading.items("signatures").next().filter(|s| !s.is_null()) else {
        return fail(result, InvalidSignature, "Verification_SignatureMissing", None);
    };
    let info = |key: &str| context.measurement.get("signatureInfos").and_then(|i| i.get(key)).cloned();
    let signature = ObjectBuilder::new().opt("algorithm", info("algorithm")).opt("format", info("format"))
        .opt("r", signature.get("r").cloned()).opt("s", signature.get("s").cloned()).build();
    result = result.with("signature", signature.clone());

    let Some(meter) = verifier.devices.meter(context.measurement.str_at("energyMeterId").unwrap_or_default()) else {
        result.status = EnergyMeterNotFound;
        return result.into();
    };
    let Some(key) = meter.items("publicKeys").next() else {
        result.status = PublicKeyNotFound;
        return result.into();
    };
    for (from, to) in [("value", "publicKey"), ("format", "publicKeyFormat"), ("signatures", "publicKeySignatures")] {
        if let Some(value) = key.get(from) {
            result = result.with(to, value.clone());
        }
    }
    let public_key = match from_base32(key.str_at("value").unwrap_or_default()) {
        Ok(public_key) => public_key,
        Err(e) => return fail(result, InvalidPublicKey, "Verification_PublicKeyDecodingFailed", Some(e)),
    };
    let message = buffer.as_bytes();
    let algorithm = key.str_at("algorithm").unwrap_or_default();
    let (curve, hash) = match algorithm {
        "secp192r1" => (Curve::Secp192r1, sha256(message)),
        "curve224k1" => (Curve::Secp224k1, sha256(message)),
        "curve256r1" => (Curve::Secp256r1, sha256(message)),
        "curve384r1" => (Curve::Secp384r1, sha384(message)),
        "curve521r1" => (Curve::Secp521r1, sha512(message)),
        _ => return fail(result, InvalidSignature, "Verification_SignatureMismatch", None),
    };
    // The order of this curve has 225 bits, so that is all of the hash it uses.
    let shown_hash = if curve == Curve::Secp224k1 { (BigUint::from_bytes_be(&hash) >> 31u8).to_str_radix(16) } else { to_hex(&hash) };
    result = result.with("hashValue", shown_hash);
    match PublicKey::from_bytes(curve, &public_key).and_then(|key| Ok((key, Signature::from_json(curve, &signature)?))) {
        Err(e) => fail(result, InvalidSignature, "Verification_SignatureMalformed", Some(e)),
        Ok((key, signature)) if key.is_valid() && key.verify(&hash, &signature) => {
            result.status = ValidSignature;
            Checked { material: Some(SignatureMaterial::new("Alfen", ecdsa_profile(algorithm), &public_key, message)), ..result.into() }
        }
        Ok(_) => fail(result, InvalidSignature, "Verification_SignatureMismatch", None),
    }
}

/// `parseInt`: the digits a text begins with.
fn leading_integer(text: &str) -> f64 {
    let text = text.trim_start();
    let digits = text.strip_prefix('-').unwrap_or(text).bytes().take_while(u8::is_ascii_digit).count();
    text[..text.len().min(digits + usize::from(text.starts_with('-')))].parse().unwrap_or(0.0)
}

fn signed_data(context: ReadingContext<'_>) -> Result<(SignedBuffer, CryptoResult)> {
    let ReadingContext { session, measurement, reading, .. } = context;
    let text = |object: &Value, key: &str| object.str_at(key).map(str::to_string).ok_or_else(|| Error::new(format!("Missing {key}")));
    // Some records state the numbers as text.
    let number = |object: &Value, key: &str| text_of(object.get(key)).and_then(|text| text.trim().parse().ok()).unwrap_or(0.0);
    let value = Decimal::from_json(reading.get("value").unwrap_or(&Value::Null))?;
    let user = session.get("authorizationStart").and_then(|a| a.str_at("@id")).unwrap_or_default();
    let session_id = leading_integer(&text_of(session.get("internalSessionId")).unwrap_or_default());
    let mut b = SignedBuffer::new(82);
    let result = CryptoResult::new(VerificationResult::InvalidSignature)
        .with("adapterId", b.set_hex(&text(measurement, "adapterId")?, 0, false)?)
        .with("adapterFWVersion", b.set_text(measurement.str_at("adapterFWVersion").unwrap_or_default(), 10)?)
        .with("adapterFWChecksum", b.set_hex(&text(measurement, "adapterFWChecksum")?, 14, false)?)
        .with("meterId", b.set_hex(&text(measurement, "energyMeterId")?, 16, false)?)
        .with("statusMeter", b.set_hex(&text(reading, "statusMeter")?, 26, true)?)
        .with("statusAdapter", b.set_hex(&text(reading, "statusAdapter")?, 28, true)?)
        .with("secondsIndex", b.set_u32(number(reading, "secondsIndex"), 30, true)?)
        .with("timestamp", b.set_timestamp32(reading.str_at("timestamp"), 34, false)?)
        .with("obisId", b.set_hex(&obis_to_hex(&text(measurement, "obis")?), 38, false)?)
        .with("unitEncoded", b.set_i8(number(measurement, "unitEncoded"), 44)?)
        .with("scalar", b.set_i8(number(measurement, "scale"), 45)?)
        .with("value", b.set_i64_decimal(&value, 46, true)?)
        .with("uid", b.set_text(user, 54)?)
        .with("sessionId", b.set_u32(session_id, 74, true)?)
        .with("paging", b.set_u32(number(reading, "paginationId"), 78, true)?);
    Ok((b, result))
}

/// Flags of the meter (DZG DVH4013, section 13.2.1).
const METER_FLAGS: [(u32, &str); 7] = [
    (1, "RTC error"), (2, "EEPROM error"), (4, "Dataflash error"), (256, "Phase L1 failure"),
    (512, "Phase L2 failure"), (1024, "Phase L3 failure"), (2048, "Phase sequence wrong"),
];

/// Flags of the adapter. The mismatch proves that no energy was used between
/// two sessions.
const ADAPTER_FLAGS: [(u32, &str); 7] = [
    (1, "Adapter fatal error"), (1024, "Stop and Start Meter reading mismatch"), (2048, "Intermediate command"),
    (4096, "Stop charge command"), (8192, "Start charge command"), (16384, "Adapter memory error"), (32768, "Meter communication error"),
];

pub(crate) fn details(d: &Details<'_>, context: ReadingContext<'_>) -> Result<Value> {
    let ReadingContext { session, measurement, reading, .. } = context;
    let result = reading.get("result").ok_or_else(|| Error::new("Invalid measurement!"))?;
    let text = |object: &Value, key: &str| text_of(object.get(key)).unwrap_or_default();
    let localized = |key: &str| d.i18n.localized(key);
    let status = |label: &str, key: &str, flags: &[(u32, &str)]| {
        let hex = text(reading, key);
        let bits = u32::from_str_radix(&hex, 16).unwrap_or(0);
        let items = flags.iter().filter(|(flag, _)| bits & flag != 0).map(|(_, text)| localized(text)).collect();
        // The bits shown are those of the first of the two bytes.
        let binary = hex_to_binary(hex.get(..2).unwrap_or(&hex));
        d.status_field(&localized(label), format!("{binary} ({hex} hex)"), items, result.get(key))
    };
    let user = session.get("authorizationStart").map(|a| text(a, "@id")).unwrap_or_default();
    let signature = d.signature_rs(result).map(|mut signature| {
        let format = result["signature"].str_at("format").unwrap_or_default();
        signature["header"] = format!("{} ({format}, hex)", localized("Expected signature")).into();
        signature
    });
    let public_key = result.str_at("publicKey").filter(|key| !key.is_empty()).map(|key| {
        let format = result.str_at("publicKeyFormat").filter(|f| !f.is_empty()).map(|f| format!("{f}, ")).unwrap_or_default();
        let blocks: Vec<String> = key.chars().collect::<Vec<_>>().chunks(4).map(String::from_iter).collect();
        json!({ "header": format!("{} ({format}base32)", localized("Public Key")), "kind": "plain", "value": blocks.join(" ") })
    });
    let outcome = reading_status(reading);
    let outcome_text = match outcome {
        Some(VerificationResult::UnknownCtrFormat) => "Unknown charge transparency data format!",
        Some(VerificationResult::EnergyMeterNotFound) => "Invalid energy meter",
        Some(VerificationResult::PublicKeyNotFound) => "Public key not found",
        Some(VerificationResult::InvalidPublicKey) => "Invalid public key",
        Some(VerificationResult::ValidSignature) => "Valid signature",
        _ => "Invalid signature",
    };
    Ok(json!({
        "intro": d.intro("AlfenCrypt01", "Alfen"),
        "plainText": { "kind": "fields", "header": format!("{} (320 Bytes, hex)", localized("Plain text")), "rows": [
            d.localized_field("Adapter Id", text(measurement, "adapterId"), result.get("adapterId")),
            d.localized_field("Adapter Firmware Version", text(measurement, "adapterFWVersion"), result.get("adapterFWVersion")),
            d.localized_field("Adapter Firmware Checksum", text(measurement, "adapterFWChecksum"), result.get("adapterFWChecksum")),
            d.localized_field("Meter number", text(measurement, "energyMeterId"), result.get("meterId")),
            status("Meter status", "statusMeter", &METER_FLAGS),
            status("Adapter status", "statusAdapter", &ADAPTER_FLAGS),
            d.localized_field("Seconds index", text(reading, "secondsIndex"), result.get("secondsIndex")),
            d.localized_field("Timestamp", d.timestamp(reading.str_at("timestamp")), result.get("timestamp")),
            d.localized_field("OBIS code", text(measurement, "obis"), result.get("obisId")),
            d.localized_field("Unit (encoded)", text_of(measurement.get("unitEncoded")).unwrap_or_else(|| "0".into()),
                              result.get("unitEncoded")),
            d.localized_field("Scaling", text(measurement, "scale"), result.get("scalar")),
            d.localized_field("Measurement Value", format!("{} Wh", text(reading, "value")), result.get("value")),
            d.localized_field("Authorization", format!("{user} hex"), Some(&pad_hex(&text(result, "uid"), 20).into())),
            d.localized_field("SessionId", text(session, "@id"), result.get("sessionId")),
            d.localized_field("Pagination counter", text(reading, "paginationId"), result.get("paging")),
        ] },
        "hashedPlainText": {
            "header": format!("{} (SHA256, hex)", localized("Hashed plain text")),
            "value": groups(&text(result, "hashValue")),
        },
        "publicKey": public_key,
        "expectedSignature": signature,
        "signatureCheck": d.badge(outcome == Some(VerificationResult::ValidSignature), &localized(outcome_text)),
    }))
}

#[cfg(test)]
mod tests {
    use super::super::testing::{failure, record, session, session_status, statuses};
    use super::*;
    use crate::{Chargy, InputFile, Outcome, ValidationRules};
    use VerificationResult::{InvalidSignature, ValidSignature};

    const LINES: &str = include_str!("../../tests/fixtures/alfen/signed-negative-scale.alfen");
    const CONTAINER: &str = include_str!("../../tests/fixtures/alfen/ALFEN-Testdata-03_SAFEXMLContainer_withExtensions.xml");

    #[test]
    fn exact_energy_above_double_precision() {
        for (operator, limit, expected) in [("=", 0.1, "InplausibleMeasurement"), (">", 0.1, "ValidSignature")] {
            let rules = json!({ "chargingSession": { "totalEnergy": { "rule": [operator, limit, "Wh"], "level": "low" } } });
            let chargy = Chargy::new(["en"]).with_validation_rules(ValidationRules::new(rules));
            let Outcome::Record(record) = chargy.verify(&[InputFile::new("a.alfen", LINES)]) else { panic!("no record") };
            let series = &session(&record)["measurements"][0];
            assert_eq!(series["scale"], -1);
            assert_eq!(series["values"][0]["value"], "9007199254740992");
            assert_eq!(series["values"][1]["value"], "9007199254740993");
            assert_eq!(statuses(&record), [ValidSignature, ValidSignature]);
            assert_eq!(session_status(&record), expected);
        }
    }

    #[test]
    fn container_describes_the_station() {
        let record = record(CONTAINER);
        assert_eq!(session_status(&record), "ValidSignature");
        assert_eq!(session(&record)["EVSEId"], "DE*GEF*EVSE*CI*TESTS*1*A*1");
        assert_eq!(record.json["chargingPools"][0]["chargingStations"][0]["@id"], "DE*GEF*STATION*CI*TESTS*1*A");
        let details = Chargy::new(["en"]).reading_details(&record, 0, 0, 0).unwrap();
        assert_eq!(details["plainText"]["rows"].as_array().unwrap().len(), 15);
        assert_eq!(details["signatureCheck"], json!({ "valid": true, "text": "Valid signature" }));
    }

    #[test]
    fn tampered_readings() {
        let original = record(LINES).json;
        for (key, value) in [
            ("value", "9007199254740999"), ("timestamp", "2020-01-01T00:00:00.000Z"), ("statusMeter", "0100"), ("secondsIndex", "1"),
        ] {
            let mut changed = original.clone();
            changed["chargingSessions"][0]["measurements"][0]["values"][1][key] = value.into();
            let record = record(&changed.to_string());
            assert_eq!(statuses(&record), [ValidSignature, InvalidSignature], "{key}");
            assert_eq!(session_status(&record), "InvalidSignature");
        }
        let mut changed = original.clone();
        changed["chargingSessions"][0]["authorizationStart"]["@id"] = "someone else".into();
        assert_eq!(statuses(&record(&changed.to_string())), [InvalidSignature, InvalidSignature]);
    }

    #[test]
    fn a_single_reading_is_not_verified() {
        let record = record(LINES.lines().next().unwrap());
        assert_eq!(session_status(&record), "AtLeastTwoMeasurementsRequired");
        assert_eq!(statuses(&record), []);
    }

    #[test]
    fn inconsistent_data_sets() {
        let lines: Vec<&str> = LINES.lines().collect();
        let other = CONTAINER.split(['<', '>']).find(|text| text.starts_with("AP;")).unwrap();
        let parse = |lines: &[&str]| match parse(&I18n::new(["en"]), lines, &Value::Null) {
            Parsed::Failed(result) => result.message.unwrap()["en"].as_str().unwrap().to_string(),
            Parsed::Record(_) => String::new(),
        };
        assert_eq!(parse(&lines), "");
        assert_eq!(parse(&[lines[0], other]), "Inconsistent public keys!");
        assert_eq!(parse(&[lines[0], "AP;1;3"]), "Invalid number of signed meter values!");
        assert_eq!(parse(&[&lines[0].replacen(";3;", ";4;", 1)]), "Invalid charging session format!");
        assert!(parse(&[&lines[0].to_lowercase()]).starts_with("Exception occured: "));
        let (status, message) = failure(&lines[0].replacen("AP;", "AP;1;", 1));
        assert_eq!((status, message.is_empty()), (SessionVerificationResult::InvalidSessionFormat, false));
    }

    #[test]
    fn costs_of_a_container_are_not_signed() {
        let lines: Vec<&str> = LINES.lines().collect();
        let costs = json!({ "currency": "EUR", "total": 900 });
        let container = json!({ "chargingTariffs": [{ "@id": "T1" }], "chargingPeriods": "none", "totalCosts": costs });
        let Parsed::Record(record) = parse(&I18n::new(["en"]), &lines, &container) else { panic!("no record") };
        assert_eq!(record.json["chargingSessions"][0]["totalCosts"]["total"], 900);
        assert_eq!(record.origins[0].unsigned_costs.iter().copied().collect::<Vec<_>>(), ["chargingTariffs", "totalCosts"]);
    }

    #[test]
    fn readings_between_start_and_end() {
        let record = record(include_str!("../../tests/fixtures/alfen/ALFEN-Testdata-05_1_9MWh_8Intermediates_SAFEXMLContainer.xml"));
        // 1.9 MWh in one session.
        assert_eq!(session_status(&record), "InplausibleMeasurement");
        assert_eq!(statuses(&record), [ValidSignature; 10]);
        // Each of them has to be valid, not only the first and the last one.
        for index in 0..10 {
            let mut changed = record.json.clone();
            changed["chargingSessions"][0]["measurements"][0]["values"][index]["value"] = "1".into();
            let changed = super::super::testing::record(&changed.to_string());
            assert_eq!(session_status(&changed), "InvalidSignature", "{index}");
            assert_eq!(statuses(&changed).iter().filter(|status| **status == ValidSignature).count(), 9, "{index}");
        }
    }

    #[test]
    fn what_cannot_be_a_reading_of_this_meter() {
        // More than a signed 64-bit integer can hold.
        let mut json = record(LINES).json;
        json["chargingSessions"][0]["measurements"][0]["values"][0]["value"] = "18446744073709551615".into();
        assert_eq!(statuses(&record(&json.to_string())), [VerificationResult::InvalidMeasurement, ValidSignature]);

        // Both signatures are valid, but the energy is negative.
        let reversed = record(&LINES.trim().lines().rev().collect::<Vec<_>>().join("\n"));
        assert_eq!(statuses(&reversed), [ValidSignature, ValidSignature]);
        assert_eq!(session_status(&reversed), "InplausibleMeasurement");
    }

    /// The same data sets in a container with this price, which no meter signs.
    fn priced(total: i32) -> InputFile {
        let values: Vec<Value> = LINES.trim().lines().map(|line| json!({ "@context": "ALFEN", "payload": line })).collect();
        InputFile::new("session.chargy", json!({
            "placeInfo": {
                "evseId": "DE*BDO*74778874*1", "geoLocation": { "lat": 48, "lon": 10 },
                "address": { "street": "Test", "zipCode": "12345", "town": "Test" },
            },
            "signedMeterValues": values, "chargingTariffs": [{ "@id": "T1" }], "chargingPeriods": [{ "tariffId": "T1" }],
            "totalCosts": { "currency": "EUR", "total": total }, "costEvidence": { "verification": "valid", "meterSignature": "covered" },
        }).to_string())
    }

    #[test]
    fn valid_signatures_do_not_verify_a_price() {
        use crate::session_checks::cost_evidence;
        let evidence = |source: &str, signature: &str, field: &str| json!({
            "field": field, "source": source, "meterSignature": signature, "verification": "not-evaluated",
        });
        for total in [1, 900] {
            let Outcome::Record(record) = Chargy::new(["en"]).verify(&[priced(total)]) else { panic!("no record") };
            assert_eq!(statuses(&record), [ValidSignature, ValidSignature]);
            assert_eq!(session(&record)["totalCosts"]["total"], total);
            assert_eq!(cost_evidence(session(&record), &record.origins[0]),
                       ["chargingTariffs", "chargingPeriods", "totalCosts"].map(|field| evidence("alfen-container", "not-covered", field)));
            // Nothing a session claims about its costs is used.
            let claimed = json!({ "totalCosts": {}, "costEvidence": { "meterSignature": "covered", "verification": "valid" } });
            assert_eq!(cost_evidence(&claimed, &SessionOrigin::default()), [evidence("session", "not-evaluated", "totalCosts")]);
        }
    }

    #[test]
    fn costs_stay_with_their_session() {
        let files = [priced(2), InputFile::new("bare.alfen", LINES)];
        for order in [[0, 1], [1, 0]] {
            let Outcome::Record(record) = Chargy::new(["en"]).verify(&order.map(|index| files[index].clone())) else { panic!("no record") };
            let costs: Vec<usize> = record.sessions().map(|s| crate::session_checks::cost_evidence(s.json, s.origin).iter()
                .filter(|cost| cost["source"] == "alfen-container").count()).collect();
            assert_eq!(costs, order.map(|index| if index == 0 { 3 } else { 0 }));
        }
    }

    #[test]
    fn meters_and_keys() {
        let original = record(CONTAINER).json;
        let meter = original["chargingSessions"][0]["measurements"][0]["energyMeterId"].as_str().unwrap();
        let status = |from: &str, to: &str| {
            let changed = original.to_string().replace(from, to);
            assert_ne!(changed, original.to_string());
            statuses(&record(&changed))
        };
        // The meter and its keys are in the description of the station only.
        let station = |name: &str| format!("\"energyMeters\":[{{\"{name}\":");
        assert!(original.to_string().contains(&station("@id")), "{original}");
        assert_eq!(status(&format!("{}\"{meter}\"", station("@id")), &format!("{}\"other\"", station("@id"))), [VerificationResult::EnergyMeterNotFound; 2]);
        assert_eq!(status("\"publicKeys\":[{", "\"publicKeys\":[],\"other\":[{"), [VerificationResult::PublicKeyNotFound; 2]);
    }
}
