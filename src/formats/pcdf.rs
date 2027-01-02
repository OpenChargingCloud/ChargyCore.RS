/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Porsche Charging Data Format: `128.8.0(ST:…)(CT:…)…(PK:…)(SG:…)`. One text
//! describes a whole session, everything before `(SG:` is signed with ECDSA on
//! secp256r1 and SHA-256.

use super::signed_readings::{is_missing_or, is_signed_meter, states_phenomena, with_status};
use super::{contexts, parsed, reading_status, verify_readings, Checked, Details, ReadingContext, Verifier};
use crate::bytes::{from_hex, sha256, to_hex};
use crate::crypto::{Curve, PublicKey, Signature};
use crate::decimal::{same_decimal, Decimal};
use crate::display::groups;
use crate::error::{bail, Error, Result};
use crate::i18n::I18n;
use crate::import::trim;
use crate::json::{json, number, number_to_string, JsonExt, Object, Value};
use crate::model::{
    CryptoResult, Parsed, SessionCryptoResult, SessionOrigin, SessionVerificationResult, SignatureMaterial, VerificationResult,
};
use crate::time::{is_calendar_date, parse_date, to_iso_string};

pub(crate) const PREFIX: &str = "128.8.0";
const FIELDS: [&str; 14] = ["ST", "CT", "CD", "TV", "BV", "CSC", "SP", "RV", "SI", "CS", "HW", "DT", "PK", "SG"];
const SCALE: f64 = -3.0;
/// What precedes a point of secp256r1 in a DER encoded public key.
const DER_KEY_PREFIX: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";

/// The text without quotation marks and without the control characters STX and
/// ETX that frame it on a serial line.
fn unframe(text: &str) -> &str {
    let text = trim(text);
    let text = trim(text.strip_prefix('"').and_then(|t| t.strip_suffix('"')).unwrap_or(text));
    let text = text.strip_prefix('\u{2}').unwrap_or(text);
    trim(text.strip_suffix('\u{3}').unwrap_or(text))
}

pub(crate) fn is_pcdf(text: &str) -> bool {
    unframe(text).starts_with(PREFIX)
}

/// Exactly the known fields in their order, and nothing else.
fn read_fields(text: &str) -> Option<Object> {
    let mut rest = text.strip_prefix(PREFIX)?;
    let mut fields = Object::new();
    for field in FIELDS {
        let (value, next) = rest.strip_prefix('(')?.strip_prefix(field)?.strip_prefix(':')?.split_once(')')?;
        fields.insert(field.into(), value.into());
        rest = next;
    }
    rest.is_empty().then_some(fields)
}

fn missing_fields(text: &str) -> Vec<&'static str> {
    let mut missing = FIELDS.to_vec();
    let mut rest = text;
    while let Some(start) = rest.find('(') {
        rest = &rest[start + 1..];
        let (name, value) = rest.split_at(rest.bytes().take_while(u8::is_ascii_uppercase).count());
        if (2..=3).contains(&name.len()) && value.starts_with(':') {
            let Some((_, next)) = value.split_once(')') else { break };
            missing.retain(|field| *field != name);
            rest = next;
        }
    }
    missing
}

/// The public key as uncompressed point.
fn public_key_hex(key: &str) -> Result<String> {
    let key = key.split_whitespace().collect::<String>().to_lowercase();
    let point = key.strip_prefix(DER_KEY_PREFIX).unwrap_or(&key);
    if point.is_empty() || !point.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Invalid public key encoding");
    }
    if point.len() != 130 {
        bail!("Invalid public key length");
    }
    if !point.starts_with("04") {
        bail!("Invalid public key format");
    }
    Ok(point.to_string())
}

/// The integers of a DER signature as hexadecimal text without padding.
/// Meters do not always encode lengths and signs correctly, so this is less
/// strict than [`Signature::from_der`].
fn signature_components(hex: &str) -> Result<(String, String)> {
    fn element(bytes: &[u8], expected: u8) -> Option<(&[u8], &[u8])> {
        let (length, rest) = match bytes {
            [tag, ..] if *tag != expected => return None,
            [_, 0x81, a, rest @ ..] => (usize::from(*a), rest),
            [_, 0x82, a, b, rest @ ..] => (usize::from(*a) << 8 | usize::from(*b), rest),
            [_, a @ 0..=0x7f, rest @ ..] => (usize::from(*a), rest),
            _ => return None,
        };
        rest.split_at_checked(length)
    }
    fn integers(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
        let (sequence, []) = element(bytes, 0x30)? else { return None };
        let (r, rest) = element(sequence, 0x02)?;
        let (s, []) = element(rest, 0x02)? else { return None };
        (!r.is_empty() && !s.is_empty()).then_some((r, s))
    }
    let bytes = from_hex(hex).ok().filter(|bytes| !bytes.is_empty()).ok_or_else(|| Error::new("Invalid signature encoding"))?;
    let (r, s) = integers(&bytes).ok_or_else(|| Error::new("Invalid signature"))?;
    let text = |integer| {
        let hex = to_hex(integer);
        let digits = if hex.starts_with("00") { hex.trim_start_matches('0') } else { &hex };
        if digits.is_empty() { "0".to_string() } else { digits.to_string() }
    };
    Ok((text(r), text(s)))
}

fn timestamp(text: &str) -> Option<i64> {
    if text.len() != 12 || !all_digits(text) || &text[..2] < "19" {
        return None;
    }
    let part = |at: usize| &text[at..at + 2];
    let date = format!("20{}-{}-{}", part(0), part(2), part(4));
    let clock_is_valid = part(6) < "24" && part(8) < "60" && part(10) < "60";
    (clock_is_valid && is_calendar_date(&date)).then(|| parse_date(&format!("{date}T{}:{}:{}Z", part(6), part(8), part(10))))?
}

fn all_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn duration(text: &str) -> Option<u32> {
    if text.len() != 6 || !all_digits(text) || &text[2..4] > "59" || &text[4..] > "59" {
        return None;
    }
    let part = |at: usize| text[at..at + 2].parse::<u32>().ok();
    Some(part(0)? * 3600 + part(2)? * 60 + part(4)?)
}

fn energy(text: &str) -> Option<Decimal> {
    let value = text.strip_suffix("*kWh")?;
    let (whole, fraction) = value.split_once('.')?;
    (whole.len() == 4 && fraction.len() == 3 && all_digits(whole) && all_digits(fraction)).then(|| Decimal::parse(value).ok())?
}

fn session_info(text: &str) -> Option<Value> {
    let parts: Vec<&str> = text.split('*').collect();
    let &[id, kind, transaction] = parts.as_slice() else { return None };
    let valid = |text: &str| (1..=36).contains(&text.encode_utf16().count());
    (valid(id) && valid(transaction) && matches!(kind, "1" | "2" | "3" | "4" | "5"))
        .then(|| json!({ "idTag": id, "idTagType": kind, "transactionId": transaction }))
}

/// Reads all fields and reports everything that is wrong with them at once.
fn validate(fields: &Object) -> Result<Value> {
    fn check<T>(errors: &mut Vec<String>, value: Option<T>, error: impl Into<String>) -> Option<T> {
        if value.is_none() {
            errors.push(error.into());
        }
        value
    }
    let field = |name: &str| fields.get(name).and_then(Value::as_str).unwrap_or_default();
    let flag = |name| match field(name) {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    };
    let integer = |name| all_digits(field(name)).then(|| field(name).parse::<f64>().ok())?;

    let mut errors = Vec::new();
    let e = &mut errors;
    let start = check(e, timestamp(field("ST")), "Corrupt time information: ST");
    let stop = check(e, timestamp(field("CT")), "Corrupt time information: CT");
    let seconds = check(e, duration(field("CD")), "Charging duration is invalid");
    let time_valid = check(e, flag("TV"), "TV must be 0 or 1");
    let billing_valid = check(e, flag("BV"), "BV must be 0 or 1");
    let counter = check(e, integer("CSC"), "CSC must be an integer");
    let stop_present = check(e, flag("SP"), "SP must be 0 or 1");
    let reading = check(e, energy(field("RV")), "Session information is invalid");
    let session = check(e, session_info(field("SI")), "Session information is invalid");
    let meter_type = check(e, integer("DT"), "DT must be an integer");
    let mut require = |condition: bool, error: &str| check(&mut errors, condition.then_some(()), error);
    require(!matches!((start, stop), (Some(start), Some(stop)) if stop < start),
            "Corrupt time information: CT must be greater than or equal to ST");
    require(billing_valid != Some(false), "Billing not possible. DCMeter error");
    require(stop_present == Some(true), "Charge session does not include the last data");
    let checksum = field("CS");
    require(checksum.len() == 8 && checksum.bytes().all(|b| b.is_ascii_hexdigit()), "CS must be exactly 8 hex characters");
    require(field("HW").encode_utf16().count() == 11, "HW must be exactly 11 characters");
    let key = public_key_hex(field("PK"));
    let signature = signature_components(field("SG"));
    errors.extend(key.as_ref().err().map(Error::to_string));
    errors.extend(signature.as_ref().err().map(Error::to_string));
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    let (key, (r, s)) = (key?, signature?);
    Ok(json!({
        "startTime": start.map(to_iso_string),
        "stopTime": stop.map(to_iso_string),
        "durationSeconds": seconds,
        "timeValid": time_valid,
        "billingValid": billing_valid,
        "chargingSessionCounter": counter.map(number),
        "stopPresent": stop_present,
        "readingValue": reading.map(Value::from),
        "readingUnit": "kWh",
        "session": session,
        "softwareChecksum": checksum.to_lowercase(),
        "hardwareSerial": field("HW"),
        "dcMeterType": meter_type.map(number),
        "publicKey": { "algorithm": "secp256r1", "format": "XY", "encoding": "hex", "value": key, "x": key[2..66], "y": key[66..] },
        "signature": { "algorithm": "ECC", "format": "RS", "r": r, "s": s },
    }))
}

/// The document without its frame, the part that is signed, and the fields.
fn split(text: &str) -> Result<(&str, &str, Object)> {
    let text = unframe(text);
    let Some(text) = text.find(PREFIX).map(|start| &text[start..]) else { bail!("Charging data is not valid") };
    let Some((payload, _)) = text.split_once("(SG:") else { bail!("No signature present in data tuple") };
    let Some(fields) = read_fields(text) else {
        match missing_fields(text) {
            missing if missing.is_empty() => bail!("Charging data is not valid"),
            missing => bail!("Missing fields in the data tuple: {}", missing.join(", ")),
        }
    };
    if fields.values().any(|value| value == "") {
        bail!("Missing fields in the data tuple");
    }
    Ok((text, payload, fields))
}

/// The `signedPayload` of a document and its `data`, which is `null` when a
/// field is invalid. The confirmations of vehicles refer to them.
pub(crate) fn parse_data_set(text: &str) -> Result<Value> {
    let (_, payload, fields) = split(text)?;
    Ok(json!({ "signedPayload": payload, "data": validate(&fields).ok() }))
}

/// Reads a document and verifies its signature.
fn read(text: &str) -> Result<Value> {
    let (text, payload, fields) = split(text)?;
    let data = validate(&fields)?;
    let key = data["publicKey"]["value"].clone();
    let hash = sha256(payload.as_bytes());
    let public_key = PublicKey::from_hex(Curve::Secp256r1, key.as_str().unwrap_or_default()).ok().filter(PublicKey::is_valid);
    let signature = Signature::from_json(Curve::Secp256r1, &data["signature"])?;
    let verified = public_key.as_ref().is_some_and(|key| key.verify(&hash, &signature));
    let status = if verified { VerificationResult::ValidSignature } else { VerificationResult::InvalidSignature };
    Ok(json!({
        "@context": "PCDF",
        "raw": text,
        "fields": fields,
        "signedPayload": payload,
        "hashAlgorithm": "SHA256",
        // Without a usable key nothing was compared with the hash.
        "hashValue": public_key.map(|_| to_hex(&hash)).unwrap_or_default(),
        "data": data,
        "publicKeyHex": key,
        "signatureHex": fields["SG"],
        "validationStatus": status.as_str(),
    }))
}

/// `public_keys` are the key files for the document. They can be of any kind,
/// but when there are some, one of them must be the key of the document.
pub(crate) fn parse(i18n: &I18n, document: &str, public_keys: &[&str]) -> Parsed {
    let is_key_of = |document: &Value| public_keys.iter().any(|key| public_key_hex(key).is_ok_and(|key| document["publicKeyHex"] == key.as_str()));
    match read(document) {
        Err(e) => Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, e.message())),
        Ok(document) if !public_keys.is_empty() && !is_key_of(&document) =>
            Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidPublicKey, "Wrong Public Key").with_certainty(1.0)),
        Ok(document) => parsed(i18n, record(&document)),
    }
}

fn record(document: &Value) -> Value {
    let data = &document["data"];
    let (start, stop, meter, key) = (&data["startTime"], &data["stopTime"], &data["hardwareSerial"], &document["publicKeyHex"]);
    let transaction = data["session"].str_at("transactionId").unwrap_or_default();
    let authorization = json!({ "@id": data["session"]["idTag"], "type": data["session"]["idTagType"] });
    let evse_id = "DE*GEF*EVSE*CHARGY*1";
    json!({
        "@id": format!("PCDF:{transaction}"),
        "@context": contexts::RECORD,
        "begin": start,
        "end": stop,
        "description": { "de": "Porsche Charging Data Format Ladevorgang", "en": "Porsche Charging Data Format charging session" },
        "contracts": [authorization],
        "pcdf": {
            "chargingSessionCounter": data["chargingSessionCounter"],
            "timeValid": data["timeValid"],
            "billingValid": data["billingValid"],
            "stopPresent": data["stopPresent"],
            "chargingDuration": data["durationSeconds"],
            "dcMeterType": data["dcMeterType"],
            "softwareChecksum": data["softwareChecksum"],
        },
        "chargingPools": [{
            "@id": "DE*GEF*POOL*CHARGY*1",
            "description": { "en": "GraphDefined CHARGY Virtual Charging Pool 1" },
            "chargingStations": [{
                "@id": "DE*GEF*STATION*CHARGY*1",
                "description": { "en": "GraphDefined CHARGY Virtual Charging Station 1" },
                "EVSEs": [{
                    "@id": evse_id,
                    "description": { "en": "GraphDefined CHARGY Virtual EVSE 1" },
                    "energyMeters": [{
                        "@id": meter,
                        "manufacturer": { "name": "Porsche" },
                        "model": { "name": if data.num_at("dcMeterType") == Some(0.0) { "PES DCMeter EU" } else { "Unknown DC Meter" } },
                        "firmware": { "checksum": data["softwareChecksum"] },
                        "signatureFormat": "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/PCDF+json",
                        "publicKeys": [{ "algorithm": "secp256r1", "encoding": "hex", "format": "XY", "value": key }],
                    }],
                }],
            }],
        }],
        "publicKeys": [{
            "@id": meter,
            "@context": "https://open.charging.cloud/contexts/publicKey+json",
            "subject": meter,
            "algorithm": "secp256r1",
            "encoding": "hex",
            "value": key,
            "certainty": 1,
        }],
        "chargingSessions": [{
            "@id": transaction,
            "@context": contexts::PCDF,
            "begin": start,
            "end": stop,
            "internalSessionId": number_to_string(data.num_at("chargingSessionCounter").unwrap_or_default()),
            "EVSEId": evse_id,
            "meterId": meter,
            "authorizationStart": authorization,
            "measurements": [{
                "energyMeterId": meter,
                "name": "ENERGY_TOTAL",
                "obis": PREFIX,
                "unit": data["readingUnit"],
                "scale": -3,
                "alreadyScaled": true,
                "signatureInfos": { "hash": "SHA256", "algorithm": "ECC", "curve": "secp256r1", "format": "DER", "encoding": "hex" },
                "values": [{
                    "timestamp": stop,
                    "value": data["readingValue"],
                    "statusMeter": STATUS,
                    "signatures": [data["signature"]],
                    "pcdfDocument": document,
                    "result": { "status": document["validationStatus"] },
                }],
            }],
        }],
        "certainty": 1,
    })
}

/// The status of a final reading. Documents without one are rejected.
const STATUS: &str = "G";

pub(crate) fn verify(verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin) -> SessionCryptoResult {
    use VerificationResult::*;
    // What the record says about the document is replaced by what the document
    // itself says.
    let mut documents = Vec::new();
    verify_readings(session, origin, |context| {
        let mut replace = |document| documents.push((context.measurement_index, context.index, document));
        let Some(stored) = context.reading.get("pcdfDocument").filter(|d| !d.is_null()) else {
            return CryptoResult::new(InvalidMeasurement).into();
        };
        let Some(raw) = stored.str_at("raw").filter(|raw| !raw.is_empty()) else {
            replace(with_status(stored, Unvalidated));
            return CryptoResult::new(Unvalidated).into();
        };
        let Ok(document) = read(raw) else {
            replace(with_status(stored, InvalidSignature));
            return CryptoResult::new(InvalidSignature).into();
        };
        let checked = compare(verifier, context, &document);
        replace(document);
        checked
    });
    for (measurement, index, document) in documents {
        session["measurements"][measurement]["values"][index]["pcdfDocument"] = document;
    }
    let mut statuses = session.items("measurements").flat_map(|m| m.items("values")).map(reading_status).peekable();
    let status = if statuses.peek().is_none() {
        SessionVerificationResult::InvalidSessionFormat
    } else {
        match statuses.find(|status| *status != Some(ValidSignature)) {
            None => SessionVerificationResult::ValidSignature,
            Some(Some(InvalidMeasurement)) => SessionVerificationResult::InvalidMeasurement,
            Some(Some(Unvalidated)) => SessionVerificationResult::Unvalidated,
            Some(_) => SessionVerificationResult::InvalidSignature,
        }
    };
    SessionCryptoResult::new(status).with_certainty(0.9)
}

/// Whether the reading is the one that the document signs.
fn compare(verifier: &Verifier<'_>, context: ReadingContext<'_>, document: &Value) -> Checked {
    let ReadingContext { measurement, reading, .. } = context;
    let data = &document["data"];
    let key = document.str_at("publicKeyHex").unwrap_or_default();
    let meter = verifier.devices.meter(measurement.str_at("energyMeterId").unwrap_or_default());
    let same_unit = measurement.get("unit") == data.get("readingUnit")
        && measurement.bool_at("alreadyScaled") == Some(true)
        && is_missing_or(measurement.get("scale"), SCALE)
        && !states_phenomena(measurement);
    let same_reading = measurement.str_at("obis") == Some(PREFIX)
        && reading.get("timestamp") == data.get("stopTime")
        && is_signed_meter(context.session, measurement, data.str_at("hardwareSerial").unwrap_or_default())
        && reading.str_at("statusMeter") == Some(STATUS)
        && same_decimal(reading.get("value"), data.get("readingValue"))
        && meter.into_iter().flat_map(|meter| meter.items("publicKeys")).filter_map(|key| key.str_at("value"))
            .all(|shown| public_key_hex(shown).is_ok_and(|shown| shown == key));

    let signed = document.str_at("validationStatus") == Some(VerificationResult::ValidSignature.as_str());
    let status = if signed { VerificationResult::ValidSignature } else { VerificationResult::InvalidSignature };
    let material = signed.then(|| SignatureMaterial::new(
        "PCDF", super::ecdsa_profile("secp256r1"), &from_hex(key).unwrap_or_default(),
        document.str_at("signedPayload").unwrap_or_default().as_bytes(),
    ));
    let result = CryptoResult::new(status)
        .with("hashValue", document["hashValue"].clone())
        .with("publicKey", key)
        .with("signature", data["signature"].clone());
    Checked { material, ..result.into() }.signed_by(data.str_at("hardwareSerial"), None).compared(verifier.i18n, same_unit, same_reading)
}

pub(crate) fn details(d: &Details<'_>, context: ReadingContext<'_>) -> Result<Value> {
    let text = |key: &str| context.reading.get("pcdfDocument").and_then(|d| d.str_at(key)).unwrap_or_default();
    Ok(json!({
        "intro": d.intro("PCDF", "ECDSA secp256r1 SHA256"),
        "plainText": { "kind": "text", "text": text("signedPayload") },
        "hashedPlainText": { "value": groups(text("hashValue")) },
        "publicKey": { "kind": "plain", "value": groups(text("publicKeyHex")) },
        "expectedSignature": { "kind": "plain", "value": groups(text("signatureHex")) },
        "signatureCheck": match reading_status(context.reading) {
            Some(VerificationResult::ValidSignature) => Some(d.badge(true, &d.i18n.localized("Valid signature"))),
            Some(VerificationResult::InvalidSignature) => Some(d.badge(false, &d.i18n.localized("Invalid signature"))),
            _ => None,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::super::testing::{failure, record, session, session_status, statuses};
    use super::*;
    use crate::Chargy;

    const VALID: &str = include_str!("../../tests/fixtures/pcdf/pcdf-valid-session-01.pcdf");

    #[test]
    fn fields_of_a_session() {
        let record = record(VALID);
        assert_eq!(session_status(&record), "ValidSignature");
        assert_eq!(record.json["@id"], "PCDF:TX-20250415-00042");
        assert_eq!(record.json["begin"], "2025-04-15T08:30:15.000Z");
        assert_eq!(record.json["pcdf"]["chargingDuration"], 3810);
        let reading = &session(&record)["measurements"][0]["values"][0];
        assert_eq!((&reading["value"], &reading["statusMeter"]), (&json!("12.345"), &json!("G")));
        let details = Chargy::new(["en"]).reading_details(&record, 0, 0, 0).unwrap();
        assert_eq!(details["plainText"]["text"], VALID.split("(SG:").next().unwrap());
    }

    #[test]
    fn frames() {
        let valid = VALID.trim();
        for text in [format!("\"{valid}\""), format!("\u{2}{valid}\u{3}"), format!(" \"\u{2}{valid}\u{3}\" \r\n")] {
            assert!(is_pcdf(&text));
            assert_eq!(session_status(&record(&text)), "ValidSignature");
        }
        assert!(!is_pcdf("(ST:1)") && !is_pcdf("\"") && !is_pcdf(""));
    }

    #[test]
    fn a_changed_document_has_no_valid_signature() {
        let record = record(&VALID.replace("0012.345", "0012.346"));
        assert_eq!(statuses(&record), [VerificationResult::InvalidSignature]);
        assert_eq!(session_status(&record), "InvalidSignature");
    }

    #[test]
    fn a_changed_reading_is_not_the_signed_one() {
        let original = record(VALID).json;
        for (key, value) in [("value", "99"), ("timestamp", "2025-04-15T09:17:46.000Z"), ("statusMeter", "E")] {
            let mut changed = original.clone();
            changed["chargingSessions"][0]["measurements"][0]["values"][0][key] = value.into();
            assert_eq!(session_status(&record(&changed.to_string())), "InvalidMeasurement", "{key}");
        }
        let mut changed = original.clone();
        let document = &mut changed["chargingSessions"][0]["measurements"][0]["values"][0]["pcdfDocument"];
        document["raw"] = document["raw"].as_str().unwrap().replace("0012.345", "0099.000").into();
        // Its former status stays in the record, but does not count.
        assert_eq!(document["validationStatus"], "ValidSignature");
        assert_eq!(session_status(&record(&changed.to_string())), "InvalidSignature");
    }

    #[test]
    fn invalid_fields() {
        for (from, to, message) in [
            ("(TV:1)", "", "Missing fields in the data tuple: TV"),
            ("(TV:1)(BV:1)", "(BV:1)(TV:1)", "Charging data is not valid"),
            ("(TV:1)", "(TV:)", "Missing fields in the data tuple"),
            ("(SG:", "(XX:", "No signature present in data tuple"),
            ("ST:2504", "ST:2513", "Corrupt time information: ST"),
            ("ST:250415", "ST:250230", "Corrupt time information: ST"),
            ("CT:2504", "CT:2404", "Corrupt time information: CT must be greater than or equal to ST"),
            ("(BV:1)", "(BV:0)", "Billing not possible. DCMeter error"),
            ("(SP:1)", "(SP:0)", "Charge session does not include the last data"),
            ("0012.345*kWh", "12.345*kWh", "Session information is invalid"),
            ("(PK:04", "(PK:03", "Invalid public key format"),
            ("(SG:30", "(SG:31", "Invalid signature"),
            ("(CS:9f3a72c1)(HW:98765432109)", "(CS:9f)(HW:1)", "CS must be exactly 8 hex characters; HW must be exactly 11 characters"),
        ] {
            assert!(VALID.contains(from));
            assert_eq!(failure(&VALID.replacen(from, to, 1)), (SessionVerificationResult::InvalidSessionFormat, message.to_string()));
        }
    }

    #[test]
    fn a_separate_key_has_to_match() {
        let key = VALID.split("(PK:").nth(1).unwrap().split(')').next().unwrap();
        let parse = |key: &str| parse(&I18n::new(["en"]), VALID, &[key]);
        assert!(matches!(parse(&format!("{DER_KEY_PREFIX}{key}")), Parsed::Record(_)));
        let other = format!("{}00", &key[..128]);
        assert!(matches!(parse(&other), Parsed::Failed(result) if result.status == SessionVerificationResult::InvalidPublicKey));
        // Key files can be of any kind.
        assert!(matches!(parse("12"), Parsed::Failed(result) if result.status == SessionVerificationResult::InvalidPublicKey));
    }

    #[test]
    fn lenient_signature_encoding() {
        assert_eq!(signature_components("3006020100020101").unwrap(), ("0".into(), "01".into()));
        assert_eq!(signature_components("308109 028200020080 0201ff").unwrap(), ("80".into(), "ff".into()));
        for hex in [
            "", "3", "30", "3006020100", "30060201000201010", "300602010002010100", "3080", "3083000006020100020101", "300402000200",
        ] {
            assert!(signature_components(hex).is_err(), "{hex}");
        }
    }
}
