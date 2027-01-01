/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The XML documents of MENNEKES. Their meters sign the 320 bytes of an EDL40
//! data set with ECDSA on secp192r1 and a SHA-256 hash that is cut to 192 bits.

use super::{combine, contexts, parsed, reading_status, verify_complete_series, verify_ecdsa, Checked, Details, ReadingContext};
use super::signed_readings::{fits_hex, fits_signed, fits_time32, fits_unsigned, is_missing_or, is_signed_meter, replaces_signed_unit};
use super::{Rejection, Verifier};
use crate::bytes::{from_hex, sha256, to_hex, to_int32, SignedBuffer};
use crate::crypto::{Curve, PublicKey};
use crate::decimal::Decimal;
use crate::display::groups;
use crate::error::{bail, Error, Result};
use crate::i18n::I18n;
use crate::json::{json, number, number_to_string, text_of, JsonExt, ObjectBuilder, Value};
use crate::model::{
    CryptoResult, Issue, Level, Parsed, SessionCryptoResult, SessionOrigin, SessionVerificationResult, SignatureMaterial,
    VerificationResult,
};
use crate::obis::measurement_name;
use crate::time::{parse_instant, Offset};
use crate::xml::{child, elements, trimmed_text, Document, Node};

const OBIS: &str = "1-0:1.17.0*255";
/// Watt hours in the code list of DLMS.
const UNIT: u8 = 30;
/// The largest integer that a number in JSON holds exactly.
const MAX_VALUE: i64 = (1 << 53) - 1;

pub(crate) fn parse(i18n: &I18n, document: &Document<'_>) -> Parsed {
    let root = document.root_element();
    let processes: Vec<_> = match root.tag_name().name() {
        "ChargingProcess" => vec![root],
        "Billing" => elements(root, "ChargingProcess").collect(),
        _ => Vec::new(),
    };
    let processes = processes.into_iter().enumerate().map(|(index, process)| parse_process(process, index + 1));
    match processes.collect::<Result<Vec<_>>>() {
        Ok(processes) => parsed_record(i18n, processes),
        Err(e) => Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, &format!("Exception occured: {e}"))),
    }
}

fn parsed_record(i18n: &I18n, processes: Vec<(Value, Value)>) -> Parsed {
    let (stations, sessions): (Vec<_>, Vec<_>) = processes.into_iter().unzip();
    let (Some(first), Some(last)) = (sessions.first(), sessions.last()) else {
        return Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, "UnknownOrInvalidChargingSessionFormat"));
    };
    parsed(i18n, json!({
        "@id": first["@id"],
        "@context": contexts::RECORD,
        "begin": first["begin"],
        "end": last["end"],
        "description": { "de": "Alle Ladevorgaenge", "en": "All charging sessions" },
        "contract": { "@id": first["authorizationStart"]["@id"] },
        "chargingPools": [{
            "@id": "DE*GEF*POOL*MENNEKES*1",
            "description": { "en": "Mennekes EDL40 charging pool" },
            "chargingStations": stations,
        }],
        "chargingSessions": sessions,
        "certainty": 1,
        "status": Value::from(SessionVerificationResult::Unvalidated),
    }))
}

fn text(parent: Node<'_, '_>, name: &str) -> Option<String> {
    trimmed_text(child(parent, name))
}

fn required(parent: Node<'_, '_>, name: &str) -> Result<String> {
    text(parent, name).ok_or_else(|| Error::new(format!("Missing Mennekes XML text: {name}")))
}

fn required_hex(parent: Node<'_, '_>, name: &str) -> Result<String> {
    Ok(clean(&required(parent, name)?))
}

fn required_number(parent: Node<'_, '_>, name: &str) -> Result<f64> {
    required(parent, name)?.parse().ok().filter(|n: &f64| n.is_finite())
        .ok_or_else(|| Error::new(format!("Invalid Mennekes numeric XML text: {name}")))
}

fn clean(hex: &str) -> String {
    hex.split_whitespace().collect()
}

/// The charging station and the session of a `ChargingProcess`.
fn parse_process(process: Node<'_, '_>, position: usize) -> Result<(Value, Value)> {
    let meter = required_hex(process, "ServerId")?;
    let public_key = required_hex(process, "PublicKey")?;
    let evse = text(process, "MeteringPoint").unwrap_or_else(|| format!("DE*GEF*EVSE*MENNEKES*{position}"));
    let address = child(process, "SiteAddress").map(|address| ObjectBuilder::new()
        .set("@context", "https://open.charging.cloud/contexts/address+json")
        .set("country", "DE")
        .set("postalCode", text(address, "ZipCode").unwrap_or_default())
        .opt("street", text(address, "Street"))
        .set("city", text(address, "Town").unwrap_or_default()).build());
    let customer = required_hex(process, "CustomerIdent")?;
    let customer_time = required(process, "TimestampCustomerIdent")?;
    let measurement = |name| child(process, name).ok_or_else(|| Error::new(format!("Missing Mennekes XML element: {name}")));
    let (start, scale) = parse_reading(measurement("MeasurementStart")?)?;
    let (end, _) = parse_reading(measurement("MeasurementEnd")?)?;
    let page = |reading: &Value| text_of(reading.get("paginationId")).unwrap_or_default();
    let id = format!("{meter}-{}-{}", page(&start), page(&end));

    let station = ObjectBuilder::new()
        .set("@id", format!("DE*GEF*STATION*MENNEKES*{position}"))
        .set("description", json!({ "en": "Mennekes EDL40 charging station" }))
        .set("manufacturer", json!({ "name": "MENNEKES" }))
        .opt("address", address)
        .set("EVSEs", json!([{
            "@id": evse,
            "energyMeters": [{
                "@id": meter,
                "manufacturer": { "name": "MENNEKES" },
                "signatureFormat": "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/MennekesCrypt01",
                "publicKeys": [{ "value": public_key, "algorithm": "secp192r1", "format": "XY", "encoding": "hex" }],
            }],
        }])).build();
    let session = json!({
        "@id": id,
        "@context": contexts::MENNEKES,
        "begin": start["timestamp"],
        "end": end["timestamp"],
        "internalSessionId": id,
        "EVSEId": evse,
        "meterId": meter,
        "authorizationStart": { "@id": customer, "timestamp": customer_time },
        "measurements": [{
            "energyMeterId": meter,
            "@context": "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/MennekesCrypt01+json",
            "name": measurement_name(OBIS),
            "obis": OBIS,
            "unit": "Wh",
            "unitEncoded": UNIT,
            "scale": number(scale),
            "serverId": meter,
            "publicKey": public_key,
            "customerIdent": customer,
            "timestampCustomerIdent": customer_time,
            "signatureInfos": {
                "hash": "SHA256", "hashTruncation": 24, "algorithm": "ECC", "curve": "secp192r1", "format": "RS", "encoding": "hex",
            },
            "values": [start, end],
        }],
    });
    Ok((station, session))
}

/// A reading and its scale.
fn parse_reading(node: Node<'_, '_>) -> Result<(Value, f64)> {
    let original = required_hex(node, "Signature")?;
    let part = |from: usize, to: usize| original.chars().skip(from).take(to - from).collect::<String>();
    // Two bytes of the event log may follow the 48 bytes of the signature.
    let signature = if original.chars().count() == 100 { part(0, 96) } else { original.clone() };
    let events = required_number(node, "EventCounter")?;
    let status = required_number(node, "MeterStatus")?;
    let reading = ObjectBuilder::new()
        .set("timestamp", required(node, "Timestamp")?)
        .set("value", Decimal::from_f64(required_number(node, "Value")?)?)
        .set("statusMeter", number_to_string(status))
        .set("secondsIndex", number(required_number(node, "SecondIndex")?))
        .set("paginationId", number(required_number(node, "Pagination")?))
        .set("logBookIndex", number_to_string(events))
        .set("eventCounter", number(events))
        .set("meterStatusNumber", number(status))
        .set("originalSignature", original.as_str())
        .opt("timestampCustomerIdent", text(node, "TimestampCustomerIdent"))
        .set("signatures", json!([{ "algorithm": "ECC", "format": "RS", "value": signature, "r": part(0, 48), "s": part(48, 96) }]))
        .set("errors", json!([]))
        .set("warnings", json!([])).build();
    Ok((reading, required_number(node, "Scaler")?))
}

pub(crate) fn verify(verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin) -> SessionCryptoResult {
    verify_complete_series(session, origin, |context| {
        verify_reading(verifier, context)
            .compared(verifier.i18n, shows_signed_descriptor(context.measurement), shows_signed_fields(context))
    });
    let mut status = None;
    for measurement in session.get_mut("measurements").and_then(Value::as_array_mut).into_iter().flatten() {
        let readings = measurement.items("values");
        status = combine(status, if readings.len() < 2 {
            SessionVerificationResult::AtLeastTwoMeasurementsRequired
        } else if !readings.clone().all(|reading| reading_status(reading) == Some(VerificationResult::ValidSignature)) {
            SessionVerificationResult::InvalidSignature
        } else {
            let mut result = CryptoResult::new(VerificationResult::ValidSignature);
            result.errors = contradictions(verifier.i18n, measurement);
            let consistent = result.errors.is_empty();
            if !consistent {
                result.status = VerificationResult::InvalidMeasurement;
            }
            measurement["verificationResult"] = result.to_json();
            if consistent { SessionVerificationResult::ValidSignature } else { SessionVerificationResult::InvalidMeasurement }
        });
    }
    SessionCryptoResult::new(status.unwrap_or(SessionVerificationResult::UnknownSessionFormat)).with_certainty(0.5)
}

/// Start and end are signed one by one, so valid signatures do not prove that
/// they belong together.
fn contradictions(i18n: &I18n, measurement: &Value) -> Vec<Issue> {
    let mut readings = measurement.items("values");
    let (Some(start), Some(end)) = (readings.next(), readings.next_back()) else { return Vec::new() };
    let decimal = |reading: &Value| Decimal::from_json(&reading["value"]).ok();
    let increases = start.num_at("paginationId").zip(end.num_at("paginationId")).is_some_and(|(start, end)| start < end);
    [
        (start.get("eventCounter") != end.get("eventCounter"), "Event counter mismatch."),
        (!increases, "Pagination must increase from start to end."),
        (decimal(start) > decimal(end), "Meter value must not decrease."),
    ].into_iter().filter(|(found, _)| *found).map(|(_, message)| Issue::new(i18n.multilanguage(message), Level::High)).collect()
}

/// Whether OBIS code, unit and scale shown are the signed ones. The format
/// fixes code and unit, so other ones would not change the signed bytes.
fn shows_signed_descriptor(measurement: &Value) -> bool {
    measurement.str_at("obis") == Some(OBIS)
        && (!measurement.has("unit") || measurement.str_at("unit") == Some("Wh"))
        && is_missing_or(measurement.get("unitEncoded"), UNIT.into())
        && fits_signed(measurement.get("scale"), 8)
        && !replaces_signed_unit(measurement)
}

/// Whether the signed fields hold everything that is shown.
fn shows_signed_fields(context: ReadingContext<'_>) -> bool {
    let ReadingContext { measurement, reading, .. } = context;
    let meter = clean(measurement.str_at("serverId").unwrap_or_default());
    let signature = clean(reading.str_at("originalSignature").unwrap_or_default());
    let events = reading.num_at("eventCounter");
    let signed_events = signature.get(96..).and_then(|hex| u16::from_str_radix(hex, 16).ok());
    let same = |shown: &str, signed: &str| !reading.has(shown) || text_of(reading.get(shown)) == text_of(reading.get(signed));
    is_signed_meter(context.session, measurement, &meter)
        && fits_hex(Some(&meter.as_str().into()), 10)
        && fits_time32(reading.get("timestamp"))
        && fits_time32(customer_time(context))
        && (!reading.has("secondsIndex") || fits_unsigned(reading.get("secondsIndex"), 32))
        && fits_unsigned(reading.get("paginationId"), 32)
        && fits_unsigned(reading.get("eventCounter"), 16)
        && signed_events.is_none_or(|signed| events == Some(signed.into()))
        && Decimal::from_json(&reading["value"]).is_ok_and(|value| value.is_integer() && !value.is_negative() && value <= MAX_VALUE.into())
        // Stations state up to 32 bits of the meter status, but only the lowest
        // byte is signed. The original file does not prove the other bits either.
        && same("statusMeter", "meterStatusNumber")
        && same("logBookIndex", "eventCounter")
}

fn verify_reading(verifier: &Verifier<'_>, context: ReadingContext<'_>) -> Checked {
    let ReadingContext { measurement, reading, .. } = context;
    let mut result = CryptoResult::new(VerificationResult::InvalidSignature);
    for (name, value) in [
        ("serverId", measurement.get("serverId")),
        ("publicKey", measurement.get("publicKey")),
        ("publicKeyFormat", Some(&json!("XY"))),
        ("signature", reading.items("signatures").next()),
        ("timestamp", reading.get("timestamp")),
        ("customerIdent", measurement.get("customerIdent")),
        ("timestampCustomerIdent", customer_time(context)),
    ] {
        if let Some(value) = value {
            result.details.insert(name.into(), value.clone());
        }
    }
    result.details.insert("obis".into(), OBIS.into());
    result.details.insert("unitEncoded".into(), UNIT.to_string().into());
    for (name, value) in [
        ("meterStatus", reading.get("meterStatusNumber")),
        ("secondsIndex", reading.get("secondsIndex")),
        ("pagination", reading.get("paginationId")),
        ("scaler", measurement.get("scale")),
        ("value", reading.get("value")),
    ] {
        result.details.insert(name.into(), text_of(value).unwrap_or_default().into());
    }
    let Some(meter) = verifier.devices.meter(measurement.str_at("energyMeterId").unwrap_or_default()) else {
        result.status = VerificationResult::EnergyMeterNotFound;
        return result.into();
    };
    let Some(key) = meter.items("publicKeys").next() else {
        result.status = VerificationResult::PublicKeyNotFound;
        return result.into();
    };
    let message = match signed_data(context) {
        Ok(message) => message,
        Err(e) => {
            return Rejection::new(VerificationResult::InvalidSignature, "Verification_UnexpectedError", Some(e.to_string()))
                .of(verifier.i18n, result);
        }
    };
    let mut hash = sha256(&message);
    hash.truncate(24);
    result.details.insert("signedData".into(), to_hex(&message).into());
    result.details.insert("logBytes".into(), to_hex(&message[39..41]).into());
    result.details.insert("hashValue".into(), to_hex(&hash).into());

    let key = clean(key.str_at("value").unwrap_or_default());
    let checked = if key.chars().count() == 96 {
        verify_ecdsa(PublicKey::from_hex(Curve::Secp192r1, &format!("04{key}")),
                     reading.items("signatures").next().unwrap_or(&Value::Null), &hash)
    } else {
        Err(Rejection::new(VerificationResult::InvalidPublicKey, "Verification_PublicKeyDecodingFailed", None))
    };
    match checked {
        Err(rejection) => rejection.of(verifier.i18n, result),
        Ok(key) => {
            result.status = VerificationResult::ValidSignature;
            let material = SignatureMaterial::new("Mennekes", "ECDSA-secp192r1-SHA256", key.as_bytes(), &message);
            Checked { material: Some(material), ..result.into() }.signed_by(measurement.str_at("serverId"), None)
        }
    }
}

fn customer_time<'a>(context: ReadingContext<'a>) -> Option<&'a Value> {
    let time = |value: &'a Value| value.get("timestampCustomerIdent").filter(|time| !time.is_null());
    time(context.reading).or_else(|| time(context.measurement))
}

/// Local time as the meter signs it. Without an offset it is the stated time.
fn local_time(timestamp: Option<&Value>) -> Result<f64> {
    let text = timestamp.and_then(Value::as_str).unwrap_or_default();
    let instant = parse_instant(text).filter(|_| text.trim() == text)
        .ok_or_else(|| Error::new(format!("Invalid Mennekes timestamp: {text}")))?;
    let offset = match instant.offset {
        Offset::Minutes(minutes) if text.rfind(':') == Some(text.len() - 3) => minutes * 60,
        _ => 0,
    };
    Ok((instant.unix_seconds() + offset) as f64)
}

/// The lowest bytes of an integer, least significant byte first.
fn little_endian<const N: usize>(value: f64) -> Result<[u8; N]> {
    if value.fract() != 0.0 {
        bail!("Expected an integer");
    }
    // A double beyond this limit ends with more than 64 zero bits.
    let value = if value.abs() < 1e38 { value as i128 } else { 0 };
    let mut bytes = [0; N];
    bytes.iter_mut().zip(value.to_le_bytes()).for_each(|(to, from)| *to = from);
    Ok(bytes)
}

fn signed_data(context: ReadingContext<'_>) -> Result<Vec<u8>> {
    let ReadingContext { measurement, reading, .. } = context;
    let hex = |parent: &Value, name: &str| from_hex(parent.str_at(name).ok_or_else(|| Error::new(format!("Missing {name}")))?);
    let number = |parent: &Value, name: &str| parent.num_at(name).ok_or_else(|| Error::new(format!("Missing {name}")));

    let signature = hex(reading, "originalSignature")?;
    let events = match signature.get(48..) {
        Some([]) => {
            let [low, high] = little_endian(number(reading, "eventCounter")?)?;
            [high, low]
        }
        Some(&[first, second]) => [first, second],
        _ => bail!("Mennekes signatures must contain 48 or 50 bytes!"),
    };
    let meter = hex(measurement, "serverId")?;
    let meter = meter.get(..10).ok_or_else(|| Error::new("Not enough bytes for Mennekes signature field!"))?;
    let customer = hex(measurement, "customerIdent")?;
    if customer.len() > 128 {
        bail!("Mennekes CustomerIdent must not exceed 128 bytes!");
    }
    let value = Decimal::from_json(&reading["value"])?.to_f64();

    let mut data = SignedBuffer::new(320);
    data.set_bytes(meter, 0)?;
    data.set_bytes(&little_endian::<4>(local_time(reading.get("timestamp"))?)?, 10)?;
    data.set_bytes(&[to_int32(number(reading, "meterStatusNumber")?) as u8], 14)?;
    data.set_bytes(&little_endian::<4>(number(reading, "secondsIndex")?)?, 15)?;
    data.set_bytes(&little_endian::<4>(number(reading, "paginationId")?)?, 19)?;
    data.set_hex("0100011100ff", 23, false)?;
    data.set_bytes(&[UNIT, to_int32(number(measurement, "scale")?) as u8], 29)?;
    data.set_bytes(&little_endian::<8>(value)?, 31)?;
    data.set_bytes(&events, 39)?;
    data.set_bytes(&customer, 41)?;
    data.set_bytes(&little_endian::<4>(local_time(customer_time(context))?)?, 169)?;
    Ok(data.as_bytes().to_vec())
}

pub(crate) fn details(d: &Details<'_>, context: ReadingContext<'_>) -> Result<Value> {
    let result = &context.reading["result"];
    let localized = |text: &str, note: &str| format!("{} ({note})", d.i18n.localized(text));
    let grouped = |name: &str| groups(result.str_at(name).unwrap_or_default());
    let part = |name: &str| result["signature"].str_at(name).filter(|part| !part.is_empty()).map(|part| groups(&part.to_lowercase()));
    let header = localized("Expected signature", "rs, hex");
    let valid = reading_status(context.reading) == Some(VerificationResult::ValidSignature);
    Ok(json!({
        "intro": d.intro("MennekesCrypt01", "Mennekes EDL40"),
        "plainText": { "kind": "text", "header": localized("Plain text", "320 Bytes, hex"), "text": grouped("signedData") },
        "hashedPlainText": { "header": localized("Hashed plain text", "SHA256 cropped to 24 Bytes, hex"), "value": grouped("hashValue") },
        "publicKey": { "header": localized("Public Key", "secp192r1, xy, hex"), "kind": "plain", "value": grouped("publicKey") },
        "expectedSignature": match (part("r"), part("s")) {
            (Some(r), Some(s)) => json!({ "header": header, "kind": "rs", "r": r, "s": s }),
            _ => json!({ "header": header, "kind": "plain", "value": "" }),
        },
        "signatureCheck": d.badge(valid, &d.i18n.localized(if valid { "Valid signature" } else { "Invalid signature" })),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Chargy, InputFile, Outcome, Record};

    const FIRST: &str = include_str!("../../tests/fixtures/Mennekes/test1.xml");
    const SECOND: &str = include_str!("../../tests/fixtures/Mennekes/test2.xml");

    fn verify(text: &str) -> Record {
        match Chargy::new(["en"]).verify(&[InputFile::new("mennekes.xml", text)]) {
            Outcome::Record(record) => record,
            other => panic!("{other:?}"),
        }
    }

    fn statuses(text: &str) -> Vec<SessionVerificationResult> {
        verify(text).sessions().map(|session| session.status()).collect()
    }

    #[test]
    fn valid_documents() {
        for text in [FIRST, SECOND] {
            assert_eq!(statuses(text), [SessionVerificationResult::ValidSignature]);
        }
        let record = verify(FIRST);
        let session = &record.json["chargingSessions"][0];
        assert_eq!(session["@id"], "0901454D4800005BAE2F-25-26");
        assert_eq!(session["EVSEId"], "DE*PWC*E00003*005");
        let result = &session["measurements"][0]["values"][0]["result"];
        let data = from_hex(result.str_at("signedData").unwrap()).unwrap();
        assert_eq!(data.len(), 320);
        assert_eq!(to_hex(&data[..10]), "0901454d4800005bae2f");
        assert_eq!(data[10..14], 1_536_063_734u32.to_le_bytes(), "local time");
        assert_eq!(data[31..39], 519_116u64.to_le_bytes());
        assert_eq!(to_hex(&data[41..45]), "874ad0fe");
    }

    #[test]
    fn all_processes_of_a_billing() {
        let status = statuses(&format!("<Billing>{FIRST}{FIRST}</Billing>"));
        assert_eq!(status, [SessionVerificationResult::ValidSignature; 2]);
    }

    #[test]
    fn altered_documents() {
        for (from, to) in [
            ("<Value>519116", "<Value>519117"), ("<Scaler>-1", "<Scaler>0"), ("<Pagination>25", "<Pagination>24"),
            ("<CustomerIdent>874AD0FE", "<CustomerIdent>874AD0FF"), ("2018-09-04T12:22:14+02:00", "2018-09-04T12:22:15+02:00"),
            ("<Value>519116", "<Value>519116.5"),
        ] {
            assert!(FIRST.contains(from));
            assert_eq!(statuses(&FIRST.replacen(from, to, 1)), [SessionVerificationResult::InvalidSignature], "{to}");
        }
    }

    #[test]
    fn valid_signatures_in_the_wrong_order() {
        let swapped = FIRST.replace("MeasurementStart>", "Other>").replace("MeasurementEnd>", "MeasurementStart>")
            .replace("Other>", "MeasurementEnd>");
        let record = verify(&swapped);
        let result = &record.json["chargingSessions"][0]["measurements"][0]["verificationResult"];
        assert_eq!(record.sessions().next().unwrap().status(), SessionVerificationResult::InvalidMeasurement);
        assert_eq!(result.items("errors").len(), 2, "{result}");
    }

    #[test]
    fn integers_are_cut_like_the_meter_does() {
        assert_eq!(little_endian::<2>(-2.0).unwrap(), [0xfe, 0xff]);
        assert_eq!(little_endian::<8>(1e300).unwrap(), [0; 8]);
        assert!(little_endian::<8>(0.5).is_err() && little_endian::<8>(f64::NAN).is_err());
    }

    #[test]
    fn fields_of_the_second_document() {
        let record = verify(SECOND);
        let reading = &record.json["chargingSessions"][0]["measurements"][0]["values"][1];
        assert_eq!(record.json["chargingSessions"][0]["measurements"][0]["scale"], -1);
        for (member, value) in [
            ("timestamp", json!("2018-09-04T12:26:45+02:00")), ("eventCounter", json!(8)), ("meterStatusNumber", json!(65800)),
            ("value", json!("520535")), ("paginationId", json!(26)), ("secondsIndex", json!(74921)),
        ] {
            assert_eq!(crate::json::text_of(reading.get(member)), crate::json::text_of(Some(&value)), "{member}: {reading}");
        }
    }

    #[test]
    fn meters_and_keys() {
        let original = verify(FIRST).json;
        let statuses = |change: fn(&mut Value)| {
            let mut record = original.clone();
            change(record.pointer_mut("/chargingPools/0/chargingStations/0/EVSEs/0/energyMeters/0").unwrap());
            let record = verify(&record.to_string());
            let session = &record.json["chargingSessions"][0];
            let valid = Chargy::new(["en"]).reading_details(&record, 0, 0, 0).unwrap()["signatureCheck"]["valid"].clone();
            assert_eq!(valid, session["verificationResult"]["status"] == "ValidSignature");
            session["measurements"][0]["values"][0]["result"]["status"].as_str().unwrap().to_string()
        };
        assert_eq!(statuses(|_| ()), "ValidSignature");
        assert_eq!(statuses(|meter| meter["publicKeys"][0]["value"] = "aabb".into()), "InvalidPublicKey");
        assert_eq!(statuses(|meter| meter["publicKeys"] = json!([])), "PublicKeyNotFound");
        assert_eq!(statuses(|meter| meter["@id"] = "other".into()), "EnergyMeterNotFound");
    }

    #[test]
    fn other_documents() {
        for text in ["<Billing/>", "<NotMennekes/>", "<Billing><Other/></Billing>"] {
            assert!(!matches!(Chargy::new(["en"]).verify(&[InputFile::new("mennekes.xml", text)]), Outcome::Record(_)), "{text}");
        }
    }
}
