/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! EMH eHZ meters: 320 bytes with ECDSA on secp192r1 and a SHA-256 hash that
//! is cut to 192 bits.

use super::{all_readings_valid, contexts, verify_complete_series, Checked, Details, MeterSignature, ReadingContext, Verifier};
use super::signed_readings::{fits_hex, fits_text, fits_time32, fits_unsigned, is_signed_meter, is_unit_of_code, shows_signed_unit};
use crate::bytes::{pad_hex, sha256, SignedBuffer};
use crate::crypto::Curve;
use crate::decimal::Decimal;
use crate::display::{groups, hex_to_binary};
use crate::energy::emh_unit_matches;
use crate::error::{bail, Error, Result};
use crate::json::{json, text_of, JsonExt, Value};
use crate::model::{CryptoResult, SessionCryptoResult, SessionOrigin, SessionVerificationResult, VerificationResult};
use crate::obis::{is_whole_obis, obis_to_hex};

pub(crate) fn verify(verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin) -> SessionCryptoResult {
    verify_complete_series(session, origin, |context| {
        let ReadingContext { measurement, reading, .. } = context;
        let unit = reading.get("emhUnit").and_then(|unit| unit.get("unit"));
        let shows_unit = shows_signed_unit(measurement) && is_unit_of_code(unit, measurement.get("unitEncoded"));
        verify_reading(verifier, context).compared(verifier.i18n, shows_unit, shows_signed_fields(context))
    });
    SessionCryptoResult::new(all_readings_valid(session).unwrap_or(SessionVerificationResult::UnknownSessionFormat)).with_certainty(1.0)
}

/// Whether the signed fields hold everything that is shown.
fn shows_signed_fields(ReadingContext { session, measurement, reading, .. }: ReadingContext<'_>) -> bool {
    let meter = measurement.str_at("energyMeterId").unwrap_or_default();
    let start = |key: &str| session.get("authorizationStart").and_then(|start| start.get(key));
    fits_hex(measurement.get("energyMeterId"), 10)
        && is_signed_meter(session, measurement, meter)
        && fits_time32(reading.get("timestamp"))
        && fits_hex(reading.get("infoStatus"), 1)
        && fits_unsigned(reading.get("secondsIndex"), 32)
        && fits_hex(reading.get("paginationId"), 4)
        && measurement.str_at("obis").is_some_and(is_whole_obis)
        && fits_hex(reading.get("logBookIndex"), 2)
        && (session.str_at("@context") == Some(contexts::EDL_XML) || fits_text(start("@id"), 128))
        && start("timestamp").is_none_or(|time| fits_time32(Some(time)))
}

/// A number that fits into the byte the meter signs. Anything else would be
/// truncated and could still match the signature.
pub(super) fn byte_field(value: Option<&Value>, default: Option<f64>, min: f64, max: f64) -> Option<f64> {
    let number = match value {
        None => default,
        Some(value) => value.as_f64(),
    }?;
    (number.fract() == 0.0 && (min..=max).contains(&number)).then_some(number)
}

fn verify_reading(verifier: &Verifier<'_>, context: ReadingContext<'_>) -> Checked {
    let invalid = CryptoResult::new(VerificationResult::InvalidMeasurement);
    if !emh_unit_matches(context.reading, context.measurement) {
        let mut result = invalid;
        result.errors.push(verifier.i18n.error("Verification_UnitDescriptorMismatch", None));
        return result.into();
    }
    let (Some(unit), Some(scale)) = (
        byte_field(context.measurement.get("unitEncoded"), Some(0.0), 0.0, 255.0),
        byte_field(context.measurement.get("scale"), None, -128.0, 127.0),
    ) else {
        return invalid.into();
    };
    match signed_data(context, unit, scale) {
        Ok((buffer, result)) => {
            let mut hash = sha256(buffer.as_bytes());
            hash.truncate(24);
            verifier.check_meter_signature(context, result, MeterSignature {
                curve: Curve::Secp192r1, profile: "EMHCrypt01", message: buffer.as_bytes(), hash,
            })
        }
        Err(e) => {
            let mut result = invalid;
            result.errors.push(verifier.i18n.error("Verification_UnexpectedError", Some(e.to_string())));
            result.into()
        }
    }
}

fn signed_data(context: ReadingContext<'_>, unit: f64, scale: f64) -> Result<(SignedBuffer, CryptoResult)> {
    let ReadingContext { session, measurement, reading, .. } = context;
    let text = |key: &str| reading.str_at(key).ok_or_else(|| Error::new(format!("Missing {key}")));
    let start = session.get("authorizationStart");
    let authorization = start.and_then(|a| a.str_at("@id")).unwrap_or_default();
    let binary = session.str_at("@context") == Some(contexts::EDL_XML);
    if binary && (authorization.len() != 256 || !crate::bytes::is_hex(authorization)) {
        bail!("Expected the complete EDL authorization field");
    }
    let timestamp = reading.str_at("timestamp");
    let value = Decimal::from_json(reading.get("value").unwrap_or(&Value::Null))?;
    let authorized_at = match start.and_then(|a| a.get("timestamp")).filter(|time| !time.is_null()) {
        Some(time) => time.as_str(),
        None => timestamp,
    };
    let mut b = SignedBuffer::new(320);
    let result = CryptoResult::new(VerificationResult::InvalidSignature)
        .with("meterId", b.set_hex(measurement.str_at("energyMeterId").unwrap_or_default(), 0, false)?)
        .with("timestamp", b.set_timestamp32(timestamp, 10, true)?)
        .with("infoStatus", b.set_hex(text("infoStatus")?, 14, false)?)
        .with("secondsIndex", b.set_u32(reading.num_at("secondsIndex").unwrap_or(0.0), 15, true)?)
        .with("paginationId", b.set_hex(&text_of(reading.get("paginationId")).unwrap_or_default(), 19, true)?)
        .with("obis", b.set_hex(&obis_to_hex(measurement.str_at("obis").unwrap_or_default()), 23, false)?)
        .with("unitEncoded", b.set_i8(unit, 29)?)
        .with("scale", b.set_i8(scale, 30)?)
        .with("value", b.set_u64_decimal(&value, 31, true)?)
        .with("logBookIndex", b.set_hex(text("logBookIndex")?, 39, false)?)
        .with("authorizationStart", if binary { b.set_hex(authorization, 41, false)? } else { b.set_text(authorization, 41)? })
        .with("authorizationStartTimestamp", b.set_timestamp32(authorized_at, 169, true)?);
    Ok((b, result))
}

/// The bits of the status byte.
fn decode_status(hex: &str) -> Vec<String> {
    let status = u8::from_str_radix(hex, 16).unwrap_or(0);
    let mut texts = Vec::new();
    for (bit, text) in [(1, "Fehler erkannt"), (2, "Synchrone Messwertübermittlung")] {
        if status & bit != 0 {
            texts.push(text.to_string());
        }
    }
    texts.push(if status & 8 != 0 { "System-Uhr ist synchron" } else { "System-Uhr ist nicht synchron" }.into());
    for (bit, text) in [(16, "Rücklaufsperre aktiv"), (32, "Energierichtung -A"), (64, "Magnetfeld erkannt")] {
        if status & bit != 0 {
            texts.push(text.to_string());
        }
    }
    texts
}

pub(crate) fn details(d: &Details<'_>, context: ReadingContext<'_>) -> Result<Value> {
    let ReadingContext { session, measurement, reading, .. } = context;
    let start = session.get("authorizationStart").filter(|a| a.str_at("timestamp").is_some())
        .ok_or_else(|| Error::new("Invalid measurement!"))?;
    let result = &reading["result"];
    let text = |value: Option<&Value>| text_of(value).unwrap_or_default();
    let status = reading.str_at("infoStatus").unwrap_or_default();
    let padded = |key: &str, bytes| Value::from(pad_hex(result.str_at(key).unwrap_or_default(), bytes));
    let pagination = u32::from_str_radix(reading.str_at("paginationId").unwrap_or_default(), 16).unwrap_or(0);
    Ok(json!({
        "intro": d.intro("EMHCrypt01", "ECC secp192r1"),
        "plainText": { "kind": "fields", "header": "Plain text (320 Bytes, hex)", "rows": [
            d.field("Zählernummer", text(measurement.get("energyMeterId")), result.get("meterId")),
            d.field("Zeitstempel", d.timestamp(reading.str_at("timestamp")), result.get("timestamp")),
            d.status_field("Status", format!("{} ({status} hex)", hex_to_binary(status)), decode_status(status), result.get("infoStatus")),
            d.field("Sekundenindex", text(reading.get("secondsIndex")), result.get("secondsIndex")),
            d.field("Paginierungszähler", pagination, result.get("paginationId")),
            d.field("OBIS-Kennzahl", text(measurement.get("obis")), result.get("obis")),
            d.field("Einheit (codiert)", text(measurement.get("unitEncoded").or(Some(&json!(0)))), result.get("unitEncoded")),
            d.field("Skalierung", text(measurement.get("scale")), result.get("scale")),
            d.field("Messwert", format!("{} Wh", text(reading.get("value"))), result.get("value")),
            d.field("Logbuchindex", format!("{} hex", text(reading.get("logBookIndex"))), result.get("logBookIndex")),
            d.field("Autorisierung", format!("{} hex", text(start.get("@id"))), Some(&padded("authorizationStart", 128))),
            d.field("Autorisierungszeitpunkt", d.timestamp(start.str_at("timestamp")), Some(&padded("authorizationStartTimestamp", 151))),
        ] },
        "hashedPlainText": { "header": "Hashed plain text (SHA256, 24 bytes, hex)", "value": groups(result.str_at("sha256value").unwrap_or_default()) },
        "publicKey": d.public_key(result),
        "expectedSignature": d.signature_rs(result),
        "signatureCheck": d.status_badge(super::reading_status(reading)),
    }))
}

#[cfg(test)]
mod tests {
    use super::super::testing::{record, session, session_status, statuses};
    use super::*;
    use crate::Chargy;
    use VerificationResult::{InvalidMeasurement, InvalidSignature, ValidSignature};

    const DOCUMENT: &str = include_str!("../../tests/fixtures/chargeIT/chargeIT-Testdata-02.chargy");
    const METER: &str = "/chargingStationOperators/0/chargingStations/0/EVSEs/0/energyMeters/0";

    fn changed(change: impl FnOnce(&mut Value)) -> crate::Record {
        let mut json = record(DOCUMENT).json;
        change(&mut json);
        record(&json.to_string())
    }

    fn series(json: &mut Value) -> &mut Value {
        &mut json["chargingSessions"][0]["measurements"][0]
    }

    #[test]
    fn meters_and_keys() {
        let badge = |change: &dyn Fn(&mut Value)| {
            let record = changed(|json| change(json.pointer_mut(METER).unwrap()));
            assert_eq!(session_status(&record) == "ValidSignature", statuses(&record)[0] == ValidSignature);
            let details = Chargy::new(["en"]).reading_details(&record, 0, 0, 0).unwrap();
            (statuses(&record)[0], details["signatureCheck"].clone())
        };
        let invalid = |text: &str| json!({ "valid": false, "text": text });
        assert_eq!(badge(&|_| ()), (ValidSignature, json!({ "valid": true, "text": "Gültige Signatur" })));
        assert_eq!(badge(&|meter| meter["@id"] = "other".into()), (VerificationResult::EnergyMeterNotFound, invalid("Ungültiger Energiezähler")));
        assert_eq!(badge(&|meter| meter["publicKeys"] = json!([])), (VerificationResult::PublicKeyNotFound, invalid("Ungültiger Public Key")));
        assert_eq!(badge(&|meter| meter["publicKeys"][0]["value"] = format!("04{}", "01".repeat(48)).into()),
            (VerificationResult::InvalidPublicKey, invalid("Ungültiger Public Key")));
    }

    #[test]
    fn a_wrong_signature_in_all_languages() {
        let record = changed(|json| series(json)["values"][0]["value"] = "1".into());
        assert_eq!((session_status(&record), statuses(&record)), ("InvalidSignature", vec![InvalidSignature, ValidSignature]));
        let error = &session(&record)["measurements"][0]["values"][0]["result"]["errors"][0];
        assert_eq!(error["message"], json!({
            "en": "The signature does not match the signed data!", "de": "Die Signatur passt nicht zu den signierten Daten!",
        }));
        assert!(error.get("details").is_none());
    }

    #[test]
    fn values_that_do_not_fit_are_not_cut() {
        for value in ["-1", "18446744073709551616", "1.5"] {
            let record = changed(|json| series(json)["values"][1]["value"] = value.into());
            assert_eq!(statuses(&record), [ValidSignature, InvalidMeasurement], "{value}");
        }
        // The largest value of the field is read, only its signature is wrong.
        let record = changed(|json| series(json)["values"][1]["value"] = "18446744073709551615".into());
        assert_eq!(statuses(&record), [ValidSignature, InvalidSignature]);
    }

    #[test]
    fn the_unit_of_the_meter_and_of_the_series() {
        for (member, value) in [("scale", 0), ("unitEncoded", 31)] {
            let record = changed(|json| series(json)[member] = value.into());
            assert_eq!((session_status(&record), statuses(&record)), ("InvalidSignature", vec![InvalidMeasurement; 2]), "{member}");
        }
        let record = changed(|json| series(json)["values"][0]["emhUnit"]["scale"] = 0.into());
        assert_eq!(statuses(&record), [InvalidMeasurement, ValidSignature]);
        let result = &session(&record)["measurements"][0]["values"][0]["result"];
        assert_eq!(result["errors"][0]["code"], "Verification_UnitDescriptorMismatch");
        // Older records do not repeat the unit.
        let record = changed(|json| for reading in series(json)["values"].as_array_mut().unwrap() {
            reading.as_object_mut().unwrap().remove("emhUnit").unwrap();
        });
        assert_eq!((session_status(&record), statuses(&record)), ("ValidSignature", vec![ValidSignature; 2]));
    }

    #[test]
    fn bits_of_the_status() {
        let all = ["Fehler erkannt", "Synchrone Messwertübermittlung", "System-Uhr ist synchron", "Rücklaufsperre aktiv",
                   "Energierichtung -A", "Magnetfeld erkannt"];
        assert_eq!(decode_status("ff"), all);
        assert_eq!(decode_status("1A"), all[1..4]);
        assert_eq!(decode_status("40"), ["System-Uhr ist nicht synchron", "Magnetfeld erkannt"]);
        assert_eq!(decode_status("00"), ["System-Uhr ist nicht synchron"]);
        let record = changed(|json| series(json)["values"][0]["infoStatus"] = "ff".into());
        assert_eq!(statuses(&record)[0], InvalidSignature);
        let details = Chargy::new(["en"]).reading_details(&record, 0, 0, 0).unwrap();
        assert_eq!(details["plainText"]["rows"][2]["statusItems"], json!(all));
    }
}
