/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The BSM-WS36A meter of BAUER. It signs snapshots of its registers with
//! ECDSA on secp256r1. The JSON around a snapshot repeats most of the signed
//! values, so contradictions between both are reported.

mod parse;

pub(crate) use parse::parse;
use parse::snapshot_type;

use super::{all_readings_valid, verify_complete_series, verify_ecdsa, Checked, Details, ReadingContext};
use super::signed_readings::{fits_signed, fits_unsigned, is_scaled, is_signed_meter, shown_time};
use super::{Rejection, Verifier};
use crate::bytes::{from_hex_prefix, sha256, to_hex, to_int32, SignedBuffer};
use crate::crypto::{der, Curve, PublicKey};
use crate::decimal::same_decimal;
use crate::display::groups;
use crate::error::{Error, Result};
use crate::json::{json, number_to_string, text_of, JsonExt, ObjectBuilder, Value};
use crate::model::{CryptoResult, SessionCryptoResult, SessionOrigin, SessionVerificationResult, SignatureMaterial, VerificationResult};
use crate::obis::{energy_direction, EnergyDirection};
use crate::time::format_timestamp;

/// The signed numbers in signed order, with the DLMS code of their unit. The
/// texts are signed as well: `MA1` behind `W`, `Meta1` to `Meta3` behind `DO`.
const NUMBERS: [(&str, u8); 13] = [
    ("Typ", 255), ("RCR", WATT_HOUR), ("TotWhImp", WATT_HOUR), ("W", WATT), ("RCnt", 255), ("OS", 7), ("Epoch", 7), ("TZO", 6),
    ("EpochSetCnt", 255), ("EpochSetOS", 7), ("DI", 255), ("DO", 255), ("Evt", 255),
];
const WATT: u8 = 27;
const WATT_HOUR: u8 = 30;

pub(crate) fn verify(verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin) -> SessionCryptoResult {
    verify_complete_series(session, origin, |context| {
        verify_reading(verifier, context).unwrap_or_else(|e| {
            Rejection::new(VerificationResult::InvalidSignature, "Verification_UnexpectedError", Some(e.to_string()))
                .of(verifier.i18n, CryptoResult::new(VerificationResult::InvalidSignature))
        })
    });
    SessionCryptoResult::new(all_readings_valid(session).unwrap_or(SessionVerificationResult::UnknownSessionFormat))
}

/// The signed bytes: each number with its scale and unit, each text with its
/// length. A missing number counts as zero.
fn signed_data(reading: &Value) -> Result<(SignedBuffer, CryptoResult)> {
    // A value of another type would be shown, but not be what is signed.
    let invalid = |name: &str| Error::new(format!("Invalid {name}"));
    for name in ["MA1", "Meta1", "Meta2", "Meta3"] {
        if reading.get(name).is_some_and(|text| !text.is_string()) {
            return Err(invalid(name));
        }
    }
    let text = |name: &str| reading.str_at(name).unwrap_or_default();
    let length = 6 * NUMBERS.len() + ["MA1", "Meta1", "Meta2", "Meta3"].iter().map(|name| 4 + text(name).len()).sum::<usize>();
    let mut buffer = SignedBuffer::new(length);
    let mut result = CryptoResult::new(VerificationResult::InvalidSignature).with("ArraySize", length);
    let numeric = |name: &str| match reading.get(name) {
        None | Some(Value::Null) => Ok(0.0),
        Some(value) => value.as_f64().ok_or_else(|| invalid(name)),
    };
    let mut offset = 0;
    for (name, unit) in NUMBERS {
        let value = numeric(name)?;
        let scale = if matches!(name, "RCR" | "TotWhImp" | "W") { numeric(&format!("{name}_SF"))? } else { 0.0 };
        result = result.with(name, buffer.set_u32_with_code(value, scale, f64::from(unit), offset, false)?);
        offset += 6;
        let texts: &[&str] = match name {
            "W" => &["MA1"],
            "DO" => &["Meta1", "Meta2", "Meta3"],
            _ => &[],
        };
        for name in texts {
            result = result.with(name, buffer.set_text_with_length(text(name), offset)?);
            offset += 4 + text(name).len();
        }
    }
    Ok((buffer, result))
}

/// Whether the units and scales shown are the signed ones. Applications show
/// the first phenomenon and scale the reading with it, but the signature covers
/// the scale factors of the snapshot and the units that BSM fixes.
fn shows_signed_units(measurement: &Value, reading: &Value) -> bool {
    let is_missing = |shown: Option<&Value>| shown.is_none_or(|shown| shown.is_null() || shown == "");
    let shows = |object: &Value, key: &str, expected: &str| is_missing(object.get(key)) || object.str_at(key) == Some(expected);
    // Both energy registers count the imported energy.
    let is_import = |object: &Value| is_missing(object.get("obis"))
        || object.str_at("obis").and_then(energy_direction) == Some(EnergyDirection::Charge);
    let has_code = |object: &Value, code: u8| is_missing(object.get("unitEncoded")) || object.num_at("unitEncoded") == Some(code.into());

    let is_shown = |index: usize, phenomenon: &Value| {
        let name = phenomenon.str_at("value").unwrap_or_default();
        let (unit, code, scale) = match name {
            "value" | "RCR" => ("Wh", WATT_HOUR, "RCR_SF"),
            "TotWhImp" => ("Wh", WATT_HOUR, "TotWhImp_SF"),
            "W" => ("W", WATT, "W_SF"),
            _ => return false,
        };
        let shown_scale = phenomenon.num_at("scale");
        (index == 0) == (name == "value")
            && phenomenon.str_at("unit") == Some(unit) && has_code(phenomenon, code) && (name == "W" || is_import(phenomenon))
            && shown_scale.is_some()
            // The energy has one scale in all snapshots. The one of the other
            // registers can change, and the import states the last one.
            && if name == "value" { shown_scale == reading.num_at(scale) }
               else { measurement.items("values").any(|reading| shown_scale == reading.num_at(scale)) }
    };
    ["RCR_SF", "TotWhImp_SF", "W_SF"].iter().all(|scale| fits_signed(reading.get(*scale), 8))
        && shows(reading, "RCR_Unit", "Wh") && shows(reading, "TotWhImp_Unit", "Wh") && shows(reading, "W_Unit", "W")
        // An application may copy the first phenomenon to the series.
        && shows(measurement, "unit", "Wh") && has_code(measurement, WATT_HOUR) && is_import(measurement)
        && (is_missing(measurement.get("scale")) || measurement.num_at("scale") == reading.num_at("RCR_SF"))
        && !is_scaled(measurement)
        && match measurement.get("phenomena") {
            None | Some(Value::Null) => true,
            Some(Value::Array(phenomena)) => phenomena.iter().enumerate().all(|(index, phenomenon)| is_shown(index, phenomenon)),
            Some(_) => false,
        }
}

/// Whether the signed fields hold everything that is shown. The energy is
/// calculated from `value`, but `RCR` is what was signed.
fn shows_signed_fields(ReadingContext { session, measurement, reading, .. }: ReadingContext<'_>) -> bool {
    // MA1 is the signed meter id, the measurement only repeats it.
    is_signed_meter(session, measurement, reading.str_at("MA1").unwrap_or_default())
        && same_decimal(reading.get("value"), reading.get("RCR"))
        && shown_time(reading.get("timestamp")).zip(reading.num_at("Epoch"))
            .is_some_and(|(shown, signed)| shown as f64 == signed * 1000.0)
        && NUMBERS.iter().all(|(name, _)| match *name {
            "W" | "TZO" => fits_signed(reading.get(*name), 32),
            name => reading.num_at(name).is_some() && fits_unsigned(reading.get(name), 32),
        })
}

fn verify_reading(verifier: &Verifier<'_>, context: ReadingContext<'_>) -> Result<Checked> {
    const MISMATCH: &str = "Verification_SignatureMismatch";
    let ReadingContext { measurement, reading, .. } = context;
    let (buffer, mut result) = signed_data(reading)?;
    let Some(signature) = reading.items("signatures").next().filter(|signature| !signature.is_null()) else {
        return Ok(Rejection::new(VerificationResult::InvalidSignature, "Verification_SignatureMissing", None).of(verifier.i18n, result));
    };
    let hash = sha256(buffer.as_bytes());
    result = result.with("sha256value", to_hex(&hash));
    let meter = verifier.devices.meter(measurement.str_at("energyMeterId").unwrap_or_default());
    let infos = measurement.get("signatureInfos").or_else(|| meter?.get("signatureInfos"));
    let info = |name: &str| infos.and_then(|infos| infos.get(name)).cloned();
    result = result.with("signature", ObjectBuilder::new()
        .opt("algorithm", info("algorithm")).opt("format", info("format"))
        .opt("r", signature.get("r").cloned()).opt("s", signature.get("s").cloned()).build());
    let Some(meter) = meter else {
        result.status = VerificationResult::EnergyMeterNotFound;
        return Ok(result.into());
    };
    result = result.with("meter", meter.clone());
    let Some(key) = meter.items("publicKeys").next() else {
        result.status = VerificationResult::PublicKeyNotFound;
        return Ok(result.into());
    };
    for (from, to) in [("value", "publicKey"), ("format", "publicKeyFormat"), ("signatures", "publicKeySignatures")] {
        if let Some(value) = key.get(from) {
            result = result.with(to, value.clone());
        }
    }
    let hex = key.str_at("value").unwrap_or_default();
    let public_key = if key.str_at("format") == Some("DER") {
        der::subject_public_key_info(&from_hex_prefix(hex)).and_then(|info| PublicKey::from_bytes(Curve::Secp256r1, &info.public_key))
    } else {
        PublicKey::from_hex(Curve::Secp256r1, hex)
    };
    let contradicts = reading.get("errors").is_some_and(|errors| !errors.is_null() && errors != &json!([]));
    let checked = verify_ecdsa(public_key, signature, &hash);
    if contradicts && checked.as_ref().err().is_none_or(|rejection| rejection.code == MISMATCH) {
        result.status = VerificationResult::ValidationError;
        return Ok(result.into());
    }
    Ok(match checked {
        Err(rejection) => rejection.of(verifier.i18n, result),
        Ok(key) => {
            result.status = VerificationResult::ValidSignature;
            let material = SignatureMaterial::new("BSMCrypt01", "ECDSA-secp256r1-SHA256", key.as_bytes(), buffer.as_bytes());
            let at = reading.num_at("Epoch").map(|seconds| (seconds * 1000.0) as i64);
            Checked { material: Some(material), ..result.into() }.signed_by(reading.str_at("MA1"), at)
                .compared(verifier.i18n, shows_signed_units(measurement, reading), shows_signed_fields(context))
        }
    })
}

/// The bits of the event register, from bit 1 on.
const EVENTS: [&str; 29] = [
    "Power Failure", "Under Voltage", "Low PF", "Over Current", "Over Voltage", "Missing Sensor", "Reserved 1", "Reserved 2",
    "Reserved 3", "Reserved 4", "Reserved 5", "Reserved 6", "Reserved 7", "Reserved 8", "Meter Fatal Error", "CM Init Failed",
    "CM Firmware Hash Mismatch", "CM Development Mode", "OEM 05", "OEM 06", "OEM 07", "OEM 08", "OEM 09", "OEM 10", "OEM 11",
    "OEM 12", "OEM 13", "OEM 14", "OEM 15",
];

pub(crate) fn details(d: &Details<'_>, context: ReadingContext<'_>) -> Result<Value> {
    let reading = context.reading;
    let result = &reading["result"];
    let numeric = |name: &str| reading.num_at(name).unwrap_or(f64::NAN);
    let mut rows = Vec::new();
    for name in [
        "Typ", "RCR", "TotWhImp", "W", "MA1", "RCnt", "OS", "Epoch", "TZO", "EpochSetCnt", "EpochSetOS", "DI", "DO",
        "Meta1", "Meta2", "Meta3",
    ] {
        let (label, value) = match name {
            "Typ" => ("Snapshot-Typ", snapshot_type(numeric("Typ")).to_string()),
            "RCR" | "TotWhImp" | "W" => {
                let value = numeric(name) * 10f64.powf(numeric(&format!("{name}_SF")));
                (name, format!("{} {}", number_to_string(value), reading.str_at(&format!("{name}_Unit")).unwrap_or_default()))
            }
            "Epoch" => ("Zeitstempel", d.timestamp(Some(&format_timestamp(reading.num_at(name), 0.0)))),
            "TZO" => (name, format!("{} Minuten", number_to_string(numeric(name)))),
            _ => (name, text_of(reading.get(name)).unwrap_or_default()),
        };
        rows.push(d.field(label, value, result.get(name)));
    }
    let events = to_int32(numeric("Evt"));
    let events = EVENTS.iter().enumerate().filter(|(bit, _)| events & (2 << bit) != 0).map(|(_, event)| event.to_string()).collect();
    rows.push(d.lines_field("Evt", events, result.get("Evt")));
    let public_key = d.public_key(result).map(|mut key| {
        key["fallback"] = "-".into();
        key
    });
    Ok(json!({
        "intro": d.intro("BSMCrypt01", "ECC secp256r1"),
        "plainText": {
            "kind": "fields",
            "header": format!("Plain text ({} Bytes, hex)", text_of(result.get("ArraySize")).unwrap_or_default()),
            "rows": rows,
        },
        "hashedPlainText": {
            "header": "Hashed plain text (SHA256, hex)",
            "value": groups(result.str_at("sha256value").unwrap_or_default()),
        },
        "publicKey": public_key,
        "expectedSignature": d.signature_rs(result),
        "signatureCheck": d.status_badge(super::reading_status(reading)),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse as json;
    use crate::{Chargy, InputFile, Outcome};

    const DOCUMENT: &str = include_str!("../../../tests/fixtures/chargeIT/bsm/bsm-ws36a-good.json");
    const SCALED: &str =
        include_str!("../../../tests/fixtures/chargeIT/new_container_format/bsm-ws36a-good-with-non-zero-scale-factors.json");

    fn verify(document: &Value) -> std::result::Result<crate::Record, SessionCryptoResult> {
        match Chargy::new(["en"]).verify(&[InputFile::new("bsm.json", document.to_string())]) {
            Outcome::Record(record) => Ok(record),
            Outcome::Failed(result) => Err(result),
            other => panic!("{other:?}"),
        }
    }

    fn status(document: &Value) -> SessionVerificationResult {
        verify(document).unwrap().sessions().next().unwrap().status()
    }

    fn register<'v>(document: &'v mut Value, snapshot: usize, name: &str) -> &'v mut Value {
        let values = document["signedMeterValues"][snapshot]["additionalValues"].as_array_mut().unwrap();
        &mut values.iter_mut().find(|value| value["measurand"]["name"] == name).unwrap()["measuredValue"]
    }

    #[test]
    fn valid_documents() {
        for text in [DOCUMENT, SCALED] {
            assert_eq!(status(&json(text).unwrap()), SessionVerificationResult::ValidSignature);
        }
    }

    #[test]
    fn registers_the_meter_cannot_have_signed() {
        for (name, member, value) in [
            ("RCR", "unitEncoded", json!(22)), ("RCR", "unit", json!("JOULE")), ("RCR", "scale", json!(256)), ("OS", "scale", json!(1)),
            ("RCR", "scale", json!("0")), ("RCR", "value", json!(4_294_967_296i64)), ("RCR", "value", json!(1.5)),
            ("OS", "value", json!(-1)),
        ] {
            let mut document = json(DOCUMENT).unwrap();
            register(&mut document, 1, name)[member] = value;
            let error = verify(&document).unwrap_err();
            assert_eq!(error.status, SessionVerificationResult::InvalidSessionFormat);
            assert!(error.errors[0].to_json().to_string().contains("BSM field"), "{name} {member}");
        }
        let mut document = json(DOCUMENT).unwrap();
        let values = document["signedMeterValues"][0]["additionalValues"].as_array_mut().unwrap();
        values.push(values[1].clone());
        assert!(verify(&document).is_err(), "a register that is there twice");
    }

    #[test]
    fn altered_documents() {
        // Everywhere, so that nothing but the signature contradicts.
        let mut document = json(DOCUMENT).unwrap();
        for snapshot in 0..document["signedMeterValues"].as_array().unwrap().len() {
            register(&mut document, snapshot, "RCR")["scale"] = 2.into();
            document["signedMeterValues"][snapshot]["value"]["measuredValue"]["scale"] = 2.into();
        }
        assert_eq!(status(&document), SessionVerificationResult::InvalidSignature);

        // Only in the unsigned part.
        let mut document = json(DOCUMENT).unwrap();
        document["signedMeterValues"][1]["value"]["measuredValue"]["value"] = 4711.into();
        let record = verify(&document).unwrap();
        let reading = &record.json["chargingSessions"][0]["measurements"][0]["values"][1];
        assert_eq!(reading["result"]["status"], "ValidationError");
    }

    #[test]
    fn the_shown_value_is_the_signed_one() {
        for (name, value, status) in [
            ("value", json!("4711"), "InvalidMeasurement"), ("RCR", json!("4711"), "InvalidSignature"),
            ("Meta2", json!(4711), "InvalidSignature"),
        ] {
            let mut record = verify(&json(DOCUMENT).unwrap()).unwrap().json;
            let reading = &mut record["chargingSessions"][0]["measurements"][0]["values"][1];
            reading[name] = value.clone();
            if name == "RCR" {
                reading["value"] = value;
            }
            let record = verify(&record).unwrap();
            assert_eq!(record.json["chargingSessions"][0]["measurements"][0]["values"][1]["result"]["status"], status, "{name}");
        }
    }

    fn snapshots(document: &mut Value) -> &mut Vec<Value> {
        document["signedMeterValues"].as_array_mut().unwrap()
    }

    /// Sets a member of this register in all snapshots, or removes it. The
    /// energy is stated twice.
    fn set_everywhere(document: &mut Value, name: &str, member: &str, value: Option<&Value>) {
        for snapshot in 0..snapshots(document).len() {
            let set = |target: &mut Value| match value {
                Some(value) => target[member] = value.clone(),
                None => { target.as_object_mut().unwrap().remove(member).unwrap(); }
            };
            set(register(document, snapshot, name));
            if name == "RCR" {
                set(&mut document["signedMeterValues"][snapshot]["value"]["measuredValue"]);
            }
        }
    }

    fn assert_refused(document: &Value, reason: &str) {
        let error = verify(document).unwrap_err();
        assert_eq!(error.status, SessionVerificationResult::InvalidSessionFormat, "{reason}");
        assert!(error.errors[0].message["en"].as_str().unwrap().contains("BSM field"), "{reason}");
    }

    #[test]
    fn units_and_scales_of_every_register() {
        for (name, _) in NUMBERS {
            let mut document = json(DOCUMENT).unwrap();
            set_everywhere(&mut document, name, "unitEncoded", Some(&31.into()));
            assert_refused(&document, name);
            if matches!(name, "RCR" | "TotWhImp" | "W") {
                // These have a scale, so that only the signature can tell.
                let mut document = json(DOCUMENT).unwrap();
                set_everywhere(&mut document, name, "scale", Some(&2.into()));
                let record = verify(&document).unwrap();
                let readings = record.json["chargingSessions"][0]["measurements"][0]["values"].as_array().unwrap();
                assert!(readings.iter().all(|reading| reading["result"]["status"] == "InvalidSignature"), "{name}");
            } else {
                let mut document = json(DOCUMENT).unwrap();
                set_everywhere(&mut document, name, "scale", Some(&1.into()));
                assert_refused(&document, name);
            }
        }
    }

    #[test]
    fn numbers_that_are_not_exactly_what_is_signed() {
        let null = Some(Value::Null);
        for (name, member, values) in [
            ("RCR", "scale", vec![None, null.clone(), Some(json!("0")), Some(json!(0.5)), Some(json!(-129)), Some(json!(128)), Some(json!(256))]),
            ("W", "unitEncoded", vec![None, null.clone(), Some(json!("27")), Some(json!(27.5)), Some(json!(-229)), Some(json!(283))]),
            ("RCnt", "scale", vec![null.clone(), Some(json!("0")), Some(json!(0.5)), Some(json!(256))]),
            ("TotWhImp", "value", vec![None, null, Some(json!("1")), Some(json!(1.5)), Some(json!(-1)), Some(json!(4_294_967_296_i64))]),
            ("W", "unit", vec![Some(json!("WATT_HOUR"))]),
        ] {
            for value in values {
                let mut document = json(DOCUMENT).unwrap();
                set_everywhere(&mut document, name, member, value.as_ref());
                assert_refused(&document, &format!("{name} {member} {value:?}"));
            }
        }
    }

    #[test]
    fn every_snapshot_has_all_registers_once() {
        // The register of the snapshot before must not be used.
        let mut document = json(DOCUMENT).unwrap();
        snapshots(&mut document)[1]["additionalValues"].as_array_mut().unwrap().retain(|value| value["measurand"]["name"] != "TotWhImp");
        assert_refused(&document, "a missing register");
        let mut document = json(DOCUMENT).unwrap();
        let again = json!({ "measurand": { "name": "W" }, "measuredValue": register(&mut document, 0, "W") });
        snapshots(&mut document)[0]["additionalValues"].as_array_mut().unwrap().push(again);
        assert_refused(&document, "a register that is there twice");
    }

    #[test]
    fn a_second_start_within_a_session() {
        let mut document = json(DOCUMENT).unwrap();
        let start = snapshots(&mut document)[0].clone();
        snapshots(&mut document).insert(1, start);
        assert_eq!(status(&document), SessionVerificationResult::InvalidSignature);
        // The record names the snapshot, and an export keeps the reason once.
        let record = super::super::testing::record(&document.to_string());
        let [error] = record.json["errors"].as_array().unwrap().as_slice() else { panic!("{}", record.json["errors"]) };
        assert!(error["message"]["en"].as_str().unwrap().contains('2'), "{error}");
        let again = super::super::testing::record(&record.json.to_string());
        assert_eq!(again.json["errors"], record.json["errors"]);
        assert_eq!(super::super::testing::record(DOCUMENT).json.get("errors"), None);
        // An end or a start at the wrong place is no session at all.
        for at in [0, 1] {
            let mut document = json(DOCUMENT).unwrap();
            let only = snapshots(&mut document)[at].clone();
            *snapshots(&mut document) = vec![only.clone(), only];
            assert_eq!(verify(&document).unwrap_err().status, SessionVerificationResult::InvalidSessionFormat);
        }
    }

    /// Signs the snapshots with another key, in the encoding of `bsm-python`.
    fn sign_again(document: &mut Value) {
        use vanaheimr_cose::{ecdsa, CoseCurve};
        let point = ecdsa::ec2_public_key_for(CoseCurve::P256, &[7; 32]).unwrap();
        let key = to_hex(&der::encode_ec_public_key_info("1.2.840.10045.3.1.7", &point));
        for snapshot in 0..snapshots(document).len() {
            let mut signed = Vec::new();
            for name in ["Typ", "RCR", "TotWhImp", "W", "MA1", "RCnt", "OS", "Epoch", "TZO", "EpochSetCnt", "EpochSetOS", "DI", "DO",
                         "Meta1", "Meta2", "Meta3", "Evt"] {
                let register = register(document, snapshot, name);
                if let Some(text) = register["value"].as_str() {
                    signed.extend([&(text.len() as u32).to_be_bytes(), text.as_bytes()].concat());
                } else {
                    let number = |member: &str| register[member].as_i64().unwrap();
                    signed.extend([&(number("value") as u32).to_be_bytes()[..], &[number("scale") as u8, number("unitEncoded") as u8]].concat());
                }
            }
            let signature = ecdsa::ecdsa_sign(CoseCurve::P256, &sha256(&signed), &[7; 32]).unwrap();
            let snapshot = &mut document["signedMeterValues"][snapshot];
            snapshot["signature"] = to_hex(&crate::crypto::composite::tests::der(&signature)).into();
            snapshot["meterInfo"]["publicKey"] = key.as_str().into();
        }
    }

    #[test]
    fn negative_scales_and_a_negative_power() {
        let mut document = json(DOCUMENT).unwrap();
        for snapshot in 0..2 {
            for (name, scale) in [("RCR", -1), ("TotWhImp", -1), ("W", -2 - snapshot as i64)] {
                register(&mut document, snapshot, name)["scale"] = scale.into();
            }
            document["signedMeterValues"][snapshot]["value"]["measuredValue"]["scale"] = (-1).into();
            register(&mut document, snapshot, "W")["value"] = (-17 * (snapshot as i64 + 1)).into();
        }
        let mut forged = document.clone();
        sign_again(&mut document);
        let record = verify(&document).unwrap();
        let readings = record.json["chargingSessions"][0]["measurements"][0]["values"].as_array().unwrap();
        for (reading, power) in readings.iter().zip(["ffffffef·fe·1b", "ffffffde·fd·1b"]) {
            assert_eq!((&reading["result"]["status"], &reading["result"]["W"]), (&json!("ValidSignature"), &json!(power)));
            assert_eq!(reading["RCR_SF"], -1);
        }
        // The signatures of the meter are for the original scales.
        assert_eq!(status(&forged), SessionVerificationResult::InvalidSignature);
        sign_again(&mut forged);
        register(&mut forged, 1, "W")["value"] = (-35).into();
        assert_eq!(status(&forged), SessionVerificationResult::InvalidSignature);
    }

    #[test]
    fn the_energy_of_a_session_has_to_be_plausible() {
        // The session has 10 Wh. The rule says which energy is not plausible.
        let session = |operator: &str| {
            let rules = json!({ "chargingSession": { "totalEnergy": { "rule": [operator, 1, "Wh"], "level": "low" } } });
            let chargy = Chargy::new(["en"]).with_validation_rules(crate::ValidationRules::new(rules));
            let Outcome::Record(record) = chargy.verify(&[InputFile::new("bsm.json", DOCUMENT)]) else { panic!("no record") };
            record.json["chargingSessions"][0]["verificationResult"]["status"].clone()
        };
        assert_eq!(session(">"), "InplausibleMeasurement");
        assert_eq!(session("<"), "ValidSignature");
    }
}
