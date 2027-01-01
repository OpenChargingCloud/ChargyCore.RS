/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The data set of GraphDefined: 320 bytes with ECDSA on secp256r1.

use super::emh::byte_field;
use super::{all_readings_valid, verify_complete_series, Checked, Details, MeterSignature, ReadingContext, Verifier};
use super::signed_readings::{fits_time32, is_signed_meter, shows_signed_unit};
use crate::bytes::{is_hex, pad_hex, sha256, SignedBuffer};
use crate::crypto::Curve;
use crate::decimal::Decimal;
use crate::display::groups;
use crate::error::{Error, Result};
use crate::json::{json, text_of, JsonExt, Value};
use crate::model::{CryptoResult, SessionCryptoResult, SessionOrigin, SessionVerificationResult, VerificationResult};

pub(crate) fn verify(verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin) -> SessionCryptoResult {
    verify_complete_series(session, origin, |context| {
        let ReadingContext { session, measurement, reading, .. } = context;
        let start = session.get("authorizationStart").and_then(|start| start.get("timestamp"));
        let shows_fields = is_signed_meter(session, measurement, measurement.str_at("energyMeterId").unwrap_or_default())
            && fits_time32(reading.get("timestamp")) && fits_time32(start);
        verify_reading(verifier, context).compared(verifier.i18n, shows_signed_unit(measurement), shows_fields)
    });
    SessionCryptoResult::new(all_readings_valid(session).unwrap_or(SessionVerificationResult::UnknownSessionFormat)).with_certainty(0.5)
}

fn verify_reading(verifier: &Verifier<'_>, context: ReadingContext<'_>) -> Checked {
    match signed_data(context) {
        Err(e) => {
            let mut result = CryptoResult::new(VerificationResult::InvalidMeasurement);
            result.errors.push(verifier.i18n.error("Verification_UnexpectedError", Some(e.to_string())));
            result.into()
        }
        Ok((buffer, mut result)) => {
            let components = context.reading.items("signatures").next().filter(|s| !s.is_null());
            if components.is_some_and(|s| s.str_at("r").is_none() || s.str_at("s").is_none()) {
                result.errors.push(verifier.i18n.error("Verification_SignatureMalformed", None));
                return result.into();
            }
            verifier.check_meter_signature(context, result, MeterSignature {
                curve: Curve::Secp256r1, profile: "GDFCrypt01", message: buffer.as_bytes(), hash: sha256(buffer.as_bytes()),
            })
        }
    }
}

fn signed_data(context: ReadingContext<'_>) -> Result<(SignedBuffer, CryptoResult)> {
    let ReadingContext { session, measurement, reading, .. } = context;
    let start = session.get("authorizationStart");
    let authorization = start.and_then(|a| a.str_at("@id")).unwrap_or_default();
    let meter = measurement.str_at("energyMeterId").unwrap_or_default();
    let obis = measurement.str_at("obis").unwrap_or_default();
    let unit = byte_field(measurement.get("unitEncoded"), Some(0.0), 0.0, 255.0);
    let scale = byte_field(measurement.get("scale"), None, -128.0, 127.0);
    let valid = !meter.is_empty() && meter.len() <= 10 && !meter.contains('\0')
        && obis.len() == 12 && is_hex(obis)
        && (authorization.is_empty() || (authorization.len() <= 256 && authorization.len() % 2 == 0 && is_hex(authorization)));
    let (true, Some(unit), Some(scale)) = (valid, unit, scale) else {
        return Err(Error::new("Invalid GDFCrypt01 field width or encoding"));
    };
    let value = Decimal::from_json(reading.get("value").unwrap_or(&Value::Null))?;
    let mut b = SignedBuffer::new(320);
    let result = CryptoResult::new(VerificationResult::InvalidSignature)
        .with("meterId", b.set_text(meter, 0)?)
        .with("timestamp", b.set_timestamp(reading.str_at("timestamp"), 10, true)?)
        .with("obis", b.set_hex(obis, 23, false)?)
        .with("unitEncoded", b.set_i8(unit, 29)?)
        .with("scale", b.set_i8(scale, 30)?)
        .with("value", b.set_u64_decimal(&value, 31, true)?)
        .with("authorizationStart", b.set_hex(authorization, 41, false)?)
        .with("authorizationStartTimestamp", b.set_timestamp(start.and_then(|a| a.str_at("timestamp")), 169, true)?);
    Ok((b, result))
}

pub(crate) fn details(d: &Details<'_>, context: ReadingContext<'_>) -> Result<Value> {
    let ReadingContext { session, measurement, reading, .. } = context;
    let start = session.get("authorizationStart").filter(|a| a.str_at("timestamp").is_some())
        .ok_or_else(|| Error::new("Invalid measurement!"))?;
    let result = &reading["result"];
    let text = |value: Option<&Value>| text_of(value).unwrap_or_default();
    let padded = |key: &str, bytes| Value::from(pad_hex(result.str_at(key).unwrap_or_default(), bytes));
    Ok(json!({
        "intro": d.intro("GDFCrypt01", "ECC secp256r1"),
        "plainText": { "kind": "fields", "header": "Plain text (320 Bytes, hex)", "rows": [
            d.field("Zählernummer", text(measurement.get("energyMeterId")), result.get("meterId")),
            d.field("Zeitstempel", d.timestamp(reading.str_at("timestamp")), result.get("timestamp")),
            d.field("OBIS-Kennzahl", text(measurement.get("obis")), result.get("obis")),
            d.field("Einheit (codiert)", text(measurement.get("unitEncoded").or(Some(&json!(0)))), result.get("unitEncoded")),
            d.field("Skalierung", text(measurement.get("scale")), result.get("scale")),
            d.field("Messwert", format!("{} Wh", text(reading.get("value"))), result.get("value")),
            d.field("Autorisierung", format!("{} hex", text(start.get("@id"))), Some(&padded("authorizationStart", 128))),
            d.field("Autorisierungszeitpunkt", d.timestamp(start.str_at("timestamp")), Some(&padded("authorizationStartTimestamp", 151))),
        ] },
        "hashedPlainText": { "header": "Hashed plain text (SHA256, 32 bytes, hex)", "value": groups(result.str_at("sha256value").unwrap_or_default()) },
        "publicKey": d.public_key(result),
        "expectedSignature": d.signature_rs(result),
        "signatureCheck": d.status_badge(super::reading_status(reading)),
    }))
}

#[cfg(test)]
mod tests {
    use super::super::tampered_tests::gdf_record;
    use super::super::testing::{record, session, session_status, statuses};
    use super::*;
    use crate::Chargy;
    use VerificationResult::{InvalidMeasurement, InvalidSignature, ValidSignature};

    const METER: &str = "/chargingStationOperators/0/chargingStations/0/EVSEs/0/energyMeters/0";

    /// The status of the session and of its first reading, with a change to
    /// the record. Its details have to be available in any case.
    fn status(change: impl FnOnce(&mut Value)) -> (String, VerificationResult) {
        let mut json = gdf_record();
        change(&mut json);
        let record = record(&json.to_string());
        let first = statuses(&record)[0];
        let details = Chargy::new(["en"]).reading_details(&record, 0, 0, 0).unwrap();
        assert_eq!(details["signatureCheck"]["valid"], first == ValidSignature, "{details}");
        (session_status(&record).to_string(), first)
    }

    #[test]
    fn the_signed_bytes_are_those_of_the_vector() {
        let record = record(&gdf_record().to_string());
        assert_eq!((session_status(&record), statuses(&record)), ("ValidSignature", vec![ValidSignature; 2]));
        let vector = crate::json::parse(include_str!("../../tests/fixtures/format-audit/gdf.json")).unwrap();
        for (index, reading) in vector.items("readings").enumerate() {
            assert_eq!(session(&record)["measurements"][0]["values"][index]["result"]["sha256value"], reading["sha256"]);
        }
        let details = Chargy::new(["en"]).reading_details(&record, 0, 0, 0).unwrap();
        assert_eq!(details["hashedPlainText"]["header"], "Hashed plain text (SHA256, 32 bytes, hex)");
        assert_eq!((&details["expectedSignature"]["kind"], &details["publicKey"]["value"]), (&json!("rs"), &vector["publicKey"]));
        // One unit more than what a double can tell from its neighbours.
        assert_eq!(status(|json| json["chargingSessions"][0]["measurements"][0]["values"][0]["value"] = "9007199254740992".into()).1, InvalidSignature);
    }

    #[test]
    fn fields_that_do_not_fit_are_not_cut() {
        let invalid = ("InvalidSignature".to_string(), InvalidMeasurement);
        for (member, value) in [
            ("scale", json!(255)), ("unitEncoded", json!(286)), ("obis", json!("0100010800ff00")), ("energyMeterId", json!("METER12345X")),
        ] {
            assert_eq!(status(|json| {
                if member == "energyMeterId" {
                    json.pointer_mut(METER).unwrap()["@id"] = value.clone();
                }
                json["chargingSessions"][0]["measurements"][0][member] = value;
            }), invalid, "{member}");
        }
        for value in ["18446744073709551616", "-1"] {
            assert_eq!(status(|json| json["chargingSessions"][0]["measurements"][0]["values"][0]["value"] = value.into()), invalid, "{value}");
        }
        for id in ["zz".to_string(), "f".into(), "00".repeat(129)] {
            assert_eq!(status(|json| json["chargingSessions"][0]["authorizationStart"]["@id"] = id.as_str().into()), invalid, "{id}");
        }
        // Without the time of the authorization there is nothing to sign.
        let mut json = gdf_record();
        json["chargingSessions"][0].as_object_mut().unwrap().remove("authorizationStart");
        json["chargingSessions"][0]["measurements"][0].as_object_mut().unwrap().remove("unitEncoded");
        let record = record(&json.to_string());
        assert_eq!((session_status(&record), statuses(&record)), ("InvalidSignature", vec![InvalidMeasurement; 2]));
    }

    #[test]
    fn broken_signatures_and_keys() {
        for signatures in [json!([]), json!([{ "value": "bad" }]), json!([{ "r": "", "s": "" }]), json!([{ "r": "zz", "s": "00" }])] {
            let found = status(|json| json["chargingSessions"][0]["measurements"][0]["values"][0]["signatures"] = signatures.clone());
            assert_eq!(found, ("InvalidSignature".into(), InvalidSignature), "{signatures}");
        }
        let with_keys = |keys: Value| status(|json| json.pointer_mut(METER).unwrap()["publicKeys"] = keys).1;
        let key = |value: &str| json!([{ "algorithm": "secp256r1", "format": "SEC1", "value": value }]);
        assert_eq!(with_keys(json!([])), VerificationResult::PublicKeyNotFound);
        assert_eq!(with_keys(key("bad")), VerificationResult::InvalidPublicKey);
        assert_eq!(with_keys(key(&format!("04{}", "00".repeat(64)))), VerificationResult::InvalidPublicKey);
        assert_eq!(status(|json| json.pointer_mut(METER).unwrap()["@id"] = "other".into()).1, VerificationResult::EnergyMeterNotFound);
    }

    #[test]
    fn a_single_reading_is_no_session() {
        let mut json = gdf_record();
        json["chargingSessions"][0]["measurements"][0]["values"].as_array_mut().unwrap().pop();
        assert_eq!(session_status(&record(&json.to_string())), "AtLeastTwoMeasurementsRequired");
        json["chargingSessions"][0]["measurements"] = json!([]);
        assert_eq!(session_status(&record(&json.to_string())), "UnknownSessionFormat");
    }
}
