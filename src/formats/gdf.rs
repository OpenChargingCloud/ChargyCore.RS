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
