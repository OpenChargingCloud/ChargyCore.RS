/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A valid signature covers bytes, not the fields of the record that are shown.
//! A record read as JSON states both and can let them differ: a unit text next
//! to the signed unit code, or a number that only fits its signed field after
//! the upper bits are cut off. These checks run once the signature is valid.

use super::{Checked, Rejection};
use crate::bytes::is_hex;
use crate::energy::{resolve_unit, EnergyUnit};
use crate::i18n::I18n;
use crate::json::{JsonExt, Value};
use crate::model::VerificationResult;
use crate::time::parse_date;

impl Checked {
    /// Refuses a reading with a valid signature that shows something else than
    /// the signed unit and scale, or than the other signed fields.
    pub(super) fn compared(self, i18n: &I18n, shows_unit: bool, shows_fields: bool) -> Self {
        let code = match (self.result.status, shows_unit, shows_fields) {
            (VerificationResult::ValidSignature, false, _) => "Verification_UnitDescriptorMismatch",
            (VerificationResult::ValidSignature, true, false) => "Verification_SignatureMismatch",
            _ => return self,
        };
        Rejection::new(VerificationResult::InvalidMeasurement, code, None).of(i18n, self.result)
    }
}

/// Whether an unsigned field of this width holds the value unchanged.
pub(super) fn fits_unsigned(value: Option<&Value>, bits: i32) -> bool {
    let number: Option<f64> = match value {
        Some(Value::String(text)) if text.bytes().all(|b| b.is_ascii_digit()) => text.parse().ok(),
        value => value.and_then(Value::as_f64),
    };
    number.is_some_and(|number| number.fract() == 0.0 && (0.0..2f64.powi(bits)).contains(&number))
}

/// Whether a two's complement field of this width holds the value unchanged.
pub(super) fn fits_signed(value: Option<&Value>, bits: i32) -> bool {
    let limit = 2f64.powi(bits - 1);
    value.and_then(Value::as_f64).is_some_and(|number| number.fract() == 0.0 && (-limit..limit).contains(&number))
}

/// Whether the text is the complete hexadecimal form of a field of this width.
pub(super) fn fits_hex(value: Option<&Value>, bytes: usize) -> bool {
    value.and_then(Value::as_str).is_some_and(|text| text.len() == 2 * bytes && is_hex(text))
}

/// Whether the text ends within its field instead of running into the next one.
/// A missing text leaves the field empty.
pub(super) fn fits_text(value: Option<&Value>, bytes: usize) -> bool {
    value.is_none_or(|value| value.is_null() || value.as_str().is_some_and(|text| text.len() <= bytes))
}

/// The time that is shown, in Unix milliseconds.
pub(super) fn shown_time(timestamp: Option<&Value>) -> Option<i64> {
    parse_date(&timestamp?.as_str()?.replace(',', "."))
}

/// Whether a 32 bit field holds the time unchanged. Some meters sign their
/// local time, so a clock that was never set can be a day before 1970.
pub(super) fn fits_time32(timestamp: Option<&Value>) -> bool {
    const DAY: i64 = 86_400;
    shown_time(timestamp).is_some_and(|time| (-DAY * 1_000..((1 << 32) + DAY) * 1_000).contains(&time))
}

/// Whether the unit shown is the one of the signed DLMS unit code. The scale is
/// signed for the base unit, so a prefix like kWh would multiply it once more.
/// The codes 0 and 255 state no unit.
pub(super) fn is_unit_of_code(unit: Option<&Value>, code: Option<&Value>) -> bool {
    let code = match code {
        None | Some(Value::Null) => Some(0.0),
        // The signed byte is the same for a code given as text.
        Some(Value::String(text)) => text.parse().ok(),
        Some(code) => code.as_f64(),
    };
    let Some(unit) = unit.filter(|unit| !unit.is_null() && !matches!(code, Some(0.0 | 255.0))) else { return true };
    let Some(text) = unit.as_str().map(str::trim) else { return false };
    let energy = || resolve_unit(Some(&text.into()), None).ok();
    text.is_empty() || match code {
        Some(27.0) => ["w", "watt"].contains(&text.to_lowercase().as_str()),
        Some(30.0) => energy() == Some(EnergyUnit::WattHour),
        Some(22.0 | 25.0) => energy() == Some(EnergyUnit::Joule),
        _ => energy().is_none(),
    }
}

/// Whether the measurement lists phenomena. Applications show the first one
/// instead of the measurement. Only the BSM parser creates them.
pub(super) fn states_phenomena(measurement: &Value) -> bool {
    measurement.has("phenomena") && measurement["phenomena"] != Value::Array(Vec::new())
}

/// Whether a field replaces the signed unit and scale: `alreadyScaled` drops the scale.
pub(super) fn replaces_signed_unit(measurement: &Value) -> bool {
    states_phenomena(measurement) || is_scaled(measurement)
}

/// Whether the measurement claims that its scale is already applied.
pub(super) fn is_scaled(measurement: &Value) -> bool {
    measurement.has("alreadyScaled") && measurement["alreadyScaled"] != Value::Bool(false)
}

/// Whether unit and scale shown are those of the signed unit code and scale.
pub(super) fn shows_signed_unit(measurement: &Value) -> bool {
    let code = measurement.get("unitEncoded");
    (!measurement.has("unitEncoded") || fits_unsigned(code, 8))
        && fits_signed(measurement.get("scale"), 8)
        && is_unit_of_code(measurement.get("unit"), code)
        && !replaces_signed_unit(measurement)
}

/// Whether a number is missing or the one that is signed.
pub(super) fn is_missing_or(value: Option<&Value>, signed: f64) -> bool {
    value.is_none_or(|value| value.is_null() || value.as_f64() == Some(signed))
}

/// Whether session and series name no other meter than the one that signed.
pub(super) fn is_signed_meter(session: &Value, measurement: &Value, signed_id: &str) -> bool {
    let clean = |id: &str| id.split_whitespace().collect::<String>().to_lowercase();
    [measurement.get("energyMeterId"), session.get("meterId")].into_iter().flatten().filter(|id| !id.is_null())
        .all(|id| id.as_str().is_some_and(|id| clean(id) == clean(signed_id)))
}

/// The original document of a reading with what is now known about it, instead
/// of the status that the record claims.
pub(super) fn with_status(document: &Value, status: VerificationResult) -> Value {
    let mut document = document.clone();
    if document.is_object() {
        document["validationStatus"] = status.as_str().into();
    }
    document
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;
    use crate::obis::is_whole_obis;

    #[test]
    fn numbers_within_their_width() {
        let unsigned = |value: Value| fits_unsigned(Some(&value), 8);
        assert!([json!(0), json!(255), json!("255")].into_iter().all(unsigned));
        assert!(![json!(-1), json!(256), json!(1.5), json!(null), json!("1x"), json!("-1"), json!("")].into_iter().any(unsigned));
        let signed = |value: Value| fits_signed(Some(&value), 8);
        assert!([json!(-128), json!(0), json!(127)].into_iter().all(signed));
        assert!(![json!(-129), json!(128), json!(0.5), json!("1"), json!(null)].into_iter().any(signed));
        assert!(!fits_unsigned(None, 8) && !fits_signed(None, 8));
        assert!(fits_unsigned(Some(&json!(4_294_967_295u32)), 32) && !fits_unsigned(Some(&json!(4_294_967_296u64)), 32));
    }

    #[test]
    fn texts_within_their_width() {
        let hex = |value: Value| fits_hex(Some(&value), 2);
        assert!(hex(json!("0aFF")));
        assert!(![json!("0aF"), json!("0aFFF"), json!("0aFg"), json!(""), json!(10), json!(null)].into_iter().any(hex));
        let text = |value: Value| fits_text(Some(&value), 3);
        assert!(text(json!("äb")) && text(json!(null)) && fits_text(None, 3));
        assert!(!text(json!("äbc")) && !text(json!(1)));
    }

    #[test]
    fn times_within_32_bits() {
        let time = |value: Value| fits_time32(Some(&value));
        assert!(["1969-12-31T23:00:00Z", "2020-01-01T00:00:00+02:00", "2106-02-07T06:28:15Z"].into_iter().map(Value::from).all(time));
        assert!(![json!("1960-01-01T00:00:00Z"), json!("2107-01-01T00:00:00Z"), json!("?"), json!(5)].into_iter().any(time));
        assert!(!fits_time32(None));
    }

    #[test]
    fn complete_obis_codes() {
        assert!(["1-0:1.8.0*255", "1.8.0", "128.8.0"].into_iter().all(is_whole_obis));
        let others = ["1-0:1.8.0*256", "x1-0:1.8.0", "1-0:1.8.0*255x", "1.8.0*99999999999999999999", "1.8.0*٠", ""];
        assert!(!others.into_iter().any(is_whole_obis));
    }

    #[test]
    fn units_of_their_code() {
        let is_unit = |(unit, code): (Value, i32)| is_unit_of_code(Some(&unit), Some(&json!(code)));
        assert!([
            (json!("Wh"), 30), (json!("WATT_HOUR"), 30), (json!(null), 30), (json!(" "), 30), (json!("J"), 22), (json!("J"), 25),
            (json!("W"), 27), (json!("Watt"), 27), (json!("var"), 29), (json!("kWh"), 0), (json!("kWh"), 255),
        ].into_iter().all(is_unit));
        assert!(![
            (json!("kWh"), 30), (json!("J"), 30), (json!("xyz"), 30), (json!(5), 30), (json!("kJ"), 25), (json!("Wh"), 22),
            (json!("kW"), 27), (json!("Wh"), 27), (json!("Wh"), 29),
        ].into_iter().any(is_unit));
        assert!(is_unit_of_code(None, Some(&json!(30))) && is_unit_of_code(Some(&json!("kWh")), None));
        let is_unit_of_text = |unit: &str, code: &str| is_unit_of_code(Some(&unit.into()), Some(&code.into()));
        assert!(is_unit_of_text("Wh", "30") && is_unit_of_text("W", "27") && is_unit_of_text("kWh", "255"));
        assert!(!is_unit_of_text("MW", "30") && !is_unit_of_text("kWh", "30") && !is_unit_of_text("Wh", "27"));
    }
}
