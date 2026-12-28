/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The energy of a charging session, calculated exactly and in joules.

use crate::decimal::{Context, Decimal, Rounding};
use crate::formats::contexts;
use crate::json::{JsonExt, Value};
use crate::model::text_enum;
use crate::model::TotalEnergyPlausibility;
use crate::obis::{self, EnergyDirection};

/// The limits of MetrologicalCBOR, in which reports state energies.
const MAX_EXPONENT: i64 = metrological_cbor::MAX_EXPONENT as i64;
const MAX_DIGITS: i64 = metrological_cbor::MAX_DIGITS as i64;

text_enum! {
    /// Why an energy could not be calculated.
    EnergyIssue {
        UnitMissing = "ENERGY_UNIT_MISSING",
        UnitUnknown = "ENERGY_UNIT_UNKNOWN",
        UnitConflict = "ENERGY_UNIT_CONFLICT",
        /// `mWh` and `MWh` differ by nine powers of ten.
        UnitAmbiguous = "ENERGY_UNIT_AMBIGUOUS",
        InvalidScale = "ENERGY_INVALID_SCALE",
        InvalidValue = "ENERGY_INVALID_VALUE",
        OutOfRange = "ENERGY_OUT_OF_RANGE",
        InsufficientReadings = "ENERGY_INSUFFICIENT_READINGS",
        RuleUnavailable = "ENERGY_RULE_UNAVAILABLE",
    }
}

text_enum! {
    EnergyUnit {
        WattHour = "Wh", KilowattHour = "kWh", MegawattHour = "MWh", MilliwattHour = "mWh",
        Joule = "J", Kilojoule = "kJ", Megajoule = "MJ", Millijoule = "mJ",
    }
}

impl EnergyUnit {
    pub fn joules(self) -> Decimal {
        let (coefficient, exponent) = match self {
            Self::WattHour => (36, 2),
            Self::KilowattHour => (36, 5),
            Self::MegawattHour => (36, 8),
            Self::MilliwattHour => (36, -1),
            Self::Joule => (1, 0),
            Self::Kilojoule => (1, 3),
            Self::Megajoule => (1, 6),
            Self::Millijoule => (1, -3),
        };
        Decimal::new(coefficient, exponent)
    }
}

pub type EnergyResult = Result<Decimal, EnergyIssue>;

pub fn watt_hours_to_joules(watt_hours: &Decimal) -> Decimal {
    watt_hours.mul(&3600i64.into())
}

/// Exact where possible, otherwise 34 significant digits.
pub fn joules_to_kwh(joules: &Decimal) -> Decimal {
    let exact = (joules.parts().0 % 9i32) == 0.into();
    let precision = if exact { joules.precision() + 20 } else { 34 };
    joules.div(&3_600_000i64.into(), Context { precision, rounding: Rounding::HalfEven }).unwrap_or_else(|_| Decimal::zero())
}

/// The unit of a register, from its text and its DLMS code (30 = Wh,
/// 22 and 25 = J). Both must agree.
pub fn resolve_unit(unit: Option<&Value>, encoded: Option<&Value>) -> Result<EnergyUnit, EnergyIssue> {
    use EnergyUnit::*;
    let base = match encoded.map(Value::as_f64) {
        None => None,
        Some(Some(30.0)) => Some(WattHour),
        Some(Some(22.0 | 25.0)) => Some(Joule),
        Some(_) => return Err(EnergyIssue::UnitUnknown),
    };
    let text = match unit {
        None => "",
        Some(Value::String(text)) => text.trim(),
        Some(_) => return Err(EnergyIssue::UnitUnknown),
    };
    let unit = match text.to_lowercase().as_str() {
        "" => return base.ok_or(EnergyIssue::UnitMissing),
        "wh" | "watt_hour" => WattHour,
        "kwh" | "kilowatt_hour" => KilowattHour,
        "j" | "joule" => Joule,
        "kj" | "kilojoule" => Kilojoule,
        "megawatt_hour" => MegawattHour,
        "milliwatt_hour" => MilliwattHour,
        "megajoule" => Megajoule,
        "millijoule" => Millijoule,
        "mwh" | "mj" => text.parse().map_err(|_| EnergyIssue::UnitAmbiguous)?,
        _ => return Err(EnergyIssue::UnitUnknown),
    };
    match base {
        Some(base) if !unit.as_str().ends_with(base.as_str()) => Err(EnergyIssue::UnitConflict),
        _ => Ok(unit),
    }
}

fn normalized(value: Option<&Value>, unit: Option<&Value>, scale: Option<&Value>, encoded: Option<&Value>) -> EnergyResult {
    const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
    let unit = resolve_unit(unit, encoded)?;
    let scale = scale.and_then(Value::as_f64).filter(|s| s.fract() == 0.0 && s.abs() <= MAX_EXPONENT as f64)
        .ok_or(EnergyIssue::InvalidScale)? as i64;
    let value = value.ok_or(EnergyIssue::InvalidValue)?;
    if value.as_f64().is_some_and(|number| number.abs() > MAX_SAFE_INTEGER) {
        return Err(EnergyIssue::InvalidValue);
    }
    let raw = Decimal::from_json(value).map_err(|_| EnergyIssue::InvalidValue)?;
    if raw.magnitude().abs() > MAX_EXPONENT || raw.precision() as i64 > MAX_DIGITS {
        return Err(EnergyIssue::OutOfRange);
    }
    bounded(raw.scale10(scale).mul(&unit.joules()))
}

fn bounded(joules: Decimal) -> EnergyResult {
    let digits = (joules.precision() as i64).max(joules.magnitude() + 1);
    if digits > MAX_DIGITS || joules.decimal_places() as i64 > MAX_EXPONENT { Err(EnergyIssue::OutOfRange) } else { Ok(joules) }
}

/// A value with a unit in joules.
pub fn energy_in_joules(value: &Value, unit: Option<&str>, scale: i64) -> EnergyResult {
    normalized(Some(value), unit.map(Value::from).as_ref(), Some(&Value::from(scale)), None)
}

fn imported_phenomenon(measurement: &Value) -> Option<&Value> {
    measurement.items("phenomena")
        .find(|item| item.str_at("value") == Some("value") || item.str_at("name") == Some("Real Energy Imported"))
}

/// Whether a series counts energy into or out of the vehicle.
pub fn direction(measurement: &Value) -> Option<EnergyDirection> {
    obis::energy_direction(measurement.str_at("obis").unwrap_or_default()).or_else(|| match measurement.str_at("name") {
        Some("ENERGY_TOTAL" | "ENERGY_CHARGED") => Some(EnergyDirection::Charge),
        Some("ENERGY_DISCHARGED" | "BPT_ENERGY_DISCHARGED") => Some(EnergyDirection::Discharge),
        _ => imported_phenomenon(measurement).map(|_| EnergyDirection::Charge),
    })
}

/// Whether the unit chargeIT states per reading is the signed one.
pub(crate) fn emh_unit_matches(reading: &Value, measurement: &Value) -> bool {
    reading.get("emhUnit").is_none_or(|unit| {
        unit.num_at("unitEncoded") == measurement.num_at("unitEncoded") && unit.num_at("scale") == measurement.num_at("scale")
    })
}

/// The energy a single reading stands for.
pub fn reading_energy(session: &Value, measurement: &Value, reading: &Value) -> EnergyResult {
    let already_scaled = match measurement.get("alreadyScaled") {
        None => None,
        Some(Value::Bool(scaled)) => Some(*scaled),
        Some(_) => return Err(EnergyIssue::InvalidScale),
    };
    let context = session.str_at("@context");
    let value = reading.get("value");
    if context == Some(contexts::EMH) {
        if already_scaled == Some(true) {
            return Err(EnergyIssue::InvalidScale);
        }
        if !emh_unit_matches(reading, measurement) {
            return Err(EnergyIssue::UnitConflict);
        }
        // Code and scale are signed, the unit text is not. The scale already
        // applies to the base unit, so a prefix must not multiply once more.
        let unit = reading.get("emhUnit").and_then(|u| u.get("unit")).or_else(|| measurement.get("unit"));
        let encoded = measurement.get("unitEncoded");
        let resolved = resolve_unit(unit, encoded)?;
        if encoded.is_some() && !matches!(resolved, EnergyUnit::WattHour | EnergyUnit::Joule) {
            return Err(EnergyIssue::UnitConflict);
        }
        return normalized(value, unit, measurement.get("scale"), encoded);
    }
    let phenomenon = imported_phenomenon(measurement);
    let either = |key: &str| phenomenon.and_then(|p| p.get(key)).filter(|v| !v.is_null()).or_else(|| measurement.get(key));
    let zero = Value::from(0);
    let scale = if already_scaled.unwrap_or(matches!(context, Some(contexts::EDL40 | contexts::PCDF))) {
        Some(&zero)
    } else if let Some(phenomenon) = phenomenon {
        reading.get("RCR_SF").or_else(|| phenomenon.get("scale")).filter(|v| !v.is_null()).or(Some(&zero))
    } else {
        measurement.get("scale")
    };
    normalized(value, either("unit"), scale, either("unitEncoded"))
}

/// Last reading minus first reading.
pub fn delta_energy(session: &Value, measurement: &Value) -> EnergyResult {
    let readings = measurement.arr_at("values").map_or(&[][..], Vec::as_slice);
    if readings.len() < 2 {
        return Err(EnergyIssue::InsufficientReadings);
    }
    let energies = readings.iter().map(|reading| reading_energy(session, measurement, reading)).collect::<Result<Vec<_>, _>>()?;
    bounded(energies[energies.len() - 1].sub(&energies[0]))
}

text_enum! {
    ImportAssessmentReason {
        NegativeImport = "ENERGY_NEGATIVE_IMPORT",
        RuleUnavailable = "ENERGY_RULE_UNAVAILABLE",
        RuleMatched = "ENERGY_RULE_MATCHED",
        RuleNotMatched = "ENERGY_RULE_NOT_MATCHED",
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImportAssessment {
    pub result: TotalEnergyPlausibility,
    pub reason: ImportAssessmentReason,
    /// The limit in joules.
    pub threshold: Option<Decimal>,
}

/// Compares an imported energy with the rule `[operator, value, unit]`. A rule
/// that matches marks the energy as implausible.
pub fn assess_import(joules: &Decimal, rule: Option<&Value>) -> ImportAssessment {
    let assessment = |result, reason, threshold| ImportAssessment { result, reason, threshold };
    if joules.is_negative() {
        return assessment(TotalEnergyPlausibility::Implausible, ImportAssessmentReason::NegativeImport, None);
    }
    let unavailable = |threshold| assessment(TotalEnergyPlausibility::NotEvaluated, ImportAssessmentReason::RuleUnavailable, threshold);
    let part = |index: usize| rule.and_then(|rule| rule.get(index));
    let Some(threshold) = part(1).and_then(|value| normalized(Some(value), part(2), Some(&Value::from(0)), None).ok()) else {
        return unavailable(None);
    };
    let matched = match part(0).and_then(Value::as_str) {
        Some(">") => *joules > threshold,
        Some(">=") => *joules >= threshold,
        Some("<") => *joules < threshold,
        Some("<=") => *joules <= threshold,
        Some("=" | "==") => *joules == threshold,
        _ => return unavailable(Some(threshold)),
    };
    if matched {
        assessment(TotalEnergyPlausibility::Implausible, ImportAssessmentReason::RuleMatched, Some(threshold))
    } else {
        assessment(TotalEnergyPlausibility::Plausible, ImportAssessmentReason::RuleNotMatched, Some(threshold))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    fn d(text: &str) -> Decimal {
        Decimal::parse(text).unwrap()
    }

    #[test]
    fn units() {
        let unit = |text: &str, code: Option<i32>| resolve_unit(Some(&json!(text)), code.map(Value::from).as_ref());
        assert_eq!(unit("KWH", None), Ok(EnergyUnit::KilowattHour));
        assert_eq!(unit("MWh", None), Ok(EnergyUnit::MegawattHour));
        assert_eq!(unit("mwh", None), Err(EnergyIssue::UnitAmbiguous));
        assert_eq!(unit("kWh", Some(22)), Err(EnergyIssue::UnitConflict));
        assert_eq!(unit("", Some(30)), Ok(EnergyUnit::WattHour));
        assert_eq!(unit("V", None), Err(EnergyIssue::UnitUnknown));
        assert_eq!(resolve_unit(None, None), Err(EnergyIssue::UnitMissing));
    }

    #[test]
    fn differences_are_exact() {
        let session = json!({});
        let measurement = json!({ "unit": "kWh", "scale": 0, "values": [{ "value": "9007199254740993.1" }, { "value": "9007199254740993.4" }] });
        assert_eq!(delta_energy(&session, &measurement), Ok(d("1080000")));
        let broken = json!({ "unit": "kWh", "scale": 0, "values": [{ "value": "1" }, { "value": "x" }, { "value": "2" }] });
        assert_eq!(delta_energy(&session, &broken), Err(EnergyIssue::InvalidValue));
    }

    #[test]
    fn kwh_is_exact_or_rounded() {
        assert_eq!(joules_to_kwh(&d("1080000")), d("0.3"));
        assert_eq!(joules_to_kwh(&d("1")).to_string(), "2.777777777777777777777777777777778e-7");
        assert_eq!(joules_to_kwh(&Decimal::zero()), Decimal::zero());
    }

    #[test]
    fn rules() {
        let rule = json!([">", "1500", "kWh"]);
        let assess = |joules: &str| assess_import(&d(joules), Some(&rule)).result;
        assert_eq!(assess("5400000000"), TotalEnergyPlausibility::Plausible);
        assert_eq!(assess("5400000001"), TotalEnergyPlausibility::Implausible);
        assert_eq!(assess("-1"), TotalEnergyPlausibility::Implausible);
        assert_eq!(assess_import(&d("1"), None).result, TotalEnergyPlausibility::NotEvaluated);
    }
}
