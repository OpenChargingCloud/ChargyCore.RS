/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Physical quantities as metrological text: `"(48210.000 ±0.190) kWh, k=2"`.

use std::sync::LazyLock;

use metrological_cbor::{Measurement, Unit, UnitExpr};
use regex::Regex;

use crate::decimal::Decimal;
use crate::energy::{joules_to_kwh, watt_hours_to_joules};

/// A quantity with everything its text states.
#[derive(Debug, Clone, PartialEq)]
pub struct Quantity(Measurement);

fn scaled(value: &metrological_cbor::Decimal, power: i32) -> Option<Decimal> {
    let sign = if value.is_negative() { "-" } else { "" };
    Decimal::parse(&format!("{sign}{}e{}", value.coefficient().to_abs_decimal_string(), value.exponent() + power)).ok()
}

impl Quantity {
    pub fn parse(text: &str) -> Option<Self> {
        Measurement::parse(text).ok().map(Self)
    }

    pub fn measurement(&self) -> &Measurement {
        &self.0
    }

    /// `None` for compound units and units outside the standard.
    pub fn unit(&self) -> Option<Unit> {
        match self.0.unit() {
            UnitExpr::Named(unit) => Unit::from_id(unit.id()),
            UnitExpr::Product(_) => None,
        }
    }

    pub fn same_unit(&self, other: &Self) -> bool {
        self.0.unit().same_unit_quantity(other.0.unit())
    }

    /// The value in the unit without a prefix: Wh for kWh.
    pub fn base_value(&self) -> Decimal {
        scaled(self.0.value(), self.0.prefix().exponent().into()).unwrap_or_else(Decimal::zero)
    }

    /// The stated uncertainty in the unit without a prefix.
    pub fn base_uncertainty(&self) -> Option<Decimal> {
        scaled(self.0.uncertainty()?.magnitude(), self.0.prefix().exponent().into())
    }

    /// The factor between the stated and the standard uncertainty.
    pub fn coverage_factor(&self) -> Decimal {
        self.0.uncertainty().and_then(|u| scaled(u.coverage_factor()?, 0)).unwrap_or_else(|| 1i64.into())
    }

    fn in_joules(&self, base: Decimal) -> Option<Decimal> {
        match self.unit()? {
            Unit::WattHour => Some(watt_hours_to_joules(&base)),
            Unit::Joule => Some(base),
            _ => None,
        }
    }

    /// `None` when the quantity is no energy.
    pub fn joules(&self) -> Option<Decimal> {
        self.in_joules(self.base_value())
    }

    pub fn joules_uncertainty(&self) -> Option<Decimal> {
        self.in_joules(self.base_uncertainty()?)
    }

    fn in_milliseconds(&self, base: Decimal) -> Option<Decimal> {
        let factor: i64 = match self.unit()? {
            Unit::Second => 1_000,
            Unit::Minute => 60_000,
            Unit::Hour => 3_600_000,
            Unit::Day => 86_400_000,
            _ => return None,
        };
        Some(base.times(&factor.into()))
    }
}

/// An energy in joules.
pub fn joules(text: &str) -> Option<Decimal> {
    Quantity::parse(text)?.joules()
}

/// The stated uncertainty of an energy in joules. `None` when there is none,
/// which does not mean that it is zero.
pub fn joules_uncertainty(text: &str) -> Option<Decimal> {
    Quantity::parse(text)?.joules_uncertainty()
}

pub fn coverage_factor(text: &str) -> String {
    Quantity::parse(text).map_or_else(|| "1".into(), |quantity| quantity.coverage_factor().to_fixed())
}

/// An ISO 8601 duration, `P2DT4H11M12.340S`. Clocks state their uptime this way.
static ISO_DURATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^P(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+(?:\.[0-9]+)?)S)?)?$").expect("a valid pattern")
});

pub(crate) fn is_iso_duration(text: &str) -> bool {
    !matches!(text, "P" | "PT") && ISO_DURATION.is_match(text)
}

/// A duration in milliseconds, from metrological text or ISO 8601.
pub fn milliseconds(text: &str) -> Option<Decimal> {
    if let Some(parts) = ISO_DURATION.captures(text).filter(|_| is_iso_duration(text)) {
        return [86_400_000i64, 3_600_000, 60_000, 1_000].into_iter().zip(1..).try_fold(Decimal::zero(), |sum, (factor, group)| {
            let part = parts.get(group).map_or("0", |part| part.as_str());
            Some(sum.plus(&Decimal::parse(part).ok()?.times(&factor.into())))
        });
    }
    let quantity = Quantity::parse(text)?;
    quantity.in_milliseconds(quantity.base_value())
}

/// The uncertainty of a duration, which is zero when none is stated.
pub fn milliseconds_uncertainty(text: &str) -> Option<Decimal> {
    let quantity = Quantity::parse(text)?;
    if quantity.measurement().uncertainty().is_none() {
        return Some(Decimal::zero());
    }
    quantity.in_milliseconds(quantity.base_uncertainty()?)
}

pub fn milliseconds_text(milliseconds: &Decimal) -> String {
    format!("{milliseconds} ms")
}

/// An energy for display, `68.42 kWh`.
pub fn kwh_text(joules: &Decimal) -> String {
    format!("{} kWh", joules_to_kwh(joules).to_fixed())
}

pub fn joules_text(joules: &Decimal) -> String {
    format!("{} J", joules.to_fixed())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: Option<Decimal>) -> Option<String> {
        value.map(|v| v.to_string())
    }

    #[test]
    fn energies_are_exact() {
        for (input, expected) in [
            ("68.420 kWh", Some("246312000")), ("48210 Wh", Some("173556000")), ("(68.420 ±0.310) kWh, k=2", Some("246312000")),
            ("1.2 MWh", Some("4320000000")), ("3.6 MJ", Some("3600000")), ("-1 mWh", Some("-3.6")),
            ("0.123456789012345678901234567890123 Wh", Some("444.4444404444444440444444444044428")),
            ("5 kW", None), ("5", None), ("", None), ("5 kWh/m^2", None),
        ] {
            assert_eq!(text(joules(input)).as_deref(), expected, "{input}");
        }
        let reading = "(48210.000 ±0.190) kWh, k=2";
        assert_eq!(text(joules_uncertainty(reading)).as_deref(), Some("684000"));
        assert_eq!(coverage_factor(reading), "2");
        assert_eq!(joules_uncertainty("48210 kWh"), None);
        assert_eq!(coverage_factor("48210 kWh"), "1");
        assert_eq!(kwh_text(&joules("48210 Wh").unwrap()), "48.21 kWh");
        assert_eq!(kwh_text(&joules("1 J").unwrap()), "0.0000002777777777777777777777777777777778 kWh");
    }

    #[test]
    fn durations() {
        for (input, expected) in [
            ("120 ms", Some("120")), ("(120 ±25) ms", Some("120")), ("12.034 s", Some("12034")), ("500 µs", Some("0.5")),
            ("15 min", Some("900000")), ("-0.310 s", Some("-310")), ("2 h", Some("7200000")), ("1 d", Some("86400000")),
            ("P2DT4H11M12.340S", Some("187872340")), ("PT15M", Some("900000")), ("P", None), ("PT", None), ("P1W", None),
            ("1 kWh", None), ("", None), ("now", None),
        ] {
            assert_eq!(text(milliseconds(input)).as_deref(), expected, "{input}");
        }
        assert_eq!(text(milliseconds_uncertainty("(0.120 ±0.025) s")).as_deref(), Some("25"));
        assert_eq!(text(milliseconds_uncertainty("120 ms")).as_deref(), Some("0"));
        assert_eq!(milliseconds_uncertainty("P1D"), None);
    }
}
