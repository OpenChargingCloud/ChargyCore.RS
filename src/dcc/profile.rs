/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What the results of a calibration say about a meter: the ranges it was
//! calibrated in, its uncertainty and bias in both directions of energy, and
//! the resistance of its cable.

use super::document::{tokens, Element, DCC};
use super::quantity::{self, kelvin, percent_factor, quotient, Expanded, Measure, Unit, WORKING};
use crate::decimal::{Decimal, Rounding};
use crate::json::{json, Value};
use regex::Regex;
use std::sync::LazyLock;

/// Rounded, in plain notation.
pub fn clean(value: &Decimal, places: usize) -> String {
    value.round_places(places, Rounding::HalfEven).to_fixed()
}

fn hundred() -> Decimal {
    Decimal::new(1, 2)
}

fn square(value: &Decimal) -> Decimal {
    value.mul(value).round(WORKING)
}

/// The largest uncertainty of a direction.
#[derive(Debug, Clone, PartialEq)]
pub struct Largest {
    pub expanded: Expanded,
    pub standard: Decimal,
}

fn record(largest: &mut Option<Largest>, expanded: &Expanded) {
    if expanded.value.is_negative() || expanded.factor <= Decimal::zero() {
        return;
    }
    let standard = expanded.standard();
    if largest.as_ref().is_none_or(|known| standard > known.standard) {
        *largest = Some(Largest { expanded: expanded.clone(), standard });
    }
}

/// What the certificate says about one direction of energy.
#[derive(Debug, Default)]
pub struct Direction {
    pub percent: Option<Largest>,
    joules: Option<Largest>,
    biases: Vec<Decimal>,
}

impl Direction {
    /// The mean systematic deviation in per cent.
    pub fn bias(&self) -> Option<Decimal> {
        let sum = self.biases.iter().fold(Decimal::zero(), |sum, bias| sum.add(bias).round(WORKING));
        let mean = || quotient(&sum, &(self.biases.len() as i64).into()).round_places(6, Rounding::HalfEven);
        (!self.biases.is_empty()).then(mean)
    }

    pub fn to_json(&self) -> Option<Value> {
        let largest = self.percent.as_ref().or(self.joules.as_ref());
        if largest.is_none() && self.biases.is_empty() {
            return None;
        }
        let mut summary = json!({});
        if let Some(percent) = &self.percent {
            summary["relativePercent"] = format!("{} %", clean(&percent.expanded.value, 6)).into();
        }
        if let Some(joules) = &self.joules {
            summary["absoluteEnergyJoules"] = format!("{} J", clean(&joules.expanded.value, 6)).into();
        }
        summary["coverageFactor"] = largest.map_or("2".into(), |largest| clean(&largest.expanded.factor, 4)).into();
        if let Some(bias) = self.bias() {
            summary["systematicBiasPercent"] = format!("{} %", bias.to_fixed()).into();
        }
        Some(summary)
    }
}

/// The calibrated resistance of a cable and its contacts, in ohm.
#[derive(Debug, Clone)]
pub struct Resistance {
    pub ohm: Decimal,
    pub standard: Decimal,
    pub factor: Decimal,
    pub text: String,
}

impl Resistance {
    fn new(measure: &Measure) -> Self {
        let expanded = measure.uncertainty.clone().unwrap_or(Expanded { value: Decimal::zero(), factor: 1i64.into() });
        let (scale, unit) = if measure.value < 1i64.into() { (3, "mΩ") } else { (0, "Ω") };
        let text = |value: &Decimal| clean(&value.scale10(scale), 6);
        Self {
            ohm: measure.value.round_places(9, Rounding::HalfEven),
            standard: expanded.standard().round_places(9, Rounding::HalfEven),
            factor: expanded.factor.round_places(4, Rounding::HalfEven),
            text: format!("({} ±{}) {unit}, k={}", text(&measure.value), text(&expanded.value), clean(&expanded.factor, 3)),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "resistanceOhm": self.ohm.to_fixed(),
            "standardUncertaintyOhm": self.standard.to_fixed(),
            "coverageFactor": self.factor.to_fixed(),
            "displayText": self.text,
        })
    }
}

/// The operating conditions a calibration covers.
pub const RANGES: [(&str, &str); 4] = [("current", "A"), ("voltage", "V"), ("power", "W"), ("temperature", "K")];

#[derive(Debug, Default)]
pub struct Profile {
    pub charge: Direction,
    pub discharge: Direction,
    /// The limits in the order of [`RANGES`].
    pub ranges: [Option<(Decimal, Decimal)>; 4],
    pub resistance: Option<Resistance>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Scope {
    Charge,
    Discharge,
    Both,
}

static DISCHARGE: LazyLock<Regex> = LazyLock::new(|| words(
    "chargy_discharge|eichrecht_export|iec_export|discharge|discharging|export|2\\.8\\.0|entladung|rueckspeisung|rückspeisung",
));
static CHARGE: LazyLock<Regex> = LazyLock::new(|| words(
    "chargy_charge|eichrecht_import|iec_import|charge|charging|import|1\\.8\\.0|ladung|bezug",
));

fn words(alternatives: &str) -> Regex {
    Regex::new(&format!(r"(?-u:\b)(?:{alternatives})(?-u:\b)")).expect("a valid pattern")
}

/// Texts of a name in all its languages.
pub fn names(element: &Element) -> impl Iterator<Item = String> + '_ {
    let texts = element.dcc("name").into_iter().flat_map(|name| name.all(DCC, "content"));
    texts.map(|content| content.text().trim().to_string()).filter(|text| !text.is_empty())
}

impl Scope {
    /// The direction an element names itself, otherwise that of its parent.
    fn within(self, element: &Element) -> Self {
        let own = [element.attribute("refType"), element.attribute("id")].into_iter().flatten().map(ToString::to_string);
        let text = own.chain(names(element)).collect::<Vec<_>>().join(" ").to_lowercase();
        match (CHARGE.is_match(&text), DISCHARGE.is_match(&text)) {
            (true, false) => Self::Charge,
            (false, true) => Self::Discharge,
            _ => self,
        }
    }
}

/// Energy in joules or power in watts.
struct Load {
    is_energy: bool,
    value: Decimal,
    uncertainty: Option<Expanded>,
}

impl Load {
    fn new(measure: &Measure) -> Option<Self> {
        let factor: Decimal = match measure.unit {
            Unit::WattHour => 3600i64.into(),
            Unit::Joule | Unit::Watt => 1i64.into(),
            _ => return None,
        };
        let uncertainty = measure.uncertainty.as_ref().filter(|u| !u.value.is_negative() && u.factor > Decimal::zero());
        Some(Self {
            is_energy: measure.unit != Unit::Watt,
            value: measure.value.mul(&factor),
            uncertainty: uncertainty.map(|u| Expanded { value: u.value.mul(&factor), factor: u.factor.clone() }),
        })
    }
}

/// Items of the `dcc:list` with this name, such as `results` and `result`.
fn listed<'a>(parent: &'a Element, list: &str, item: &'a str) -> impl Iterator<Item = &'a Element> {
    parent.dcc(list).into_iter().flat_map(move |list| list.all(DCC, item))
}

/// The value of a quantity.
fn value_of(quantity: &Element) -> Option<&Element> {
    quantity.elements().find(|child| &*child.name.ns == super::document::SI)
}

impl Profile {
    pub fn new(certificate: &Element) -> Self {
        let mut profile = Self::default();
        let Some(results) = certificate.dcc("measurementResults") else { return profile };
        profile.conditions(results);
        for measurement in results.all(DCC, "measurementResult") {
            profile.conditions(measurement);
            let scope = Scope::Both.within(measurement);
            for result in listed(measurement, "results", "result") {
                let scope = scope.within(result);
                if let Some(data) = result.dcc("data") {
                    profile.group(data, scope.within(data));
                }
            }
        }
        profile
    }

    fn directions(&mut self, scope: Scope) -> impl Iterator<Item = &mut Direction> {
        let charge = (scope != Scope::Discharge).then_some(&mut self.charge);
        charge.into_iter().chain((scope != Scope::Charge).then_some(&mut self.discharge))
    }

    fn uncertain(&mut self, scope: Scope, percent: &Expanded) {
        self.directions(scope).for_each(|direction| record(&mut direction.percent, percent));
    }

    /// Relative uncertainties without a coverage factor are meant for `k = 2`.
    fn uncertain_values(&mut self, scope: Scope, percentages: Vec<Decimal>) {
        for value in percentages {
            self.uncertain(scope, &Expanded { value: value.abs(), factor: 2i64.into() });
        }
    }

    fn biased(&mut self, scope: Scope, percent: &Decimal) {
        self.directions(scope).for_each(|direction| direction.biases.push(percent.clone()));
    }

    fn extend_range(&mut self, measure: &Measure) {
        let (index, value) = match measure.unit {
            Unit::Ampere => (0, measure.value.clone()),
            Unit::Volt => (1, measure.value.clone()),
            Unit::Watt => (2, measure.value.clone()),
            Unit::Kelvin => (3, measure.value.clone()),
            Unit::Celsius => (3, kelvin(&measure.value)),
            _ => return,
        };
        self.ranges[index] = Some(match self.ranges[index].take() {
            None => (value.clone(), value),
            Some((min, max)) => (min.min(value.clone()), max.max(value)),
        });
    }

    /// The ranges of the conditions during the calibration.
    fn conditions(&mut self, element: &Element) {
        fn visit(profile: &mut Profile, group: &Element) {
            for item in group.elements().filter(|item| &*item.name.ns == DCC) {
                match item.name.local.as_str() {
                    "list" => visit(profile, item),
                    "quantity" => value_of(item).map(quantity::measures).into_iter().flatten().for_each(|m| profile.extend_range(&m)),
                    _ => {}
                }
            }
        }
        for condition in listed(element, "influenceConditions", "influenceCondition") {
            if let Some(data) = condition.dcc("data") {
                visit(self, data);
            }
        }
    }

    fn uncertainties(&mut self, element: &Element, scope: Scope) {
        for relative in listed(element, "uncertainties", "uncertainty").filter_map(|uncertainty| uncertainty.dcc("relativeUncertainty")) {
            let text = |ns_dcc: bool, name: &str| {
                let child = if ns_dcc { relative.dcc(name) } else { relative.si(name) };
                child.map(Element::text)
            };
            let either = |ns_dcc, single: &str, list: &str| text(ns_dcc, single).or_else(|| text(ns_dcc, list)).unwrap_or_default();
            let values = either(true, "relativeUncertaintyValue", "relativeUncertaintyValueXMLList");
            let units = either(false, "unitRelativeUncertainty", "unitRelativeUncertaintyXMLList");
            let factors = either(false, "coverageFactor", "coverageFactorXMLList");
            let units: Vec<_> = tokens(&units).collect();
            // One unreadable factor makes all of them unreadable.
            let factors: Vec<_> = tokens(&factors).map(quantity::decimal).collect::<Option<_>>().unwrap_or_default();
            for (index, value) in tokens(&values).enumerate() {
                let unit = units.get(index).or(units.first()).and_then(|unit| percent_factor(unit));
                let factor = factors.get(index).or(factors.first()).cloned().unwrap_or_else(|| 2i64.into());
                if let (Some(value), Some(unit)) = (quantity::decimal(value), unit) {
                    self.uncertain(scope, &Expanded { value: value.abs().mul(&unit).round(WORKING), factor });
                }
            }
        }
    }

    /// `dcc:data` or a `dcc:list`: nested lists first, then the quantities
    /// next to each other, which may be reference and measured values.
    fn group(&mut self, group: &Element, scope: Scope) {
        self.uncertainties(group, scope);
        for list in group.all(DCC, "list") {
            self.conditions(list);
            self.group(list, scope.within(list));
        }
        let (mut references, mut measured) = (Vec::new(), Vec::new());
        for quantity in group.all(DCC, "quantity") {
            self.quantity(quantity, scope, &mut references, &mut measured);
        }
        for (reference, measured) in references.iter().zip(&measured) {
            if measured.is_energy != reference.is_energy || reference.value <= Decimal::zero() {
                continue;
            }
            let percent = |value: &Decimal| quotient(value, &reference.value).mul(&hundred());
            self.biased(scope, &percent(&measured.value.sub(&reference.value).round(WORKING)));
            if let (Some(a), Some(b)) = (&reference.uncertainty, &measured.uncertainty) {
                let combined = square(&a.standard()).add(&square(&b.standard())).round(WORKING).sqrt(WORKING);
                self.uncertain(scope, &Expanded { value: percent(&combined.mul(&2i64.into()).round(WORKING)), factor: 2i64.into() });
            }
        }
    }

    fn quantity(&mut self, quantity: &Element, scope: Scope, references: &mut Vec<Load>, measured: &mut Vec<Load>) {
        self.conditions(quantity);
        let scope = scope.within(quantity);
        let types: Vec<_> = tokens(quantity.attribute("refType").unwrap_or_default()).collect();
        let is = |names: &[&str]| types.iter().any(|name| names.contains(name));

        self.uncertainties(quantity, scope);
        if let Some(outdated) = quantity.dcc("relativeUncertainty") {
            self.uncertain_values(scope, quantity::outdated_percentages(outdated));
        }

        let Some(value) = value_of(quantity) else { return };
        let measures = quantity::measures(value);
        if is(&["chargy_operatingRange", "basic_nominalValue", "basic_referenceValue"]) || value.name.local == "realInterval" {
            measures.iter().for_each(|measure| self.extend_range(measure));
        }
        if self.resistance.is_none() {
            let resistance = measures.iter().find(|measure| measure.unit == Unit::Ohm && !measure.value.is_negative());
            self.resistance = resistance.map(Resistance::new);
        }
        if is(&["basic_relativeMeasurementUncertainty", "chargy_relativeUncertainty"]) {
            self.uncertain_values(scope, quantity::percentages(value).0);
        }
        if is(&["basic_measurementErrorRelative", "basic_relativeMeasurementError", "chargy_systematicBias"]) {
            let (biases, uncertainties) = quantity::percentages(value);
            biases.iter().for_each(|bias| self.biased(scope, bias));
            uncertainties.iter().for_each(|uncertainty| self.uncertain(scope, uncertainty));
        }

        let is_uncertainty = is(&["chargy_absoluteEnergyUncertainty"]);
        for load in measures.iter().filter_map(Load::new) {
            if is_uncertainty {
                if load.is_energy {
                    let stated = load.uncertainty.clone().unwrap_or_else(|| Expanded { value: load.value.abs(), factor: 2i64.into() });
                    self.directions(scope).for_each(|direction| record(&mut direction.joules, &stated));
                }
            } else if let Some(uncertainty) = load.uncertainty.as_ref().filter(|_| !load.value.is_zero()) {
                let value = quotient(&uncertainty.value, &load.value.abs()).mul(&hundred());
                self.uncertain(scope, &Expanded { value, factor: uncertainty.factor.clone() });
            }
            match (is(&["basic_referenceValue"]), is(&["basic_measuredValue"])) {
                (true, false) => references.push(load),
                (false, true) => measured.push(load),
                (true, true) => {
                    measured.push(Load { uncertainty: load.uncertainty.clone(), value: load.value.clone(), ..load });
                    references.push(load);
                }
                _ => {}
            }
        }
    }

    pub fn ranges_json(&self) -> Value {
        RANGES.iter().zip(&self.ranges).filter_map(|((quantity, unit), range)| {
            let (min, max) = range.as_ref()?;
            Some(json!({ "quantity": quantity, "min": clean(min, 6), "max": clean(max, 6), "unit": unit }))
        }).collect()
    }

    /// How differently charging and discharging deviate, in per cent.
    pub fn round_trip_bias(&self) -> Option<Decimal> {
        Some(self.charge.bias()?.sub(&self.discharge.bias()?)).filter(|bias| !bias.is_zero())
    }
}
