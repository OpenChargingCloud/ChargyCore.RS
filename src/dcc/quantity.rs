/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Quantities of the digital SI (D-SI): values, their units and their
//! uncertainties.

use super::document::{tokens, Element, SI};
use crate::decimal::{Context, Decimal, Rounding};

/// Digits and rounding of all calculations with certified values.
pub const WORKING: Context = Context { precision: 50, rounding: Rounding::HalfEven };

pub fn quotient(a: &Decimal, b: &Decimal) -> Decimal {
    a.div(b, WORKING).unwrap_or_else(|_| Decimal::zero())
}

/// The units calibrations of energy meters are about.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Unit {
    Ampere,
    Volt,
    Watt,
    WattHour,
    Joule,
    Ohm,
    Kelvin,
    Celsius,
    /// A valid unit that is of no interest here.
    Other,
}

const UNITS: [&str; 46] = [
    "one", "second", "metre", "meter", "gram", "kilogram", "ampere", "kelvin", "mole", "candela", "hertz", "newton", "pascal", "joule",
    "watt", "coulomb", "volt", "farad", "ohm", "siemens", "weber", "tesla", "henry", "degreecelsius", "lumen", "lux", "becquerel",
    "gray", "sievert", "katal", "radian", "steradian", "minute", "hour", "day", "degree", "litre", "liter", "tonne", "percent",
    "permille", "ppm", "partspermillion", "var", "bit", "byte",
];

const PREFIXES: [(&str, i64); 24] = [
    ("quetta", 30), ("ronna", 27), ("yotta", 24), ("zetta", 21), ("exa", 18), ("peta", 15), ("tera", 12), ("giga", 9), ("mega", 6),
    ("kilo", 3), ("hecto", 2), ("deca", 1), ("deci", -1), ("centi", -2), ("milli", -3), ("micro", -6), ("nano", -9), ("pico", -12),
    ("femto", -15), ("atto", -18), ("zepto", -21), ("yocto", -24), ("ronto", -27), ("quecto", -30),
];

/// Reads `\kilo\watt\hour` as watt hours and the power of ten 3. `kind` is the
/// identifier of the quantity, which tells active power from apparent power.
fn parse_unit(text: &str, kind: Option<&str>) -> Option<(Unit, i64)> {
    /// A prefix, a unit and its exponent.
    struct Term(i64, &'static str, i64, i64);
    let mut terms: Vec<Term> = Vec::new();
    let mut prefix = None;
    for token in text.trim().strip_prefix('\\')?.split('\\').map(str::trim).filter(|token| !token.is_empty()) {
        let token = token.to_lowercase();
        if let Some(power) = token.strip_prefix("tothe{").and_then(|rest| rest.strip_suffix('}')) {
            let (numerator, denominator) = power.trim().split_once(['/', '_']).unwrap_or((power.trim(), "1"));
            let last = terms.last_mut().filter(|_| prefix.is_none())?;
            (last.2, last.3) = (numerator.parse().ok()?, denominator.parse().ok()?);
            if last.2 == 0 || last.3 <= 0 || last.2.abs() >= 1 << 53 || last.3 >= 1 << 53 {
                return None;
            }
        } else if let Some((_, power)) = PREFIXES.iter().find(|(name, _)| *name == token) {
            if prefix.replace(*power).is_some() {
                return None;
            }
        } else {
            let name = UNITS.iter().find(|name| **name == token)?;
            if token == "kilogram" && prefix.is_some() {
                return None;
            }
            terms.push(Term(if token == "kilogram" { 3 } else { prefix.take().unwrap_or(0) }, name, 1, 1));
        }
    }
    if prefix.is_some() || terms.is_empty() {
        return None;
    }

    // A temperature with a prefix is a difference and nothing to calculate with.
    let is_simple = terms.iter().enumerate().all(|(index, term)| term.0 == 0 || index == 0 && (term.2, term.3) == (1, 1));
    let mut power = 0i64;
    for Term(prefix, name, numerator, denominator) in &terms {
        let weighted = prefix.checked_mul(*numerator)?;
        if *prefix != 0 && !is_simple && *name == "degreecelsius" || weighted % denominator != 0 {
            return None;
        }
        power = power.checked_add(weighted / denominator)?;
    }

    let kind = kind.unwrap_or_default().to_lowercase();
    let is_active = kind.ends_with("/activepower") || kind.ends_with("#activepower") || kind.ends_with("/power");
    let names: Vec<_> = terms.iter().map(|term| term.1).collect();
    let is_plain = if let [term] = terms.as_slice() { term.2 == term.3 } else { terms.iter().all(|term| (term.2, term.3) == (1, 1)) };
    let unit = match names.as_slice() {
        _ if !is_plain => Unit::Other,
        ["ampere"] => Unit::Ampere,
        ["volt"] => Unit::Volt,
        ["watt"] => Unit::Watt,
        ["volt", "ampere"] if is_active => Unit::Watt,
        ["watt", "hour"] => Unit::WattHour,
        ["joule"] => Unit::Joule,
        ["ohm"] => Unit::Ohm,
        ["kelvin"] => Unit::Kelvin,
        ["degreecelsius"] => Unit::Celsius,
        _ => Unit::Other,
    };
    Some((unit, power))
}

/// Numbers beyond these limits are no measurements, but slow to calculate with.
const MAX_DIGITS: usize = 1000;
const MAX_EXPONENT: i64 = 10_000;

/// A number as the digital SI writes it. `NaN` and infinity are none.
pub fn decimal(text: &str) -> Option<Decimal> {
    let text = text.trim();
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let digits = mantissa.chars().filter(char::is_ascii_digit).skip_while(|digit| *digit == '0').count();
    let places = mantissa.split_once('.').map_or(0, |(_, places)| places.len());
    let exponent = exponent.parse::<i64>().ok()?.checked_sub(i64::try_from(places).ok()?)?;
    if digits > MAX_DIGITS || exponent.abs() > MAX_EXPONENT { None } else { Decimal::parse(text).ok() }
}

fn si_decimal(parent: &Element, name: &str) -> Option<Decimal> {
    decimal(&parent.si(name)?.text())
}

/// The first of these elements that says anything.
fn si_text(parent: &Element, names: [&str; 2]) -> Option<String> {
    names.into_iter().filter_map(|name| Some(parent.si(name)?.text().trim().to_string())).find(|text| !text.is_empty())
}

#[derive(Debug, Clone, PartialEq)]
enum Stated {
    /// With a coverage factor.
    Expanded(Decimal, Decimal),
    Standard(Decimal),
    /// The standard uncertainty that comes with another kind of statement.
    Implied(Option<Decimal>),
}

#[derive(Debug, Clone, PartialEq)]
struct Uncertainty {
    stated: Stated,
    /// Whether its distribution has a known name.
    is_known: bool,
}

fn is_known_distribution(name: &str) -> bool {
    let name = name.trim().to_lowercase();
    ["", "normal", "gaussian", "rectangular", "uniform", "triangular", "u-shaped", "u-shape", "arcsine", "student-t", "t"]
        .contains(&name.as_str())
}

impl Uncertainty {
    /// Of a value or a list: in its own element, or as older certificates
    /// state it, directly within the value.
    fn container<'a>(element: &'a Element, name: &str, outdated: [&str; 2]) -> Option<&'a Element> {
        element.si(name).or_else(|| outdated.iter().any(|name| element.si(name).is_some()).then_some(element))
    }

    fn read(container: &Element) -> Option<Self> {
        let known = |element: &Element| element.si("distribution").is_none_or(|name| is_known_distribution(&name.text()));
        if let Some(expanded) = container.si("expandedMU") {
            let stated = Stated::Expanded(si_decimal(expanded, "valueExpandedMU")?, si_decimal(expanded, "coverageFactor")?);
            return Some(Self { stated, is_known: known(expanded) });
        }
        if let Some(expanded) = container.si("expandedUnc") {
            let stated = Stated::Expanded(si_decimal(expanded, "uncertainty")?, si_decimal(expanded, "coverageFactor")?);
            return Some(Self { stated, is_known: known(expanded) });
        }
        if let Some(interval) = container.si("coverageInterval") {
            return Some(Self { stated: Stated::Implied(Some(si_decimal(interval, "standardUnc")?)), is_known: true });
        }
        if let Some(standard) = container.si("standardMU") {
            return Some(Self { stated: Stated::Standard(si_decimal(standard, "valueStandardMU")?), is_known: known(standard) });
        }
        let other = container.si("coverageIntervalMU").or_else(|| container.si("dependenciesMU"))?;
        Some(Self { stated: Stated::Implied(si_decimal(other, "valueStandardMU")), is_known: true })
    }

    /// One for each of `count` values.
    fn read_list(container: &Element, count: usize) -> Option<Vec<Self>> {
        let column = |element: &Element, name: &str| -> Option<Vec<Decimal>> {
            let values: Vec<_> = tokens(&element.si(name)?.text()).map(decimal).collect::<Option<_>>()?;
            Some((0..count).filter_map(|index| pick(&values, index).cloned()).collect()).filter(|all: &Vec<_>| all.len() == count)
        };
        let known = |element: &Element, index| {
            let names = element.si("distributionXMLList").map(Element::text).unwrap_or_default();
            pick(&tokens(&names).collect::<Vec<_>>(), index).is_none_or(|name| is_known_distribution(name))
        };
        let expanded = container.si("expandedMUXMLList").map(|list| (list, "valueExpandedMUXMLList"))
            .or_else(|| container.si("expandedUncXMLList").map(|list| (list, "uncertaintyXMLList")));
        if let Some((list, name)) = expanded {
            let (values, factors) = (column(list, name)?, column(list, "coverageFactorXMLList")?);
            return Some(values.into_iter().zip(factors).enumerate()
                .map(|(index, (value, factor))| Self { stated: Stated::Expanded(value, factor), is_known: known(list, index) }).collect());
        }
        if let Some(list) = container.si("standardMUXMLList") {
            return Some(column(list, "valueStandardMUXMLList")?.into_iter().enumerate()
                .map(|(index, value)| Self { stated: Stated::Standard(value), is_known: known(list, index) }).collect());
        }
        let interval = container.si("coverageIntervalMUXMLList").map(|list| (list, "valueStandardMUXMLList"))
            .or_else(|| container.si("coverageIntervalXMLList").map(|list| (list, "standardUncXMLList")));
        if let Some((list, name)) = interval {
            return Some(column(list, name)?.into_iter()
                .map(|value| Self { stated: Stated::Implied(Some(value)), is_known: true }).collect());
        }
        let all: Vec<_> = container.si("dependenciesMUXMLList")?.all(SI, "dependenciesMU")
            .map(|element| Self { stated: Stated::Implied(si_decimal(element, "valueStandardMU")), is_known: true }).collect();
        (0..count).map(|index| pick(&all, index).cloned()).collect()
    }
}

/// A list with a single item means it for all.
fn pick<T>(items: &[T], index: usize) -> Option<&T> {
    if items.len() == 1 { items.first() } else { items.get(index) }
}

#[derive(Debug, Clone, PartialEq)]
struct Real {
    value: Decimal,
    unit: String,
    kind: Option<String>,
    uncertainty: Option<Uncertainty>,
}

/// An expanded uncertainty and its coverage factor.
#[derive(Debug, Clone, PartialEq)]
pub struct Expanded {
    pub value: Decimal,
    pub factor: Decimal,
}

impl Expanded {
    pub fn standard(&self) -> Decimal {
        quotient(&self.value, &self.factor)
    }
}

/// A quantity in its unit without a prefix.
#[derive(Debug, Clone, PartialEq)]
pub struct Measure {
    pub unit: Unit,
    pub value: Decimal,
    pub uncertainty: Option<Expanded>,
}

pub fn kelvin(celsius: &Decimal) -> Decimal {
    celsius.add(&Decimal::new(27315, -2)).round(WORKING)
}

/// The factor from a relative unit to per cent.
pub fn percent_factor(unit: &str) -> Option<Decimal> {
    match unit.trim() {
        r"\percent" | "%" => Some(Decimal::new(1, 0)),
        r"\one" | "1" => Some(Decimal::new(1, 2)),
        r"\ppm" | "ppm" => Some(Decimal::new(1, -4)),
        _ => None,
    }
}

impl Real {
    /// `defaults` are the unit, the kind and the uncertainty of the list.
    fn read(element: &Element, defaults: Option<&Self>) -> Option<Self> {
        let unit = si_text(element, ["unit", "unit"]).or_else(|| defaults.map(|list| list.unit.clone()).filter(|unit| !unit.is_empty()));
        Some(Self {
            value: si_decimal(element, "value")?,
            unit: unit?,
            kind: si_text(element, ["quantityTypeSIDF", "quantityTypeQUDT"]).or_else(|| defaults?.kind.clone()),
            uncertainty: match Uncertainty::container(element, "measurementUncertaintyUnivariate", ["expandedUnc", "coverageInterval"]) {
                Some(container) => Some(Uncertainty::read(container)?),
                None => defaults.and_then(|list| list.uncertainty.clone()),
            },
        })
    }

    fn read_constant(element: &Element) -> Option<Self> {
        let standard = si_decimal(element, "valueStandardMU");
        let uncertainty = standard.map(|value| Uncertainty { stated: Stated::Standard(value), is_known: true });
        Some(Self { uncertainty, ..Self::read(element, None)? })
    }

    fn read_list(list: &Element) -> Option<Vec<Self>> {
        let defaults = Self {
            value: Decimal::zero(),
            unit: si_text(list, ["listUnit", "listUnit"]).unwrap_or_default(),
            kind: si_text(list, ["listQuantityTypeSIDF", "listQuantityTypeQUDT"]),
            uncertainty: match list.si("listMeasurementUncertaintyUnivariate") {
                Some(container) => Some(Uncertainty::read(container)?),
                None => None,
            },
        };
        list.all(SI, "real").map(|real| Self::read(real, Some(&defaults))).collect()
    }

    fn read_xml_list(list: &Element) -> Option<Vec<Self>> {
        let text = |name: &str| list.si(name).map(Element::text);
        let values: Vec<_> = tokens(&text("valueXMLList")?).map(decimal).collect::<Option<_>>()?;
        let units = text("unitXMLList")?;
        let units: Vec<_> = tokens(&units).collect();
        let kinds = text("quantityTypeSIDFXMLList").or_else(|| text("quantityTypeQUDTXMLList")).unwrap_or_default();
        let kinds: Vec<_> = tokens(&kinds).collect();
        let uncertainties = match Uncertainty::container(list, "measurementUncertaintyUnivariateXMLList", ["expandedUncXMLList", "coverageIntervalXMLList"]) {
            Some(container) => Uncertainty::read_list(container, values.len())?,
            None => Vec::new(),
        };
        values.into_iter().enumerate().map(|(index, value)| Some(Self {
            value,
            unit: pick(&units, index)?.to_string(),
            kind: pick(&kinds, index).map(ToString::to_string),
            uncertainty: uncertainties.get(index).cloned(),
        })).collect()
    }

    fn measure(&self) -> Option<Measure> {
        let (unit, power) = parse_unit(&self.unit, self.kind.as_deref())?;
        let uncertainty = match &self.uncertainty {
            None => None,
            // Without its uncertainty the value would look exact.
            Some(Uncertainty { is_known: false, .. } | Uncertainty { stated: Stated::Implied(None), .. }) => return None,
            Some(Uncertainty { stated: Stated::Expanded(value, factor), .. }) => Some((value, factor.clone())),
            Some(Uncertainty { stated: Stated::Standard(value) | Stated::Implied(Some(value)), .. }) => Some((value, 1i64.into())),
        };
        Some(Measure {
            unit,
            value: self.value.scale10(power),
            uncertainty: uncertainty.map(|(value, factor)| Expanded { value: value.scale10(power), factor }),
        })
    }
}

fn reals(element: &Element) -> Option<Vec<Real>> {
    match element.name.local.as_str() {
        "real" => Real::read(element, None).map(|real| vec![real]),
        "constant" => Real::read_constant(element).map(|real| vec![real]),
        "realList" => Real::read_list(element),
        "realListXMLList" => Real::read_xml_list(element),
        _ => None,
    }
}

/// All values of a quantity. A list with an unknown unit has none.
pub fn measures(element: &Element) -> Vec<Measure> {
    let all = |reals: Vec<Real>| reals.iter().map(Real::measure).collect::<Option<Vec<_>>>();
    match element.name.local.as_str() {
        "realInterval" => {
            let unit = si_text(element, ["unit", "unit"]).unwrap_or_default();
            [["valueLowerBoundIncluded", "valueLowerBoundExcluded"], ["valueUpperBoundIncluded", "valueUpperBoundExcluded"]].into_iter()
                .filter_map(|names| {
                    let value = decimal(&si_text(element, names)?)?;
                    Real { value, unit: unit.clone(), kind: None, uncertainty: None }.measure()
                }).collect()
        }
        "list" => element.elements().flat_map(measures).collect(),
        // The same quantity in several units.
        "hybrid" => element.all(SI, "real").find_map(|real| Real::read(real, None)?.measure()).into_iter().collect(),
        _ => reals(element).and_then(all).unwrap_or_default(),
    }
}

/// Values and expanded uncertainties of relative quantities, in per cent.
pub fn percentages(element: &Element) -> (Vec<Decimal>, Vec<Expanded>) {
    let reals = if element.name.local == "constant" { None } else { reals(element) };
    percentages_of(reals.unwrap_or_default())
}

/// The outdated notation for the relative uncertainty of a quantity.
pub fn outdated_percentages(element: &Element) -> Vec<Decimal> {
    let single = element.dcc("relativeUncertaintySingle").and_then(|real| Real::read(real, None)).map(|real| vec![real]);
    let list = || element.dcc("relativeUncertaintyXmlList").and_then(Real::read_xml_list);
    percentages_of(single.or_else(list).unwrap_or_default()).0
}

fn percentages_of(reals: Vec<Real>) -> (Vec<Decimal>, Vec<Expanded>) {
    let (mut values, mut uncertainties) = (Vec::new(), Vec::new());
    for real in reals {
        let Some(factor) = percent_factor(&real.unit) else { continue };
        values.push(real.value.mul(&factor));
        let (value, k) = match real.uncertainty.map(|uncertainty| uncertainty.stated) {
            Some(Stated::Expanded(value, k)) => (value, k),
            Some(Stated::Standard(value)) => (value, 1i64.into()),
            _ => continue,
        };
        uncertainties.push(Expanded { value: value.abs().mul(&factor), factor: k });
    }
    (values, uncertainties)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dcc::document::parse;

    #[test]
    fn units() {
        for (text, expected) in [
            (r"\watt\hour", Some((Unit::WattHour, 0))), (r"\kilo\watt\hour", Some((Unit::WattHour, 3))),
            (r"\Milli \ohm", Some((Unit::Ohm, -3))),
            (r"\watt\kilo\hour", Some((Unit::WattHour, 3))), (r"\degreecelsius", Some((Unit::Celsius, 0))),
            (r"\volt\ampere", Some((Unit::Other, 0))),
            (r"\ampere\tothe{2}", Some((Unit::Other, 0))), (r"\kilo\metre\tothe{2}", Some((Unit::Other, 6))),
            (r"\ampere\tothe{1}", Some((Unit::Ampere, 0))),
            (r"\kilo\metre\tothe{1/2}", None), (r"\kilo", None), (r"\kilo\mega\watt", None), (r"\furlong", None), ("kWh", None), ("", None),
            (r"\tothe{2}", None), (r"\metre\tothe{99999999999999999999}", None), (r"\metre\tothe{0}", None),
        ] {
            assert_eq!(parse_unit(text, None), expected, "{text}");
        }
        assert_eq!(parse_unit(r"\volt\ampere", Some("http://qudt.org/vocab/quantitykind/ActivePower")), Some((Unit::Watt, 0)));
    }

    fn quantity(xml: &str) -> Element {
        let (name, content) = xml.split_once(' ').unwrap();
        parse(&format!("<si:{name} xmlns:si='https://ptb.de/si'>{content}</si:{name}>")).unwrap()
    }

    fn texts(measures: &[Measure]) -> Vec<String> {
        measures.iter().map(|m| match &m.uncertainty {
            None => m.value.to_string(),
            Some(u) => format!("{} ±{} k={}", m.value, u.value, u.factor),
        }).collect()
    }

    #[test]
    fn values_with_their_uncertainties() {
        let expanded = "<si:measurementUncertaintyUnivariate><si:expandedMU><si:valueExpandedMU>0.05</si:valueExpandedMU>\
            <si:coverageFactor>2</si:coverageFactor>DISTRIBUTION</si:expandedMU></si:measurementUncertaintyUnivariate>";
        let real = |distribution: &str| {
            let uncertainty = expanded.replace("DISTRIBUTION", distribution);
            measures(&quantity(&format!(r"real <si:value>1.1</si:value><si:unit>\milli\ohm</si:unit>{uncertainty}")))
        };
        assert_eq!(texts(&real("")), ["0.0011 ±0.00005 k=2"]);
        assert_eq!(texts(&real("<si:distribution>normal</si:distribution>")), ["0.0011 ±0.00005 k=2"]);
        assert!(real("<si:distribution>strange</si:distribution>").is_empty());

        let list = r"realListXMLList <si:valueXMLList>1 .5 3.</si:valueXMLList><si:unitXMLList>\percent</si:unitXMLList>
            <si:measurementUncertaintyUnivariateXMLList><si:standardMUXMLList><si:valueStandardMUXMLList>0.1</si:valueStandardMUXMLList>
            </si:standardMUXMLList></si:measurementUncertaintyUnivariateXMLList>";
        let (values, uncertainties) = percentages(&quantity(list));
        assert_eq!(values.iter().map(Decimal::to_string).collect::<Vec<_>>(), ["1", "0.5", "3"]);
        assert_eq!(uncertainties.len(), 3);
        assert_eq!(texts(&measures(&quantity(&list.replace(r">\percent<", r">\volt \volt \furlong<")))), [""; 0]);

        // The elements of older certificates.
        let old = |statement: &str| {
            let text = format!(r"real <si:value>1.5</si:value><si:unit>\ohm</si:unit>{statement}");
            measures(&quantity(&text)).into_iter().map(|measure| measure.uncertainty.map(|u| (u.value.to_string(), u.factor.to_string()))).collect::<Vec<_>>()
        };
        let stated = |value: &str, factor: &str| vec![Some((value.to_string(), factor.to_string()))];
        assert_eq!(old("<si:expandedUnc><si:uncertainty>0.2</si:uncertainty><si:coverageFactor>2</si:coverageFactor></si:expandedUnc>"), stated("0.2", "2"));
        assert_eq!(old("<si:coverageInterval><si:standardUnc>0.1</si:standardUnc></si:coverageInterval>"), stated("0.1", "1"));
        // What is stated, but cannot be read, is not left out silently.
        assert!(old("<si:expandedUnc><si:uncertainty>?</si:uncertainty><si:coverageFactor>2</si:coverageFactor></si:expandedUnc>").is_empty());
        assert!(old("<si:coverageInterval></si:coverageInterval>").is_empty());
        let old_list = |statement: &str| {
            let text = format!(r"realListXMLList <si:valueXMLList>1 2</si:valueXMLList><si:unitXMLList>\ohm</si:unitXMLList>{statement}");
            measures(&quantity(&text)).into_iter().map(|measure| measure.uncertainty.map(|u| u.value.to_string())).collect::<Vec<_>>()
        };
        assert_eq!(old_list("<si:coverageIntervalXMLList><si:standardUncXMLList>0.1 0.2</si:standardUncXMLList></si:coverageIntervalXMLList>"),
            [Some("0.1".to_string()), Some("0.2".to_string())]);
        assert!(old_list("<si:coverageIntervalXMLList></si:coverageIntervalXMLList>").is_empty());

        let interval = r"realInterval <si:valueLowerBoundIncluded>-25</si:valueLowerBoundIncluded>
            <si:valueUpperBoundExcluded>40</si:valueUpperBoundExcluded><si:unit>\degreecelsius</si:unit>";
        assert_eq!(texts(&measures(&quantity(interval))), ["-25", "40"]);
    }
}
