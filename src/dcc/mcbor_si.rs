/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Quantities of the digital SI in the binary form of a certificate.

use std::sync::LazyLock;

use metrological_cbor::{CborValue, Measurement, NamedUnit, Prefix, UnitExponent, UnitExpr, METROLOGICAL_TAG};

use super::document::{Element, Node, SI};
use super::mcbor::{add, element, items, types, Map, Types};
use crate::error::{bail, Result};

/// See the types of the [certificate](super::mcbor). A column of a list which
/// `%` marks says in its name whether the limit belongs to the interval.
const TYPES: &str = "
    real = uniqueId=uniqueID label quantityKind=quantityType:pid value:decimal unit unitPid:pid significantDigit:int dateTime \
        uncertainty=measurementUncertaintyUnivariate:univariate
    constant = uniqueId=uniqueID label quantityKind=quantityType:pid value:decimal unit unitPid:pid significantDigit:int dateTime \
        valueStandardMU:decimal +distribution +degrees
    realInterval = label lower=valueLowerBound%:decimal upper=valueUpperBound%:decimal unit unitPid:pid \
        quantityKind=quantityType:pid dateTime
    realIntervalXMLList = labels=labelXMLList:texts lowerBounds=valueLowerBound%XMLList:decimals \
        upperBounds=valueUpperBound%XMLList:decimals units=unitXMLList:texts unitPids=unitPid:pids quantityKinds=quantityType:pids \
        dateTimes=dateTimeXMLList:texts
    realList = label dateTime listQuantityKind=listQuantityType:pid listUnit listUnitPid:pid listSignificantDigit:int \
        listUnivariateUncertainty=listMeasurementUncertaintyUnivariate:univariate items:quantities \
        multivariateUncertainty=measurementUncertaintyMultivariate:multivariate
    realListXMLList = uniqueIds=uniqueIDXMLList:texts labels=labelXMLList:texts quantityKinds=quantityType:pids \
        values=valueXMLList:decimals units=unitXMLList:texts unitPids=unitPid:pids significantDigits=significantDigitXMLList:ints \
        dateTimes=dateTimeXMLList:texts univariateUncertainties=measurementUncertaintyUnivariateXMLList:columns \
        multivariateUncertainty=measurementUncertaintyMultivariateXMLList:multivariate
    complex.cartesian = componentUniqueIds=uniqueIDXMLList:texts label quantityKind=quantityType:pid first=valueReal:decimal \
        second=valueImag:decimal unit unitPid:pid dateTime bivariateUncertainty=measurementUncertaintyBivariate:multivariate
    complex.polar = componentUniqueIds=uniqueIDXMLList:texts label quantityKind=quantityType:pid first=valueMagnitude:decimal \
        second=valuePhase:decimal unit unitPhase unitPid:pid unitPhasePid=unitPhPid:pid dateTime \
        bivariateUncertainty=measurementUncertaintyBivariate:multivariate
    complexList = label dateTime listQuantityKind=listQuantityType:pid listUnit listUnitPhase listUnitPid:pid \
        listUnitPhasePid=listUnitPhPid:pid listBivariateUncertainty=listMeasurementUncertaintyBivariate:multivariate items:quantities \
        multivariateUncertainty=measurementUncertaintyMultivariate:multivariate
    complexListXMLList.cartesian = labels=labelXMLList:texts quantityKinds=quantityType:pids \
        firstComponents=valueRealXMLList:decimals secondComponents=valueImagXMLList:decimals units=unitXMLList:texts \
        unitPids=unitPid:pids +complexEnd
    complexListXMLList.polar = labels=labelXMLList:texts quantityKinds=quantityType:pids \
        firstComponents=valueMagnitudeXMLList:decimals secondComponents=valuePhaseXMLList:decimals units=unitXMLList:texts \
        phaseUnits=unitPhaseXMLList:texts unitPids=unitPid:pids phaseUnitPids=unitPhPid:pids +complexEnd
    complexEnd = dateTimes=dateTimeXMLList:texts bivariateUncertainty=measurementUncertaintyBivariateXMLList:multivariate \
        multivariateUncertainty=measurementUncertaintyMultivariateXMLList:multivariate
    hybrid = representations:quantities
    list = label dateTime children:quantities
    distribution = distribution distributionParameter1=distrParameter1:decimal distributionParameter2=distrParameter2:decimal
    degrees = degreesOfFreedom:degrees correlations:correlations
    correlations = values=valueCorrelation:probabilities correlatedQuantityIds=correlatedQuantityID:texts
    standardMU = valueStandardMU:decimal +distribution +degrees
    expandedMU = valueExpandedMU:decimal coverageFactor:decimal coverageProbability:probability +distribution +degrees
    coverageIntervalMU = valueStandardMU:decimal intervalMin:decimal intervalMax:decimal coverageProbability:probability \
        +distribution +degrees
    dependenciesMU = valueStandardMU:decimal labels=label:texts inputQuantityIds=inputQuantityID:texts \
        valueContributionsMU=valueContributionMU:decimals effectiveDegreesOfFreedom:degrees
    region = coverageFactor:decimal coverageProbability:probability distribution degreesOfFreedom:degrees
    covariance = value:decimal unit
";

static QUANTITY_TYPES: LazyLock<Types> = LazyLock::new(|| types(TYPES, SI));

/// The names of the units by their numbers.
const UNITS: [(u16, &str); 50] = [
    (1, r"\one"), (2, r"\watt\hour"), (3, r"\watt"), (4, r"\ampere"), (5, r"\volt"), (6, r"\percent"), (7, r"\degreecelsius"),
    (8, r"\second"), (9, r"\hertz"), (10, r"\volt\ampere"), (11, r"\volt\ampere"), (12, r"\ampere\hour"), (13, r"\volt\ampere\hour"),
    (14, r"\ohm"), (15, r"\metre"), (16, r"\gram"), (17, r"\kelvin"), (18, r"\hour"), (19, r"\minute"), (20, r"\joule"), (21, r"\pascal"),
    (22, r"\bit\second\tothe{-1}"), (23, r"\siemens"), (24, r"\mole"), (25, r"\candela"), (26, r"\newton"), (27, r"\coulomb"),
    (28, r"\farad"), (29, r"\weber"), (30, r"\tesla"), (31, r"\henry"), (32, r"\lumen"), (33, r"\lux"), (34, r"\becquerel"), (35, r"\gray"),
    (36, r"\sievert"), (37, r"\katal"), (38, r"\radian"), (39, r"\steradian"), (60, r"\day"), (61, r"\degree"), (62, r"\litre"),
    (63, r"\tonne"), (64, r"\permille"), (65, r"\ppm"), (120, r"\bit"), (121, r"\byte"), (122, r"\byte\second\tothe{-1}"),
    (SQUARE_METER, r"\metre\tothe{2}"), (CUBIC_METER, r"\metre\tothe{3}"),
];
const SQUARE_METER: u16 = 140;
const CUBIC_METER: u16 = 141;
const GRAM: u16 = 16;

/// A number as text. Only a `positional` one has no exponent.
pub fn decimal(value: &CborValue, positional: bool) -> Result<String> {
    let (digits, exponent) = match value {
        CborValue::Int(number) => return Ok(number.to_string()),
        CborValue::Tag(4, pair) => match &**pair {
            CborValue::Array(pair) => match &pair[..] {
                [CborValue::Int(exponent), CborValue::Int(digits)] => (digits.to_string(), exponent.to_i64().unwrap_or(i64::MAX)),
                _ => bail!("Invalid decimal fraction"),
            },
            _ => bail!("Invalid decimal fraction"),
        },
        _ => bail!("Expected a number"),
    };
    if !(-10_000..=10_000).contains(&exponent) || digits.len() > 1001 {
        bail!("The number is too large or too precise");
    }
    if exponent >= 0 && !positional {
        return Ok(format!("{digits}e{exponent}"));
    }
    let (sign, digits) = digits.strip_prefix('-').map_or(("", &*digits), |digits| ("-", digits));
    let shift = exponent.unsigned_abs() as usize;
    if exponent >= 0 {
        return Ok(format!("{sign}{digits}{}", if digits == "0" { String::new() } else { "0".repeat(shift) }));
    }
    let padded = format!("{digits:0>width$}", width = shift + 1);
    let (whole, places) = padded.split_at(padded.len() - shift);
    Ok(format!("{sign}{whole}.{places}"))
}

/// Any quantity as the element which the digital SI has for it.
pub fn quantity(value: &CborValue) -> Result<Element> {
    if let CborValue::Tag(METROLOGICAL_TAG, _) = value {
        return measurement(value);
    }
    let map = Map::read(value)?;
    let kind = map.text("dsi")?;
    let form = match kind {
        "complex" | "complexListXMLList" => format!("{kind}.{}", map.text("form")?),
        "real" | "constant" | "realInterval" | "realIntervalXMLList" | "realList" | "realListXMLList" | "complexList" | "hybrid"
        | "list" => kind.into(),
        _ => bail!("Unknown quantity '{kind}'"),
    };
    let mut quantity = structure(kind, &map, &form)?;
    if let Some(unit) = quantity.si("listUnit").map(Element::text) {
        let phase = quantity.si("listUnitPhase").map(Element::text);
        for node in &mut quantity.children {
            let Node::Element(item) = node else { continue };
            let is_shared = item.si("unit").is_some_and(|own| own.text() == unit)
                && item.si("unitPhase").is_none_or(|own| Some(own.text()) == phase);
            if is_shared {
                item.children.retain(|node| !matches!(node, Node::Element(e) if ["unit", "unitPhase"].contains(&&*e.name.local)));
            }
        }
    }
    Ok(quantity)
}

/// The element with all members of the map, in the order of their type.
fn structure(name: &str, map: &Map<'_>, kind: &str) -> Result<Element> {
    let mut parent = element(SI, name);
    let Some(fields) = QUANTITY_TYPES.get(kind) else { bail!("Unknown form '{kind}'") };
    for field in fields {
        let Some(value) = map.get(field.key) else {
            if field.name == "coverageProbability" {
                parent = parent.with(element(SI, field.name).with_text("NaN"));
            }
            continue;
        };
        let name = field.name;
        let added = match field.kind {
            "pid" => vec![pids(name, "", std::slice::from_ref(value))?],
            "pids" => vec![pids(name, "XMLList", items(value)?)?],
            "univariate" => vec![element(SI, name).with(univariate(value)?)],
            "multivariate" => vec![multivariate(name, value)?],
            "columns" => vec![element(SI, name).with(columns(items(value)?)?)],
            "correlations" => vec![structure(name, &Map::read(value)?, "correlations")?],
            "quantities" => items(value)?.iter().map(quantity).collect::<Result<_>>()?,
            _ if name.contains('%') => {
                let CborValue::Bool(is_included) = map.required(&format!("{}Inclusive", field.key))? else { bail!("Expected a boolean") };
                let name = name.replace('%', if *is_included { "Included" } else { "Excluded" });
                let limits = if field.kind == "decimal" { std::slice::from_ref(value) } else { items(value)? };
                let texts = limits.iter().map(|limit| decimal(limit, false)).collect::<Result<Vec<_>>>()?;
                vec![element(SI, &name).with_text(texts.join(" "))]
            }
            _ if name == "label" && matches!(value, CborValue::Text(label) if label.is_empty()) => continue,
            _ => {
                add(&mut parent, field, value)?;
                continue;
            }
        };
        parent.children.extend(added.into_iter().map(Node::Element));
    }
    Ok(parent)
}

/// References to a quantity or a unit within one of two catalogues.
fn pids(name: &str, suffix: &str, values: &[CborValue]) -> Result<Element> {
    let mut catalogue = None;
    let mut identifiers = Vec::new();
    for value in values {
        let map = Map::read(value)?;
        let framework = map.text("framework")?;
        if !["SIDF", "QUDT"].contains(&framework) || catalogue.is_some_and(|other| other != framework) {
            bail!("Invalid catalogue '{framework}'");
        }
        catalogue = Some(framework);
        identifiers.push(map.text("pid")?);
    }
    Ok(element(SI, &format!("{name}{}{suffix}", catalogue.unwrap_or_default())).with_text(identifiers.join(" ")))
}

fn univariate(value: &CborValue) -> Result<Element> {
    let map = Map::read(value)?;
    match map.text("kind")? {
        kind @ ("standardMU" | "expandedMU" | "coverageIntervalMU" | "dependenciesMU") => structure(kind, &map, kind),
        kind => bail!("Unknown uncertainty '{kind}'"),
    }
}

/// The uncertainties of a list, whose members become columns.
fn columns(values: &[CborValue]) -> Result<Element> {
    let rows = values.iter().map(univariate).collect::<Result<Vec<_>>>()?;
    let Some(first) = rows.first() else { bail!("There are no uncertainties") };
    if rows.iter().any(|row| row.name != first.name) {
        bail!("The uncertainties are of different kinds");
    }
    let mut list = element(SI, &format!("{}XMLList", first.name.local));
    if first.name.local == "dependenciesMU" {
        list.children = rows.into_iter().map(Node::Element).collect();
        return Ok(list);
    }
    for name in first.elements().map(|column| column.name.local.as_str()).filter(|name| *name != "correlations") {
        let Some(mut texts) = rows.iter().map(|row| row.si(name).map(Element::text)).collect::<Option<Vec<_>>>() else { continue };
        let is_shared = name.starts_with("coverage") || name.starts_with("distr") || name.starts_with("degrees");
        if is_shared && texts.iter().all(|text| *text == texts[0]) {
            texts.truncate(1);
        }
        list = list.with(element(SI, &format!("{name}XMLList")).with_text(texts.join(" ")));
    }
    Ok(list)
}

/// The common uncertainty of several quantities.
fn multivariate(name: &str, value: &CborValue) -> Result<Element> {
    let map = Map::read(value)?;
    let suffix = if name.ends_with("XMLList") { "XMLList" } else { "" };
    let inner = match map.text("kind")? {
        "regionMU" => {
            let kind @ ("ellipsoidal" | "rectangular") = map.text("regionKind")? else { bail!("Unknown kind of region") };
            let mut matrix = element(SI, &format!("covarianceMatrix{suffix}"));
            for column in items(map.required("covarianceMatrix")?)? {
                let cells = items(column)?.iter().map(|cell| structure("covariance", &Map::read(cell)?, "covariance"));
                let cells = cells.collect::<Result<Vec<_>>>()?;
                let mut column = element(SI, &format!("column{suffix}"));
                if suffix.is_empty() {
                    column.children = cells.into_iter().map(Node::Element).collect();
                } else {
                    let texts = |name| cells.iter().filter_map(|cell| cell.si(name)).map(Element::text).collect::<Vec<_>>();
                    let mut units = texts("unit");
                    if units.iter().all(|unit| *unit == units[0]) {
                        units.truncate(1);
                    }
                    column = column.with(element(SI, "covarianceXMLList")
                        .with(element(SI, "valueXMLList").with_text(texts("value").join(" ")))
                        .with(element(SI, "unitXMLList").with_text(units.join(" "))));
                }
                matrix = matrix.with(column);
            }
            let mut region = element(SI, &format!("{kind}RegionMU{suffix}")).with(matrix);
            for mut part in structure("region", &map, "region")?.children {
                if let Node::Element(part) = &mut part {
                    part.name.local += suffix;
                }
                region.children.push(part);
            }
            region
        }
        "multiDependenciesMU" => {
            let kind = if name.contains("Bivariate") { "bivariate" } else { "multi" };
            let mut list = element(SI, &format!("{kind}DependenciesMU{suffix}"));
            for item in items(map.required("dependencies")?)? {
                list = list.with(structure("dependenciesMU", &Map::read(item)?, "dependenciesMU")?);
            }
            list
        }
        kind => bail!("Unknown uncertainty '{kind}'"),
    };
    Ok(element(SI, name).with(inner))
}

/// A value of metrological CBOR.
fn measurement(value: &CborValue) -> Result<Element> {
    let measurement = Measurement::from_tag(value).or_else(|error| bail!("{error}"))?;
    let factors: Vec<(&NamedUnit, UnitExponent)> = match measurement.unit() {
        UnitExpr::Named(unit) => vec![(unit, UnitExponent::Int(1))],
        UnitExpr::Product(factors) => factors.iter().map(|factor| (&factor.unit, factor.exponent)).collect(),
    };
    // The prefix would be raised to the power of the unit as well.
    let can_have_prefix = factors.first().is_some_and(|(unit, exponent)| {
        exponent.is_one() && ![SQUARE_METER, CUBIC_METER].contains(&unit.id())
    });
    let prefix = if can_have_prefix { measurement.prefix() } else { Prefix::None };
    let power = i64::from(measurement.prefix().exponent()) - i64::from(prefix.exponent());
    let scaled = |number: &metrological_cbor::Decimal, power: i64| match number.exponent() {
        0 if power == 0 => Ok(number.coefficient().to_string()),
        exponent => decimal(&fraction(number, i64::from(exponent) + power), false),
    };

    let mut unit = String::new();
    for (index, (factor, exponent)) in factors.iter().enumerate() {
        let Some((_, name)) = UNITS.iter().find(|(id, _)| *id == factor.id()) else {
            bail!("The digital SI has no unit '{}'", factor.symbol());
        };
        match (index, prefix) {
            (0, Prefix::Kilo) if factor.id() == GRAM => unit += r"\kilogram",
            (0, prefix) if prefix != Prefix::None => unit += &format!("\\{}{name}", format!("{prefix:?}").to_lowercase()),
            _ => unit += name,
        }
        match exponent {
            UnitExponent::Int(1) => {}
            UnitExponent::Int(power) => unit += &format!("\\tothe{{{power}}}"),
            UnitExponent::Rational(numerator, denominator) => unit += &format!("\\tothe{{{numerator}/{denominator}}}"),
        }
    }

    let part = |name: &str, text: String| element(SI, name).with_text(text);
    let mut real = element(SI, "real");
    let kind = match measurement.unit() {
        UnitExpr::Named(unit) if unit.id() == 11 => Some("ApparentPower"),
        UnitExpr::Named(unit) if unit.id() == 10 => Some("ReactivePower"),
        _ => None,
    };
    if let Some(kind) = kind {
        real = real.with(part("quantityTypeQUDT", kind.into()));
    }
    real = real.with(part("value", scaled(measurement.value(), power)?)).with(part("unit", unit));
    let Some(uncertainty) = measurement.uncertainty() else { return Ok(real) };

    let is_expanded = uncertainty.coverage_factor().is_some() || uncertainty.coverage_probability().is_some();
    let name = if is_expanded { "expandedMU" } else { "standardMU" };
    let value = if is_expanded { "valueExpandedMU" } else { "valueStandardMU" };
    let mut stated = element(SI, name).with(part(value, scaled(uncertainty.magnitude(), power)?));
    if is_expanded {
        let factor = uncertainty.coverage_factor().map_or(Ok("1".into()), |factor| scaled(factor, 0))?;
        let probability = uncertainty.coverage_probability().map_or(Ok("NaN".into()), |probability| scaled(probability, 0))?;
        stated = stated.with(part("coverageFactor", factor)).with(part("coverageProbability", probability));
    }
    if let Some(distribution) = uncertainty.distribution() {
        stated = stated.with(part("distribution", distribution.name().into()));
    }
    if let Some(degrees) = uncertainty.degrees_of_freedom() {
        let degrees = scaled(degrees, 0)?;
        if crate::decimal::Decimal::parse(&degrees)? >= crate::decimal::Decimal::new(1, 0) {
            stated = stated.with(part("degreesOfFreedom", degrees));
        }
    }
    Ok(real.with(element(SI, "measurementUncertaintyUnivariate").with(stated)))
}

fn fraction(number: &metrological_cbor::Decimal, exponent: i64) -> CborValue {
    let exponent = metrological_cbor::BigInt::from_i64(exponent);
    CborValue::Tag(4, Box::new(CborValue::Array(vec![CborValue::Int(exponent), CborValue::Int(number.coefficient().clone())])))
}
