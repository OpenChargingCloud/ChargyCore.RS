/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What the schema can not say about the values of the digital SI: They are
//! numbers, and the columns of a list belong together.

use super::document::{tokens, Element, DCC, SI};
use crate::decimal::Decimal;
use crate::error::{bail, Result};

/// Numbers beyond these limits are no measurements, but slow to calculate with.
const MAX_DIGITS: usize = 1000;
const MAX_EXPONENT: i64 = 10_000;

fn number(text: &str) -> Option<Decimal> {
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let digits = mantissa.chars().filter(char::is_ascii_digit).skip_while(|digit| *digit == '0').count();
    let places = mantissa.split_once('.').map_or(0, |(_, places)| places.len());
    let exponent = exponent.parse::<i64>().ok()?.checked_sub(i64::try_from(places).ok()?)?;
    if digits > MAX_DIGITS || exponent.abs() > MAX_EXPONENT { None } else { Decimal::parse(text).ok() }
}

/// Whether the text is a value for the element, which may be a column of a list.
fn is_value(name: &str, text: &str) -> bool {
    let one = Decimal::new(1, 0);
    match name {
        "coverageProbability" => text == "NaN" || number(text).is_some_and(|value| !value.is_negative() && value <= one),
        "degreesOfFreedom" => matches!(text, "NaN" | "INF") || number(text).is_some_and(|value| value >= one),
        "effectiveDegreesOfFreedom" => matches!(text, "NaN" | "INF") || number(text).is_some_and(|value| !value.is_negative() && !value.is_zero()),
        "valueCorrelation" => text == "NaN" || number(text).is_some_and(|value| value.abs() <= one),
        "coverageFactor" => number(text).is_some_and(|value| value >= one),
        "valueStandardMU" | "valueExpandedMU" => number(text).is_some_and(|value| !value.is_negative()),
        "value" | "valueContributionMU" | "intervalMin" | "intervalMax" | "distrParameter1" | "distrParameter2" | "relativeUncertaintyValue"
        | "valueLowerBoundIncluded" | "valueLowerBoundExcluded" | "valueUpperBoundIncluded" | "valueUpperBoundExcluded"
        | "valueReal" | "valueImag" | "valueMagnitude" | "valuePhase" => number(text).is_some(),
        _ => true,
    }
}

fn length(list: &Element, column: &str) -> Option<usize> {
    list.si(column).map(|column| tokens(&column.text()).count())
}

/// A shared value stands for a whole column, unless every row needs its own.
fn check_columns(list: &Element, rows: usize, columns: &[&str], own: &[&str]) -> Result<()> {
    if rows == 0 {
        bail!("The list '{}' is empty", list.name.local);
    }
    for (names, is_shared) in [(columns, true), (own, false)] {
        for name in names {
            if length(list, name).is_some_and(|length| length != rows && !(is_shared && length == 1)) {
                bail!("The list '{name}' does not have {rows} values");
            }
        }
    }
    Ok(())
}

fn check_uncertainties(list: &Element, rows: usize) -> Result<()> {
    let count = |column: &str| length(list, column).unwrap_or(0);
    let stated = match list.name.local.as_str() {
        "expandedMUXMLList" => {
            check_columns(list, rows, &["valueExpandedMUXMLList"], &[])?;
            let values = count("valueExpandedMUXMLList");
            let (factors, probabilities) = (count("coverageFactorXMLList"), count("coverageProbabilityXMLList"));
            if [factors, probabilities].iter().any(|count| ![1, values, rows].contains(count)) {
                bail!("The coverage factors do not match the uncertainties");
            }
            values.max(factors).max(probabilities)
        }
        "standardMUXMLList" => {
            check_columns(list, rows, &["valueStandardMUXMLList"], &[])?;
            count("valueStandardMUXMLList")
        }
        "coverageIntervalMUXMLList" => {
            check_columns(list, rows, &["valueStandardMUXMLList"], &[])?;
            let values = count("valueStandardMUXMLList");
            check_columns(list, values, &["coverageProbabilityXMLList"], &["intervalMinXMLList", "intervalMaxXMLList"])?;
            values
        }
        _ => {
            if ![1, rows].contains(&list.all(SI, "dependenciesMU").count()) {
                bail!("The uncertainties do not match the values");
            }
            return Ok(());
        }
    };
    for name in ["distributionXMLList", "degreesOfFreedomXMLList"] {
        if length(list, name).is_some_and(|length| length > 1 && length < stated) {
            bail!("The list '{name}' does not have {stated} values");
        }
    }
    Ok(())
}

/// The columns which describe the values of each list.
const DESCRIPTIONS: [&str; 7] = ["unitXMLList", "unitPhaseXMLList", "quantityTypeSIDFXMLList", "quantityTypeQUDTXMLList",
                                 "unitPidSIDFXMLList", "unitPidQUDTXMLList", "dateTimeXMLList"];

fn is_blank(element: Option<&Element>) -> bool {
    element.is_none_or(|element| element.text().trim().is_empty())
}

/// `has_unit` when the list around the quantity states a unit.
fn check_quantity(element: &Element, has_unit: bool) -> Result<()> {
    let bound = |kind: &str, suffix: &str| ["Included", "Excluded"].iter().find_map(|end| element.si(&format!("value{kind}Bound{end}{suffix}")));
    let count = |column: Option<&Element>| column.map_or(0, |column| tokens(&column.text()).count());
    match element.name.local.as_str() {
        "real" | "constant" | "realInterval" | "complex" | "relativeUncertaintySingle" => {
            let is_unknown = |name: &str| element.si(name).is_some() && is_blank(element.si(name));
            if !has_unit && is_blank(element.si("unit")) || is_unknown("unitPhase") {
                bail!("The quantity has no unit");
            }
            let limits = [bound("Lower", ""), bound("Upper", "")].map(|limit| number(limit?.text().trim()));
            if matches!(&limits, [Some(lower), Some(upper)] if lower > upper) {
                bail!("The lower limit exceeds the upper limit");
            }
        }
        "realListXMLList" | "relativeUncertaintyXmlList" => {
            let rows = count(element.si("valueXMLList"));
            check_columns(element, rows, &DESCRIPTIONS, &["uniqueIDXMLList", "labelXMLList"])?;
            check_columns(element, rows, &["significantDigitXMLList"], &[])?;
            for uncertainty in element.si("measurementUncertaintyUnivariateXMLList").into_iter().flat_map(Element::elements) {
                check_uncertainties(uncertainty, rows)?;
            }
        }
        "realIntervalXMLList" => {
            let rows = count(bound("Lower", "XMLList"));
            if rows != count(bound("Upper", "XMLList")) {
                bail!("The limits do not match");
            }
            check_columns(element, rows, &DESCRIPTIONS, &["labelXMLList"])?;
        }
        "complexListXMLList" => {
            let rows = count(element.si("valueRealXMLList").or_else(|| element.si("valueMagnitudeXMLList")));
            check_columns(element, rows, &DESCRIPTIONS, &["valueImagXMLList", "valuePhaseXMLList", "labelXMLList"])?;
        }
        "relativeUncertainty" if ["relativeUncertaintyValue", "relativeUncertaintyValueXMLList"].iter().any(|name| element.dcc(name).is_some() && is_blank(element.dcc(name))) => {
            bail!("The uncertainty is empty");
        }
        "correlations" => check_columns(element, length(element, "valueCorrelation").unwrap_or(0), &[], &["correlatedQuantityID"])?,
        "dependenciesMU" => check_columns(element, length(element, "inputQuantityID").unwrap_or(0), &[], &["valueContributionMU"])?,
        _ => {}
    }
    Ok(())
}

/// Checks all quantities of a certificate which is valid by its schema.
pub fn check(root: &Element) -> Result<()> {
    check_element(root, false)
}

fn check_element(element: &Element, has_unit: bool) -> Result<()> {
    if element.name.is(DCC, "xml") {
        return Ok(());
    }
    check_quantity(element, has_unit)?;
    let has_unit = !is_blank(element.si("listUnit"));
    // The factor of a relative uncertainty is only a remark.
    let is_relative = &*element.name.ns == DCC && element.name.local.ends_with("ncertainty");
    for child in element.elements() {
        let name = child.name.local.trim_end_matches("XMLList");
        if child.elements().next().is_some() {
            check_element(child, has_unit)?;
        } else if &*child.name.ns == SI || name == "relativeUncertaintyValue" {
            let text = child.text();
            let invalid = tokens(&text).find(|value| !is_value(name, value) && !(is_relative && name == "coverageFactor" && number(value).is_none()));
            if let Some(value) = invalid {
                bail!("'{value}' is no valid '{}'", child.name.local);
            }
        }
    }
    Ok(())
}
