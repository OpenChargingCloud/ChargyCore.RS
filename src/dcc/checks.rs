/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Whether a certificate belongs to a meter and covers its charging session.

use super::certificate::{all_items, finding, identifications, Document, Signature, Trust};
use super::document::{Element, DCC};
use super::profile::{clean, names, Profile, Resistance, RANGES};
use super::quantity::{quotient, WORKING};
use crate::decimal::{Decimal, Rounding};
use crate::energy::joules_to_kwh;
use crate::ev::quantities::Quantity;
use crate::json::{json, number_to_string, JsonExt, Value};
use crate::time::{civil_from_days, days_from_civil, to_iso_string};
use metrological_cbor::Unit;
use regex::Regex;
use std::sync::LazyLock;

const DAY: i64 = 86_400_000;
/// The last day a timestamp can state.
const MAX_DAY: i64 = 100_000_000;

/// What is known about a meter and its use.
pub struct Usage<'a> {
    pub meter: Option<&'a Value>,
    pub meter_id: &'a str,
    /// Begin and end in Unix milliseconds.
    pub interval: Option<(i64, i64)>,
    /// The operating conditions in the order of [`RANGES`].
    pub observed: &'a [Vec<Decimal>; 4],
    /// The resistance of cable and contacts in ohm, and its standard
    /// uncertainty.
    pub resistance: Option<&'a (Decimal, Decimal)>,
    /// Energies with the standard uncertainty their readings claim, in joules.
    pub energies: Vec<(Decimal, Decimal)>,
}

/// Findings in the order of their discovery. The first problem decides.
struct Report {
    findings: Vec<Value>,
    outcome: &'static str,
    error: &'static str,
    warning: &'static str,
}

impl Report {
    fn promote(&mut self, outcome: &'static str) {
        if self.outcome == "verified" {
            self.outcome = outcome;
        }
    }

    fn fail(&mut self, outcome: &'static str, code: &str, details: String) {
        self.findings.push(finding(code, self.error, details));
        self.promote(outcome);
    }

    fn warn(&mut self, code: &str, details: String) {
        self.findings.push(finding(code, self.warning, details));
    }
}

fn unique(texts: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut all = Vec::new();
    for text in texts {
        if !text.is_empty() && !all.contains(&text) {
            all.push(text);
        }
    }
    all
}

fn child_text(element: &Element, local: &str) -> Option<String> {
    element.dcc(local).map(|child| child.text().trim().to_string())
}

fn trimmed<'a>(value: Option<&'a Value>, path: &str) -> Option<&'a str> {
    value?.pointer(path)?.as_str().map(str::trim).filter(|text| !text.is_empty())
}

/// The members all results have, for a certificate that says nothing.
fn blank(status: &str, binding: &str, sha256: Option<&str>, signer: &str) -> Value {
    json!({
        "status": status,
        "binding": binding,
        "schema": "invalid",
        "signature": "notCheckable",
        "signer": signer,
        "contentBasis": "unauthenticated",
        "trusted": false,
        "sha256": sha256,
        "certificateId": null,
        "schemaVersion": null,
        "laboratoryName": null,
        "laboratoryCode": null,
        "beginPerformanceDate": null,
        "endPerformanceDate": null,
        "validUntilDate": null,
        "signatureAlgorithms": [],
        "isHybridProtected": false,
        "isQuantumResistant": false,
        "matchedItemIdentifications": [],
        "matchedModel": null,
        "matchedFirmwareVersions": [],
        "calibratedRanges": [],
        "rangeViolations": [],
        "uncertaintyConsistent": true,
    })
}

/// The digest a meter declares for its certificate.
pub fn declared_digest(hash: &str) -> Option<String> {
    let hash = hash.trim();
    let hex = hash.strip_prefix("sha256:").unwrap_or(hash);
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| hex.to_ascii_lowercase())
}

/// The result about the certificate of a meter.
pub fn verify(document: Option<&Document>, trust: &Trust<'_>, usage: &Usage<'_>) -> Value {
    let mut findings = trust.errors.clone();
    let signer = trust.unknown_signer();
    let Some(document) = document else {
        let id = usage.meter_id;
        let details = format!("No Digital Calibration Certificate document available for meter '{id}'.");
        findings.push(finding("DCC_CERTIFICATE_MISSING", "warning", details));
        let mut result = blank("missing-certificate", "undeclared", None, signer);
        result["findings"] = findings.into();
        return result;
    };

    let sha256 = document.sha256.as_str();
    let hash = usage.meter.and_then(|meter| meter.str_at("dccHash"));
    let binding = match hash {
        None => "undeclared",
        Some(hash) if declared_digest(hash).as_deref() == Some(sha256) => "match",
        Some(hash) => {
            let details = format!("DCC SHA-256 '{sha256}' does not match declared dccHash '{hash}'.");
            findings.push(finding("DCC_HASH_MISMATCH", "error", details));
            "mismatch"
        }
    };
    let root = match &document.root {
        Ok(root) => root,
        Err(reason) => {
            findings.push(finding("DCC_SCHEMA_INVALID", "error", reason.clone()));
            let status = if binding == "mismatch" { "hash-mismatch" } else { "schema-invalid" };
            let mut result = blank(status, binding, Some(sha256), signer);
            result["findings"] = findings.into();
            return result;
        }
    };

    let signature = Signature::check(document, trust, &mut findings);
    let is_authenticated = binding != "mismatch" && signature.is_trusted();
    let (error, warning) = match signature.signer {
        _ if is_authenticated => ("error", "warning"),
        "noTrustAnchors" => ("informational", "informational"),
        _ => ("warning", "warning"),
    };
    let outcome = match signature.integrity {
        _ if binding == "mismatch" => "hash-mismatch",
        "unsigned" => "unsigned",
        "invalid" => "signature-invalid",
        _ if signature.signer != "trusted" => "untrusted-signer",
        _ if !signature.is_policy_satisfied => "signature-invalid",
        _ => "verified",
    };
    let mut report = Report { findings, outcome, error, warning };

    let empty = Element::new(DCC, "administrativeData");
    let administration = root.dcc("administrativeData").unwrap_or(&empty);
    let core = administration.dcc("coreData").unwrap_or(&empty);
    let laboratory = administration.dcc("calibrationLaboratory").unwrap_or(&empty);
    let end = child_text(core, "endPerformanceDate").unwrap_or_default();

    let mut result = blank(outcome, binding, Some(sha256), signature.signer);
    result["schema"] = "valid".into();
    result["signature"] = signature.integrity.into();
    result["contentBasis"] = if is_authenticated { "authenticated" } else { "unauthenticated" }.into();
    result["certificateId"] = core.dcc("uniqueIdentifier").map(Element::text).into();
    result["schemaVersion"] = root.attribute("schemaVersion").into();
    result["laboratoryName"] = laboratory.dcc("contact").and_then(|contact| names(contact).next()).into();
    result["laboratoryCode"] = child_text(laboratory, "calibrationLaboratoryCode").into();
    result["beginPerformanceDate"] = child_text(core, "beginPerformanceDate").into();
    result["endPerformanceDate"] = end.as_str().into();
    result["signatureAlgorithms"] = signature.outcome.algorithms.clone().into();
    result["isHybridProtected"] = signature.outcome.is_hybrid.into();
    result["isQuantumResistant"] = signature.outcome.is_quantum_resistant.into();

    if let Some(items) = administration.dcc("items") {
        check_device(items, trust, usage, &mut report, &mut result);
    }
    result["validUntilDate"] = check_validity(administration, &end, trust, usage, &mut report).into();

    let profile = Profile::new(root);
    result["calibratedRanges"] = profile.ranges_json();
    result["rangeViolations"] = check_ranges(&profile, usage, &mut report);
    result["uncertaintyConsistent"] = check_uncertainty(&profile, usage, &mut report).into();
    let mut set = |key: &str, value: Option<Value>| if let Some(value) = value { result[key] = value };
    set("chargeCalibration", profile.charge.to_json());
    set("dischargeCalibration", profile.discharge.to_json());
    set("v2gRoundTripBiasPercent", check_round_trip(&profile, &mut report).map(Value::from));
    set("cableResistance", profile.resistance.as_ref().map(Resistance::to_json));
    set("connectorCheck", check_connector(&profile, usage, &mut report));

    result["status"] = report.outcome.into();
    result["trusted"] = (is_authenticated && report.outcome == "verified").into();
    result["findings"] = report.findings.into();
    result
}

/// Device, manufacturer, model and firmware.
fn check_device(list: &Element, trust: &Trust<'_>, usage: &Usage<'_>, report: &mut Report, result: &mut Value) {
    let meter = usage.meter;
    let expected = unique([Some(usage.meter_id.trim()), trimmed(meter, "/@id"), trimmed(meter, "/hardware/serialNumber")]
        .into_iter().flatten().map(ToString::to_string));
    let is_expected = |id: &String| expected.is_empty() || expected.contains(id);
    let common: Vec<_> = identifications(list).filter(|id| !id.is_empty()).collect();
    let all = all_items(list);
    let is_common = common.iter().any(is_expected);
    let mut matching = all.clone();
    matching.retain(|item| expected.is_empty() || is_common || identifications(item).any(|id| is_expected(&id)));

    let own = matching.iter().flat_map(|item| identifications(item));
    result["matchedItemIdentifications"] = unique(common.iter().filter(|id| is_expected(id)).cloned().chain(own)).into();
    if matching.is_empty() {
        let known: Vec<_> = all.iter().flat_map(|item| identifications(item)).collect();
        let details = format!("DCC calibrated items [{}] do not match meter [{}].", known.join(", "), expected.join(", "));
        report.fail("device-mismatch", "DCC_DEVICE_MISMATCH", details);
        matching = all;
    }

    let manufacturers: Vec<_> = std::iter::once(&list).chain(&matching)
        .filter_map(|element| element.dcc("manufacturer")).flat_map(names).collect();
    if let Some(expected) = trimmed(meter, "/manufacturer/name").filter(|_| !manufacturers.is_empty()) {
        let needle = expected.to_lowercase();
        let is_same = |name: &String| {
            let name = name.to_lowercase();
            name.contains(&needle) || needle.contains(&name)
        };
        if !manufacturers.iter().any(is_same) {
            let details = format!("Meter manufacturer '{expected}' disagrees with DCC manufacturer '{}'.", manufacturers.join(", "));
            report.fail("device-mismatch", "DCC_MANUFACTURER_MISMATCH", details);
        }
    }

    let models: Vec<_> = matching.iter().filter_map(|item| child_text(item, "model")).filter(|model| !model.is_empty()).collect();
    result["matchedModel"] = models.first().cloned().into();
    if let Some(expected) = trimmed(meter, "/model/name").filter(|_| !models.is_empty()) {
        if !models.iter().any(|model| model.to_lowercase() == expected.to_lowercase()) {
            let details = format!("Meter model '{expected}' disagrees with DCC model '{}'.", models.join(", "));
            report.fail("device-mismatch", "DCC_MODEL_MISMATCH", details);
        }
    }

    let software = matching.iter().filter_map(|item| item.dcc("installedSoftwares")).flat_map(|list| list.all(DCC, "software"));
    let versions = unique(software.filter(|software| child_text(software, "type").is_none_or(|kind| kind == "firmware"))
        .filter_map(|software| child_text(software, "release")));
    let is_required = trust.policy.require_firmware_match && versions.is_empty();
    let details = match trimmed(meter, "/firmware/version") {
        Some(version) if is_required => {
            Some(format!("Policy requires firmware binding, but DCC lists no firmware version for '{version}'."))
        }
        Some(version) if !versions.is_empty() && !versions.iter().any(|known| known == version) => {
            Some(format!("Meter firmware '{version}' disagrees with calibrated DCC firmware [{}].", versions.join(", ")))
        }
        None if is_required => Some("Policy requires firmware binding, but neither meter nor DCC specifies a firmware version.".into()),
        _ => None,
    };
    if let Some(details) = details {
        report.fail("firmware-mismatch", "DCC_FIRMWARE_MISMATCH", details);
    }
    result["matchedFirmwareVersions"] = versions.into();
}

/// The days since 1970 of an XML date, whose time zone does not matter.
fn parse_day(date: &str) -> Option<i64> {
    static DATE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:Z|[+-][0-9]{2}:[0-9]{2})?$").expect("a valid pattern"));
    let parts = DATE.captures(date)?;
    let part = |index| parts.get(index).and_then(|part| part.as_str().parse::<i64>().ok());
    let (year, month, day) = (part(1)?, part(2)?, part(3)?);
    let days = days_from_civil(year, month.clamp(1, 12), day);
    (year >= 100 && civil_from_days(days) == (year, month, day)).then_some(days)
}

/// The day after a period such as `P2Y6M`. Months end on their last day.
fn add_period(day: i64, period: &str) -> Option<i64> {
    static PERIOD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^P(?:([0-9]+)Y)?(?:([0-9]+)M)?(?:([0-9]+)D)?$").expect("a valid pattern"));
    let parts = PERIOD.captures(period).filter(|_| period != "P")?;
    let part = |index| parts.get(index).map_or(Some(0), |part| part.as_str().parse::<i64>().ok().filter(|n| *n <= MAX_DAY));
    let (year, month, of_month) = civil_from_days(day);
    let months = (year + part(1)?) * 12 + month - 1 + part(2)?;
    let first = |months: i64| days_from_civil(months.div_euclid(12), months.rem_euclid(12) + 1, 1);
    let end = (first(months) + of_month - 1).min(first(months + 1) - 1) + part(3)?;
    (end <= MAX_DAY).then_some(end)
}

fn day_text(day: i64) -> String {
    let (year, month, day) = civil_from_days(day);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Statements and age of the certificate. Returns its last day.
fn check_validity(administration: &Element, end: &str, trust: &Trust<'_>, usage: &Usage<'_>, report: &mut Report) -> Option<String> {
    let mut last: Option<i64> = None;
    let mut limit = |day: Option<i64>| last = [last, day].into_iter().flatten().min();
    for statement in administration.dcc("statements").into_iter().flat_map(|list| list.all(DCC, "statement")) {
        let conformity = child_text(statement, "conformity");
        let is_valid = child_text(statement, "valid").is_none_or(|valid| !matches!(valid.as_str(), "false" | "0"));
        if !is_valid || matches!(conformity.as_deref(), Some("fail" | "noPass")) {
            let reason = conformity.as_deref().unwrap_or("valid=false");
            let details = format!("DCC administrative statement marks certificate as non-valid or failed conformity ('{reason}').");
            report.fail("expired", "DCC_STATEMENT_INVALID", details);
        }
        if let Some(period) = child_text(statement, "period") {
            let from = child_text(statement, "date").unwrap_or_else(|| end.to_string());
            limit(parse_day(&from).and_then(|day| add_period(day, &period)));
        }
    }
    let calibrated = parse_day(end);
    if let (Some(age), Some(day)) = (trust.policy.max_calibration_age_days, calibrated) {
        if age.is_finite() && age > 0.0 {
            limit((age < MAX_DAY as f64).then(|| day + age.floor() as i64));
        } else {
            let details = format!("Invalid maxCalibrationAgeDays policy value '{}'.", number_to_string(age));
            report.fail("expired", "DCC_EXPIRED", details);
        }
    }

    let last_date = last.map(day_text);
    if let Some((from, to)) = usage.interval {
        if calibrated.is_some_and(|day| from < day * DAY) {
            let details = format!("Charging session began at '{}', before DCC calibration completion '{end}'.", to_iso_string(from));
            report.fail("not-yet-valid", "DCC_NOT_YET_VALID", details);
        }
        if let (Some(day), Some(date)) = (last, &last_date) {
            if to >= (day + 1) * DAY {
                let details = format!("Charging session ended at '{}', after DCC validity expiration '{date}'.", to_iso_string(to));
                report.fail("expired", "DCC_EXPIRED", details);
            }
        }
    }
    last_date
}

fn check_ranges(profile: &Profile, usage: &Usage<'_>, report: &mut Report) -> Value {
    let mut violations = Vec::new();
    for (((quantity, unit), range), observed) in RANGES.iter().zip(&profile.ranges).zip(usage.observed) {
        let Some((min, max)) = range else { continue };
        let (min, max) = (min.round_places(6, Rounding::HalfEven), max.round_places(6, Rounding::HalfEven));
        let Some(value) = observed.iter().find(|value| **value < min || **value > max) else { continue };
        let (value, min, max) = (clean(value, 4), min.to_fixed(), max.to_fixed());
        report.warn("DCC_OPERATING_RANGE_EXCEEDED", format!(
            "Observed {quantity} ({value} {unit}) lies outside DCC calibrated interval [{min} {unit}, {max} {unit}]."
        ));
        violations.push(json!({
            "quantity": quantity,
            "observed": format!("{value} {unit}"),
            "calibratedMin": format!("{min} {unit}"),
            "calibratedMax": format!("{max} {unit}"),
        }));
    }
    if !violations.is_empty() {
        report.promote("out-of-range");
    }
    violations.into()
}

/// The relative standard uncertainty a meter claims, in per cent.
fn claimed_percent(text: &str) -> Option<Decimal> {
    static PERCENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([0-9]+(?:\.[0-9]+)?)\s*%$").expect("a valid pattern"));
    let text = text.trim();
    let plain = PERCENT.captures(text).and_then(|parts| Decimal::parse(parts.get(1)?.as_str()).ok());
    let quantity = Quantity::parse(text).filter(|quantity| quantity.unit() == Some(Unit::Percent));
    let standard = quantity.as_ref().and_then(|quantity| Some(quotient(&quantity.base_uncertainty()?, &quantity.coverage_factor())));
    standard.or(plain).or_else(|| Some(quantity?.base_value().abs()))
}

/// Neither the meter nor its readings may claim to be better than certified.
fn check_uncertainty(profile: &Profile, usage: &Usage<'_>, report: &mut Report) -> bool {
    const CODE: &str = "DCC_UNCERTAINTY_UNDERSTATED";
    let certified = [&profile.charge, &profile.discharge].into_iter().filter_map(|direction| Some(&direction.percent.as_ref()?.standard));
    let Some(certified) = certified.min() else { return true };
    let mut is_consistent = true;
    let claimed = usage.meter.and_then(|meter| claimed_percent(meter.str_at("estimatedRelativeUncertainty")?));
    if let Some(claimed) = claimed.filter(|claimed| claimed < certified) {
        is_consistent = false;
        let (claimed, certified) = (clean(&claimed, 6), clean(certified, 6));
        report.fail("uncertainty-understated", CODE, format!(
            "Declared relative standard uncertainty ({claimed} %) understates DCC-certified standard uncertainty ({certified} %)."
        ));
    }
    let required = usage.energies.iter().filter(|(energy, _)| *energy > Decimal::zero())
        .map(|(energy, claimed)| (claimed, quotient(&energy.mul(certified).round(WORKING), &100i64.into())));
    if let Some((claimed, required)) = required.into_iter().find(|(claimed, required)| *claimed < required) {
        is_consistent = false;
        let (claimed, required) = (clean(claimed, 3), clean(&required, 3));
        report.fail("uncertainty-understated", CODE, format!(
            "Reading standard uncertainty ({claimed} J) understates DCC-certified uncertainty ({required} J)."
        ));
    }
    is_consistent
}

/// A meter that counts both directions differently earns with every cycle.
fn check_round_trip(profile: &Profile, report: &mut Report) -> Option<String> {
    let bias = profile.round_trip_bias()?;
    let text = format!("{} %", bias.to_fixed());
    let squares = [&profile.charge, &profile.discharge].into_iter().filter_map(|direction| direction.percent.as_ref())
        .fold(Decimal::zero(), |sum, largest| sum.add(&largest.standard.mul(&largest.standard)));
    if bias.abs() > squares.sqrt(WORKING).mul(&2i64.into()) {
        let [charge, discharge] = [&profile.charge, &profile.discharge].map(|d| d.bias().unwrap_or_else(Decimal::zero).to_fixed());
        report.warn("DCC_V2G_ASYMMETRIC_BIAS", format!(
            "DCC calibration reveals {text} round-trip import/export bias (charge {charge} %, discharge {discharge} %)."
        ));
    }
    Some(text)
}

/// Worn contacts have a higher resistance and turn energy into heat.
fn check_connector(profile: &Profile, usage: &Usage<'_>, report: &mut Report) -> Option<Value> {
    let calibrated = profile.resistance.as_ref()?;
    let (observed, uncertainty) = usage.resistance.filter(|(observed, _)| !observed.is_negative())?;
    let square = |value: &Decimal| value.mul(value);
    let excess = observed.sub(&calibrated.ohm);
    let tolerance = square(&calibrated.factor).mul(&square(&calibrated.standard).add(&square(uncertainty)));
    let is_degraded = excess > Decimal::zero() && square(&excess) > tolerance;
    let excess = excess.max(Decimal::zero());
    let is_small = *observed < 1i64.into();
    let text = if is_small { format!("{} mΩ", clean(&observed.scale10(3), 6)) } else { format!("{} Ω", clean(observed, 6)) };
    let mut check = json!({
        "status": if is_degraded { "degraded" } else { "withinCalibratedBounds" },
        "calibratedResistance": calibrated.text,
        "observedResistance": text,
        "excessResistanceOhm": clean(&excess, 9),
    });
    if !is_degraded {
        return Some(check);
    }

    let squares: Vec<_> = usage.observed[0].iter().filter(|current| !current.is_zero()).map(square).collect();
    let mut heating = String::new();
    if let Some(peak) = squares.iter().max() {
        let peak = format!("{} W", clean(&peak.mul(&excess), 3));
        heating = format!(", peak excess contact heating {peak}");
        check["peakExcessHeatPowerWatts"] = peak.into();
        if let Some((from, to)) = usage.interval.filter(|(from, to)| to > from) {
            let sum = squares.iter().fold(Decimal::zero(), |sum, square| sum.add(square).round(WORKING));
            let mean = quotient(&sum, &(squares.len() as i64).into());
            let joules = mean.mul(&excess).round(WORKING).mul(&Decimal::new(to - from, -3)).round(WORKING);
            check["estimatedUncompensatedLossKWh"] = format!("{} kWh", clean(&joules_to_kwh(&joules), 6)).into();
        }
    }
    report.warn("DCC_CONNECTOR_RESISTANCE_EXCEEDED", format!(
        "Observed loop resistance ({text}) exceeds DCC-calibrated resistance ({}){heating}.", calibrated.text
    ));
    Some(check)
}
