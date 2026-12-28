/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The energies of station and vehicle, with the uncertainties their
//! certificates prove.

use super::certificate::finding;
use super::quantity::{quotient, WORKING};
use crate::decimal::{Decimal, Rounding};
use crate::energy;
use crate::ev::quantities::{joules_text, kwh_text, Quantity};
use crate::ev::uncertainty::{energy_balance, BalanceDecision, BalancePolicy, EnergyTerm};
use crate::json::{json, JsonExt, Object, Value};
use crate::obis::EnergyDirection;

/// The only element.
fn single<T>(mut items: impl Iterator<Item = T>) -> Option<T> {
    items.next().filter(|_| items.next().is_none())
}

/// What a trusted certificate says about the direction.
fn calibration(certificate: Option<&Value>, direction: EnergyDirection) -> Option<&Value> {
    let key = if direction == EnergyDirection::Charge { "chargeCalibration" } else { "dischargeCalibration" };
    certificate.filter(|result| result.bool_at("trusted") == Some(true))?.get(key)
}

/// An energy whose uncertainty comes from its certificate.
fn certified_term(id: &str, negative: bool, joules: &Decimal, certificate: Option<&Value>, direction: EnergyDirection)
    -> Option<EnergyTerm> {
    let calibration = calibration(certificate, direction)?;
    let uncertainty = calibration.str_at("relativePercent").or_else(|| calibration.str_at("absoluteEnergyJoules"))?;
    Some(EnergyTerm {
        coverage_factor: calibration.str_at("coverageFactor")?.into(),
        source: Some(format!("DCC:{}", certificate?.str_at("certificateId").unwrap_or_default())),
        ..EnergyTerm::new(id, negative, joules_text(joules), Some(uncertainty.into()))
    })
}

fn unknown_term(id: &str, negative: bool, joules: &Decimal) -> EnergyTerm {
    EnergyTerm { coverage_factor: "1".into(), ..EnergyTerm::new(id, negative, joules_text(joules), None) }
}

fn reading_term(id: &str, negative: bool, text: &str) -> Option<EnergyTerm> {
    let reading = Quantity::parse(text)?;
    let uncertainty = reading.joules_uncertainty().map(|joules| joules_text(&joules));
    Some(EnergyTerm {
        coverage_factor: reading.coverage_factor().to_fixed(),
        source: Some(text.into()),
        ..EnergyTerm::new(id, negative, joules_text(&reading.joules()?), uncertainty)
    })
}

/// Compares the energies of one direction. `None` when there is not exactly
/// one series on both sides or no certificate at all.
pub fn of(session: &Value, direction: EnergyDirection, policy: &Value, station: &Object, vehicle: &Object) -> Option<Value> {
    let is_charge = direction == EnergyDirection::Charge;
    let name = if is_charge { "charge" } else { "discharge" };
    let model = session.get("evReconciliation");
    let is_meter = |series: &Value, key: &str| model.is_none_or(|model| series.str_at("energyMeterId") == model.str_at(key));
    let station_series = single(session.items("measurements")
        .filter(|series| is_meter(series, "stationEnergyMeterId") && energy::direction(series) == Some(direction)))?;
    let first = |series: &Value| series.arr_at("values")?.first()?.str_at("value").map(ToString::to_string);
    let last = |series: &Value| series.arr_at("values")?.last()?.str_at("value").map(ToString::to_string);
    let vehicle_series = single(session.items("evMeasurements").filter(|series| {
        series.str_at("direction") == Some(name) && series.str_at("valueType") != Some("gauge")
            && series.str_at("name") != Some("EV_POWER_ACTIVE") && is_meter(series, "evPrimaryEnergyMeterId")
            && first(series).and_then(|text| Quantity::parse(&text)?.joules()).is_some()
    }))?;
    // Elsewhere the losses in cable and charger are part of the difference.
    if !matches!(vehicle_series.str_at("measuringPoint"), Some("referenceMeter" | "inlet")) || vehicle_series.arr_at("values")?.len() < 2 {
        return None;
    }
    let station_energy = energy::delta_energy(session, station_series).ok()?;
    let (begin, end) = (first(vehicle_series)?, last(vehicle_series)?);
    let vehicle_energy = Quantity::parse(&end)?.joules()?.sub(&Quantity::parse(&begin)?.joules()?);
    let certificate = |results: &'_ Object, series: &Value| results.get(series.str_at("energyMeterId")?).cloned();
    let (station, vehicle) = (certificate(station, station_series), certificate(vehicle, vehicle_series));
    if vehicle_energy.is_negative() || station.is_none() && vehicle.is_none() {
        return None;
    }

    let certified = |id: &str, negative, joules: &Decimal, result: &Option<Value>| {
        certified_term(id, negative, joules, result.as_ref(), direction)
    };
    let mut terms = vec![certified("station.delta", !is_charge, &station_energy, &station)
        .unwrap_or_else(|| unknown_term("station.delta", !is_charge, &station_energy))];
    match certified("vehicle.delta", is_charge, &vehicle_energy, &vehicle) {
        Some(term) => terms.push(term),
        // The meter's own statement must not replace a certificate that failed.
        None if vehicle.as_ref().is_some_and(|result| result.bool_at("trusted") != Some(true)) => {
            terms.push(unknown_term("vehicle.delta", is_charge, &vehicle_energy));
        }
        None => terms.extend([reading_term("vehicle.begin", !is_charge, &begin)?, reading_term("vehicle.end", is_charge, &end)?]),
    }
    let budget = energy_balance(terms, &BalancePolicy::from_json(policy));

    let mut findings = Vec::new();
    let mut bias = None;
    let percent = calibration(station.as_ref(), direction).and_then(|calibration| calibration.str_at("systematicBiasPercent"));
    if let Some((text, percent)) = percent.and_then(|text| Some((text, Decimal::parse(text.strip_suffix(" %")?).ok()?))) {
        // A meter with a bias of 1 % shows 101 % of the true energy.
        let shown = Decimal::new(1, 2).add(&percent);
        if shown > Decimal::zero() {
            let joules = quotient(&station_energy.mul(&percent).round(WORKING), &shown).round_places(6, Rounding::HalfEven);
            let difference = station_energy.sub(&vehicle_energy).sub(&joules);
            let estimated = kwh_text(&joules);
            if !percent.is_zero() {
                findings.push(finding("DCC_SYSTEMATIC_BIAS_PRESENT", "informational", format!(
                    "Station DCC documents a {text} systematic {name} error ({estimated} over the session)."
                )));
            }
            bias = Some((estimated, kwh_text(&if is_charge { difference } else { difference.neg() })));
        }
    }
    if budget.decision == BalanceDecision::NonConforming {
        let or_none = |text: &Option<String>| text.clone().unwrap_or_else(|| "n/a".into());
        findings.push(finding("DCC_BALANCE_NON_CONFORMING", "warning", format!(
            "DCC-authenticated GUM energy balance proved non-conformance ({}): residual={}, U={}.",
            budget.reason, or_none(&budget.residual), or_none(&budget.expanded_uncertainty),
        )));
    }

    let connector = [&station, &vehicle].into_iter().flatten().find_map(|result| result.get("connectorCheck")).cloned();
    let mut result = json!({ "direction": name });
    let mut set = |key: &str, value: Option<Value>| if let Some(value) = value { result[key] = value };
    set("stationDCC", station);
    set("vehicleDCC", vehicle);
    set("budget", Some(budget.to_json()));
    let (estimated, corrected) = bias.unzip();
    set("estimatedStationSystematicBiasKWh", estimated.map(Value::from));
    set("biasCorrectedResidualKWh", corrected.map(Value::from));
    set("connectorCheck", connector);
    set("findings", Some(findings.into()));
    Some(result)
}
