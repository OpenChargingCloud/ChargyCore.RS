/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Compares the energy the station measured with the energy the vehicle measured.
//!
//! Only readings that both sides took at the same time are compared. What gets
//! lost between the meters is known from unsigned estimates at best, so a
//! residual is only calculated for a reference meter, where nothing gets lost.

use super::measurements::Series;
use super::quantities::{coverage_factor, joules, joules_text, joules_uncertainty, kwh_text};
use super::uncertainty::{energy_balance, BalancePolicy, EnergyTerm};
use super::{digits_below_milliseconds, has_offset, stated, unique, Findings, Session, Status};
use crate::decimal::Decimal;
use crate::energy::{delta_energy, direction, reading_energy};
use crate::json::{json, JsonExt, ObjectBuilder, Value};
use crate::obis::EnergyDirection;
use crate::time::{parse_date, to_iso_string};

/// The largest time of ECMAScript, in ms.
const MAX_TIME: i64 = 8_640_000_000_000_000;

/// A reading on the clock of the energy meter of the station.
struct Point<'a> {
    time: i64,
    energy: Decimal,
    /// The reading as the vehicle stated it.
    source: Option<&'a str>,
    /// Whether the clocks agree only within their uncertainty.
    uncertain_time: bool,
}

/// The readings of a register, if their times and their values increase.
/// Otherwise nothing, because a part of them proves nothing.
fn ordered<'a>(points: impl Iterator<Item = Option<Point<'a>>>) -> Vec<Point<'a>> {
    let mut ordered: Vec<Point<'a>> = Vec::new();
    for point in points {
        match point {
            Some(point) if !point.energy.is_negative()
                && ordered.last().is_none_or(|last| last.time < point.time && last.energy <= point.energy) => ordered.push(point),
            _ => return Vec::new(),
        }
    }
    ordered
}

/// A time with exactly the precision that is compared.
fn exact_time(reading: &Value) -> Option<i64> {
    let text = reading.str_at("timestamp").filter(|text| has_offset(text) && digits_below_milliseconds(text).is_empty())?;
    parse_date(text)
}

fn find<'a, 'p>(points: &'p [Point<'a>], time: i64) -> Option<&'p Point<'a>> {
    points.binary_search_by_key(&time, |point| point.time).ok().and_then(|index| points.get(index))
}

fn difference(points: &[Point<'_>], begin: i64, end: i64) -> Option<Decimal> {
    Some(find(points, end)?.energy.sub(&find(points, begin)?.energy))
}

struct Reconciliation<'s, 'a> {
    session: &'s Session<'a>,
    series: &'s [Series<'a>],
    /// What the record says about the comparison.
    model: Option<&'a Value>,
    balance: Option<&'s Value>,
    certificates: Option<&'s Value>,
}

/// `None` when there is nothing to compare.
pub(super) fn verify<'a>(session: &Session<'a>, series: &[Series<'a>], balance: Option<&Value>,
                         certificates: Option<&Value>) -> Option<Value> {
    let model = session.json.get("evReconciliation").filter(|model| !model.is_null());
    if model.is_none() && (series.is_empty() || session.json.items("measurements").len() == 0) {
        return None;
    }
    let reconciliation = Reconciliation { session, series, model, balance: balance.filter(|b| !b.is_null()), certificates };
    let auxiliary = reconciliation.auxiliary();
    let charge = reconciliation.direction(EnergyDirection::Charge);
    let discharge = reconciliation.direction(EnergyDirection::Discharge);
    if charge.is_none() && discharge.is_none() && auxiliary.is_none() {
        model?;
    }
    let status = [&charge, &discharge].into_iter().flatten().map(|(status, _)| *status).chain(auxiliary.map(|series| series.status)).max();
    Some(ObjectBuilder::new()
        .set("status", status.unwrap_or(Status::Warning))
        .opt("charge", charge.map(|(_, result)| result))
        .opt("discharge", discharge.map(|(_, result)| result))
        .opt("auxiliaryEnergy", auxiliary.and_then(|series| series.delta.clone()))
        .set("findings", Value::Array(Vec::new()))
        .build())
}

impl<'s, 'a> Reconciliation<'s, 'a> {
    fn select(&self, direction: &str, id_member: &str) -> Option<&'s Series<'a>> {
        let id = self.model.and_then(|model| model.get(id_member));
        unique(self.series.iter().filter(|series| series.direction() == Some(direction) && (id.is_none() || series.meter_id() == id)))
    }

    fn auxiliary(&self) -> Option<&'s Series<'a>> {
        self.select("auxiliary", "evAuxiliaryEnergyMeterId")
    }

    fn direction(&self, wanted: EnergyDirection) -> Option<(Status, Value)> {
        let charging = wanted == EnergyDirection::Charge;
        let name = if charging { "charge" } else { "discharge" };
        let declared = self.model.and_then(|model| model.get("directions")?.get(name)).filter(|declared| !declared.is_null());
        if declared.is_none() && !self.series.iter().any(|series| series.direction() == Some(name)) {
            return None;
        }
        let mut findings = Findings::default();
        let unresolved = |findings: &mut Findings, details: String| findings.warning("RECONCILIATION_UNRESOLVED", details);

        let vehicle = self.select(name, "evPrimaryEnergyMeterId");
        let station_id = self.model.map(|model| model.get("stationEnergyMeterId"));
        let station = unique(self.session.json.items("measurements")
            .filter(|series| station_id.is_none_or(|id| series.get("energyMeterId") == id) && direction(series) == Some(wanted)));
        let independent = vehicle.is_some_and(Series::is_independent);
        let certificate = vehicle.and_then(|series| self.certificates?.get("evMeters")?.get(series.meter_id()?.as_str()?));
        let calibrated = match certificate {
            Some(certificate) => certificate.bool_at("trusted") == Some(true),
            None => vehicle.and_then(Series::calibrated) == Some(true),
        };
        let mut status = vehicle.map_or(Status::Warning, |series| series.status.max(Status::Unsigned));
        if !independent {
            unresolved(&mut findings, "EV measurement independence is unproven.".into());
        }
        if !calibrated {
            findings.information("RECONCILIATION_EV_UNCALIBRATED", "EV calibration is unproven.");
        }
        let expected = |member: &str| self.model.filter(|model| model.get(member).is_some())
            .map_or(name.into(), |model| stated(model, member));
        if station.is_none() {
            unresolved(&mut findings, format!("Station register missing or ambiguous: {}", expected("stationEnergyMeterId")));
        }
        if vehicle.is_none() {
            unresolved(&mut findings, format!("EV primary register missing or ambiguous: {}", expected("evPrimaryEnergyMeterId")));
        }
        let mut station_energy = None;
        match station.map(|station| delta_energy(self.session.json, station)) {
            Some(Ok(energy)) => station_energy = Some(kwh_text(&energy)),
            Some(Err(issue)) => findings.warning(issue.as_str(), "Cannot evaluate the station register delta."),
            None => {}
        }
        let mut vehicle_energy = vehicle.and_then(|series| series.delta.clone());
        // Whoever changes it could make every deviation tolerable.
        if station.is_some_and(|station| station.items("values").any(|value| value.get("measurementUncertainty").is_some())) {
            findings.information("RECONCILIATION_STATION_UNCERTAINTY_UNSIGNED",
                                 "The station reading uncertainty is not covered by the meter signature and is ignored.");
        }

        let station_points = ordered(station.into_iter().flat_map(|station| station.items("values").map(move |reading| Some(Point {
            time: exact_time(reading)?,
            energy: reading_energy(self.session.json, station, reading).ok()?,
            source: None,
            uncertain_time: false,
        }))));
        let mut points_of = |series: Option<&Series<'a>>, findings: &mut Findings| series
            .map_or_else(Vec::new, |series| self.vehicle_points(series, station, &station_points, &mut status, findings));
        let vehicle_points = points_of(vehicle, &mut findings);
        let is_battery = vehicle.and_then(Series::measuring_point) == Some("bms");
        let auxiliary = self.auxiliary().filter(|_| is_battery);
        let auxiliary_points = is_battery.then(|| points_of(auxiliary, &mut findings));
        let common: Vec<i64> = station_points.iter().map(|point| point.time)
            .filter(|time| find(&vehicle_points, *time).is_some()
                && auxiliary_points.as_ref().is_none_or(|points| find(points, *time).is_some()))
            .collect();

        let mut result = ObjectBuilder::new();
        let mut interval = None;
        let mut has_residual = false;
        match common.first().zip(common.last()).filter(|(begin, end)| begin < end) {
            None => unresolved(&mut findings, if is_battery && auxiliary.is_none() {
                "BMS balance requires a unique auxiliary register.".into()
            } else {
                "No common pair of observed, clock-aligned register endpoints.".into()
            }),
            Some((&begin, &end)) => {
                let by_station = difference(&station_points, begin, end).unwrap_or_else(Decimal::zero);
                let by_vehicle = difference(&vehicle_points, begin, end).unwrap_or_else(Decimal::zero);
                let deviation = by_station.sub(&by_vehicle);
                interval = Some((begin, end));
                station_energy = Some(kwh_text(&by_station));
                vehicle_energy = Some(kwh_text(&by_vehicle));
                result = result.set("interval", json!({ "begin": to_iso_string(begin), "end": to_iso_string(end) }))
                    .set("difference", kwh_text(&deviation));
                if let Some(load) = auxiliary_points.as_ref().and_then(|points| difference(points, begin, end)) {
                    result = result.set("evAuxiliaryEnergy", kwh_text(&load));
                    status = status.max(auxiliary.map_or(Status::Warning, |series| series.status));
                }
                // A declared loss could explain any wrong amount, so it does not count.
                has_residual = vehicle.and_then(Series::measuring_point) == Some("referenceMeter");
                let losses: &[&str] = match (has_residual, is_battery) {
                    (true, _) => &[],
                    (_, false) => &["estimatedCableLoss"],
                    (_, true) => &["estimatedCableLoss", "estimatedObcLoss"],
                };
                for loss in losses {
                    let known = declared.is_some_and(|declared| declared.get(*loss).is_some());
                    unresolved(&mut findings, format!("{} interval estimate: {loss}", if known { "Unsigned" } else { "Missing" }));
                }
                if has_residual {
                    result = result.set("residual", kwh_text(&if charging { deviation } else { deviation.neg() }));
                    unresolved(&mut findings, "Absolute uncertainty missing for an interval endpoint.".into());
                }
            }
        }

        if let Some(policy) = self.balance {
            let policy = BalancePolicy::from_json(policy);
            let terms = interval.filter(|_| has_residual).map_or_else(Vec::new, |(begin, end)| {
                balance_terms(charging, begin, end, &station_points, &vehicle_points, &policy)
            });
            let certificate = |key: &str| vehicle.and_then(|series| series.certificate(key));
            result = result.set("metrology", json!({
                "interval": interval.map(|(begin, end)| json!({ "begin": to_iso_string(begin), "end": to_iso_string(end) })),
                "stationMeterId": station.and_then(|station| station.get("energyMeterId")),
                "vehicleMeterId": vehicle.and_then(Series::meter_id),
                "auxiliaryMeterId": auxiliary.and_then(Series::meter_id),
                "calibration": {
                    "declared": vehicle.and_then(Series::calibrated),
                    "dccHash": certificate("dccHash"),
                    "dccUrl": certificate("dccUrl"),
                    "verification": "notEvaluated",
                },
                "budget": energy_balance(terms, &policy).to_json(),
            }));
        }
        let certified = self.certificates.and_then(|all| all.get(if charging { "chargeBalance" } else { "dischargeBalance" }));
        if let Some(certified) = certified {
            findings.merge(certified.items("findings"));
        }
        let verdict = declared.and_then(|declared| declared.str_at("verdict"));
        if let Some(verdict) = verdict.filter(|verdict| *verdict != "unknown") {
            findings.warning("RECONCILIATION_VERDICT_MISMATCH", format!("Declared {verdict}, calculated unknown."));
        }
        let status = findings.worsen(status);
        let result = result
            .set("direction", name)
            .set("status", status)
            .set("independentOfEVSE", independent)
            .set("calibrated", calibrated)
            // The meter of the station signs no uncertainty, so nobody can tell.
            .set("verdict", "unknown")
            .opt("declaredVerdict", verdict.filter(|verdict| !verdict.is_empty()))
            .opt("declaredResidual", declared.and_then(|declared| declared.get("residual")).cloned())
            .opt("stationEnergy", station_energy)
            .opt("evEnergy", vehicle_energy)
            .opt("dccBalance", certified.cloned())
            .set("findings", findings.to_json());
        Some((status, result.build()))
    }

    /// The readings of a meter of the vehicle on the clock of the station.
    fn vehicle_points(&self, series: &Series<'a>, station: Option<&Value>, station_points: &[Point<'_>],
                      status: &mut Status, findings: &mut Findings) -> Vec<Point<'a>> {
        let json = series.json;
        let is_unique = unique(self.series.iter().map(|other| other.json).filter(|other| {
            ["direction", "energyMeterId", "name"].iter().all(|key| other.get(key) == json.get(key))
        })).is_some();
        if !is_unique || series.status == Status::Invalid || series.monotonic != Some(true) {
            return Vec::new();
        }
        let wanted = self.model.and_then(|model| model.get("clockComparisonSeriesIds"));
        let (clock_id, station_clock) = (json.get("clockId"), station.and_then(|station| station.get("clockId")));
        let clock = unique(self.session.clocks.iter().filter(|clock| {
            clock.peer_role() == Some("energyMeter") && clock.vehicle_clock_id() == clock_id && clock.peer_clock_id() == station_clock
                && wanted.is_none_or(|ids| ids.as_array().is_some_and(|ids| clock.id().is_some_and(|id| ids.contains(id))))
        }));
        if clock_id == station_clock && !wanted.is_some_and(|ids| ids.as_array().is_some_and(|ids| !ids.is_empty())) {
            return ordered(json.items("values").map(|reading| point(reading, exact_time(reading)?, false)));
        }
        let Some(clock) = clock else { return Vec::new() };
        *status = clock.status.max(*status);
        if clock.is_invalid() {
            findings.error("RECONCILIATION_CLOCK_INVALID",
                           format!("Clock comparison '{}' failed verification.", stated(clock.json, "@id")));
            return Vec::new();
        }
        ordered(json.items("values").map(|reading| {
            let time = super::instant(reading, "timestamp")?;
            let estimate = clock.offset_at(time)?;
            let aligned = estimate.offset.plus(&time.into());
            if aligned.abs() > MAX_TIME.into() {
                return None;
            }
            if estimate.uncertainty.is_zero() && aligned.is_integer() {
                return point(reading, aligned.to_i64()?, false);
            }
            // The only reading of the station that can have been taken at the same time.
            let near = station_points.iter().filter(|station| aligned.minus(&station.time.into()).abs() <= estimate.uncertainty);
            point(reading, unique(near)?.time, true)
        }))
    }
}

fn point(reading: &Value, time: i64, uncertain_time: bool) -> Option<Point<'_>> {
    let source = reading.str_at("value")?;
    Some(Point { time, energy: joules(source)?, source: Some(source), uncertain_time })
}

/// The four readings of the balance, each with its own uncertainty.
fn balance_terms(charging: bool, begin: i64, end: i64, station: &[Point<'_>], vehicle: &[Point<'_>],
                 policy: &BalancePolicy) -> Vec<EnergyTerm> {
    let mut terms = Vec::new();
    let mut uncertain_time = false;
    for (name, points, positive) in [("station", station, charging), ("vehicle", vehicle, !charging)] {
        for (time, at_end) in [(begin, false), (end, true)] {
            let Some(point) = find(points, time) else { return Vec::new() };
            uncertain_time |= point.uncertain_time;
            terms.push(EnergyTerm {
                coverage_factor: point.source.map_or_else(|| "1".into(), coverage_factor),
                source: point.source.map(str::to_string),
                ..EnergyTerm::new(format!("{name}.{}", if at_end { "end" } else { "begin" }), at_end != positive,
                                  joules_text(&point.energy),
                                  point.source.and_then(joules_uncertainty).map(|uncertainty| joules_text(&uncertainty)))
            });
        }
    }
    if uncertain_time {
        terms.push(EnergyTerm::new("alignment", false, "0 J", policy.alignment_uncertainty.clone()));
    }
    terms
}
