/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The meters of a session and their certificates.

use super::balance;
use super::certificate::{Document, Trust};
use super::checks::{declared_digest, verify, Usage};
use super::quantity::kelvin;
use super::{Certificate, TrustPolicy};
use crate::decimal::Decimal;
use crate::ev::quantities::Quantity;
use crate::json::{compare_utf16, json, JsonExt, Object, Value};
use crate::obis::EnergyDirection;
use crate::time::parse_date;
use metrological_cbor::Unit;

/// The members of all these lists.
fn flat<'a>(parents: &[&'a Value], list: &'a str) -> Vec<&'a Value> {
    parents.iter().flat_map(|parent| parent.items(list)).collect()
}

fn station_meters(record: &Value) -> Vec<&Value> {
    let operators = flat(&[record], "chargingStationOperators");
    let pools = [flat(&operators, "chargingPools"), flat(&[record], "chargingPools")].concat();
    let stations = [flat(&pools, "chargingStations"), flat(&[record], "chargingStations")].concat();
    let own = stations.iter().flat_map(|station| {
        [flat(&[station], "energyMeters"), flat(&flat(&[station], "EVSEs"), "energyMeters")].concat()
    });
    own.chain(record.items("energyMeters")).collect()
}

fn vehicle_meters<'a>(session: &Value, record: &'a Value) -> Vec<&'a Value> {
    let id = session.str_at("electricVehicleId");
    let vehicles: Vec<_> = record.items("electricVehicles").filter(|vehicle| id.is_none() || vehicle.str_at("@id") == id).collect();
    flat(&vehicles, "energyMeters")
}

/// A meter the session refers to.
struct Meter<'a> {
    id: &'a str,
    device: Option<&'a Value>,
}

impl<'a> Meter<'a> {
    fn text(&self, key: &str) -> Option<&'a str> {
        self.device?.str_at(key)
    }

    fn certificate(&self) -> Option<&'a str> {
        self.text("dccXml").filter(|xml| !xml.trim().is_empty())
    }

    /// What the device says about its certificate, whether it exists or not.
    fn declaration(&self, role: &str) -> Option<Value> {
        let (hash, url, xml) = (self.text("dccHash"), self.text("dccUrl"), self.certificate());
        (hash.is_some() || url.is_some() || xml.is_some()).then(|| json!({
            "role": role, "meterId": self.id, "dccHash": hash, "dccUrl": url, "hasInlineXml": xml.is_some(),
        }))
    }

    /// The certificate of the device: the one with the declared digest,
    /// otherwise one that names the device.
    fn select<'d>(&self, documents: &'d [Document]) -> Option<&'d Document> {
        if let Some(hash) = self.text("dccHash") {
            let digest = declared_digest(hash);
            if let Some(document) = documents.iter().find(|document| Some(&document.sha256) == digest.as_ref()) {
                return Some(document);
            }
            // The only one is most likely meant, so report that it has changed.
            if let [document] = documents {
                return Some(document);
            }
        }
        let serial = self.device.and_then(|device| device.pointer("/hardware/serialNumber")?.as_str());
        let names = [Some(self.id), self.text("@id"), serial].into_iter().flatten();
        let names: Vec<_> = names.map(str::trim).filter(|id| !id.is_empty()).collect();
        documents.iter().find(|document| document.identifications().iter().any(|id| names.contains(&id.as_str())))
    }
}

/// The meters of measurements and those the reconciliation names.
fn referenced<'a>(session: &'a Value, series: &str, named: &[&str], devices: &[&'a Value]) -> Vec<Meter<'a>> {
    let measured = session.items(series).filter_map(|series| series.str_at("energyMeterId")).filter(|id| !id.trim().is_empty());
    let model = session.get("evReconciliation");
    let named = named.iter().filter_map(|name| model?.str_at(name));
    let mut meters: Vec<Meter<'a>> = Vec::new();
    for id in measured.chain(named) {
        if !meters.iter().any(|meter| meter.id == id) {
            meters.push(Meter { id, device: devices.iter().copied().find(|device| device.str_at("@id") == Some(id)) });
        }
    }
    meters
}

/// What the vehicle observed while charging.
fn observe(session: &Value) -> ([Vec<Decimal>; 4], Option<(Decimal, Decimal)>) {
    let mut observed: [Vec<Decimal>; 4] = Default::default();
    let mut add = |index: usize, unit: Unit, text: Option<&str>| {
        let Some(quantity) = text.and_then(Quantity::parse) else { return };
        let value = quantity.base_value();
        match quantity.unit() {
            // Only the size of currents and powers matters, not their direction.
            Some(known) if known == unit => observed[index].push(if index % 2 == 0 { value.abs() } else { value }),
            Some(Unit::Celsius) if unit == Unit::Kelvin => observed[index].push(kelvin(&value)),
            _ => {}
        }
    };
    for series in session.items("evMeasurements") {
        for reading in series.items("values") {
            if let Some(context) = reading.get("contextTelemetry") {
                add(0, Unit::Ampere, context.str_at("current"));
                add(1, Unit::Volt, context.str_at("voltage"));
                add(3, Unit::Kelvin, context.str_at("batteryTemperature"));
            }
            if series.str_at("name") == Some("EV_POWER_ACTIVE") {
                add(2, Unit::Watt, reading.str_at("value"));
            }
        }
    }
    let diagnostics = session.pointer("/evReconciliation/connectorDiagnostics");
    add(0, Unit::Ampere, diagnostics.and_then(|diagnostics| diagnostics.str_at("maxCurrentObserved")));
    let resistance = diagnostics.and_then(|diagnostics| Quantity::parse(diagnostics.str_at("estimatedContactAndCableResistance")?));
    let resistance = resistance.filter(|quantity| quantity.unit() == Some(Unit::Ohm)).map(|quantity| {
        let standard = quantity.base_uncertainty().map(|expanded| super::quantity::quotient(&expanded, &quantity.coverage_factor()));
        (quantity.base_value(), standard.unwrap_or_else(Decimal::zero))
    });
    (observed, resistance)
}

/// Begin and end of everything the session has a time for.
fn interval(session: &Value) -> Option<(i64, i64)> {
    let readings = session.items("measurements").chain(session.items("evMeasurements")).flat_map(|series| series.items("values"));
    let texts = [session.str_at("begin"), session.str_at("end")].into_iter().chain(readings.map(|reading| reading.str_at("timestamp")));
    let times: Vec<_> = texts.flatten().filter_map(parse_date).collect();
    Some((*times.iter().min()?, *times.iter().max()?))
}

/// The energy of a series and the standard uncertainty its last reading claims.
fn claimed_energy(series: &Value) -> Option<(Decimal, Decimal)> {
    let readings = series.arr_at("values")?;
    let (first, last) = (readings.first()?, readings.last()?);
    let (first, last) = (Quantity::parse(first.str_at("value")?)?, Quantity::parse(last.str_at("value")?)?);
    let energy = last.joules()?.sub(&first.joules()?);
    let standard = last.joules_uncertainty()?.divided_by(&last.coverage_factor()).ok()?;
    (energy > Decimal::zero()).then_some((energy, standard))
}

/// Checks the certificates of all meters of a session. `None` for `energy_balance`
/// leaves the energies of station and vehicle uncompared.
pub(crate) fn verify_session(session: &Value, record: &Value, trust: &TrustPolicy, energy_balance: Option<&Value>) -> Option<Value> {
    let station = referenced(session, "measurements", &["stationEnergyMeterId"], &station_meters(record));
    let vehicle = referenced(
        session, "evMeasurements", &["evPrimaryEnergyMeterId", "evAuxiliaryEnergyMeterId"], &vehicle_meters(session, record),
    );
    let declared: Vec<_> = [("station", &station), ("vehicle", &vehicle)].into_iter().flat_map(|(role, meters)| {
        let mut meters: Vec<_> = meters.iter().collect();
        meters.sort_by(|a, b| compare_utf16(a.id, b.id));
        meters.into_iter().filter_map(move |meter| meter.declaration(role))
    }).collect();

    let (mut station_results, mut vehicle_results, mut findings) = (Object::new(), Object::new(), Vec::new());
    if !declared.is_empty() || !trust.certificates.is_empty() {
        let trust = Trust::new(trust);
        let documents: Vec<_> = trust.policy.certificates.iter().map(|certificate| trust.load(certificate)).collect();
        let (observed, resistance) = observe(session);
        let mut check = |meter: &Meter<'_>, energies, results: &mut Object| {
            let own = meter.certificate().map(|text| trust.load(&Certificate { name: None, data: text.as_bytes().to_vec() }));
            let document = own.as_ref().or_else(|| meter.select(&documents));
            if document.is_none() && meter.declaration("").is_none() {
                return;
            }
            let result = verify(document, &trust, &Usage {
                meter: meter.device,
                meter_id: meter.id,
                interval: interval(session),
                observed: &observed,
                resistance: resistance.as_ref(),
                energies,
            });
            findings.extend(result.items("findings").cloned());
            results.insert(meter.id.into(), result);
        };
        for meter in &station {
            check(meter, Vec::new(), &mut station_results);
        }
        for meter in &vehicle {
            let series = session.items("evMeasurements").filter(|series| series.str_at("energyMeterId") == Some(meter.id));
            check(meter, series.filter_map(claimed_energy).collect(), &mut vehicle_results);
        }
    }

    let mut balances = Vec::new();
    if let Some(policy) = energy_balance {
        for direction in [EnergyDirection::Charge, EnergyDirection::Discharge] {
            let Some(balance) = balance::of(session, direction, policy, &station_results, &vehicle_results) else { continue };
            findings.extend(balance.items("findings").cloned());
            balances.push((if direction == EnergyDirection::Charge { "chargeBalance" } else { "dischargeBalance" }, balance));
        }
    }

    let trusted = || station_results.values().chain(vehicle_results.values()).filter(|result| result.bool_at("trusted") == Some(true));
    let has = |severity| findings.iter().any(|finding| finding.str_at("severity") == Some(severity));
    let status = match () {
        _ if has("error") => "invalid",
        _ if has("warning") => "warning",
        _ if trusted().next().is_some() => "verified",
        _ => "not-evaluated",
    };
    let connector = trusted().find_map(|result| result.get("connectorCheck")).cloned();
    let mut result = json!({ "status": status, "declaredMeters": declared, "stationMeters": station_results, "evMeters": vehicle_results });
    for (key, value) in balances.into_iter().chain(connector.map(|connector| ("connectorCheck", connector))) {
        result[key] = value;
    }
    result["findings"] = findings.into();
    Some(result)
}
