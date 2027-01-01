/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The readings of the meters in the vehicle.

use std::sync::LazyLock;

use metrological_cbor::Unit;
use regex::Regex;

use super::quantities::{kwh_text, Quantity};
use super::signatures::{signature_context, Party, Policy, ReceiptKind};
use super::{find_vehicle, instant, series_status, stated, unique, vehicles, ChainWords, Findings, HashChain, Session, Status};
use crate::decimal::Decimal;
use crate::json::{JsonExt, ObjectBuilder, Value};

const CHAIN: ChainWords = ChainWords { prefix: "EV", first: "EV measurement value", entry: "EV measurement value", hash: "value" };

/// Registers of imported and exported active energy.
static ENERGY_OBIS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|:)[12]\.8\.0(?:\*|$)").expect("a valid pattern"));

/// A verified series of readings.
pub(super) struct Series<'a> {
    pub json: &'a Value,
    pub status: Status,
    /// `None` for values that may also decrease.
    pub monotonic: Option<bool>,
    /// The energy between the first and the last reading.
    pub delta: Option<String>,
    delta_joules: Option<String>,
    /// The meter, if the vehicle declares it.
    meter: Option<&'a Value>,
    chain_valid: Option<bool>,
    results: Vec<Value>,
    findings: Findings,
}

impl<'a> Series<'a> {
    pub fn meter_id(&self) -> Option<&'a Value> {
        self.json.get("energyMeterId")
    }
    pub fn direction(&self) -> Option<&'a str> {
        self.json.str_at("direction")
    }
    pub fn measuring_point(&self) -> Option<&'a str> {
        self.json.str_at("measuringPoint")
    }
    pub fn is_independent(&self) -> bool {
        self.json.bool_at("independentOfEVSE") == Some(true)
    }
    /// Whether the vehicle says that its meter is calibrated.
    pub fn calibrated(&self) -> Option<bool> {
        self.meter?.bool_at("calibrated")
    }
    /// `dccHash` or `dccUrl`: the calibration certificate the vehicle names.
    pub fn certificate(&self, key: &str) -> Option<&'a str> {
        self.meter?.str_at(key)
    }

    pub fn to_json(&self) -> Value {
        ObjectBuilder::new()
            .opt("energyMeterId", self.meter_id().cloned())
            .opt("name", self.json.get("name").cloned())
            .opt("measuringPoint", self.json.get("measuringPoint").cloned())
            .opt("direction", self.json.get("direction").cloned())
            .opt("independentOfEVSE", self.json.get("independentOfEVSE").cloned())
            .set("meterResolved", self.meter.is_some())
            .opt("calibrated", self.meter.and_then(|meter| meter.get("calibrated")).cloned())
            .opt("dccHash", self.certificate("dccHash"))
            .opt("dccUrl", self.certificate("dccUrl"))
            .set("status", self.status)
            .set("sampleCount", self.results.len())
            .opt("deltaJoules", self.delta_joules.clone())
            .opt("delta", self.delta.clone())
            .opt("chainValid", self.chain_valid)
            .opt("monotonicValid", self.monotonic)
            .set("valueResults", self.results.clone())
            .set("findings", self.findings.to_json())
            .build()
    }
}

/// The meter of the series. It is not resolved when several have the same name.
fn find_meter<'a>(document: &'a Value, vehicle_id: Option<&Value>, meter_id: Option<&Value>) -> Option<&'a Value> {
    let candidates: Vec<&Value> = match vehicle_id {
        Some(id) => find_vehicle(document, id).into_iter().collect(),
        None => vehicles(document).collect(),
    };
    unique(candidates.into_iter().flat_map(|vehicle| vehicle.items("energyMeters")).filter(|meter| meter.get("@id") == meter_id))
}

fn is_counter(series: &Value) -> bool {
    let direction = series.str_at("direction");
    match series.str_at("valueType") {
        Some("counter") => true,
        Some("gauge") => false,
        _ => matches!(direction, Some("charge" | "discharge" | "auxiliary" | "reactiveCapacitive" | "reactiveInductive")),
    }
}

/// The quantities a series may contain.
struct Dimension {
    energy: bool,
    reactive: bool,
    power: bool,
    /// The first reading. All others must have the same dimension.
    first: Option<Quantity>,
}

impl Dimension {
    fn new(series: &Value, counter: bool) -> Self {
        let (name, direction) = (series.str_at("name"), series.str_at("direction"));
        Self {
            energy: matches!(name, Some("EV_ENERGY_CHARGED" | "EV_ENERGY_DISCHARGED" | "EV_ENERGY_AUXILIARY"))
                || ENERGY_OBIS.is_match(series.str_at("obis").unwrap_or_default())
                || (counter && matches!(direction, Some("charge" | "discharge" | "auxiliary"))),
            reactive: counter && matches!(direction, Some("reactiveCapacitive" | "reactiveInductive")),
            power: name == Some("EV_POWER_ACTIVE"),
            first: None,
        }
    }

    fn accepts(&self, quantity: &Quantity) -> bool {
        let is_energy = quantity.joules().is_some();
        (!self.energy || is_energy)
            && (!self.reactive || quantity.unit() == Some(Unit::VoltAmpereReactiveHour))
            && (!self.power || quantity.unit() == Some(Unit::Watt))
            // Wh and J measure the same.
            && self.first.as_ref().is_none_or(|first| (first.joules().is_some() && is_energy) || first.same_unit(quantity))
    }
}

fn comparable(quantity: &Quantity) -> Decimal {
    quantity.joules().unwrap_or_else(|| quantity.base_value())
}

pub(super) fn verify<'a>(session: &Session<'a>, series: &'a Value, series_index: usize) -> Series<'a> {
    let pointer = format!("/evMeasurements/{series_index}");
    let session_vehicle = session.json.get("electricVehicleId");
    let vehicle = series.get("electricVehicleId").filter(|id| !id.is_null());
    let meter = find_meter(session.sources.of(&pointer).document, vehicle.or(session_vehicle), series.get("energyMeterId"));
    let mut findings = Findings::default();
    if meter.is_none() {
        findings.warning("EV_METER_NOT_RESOLVED", format!(
            "EV energyMeterId '{}' could not be resolved in electricVehicles[].energyMeters[].", stated(series, "energyMeterId")));
    }
    if series.bool_at("independentOfEVSE") != Some(true) {
        findings.warning("EV_MEASUREMENT_NOT_INDEPENDENT", format!(
            "EV measurement series '{}' is not fully independent of the charging station (independentOfEVSE=false).",
            stated(series, "name")));
    }

    let policy = Policy {
        references_valid: meter.is_some() && (vehicle.is_none() || session_vehicle.is_none() || vehicle == session_vehicle),
        meter_id: series.str_at("energyMeterId"),
        meter_key_ids: meter.and_then(|meter| meter.get("publicKeyIds")),
        ..Policy::new(ReceiptKind::Measurement, Party::ElectricVehicle,
                      signature_context(ReceiptKind::Measurement, session.json, Some(series)))
    };
    let counter = is_counter(series);
    let mut dimension = Dimension::new(series, counter);
    let mut chain = HashChain::new(series, &CHAIN);
    let mut previous_time = None;
    let mut last: Option<Quantity> = None;
    let mut monotonic = true;
    let mut results = Vec::new();
    let mut statuses = Vec::new();
    for (index, entry) in series.items("values").enumerate() {
        let mut findings = Findings::default();
        let time = instant(entry, "timestamp");
        if time.is_none() {
            findings.error("EV_VALUE_INVALID_TIMESTAMP",
                           format!("EV measurement value {index} has invalid timestamp '{}'.", stated(entry, "timestamp")));
        } else if time < previous_time {
            findings.warning("EV_VALUE_NON_MONOTONIC_TIMESTAMP",
                             format!("EV measurement value {index} timestamp '{}' precedes the previous sample.",
                                     stated(entry, "timestamp")));
        }
        previous_time = time.or(previous_time);

        let quantity = entry.str_at("value").and_then(Quantity::parse);
        let previous = last.as_ref().filter(|_| counter);
        let increases = check_value(series, entry, index, quantity.as_ref(), &dimension, previous, counter, &mut findings);
        monotonic &= increases;
        if let Some(quantity) = quantity.as_ref().filter(|quantity| dimension.accepts(quantity)) {
            dimension.first.get_or_insert_with(|| quantity.clone());
            last = Some(quantity.clone());
        }
        let chained = chain.as_mut().map(|chain| chain.check(entry, index, &mut findings));

        let check = session.check_receipt(entry, &format!("{pointer}/values/{index}"), &policy);
        if check.signatures.is_invalid() {
            findings.error("EV_VALUE_SIGNATURE_INVALID",
                           format!("EV measurement value {index} signature verification returned '{}'.", check.signatures.status()));
        }
        if let Some(counter) = check.countersignatures.as_ref().filter(|counter| counter.is_invalid()) {
            findings.warning("EV_VALUE_COUNTERSIGNATURE_INVALID",
                             format!("EV measurement value {index} station countersignature returned '{}'.", counter.status()));
        }
        let status = check.conclude(&mut findings);
        statuses.push(status);
        let result = ObjectBuilder::new()
            .set("index", index)
            .set("status", status)
            .opt("reading", quantity.and_then(|_| entry.get("value").cloned()))
            .opt("chainValid", chained)
            .opt("monotonicValid", counter.then_some(increases));
        results.push(check.write(result).set("findings", findings.to_json()).build());
    }

    let difference = dimension.first.as_ref().zip(last.as_ref()).filter(|_| counter && monotonic && results.len() >= 2)
        .map(|(first, last)| (first, comparable(last).sub(&comparable(first))));
    let is_energy = dimension.first.as_ref().is_some_and(|first| first.joules().is_some());
    Series {
        json: series,
        status: series_status(statuses, &findings),
        monotonic: counter.then_some(monotonic),
        delta: difference.as_ref().map(|(first, delta)| match first.unit() {
            _ if is_energy => kwh_text(delta),
            Some(unit) => format!("{delta} {}", unit.symbol()),
            None => delta.to_string(),
        }),
        delta_joules: difference.filter(|_| is_energy).map(|(_, delta)| delta.to_string()),
        meter,
        chain_valid: chain.map(|chain| chain.valid),
        results,
        findings,
    }
}

/// Returns whether the value may follow the previous one of a counter.
#[allow(clippy::too_many_arguments)]
fn check_value(series: &Value, entry: &Value, index: usize, quantity: Option<&Quantity>, dimension: &Dimension,
               previous: Option<&Quantity>, counter: bool, findings: &mut Findings) -> bool {
    let (name, text) = (stated(series, "name"), stated(entry, "value"));
    let Some(quantity) = quantity else {
        findings.error("EV_VALUE_INVALID_METROLOGICAL_TEXT",
                       format!("EV measurement value {index} ('{text}') is not valid Metrological Text."));
        return !counter;
    };
    if !dimension.accepts(quantity) {
        findings.error("EV_VALUE_DIMENSION_MISMATCH", format!("Reading '{text}' has an incompatible unit for series '{name}'."));
        return !counter;
    }
    let value = comparable(quantity);
    let negative = counter && value.is_negative();
    if negative {
        findings.error("EV_COUNTER_NEGATIVE", format!("Cumulative EV counter '{name}' at index {index} has negative value '{text}'."));
    }
    let decreases = previous.is_some_and(|previous| value < comparable(previous));
    if decreases {
        findings.error("EV_COUNTER_NON_MONOTONIC", format!("Cumulative EV counter '{name}' decreased at index {index} ('{text}')."));
    }
    !negative && !decreases
}
