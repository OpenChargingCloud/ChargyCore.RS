/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Comparisons of the clock of the vehicle with a clock of the station.
//!
//! An offset is always the time of the station minus the time of the vehicle.

use super::quantities::{milliseconds, milliseconds_text, milliseconds_uncertainty};
use super::signatures::{signature_context, Party, Policy, ReceiptKind};
use super::{instant, series_status, stated, unique, ChainWords, Findings, HashChain, Session, Status};
use crate::decimal::{Decimal, Rounding};
use crate::json::{json, JsonExt, ObjectBuilder, Value};
use crate::time::to_iso_string;

/// How much a stated offset may differ from its own timestamps, in ms.
const ARITHMETIC_TOLERANCE: i64 = 2;
/// Offsets that differ more from the uptimes mean that somebody set a clock, in ms.
const CLOCK_STEP: i64 = 500;
/// The largest time of ECMAScript, in ms.
const MAX_TIME: f64 = 8.64e15;

const CHAIN: ChainWords = ChainWords { prefix: "CLOCK", first: "clock comparison sample", entry: "Sample", hash: "sample" };

/// A clock at one point of the comparison.
struct Sample {
    time: i64,
    offset: Decimal,
    uncertainty: Decimal,
    /// Increases whenever a clock was set. Nothing can be interpolated across.
    segment: usize,
}

impl Sample {
    fn peer_time(&self) -> Decimal {
        self.offset.plus(&self.time.into())
    }
}

/// The offset at some time.
pub(super) struct Estimate {
    pub offset: Decimal,
    pub uncertainty: Decimal,
}

/// A verified series of comparisons.
pub(super) struct Clock<'a> {
    pub json: &'a Value,
    pub status: Status,
    pub result: Value,
    /// `None` when a sample is unusable.
    samples: Option<Vec<Sample>>,
}

fn duration(sample: &Value, key: &str) -> Option<Decimal> {
    sample.str_at(key).and_then(milliseconds)
}

/// The larger one of the uncertainties a sample states.
fn uncertainty(sample: &Value) -> Option<Decimal> {
    let inline = milliseconds_uncertainty(sample.str_at("offset")?)?;
    let explicit = if sample.has("measurementUncertainty") { duration(sample, "measurementUncertainty")? } else { Decimal::zero() };
    (!explicit.is_negative()).then(|| inline.max(explicit))
}

/// The change of the offset that the uptimes do not explain.
fn unexplained_change(previous: &Value, sample: &Value) -> Option<Decimal> {
    let change = |key: &str| Some(duration(sample, key)?.minus(&duration(previous, key)?));
    Some(change("offset")?.minus(&change("peerSystemUptime")?.minus(&change("evSystemUptime")?)))
}

fn is_step(change: &Decimal) -> bool {
    change.abs() >= CLOCK_STEP.into()
}

fn samples(values: &[Value]) -> Option<Vec<Sample>> {
    let mut samples: Vec<Sample> = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        let (time, offset) = (instant(value, "timestamp")?, duration(value, "offset")?);
        let mut sample = Sample { time, offset, uncertainty: uncertainty(value)?, segment: 0 };
        if let Some(previous) = samples.last() {
            if sample.time <= previous.time {
                return None;
            }
            let before = &values[index - 1];
            let restarted = |key: &str| Some(duration(value, key)? < duration(before, key)?);
            let changed = unexplained_change(before, value)
                .is_some_and(|change| is_step(&change)
                    || ["evSystemUptime", "peerSystemUptime"].iter().any(|clock| restarted(clock) == Some(true)));
            sample.segment = previous.segment + usize::from(changed || sample.peer_time() <= previous.peer_time());
        }
        samples.push(sample);
    }
    Some(samples)
}

impl<'a> Clock<'a> {
    pub fn verify(session: &Session<'_>, series: &'a Value, index: usize) -> Self {
        let values = series.arr_at("values").map_or(&[][..], Vec::as_slice);
        let (status, result) = verify_series(session, series, values, index);
        Self { json: series, status, result, samples: samples(values) }
    }

    pub fn is_invalid(&self) -> bool {
        self.status == Status::Invalid
    }

    pub fn id(&self) -> Option<&'a Value> {
        self.json.get("@id")
    }

    pub fn vehicle_clock_id(&self) -> Option<&'a Value> {
        self.json.get("evClock")?.get("clockId")
    }

    pub fn peer_clock_id(&self) -> Option<&'a Value> {
        self.json.get("peerClockId")
    }

    pub fn peer_role(&self) -> Option<&'a str> {
        self.json.str_at("peerRole")
    }

    /// How exactly the vehicle knows the time. `None` when it does not say so.
    pub fn utc_uncertainty(&self) -> Option<Decimal> {
        let clock = self.json.get("evClock").filter(|clock| clock.bool_at("synchronized") == Some(true))?;
        duration(clock, "estimatedUncertainty")
    }

    /// The offset at a time of the vehicle. It is only known within the series,
    /// and only where nobody set a clock.
    pub fn offset_at(&self, time: i64) -> Option<Estimate> {
        self.estimate(time).map(|(estimate, _)| estimate)
    }

    /// As [`Self::offset_at`], when a time of the station has to be in the same
    /// undisturbed part of the series.
    pub fn offset_between(&self, time: i64, peer_time: i64) -> Option<Estimate> {
        let (estimate, segment) = self.estimate(time)?;
        let peer_time = Decimal::from(peer_time);
        let samples = self.samples.as_ref()?;
        let at = samples.iter().filter(|sample| sample.peer_time() == peer_time).map(|sample| sample.segment);
        let between = samples.windows(2)
            .filter(|pair| pair[0].segment == pair[1].segment && pair[0].peer_time() < peer_time && peer_time < pair[1].peer_time())
            .map(|pair| pair[0].segment);
        // A clock that was set back shows the same time twice.
        let mut segments = at.chain(between).peekable();
        (segments.peek().is_some() && segments.all(|other| other == segment)).then_some(estimate)
    }

    fn estimate(&self, time: i64) -> Option<(Estimate, usize)> {
        let samples = self.samples.as_ref()?;
        let next = samples.partition_point(|sample| sample.time < time);
        let after = samples.get(next)?;
        if after.time == time {
            return Some((Estimate { offset: after.offset.clone(), uncertainty: after.uncertainty.clone() }, after.segment));
        }
        let before = samples.get(next.checked_sub(1)?)?;
        if before.segment != after.segment {
            return None;
        }
        let change = after.offset.minus(&before.offset).times(&(time - before.time).into());
        let part = change.divided_by(&(after.time - before.time).into()).ok()?;
        let uncertainty = before.uncertainty.clone().max(after.uncertainty.clone());
        Some((Estimate { offset: before.offset.plus(&part), uncertainty }, before.segment))
    }

    /// A time of the vehicle on the clock of the station.
    pub fn align(&self, time: i64) -> Option<String> {
        let aligned = (time as f64 + self.offset_at(time)?.offset.to_f64() + 0.5).floor();
        (aligned.abs() <= MAX_TIME).then(|| to_iso_string(aligned as i64))
    }
}

/// How far the controller of the station is ahead of its own energy meter.
pub(super) fn station_to_meter_offset(session: &Session<'_>) -> Option<String> {
    let of = |role: &str| unique(session.clocks.iter().filter(|clock| clock.peer_role() == Some(role)));
    let (controller, meter) = (of("stationController")?, of("energyMeter")?);
    if controller.vehicle_clock_id() != meter.vehicle_clock_id() {
        return None;
    }
    let time = instant([controller, meter].iter().find_map(|clock| clock.json.items("values").next())?, "timestamp")?;
    Some(milliseconds_text(&controller.offset_at(time)?.offset.minus(&meter.offset_at(time)?.offset)))
}

/// The offset and the round trip that follow from the four timestamps of a
/// request and its response.
fn exchange(sample: &Value) -> Option<(Decimal, Decimal)> {
    let timestamps = sample.get("timestamps")?;
    let time = |key: &str| instant(timestamps, key);
    let (sent, received) = (time("t1_evRequestSentAt")?, time("t2_stationRequestReceivedAt")?);
    let (answered, arrived) = (time("t3_stationResponseSentAt")?, time("t4_evResponseReceivedAt")?);
    let twice = (received - sent) + (answered - arrived);
    Some((Decimal::new(5 * twice, -1), ((arrived - sent) - (answered - received)).into()))
}

fn verify_series(session: &Session<'_>, series: &Value, values: &[Value], series_index: usize) -> (Status, Value) {
    let mut findings = Findings::default();
    let tolerance = duration(series, "tolerance").filter(|tolerance| !tolerance.is_negative());
    if series.get("tolerance").is_some() && tolerance.is_none() {
        findings.warning("CLOCK_SERIES_INVALID_TOLERANCE",
                         format!("Could not parse metrological tolerance '{}'.", stated(series, "tolerance")));
    }
    let policy = Policy::new(ReceiptKind::ClockComparison, Party::ElectricVehicle,
                             signature_context(ReceiptKind::ClockComparison, session.json, Some(series)));
    let mut chain = HashChain::new(series, &CHAIN);
    let mut results = Vec::new();
    let mut statuses = Vec::new();
    let mut steps = Vec::new();
    for (index, sample) in values.iter().enumerate() {
        let mut findings = Findings::default();
        let previous = index.checked_sub(1).and_then(|before| values.get(before));
        let time = instant(sample, "timestamp");
        match (time, previous.and_then(|previous| instant(previous, "timestamp"))) {
            (None, _) => findings.error("CLOCK_SAMPLE_INVALID_TIMESTAMP",
                                        format!("Sample {index} has invalid RFC 3339 timestamp '{}'.", stated(sample, "timestamp"))),
            (Some(time), Some(before)) if time < before => findings.warning("CLOCK_SAMPLE_NON_MONOTONIC_TIMESTAMP",
                format!("Sample {index} timestamp '{}' precedes the previous sample.", stated(sample, "timestamp"))),
            _ => {}
        }
        let offset = duration(sample, "offset");
        if offset.is_none() {
            findings.error("CLOCK_SAMPLE_INVALID_OFFSET",
                           format!("Sample {index} has invalid Metrological Text offset '{}'.", stated(sample, "offset")));
        }
        let (computed, round_trip) = check_arithmetic(sample, time, offset.as_ref(), &mut findings);
        let within = match (&offset, &tolerance) {
            (Some(offset), Some(tolerance)) => check_tolerance(sample, offset, tolerance, &mut findings),
            _ => None,
        };
        let chained = chain.as_mut().map(|chain| chain.check(sample, index, &mut findings));
        // Without usable timestamps nobody knows which uptimes belong together.
        let comparable = previous.filter(|previous| time.is_some() && instant(previous, "timestamp").is_some());
        if let Some((previous, change)) = comparable.and_then(|previous| Some((previous, unexplained_change(previous, sample)?))) {
            if is_step(&change) {
                let change = milliseconds_text(&change);
                steps.push(json!({
                    "fromIndex": index - 1,
                    "toIndex": index,
                    "fromTimestamp": previous["timestamp"],
                    "toTimestamp": sample["timestamp"],
                    "offsetDelta": duration(sample, "offset").zip(duration(previous, "offset"))
                        .map(|(b, a)| milliseconds_text(&b.minus(&a))),
                    "uptimeDiscrepancy": change,
                }));
                findings.warning("CLOCK_STEP_DETECTED",
                                 format!("Discontinuous clock step of {change} detected between samples {} and {index}.", index - 1));
            }
        }

        let check = session.check_receipt(sample, &format!("/clockComparisons/{series_index}/values/{index}"), &policy);
        if check.signatures.is_invalid() {
            findings.error("CLOCK_SIGNATURE_INVALID", format!(
                "Clock comparison sample {index} signature verification returned '{}'.", check.signatures.status()));
        }
        if let Some(counter) = check.countersignatures.as_ref().filter(|counter| counter.is_invalid()) {
            findings.warning("CLOCK_COUNTERSIGNATURE_INVALID", format!(
                "Clock comparison sample {index} station countersignature returned '{}'.", counter.status()));
        }
        let status = check.conclude(&mut findings);
        statuses.push(status);
        let result = ObjectBuilder::new()
            .set("index", index)
            .set("status", status)
            .opt("offset", offset.as_ref().map(milliseconds_text))
            .opt("computedOffset", computed.as_ref().map(milliseconds_text))
            .opt("computedRoundTripDelay", round_trip.as_ref().map(milliseconds_text))
            .opt("withinTolerance", within)
            .opt("chainValid", chained);
        results.push(check.write(result).set("findings", findings.to_json()).build());
    }

    let mut offsets = values.iter().filter_map(|sample| duration(sample, "offset"));
    let first = offsets.next();
    let last = offsets.next_back().or_else(|| first.clone());
    let drift = first.as_ref().zip(last.as_ref()).filter(|_| values.len() >= 2).map(|(first, last)| last.minus(first));
    let mut times = values.iter().filter_map(|sample| instant(sample, "timestamp"));
    let elapsed = times.next().and_then(|first| Some(times.next_back()? - first)).filter(|elapsed| *elapsed > 0);
    let rate = drift.as_ref().zip(elapsed).and_then(|(drift, elapsed)| {
        let parts_per_million = drift.divided_by(&elapsed.into()).ok()?.times(&1_000_000i64.into());
        Some(format!("{} ppm", parts_per_million.round_places(3, Rounding::HalfUp)))
    });
    let status = series_status(statuses, &findings);
    let result = ObjectBuilder::new()
        .opt("seriesId", series.get("@id").cloned())
        .opt("peerRole", series.get("peerRole").cloned())
        .opt("peerClockId", series.get("peerClockId").cloned())
        .opt("evClockId", series["evClock"].get("clockId").cloned())
        .set("status", status)
        .set("sampleCount", values.len())
        .opt("initialOffset", first.as_ref().map(milliseconds_text))
        .opt("finalOffset", last.as_ref().map(milliseconds_text))
        .opt("observedDrift", drift.as_ref().map(milliseconds_text))
        .opt("driftRate", rate)
        .set("clockStepsDetected", steps)
        .opt("chainValid", chain.map(|chain| chain.valid))
        .set("valueResults", results)
        .set("findings", findings.to_json())
        .build();
    (status, result)
}

/// Recalculates the offset and the round trip from the timestamps of a sample.
fn check_arithmetic(sample: &Value, time: Option<i64>, offset: Option<&Decimal>,
                    findings: &mut Findings) -> (Option<Decimal>, Option<Decimal>) {
    let differs = |stated: Option<&Decimal>, computed: &Decimal| {
        stated.is_some_and(|stated| stated.minus(computed).abs() > ARITHMETIC_TOLERANCE.into())
    };
    let mut mismatch = |source: &str, computed: &Decimal| if let Some(offset) = offset.filter(|offset| differs(Some(offset), computed)) {
        findings.error("CLOCK_OFFSET_ARITHMETIC_MISMATCH", format!(
            "Declared offset ({}) disagrees with {source} ({}).", milliseconds_text(offset), milliseconds_text(computed)));
    };
    if sample.get("timestamps").is_none() {
        let computed = time.and_then(|time| Some(Decimal::from(instant(sample, "peerTimestamp")? - time)));
        if let Some(computed) = &computed {
            mismatch("peerTimestamp - timestamp", computed);
        }
        return (computed, None);
    }
    let Some((computed, round_trip)) = exchange(sample) else { return (None, None) };
    mismatch("t1..t4 computed offset", &computed);
    if differs(duration(sample, "roundTripDelay").as_ref(), &round_trip) {
        findings.error("CLOCK_RTT_ARITHMETIC_MISMATCH", format!(
            "Declared RTT ({}) disagrees with t1..t4 computed RTT ({}).",
            stated(sample, "roundTripDelay"), milliseconds_text(&round_trip)));
    }
    (Some(computed), Some(round_trip))
}

/// Whether the offset is within the tolerance. `None` when the uncertainty is
/// too large to tell.
fn check_tolerance(sample: &Value, offset: &Decimal, tolerance: &Decimal, findings: &mut Findings) -> Option<bool> {
    let within = uncertainty(sample).and_then(|uncertainty| {
        if offset.abs().plus(&uncertainty) <= *tolerance {
            Some(true)
        } else {
            (offset.abs().minus(&uncertainty) > *tolerance).then_some(false)
        }
    });
    let Some(within) = within else {
        findings.warning("CLOCK_TOLERANCE_UNRESOLVED", "Clock uncertainty prevents a tolerance verdict.");
        return None;
    };
    let (offset, tolerance) = (milliseconds_text(offset), milliseconds_text(tolerance));
    if !within {
        findings.warning("CLOCK_OFFSET_EXCEEDED", format!("Clock offset ({offset}) exceeds tolerance (±{tolerance})."));
    }
    if sample.get("withinTolerance").is_some_and(|claim| *claim != Value::Bool(within)) {
        findings.error("CLOCK_TOLERANCE_CLAIM_MISMATCH", format!(
            "Sample claims withinTolerance={}, but offset {offset} vs tolerance {tolerance} yields {within}.",
            stated(sample, "withinTolerance")));
    }
    Some(within)
}
