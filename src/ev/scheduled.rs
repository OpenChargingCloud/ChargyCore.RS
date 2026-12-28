/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Readings that both sides had promised to take at a certain time, for
//! example when a tariff changes.

use std::collections::{HashMap, HashSet};

use super::quantities::{milliseconds, milliseconds_text};
use super::signatures::{signature_context, Party, Policy, ReceiptKind};
use super::{digits_below_milliseconds, instant, stated, unique, Findings, Session};
use crate::decimal::Decimal;
use crate::json::{text_of, JsonExt, ObjectBuilder, Value};

pub(super) fn verify(session: &Session<'_>) -> Value {
    let requests: Vec<&Value> = session.json.items("scheduledReadingRequests").collect();
    let context = signature_context(ReceiptKind::ScheduledReading, session.json, None);
    let stations = Side::Station.assign(&requests, session);
    let vehicles = Side::Vehicle.assign(&requests, session);
    requests.iter().zip(stations.iter().zip(&vehicles)).enumerate().map(|(index, (request, (station, vehicle)))| {
        let mut findings = Findings::default();
        let id = stated(request, "@id");
        if instant(request, "targetTimestamp").is_none() {
            findings.error("SCHEDULED_READING_INVALID_TARGET_TIMESTAMP", format!(
                "Scheduled reading request '{id}' has invalid targetTimestamp '{}'.", stated(request, "targetTimestamp")));
        }
        let tolerance = tolerance(request);
        if tolerance.as_ref().is_none_or(Decimal::is_negative) {
            findings.error("SCHEDULED_READING_INVALID_TOLERANCE", format!(
                "Scheduled reading request '{id}' has invalid maxTimeDeviation '{}'.", stated(request, "maxTimeDeviation")));
        }
        let is_unique = request.str_at("@id").is_some_and(|id| !id.is_empty())
            && unique(requests.iter().filter(|other| other.get("@id") == request.get("@id"))).is_some();
        if !is_unique {
            findings.error("SCHEDULED_READING_REQUEST_ID_AMBIGUOUS", "Request ID is missing or duplicated.");
        }
        let (by_station, by_vehicle) = (is_unique && station.fulfilled(), is_unique && vehicle.fulfilled());
        if station.unresolved || vehicle.unresolved {
            findings.warning("SCHEDULED_READING_TIME_UNRESOLVED", "Clock identity, coverage or uncertainty prevents a timing verdict.");
        }
        if station.ambiguous || vehicle.ambiguous {
            findings.warning("SCHEDULED_READING_AMBIGUOUS", "More than one reading or request qualifies for the same assignment.");
        }

        let missed = is_unique && session.json.items("legallyRelevantLogMessages").any(|message| {
            message.str_at("code") == Some("SCHEDULED_READING_MISSED")
                && message.get("data").and_then(|data| data.get("requestId")) == request.get("@id")
        });
        let was_scheduled = request.get("acknowledgement")
            .is_none_or(|answer| matches!(answer.str_at("status"), Some("Scheduled" | "Accepted")));
        if was_scheduled && !(by_station && by_vehicle) {
            if missed {
                findings.warning("SCHEDULED_READING_MISSED_DOCUMENTED", format!(
                    "Scheduled reading '{id}' was not captured on both sides within ±{} ms, documented by SCHEDULED_READING_MISSED.",
                    tolerance.as_ref().map_or("?".into(), Decimal::to_string)));
            } else {
                findings.warning("SCHEDULED_READING_UNFULFILLED", format!(
                    "Scheduled reading '{id}' missing timely capture (stationFulfilled={by_station}, evFulfilled={by_vehicle}) \
                     without SCHEDULED_READING_MISSED log event."));
            }
        }

        let policy = Policy::new(ReceiptKind::ScheduledReading, Party::from_role(request.str_at("issuerRole")), context.clone());
        let check = session.check_single(request, &format!("/scheduledReadingRequests/{index}"), &policy);
        session.remember(&format!("/scheduledReadingRequests/{index}"), &check);
        if check.signatures.is_invalid() {
            findings.error("SCHEDULED_READING_SIGNATURE_INVALID",
                           format!("Scheduled reading request '{id}' signature verification returned '{}'.", check.signatures.status()));
        }
        let status = check.conclude(&mut findings);
        check.write(ObjectBuilder::new()
            .opt("requestId", request.get("@id").cloned())
            .set("index", index)
            .opt("reason", request.get("reason").cloned())
            .opt("triggerCode", request.get("triggerCode").cloned())
            .opt("targetTimestamp", request.get("targetTimestamp").cloned())
            .opt("maxTimeDeviation", tolerance.as_ref().map(milliseconds_text))
            .set("status", status)
            .set("stationFulfilled", by_station)
            .set("evFulfilled", by_vehicle)
            .opt("stationObservedDeviation", station.deviation().map(milliseconds_text))
            .opt("evObservedDeviation", vehicle.deviation().map(milliseconds_text))
            .set("missedLogEventFound", missed))
            .set("findings", findings.to_json())
            .build()
    }).collect()
}

fn tolerance(request: &Value) -> Option<Decimal> {
    request.str_at("maxTimeDeviation").and_then(milliseconds)
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Side {
    Station,
    Vehicle,
}

/// The reading that belongs to a request, as far as it is certain.
#[derive(Default)]
struct Assignment {
    candidate: Option<Candidate>,
    ambiguous: bool,
    /// The clocks do not allow to decide about some reading.
    unresolved: bool,
}

struct Candidate {
    /// Index of the series and index within the series.
    reading: (usize, usize),
    deviation: Decimal,
    within: bool,
}

impl Assignment {
    fn fulfilled(&self) -> bool {
        !self.ambiguous && !self.unresolved && self.candidate.as_ref().is_some_and(|candidate| candidate.within)
    }
    fn deviation(&self) -> Option<&Decimal> {
        self.candidate.as_ref().filter(|_| !self.ambiguous).map(|candidate| &candidate.deviation)
    }
}

impl Side {
    /// The page of the reading that fulfilled the request, as the request says.
    fn page(self, request: &Value) -> Option<String> {
        let fulfillment = request.get("fulfillment")?;
        text_of(fulfillment.get(if self == Self::Vehicle { "evMeasurementPaginationId" } else { "stationMeasurementPaginationId" }))
    }

    fn assign(self, requests: &[&Value], session: &Session<'_>) -> Vec<Assignment> {
        let series = session.json.items(if self == Self::Vehicle { "evMeasurements" } else { "measurements" });
        let mut reserved: HashMap<String, HashSet<usize>> = HashMap::new();
        for (index, request) in requests.iter().enumerate() {
            if let Some(page) = self.page(request) {
                reserved.entry(page).or_default().insert(index);
            }
        }
        let mut claims: HashMap<(usize, usize), usize> = HashMap::new();
        let mut assignments: Vec<Assignment> = requests.iter().enumerate().map(|(index, request)| {
            let (id, wanted, tolerance) = (request.get("@id"), self.page(request), tolerance(request));
            let linked = series.clone().flat_map(|group| group.items("values")).any(|reading| reading.get("scheduledRequestId") == id);
            let mut assignment = Assignment::default();
            for (group_index, group) in series.clone().enumerate() {
                for (reading_index, reading) in group.items("values").enumerate() {
                    let page = text_of(reading.get("paginationId"));
                    let request_id = reading.get("scheduledRequestId");
                    let of_other = (linked || request_id.is_some()) && request_id != id;
                    let other_page = wanted.is_some() && page != wanted;
                    let reserved = page.and_then(|page| reserved.get(&page)).is_some_and(|owners| !owners.contains(&index));
                    let other_trigger = request.get("triggerCode").zip(reading.get("trigger")).is_some_and(|(a, b)| a != b);
                    if of_other || other_page || reserved || other_trigger {
                        continue;
                    }
                    let timing = self.timing(request, reading, group.get("clockId"), session);
                    let Some((Timing { deviation, bound }, tolerance)) = timing.zip(tolerance.as_ref()) else {
                        assignment.unresolved = true;
                        continue;
                    };
                    let within = deviation.plus(&bound) <= *tolerance;
                    assignment.unresolved |= !within && deviation.minus(&bound) <= *tolerance;
                    if within || linked || wanted.is_some() {
                        let reading = (group_index, reading_index);
                        *claims.entry(reading).or_default() += 1;
                        assignment.ambiguous |= assignment.candidate.is_some();
                        assignment.candidate.get_or_insert(Candidate { reading, deviation, within });
                    }
                }
            }
            assignment
        }).collect();
        for assignment in &mut assignments {
            // Two requests cannot be fulfilled by the same reading.
            assignment.ambiguous |= assignment.candidate.as_ref().is_some_and(|candidate| claims.get(&candidate.reading) != Some(&1));
        }
        assignments
    }

    /// How far a reading is from the target time, on the clock the request
    /// names. `None` when the clocks cannot be compared.
    fn timing(self, request: &Value, reading: &Value, clock_id: Option<&Value>, session: &Session<'_>) -> Option<Timing> {
        let of_vehicle = self == Self::Vehicle;
        let (target, sample) = (instant(request, "targetTimestamp")?, instant(reading, "timestamp")?);
        let reference = request.str_at("clockReference").filter(|name| matches!(*name, "utc" | "ev" | "evse" | "meter"))?;
        let rest = |object: &Value, key: &str| {
            let digits = digits_below_milliseconds(object.str_at(key).unwrap_or_default());
            Decimal::parse(&format!("0.{digits}0")).unwrap_or_else(|_| Decimal::zero())
        };
        let difference = Decimal::from(sample - target).plus(&rest(reading, "timestamp")).minus(&rest(request, "targetTimestamp"));

        let series_id = request.get("clockComparisonSeriesId");
        let peer_role = if reference == "evse" { "stationController" } else { "energyMeter" };
        let mut clocks = session.clocks.iter().filter(|clock| {
            series_id.is_none_or(|id| clock.id() == Some(id))
                && (matches!(reference, "ev" | "utc") || clock.peer_role() == Some(peer_role))
                && clock_id.is_none_or(|id| (if of_vehicle { clock.vehicle_clock_id() } else { clock.peer_clock_id() }) == Some(id))
        });
        let clock = clocks.next();
        if series_id.is_some() && (clock.is_none() || unique(session.clocks.iter().filter(|clock| clock.id() == series_id)).is_none()) {
            return None;
        }
        if clocks.next().is_some() || clock.is_some_and(|clock| clock.is_invalid()) {
            return None;
        }

        let utc_clock = reference == "utc" && clock_id.and_then(Value::as_str) == Some("utc");
        let same_clock = utc_clock || match reference {
            "ev" => of_vehicle,
            "meter" => !of_vehicle,
            "evse" => !of_vehicle && clock.is_some_and(|clock| clock_id == clock.peer_clock_id()),
            _ => false,
        };
        if same_clock && (clock_id.is_none() || utc_clock || clock.is_some()) {
            return Some(Timing { deviation: difference.abs(), bound: Decimal::zero() });
        }
        let clock = clock.filter(|_| clock_id.is_some())?;
        let utc_bound = if reference == "utc" {
            clock.utc_uncertainty().filter(|bound| !bound.is_negative())?
        } else {
            Decimal::zero()
        };
        if reference == "utc" && of_vehicle {
            clock.offset_at(sample)?;
            clock.offset_at(target)?;
            return Some(Timing { deviation: difference.abs(), bound: utc_bound });
        }
        // The offset is known for times of the vehicle.
        let (of_vehicle_time, of_station_time) = if of_vehicle { (sample, target) } else { (target, sample) };
        let estimate = clock.offset_between(of_vehicle_time, of_station_time)?;
        let deviation = if of_vehicle { difference.plus(&estimate.offset) } else { difference.minus(&estimate.offset) };
        Some(Timing { deviation: deviation.abs(), bound: estimate.uncertainty.plus(&utc_bound) })
    }
}

struct Timing {
    deviation: Decimal,
    /// The largest error of the deviation.
    bound: Decimal,
}
