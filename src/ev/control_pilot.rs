/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What vehicle and station noticed on the control pilot of the cable: when it
//! was plugged in, and when charging began and ended.

use super::quantities::milliseconds_text;
use super::signatures::{signature_context, Party, Policy, ReceiptKind};
use super::{instant, stated, unique, Findings, Session, Status};
use crate::document_signatures::DocumentSignaturesStatus;
use crate::json::{JsonExt, ObjectBuilder, Value};
use crate::time::parse_date;

const MILESTONES: [&str; 6] = ["plugIn", "chargingStart", "chargingPaused", "chargingEnd", "unplug", "fault"];

pub(super) fn events(session: &Value) -> impl Iterator<Item = (usize, &Value)> {
    session.items("legallyRelevantLogMessages").enumerate().filter(|(_, message)| message.str_at("code") == Some("CP_STATE_CHANGED"))
}

struct Event<'a> {
    message: &'a Value,
    issuer: Party,
    milestone: Option<&'a str>,
    clock_id: Option<&'a str>,
    /// The time and the clock of the station for an event of the vehicle.
    aligned: Option<(String, Option<&'a Value>)>,
}

pub(super) fn verify(session: &Session<'_>) -> Value {
    let context = signature_context(ReceiptKind::ControlPilot, session.json, None);
    let mut findings = Findings::default();
    let mut status = Status::Valid;
    let mut checked = Vec::new();
    let mut results = Vec::new();
    for (index, message) in events(session.json) {
        let data = message.get("data").unwrap_or(&Value::Null);
        let issuer = Party::from_role(data.str_at("issuerRole"));
        let policy = Policy::new(ReceiptKind::ControlPilot, issuer, context.clone());
        let check = session.check_single(message, &format!("/legallyRelevantLogMessages/{index}"), &policy);
        session.remember(&format!("/controlPilotResult/events/{}", results.len()), &check);
        if check.signatures.is_invalid() {
            findings.error("CP_EVENT_SIGNATURE_INVALID", format!(
                "CP_STATE_CHANGED event at '{}' failed signature verification ('{}').", stated(message, "timestamp"), check.signatures.status()));
        } else if check.signatures.status() == DocumentSignaturesStatus::Unsigned {
            status = status.max(Status::Unsigned);
        }
        findings.extend(check.signatures.findings());

        let mut aligned = None;
        if issuer == Party::ElectricVehicle {
            let clock = unique(session.clocks.iter().filter(|clock| {
                clock.peer_role() == Some("stationController")
                    && data.get("clockComparisonSeriesId").is_none_or(|id| clock.id() == Some(id))
                    && data.get("clockId").is_none_or(|id| clock.vehicle_clock_id() == Some(id))
            })).filter(|clock| !clock.is_invalid());
            aligned = clock.zip(instant(message, "timestamp"))
                .and_then(|(clock, time)| Some((clock.align(time)?, clock.peer_clock_id())));
            if aligned.is_none() {
                findings.warning("CP_CLOCK_UNRESOLVED", "No unambiguous clock comparison covers the EV event.");
            }
        }
        let event = Event {
            message,
            issuer,
            milestone: data.str_at("milestone").filter(|milestone| MILESTONES.contains(milestone)),
            clock_id: data.str_at("clockId"),
            aligned,
        };
        results.push(check.write(ObjectBuilder::new()
            .opt("eventId", message.str_at("@id"))
            .set("issuerRole", issuer.as_str())
            .opt("timestamp", message.get("timestamp").cloned())
            .opt("alignedTimestamp", event.aligned.as_ref().map(|(time, _)| time.clone()))
            .opt("peerClockId", event.aligned.as_ref().and_then(|(_, clock)| clock.cloned()))
            .opt("previousState", data.str_at("previousState"))
            .opt("currentState", data.str_at("currentState"))
            .opt("milestone", event.milestone)
            .opt("clockId", event.clock_id)).build());
        checked.push(event);
    }

    let comparisons = MILESTONES.iter().filter_map(|milestone| compare(milestone, &checked, &mut findings)).collect::<Value>();
    ObjectBuilder::new()
        .set("status", findings.worsen(status))
        .set("events", results)
        .set("milestoneComparisons", comparisons)
        .set("findings", findings.to_json())
        .build()
}

/// When both sides noticed the same milestone.
fn compare(milestone: &str, events: &[Event<'_>], findings: &mut Findings) -> Option<Value> {
    let of = |issuer| events.iter().find(|event| event.milestone == Some(milestone) && event.issuer == issuer);
    let (station, vehicle) = (of(Party::ChargingStation), of(Party::ElectricVehicle));
    if station.is_none() && vehicle.is_none() {
        return None;
    }
    let aligned = vehicle.and_then(|event| event.aligned.as_ref());
    let mut difference = None;
    if let Some((station, (time, clock))) = station.zip(aligned) {
        if station.clock_id.is_none_or(|id| clock.and_then(Value::as_str) == Some(id)) {
            difference = instant(station.message, "timestamp").zip(parse_date(time)).map(|(station, vehicle)| station - vehicle);
        } else {
            findings.warning("CP_CLOCK_UNRESOLVED", "The station event uses a different peer clock.");
        }
    }
    let timestamp = |event: Option<&Event<'_>>| event.and_then(|event| event.message.get("timestamp")).cloned();
    Some(ObjectBuilder::new()
        .set("milestone", milestone)
        .opt("stationTimestamp", timestamp(station))
        .opt("evTimestamp", timestamp(vehicle))
        .opt("evAlignedTimestamp", aligned.map(|(time, _)| time.clone()))
        .opt("difference", difference.map(|difference| milliseconds_text(&difference.into())))
        .build())
}
