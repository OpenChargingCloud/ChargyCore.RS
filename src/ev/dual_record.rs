/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Compares the record of the operator with the one the vehicle exported.
//!
//! The operator could leave out that the vehicle rejected a reading. So both
//! records are verified on their own, compared, and their evidence is combined.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::confirmations::match_station_reading;
use super::signatures::{Authorization, COUNTERSIGNATURES};
use super::{check_structure, stated, verify_session, Findings, Options, Status};
use crate::document_signatures::{
    canonical_object_hash, verify_document, verify_document_with_keys, DocumentPublicKey, DocumentSignaturesResult,
    DocumentSignaturesStatus,
};
use crate::error::Result;
use crate::json::{json, JsonExt, ObjectBuilder, Value};
use crate::model::{push, Record, SessionOrigin};
use crate::time::parse_date;

const CONFIRMATIONS: &str = "evConfirmations";

/// Both records in one, and what differs between them.
#[derive(Debug, Clone)]
pub struct DualRecord {
    /// The record of the operator with everything only the vehicle has.
    pub record: Record,
    /// `status`, `originals`, `sessionComparisons` and `findings`.
    pub comparison: Value,
}

/// A record verified on its own.
struct Original<'a> {
    record: &'a Record,
    document: Arc<Value>,
    signatures: DocumentSignaturesResult,
    sessions: Vec<Option<Value>>,
}

fn options(keys: &[DocumentPublicKey]) -> Options<'_> {
    Options { public_keys: keys, energy_balance: None, certificates: None }
}

fn status_of(result: Option<&Value>) -> Status {
    result.and_then(|result| result.str_at("status")?.parse().ok()).unwrap_or(Status::Unsigned)
}

impl<'a> Original<'a> {
    fn verify(record: &'a Record, keys: &[DocumentPublicKey]) -> Result<Self> {
        let sessions = record.verification_copy()?.sessions().map(|session| {
            check_structure(session.json)?;
            let document = session.origin.document.as_deref().unwrap_or(&record.json);
            Ok(verify_session(session.json, document, &mut session.origin.clone(), &options(keys)))
        }).collect::<Result<_>>()?;
        let signatures = if keys.is_empty() { verify_document(&record.json) } else { verify_document_with_keys(&record.json, keys) };
        Ok(Self { record, document: Arc::new(record.json.clone()), signatures, sessions })
    }

    /// What the signatures of the document as a whole are worth.
    fn document_status(&self, has_trusted_keys: bool) -> Status {
        let skips_sessions = self.signatures.signatures.iter()
            .any(|signature| signature.excluded_properties.iter().flatten().any(|name| name == "chargingSessions"));
        match self.signatures.status {
            DocumentSignaturesStatus::Unsigned => Status::Unsigned,
            DocumentSignaturesStatus::AllValid if has_trusted_keys && !skips_sessions => Status::Valid,
            DocumentSignaturesStatus::AllValid => Status::Warning,
            _ => Status::Invalid,
        }
    }

    fn to_json(&self) -> Value {
        let sessions: Value = self.record.sessions().zip(&self.sessions).map(|(session, result)| {
            ObjectBuilder::new().set("sessionId", session.id()).opt("verification", result.clone()).build()
        }).collect();
        json!({ "document": self.signatures.to_json(), "sessions": sessions })
    }

    /// The record that declares the keys of a receipt.
    fn source_of(&self, origin: &SessionOrigin, pointer: &str) -> Arc<Value> {
        let mut parts = std::iter::successors(Some(pointer), |part| part.rsplit_once('/').map(|(whole, _)| whole));
        parts.find_map(|part| origin.receipt_documents.get(part)).or(origin.document.as_ref()).unwrap_or(&self.document).clone()
    }
}

/// The sessions of the operator that can be the session of the vehicle.
fn candidates(vehicle: &Value, stations: &[&Value]) -> Vec<usize> {
    let find = |is_same: &dyn Fn(&Value) -> bool| -> Vec<usize> {
        stations.iter().enumerate().filter(|(_, station)| is_same(station)).map(|(index, _)| index).collect()
    };
    let same_id = find(&|station| vehicle.str_at("@id").is_some_and(|id| !id.is_empty() && station.str_at("@id") == Some(id)));
    if !same_id.is_empty() {
        return same_id;
    }
    let interval = |session: &Value| {
        let time = |key: &str| session.str_at(key).and_then(parse_date);
        time("begin").zip(time("end")).filter(|(begin, end)| begin <= end)
    };
    let (Some(evse), Some((begin, end))) = (vehicle.get("EVSEId"), interval(vehicle)) else { return Vec::new() };
    find(&|station| station.get("EVSEId") == Some(evse) && interval(station).is_some_and(|(from, to)| from <= end && begin <= to))
}

/// Compares the record of the operator with the one of the vehicle. Without
/// `keys` the ones in the records are used, but then nothing is proven.
pub fn reconcile(station: &Record, vehicle: &Record, keys: &[DocumentPublicKey]) -> Result<DualRecord> {
    let of_station = Original::verify(station, keys)?;
    let of_vehicle = Original::verify(vehicle, keys)?;
    let mut merged = station.verification_copy()?;
    merge_declarations(&mut merged.json, &vehicle.json);
    for origin in &mut merged.origins {
        origin.document.get_or_insert_with(|| of_station.document.clone());
    }

    let has_keys = !keys.is_empty();
    let documents = of_station.document_status(has_keys).max(of_vehicle.document_status(has_keys));
    let stations: Vec<&Value> = station.sessions().map(|session| session.json).collect();
    let candidates: Vec<Vec<usize>> = vehicle.sessions().map(|session| candidates(session.json, &stations)).collect();
    let claims = |index: usize| candidates.iter().filter(|list| list.contains(&index)).count();
    let mut comparisons = Vec::new();
    for ((session, result), matches) in vehicle.sessions().zip(&of_vehicle.sessions).zip(&candidates) {
        let status = documents.max(status_of(result.as_ref()));
        let mut comparison = Comparison::default();
        let found = match matches[..] {
            [found] if claims(found) == 1 => found,
            _ => {
                let code = if matches.is_empty() { "DUAL_CTR_SESSION_MISSING_IN_STATION_CTR" } else { "DUAL_CTR_SESSION_AMBIGUOUS" };
                comparison.findings.warning(code, format!("Vehicle session '{}' has no unique station counterpart.", session.id()));
                comparisons.push(comparison.to_json(session.id(), status, false));
                continue;
            }
        };
        let station_session = stations[found];
        let contradicts = |key: &&str| session.json.get(*key).zip(station_session.get(*key)).is_some_and(|(a, b)| a != b);
        if ["EVSEId", "chargingStationId", "electricVehicleId"].iter().any(contradicts) {
            comparison.findings.error("DUAL_CTR_SESSION_IDENTITY_CONFLICT", "Station, EVSE or vehicle identities disagree.");
            comparisons.push(comparison.to_json(session.id(), status, false));
            continue;
        }
        comparison.compare(station_session, session.json, result.as_ref());
        let target = &mut merged.json["chargingSessions"][found];
        let origin = &mut merged.origins[found];
        Merge { source: &of_vehicle, from: session.json, from_origin: session.origin, target, origin }.all(&mut comparison);
        let document = origin.document.clone().unwrap_or_default();
        let mut status = status.max(status_of(of_station.sessions[found].as_ref()));
        if let Some(result) = verify_session(target, &document, origin, &options(keys)) {
            status = status.max(status_of(Some(&result)));
            target["evVerificationResult"] = result;
        }
        comparisons.push(comparison.to_json(target.str_at("@id").unwrap_or_default(), status, true));
    }

    let mut findings = Findings::default();
    for (_, session) in stations.iter().enumerate().filter(|(index, _)| claims(*index) == 0) {
        findings.warning("DUAL_CTR_SESSION_MISSING_IN_VEHICLE_CTR",
                         format!("Station session '{}' has no unique vehicle counterpart.", stated(session, "@id")));
    }
    let nothing_compared = if stations.is_empty() && candidates.is_empty() { Status::Warning } else { Status::Valid };
    let status = of_station.sessions.iter().chain(&of_vehicle.sessions).map(Option::as_ref).chain(comparisons.iter().map(Some))
        .map(status_of).fold(documents.max(nothing_compared), Status::max);
    let comparison = json!({
        "status": findings.worsen(status).as_str(),
        "originals": { "station": of_station.to_json(), "vehicle": of_vehicle.to_json() },
        "sessionComparisons": comparisons,
        "findings": findings.to_json(),
    });
    Ok(DualRecord { record: merged, comparison })
}

/// Adds the vehicles and the keys only the vehicle knows. This is only for the
/// reader: each receipt is verified with the keys of its own record.
fn merge_declarations(merged: &mut Value, vehicle: &Value) {
    let same_generation = merged.get("keyIdGeneration") == vehicle.get("keyIdGeneration");
    if let Some(members) = merged.as_object_mut() {
        // The merged record has other bytes than the signed ones.
        members.shift_remove("signatures");
        if !same_generation {
            members.shift_remove("keyIdGeneration");
        }
        for list in ["electricVehicles", "publicKeys"].into_iter().filter(|list| vehicle.get(list).is_some()) {
            members.entry(list).or_insert_with(|| json!([]));
        }
        members.entry("chargingSessions").or_insert_with(|| json!([]));
    }
    for list in ["electricVehicles", "publicKeys"] {
        for entry in vehicle.items(list) {
            let id = entry.get("@id");
            let is_nameless_key = list == "publicKeys" && id.is_none();
            if is_nameless_key || !merged.items(list).any(|known| known.get("@id") == id) {
                push(merged, list, entry.clone());
            }
        }
    }
}

#[derive(Default)]
struct Comparison {
    omitted: Vec<Value>,
    omitted_rejections: Vec<Value>,
    conflicting_meters: Vec<Value>,
    conflicts: Vec<Value>,
    findings: Findings,
}

impl Comparison {
    /// Looks for confirmations the operator left out or contradicts.
    fn compare(&mut self, station: &Value, vehicle: &Value, vehicle_result: Option<&Value>) {
        for (index, confirmation) in vehicle.items(CONFIRMATIONS).enumerate() {
            let id = confirmation.get("@id");
            let name = stated(confirmation, "@id");
            if !station.items(CONFIRMATIONS).any(|known| known.get("@id") == id) {
                self.omitted.extend(id.cloned());
                if confirmation.str_at("decision") == Some("rejected") {
                    self.omitted_rejections.extend(id.cloned());
                    let signatures = vehicle_result.map(|result| &result["evConfirmationResults"][index]["signatureVerification"]);
                    let is_proven = signatures.is_some_and(|signatures| {
                        signatures.str_at("status") == Some(DocumentSignaturesStatus::AllValid.as_str())
                            && signatures.items("assessments")
                                .any(|a| a.str_at("authorization") == Some(Authorization::Authorized.as_str()))
                    });
                    let (code, severity) = if is_proven {
                        ("DUAL_CTR_OMITTED_REJECTION", "error")
                    } else {
                        ("DUAL_CTR_OMITTED_REJECTION_UNPROVEN", "warning")
                    };
                    self.findings.add(severity, code, format!(
                        "Vehicle CTR contains a 'rejected' confirmation ('{name}', errorCode='{}') that is absent from the station CTR.",
                        confirmation.str_at("errorCode").unwrap_or_default()));
                } else {
                    self.findings.warning("DUAL_CTR_OMITTED_CONFIRMATION", format!(
                        "Vehicle confirmation '{name}' ({}) is absent from the station CTR.", stated(confirmation, "decision")));
                }
            }
            let reference = &confirmation["stationReadingRef"];
            if station.items("measurements").len() > 0
                && match_station_reading(station, reference, &mut Findings::default()) == Some(false)
            {
                self.conflicting_meters.extend(reference.get("energyMeterId").cloned());
                self.findings.error("DUAL_CTR_STATION_READING_CONFLICT", format!("Station evidence contradicts confirmation '{name}'."));
            }
        }
    }

    fn to_json(&self, id: &str, status: Status, matched: bool) -> Value {
        ObjectBuilder::new()
            .set("sessionId", id)
            .set("matchedInBoth", matched)
            .set("status", self.findings.worsen(status))
            .opt("confirmationConflicts", matched.then(|| self.conflicts.clone()))
            .set("omittedConfirmationIds", self.omitted.clone())
            .set("omittedRejectionIds", self.omitted_rejections.clone())
            .set("conflictingStationReadings", self.conflicting_meters.clone())
            .set("findings", self.findings.to_json())
            .build()
    }
}

/// Copies the evidence of the vehicle into a session of the operator.
struct Merge<'m, 'a> {
    source: &'m Original<'a>,
    from: &'m Value,
    from_origin: &'m SessionOrigin,
    target: &'m mut Value,
    origin: &'m mut SessionOrigin,
}

impl Merge<'_, '_> {
    fn all(&mut self, comparison: &mut Comparison) {
        self.member("electricVehicleId");
        self.list("clockComparisons", |a, b| a.get("@id") == b.get("@id"));
        self.list("evMeasurements", |a, b| a.get("energyMeterId") == b.get("energyMeterId") && a.get("name") == b.get("name"));
        self.confirmations(comparison);
        self.list("scheduledReadingRequests", |a, b| a.get("@id") == b.get("@id"));
        self.list("legallyRelevantLogMessages", |a, b| b.str_at("@id").is_some() && a.get("@id") == b.get("@id"));
        self.member("evReconciliation");
    }

    fn member(&mut self, name: &str) {
        if let (None, Some(value)) = (self.target.get(name), self.from.get(name)) {
            self.target[name] = value.clone();
        }
    }

    /// Adds what the operator does not have.
    fn list(&mut self, list: &str, is_same: fn(&Value, &Value) -> bool) {
        let from = self.from;
        for (index, item) in from.items(list).enumerate() {
            if !self.target.items(list).any(|known| is_same(known, item)) {
                self.add(list, index);
            }
        }
    }

    fn add(&mut self, list: &str, index: usize) {
        let to = format!("/{list}/{}", self.target.items(list).len());
        self.keep_source(&format!("/{list}/{index}"), to);
        push(self.target, list, self.from[list][index].clone());
    }

    /// The copy at `to` belongs to the same record as the original at `from`.
    fn keep_source(&mut self, from: &str, to: String) {
        let parts: HashMap<String, Arc<Value>> = self.from_origin.receipt_documents.iter().filter_map(|(pointer, document)| {
            let part = pointer.strip_prefix(from).filter(|part| part.starts_with('/'))?;
            Some((format!("{to}{part}"), document.clone()))
        }).collect();
        self.origin.receipt_documents.extend(parts);
        self.origin.receipt_documents.insert(to, self.source.source_of(self.from_origin, from));
    }

    fn confirmations(&mut self, comparison: &mut Comparison) {
        let all: Vec<&Value> = self.from.items(CONFIRMATIONS).collect();
        if let (false, Some(target)) = (all.is_empty(), self.target.as_object_mut()) {
            target.entry(CONFIRMATIONS).or_insert_with(|| json!([]));
        }
        for (index, confirmation) in all.iter().copied().enumerate() {
            let same_id = |other: &&Value| other.get("@id") == confirmation.get("@id");
            if all[..index].iter().any(same_id) {
                continue;
            }
            let of_vehicle: Vec<&Value> = all.iter().copied().filter(same_id).collect();
            let of_station: Vec<&Value> = self.target.items(CONFIRMATIONS).filter(same_id).collect();
            let hash = |confirmation: &Value| canonical_object_hash(confirmation, &[COUNTERSIGNATURES, "verificationResult"]);
            if of_vehicle.len() > 1 || of_station.len() > 1 || of_station.first().is_some_and(|known| hash(known) != hash(confirmation)) {
                comparison.conflicts.push(ObjectBuilder::new()
                    .opt("confirmationId", confirmation.get("@id").cloned())
                    .set("station", json!(of_station))
                    .set("vehicle", json!(of_vehicle))
                    .build());
                comparison.findings.error("DUAL_CTR_CONFIRMATION_CONFLICT",
                                          format!("Conflicting or duplicated confirmation '{}'.", stated(confirmation, "@id")));
            } else if let Some(position) = self.target.items(CONFIRMATIONS).position(|other| same_id(&other)) {
                self.countersignatures(confirmation, index, position);
            } else {
                self.add(CONFIRMATIONS, index);
            }
        }
    }

    fn countersignatures(&mut self, confirmation: &Value, from: usize, to: usize) {
        let hash = |signature: &Value| canonical_object_hash(signature, &[]);
        let mut known: HashSet<String> = self.target[CONFIRMATIONS][to].items(COUNTERSIGNATURES).map(hash).collect();
        for (index, signature) in confirmation.items(COUNTERSIGNATURES).enumerate() {
            if known.insert(hash(signature)) {
                let position = self.target[CONFIRMATIONS][to].items(COUNTERSIGNATURES).len();
                self.keep_source(&format!("/{CONFIRMATIONS}/{from}/{COUNTERSIGNATURES}/{index}"),
                                 format!("/{CONFIRMATIONS}/{to}/{COUNTERSIGNATURES}/{position}"));
                push(&mut self.target[CONFIRMATIONS][to], COUNTERSIGNATURES, signature.clone());
            }
        }
    }
}
