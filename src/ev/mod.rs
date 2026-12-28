/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Measurements, clocks and confirmations of the electric vehicle.
//!
//! The vehicle can measure the energy as well, tell what it thinks of the
//! readings of the station, and compare its clock with the clocks of the
//! station. All of this may be signed.

mod clocks;
mod confirmations;
mod control_pilot;
pub mod dual_record;
pub mod mcbor;
mod measurements;
pub mod quantities;
mod reconciliation;
mod scheduled;
mod signatures;
pub mod uncertainty;

pub use signatures::{signature_context, ReceiptKind};

use std::cell::RefCell;
use std::collections::HashMap;

use crate::document_signatures::{canonical_object_hash, DocumentPublicKey, DocumentSignaturesStatus, DERIVED_MEMBERS};
use crate::error::{bail, Result};
use crate::json::{json, text_of, JsonExt, ObjectBuilder, Value};
use crate::model::{text_enum, ReceiptScope, SessionOrigin};
use crate::time::{parse_date, parse_instant, Offset};

use clocks::Clock;
use signatures::{check_signatures, Policy, SignatureCheck, Sources, COUNTERSIGNATURES, SIGNATURES};

pub(crate) struct Options<'a> {
    /// Keys of vehicles and other signers the application trusts.
    pub public_keys: &'a [DocumentPublicKey],
    pub energy_balance: Option<&'a Value>,
    /// The result about the calibration certificates.
    pub certificates: Option<Value>,
}

text_enum! {
    /// From best to worst.
    Status {
        Valid = "valid",
        Unsigned = "unsigned",
        Warning = "warning",
        Invalid = "invalid",
    }
}

/// What was noticed: `code`, `severity` and `details` for each.
#[derive(Debug, Default, Clone)]
struct Findings(Vec<Value>);

impl Findings {
    fn add(&mut self, severity: &str, code: &str, details: impl Into<String>) {
        self.0.push(json!({ "code": code, "severity": severity, "details": details.into() }));
    }
    fn error(&mut self, code: &str, details: impl Into<String>) {
        self.add("error", code, details);
    }
    fn warning(&mut self, code: &str, details: impl Into<String>) {
        self.add("warning", code, details);
    }
    fn information(&mut self, code: &str, details: impl Into<String>) {
        self.add("informational", code, details);
    }
    fn extend<'a>(&mut self, findings: impl Iterator<Item = &'a Value>) {
        self.0.extend(findings.cloned());
    }
    /// Adds what is not known yet.
    fn merge<'a>(&mut self, findings: impl Iterator<Item = &'a Value>) {
        for finding in findings {
            if !self.0.iter().any(|known| known["code"] == finding["code"] && known["details"] == finding["details"]) {
                self.0.push(finding.clone());
            }
        }
    }
    fn iter(&self) -> std::slice::Iter<'_, Value> {
        self.0.iter()
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    fn contain(&self, severity: &str) -> bool {
        self.0.iter().any(|finding| finding.str_at("severity") == Some(severity))
    }
    /// `status`, or worse because of the findings.
    fn worsen(&self, status: Status) -> Status {
        if self.contain("error") {
            Status::Invalid
        } else if self.contain("warning") {
            status.max(Status::Warning)
        } else {
            status
        }
    }
    fn to_json(&self) -> Value {
        Value::Array(self.0.clone())
    }
}

/// A member in a message. Files are wrong in every way, so it may be missing.
fn stated(object: &Value, key: &str) -> String {
    match object.get(key) {
        None => "undefined".into(),
        value => text_of(value).unwrap_or_else(|| "null".into()),
    }
}

fn instant(object: &Value, key: &str) -> Option<i64> {
    object.str_at(key).and_then(parse_date)
}

/// The digits of a timestamp beyond milliseconds, which [`parse_date`] drops.
fn digits_below_milliseconds(timestamp: &str) -> &str {
    let digits = timestamp.split('.').skip(1)
        .map(|part| &part[..part.find(|c: char| !c.is_ascii_digit()).unwrap_or(part.len())]).find(|digits| !digits.is_empty());
    digits.and_then(|digits| digits.get(3..)).unwrap_or_default().trim_end_matches('0')
}

/// Whether a timestamp says to which time zone it belongs.
fn has_offset(timestamp: &str) -> bool {
    timestamp.contains(':') && parse_instant(timestamp).is_some_and(|instant| instant.offset != Offset::Missing)
}

/// Whether both are the same instant beyond doubt.
fn same_time(left: &str, right: &str) -> bool {
    has_offset(left) && has_offset(right) && parse_date(left) == parse_date(right)
        && digits_below_milliseconds(left) == digits_below_milliseconds(right)
}

/// A session with everything that is the same for all of its receipts.
struct Session<'a> {
    json: &'a Value,
    sources: Sources<'a>,
    trusted: Option<&'a [DocumentPublicKey]>,
    clocks: Vec<Clock<'a>>,
    /// See [`SessionOrigin::receipt_scopes`].
    scopes: RefCell<HashMap<String, ReceiptScope>>,
}

impl<'a> Session<'a> {
    fn new(json: &'a Value, document: &'a Value, origin: &'a SessionOrigin, trusted: &'a [DocumentPublicKey]) -> Self {
        let mut session = Self {
            json,
            sources: Sources::new(document, &origin.receipt_documents),
            trusted: (!trusted.is_empty()).then_some(trusted),
            clocks: Vec::new(),
            scopes: RefCell::default(),
        };
        session.clocks = json.items("clockComparisons").enumerate().map(|(index, series)| Clock::verify(&session, series, index)).collect();
        session
    }

    /// Checks the signatures of a receipt and the countersignatures of the
    /// station, which cover the ones of the vehicle.
    fn check_receipt(&self, receipt: &Value, pointer: &str, policy: &Policy<'_>) -> ReceiptCheck {
        let signatures = check_signatures(&self.sources, self.trusted, receipt, pointer, policy, None);
        let countersignatures = (receipt.items(COUNTERSIGNATURES).len() > 0)
            .then(|| check_signatures(&self.sources, self.trusted, receipt, pointer, policy, Some(&signatures)));
        let check = ReceiptCheck { signatures, countersignatures };
        self.remember(pointer, &check);
        check
    }

    /// `pointer` is the one of the receipt in the results.
    fn remember(&self, pointer: &str, check: &ReceiptCheck) {
        let mut scopes = self.scopes.borrow_mut();
        for (list, check) in [(SIGNATURES, Some(&check.signatures)), (COUNTERSIGNATURES, check.countersignatures.as_ref())] {
            let all = check.into_iter().flat_map(|check| &check.scopes).enumerate();
            scopes.extend(all.map(|(index, scope)| (format!("{pointer}/{list}/{index}"), scope.clone())));
        }
    }

    /// As [`Self::check_receipt`], for receipts the station does not countersign.
    /// The caller has to [`Self::remember`] it.
    fn check_single(&self, receipt: &Value, pointer: &str, policy: &Policy<'_>) -> ReceiptCheck {
        ReceiptCheck { signatures: check_signatures(&self.sources, self.trusted, receipt, pointer, policy, None), countersignatures: None }
    }
}

/// The verified signatures of a receipt.
struct ReceiptCheck {
    signatures: SignatureCheck,
    countersignatures: Option<SignatureCheck>,
}

impl ReceiptCheck {
    /// Adds the findings about the signatures and returns the status of the receipt.
    fn conclude(&self, findings: &mut Findings) -> Status {
        findings.extend(self.signatures.findings());
        findings.extend(self.countersignatures.iter().flat_map(SignatureCheck::findings));
        findings.worsen(if self.signatures.status() == DocumentSignaturesStatus::AllValid { Status::Valid } else { Status::Unsigned })
    }

    fn write(&self, result: ObjectBuilder) -> ObjectBuilder {
        result.set("signatureVerification", self.signatures.to_json())
            .opt("countersignatureVerification", self.countersignatures.as_ref().map(SignatureCheck::to_json))
    }
}

/// How the findings about a chain call its parts.
struct ChainWords {
    prefix: &'static str,
    first: &'static str,
    entry: &'static str,
    hash: &'static str,
}

/// A chain of hashes: every entry states the hash of the one before, so none
/// can be removed.
struct HashChain {
    words: &'static ChainWords,
    previous: Option<String>,
    valid: bool,
}

impl HashChain {
    /// `None` when the series does not claim to be a chain.
    fn new(series: &Value, words: &'static ChainWords) -> Option<Self> {
        (series.bool_at("verifyChain") == Some(true)).then_some(Self { words, previous: None, valid: true })
    }

    fn check(&mut self, entry: &Value, index: usize, findings: &mut Findings) -> bool {
        let ChainWords { prefix, first: noun, entry: name, hash: kind } = self.words;
        let valid = if index == 0 {
            let first = !entry.has("previousValueHash");
            if !first {
                findings.error(&format!("{prefix}_CHAIN_INVALID_GENESIS"), format!("First {noun} must have previousValueHash = null or omitted."));
            }
            first
        } else {
            let hash = entry.str_at("previousValueHash").map(str::to_lowercase);
            let follows = hash.is_some() && hash == self.previous;
            if !follows {
                findings.error(&format!("{prefix}_CHAIN_BROKEN"), format!(
                    "{name} {index} previousValueHash '{}' does not match previous {kind} hash '{}'.",
                    stated(entry, "previousValueHash"), self.previous.as_deref().unwrap_or("null")
                ));
            }
            follows
        };
        self.valid &= valid;
        self.previous = Some(canonical_object_hash(entry, &DERIVED_MEMBERS));
        valid
    }
}

/// The status of a series: the worst of its entries. An empty one proves nothing.
fn series_status(entries: impl IntoIterator<Item = Status>, findings: &Findings) -> Status {
    findings.worsen(entries.into_iter().max().unwrap_or(Status::Unsigned))
}

fn vehicles(document: &Value) -> impl Iterator<Item = &Value> {
    document.items("electricVehicles").chain(document.get("electricVehicle")).filter(|vehicle| vehicle.get("@id").is_some())
}

/// The vehicle with the identifier. Two with the same one are none.
fn find_vehicle<'a>(document: &'a Value, id: &Value) -> Option<&'a Value> {
    unique(vehicles(document).filter(|vehicle| vehicle.get("@id") == Some(id)))
}

fn unique<T>(mut items: impl Iterator<Item = T>) -> Option<T> {
    let first = items.next()?;
    items.next().is_none().then_some(first)
}

/// Fails when the lists about the vehicle are no lists of the expected shape.
pub(crate) fn check_structure(session: &Value) -> Result<()> {
    let list = |owner: &Value, key: &str| match owner.get(key) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Array(items)) if items.iter().all(Value::is_object) => Ok(()),
        Some(_) => bail!("{key} is no list of objects"),
    };
    for key in ["clockComparisons", "evMeasurements", "evConfirmations", "scheduledReadingRequests", "legallyRelevantLogMessages"] {
        list(session, key)?;
    }
    for series in session.items("clockComparisons").chain(session.items("evMeasurements")) {
        list(series, "values")?;
        if !series.has("values") {
            bail!("A series about the vehicle has no values");
        }
    }
    if session.items("evMeasurements").any(|series| series.str_at("direction").is_none()) {
        bail!("A measurement of the vehicle does not state its direction");
    }
    if session.get("evReconciliation").is_some_and(|model| !model.is_null() && model.obj_at("directions").is_none()) {
        bail!("A reconciliation has no directions");
    }
    if session.items("clockComparisons").any(|series| series.obj_at("evClock").is_none()) {
        bail!("A clock comparison does not name the clock of the vehicle");
    }
    if session.items("measurements").len() > 0 && session.items("evConfirmations").any(|c| c.obj_at("stationReadingRef").is_none()) {
        bail!("A confirmation does not refer to a reading");
    }
    Ok(())
}

fn has_certificates(certificates: &Value) -> bool {
    let filled = |key: &str| certificates.obj_at(key).is_some_and(|members| !members.is_empty());
    certificates.str_at("status") != Some("not-evaluated") || certificates.items("declaredMeters").len() > 0
        || filled("stationMeters") || filled("evMeters")
}

/// The result, and what its receipts state. `None` when the session has no data
/// of a vehicle. `document` declares the keys and the vehicles.
pub(crate) fn verify_session(json: &Value, document: &Value, origin: &SessionOrigin,
                             options: &Options<'_>) -> Option<(Value, HashMap<String, ReceiptScope>)> {
    let any = |key: &str| json.items(key).len() > 0;
    let certificates = options.certificates.as_ref();
    let relevant_certificates = certificates.filter(|certificates| has_certificates(certificates));
    let has_pilot_events = control_pilot::events(json).next().is_some();
    if !["clockComparisons", "evMeasurements", "evConfirmations", "scheduledReadingRequests"].into_iter().any(any)
        && !has_pilot_events && json.get("evReconciliation").is_none() && relevant_certificates.is_none()
    {
        return None;
    }

    let session = Session::new(json, document, origin, options.public_keys);
    let mut findings = Findings::default();
    let vehicle_id = json.get("electricVehicleId");
    let vehicle_resolved = vehicle_id.map(|id| find_vehicle(session.sources.session().document, id).is_some());
    if vehicle_resolved == Some(false) {
        findings.warning("EV_VEHICLE_NOT_RESOLVED",
                         format!("electricVehicleId '{}' could not be resolved in electricVehicles[].", stated(json, "electricVehicleId")));
    }

    let measurements: Vec<_> = json.items("evMeasurements").enumerate()
        .map(|(index, series)| measurements::verify(&session, series, index)).collect();
    let confirmations = any("evConfirmations").then(|| confirmations::verify(&session));
    let scheduled = any("scheduledReadingRequests").then(|| scheduled::verify(&session));
    let control_pilot = has_pilot_events.then(|| control_pilot::verify(&session));
    let reconciliation = reconciliation::verify(&session, &measurements, options.energy_balance, certificates);
    findings.merge(relevant_certificates.into_iter().flat_map(|certificates| certificates.items("findings")));

    let parts = [&confirmations, &scheduled].into_iter().flatten().filter_map(Value::as_array).flatten().chain(&control_pilot).chain(&reconciliation);
    let status = session.clocks.iter().map(|clock| clock.status).chain(measurements.iter().map(|series| series.status))
        .chain(parts.filter_map(|part| part.str_at("status")?.parse().ok()))
        .max().unwrap_or(Status::Valid);
    let result = ObjectBuilder::new()
        .set("status", findings.worsen(status))
        .opt("electricVehicleId", vehicle_id.cloned())
        .opt("vehicleResolved", vehicle_resolved)
        .set("clockComparisonResults", session.clocks.iter().map(|clock| clock.result.clone()).collect::<Value>())
        .opt("stationToMeterOffset", clocks::station_to_meter_offset(&session))
        .set("evMeasurementResults", measurements.iter().map(measurements::Series::to_json).collect::<Value>())
        .opt("evConfirmationResults", confirmations)
        .opt("scheduledReadingResults", scheduled)
        .opt("controlPilotResult", control_pilot)
        .opt("reconciliationResult", reconciliation)
        .opt("dccVerification", relevant_certificates.cloned())
        .set("findings", findings.to_json())
        .build();
    Some((result, session.scopes.into_inner()))
}

/// The result about a session in short, for a list of sessions. `certificates`
/// is the same for the calibration certificates.
pub fn session_summary(result: &Value, certificates: Option<Value>) -> Value {
    let with_values = |list: &str| result.items(list)
        .flat_map(|series| std::iter::once(series).chain(series.items("valueResults"))).collect::<Vec<_>>();
    let mut reports = vec![result];
    reports.extend(with_values("clockComparisonResults"));
    reports.extend(with_values("evMeasurementResults"));
    reports.extend(result.items("evConfirmationResults").chain(result.items("scheduledReadingResults")));
    reports.extend(["/controlPilotResult", "/reconciliationResult", "/reconciliationResult/charge", "/reconciliationResult/discharge"]
        .iter().filter_map(|part| result.pointer(part)));
    let codes = reports.into_iter().flat_map(|report| report.items("findings")).filter_map(|finding| finding.get("code"))
        .chain(certificates.iter().flat_map(|certificates| certificates.items("findingCodes")));
    let mut finding_codes: Vec<Value> = Vec::new();
    for code in codes {
        if !finding_codes.contains(code) {
            finding_codes.push(code.clone());
        }
    }
    let count = |list: &str| result.items(list).len();
    let decided = |decision: &str| result.items("evConfirmationResults").filter(|c| c.str_at("decision") == Some(decision)).count();
    ObjectBuilder::new()
        .opt("status", result.get("status").cloned())
        .opt("electricVehicleId", result.get("electricVehicleId").cloned())
        .set("clockSeriesCount", count("clockComparisonResults"))
        .opt("stationToMeterOffset", result.get("stationToMeterOffset").cloned())
        .set("evSeriesCount", count("evMeasurementResults"))
        .set("confirmationsCount", count("evConfirmationResults"))
        .set("acceptedConfirmations", decided("accepted"))
        .set("rejectedConfirmations", decided("rejected"))
        .set("acknowledgedConfirmations", decided("acknowledged"))
        .set("scheduledReadingsCount", count("scheduledReadingResults"))
        .set("controlPilotEventsCount", result.get("controlPilotResult").map_or(0, |pilot| pilot.items("events").len()))
        .opt("dcc", certificates)
        .set("findingCodes", finding_codes)
        .build()
}
