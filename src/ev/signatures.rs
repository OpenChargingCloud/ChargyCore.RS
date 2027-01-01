/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Who may sign what about the vehicle.
//!
//! A valid signature only says that some key signed. Here a receipt has to
//! name its session, and its key has to be one the application trusts for this
//! vehicle or station and for this kind of receipt.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::{Findings, Session};
use crate::document_signatures::{
    canonical_object_hash, collect_public_keys, key_fingerprint, key_id_generation, matches_key, verify_signature, DocumentPublicKey,
    DocumentSignatureStatus, DocumentSignaturesResult, DocumentSignaturesStatus,
};
use crate::json::{canonical, json, JsonExt, ObjectBuilder, Value};
use crate::model::{text_enum, ReceiptScope};

/// The keys and vehicles a document declares.
pub(super) struct Source<'a> {
    pub document: &'a Value,
    keys: Vec<DocumentPublicKey>,
    generation: Vec<String>,
}

/// Where the receipts of a session come from. After a merge of two records,
/// each receipt still counts with the keys of its own record.
pub(super) struct Sources<'a> {
    sources: Vec<Source<'a>>,
    receipts: HashMap<&'a str, usize>,
}

impl<'a> Sources<'a> {
    pub fn new(document: &'a Value, receipts: &'a HashMap<String, Arc<Value>>) -> Self {
        let source = |document| Source { document, keys: collect_public_keys(document), generation: key_id_generation(document) };
        let mut sources = vec![source(document)];
        let receipts = receipts.iter().map(|(pointer, document)| {
            let index = sources.iter().position(|known| std::ptr::eq(known.document, &**document)).unwrap_or_else(|| {
                sources.push(source(document));
                sources.len() - 1
            });
            (pointer.as_str(), index)
        }).collect();
        Self { sources, receipts }
    }

    /// The source of the session itself.
    pub fn session(&self) -> &Source<'a> {
        &self.sources[0]
    }

    /// The source of a receipt, by JSON pointer relative to the session. The
    /// parts of a receipt have the source of the whole.
    pub fn of(&self, pointer: &str) -> &Source<'a> {
        let mut part = pointer;
        loop {
            if let Some(index) = self.receipts.get(part) {
                return &self.sources[*index];
            }
            match part.rsplit_once('/') {
                Some((whole, _)) => part = whole,
                None => return self.session(),
            }
        }
    }
}

text_enum! {
    /// The kinds of signed data about a vehicle.
    ReceiptKind {
        Measurement = "measurement",
        ClockComparison = "clockComparison",
        Confirmation = "confirmation",
        ScheduledReading = "scheduledReading",
        ControlPilot = "controlPilot",
    }
}

impl ReceiptKind {
    /// The purpose the key must be made for.
    fn key_usage(self) -> &'static str {
        match self {
            Self::Measurement => "signEVMeasurements",
            Self::ClockComparison => "signClockComparisons",
            Self::Confirmation => "signEVConfirmations",
            Self::ScheduledReading => "scheduleReadings",
            Self::ControlPilot => "signCPEvents",
        }
    }

    /// Without these a signature says nothing.
    fn required_members(self) -> &'static [&'static str] {
        match self {
            Self::Measurement => &["timestamp", "value"],
            Self::ClockComparison => &["timestamp", "offset", "phase"],
            Self::Confirmation => &["@id", "timestamp", "decision", "stationReadingRef"],
            Self::ScheduledReading =>
                &["@id", "issuedAt", "issuerRole", "targetRole", "reason", "targetTimestamp", "clockReference", "maxTimeDeviation"],
            Self::ControlPilot => &["timestamp", "code", "data"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Party {
    ElectricVehicle,
    ChargingStation,
    Unknown,
}

impl Party {
    pub fn from_role(role: Option<&str>) -> Self {
        match role {
            Some("electricVehicle") => Self::ElectricVehicle,
            Some("chargingStation") => Self::ChargingStation,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElectricVehicle => "electricVehicle",
            Self::ChargingStation => "chargingStation",
            Self::Unknown => "unknown",
        }
    }

    /// Where the document declares the party. More than one place is ambiguous.
    fn locations(self, document: &Value, id: Option<&str>) -> Vec<String> {
        let (single, list) = match self {
            Self::ElectricVehicle => ("electricVehicle", "electricVehicles"),
            Self::ChargingStation => ("chargingStation", "chargingStations"),
            Self::Unknown => return Vec::new(),
        };
        let Some(id) = id else { return Vec::new() };
        let is_party = |entity: &Value| entity.str_at("@id") == Some(id);
        document.get(single).filter(|entity| is_party(entity)).map(|_| single.to_string()).into_iter()
            .chain(document.items(list).enumerate().filter(|(_, entity)| is_party(entity)).map(|(index, _)| format!("{list}[{index}]")))
            .collect()
    }

    fn accepts_role(self, role: Option<&str>) -> bool {
        match self {
            Self::ElectricVehicle => matches!(role, Some(
                "iso15118-20-vehicle" | "iso15118-2-contract" | "iso15118-20-contract" | "oem-measurement" | "ephemeral-delegated"
            )),
            Self::ChargingStation => role == Some("station"),
            Self::Unknown => false,
        }
    }
}

/// What a receipt has to state as `signatureContext`, so that it cannot be
/// used for another session or another series.
pub fn signature_context(kind: ReceiptKind, session: &Value, series: Option<&Value>) -> Value {
    ObjectBuilder::new()
        .set("version", 1)
        .set("receipt", kind)
        .opt("sessionId", session.get("@id").cloned())
        .opt("electricVehicleId", session.get("electricVehicleId").cloned())
        .opt("chargingStationId", session.get("chargingStationId").cloned())
        .opt("seriesHash", series.map(|series| canonical_object_hash(series, &["values", "verificationResult", "evVerificationResult"])))
        .build()
}

/// What the signatures of a receipt are compared with.
pub(super) struct Policy<'a> {
    pub kind: ReceiptKind,
    pub issuer: Party,
    /// See [`signature_context`].
    pub context: Value,
    /// Whether the vehicle and the meter of the receipt are those of the session.
    pub references_valid: bool,
    pub meter_id: Option<&'a str>,
    /// The keys the vehicle declares for the meter.
    pub meter_key_ids: Option<&'a Value>,
}

impl Policy<'_> {
    pub fn new(kind: ReceiptKind, issuer: Party, context: Value) -> Self {
        Self { kind, issuer, context, references_valid: true, meter_id: None, meter_key_ids: None }
    }
}

text_enum! {
    Authorization {
        /// A trusted key of the expected issuer signed exactly this receipt.
        Authorized = "authorized",
        /// The signature is valid, but nobody vouches for the key.
        Unproven = "unproven",
        Rejected = "rejected",
    }
}

struct Assessment {
    covered: Vec<String>,
    context_bound: bool,
    issuer_bound: bool,
    authorization: Authorization,
    findings: Findings,
}

/// The signatures of a receipt: whether they are valid, and whether their
/// keys may sign it.
pub(super) struct SignatureCheck {
    pub result: DocumentSignaturesResult,
    assessments: Vec<Assessment>,
}

impl SignatureCheck {
    pub fn status(&self) -> DocumentSignaturesStatus {
        self.result.status
    }

    /// At least one signature exists and is wrong.
    pub fn is_invalid(&self) -> bool {
        matches!(self.status(), DocumentSignaturesStatus::NoneValid | DocumentSignaturesStatus::SomeValid)
    }

    pub fn any(&self, authorization: Authorization) -> bool {
        self.assessments.iter().any(|assessment| assessment.authorization == authorization)
    }

    pub fn findings(&self) -> impl Iterator<Item = &Value> {
        self.assessments.iter().flat_map(|assessment| assessment.findings.iter())
    }

    pub fn to_json(&self) -> Value {
        let mut json = self.result.to_json();
        json["assessments"] = self.assessments.iter().enumerate().map(|(index, assessment)| json!({
            "index": index,
            "coveredProperties": assessment.covered,
            "contextBound": assessment.context_bound,
            "issuerBound": assessment.issuer_bound,
            "authorization": assessment.authorization.as_str(),
            "findings": assessment.findings.to_json(),
        })).collect();
        json
    }
}

pub(super) const SIGNATURES: &str = "signatures";
pub(super) const COUNTERSIGNATURES: &str = "stationCountersignatures";

/// The signatures of `receipt`, or the countersignatures of the station when
/// `primary` has the result about the signatures of the vehicle.
pub(super) fn check_signatures(session: &Session<'_>, receipt: &Value, pointer: &str, policy: &Policy<'_>,
                               primary: Option<&SignatureCheck>) -> SignatureCheck {
    let trusted = session.trusted;
    let property = if primary.is_some() { COUNTERSIGNATURES } else { SIGNATURES };
    let entries = receipt.arr_at(property).map_or(&[][..], Vec::as_slice);
    let mut check = SignatureCheck {
        result: DocumentSignaturesResult { status: DocumentSignaturesStatus::Unsigned, signatures: Vec::new() },
        assessments: Vec::new(),
    };
    for (index, entry) in entries.iter().enumerate() {
        let pointer = format!("{pointer}/{property}/{index}");
        let source = session.sources.of(&pointer);
        let id = entry.get("keyId");
        let listed: Vec<&DocumentPublicKey> = source.keys.iter().filter(|key| matches_key(key, id, &source.generation)).collect();
        let pinned: Vec<(usize, &DocumentPublicKey)> = trusted.unwrap_or_default().iter().enumerate().filter(|(_, key)| match &key.id {
            None => matches_key(key, id, &source.generation),
            Some(known) => id.and_then(Value::as_str) == Some(known),
        }).collect();
        let keys: Vec<DocumentPublicKey> = match trusted {
            None => listed.iter().map(|key| (*key).clone()).collect(),
            Some(_) => pinned.iter().map(|(_, key)| (*key).clone()).collect(),
        };
        let signature = verify_signature(receipt, entry, index, &keys, &source.generation, property);
        let excluded = signature.excluded_properties.as_deref().unwrap_or_default();
        let covered: Vec<String> = receipt.as_object().into_iter().flatten().map(|(name, _)| name)
            .filter(|name| !excluded.contains(name)).cloned().collect();
        let is_valid = signature.status == DocumentSignatureStatus::ValidSignature;
        let mut findings = Findings::default();

        check_coverage(&mut findings, receipt, policy.kind, property, excluded);
        match primary {
            Some(primary) if primary.status() != DocumentSignaturesStatus::AllValid =>
                findings.error("EV_COUNTERSIGNATURE_PRIMARY_INVALID", "The underlying EV signatures could not be verified."),
            Some(primary) if primary.any(Authorization::Unproven) || primary.any(Authorization::Rejected) =>
                findings.warning("EV_COUNTERSIGNATURE_PRIMARY_UNAUTHORIZED",
                                 "EV signing authority for the countersigned receipt is unproven."),
            _ => {}
        }

        let stated = receipt.get("signatureContext");
        let context_bound = is_valid
            && policy.context.str_at("sessionId").is_some_and(|id| !id.is_empty())
            && covered.iter().any(|name| name == "signatureContext")
            && stated.is_some_and(|stated| canonical(stated) == canonical(&policy.context));
        if !context_bound {
            findings.add(if stated.is_some() { "error" } else { "warning" }, "EV_SIGNATURE_CONTEXT_UNBOUND",
                         "The signed receipt context is absent, unavailable or inconsistent with the session or series.");
        }
        if !policy.references_valid {
            findings.error("EV_SIGNATURE_REFERENCE_CONFLICT", "The receipt's entity references do not resolve uniquely in this session.");
        }

        let party = if primary.is_some() { Party::ChargingStation } else { policy.issuer };
        let subject = policy.context.str_at(if party == Party::ChargingStation { "chargingStationId" } else { "electricVehicleId" });
        let locations = party.locations(source.document, subject);
        if locations.len() > 1 {
            findings.error("EV_SIGNATURE_AMBIGUOUS_ISSUER", format!("Duplicate issuer at {}", locations.join(", ")));
        }

        // Whoever controls the document could list a second key with the same
        // name, or give a trusted key another owner.
        let candidates: Vec<&DocumentPublicKey> = pinned.iter().map(|(_, key)| *key).chain(listed.iter().copied()).collect();
        let fingerprints: HashSet<Option<String>> = candidates.iter().map(|key| key_fingerprint(key)).collect();
        let subjects: HashSet<&String> = candidates.iter().filter_map(|key| key.subject.as_ref()).collect();
        let roles: HashSet<&String> = candidates.iter().filter_map(|key| key.certificate_role.as_ref()).collect();
        let ambiguous = signature.status == DocumentSignatureStatus::AmbiguousPublicKey || pinned.len() > 1
            || fingerprints.len() > 1 || subjects.len() > 1 || roles.len() > 1;
        if ambiguous {
            let places: Vec<String> = pinned.iter().map(|(index, _)| format!("caller[{index}]"))
                .chain(listed.iter().map(|key| key.source.clone().unwrap_or_default())).collect();
            findings.error("EV_SIGNATURE_AMBIGUOUS_KEY", format!("Conflicting key claims: {}", places.join(", ")));
        }

        let key = pinned.first().map(|(_, key)| *key);
        let owner = key.and_then(|key| key.subject.as_deref());
        let issuer_bound = is_valid && !ambiguous && locations.len() <= 1 && subject.is_some_and(|s| !s.is_empty()) && owner == subject;
        if !issuer_bound {
            let contradicts = owner.is_some() && subject.is_some() && owner != subject;
            findings.add(if contradicts { "error" } else { "warning" }, "EV_SIGNATURE_ISSUER_UNBOUND",
                         "No unique trusted key binds this signature to the expected issuer.");
        }
        let used = (signature.algorithm.as_deref(), signature.key_id.as_deref());
        if key.is_some_and(|key| !permits(key, party, entry, policy, primary.is_some(), used)) {
            findings.error("EV_SIGNATURE_KEY_NOT_AUTHORIZED",
                           "The trusted key does not permit this algorithm, role, meter or receipt usage.");
        }

        let authorization = if !is_valid || findings.contain("error") {
            Authorization::Rejected
        } else if findings.is_empty() {
            Authorization::Authorized
        } else {
            Authorization::Unproven
        };
        let time = if policy.kind == ReceiptKind::ScheduledReading { "issuedAt" } else { "timestamp" };
        session.scopes.borrow_mut().insert(pointer, ReceiptScope {
            profile: policy.kind.to_string(),
            role: if primary.is_some() { "stationCountersignature" } else { party.as_str() },
            subject: subject.map(str::to_string),
            timestamp: receipt.str_at(time).map(str::to_string),
            material: signature.material.clone(),
        });
        check.assessments.push(Assessment { covered, context_bound, issuer_bound, authorization, findings });
        check.result.signatures.push(signature);
    }
    check.result.status = match check.result.valid_count() {
        _ if entries.is_empty() => DocumentSignaturesStatus::Unsigned,
        0 => DocumentSignaturesStatus::NoneValid,
        count if count == entries.len() => DocumentSignaturesStatus::AllValid,
        _ => DocumentSignaturesStatus::SomeValid,
    };
    check
}

fn check_coverage(findings: &mut Findings, receipt: &Value, kind: ReceiptKind, property: &str, excluded: &[String]) {
    let counter = property == COUNTERSIGNATURES;
    // Everything else belongs to what is signed, so it must not be left out.
    let may_be_excluded = |name: &str| match name {
        "result" | "verificationResult" => true,
        COUNTERSIGNATURES => true,
        // These follow later than the request.
        "acknowledgement" | "fulfillment" => kind == ReceiptKind::ScheduledReading,
        name => name == property,
    };
    if excluded.iter().any(|name| !may_be_excluded(name))
        || kind.required_members().iter().any(|name| !receipt.has(name))
        || (counter && receipt.items(SIGNATURES).len() == 0)
    {
        findings.error("EV_SIGNATURE_INCOMPLETE_COVERAGE", "The receipt lacks required signed evidence or excludes a payload field.");
    }
}

fn permits(key: &DocumentPublicKey, party: Party, entry: &Value, policy: &Policy<'_>, counter: bool,
           (algorithm, key_id): (Option<&str>, Option<&str>)) -> bool {
    let usage = if counter { "countersignEV" } else { policy.kind.key_usage() };
    let curve = algorithm.map(|name| ["-SHA256", "-SHA384", "-SHA512"].iter().find_map(|hash| name.strip_suffix(hash)).unwrap_or(name));
    let claims_role = entry.get("signerRole").is_none_or(|role| {
        role.as_str() == Some(party.as_str()) || (party == Party::ElectricVehicle && role.as_str() == Some("vehicle"))
    });
    let of_meter = counter || (
        policy.meter_id.is_none_or(|meter| key.energy_meter_ids.as_ref().is_none_or(|meters| meters.iter().any(|id| id == meter)))
        && policy.meter_key_ids.is_none_or(|ids| ids.as_array().is_some_and(|ids| ids.iter()
            .any(|id| id.as_str() == Some(key_id.unwrap_or_default()))))
    );
    party.accepts_role(key.certificate_role.as_deref())
        && key.key_usage.iter().any(|allowed| allowed == usage)
        && claims_role
        && curve == Some(key.algorithm.as_str())
        && entry.get("certificateRole").is_none_or(|role| role.as_str().is_some() && role.as_str() == key.certificate_role.as_deref())
        && of_meter
}
