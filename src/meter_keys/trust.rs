/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::collections::{HashMap, HashSet};

use super::policy::{integer, is_instant, missing, text, times, Association, MeterKeyBinding, Requirements};
use super::session::{binding_spki, verify_measurements, BoundStatus};
use crate::bytes::{sha256, to_hex};
use crate::error::Result;
use crate::formats::contexts;
use crate::i18n::I18n;
use crate::json::{json, JsonExt, Object, Value};
use crate::model::text_enum;
use crate::time::parse_date;

text_enum! {
    /// Whether the key of a meter is trusted, and if not, why.
    MeterKeyTrustStatus {
        /// The signatures are valid with the key the meter had at that time.
        Verified = "verified",
        /// The same with the key the meter has now.
        CurrentOnly = "current-only",
        Missing = "missing",
        Ambiguous = "ambiguous",
        InsufficientQuorum = "insufficient-quorum",
        Revoked = "revoked",
        EvidenceExpired = "evidence-expired",
        KeyConflict = "key-conflict",
        IdentityConflict = "identity-conflict",
        RecordConflict = "record-conflict",
        InvalidSignature = "invalid-signature",
        Unsupported = "unsupported",
        /// A proof within the record is wrong. Only a session has this status,
        /// not a single document.
        InvalidEvidence = "invalid-evidence",
    }
}

/// A binding that covers readings of a signed document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeterKeySource {
    pub roaming_network_id: String,
    pub roaming_network_operator_id: String,
    pub commit_id: String,
    pub revision: u64,
    pub tree_root: String,
    pub key_statement_digest: String,
    pub historical_statement_digest: Option<String>,
    pub attestation_valid_until: Option<i64>,
    pub verified_at: i64,
    pub valid_until: i64,
    pub charging_station_id: String,
    pub meter_id: String,
    pub key_id: String,
    /// `None` when the key cannot be read.
    pub spki_sha256: Option<String>,
    pub revoked_from: Option<i64>,
    pub measurement_times: Vec<i64>,
}

/// The outcome for one signed document of the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentCheck {
    pub document_sha256: String,
    pub measurement_times: Vec<i64>,
    pub status: MeterKeyTrustStatus,
    /// `None` when there was no key to check them with.
    pub signatures_valid: Option<bool>,
    pub sources: Vec<MeterKeySource>,
}

/// Why the keys of a session are trusted or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeterKeyEvidence {
    pub association: Association,
    pub evaluated_at: i64,
    pub minimum_operators: usize,
    pub evse_id: Option<String>,
    pub meter_serial_number: Option<String>,
    pub documents: Vec<DocumentCheck>,
}

impl MeterKeySource {
    fn new(binding: &MeterKeyBinding, times: Vec<i64>, requirements: &Requirements) -> Self {
        let e = &binding.evidence;
        let spki_sha256 = binding_spki(binding).map(|spki| to_hex(&sha256(&spki)));
        let revoked_from = requirements.revocations.iter().filter(|r| Some(&r.spki_sha256) == spki_sha256.as_ref())
            .map(|r| r.effective_at).min();
        Self {
            roaming_network_id: e.roaming_network_id.clone(),
            roaming_network_operator_id: e.roaming_network_operator_id.clone(),
            commit_id: e.commit_id.clone(),
            revision: e.revision,
            tree_root: e.tree_root.clone(),
            key_statement_digest: e.key_statement_digest.clone(),
            historical_statement_digest: e.historical_statement_digest.clone(),
            attestation_valid_until: e.attestation_valid_until,
            verified_at: e.verified_at,
            valid_until: e.valid_until,
            charging_station_id: binding.charging_station_id.clone(),
            meter_id: binding.meter_id.clone(),
            key_id: binding.key.id.clone(),
            spki_sha256,
            revoked_from,
            measurement_times: times,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "roamingNetworkId": self.roaming_network_id, "roamingNetworkOperatorId": self.roaming_network_operator_id,
            "commitId": self.commit_id, "revision": self.revision, "treeRoot": self.tree_root,
            "keyStatementDigest": self.key_statement_digest, "historicalStatementDigest": self.historical_statement_digest,
            "attestationValidUntil": self.attestation_valid_until, "verifiedAt": self.verified_at, "validUntil": self.valid_until,
            "chargingStationId": self.charging_station_id, "meterId": self.meter_id, "keyId": self.key_id,
            "spkiSha256": self.spki_sha256, "revokedFrom": self.revoked_from, "measurementTimes": self.measurement_times,
        })
    }

    pub fn from_json(json: &Value) -> Result<Self> {
        let optional = |name| json.str_at(name).map(Into::into);
        let instant = |name| if json.has(name) { integer(json, name).map(Some) } else { Ok(None) };
        Ok(Self {
            roaming_network_id: text(json, "roamingNetworkId")?,
            roaming_network_operator_id: text(json, "roamingNetworkOperatorId")?,
            commit_id: text(json, "commitId")?,
            revision: u64::try_from(integer(json, "revision")?).map_err(|_| missing("revision"))?,
            tree_root: text(json, "treeRoot")?,
            key_statement_digest: text(json, "keyStatementDigest")?,
            historical_statement_digest: optional("historicalStatementDigest"),
            attestation_valid_until: instant("attestationValidUntil")?,
            verified_at: integer(json, "verifiedAt")?,
            valid_until: integer(json, "validUntil")?,
            charging_station_id: text(json, "chargingStationId")?,
            meter_id: text(json, "meterId")?,
            key_id: text(json, "keyId")?,
            spki_sha256: optional("spkiSha256"),
            revoked_from: instant("revokedFrom")?,
            measurement_times: times(json)?,
        })
    }
}

impl MeterKeyEvidence {
    /// The first document that is not trusted decides for the session.
    pub fn status(&self) -> MeterKeyTrustStatus {
        let expected = match self.association {
            Association::HistoricalAttestation => MeterKeyTrustStatus::Verified,
            Association::CurrentSnapshot => MeterKeyTrustStatus::CurrentOnly,
        };
        if self.documents.is_empty() {
            return MeterKeyTrustStatus::Unsupported;
        }
        self.documents.iter().map(|document| document.status).find(|status| *status != expected).unwrap_or(expected)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "association": self.association.as_str(), "evaluatedAt": self.evaluated_at, "minimumOperators": self.minimum_operators,
            "evseId": self.evse_id, "meterSerialNumber": self.meter_serial_number,
            "documents": self.documents.iter().map(|document| json!({
                "documentSha256": document.document_sha256, "measurementTimes": document.measurement_times,
                "status": document.status.as_str(), "signaturesValid": document.signatures_valid,
                "sources": document.sources.iter().map(MeterKeySource::to_json).collect::<Value>(),
            })).collect::<Value>(),
        })
    }

    /// Reads the evidence of a report.
    pub fn from_json(json: &Value) -> Result<Self> {
        Ok(Self {
            association: text(json, "association")?.parse()?,
            evaluated_at: integer(json, "evaluatedAt")?,
            minimum_operators: usize::try_from(integer(json, "minimumOperators")?).unwrap_or_default(),
            evse_id: json.str_at("evseId").map(Into::into),
            meter_serial_number: json.str_at("meterSerialNumber").map(Into::into),
            documents: json.items("documents").map(|document| Ok(DocumentCheck {
                document_sha256: text(document, "documentSha256")?,
                measurement_times: times(document)?,
                status: text(document, "status")?.parse()?,
                signatures_valid: document.bool_at("signaturesValid"),
                sources: document.items("sources").map(MeterKeySource::from_json).collect::<Result<_>>()?,
            })).collect::<Result<_>>()?,
        })
    }
}

/// Why the sources do not cover all of these times, before any signature is
/// checked. A single signed document can contain readings of several times.
pub fn association_failure(association: Association, evaluated_at: i64, minimum_operators: usize,
                           times: &[i64], sources: &[MeterKeySource]) -> Option<MeterKeyTrustStatus> {
    use MeterKeyTrustStatus::*;
    if times.is_empty() || minimum_operators == 0 {
        return Some(Missing);
    }
    let historical = association == Association::HistoricalAttestation;
    let mut votes: HashMap<i64, HashSet<&str>> = times.iter().map(|time| (*time, HashSet::new())).collect();
    if votes.len() != times.len() {
        return Some(Ambiguous);
    }
    for source in sources {
        if source.spki_sha256.is_none() || source.roaming_network_operator_id.trim().is_empty() {
            return Some(Unsupported);
        }
        if source.verified_at > evaluated_at || source.valid_until < evaluated_at {
            return Some(EvidenceExpired);
        }
        if source.spki_sha256 != sources[0].spki_sha256 {
            return Some(KeyConflict);
        }
        let covered = &source.measurement_times;
        if source.revoked_from.is_some_and(|from| covered.iter().any(|time| if historical { *time } else { evaluated_at } >= from)) {
            return Some(Revoked);
        }
        if historical && source.attestation_valid_until.is_some_and(|until| covered.iter().any(|time| *time > until)) {
            return Some(EvidenceExpired);
        }
        if covered.is_empty() {
            return Some(Missing);
        }
        for time in covered {
            let Some(operators) = votes.get_mut(time) else { return Some(RecordConflict) };
            if !operators.insert(&source.roaming_network_operator_id) {
                return Some(Ambiguous);
            }
        }
    }
    times.iter().find_map(|time| match votes[time].len() {
        0 => Some(Missing),
        count if count < minimum_operators => Some(InsufficientQuorum),
        _ => None,
    })
}

/// The only meter of the session.
pub(super) fn single_meter(session: &Value) -> Option<&str> {
    let mut meters = session.items("measurements").map(|measurement| measurement.str_at("energyMeterId"));
    let first = meters.next()?;
    if meters.all(|meter| meter == first) { first } else { None }
}

/// A signed document, its readings per series, and their times.
struct SignedDocument<'a> {
    raw: &'a str,
    measurements: Vec<Value>,
    times: Vec<i64>,
}

/// `None` when a reading has no signed document or no usable time.
fn signed_documents(session: &Value) -> Option<Vec<SignedDocument<'_>>> {
    let mut documents: Vec<SignedDocument<'_>> = Vec::new();
    let mut known: HashMap<&str, usize> = HashMap::new();
    let mut seen = HashSet::new();
    for measurement in session.items("measurements") {
        let mut series: HashMap<usize, usize> = HashMap::new();
        for reading in measurement.items("values") {
            let raw = reading.get("ocmfDocument")?.str_at("raw").filter(|raw| !raw.is_empty())?;
            let time = reading.str_at("timestamp").and_then(parse_date).filter(|time| is_instant(*time))?;
            let index = *known.entry(raw).or_insert_with(|| {
                documents.push(SignedDocument { raw, measurements: Vec::new(), times: Vec::new() });
                documents.len() - 1
            });
            let document = &mut documents[index];
            let position = *series.entry(index).or_insert_with(|| {
                // Readings are copied one by one, they can be many.
                let members = measurement.as_object().into_iter().flatten().filter(|(key, _)| *key != "values");
                let mut series: Object = members.map(|(key, value)| (key.clone(), value.clone())).collect();
                series.insert("values".into(), json!([]));
                document.measurements.push(series.into());
                document.measurements.len() - 1
            });
            if let Some(values) = document.measurements[position]["values"].as_array_mut() {
                values.push(reading.clone());
            }
            if seen.insert((index, time)) {
                document.times.push(time);
            }
        }
    }
    Some(documents)
}

/// Checks the signed documents again with the keys of the bindings. The keys
/// in the record never take part.
pub(super) fn evaluate(i18n: &I18n, session: &Value, requirements: &Requirements,
                       bindings: &[MeterKeyBinding], conflict: bool) -> MeterKeyEvidence {
    let evse_id = session.str_at("EVSEId");
    let meter = single_meter(session);
    let documents = if session.str_at("@context") == Some(contexts::OCMF) && meter.is_some() { signed_documents(session) } else { None };
    let bindings: Vec<_> = bindings.iter()
        .filter(|b| Some(b.evse_id.as_str()) == evse_id && Some(b.meter_serial_number.as_str()) == meter).collect();
    MeterKeyEvidence {
        association: requirements.association,
        evaluated_at: requirements.evaluated_at,
        minimum_operators: requirements.minimum_operators,
        evse_id: evse_id.map(Into::into),
        meter_serial_number: meter.map(Into::into),
        documents: documents.unwrap_or_default().into_iter()
            .map(|document| check_document(i18n, evse_id, document, requirements, &bindings, conflict)).collect(),
    }
}

fn check_document(i18n: &I18n, evse_id: Option<&str>, document: SignedDocument<'_>, requirements: &Requirements,
                  bindings: &[&MeterKeyBinding], conflict: bool) -> DocumentCheck {
    let SignedDocument { raw, measurements, times } = document;
    let snapshot = requirements.association == Association::CurrentSnapshot;
    let mut sources = Vec::new();
    let mut selected = None;
    for binding in bindings {
        let covered: Vec<i64> = times.iter().copied()
            .filter(|time| snapshot || binding.evidence.measurement_times.contains(time)).collect();
        if !covered.is_empty() {
            sources.push(MeterKeySource::new(binding, covered, requirements));
            selected.get_or_insert(*binding);
        }
    }
    let failure = if conflict {
        Some(MeterKeyTrustStatus::KeyConflict)
    } else {
        association_failure(requirements.association, requirements.evaluated_at, requirements.minimum_operators, &times, &sources)
    };
    let (mut status, mut signatures_valid) = (failure.unwrap_or(MeterKeyTrustStatus::Missing), None);
    if let (None, Some(binding)) = (failure, selected) {
        // All sources name the same key, and together they cover all times.
        let mut binding = binding.clone();
        binding.evidence.measurement_times.clone_from(&times);
        let check = verify_measurements(i18n, evse_id, &measurements, &binding, requirements.evaluated_at);
        status = match check.status {
            BoundStatus::Verified if snapshot => MeterKeyTrustStatus::CurrentOnly,
            other => other.into(),
        };
        signatures_valid = (check.signature_count > 0).then_some(check.signatures_valid);
    }
    DocumentCheck { document_sha256: to_hex(&sha256(raw.as_bytes())), measurement_times: times, status, signatures_valid, sources }
}
