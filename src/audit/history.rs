/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Assigns every valid signature of a session to a signer the reader knows, at
//! the time the signature states. The assignments come from the reader. What
//! the evidence says about its own signers is never enough.

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use regex::Regex;

use crate::bytes::from_base64;
use crate::error::{bail, Result};
use crate::formats::reading_status;
use crate::json::{self, json, JsonExt, Value};
use crate::model::{text_enum, Record, Session, SessionVerificationResult, SignatureMaterial, VerificationResult};
use crate::time;

use super::fields::{exact, instant, is_blank, is_instant, is_lower_hex};
use super::policy::{CryptoAssessment, PolicyTimeline};

text_enum! {
    /// What the past of a signer says about a signature.
    HistoricalStatus { Supported = "supported", Unproven = "unproven", Rejected = "rejected", ChronologyConflict = "chronologyConflict" }
}

const ROLES: [&str; 5] = ["meter", "stationSession", "chargingStation", "electricVehicle", "stationCountersignature"];

/// A signer had a role in this period.
#[derive(Debug, Clone)]
struct Window {
    from: i64,
    until: i64,
    /// In the list of the reader.
    index: usize,
}

/// Profile, role, subject and key.
type BindingKey = [String; 4];

/// One signature of the evidence.
struct Claim<'a> {
    session: usize,
    path: String,
    role: &'a str,
    subject: Option<&'a str>,
    profile: &'a str,
    algorithm: &'a str,
    material: Option<&'a SignatureMaterial>,
    signature: &'a str,
    authorization: &'a str,
    /// The time the signature states.
    at: Option<i64>,
}

struct Assessments {
    event: Option<CryptoAssessment>,
    proof: Option<CryptoAssessment>,
    evaluation: CryptoAssessment,
}

impl Assessments {
    fn status(&self) -> HistoricalStatus {
        let Some(event) = &self.event else { return HistoricalStatus::Unproven };
        if event.at > self.proof.as_ref().unwrap_or(&self.evaluation).at {
            HistoricalStatus::ChronologyConflict
        } else if event.is_invalid() || self.proof.as_ref().is_some_and(CryptoAssessment::is_invalid) {
            HistoricalStatus::Rejected
        } else if event.is_flawless() && self.proof.as_ref().is_some_and(CryptoAssessment::is_flawless) {
            HistoricalStatus::Supported
        } else {
            HistoricalStatus::Unproven
        }
    }

    fn add_to(&self, row: &mut Value) {
        row["atEvent"] = json!(self.event.as_ref().map(CryptoAssessment::to_json));
        row["atProof"] = json!(self.proof.as_ref().map(CryptoAssessment::to_json));
        row["atEvaluation"] = self.evaluation.to_json();
    }
}

pub(crate) struct SignatureHistory<'a> {
    windows: HashMap<BindingKey, Vec<Window>>,
    timeline: &'a PolicyTimeline,
    now: i64,
    proof: Option<i64>,
    pub signatures: Vec<Value>,
    pub publications: Vec<Value>,
    pub assessed_readings: usize,
}

impl<'a> SignatureHistory<'a> {
    /// `options` is `{ bindings: [{ profile, role, subject, keyId, validFrom,
    /// validUntil }] }`. `proof` is the time at which the evidence is proven to
    /// have existed.
    pub fn new(options: &Value, timeline: &'a PolicyTimeline, now: i64, proof: Option<i64>) -> Result<Self> {
        let Some(bindings) = exact(Some(options), &["bindings"], "history")?["bindings"].as_array() else {
            bail!("Missing historical bindings");
        };
        let mut windows: HashMap<BindingKey, Vec<Window>> = HashMap::new();
        for (index, row) in bindings.iter().enumerate() {
            let row = exact(Some(row), &["profile", "role", "subject", "keyId", "validFrom", "validUntil"], "historical binding")?;
            let key = ["profile", "role", "subject", "keyId"].map(|key| row[key].as_str().unwrap_or_default().to_string());
            match (instant(row.get("validFrom")), instant(row.get("validUntil"))) {
                (Some(from), Some(until)) if from < until && ROLES.contains(&&key[1][..]) && !is_blank(&key[0]) && !is_blank(&key[2])
                    && is_lower_hex(&key[3], 64) => windows.entry(key).or_default().push(Window { from, until, index }),
                _ => bail!("Invalid historical binding"),
            }
        }
        for windows in windows.values_mut() {
            windows.sort_by_key(|window| window.from);
            if windows.windows(2).any(|pair| pair[1].from < pair[0].until) {
                bail!("Ambiguous historical binding");
            }
        }
        Ok(Self { windows, timeline, now, proof, signatures: Vec::new(), publications: Vec::new(), assessed_readings: 0 })
    }

    fn assess(&self, algorithm: &str, key_id: Option<&str>, at: Option<i64>, revoked_from: Option<i64>) -> Assessments {
        let assess = |at| self.timeline.assess(algorithm, key_id, at, revoked_from);
        Assessments { event: at.map(assess), proof: self.proof.map(assess), evaluation: assess(self.now) }
    }

    /// `primary` are the signatures that this one confirms.
    fn add(&mut self, claim: &Claim<'_>, primary: Option<&[HistoricalStatus]>) -> HistoricalStatus {
        use HistoricalStatus::{ChronologyConflict, Rejected, Supported, Unproven};
        let key_id = claim.material.map(|material| material.key_id.as_str());
        let assessments = self.assess(claim.algorithm, key_id, claim.at, None);
        let binding = claim.at.zip(claim.subject).zip(key_id).and_then(|((at, subject), key_id)| {
            let windows = self.windows.get(&[claim.profile, claim.role, subject, key_id].map(String::from))?;
            windows.iter().find(|window| (window.from..window.until).contains(&at)).map(|window| window.index)
        });
        let (status, reason) = match (assessments.status(), claim.signature) {
            (_, signature @ ("unknownPublicKey" | "unsupportedAlgorithm")) => (Unproven, signature),
            (_, signature) if signature != "validSignature" => (Rejected, "signature-failed"),
            _ if claim.authorization == "rejected" => (Rejected, "role-rejected"),
            _ if primary.is_some_and(|primary| primary.iter().any(|status| matches!(status, Rejected | ChronologyConflict))) => {
                (Rejected, "primary-rejected")
            }
            (Supported, _) if claim.authorization != "authorized" => (Unproven, "role-unproven"),
            (Supported, _) if binding.is_none() => (Unproven, "missing-binding"),
            (Supported, _) if primary.is_some_and(|primary| primary.is_empty() || primary.iter().any(|status| *status != Supported)) => {
                (Unproven, "primary-unproven")
            }
            (Unproven, _) if claim.at.is_none() => (Unproven, "missing-time"),
            (Unproven, _) if self.proof.is_none() => (Unproven, "missing-proof"),
            (Unproven, _) => (Unproven, "incomplete-history"),
            (Rejected, _) => (Rejected, "invalid-history"),
            (status, _) => (status, status.as_str()),
        };
        let mut row = json!({
            "session": claim.session, "path": claim.path, "profile": claim.profile, "role": claim.role, "subject": claim.subject,
            "keyId": key_id, "algorithm": claim.algorithm, "payloadSha256": claim.material.map(|material| &material.payload_sha256),
            "signature": claim.signature,
            "authorization": if binding.is_none() && claim.authorization == "authorized" { "unproven" } else { claim.authorization },
            "binding": binding, "historicalStatus": status.as_str(), "reason": reason,
        });
        assessments.add_to(&mut row);
        self.signatures.push(row);
        status
    }

    pub fn collect(&mut self, record: &Record) {
        for (index, session) in record.sessions().enumerate() {
            self.add_checkpoints(index, session);
            self.add_session(index, session);
            self.add_readings(index, session);
            let results = &session.json["evVerificationResult"];
            for (list, name) in [("evMeasurementResults", "evMeasurements"), ("clockComparisonResults", "clockComparisons")] {
                for (i, series) in results.items(list).enumerate() {
                    for value in series.items("valueResults") {
                        self.add_receipt(index, session, format!("/{name}/{i}/values/{}", value["index"]), value);
                    }
                }
            }
            for (list, name) in [("evConfirmationResults", "evConfirmations"), ("scheduledReadingResults", "scheduledReadingRequests")] {
                for value in results.items(list) {
                    self.add_receipt(index, session, format!("/{name}/{}", value["index"]), value);
                }
            }
            for (i, value) in results["controlPilotResult"].items("events").enumerate() {
                self.add_receipt(index, session, format!("/controlPilotResult/events/{i}"), value);
            }
        }
    }

    fn add_session(&mut self, index: usize, session: Session<'_>) {
        let Some(material) = session.origin.signature.as_ref().filter(|_| session.status() == SessionVerificationResult::ValidSignature) else {
            return;
        };
        let scope = signed_session_scope(session);
        self.add(&Claim {
            session: index, path: "/signature".into(), role: "stationSession", subject: scope.as_ref().map(|scope| &scope.0[..]),
            profile: &material.profile, algorithm: &material.algorithm, material: Some(material), signature: "validSignature",
            authorization: "authorized", at: scope.as_ref().map(|scope| scope.1),
        }, None);
    }

    fn add_readings(&mut self, index: usize, session: Session<'_>) {
        for (m, measurement) in session.measurements().enumerate() {
            for (r, reading) in measurement.readings().enumerate() {
                let Some(material) = session.origin.reading_signatures.get(&(m, r)) else { continue };
                if reading_status(reading.json) != Some(VerificationResult::ValidSignature) {
                    continue;
                }
                let scope = session.origin.reading_scopes.get(&(m, r));
                let at = signed_time(reading.json.str_at("timestamp"));
                let same = scope.is_none_or(|scope| Some(&scope.subject[..]) == measurement.meter_id() && scope.at.is_none_or(|t| Some(t) == at));
                self.assessed_readings += 1;
                self.add(&Claim {
                    session: index, path: format!("/measurements/{m}/values/{r}"), role: "meter",
                    subject: scope.map(|scope| &scope.subject[..]).or(measurement.meter_id()), profile: &material.profile,
                    algorithm: &material.algorithm, material: Some(material), signature: "validSignature",
                    authorization: if same { "authorized" } else { "rejected" }, at,
                }, None);
            }
        }
    }

    fn add_receipt(&mut self, index: usize, session: Session<'_>, path: String, receipt: &Value) {
        let mut assess = |verification: &Value, list: &str, primary: Option<&[HistoricalStatus]>| -> Vec<HistoricalStatus> {
            verification.items("signatures").enumerate().map(|(i, signature)| {
                let path = format!("{path}/{list}/{i}");
                let Some(scope) = session.origin.receipt_scopes.get(&path) else { return HistoricalStatus::Unproven };
                self.add(&Claim {
                    session: index, path, role: scope.role, subject: scope.subject.as_deref(), profile: &scope.profile,
                    algorithm: signature.str_at("algorithm").unwrap_or_default(), material: scope.material.as_ref(),
                    signature: signature.str_at("status").unwrap_or_default(),
                    authorization: verification["assessments"][i].str_at("authorization").unwrap_or("unproven"),
                    at: signed_time(scope.timestamp.as_deref()),
                }, primary)
            }).collect()
        };
        let primary = assess(&receipt["signatureVerification"], "signatures", None);
        if let Some(countersignatures) = receipt.get("countersignatureVerification") {
            assess(countersignatures, "stationCountersignatures", Some(&primary));
        }
    }

    fn add_checkpoints(&mut self, index: usize, session: Session<'_>) {
        for (check, row) in session.json["verificationResult"]["dimensions"].items("proofChecks").enumerate() {
            for (i, publication) in row.items("publications").enumerate() {
                let replay = session.origin.checkpoints.get(&(check, i));
                let (mut eligible, mut possible) = (BTreeSet::new(), BTreeSet::new());
                let candidates: Vec<_> = replay.map(|replay| replay.candidates()).unwrap_or_default().iter().enumerate().map(|(j, candidate)| {
                    let assessments = self.assess(&candidate.algorithm, Some(&candidate.key_id), Some(candidate.signed_at), candidate.revoked_from);
                    let status = assessments.status();
                    if status == HistoricalStatus::Supported {
                        eligible.insert(j);
                    }
                    if matches!(status, HistoricalStatus::Supported | HistoricalStatus::Unproven) {
                        possible.insert(j);
                    }
                    let mut row = json!({
                        "role": candidate.role, "signer": candidate.signer, "signedAt": candidate.signed_at, "keyId": candidate.key_id,
                        "algorithm": candidate.algorithm, "revokedFrom": candidate.revoked_from, "eligibility": status.as_str(),
                    });
                    assessments.add_to(&mut row);
                    row
                }).collect();
                let quorum = replay.and_then(|replay| replay.verify(&eligible));
                let status = match (&quorum, replay) {
                    (Some(_), _) => HistoricalStatus::Supported,
                    (None, Some(replay)) if replay.verify(&possible).is_none() => HistoricalStatus::Rejected,
                    _ => HistoricalStatus::Unproven,
                };
                self.publications.push(json!({
                    "session": index, "check": check, "commitId": publication["commitId"], "checkpointId": publication["checkpointId"],
                    "requiredWitnesses": replay.map(|replay| replay.required_witnesses()), "candidates": candidates,
                    "signedBy": quorum.as_ref().map(|quorum| &quorum.signed_by[..]).unwrap_or_default(),
                    "witnessedBy": quorum.as_ref().map(|quorum| &quorum.witnessed_by[..]).unwrap_or_default(),
                    "historicalStatus": status.as_str(),
                }));
            }
        }
    }
}

/// Only an unambiguous time counts: complete, on the calendar, with an offset.
fn signed_time(text: Option<&str>) -> Option<i64> {
    static FORMAT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,3})?(Z|[+-][0-9]{2}:?[0-9]{2})$")
            .expect("the pattern is constant")
    });
    let text = text.filter(|text| FORMAT.is_match(text) && time::is_calendar_date(text))?;
    time::parse_date(text).filter(|at| is_instant(*at))
}

/// Station and end of a session, as far as the signed original of a ChargePoint
/// station confirms them. The record around it could state something else.
fn signed_session_scope(session: Session<'_>) -> Option<(String, i64)> {
    let original: String = from_base64(session.json.str_at("original")?).into_iter().map(char::from).collect();
    let original = json::parse_without_duplicate_keys(&original).ok().filter(Value::is_object)?;
    let info = original.get("additional_info").filter(|info| info.is_object());
    let signed = info.unwrap_or(&original);
    let mac = signed.str_at("station_mac").filter(|mac| !mac.is_empty())?;
    let outlet = signed.num_at("outlet").filter(|n| n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0)?;
    let subject = format!("{mac}-{}", outlet as i64);
    let at = signed_time(session.json.str_at("end"))?;
    let is_end = |value: Option<&Value>| value.and_then(Value::as_f64) == Some(at as f64 / 1000.0);
    let confirmed = match info {
        None => is_end(original.get("end_time")),
        Some(_) => original.items("energy").chain(original.items("parking")).any(|item| is_end(item.get("end_time_utc"))),
    };
    (confirmed && session.evse_id() == Some(&subject)).then_some((subject, at))
}
