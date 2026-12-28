/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What an archive still proves years later: whether its time evidence protects
//! it without a gap, and how its keys and algorithms look from today.

use std::collections::{HashMap, HashSet};

use vanaheimr_cose::{CoseKey, CoseSign1};

use crate::error::{bail, Error, Result};
use crate::import::MAX_DECOMPRESSED_BYTES;
use crate::json::{self, json, JsonExt, Value};
use crate::model::Record;
use crate::time;

use super::endorsement::ENDORSEMENT_CONTENT_TYPE;
use super::fields::is_instant;
use super::history::{HistoricalStatus, SignatureHistory};
use super::log::StoredEndorsement;
use super::policy::{PolicyTimeline, Preservation};
use super::quorum::{verify_time_rounds, TimeQuorum};
use super::rounds::TimeArchive;
use super::timestamps::{TimestampArchive, TIMESTAMP_CONTENT_TYPE};
use super::{cose, to_cbor, Digest};

pub const LONG_TERM_REPORT_CONTENT_TYPE: &str = "application/vnd.openchargingcloud.evqi-long-term-verification+cbor";

const CONTEXT: &str = "https://open.charging.cloud/contexts/evqi/longTermVerification/";

/// The keys and rules of the reader. The archive cannot influence them.
#[derive(Debug, Clone, Default)]
pub struct LongTermOptions {
    /// Unix milliseconds.
    pub evaluated_at: i64,
    /// See [`PolicyTimeline::new`].
    pub policy: Value,
    /// The COSE keys of time authorities.
    pub time_keys: Vec<CoseKey>,
    /// The key that signed the package. `None` only together with
    /// `allow_unsigned`, `history` and `quorum`.
    pub manifest_key: Option<CoseKey>,
    pub report_key: Option<CoseKey>,
    pub allow_unsigned: bool,
    /// `{ bindings: [{ profile, role, subject, keyId, validFrom, validUntil }] }`:
    /// which signer had which key and when.
    pub history: Option<Value>,
    /// Requires `history`.
    pub quorum: Option<TimeQuorum>,
    /// The digest of an archive seen before, to notice when later entries were
    /// removed from it.
    pub expected_archive_sha512: Option<String>,
}

/// The verification of a package, repeated in this process.
#[derive(Debug)]
pub(crate) struct Replay {
    /// The report in the package.
    pub original_report: Value,
    /// The report of the repeated verification.
    pub actual_report: Value,
    pub reproduced: bool,
    pub report_matches: bool,
    pub policy_matches: bool,
    /// With the origins of its sessions.
    pub record: Record,
}

/// An assessment made in this process. It cannot be created from a document,
/// therefore nobody can be made to sign a foreign one.
#[derive(Debug, Clone, PartialEq)]
pub struct LongTermReport(Value);

impl LongTermReport {
    pub fn as_json(&self) -> &Value {
        &self.0
    }

    /// The only text form of this report.
    pub fn to_canonical_json(&self) -> String {
        json::canonical(&self.0)
    }

    pub fn sign(&self, key: &CoseKey) -> Result<Vec<u8>> {
        cose::sign(&to_cbor(&self.0)?, key, LONG_TERM_REPORT_CONTENT_TYPE)
    }

    /// Whether `signed` is exactly this report, signed with this key.
    pub fn is_signed_by(&self, signed: &[u8], key: &CoseKey) -> bool {
        cose::verify(signed, key, LONG_TERM_REPORT_CONTENT_TYPE)
            .is_some_and(|verified| to_cbor(&self.0).is_ok_and(|expected| expected == verified.payload))
    }
}

/// `replay` receives the original package and repeats its verification with the
/// keys of the reader. It must fail when the package is signed by someone else.
// Becomes public together with the evidence package, which provides `replay`.
#[allow(dead_code)]
pub(crate) fn verify_long_term(bytes: &[u8], options: &LongTermOptions,
                               replay: impl FnOnce(&[u8]) -> Result<Replay>) -> Result<LongTermReport> {
    let now = options.evaluated_at;
    if !is_instant(now) || bytes.len() > MAX_DECOMPRESSED_BYTES {
        bail!("Invalid evaluation time or archive size");
    }
    let archive_sha512 = Digest::Sha512.hex(bytes);
    if options.expected_archive_sha512.as_ref().is_some_and(|expected| *expected != archive_sha512) {
        bail!("Unexpected evidence archive head");
    }
    if options.manifest_key.is_none() && !(options.allow_unsigned && options.quorum.is_some()) {
        // Serial time stamps come from a single authority, which is not enough
        // when nobody signed the package.
        bail!("Long-term verification requires a trusted manifest signer, or a time quorum for an unsigned package");
    }
    if options.quorum.is_some() && options.history.is_none() {
        bail!("Time quorum requires a history configuration");
    }
    let timeline = PolicyTimeline::new(&options.policy)?;
    let archive = match options.quorum {
        Some(_) => TimeArchive::read(bytes)?,
        // Without a quorum an archive with time rounds is an error.
        None => TimeArchive { serial: TimestampArchive::read(bytes)?, log: Default::default(), rounds: Vec::new() },
    };
    check_clocks(&archive, options)?;
    let producers: Vec<_> = options.manifest_key.iter().chain(&options.report_key).collect();
    let evidence = options.quorum.as_ref()
        .map(|quorum| verify_time_rounds(&archive, &timeline, quorum, &options.time_keys, &producers, now)).transpose()?;
    let first_round = evidence.as_ref().and_then(|evidence| evidence.rounds.first());
    let timestamps = check_timestamps(&archive.serial, &timeline, options, &producers, first_round.map(|round| round.upper))?;

    let mut stamps: Vec<_> = timestamps.iter().map(|stamp| stamp.status).collect();
    let first_proof = first_round.map(|round| round.upper).or(archive.serial.timestamps.first().map(|stamp| stamp.issued_at));
    let mut preservation = Preservation::of_all(&stamps);
    if let Some(evidence) = &evidence {
        stamps.extend(evidence.rounds.iter().map(|round| round.status));
        let last_serial = archive.serial.timestamps.last().map(|stamp| stamp.issued_at);
        preservation = match first_round {
            None => Preservation::Unproven,
            Some(round) if last_serial.is_some_and(|last| round.lower <= last) => Preservation::Broken,
            Some(_) => Preservation::of_all(&stamps),
        };
    }
    let proven = first_proof.filter(|_| preservation.is_supported());

    let signer = |key: &CoseKey| -> Result<Value> {
        let algorithm = key.algorithm.ok_or_else(|| Error::new("An explicit COSE signature algorithm is required"))?.name();
        let key_id = cose::key_id(key)?;
        let assess = |at| timeline.assess(algorithm, Some(&key_id), at, None).to_json();
        Ok(json!({ "algorithm": algorithm, "keyId": key_id, "signature": "valid", "atEvaluation": assess(now),
                   "atProof": proven.map(assess) }))
    };
    let manifest = options.manifest_key.as_ref().map(signer).transpose()?;
    let report_signature = options.report_key.as_ref().map(signer).transpose()?;
    let mut history = options.history.as_ref().map(|history| SignatureHistory::new(history, &timeline, now, proven)).transpose()?;

    let package = archive.serial.package();
    let replay = replay(package)?;
    if let Some(history) = &mut history {
        history.collect(&replay.record);
    }
    let (measurements, unassessed) = assess_measurements(&replay.actual_report, &timeline, now, proven, history.as_ref());
    let sha256 = |value: &Value| Digest::Sha256.hex(json::canonical(value).as_bytes());
    let version = match (&history, &evidence, &manifest) {
        (None, ..) => 1,
        (_, None, _) => 2,
        (.., Some(_)) => 3,
        (.., None) => 4,
    };
    let mut report = json!({
        "@context": format!("{CONTEXT}v{version}"), "evaluatedAt": now, "archiveSha512": archive_sha512,
        "packageSha512": Digest::Sha512.hex(package),
        "policy": timeline.as_json(), "policySha256": sha256(timeline.as_json()),
        "originalReportSha256": sha256(&replay.original_report), "replayReportSha256": sha256(&replay.actual_report),
        "reproduced": replay.reproduced, "reportMatches": replay.report_matches, "policyMatches": replay.policy_matches,
        "timestamps": timestamps.into_iter().map(|stamp| stamp.json).collect::<Vec<_>>(), "firstProvenAt": proven,
        "preservation": preservation.as_str(), "manifest": manifest, "reportSignature": report_signature,
        "measurements": measurements, "unassessedReadings": unassessed,
    });
    if let (Some(history), Some(options)) = (history, &options.history) {
        report["history"] = options.clone();
        report["historySha256"] = json!(sha256(options));
        report["signatures"] = json!(history.signatures);
        report["publications"] = json!(history.publications);
    }
    if let (Some(evidence), Value::Object(report)) = (evidence, &mut report) {
        let time = evidence.to_json(preservation, &json!({ "signatures": report["signatures"], "measurements": report["measurements"] }))?;
        report.extend(time.as_object().cloned().unwrap_or_default());
    }
    Ok(LongTermReport(report))
}

/// Who signed an endorsement cannot be the clock for it. The key identifier of
/// an endorsement is not enough for that: otherwise anyone could disable an
/// authority with a forged endorsement in its name.
fn check_clocks(archive: &TimeArchive, options: &LongTermOptions) -> Result<()> {
    let endorsements: Vec<_> = archive.serial.log.endorsements.iter().chain(&archive.log.endorsements).collect();
    let has_signed = |key: &CoseKey| -> Result<bool> {
        let key_id = cose::key_id(key)?;
        let signed = |endorsement: &&StoredEndorsement| {
            let bytes = &endorsement.envelope.bytes;
            // A certificate does not name a COSE algorithm, the endorsement does.
            let algorithm = key.algorithm.or_else(|| CoseSign1::parse_bytes(bytes).ok()?.algorithm());
            endorsement.envelope.key_id == key_id && algorithm.is_some_and(|algorithm| {
                cose::verify(bytes, &key.with_algorithm(algorithm), ENDORSEMENT_CONTENT_TYPE).is_some()
            })
        };
        Ok(endorsements.iter().any(signed))
    };
    for key in &options.time_keys {
        if has_signed(key)? {
            bail!("Ambiguous or non-independent time authority");
        }
    }
    let authorities = options.quorum.iter().flat_map(|quorum| &quorum.authorities);
    for (certificate, _) in authorities.filter_map(|authority| authority.rfc3161.as_ref()) {
        if has_signed(&certificate.cose_key()?)? {
            bail!("Ambiguous or non-independent time authority");
        }
    }
    Ok(())
}

struct AssessedTimestamp {
    status: Preservation,
    json: Value,
}

/// `handover` is when the first time round takes over.
fn check_timestamps(archive: &TimestampArchive, timeline: &PolicyTimeline, options: &LongTermOptions, producers: &[&CoseKey],
                    handover: Option<i64>) -> Result<Vec<AssessedTimestamp>> {
    let producers = producers.iter().map(|key| cose::key_id(key)).collect::<Result<HashSet<_>>>()?;
    let mut authorities = HashMap::new();
    for key in &options.time_keys {
        let id = cose::key_id(key)?;
        if producers.contains(&id) || authorities.insert(id, key).is_some() {
            bail!("Ambiguous or non-independent time authority");
        }
    }
    archive.timestamps.iter().enumerate().map(|(i, stamp)| {
        let Some(authority) = authorities.get(&stamp.key_id) else { bail!("Unknown time authority") };
        let bytes = archive.log.entries.get(stamp.position).map(Vec::as_slice).unwrap_or_default();
        let Some(verified) = cose::verify(bytes, authority, TIMESTAMP_CONTENT_TYPE) else { bail!("Invalid timestamp signature") };
        if stamp.issued_at > options.evaluated_at {
            bail!("Timestamp after evaluation time");
        }
        // Until then this time stamp has to protect the archive.
        let until = archive.timestamps.get(i + 1).map(|next| next.issued_at).or(handover).unwrap_or(options.evaluated_at);
        let [issued, protected] = [stamp.issued_at, until].map(|at| timeline.assess(verified.algorithm, Some(&stamp.key_id), at, None));
        let hashes = [stamp.issued_at, until].map(|at| timeline.algorithm_at(stamp.hash.as_str(), at));
        let status = Preservation::of(&[issued.algorithm, protected.algorithm, hashes[0], hashes[1]], &[issued.key, protected.key]);
        let json = json!({
            "keyId": stamp.key_id, "signature": "valid", "algorithm": verified.algorithm, "hash": stamp.hash.as_str(),
            "tokenSha512": Digest::Sha512.hex(bytes), "issued": issued.to_json(), "protectedUntil": protected.to_json(),
            "hashAtIssue": hashes[0].as_str(), "hashAtHandover": hashes[1].as_str(), "status": status.as_str(),
        });
        Ok(AssessedTimestamp { status, json })
    }).collect()
}

/// The readings whose report names the signature algorithm, and the number of
/// readings nothing could be said about.
fn assess_measurements(report: &Value, timeline: &PolicyTimeline, now: i64, proof: Option<i64>,
                       history: Option<&SignatureHistory<'_>>) -> (Vec<Value>, i64) {
    let mut rows = Vec::new();
    let mut unassessed = 0;
    for (s, session) in report.items("sessions").enumerate() {
        let dimensions = &session["dimensions"];
        let evidence = &dimensions["keyEvidence"];
        let is_historical = evidence.str_at("association") == Some("historical-attestation");
        let documents: HashMap<_, _> = evidence.items("documents").map(|document| (document.str_at("documentSha256"), document)).collect();
        for (m, measurement) in session.items("measurements").enumerate() {
            for (r, reading) in measurement.items("readings").enumerate() {
                let Some(ocmf) = reading.get("ocmf").filter(|ocmf| !ocmf.is_null()) else {
                    unassessed += 1;
                    continue;
                };
                let algorithm = ocmf.str_at("signatureAlgorithm").unwrap_or_default();
                let document = documents.get(&ocmf.str_at("documentSha256")).copied().unwrap_or(&Value::Null);
                let time = reading.str_at("timestamp").and_then(time::parse_date);
                let instant = time.filter(|time| is_instant(*time));
                let covered = is_historical && instant.is_some() && document.items("measurementTimes").any(|t| t.as_i64() == instant);
                let sources: Vec<_> = document.items("sources").collect();
                let key_ids: HashSet<_> = sources.iter().map(|source| source.str_at("spkiSha256")).collect();
                let key_id = sources.first().filter(|_| key_ids.len() == 1).and_then(|source| source.str_at("spkiSha256"));
                let revoked_from = sources.iter().filter_map(|source| source["revokedFrom"].as_i64()).min();
                let assess = |at| timeline.assess(algorithm, key_id, at, revoked_from);
                let at_measurement = instant.map(assess);
                let at_proof = proof.map(assess);
                let mut status = match &at_measurement {
                    Some(measured) if measured.at > now || at_proof.as_ref().is_some_and(|proof| measured.at > proof.at) => {
                        HistoricalStatus::ChronologyConflict
                    }
                    Some(measured) if measured.is_invalid() => HistoricalStatus::Rejected,
                    _ if history.is_some() && at_proof.as_ref().is_some_and(|proof| proof.is_invalid()) => HistoricalStatus::Rejected,
                    Some(measured) if covered && dimensions.str_at("keyTrust") == Some("verified")
                        && document.str_at("status") == Some("verified") && measured.is_flawless()
                        && at_proof.as_ref().is_some_and(|proof| proof.is_flawless()) => HistoricalStatus::Supported,
                    _ => HistoricalStatus::Unproven,
                };
                if let (Some(history), HistoricalStatus::Supported) = (history, status) {
                    if dimensions.items("proofChecks").len() > 0 {
                        status = published_status(history, s, &sources);
                    }
                }
                rows.push(json!({
                    "pointer": format!("/sessions/{s}/measurements/{m}/readings/{r}"), "documentSha256": ocmf["documentSha256"],
                    "signature": "valid", "algorithm": algorithm, "keyId": key_id, "authorization": dimensions["keyTrust"],
                    "atMeasurement": at_measurement.map(|a| a.to_json()), "atProof": at_proof.map(|a| a.to_json()),
                    "atEvaluation": assess(now).to_json(), "historicalStatus": status.as_str(), "evidenceRevokedFrom": revoked_from,
                }));
            }
        }
    }
    (rows, unassessed - history.map_or(0, |history| history.assessed_readings as i64))
}

/// A key counts only when everything that published it can be relied on.
fn published_status(history: &SignatureHistory<'_>, session: usize, sources: &[&Value]) -> HistoricalStatus {
    let statuses: Vec<Vec<_>> = sources.iter().map(|source| {
        history.publications.iter().filter(|row| row["session"] == session && row["commitId"] == source["commitId"])
            .map(|row| row.str_at("historicalStatus")).collect()
    }).collect();
    if statuses.iter().flatten().any(|status| *status == Some("rejected")) {
        HistoricalStatus::Rejected
    } else if statuses.iter().any(|links| links.is_empty() || links.iter().any(|status| *status != Some("supported"))) {
        HistoricalStatus::Unproven
    } else {
        HistoricalStatus::Supported
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::endorsements::{add_endorsement, create_endorsement, EndorsementInput};
    use crate::audit::quorum::TimeAuthority;
    use crate::audit::testing::{key, package, public, timeline, year};
    use crate::audit::{append_time_round, append_timestamp, time_round_request, timestamp_request, EndorsementRole};

    fn stamp(archive: &[u8], hash: Digest, at: i64) -> Vec<u8> {
        append_timestamp(archive, &timestamp_request(archive, hash).unwrap().sign(at, &key(4)).unwrap()).unwrap()
    }

    fn options(now: i64) -> LongTermOptions {
        LongTermOptions {
            evaluated_at: now, policy: timeline(json!([])).as_json().clone(), time_keys: vec![public(4)], manifest_key: Some(public(3)),
            ..LongTermOptions::default()
        }
    }

    fn with_quorum(now: i64) -> LongTermOptions {
        let authorities = [(4, "A"), (5, "B")].map(|(byte, holder)| {
            TimeAuthority { key_id: cose::key_id(&key(byte)).unwrap(), holder: holder.into(), rfc3161: None }
        });
        LongTermOptions {
            time_keys: vec![public(4), public(5)], history: Some(json!({ "bindings": [] })),
            quorum: Some(TimeQuorum { required: 2, max_uncertainty_ms: 1000, authorities: authorities.into() }), ..options(now)
        }
    }

    /// A report with one OCMF reading of the given time.
    fn report(timestamp: &str, revoked_from: Option<i64>) -> Value {
        json!({ "sessions": [{
            "dimensions": { "keyTrust": "verified", "keyEvidence": { "association": "historical-attestation", "documents": [{
            "documentSha256": "d", "status": "verified", "measurementTimes": [year(2026)],
            "sources": [{ "spkiSha256": cose::key_id(&key(6)).unwrap(), "revokedFrom": revoked_from, "commitId": "c" }] }] } },
            "measurements": [{ "readings": [
                { "timestamp": timestamp, "ocmf": { "documentSha256": "d", "signatureAlgorithm": "ES384" } },
                    { "timestamp": timestamp, "ocmf": null }] }],
        }] })
    }

    fn verify_with(archive: &[u8], options: &LongTermOptions, report: &Value) -> Result<LongTermReport> {
        verify_long_term(archive, options, |bytes| {
            assert_eq!(bytes, package());
            Ok(Replay { original_report: report.clone(), actual_report: report.clone(), reproduced: true, report_matches: true,
                        policy_matches: true, record: Record::default() })
        })
    }

    fn verify(archive: &[u8], options: &LongTermOptions) -> Result<LongTermReport> {
        verify_with(archive, options, &json!({ "sessions": [] }))
    }

    #[test]
    fn renewals_keep_an_archive_provable() {
        let preservation = |archive: &[u8], now| verify(archive, &options(now)).unwrap().as_json()["preservation"].clone();
        let first = stamp(&package(), Digest::Sha384, year(2027));
        assert_eq!(preservation(&package(), year(2028)), "unproven");
        assert_eq!(preservation(&first, year(2028)), "preserved");
        assert_eq!(preservation(&first, year(2031)), "renewalRequired");
        assert_eq!(preservation(&first, year(2036)), "broken");
        let renewed = stamp(&first, Digest::Sha512, year(2029));
        let report = verify(&renewed, &options(year(2029) + 1)).unwrap();
        assert_eq!((&report.as_json()["firstProvenAt"], report.as_json()["timestamps"].as_array().unwrap().len()), (&json!(year(2027)), 2));
        assert!(report.as_json()["@context"].as_str().unwrap().ends_with("/v1"));

        assert!(verify(&first, &options(year(2026))).is_err(), "stamp from the future");
        assert!(verify(&first, &LongTermOptions { time_keys: vec![public(5)], ..options(year(2028)) }).is_err());
        assert!(verify(&first, &LongTermOptions { time_keys: vec![public(4), public(3)], ..options(year(2028)) }).is_err());
        let head = Some(Digest::Sha512.hex(&renewed));
        assert!(verify(&renewed, &LongTermOptions { expected_archive_sha512: head.clone(), ..options(year(2031)) }).is_ok());
        assert!(verify(&first, &LongTermOptions { expected_archive_sha512: head, ..options(year(2031)) }).is_err(), "rollback");
    }

    #[test]
    fn unsigned_packages_need_a_quorum() {
        let unsigned = |options| LongTermOptions { manifest_key: None, allow_unsigned: true, ..options };
        assert!(verify(&package(), &unsigned(options(year(2028)))).is_err());
        assert!(verify(&package(), &LongTermOptions { allow_unsigned: false, ..unsigned(with_quorum(year(2028))) }).is_err());
        assert!(verify(&package(), &LongTermOptions { history: None, ..with_quorum(year(2028)) }).is_err());
        let report = verify(&package(), &unsigned(with_quorum(year(2028)))).unwrap();
        assert_eq!((&report.as_json()["manifest"], &report.as_json()["preservation"]), (&Value::Null, &json!("unproven")));
        assert!(report.as_json()["@context"].as_str().unwrap().ends_with("/v4"));
    }

    #[test]
    fn rounds_take_over_from_serial_time_stamps() {
        let t = year(2027);
        let round = |at| {
            let archive = stamp(&package(), Digest::Sha384, t);
            let request = time_round_request(&archive, &[], Digest::Sha384).unwrap();
            let tokens = [4, 5].map(|byte| request.sign(at, 1, &key(byte)).unwrap()).into();
            verify(&append_time_round(&archive, &request, tokens).unwrap(), &with_quorum(year(2028))).unwrap()
        };
        let report = round(t + 20);
        assert_eq!((&report.as_json()["firstProvenAt"], &report.as_json()["timestamps"][0]["protectedUntil"]["at"]),
                   (&json!(t + 21), &json!(t + 21)));
        assert_eq!(report.as_json()["timeDecisions"][1]["reason"], "CONTINUOUS");
        assert_eq!(round(t + 1).as_json()["preservation"], "broken");
    }

    #[test]
    fn nobody_is_the_clock_for_an_own_endorsement() {
        let input = EndorsementInput { role: EndorsementRole::Officer, replay: None, application: None, application_check: None,
                                       authority: None,
                                       reference: None, claimed_at: None };
        let mut endorsement = create_endorsement(&package(), &input, &key(4)).unwrap();
        assert!(verify(&add_endorsement(&package(), &endorsement, None).unwrap(), &options(year(2028))).is_err());
        // A forged endorsement in the name of the authority must not disable it.
        *endorsement.last_mut().unwrap() ^= 1;
        assert!(verify(&add_endorsement(&package(), &endorsement, None).unwrap(), &options(year(2028))).is_ok());
    }

    #[test]
    fn readings_are_judged_at_the_time_of_the_measurement() {
        let archive = stamp(&package(), Digest::Sha384, year(2027));
        let status = |archive: &[u8], timestamp, revoked_from| {
            let report = verify_with(archive, &options(year(2036)), &report(timestamp, revoked_from)).unwrap();
            assert_eq!(report.as_json()["unassessedReadings"], 1);
            report.as_json()["measurements"][0]["historicalStatus"].clone()
        };
        let renewed = {
            let archive = stamp(&archive, Digest::Sha384, year(2036));
            // The renewal came too late, therefore nothing is proven.
            assert_eq!(status(&archive, "2026-01-01T00:00:00Z", None), "unproven");
            archive
        };
        assert_eq!(status(&renewed, "2026-01-01T00:00:00Z", Some(year(2026))), "rejected");
        assert_eq!(status(&renewed, "2037-01-01T00:00:00Z", None), "chronologyConflict");
        let status = |timestamp| {
            let report = verify_with(&archive, &options(year(2028)), &report(timestamp, None)).unwrap();
            report.as_json()["measurements"][0]["historicalStatus"].clone()
        };
        assert_eq!(status("2026-01-01T00:00:00Z"), "supported");
        assert_eq!(status("2026-01-02T00:00:00Z"), "unproven", "not covered by the evidence");
        assert_eq!(status("2027-06-01T00:00:00Z"), "chronologyConflict");
    }

    #[test]
    fn signed_reports_are_compared_completely() {
        let now = year(2028);
        let report = verify(&stamp(&package(), Digest::Sha384, year(2027)), &options(now)).unwrap();
        let signed = report.sign(&key(6)).unwrap();
        assert!(report.is_signed_by(&signed, &public(6)));
        assert!(!report.is_signed_by(&signed, &public(5)));
        assert!(!verify(&package(), &options(now)).unwrap().is_signed_by(&signed, &public(6)));
    }
}
