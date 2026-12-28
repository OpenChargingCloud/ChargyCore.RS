/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Creates endorsements, and checks those in an archive against the keys the
//! reader has selected.

use std::collections::HashMap;

use vanaheimr_cose::CoseKey;

use crate::error::{bail, Result};
use crate::json::{self, json, Value};
use crate::model::text_enum;

use super::endorsement::{
    ApplicationCheckResult, Endorsement, EndorsementRole, EndorsementStatement, ManifestSignature, Package, ENDORSEMENT_CONTENT_TYPE,
    ENDORSEMENT_CONTEXT, MAX_ENDORSEMENT_SIZE,
};
use super::identity::{ApplicationIdentity, Software};
use super::rounds::{append_endorsement, TimeArchive};
use super::{cose, Digest};

/// The result of a verification that was repeated in this process. There is no
/// way to create one from outside, because an endorsement vouches for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayRecord {
    pub(crate) package_sha512: String,
    pub(crate) reproduced: bool,
    pub(crate) report_matches: bool,
    pub(crate) policy_matches: bool,
    pub(crate) findings_match: bool,
    /// Of the canonical report in the package.
    pub(crate) original_report_sha256: String,
    /// Of the canonical report of the repeated verification.
    pub(crate) actual_report_sha256: String,
    /// Of the policy file in the package.
    pub(crate) policy_sha256: String,
    pub(crate) manifest_signature: ManifestSignature,
    pub(crate) implementation: Software,
}

impl ReplayRecord {
    /// Whether the report and the policy are exactly those of the package.
    pub fn is_reproduced(&self) -> bool {
        self.reproduced
    }
    pub fn report_matches(&self) -> bool {
        self.report_matches
    }
    pub fn policy_matches(&self) -> bool {
        self.policy_matches
    }
    /// Whether the reports are equal, no matter which software wrote them.
    pub fn findings_match(&self) -> bool {
        self.findings_match
    }
}

/// What the signer of an endorsement says.
#[derive(Debug, Clone)]
pub struct EndorsementInput<'a> {
    pub role: EndorsementRole,
    /// The repeated verification. `None` states that there was none.
    pub replay: Option<&'a ReplayRecord>,
    /// Describes the application that repeated the verification.
    pub application: Option<&'a Value>,
    pub application_check: Option<ApplicationCheck<'a>>,
    /// For example the calibration authority.
    pub authority: Option<&'a str>,
    /// For example a file number.
    pub reference: Option<&'a str>,
    /// Unix milliseconds.
    pub claimed_at: Option<i64>,
}

/// The application the package names, compared with published releases.
#[derive(Debug, Clone)]
pub struct ApplicationCheck<'a> {
    pub result: ApplicationCheckResult,
    /// Exactly for a known release.
    pub release: Option<&'a Value>,
    /// Where the list of releases is published.
    pub reference_uri: &'a str,
    /// The list itself. The endorsement contains its digest.
    pub reference_document: &'a [u8],
}

/// What would be signed.
pub fn preview_endorsement(archive: &[u8], input: &EndorsementInput<'_>) -> Result<Endorsement> {
    let archive = TimeArchive::read(archive)?;
    let mut package = Package::new(archive.serial.package());
    let package_digest = package.digest(Digest::Sha512).to_string();
    let replay = match input.replay {
        None if input.application.is_some() => bail!("Only replayed endorsements describe an application"),
        None => None,
        Some(replay) if package_digest.strip_prefix("SHA-512:") != Some(&replay.package_sha512) => {
            bail!("Replay this exact evidence package locally before endorsing it as replayed");
        }
        Some(replay) => {
            let application = input.application.map(|value| ApplicationIdentity::new(value, &replay.implementation)).transpose()?;
            let label = |sha256: &str| format!("{}:{sha256}", Digest::Sha256);
            Some(json!({
                "reproduced": replay.reproduced, "reportMatches": replay.report_matches, "policyMatches": replay.policy_matches,
                "findingsMatch": replay.findings_match, "originalReportDigest": label(&replay.original_report_sha256),
                "actualReportDigest": label(&replay.actual_report_sha256), "archivedPolicyDigest": label(&replay.policy_sha256),
                "manifestSignature": replay.manifest_signature.as_str(), "implementation": replay.implementation.to_json(),
                "application": application.as_ref().map(ApplicationIdentity::as_json),
            }))
        }
    };
    let application_check = input.application_check.as_ref().map(|check| {
        let mut release = check.release.cloned();
        if let Some(Value::Object(release)) = &mut release {
            release.entry("commit").or_insert(Value::Null);
            release.entry("artifacts").or_insert_with(|| json!([]));
        }
        json!({ "result": check.result.as_str(), "release": release,
                "reference": { "uri": check.reference_uri, "digest": Digest::Sha512.labelled(check.reference_document) } })
    });
    let statement = if replay.is_some() { EndorsementStatement::Replayed } else { EndorsementStatement::Acknowledged };
    let endorsement = Endorsement::new(&json!({
        "@context": ENDORSEMENT_CONTEXT, "packageDigest": package_digest, "role": input.role.as_str(), "statement": statement.as_str(),
        "replay": replay, "applicationCheck": application_check, "authority": input.authority, "reference": input.reference,
        "claimedAt": input.claimed_at,
    }))?;
    package.check(&endorsement)?;
    Ok(endorsement)
}

/// The signed endorsement, without adding it to the archive.
pub fn create_endorsement(archive: &[u8], input: &EndorsementInput<'_>, key: &CoseKey) -> Result<Vec<u8>> {
    let signed = cose::sign(&preview_endorsement(archive, input)?.to_bytes()?, key, ENDORSEMENT_CONTENT_TYPE)?;
    if signed.len() > MAX_ENDORSEMENT_SIZE {
        bail!("Evidence endorsement exceeds {MAX_ENDORSEMENT_SIZE} bytes; list fewer application artifacts");
    }
    Ok(signed)
}

/// Adds a signed endorsement. An endorsement that refuses the findings needs
/// the `report` its signer obtained. Whether the signer can be trusted is not
/// checked here.
pub fn add_endorsement(archive: &[u8], endorsement: &[u8], report: Option<&Value>) -> Result<Vec<u8>> {
    append_endorsement(archive, endorsement, report.map(json::canonical).as_deref().map(str::as_bytes))
}

text_enum! {
    /// Whether an endorsement comes from someone the reader trusts in this role.
    EndorsementSignature {
        Verified = "verified", UnknownSigner = "unknownSigner", InvalidSignature = "invalidSignature", RoleMismatch = "roleMismatch",
    }
}

#[derive(Debug, Clone)]
pub struct EndorsementAssessment {
    /// Among all entries of the archive, serial ones first.
    pub position: usize,
    pub key_id: String,
    pub signature: EndorsementSignature,
    /// `None` unless the signature is valid.
    pub algorithm: Option<&'static str>,
    /// What the signer says. Nothing but a claim unless the signature is verified.
    pub claim: Endorsement,
    /// The report the signer obtained, exactly the one the claim refers to.
    pub report: Option<Value>,
    /// The serial time stamps that prove the endorsement existed, by index.
    pub covering_timestamps: Vec<usize>,
    /// The time rounds that do.
    pub covering_time_rounds: Vec<usize>,
}

impl EndorsementAssessment {
    pub fn to_json(&self) -> Value {
        json!({
            "position": self.position, "keyId": self.key_id, "signature": self.signature.as_str(), "algorithm": self.algorithm,
            "claim": self.claim.as_json(), "report": self.report, "coveringTimestamps": self.covering_timestamps,
            "coveringTimeRounds": self.covering_time_rounds,
        })
    }
}

/// `endorsers` are the keys the reader trusts in a role. `read_report` checks
/// the text of a verification report and returns it.
// Becomes public together with the reader for reports.
#[allow(dead_code)]
pub(crate) fn verify_endorsements(archive: &[u8], endorsers: &[(EndorsementRole, CoseKey)],
                                  read_report: impl Fn(&str) -> Result<Value>) -> Result<Vec<EndorsementAssessment>> {
    let mut trusted: HashMap<String, (&CoseKey, Vec<EndorsementRole>)> = HashMap::new();
    for (role, key) in endorsers {
        if key.algorithm.is_none() {
            bail!("Endorser trust requires an explicit COSE algorithm");
        }
        let (_, roles) = trusted.entry(cose::key_id(key)?).or_insert((key, Vec::new()));
        if roles.contains(role) {
            bail!("Repeated endorser trust entry");
        }
        roles.push(*role);
    }
    let archive = TimeArchive::read(archive)?;
    let serial = archive.serial.log.entries.len();
    // A time round covers the whole serial archive before it.
    let all = archive.serial.log.endorsements.iter().map(|e| (e, false)).chain(archive.log.endorsements.iter().map(|e| (e, true)));
    all.map(|(stored, after_rounds)| {
        let envelope = &stored.envelope;
        let (signature, algorithm) = match trusted.get(&envelope.key_id) {
            None => (EndorsementSignature::UnknownSigner, None),
            Some((key, roles)) => match cose::verify(&envelope.bytes, key, ENDORSEMENT_CONTENT_TYPE) {
                None => (EndorsementSignature::InvalidSignature, None),
                Some(verified) if envelope.endorsement.role().is_some_and(|role| roles.contains(&role)) => {
                    (EndorsementSignature::Verified, Some(verified.algorithm))
                }
                Some(verified) => (EndorsementSignature::RoleMismatch, Some(verified.algorithm)),
            },
        };
        let later = |positions: &mut dyn Iterator<Item = usize>| {
            positions.enumerate().filter(|(_, position)| *position > stored.position).map(|(i, _)| i).collect::<Vec<_>>()
        };
        Ok(EndorsementAssessment {
            position: if after_rounds { serial + stored.position } else { stored.position },
            key_id: envelope.key_id.clone(), signature, algorithm, claim: envelope.endorsement.clone(),
            report: stored.report.as_deref().map(|report| read_stored_report(report, &read_report)).transpose()?,
            covering_timestamps: match after_rounds {
                true => Vec::new(),
                false => later(&mut archive.serial.timestamps.iter().map(|stamp| stamp.position)),
            },
            covering_time_rounds: match after_rounds {
                true => later(&mut archive.rounds.iter().map(|round| round.position)),
                false => (0..archive.rounds.len()).collect(),
            },
        })
    }).collect()
}

fn read_stored_report(bytes: &[u8], read: impl Fn(&str) -> Result<Value>) -> Result<Value> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        if let Some(report) = read(text).ok().filter(|report| json::canonical(report) == text) {
            return Ok(report);
        }
    }
    bail!("Invalid replayed report: expected a canonical verification report")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::testing::{key, package, public};
    use crate::audit::{append_time_round, append_timestamp, time_round_request, timestamp_request};

    fn replay(package: &[u8]) -> ReplayRecord {
        let sha256 = |text: &str| Digest::Sha256.hex(text.as_bytes());
        ReplayRecord {
            package_sha512: Digest::Sha512.hex(package), reproduced: true, report_matches: true, policy_matches: true, findings_match: true,
            original_report_sha256: sha256("{}"), actual_report_sha256: sha256("{}"), policy_sha256: sha256("policy"),
            manifest_signature: ManifestSignature::Verified, implementation: Software::this(),
        }
    }

    fn input(role: EndorsementRole) -> EndorsementInput<'static> {
        EndorsementInput { role, replay: None, application: None, application_check: None, authority: Some("Eichamt"), reference: None,
                           claimed_at: Some(1_700_000_000_000) }
    }

    fn verify(archive: &[u8], endorsers: &[(EndorsementRole, CoseKey)]) -> Result<Vec<EndorsementAssessment>> {
        verify_endorsements(archive, endorsers, json::parse)
    }

    #[test]
    fn endorsements_state_what_the_signer_did() {
        let package = package();
        let replay = replay(&package);
        let replayed = EndorsementInput { replay: Some(&replay), ..input(EndorsementRole::Service) };
        let claim = preview_endorsement(&package, &replayed).unwrap();
        assert!(claim.is_replay());
        assert_eq!(claim.as_json()["replay"]["implementation"]["name"], "ChargyCore.RS");
        assert!(preview_endorsement(&package, &input(EndorsementRole::Service)).is_err(), "a service has to repeat the verification");

        let application = json!({ "application": { "name": "App", "version": "1" }, "runtime": { "kind": "browser" } });
        let described = EndorsementInput { application: Some(&application), ..replayed.clone() };
        assert!(preview_endorsement(&package, &described).is_ok());
        assert!(preview_endorsement(&package, &EndorsementInput { replay: None, role: EndorsementRole::Officer, ..described }).is_err());

        let other = ReplayRecord { package_sha512: "0".repeat(128), ..replay.clone() };
        assert!(preview_endorsement(&package, &EndorsementInput { replay: Some(&other), ..replayed.clone() }).is_err());
        let check = ApplicationCheck { result: ApplicationCheckResult::UnknownRelease, release: None,
                                       reference_uri: "https://example.org/r", reference_document: b"" };
        // The package does not name an application.
        assert!(preview_endorsement(&package, &EndorsementInput { application_check: Some(check), ..replayed }).is_err());
    }

    #[test]
    fn signers_are_trusted_by_key_and_role() {
        use {EndorsementRole as Role, EndorsementSignature as Signature};
        let package = package();
        let archive = add_endorsement(&package, &create_endorsement(&package, &input(Role::Officer), &key(5)).unwrap(), None).unwrap();
        let signature = |endorsers: &[(Role, CoseKey)]| verify(&archive, endorsers).unwrap()[0].signature;
        assert_eq!(signature(&[]), Signature::UnknownSigner);
        assert_eq!(signature(&[(Role::Officer, public(4))]), Signature::UnknownSigner);
        assert_eq!(signature(&[(Role::Service, public(5))]), Signature::RoleMismatch);
        assert_eq!(signature(&[(Role::Service, public(5)), (Role::Officer, public(5))]), Signature::Verified);
        assert!(verify(&archive, &[(Role::Officer, public(5)), (Role::Officer, public(5))]).is_err());

        // The key identifier alone proves nothing.
        let mut forged = create_endorsement(&package, &input(Role::Officer), &key(5)).unwrap();
        *forged.last_mut().unwrap() ^= 1;
        let archive = add_endorsement(&package, &forged, None).unwrap();
        let assessment = &verify(&archive, &[(Role::Officer, public(5))]).unwrap()[0];
        assert_eq!((assessment.signature, assessment.algorithm), (Signature::InvalidSignature, None));
    }

    #[test]
    fn later_time_evidence_covers_an_endorsement() {
        let package = package();
        let endorse = |archive: &[u8], byte| {
            add_endorsement(archive, &create_endorsement(archive, &input(EndorsementRole::Officer), &key(byte)).unwrap(), None).unwrap()
        };
        let round = |archive: &[u8]| {
            let request = time_round_request(archive, &[], Digest::Sha384).unwrap();
            append_time_round(archive, &request, vec![request.sign(2000, 1, &key(4)).unwrap()]).unwrap()
        };
        let archive = endorse(&package, 5);
        let archive = append_timestamp(&archive,
                                       &timestamp_request(&archive, Digest::Sha384).unwrap().sign(1000, &key(4)).unwrap()).unwrap();
        let archive = round(&endorse(&archive, 6));
        let archive = round(&endorse(&archive, 7));
        let covered: Vec<_> = verify(&archive, &[]).unwrap().into_iter()
            .map(|e| (e.position, e.covering_timestamps, e.covering_time_rounds)).collect();
        assert_eq!(covered, [(0, vec![0], vec![0, 1]), (2, vec![], vec![0, 1]), (4, vec![], vec![1])]);
    }

    #[test]
    fn refusals_carry_their_report() {
        let package = package();
        let report = json!({ "result": "other" });
        let refusal = ReplayRecord { reproduced: false, report_matches: false, findings_match: false,
                                     actual_report_sha256: Digest::Sha256.hex(json::canonical(&report).as_bytes()), ..replay(&package) };
        let input = EndorsementInput { replay: Some(&refusal), ..input(EndorsementRole::Service) };
        let endorsement = create_endorsement(&package, &input, &key(5)).unwrap();
        assert!(add_endorsement(&package, &endorsement, None).is_err());
        assert!(add_endorsement(&package, &endorsement, Some(&json!({}))).is_err());
        let archive = add_endorsement(&package, &endorsement, Some(&report)).unwrap();
        assert_eq!(verify(&archive, &[]).unwrap()[0].report, Some(report));
        assert!(verify_endorsements(&archive, &[], |_| bail!("no report")).is_err());
    }
}
