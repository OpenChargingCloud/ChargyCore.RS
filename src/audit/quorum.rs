/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Decides which time the rounds of an archive prove: the time enough
//! independent holders agree on, as long as nothing they relied on failed
//! before the next round took over.

use std::collections::{HashMap, HashSet};

use vanaheimr_cose::CoseKey;

use crate::error::{bail, Error, Result};
use crate::json::{self, compare_utf16, json, JsonExt, Value};
use crate::model::text_enum;

use super::fields::{is_trimmed, MAX_TEXT};
use super::policy::{AlgorithmStatus, PolicyTimeline, Preservation};
use super::rfc3161::TsaCertificate;
use super::rounds::{time_targets, verify_cose_token, TimeArchive, TimeRound, TimeTarget, TimeToken, TokenFormat};
use super::{cose, ConfirmedTime, Digest};

const MAX_REQUIRED: usize = 32;
const MAX_AUTHORITIES: usize = 256;
const MAX_UNCERTAINTY_MS: i64 = 86_400_000;

/// Who has to confirm a time, and how exactly.
#[derive(Debug, Clone)]
pub struct TimeQuorum {
    /// How many different holders have to agree.
    pub required: usize,
    pub max_uncertainty_ms: i64,
    pub authorities: Vec<TimeAuthority>,
}

/// A time authority the reader has selected.
#[derive(Debug, Clone)]
pub struct TimeAuthority {
    pub key_id: String,
    /// The organisation behind it. Several authorities of one holder count once.
    pub holder: String,
    /// The certificate and the policy identifier of an RFC 3161 authority. The
    /// key of a COSE authority has to be among the selected time keys instead.
    pub rfc3161: Option<(TsaCertificate, String)>,
}

text_enum! {
    /// Why a time round has its status.
    RoundReason {
        QuorumMet = "QUORUM_MET", TimeConflict = "TIME_CONFLICT", ExcessiveUncertainty = "EXCESSIVE_UNCERTAINTY",
        FutureTime = "FUTURE_TIME", NotYetSettled = "NOT_YET_SETTLED", InsufficientHolders = "INSUFFICIENT_HOLDERS",
        ProtectionGap = "PROTECTION_GAP", IncompleteHistory = "INCOMPLETE_HISTORY", RoundOrder = "ROUND_ORDER",
    }
}

struct Vote<'a> {
    token: &'a TimeToken,
    holder: &'a str,
    time: ConfirmedTime,
}

struct AssessedVote<'a> {
    holder: &'a str,
    time: &'a ConfirmedTime,
    status: Preservation,
    json: Value,
}

impl Vote<'_> {
    /// Over the period in which this vote has to protect the archive.
    fn assess(&self, timeline: &PolicyTimeline, hash: Digest, until: i64) -> AssessedVote<'_> {
        let start = self.time.issued_at - self.time.uncertainty_ms;
        let [earliest, protected] = [start, until].map(|at| timeline.assess(self.time.algorithm, Some(&self.token.key_id), at, None));
        let status = |digest: Digest| [start, until].map(|at| timeline.algorithm_at(digest.as_str(), at));
        let hashes = status(hash);
        // The authority signs a SHA-256 digest whatever it was asked for.
        let cms = (self.token.format == TokenFormat::Rfc3161).then(|| status(Digest::Sha256));
        let algorithms: Vec<_> = [earliest.algorithm, protected.algorithm].into_iter().chain(hashes)
            .chain(cms.into_iter().flatten()).collect();
        let status = Preservation::of(&algorithms, &[earliest.key, protected.key]);
        let cms = |i: usize| cms.map(|cms: [AlgorithmStatus; 2]| cms[i].as_str());
        let json = json!({
            "keyId": self.token.key_id, "holder": self.holder, "format": self.token.format.as_str(),
            "tokenSha512": Digest::Sha512.hex(&self.token.bytes), "issuedAt": self.time.issued_at,
            "uncertaintyMs": self.time.uncertainty_ms, "algorithm": self.time.algorithm, "serial": self.time.serial,
            "earliest": earliest.to_json(), "protectedUntil": protected.to_json(),
            "hashAtIssue": hashes[0].as_str(), "hashAtHandover": hashes[1].as_str(), "cmsHashAtIssue": cms(0), "cmsHashAtHandover": cms(1),
            "status": status.as_str(),
        });
        AssessedVote { holder: self.holder, time: &self.time, status, json }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AssessedRound {
    pub targets: Vec<TimeTarget>,
    /// The archive existed at the latest at `upper`.
    pub lower: i64,
    pub upper: i64,
    pub status: Preservation,
    pub reason: RoundReason,
    pub json: Value,
}

fn holders<'a>(votes: impl Iterator<Item = &'a AssessedVote<'a>>) -> Vec<&'a str> {
    let mut holders: Vec<_> = votes.map(|vote| vote.holder).collect();
    holders.sort_by(|a, b| compare_utf16(a, b));
    holders.dedup();
    holders
}

fn assess_round(round: &TimeRound, raw: &[u8], votes: &[Vote<'_>], timeline: &PolicyTimeline, quorum: &TimeQuorum, now: i64,
                next: Option<&AssessedRound>) -> AssessedRound {
    let hash = round.request.hash;
    let votes: Vec<_> = votes.iter().map(|vote| vote.assess(timeline, hash, next.map_or(now, |next| next.upper))).collect();
    let eligible = || votes.iter().filter(|vote| vote.status.is_supported());
    let eligible_holders = holders(eligible());
    let considered: Vec<_> = if eligible_holders.len() >= quorum.required { eligible().collect() } else { votes.iter().collect() };
    let starts = || considered.iter().map(|vote| vote.time.issued_at - vote.time.uncertainty_ms);
    let ends = || considered.iter().map(|vote| vote.time.issued_at + vote.time.uncertainty_ms);
    // That all intervals overlap only shows that nobody is wrong. What is
    // proven is the outer envelope, even if they overlap in just 1 ms.
    let (lower, upper) = (starts().min().unwrap_or_default(), ends().max().unwrap_or_default());
    let enough = |accept: fn(&Preservation) -> bool| holders(votes.iter().filter(|vote| accept(&vote.status))).len() >= quorum.required;
    let (status, reason) = if considered.iter().any(|vote| vote.time.uncertainty_ms > quorum.max_uncertainty_ms) {
        (Preservation::Unproven, RoundReason::ExcessiveUncertainty)
    } else if considered.iter().any(|vote| vote.time.issued_at > now) {
        (Preservation::Broken, RoundReason::FutureTime)
    } else if starts().max() > ends().min() {
        (Preservation::Broken, RoundReason::TimeConflict)
    } else if next.is_some_and(|next| upper >= next.lower) {
        (Preservation::Broken, RoundReason::RoundOrder)
    } else if upper > now {
        // Too fresh to prove anything, but not wrong.
        (Preservation::Unproven, RoundReason::NotYetSettled)
    } else if !enough(|_| true) {
        (Preservation::Unproven, RoundReason::InsufficientHolders)
    } else if !enough(|status| *status != Preservation::Broken) {
        (Preservation::Broken, RoundReason::ProtectionGap)
    } else if !enough(|status| status.is_supported()) {
        (Preservation::Unproven, RoundReason::IncompleteHistory)
    } else if !enough(|status| *status == Preservation::Preserved) {
        (Preservation::RenewalRequired, RoundReason::QuorumMet)
    } else {
        (Preservation::Preserved, RoundReason::QuorumMet)
    };
    let targets = round.request.targets.clone();
    let json = json!({
        "hash": hash.as_str(), "targets": targets.iter().map(TimeTarget::to_json).collect::<Vec<_>>(),
        "roundSha512": Digest::Sha512.hex(raw),
        "votes": votes.iter().map(|vote| vote.json.clone()).collect::<Vec<_>>(), "holders": eligible_holders,
        "lower": lower, "upper": upper, "status": status.as_str(), "reason": reason.as_str(),
    });
    AssessedRound { targets, lower, upper, status, reason, json }
}

struct Authorities<'a> {
    pins: HashMap<&'a str, &'a TimeAuthority>,
    keys: HashMap<String, &'a CoseKey>,
    policy: Value,
}

/// No key may count twice, and none may belong to a producer of the evidence.
fn check_authorities<'a>(quorum: &'a TimeQuorum, time_keys: &'a [CoseKey], producers: &[&CoseKey]) -> Result<Authorities<'a>> {
    if !(1..=MAX_REQUIRED).contains(&quorum.required) || !(0..=MAX_UNCERTAINTY_MS).contains(&quorum.max_uncertainty_ms)
        || quorum.authorities.len() > MAX_AUTHORITIES
    {
        bail!("Invalid time quorum policy");
    }
    let keys = time_keys.iter().map(|key| Ok((cose::key_id(key)?, key))).collect::<Result<HashMap<_, _>>>()?;
    let mut used = producers.iter().map(|key| Ok(key.public_key_bytes()?)).collect::<Result<HashSet<_>>>()?;
    let mut pins = HashMap::new();
    let mut policy = Vec::new();
    for authority in &quorum.authorities {
        if !is_trimmed(&authority.holder, MAX_TEXT) || pins.insert(authority.key_id.as_str(), authority).is_some() {
            bail!("Invalid or ambiguous time authority");
        }
        let public_key = match (&authority.rfc3161, keys.get(&authority.key_id)) {
            (Some((certificate, policy)), None) if !policy.is_empty()
                && certificate.key_id() == authority.key_id => certificate.key_bytes().to_vec(),
            (Some(_), _) => bail!("Invalid TSA certificate pin"),
            (None, Some(key)) => key.public_key_bytes()?,
            (None, None) => bail!("Missing pinned COSE time key"),
        };
        if !used.insert(public_key) {
            bail!("Repeated or non-independent time key");
        }
        policy.push(json!({
            "keyId": authority.key_id, "holder": authority.holder,
            "certificateSha256": authority.rfc3161.as_ref().map(|(certificate, _)| certificate.sha256()),
            "policyOid": authority.rfc3161.as_ref().map(|(_, policy)| policy),
        }));
    }
    if quorum.authorities.iter().map(|authority| &authority.holder).collect::<HashSet<_>>().len() < quorum.required {
        bail!("Unreachable time quorum");
    }
    let policy = json!({ "required": quorum.required, "maxUncertaintyMs": quorum.max_uncertainty_ms, "authorities": policy });
    Ok(Authorities { pins, keys, policy })
}

/// What a report says about the rounds of an archive.
#[derive(Debug, Clone)]
pub(crate) struct TimeEvidence {
    pub policy: Value,
    pub rounds: Vec<AssessedRound>,
}

pub(crate) fn verify_time_rounds(archive: &TimeArchive, timeline: &PolicyTimeline, quorum: &TimeQuorum, time_keys: &[CoseKey],
                                 producers: &[&CoseKey], now: i64) -> Result<TimeEvidence> {
    let authorities = check_authorities(quorum, time_keys, producers)?;
    let mut rounds: Vec<AssessedRound> = Vec::new();
    // Backwards: a round has to protect the archive until the next one is
    // proven to exist.
    for round in archive.rounds.iter().rev() {
        let data = round.request.to_bytes();
        let votes = round.tokens.iter().map(|token| {
            let authority = authorities.pins.get(token.key_id.as_str()).ok_or_else(|| Error::new("Unknown time authority"))?;
            let time = match (token.format, &authority.rfc3161) {
                (TokenFormat::Rfc3161, Some((certificate, policy))) => {
                    let stamp = certificate.verify(&token.bytes, &data, policy)?;
                    if stamp.hash != round.request.hash {
                        bail!("Wrong TSA digest");
                    }
                    stamp.time
                }
                (TokenFormat::Rfc3161, None) => bail!("Unpinned TSA"),
                (TokenFormat::Cose, _) => {
                    let key = authorities.keys.get(&token.key_id).ok_or_else(|| Error::new("Missing COSE key"))?;
                    verify_cose_token(&round.request, token, key)?
                }
            };
            Ok(Vote { token, holder: &authority.holder, time })
        }).collect::<Result<Vec<_>>>()?;
        let raw = archive.log.entries.get(round.position).map(Vec::as_slice).unwrap_or_default();
        rounds.push(assess_round(round, raw, &votes, timeline, quorum, now, rounds.last()));
    }
    rounds.reverse();
    Ok(TimeEvidence { policy: authorities.policy, rounds })
}

impl TimeEvidence {
    /// The members of a report. `replay` contains the signatures and the
    /// measurements the verification has found, which the targets must be among.
    pub fn to_json(&self, preservation: Preservation, replay: &Value) -> Result<Value> {
        Ok(json!({
            "timePolicy": self.policy,
            "timePolicySha256": Digest::Sha256.hex(json::canonical(&self.policy).as_bytes()),
            "timeRounds": self.rounds.iter().map(|round| round.json.clone()).collect::<Vec<_>>(),
            "timeDecisions": self.decisions(preservation, replay)?,
        }))
    }

    fn decisions(&self, preservation: Preservation, replay: &Value) -> Result<Vec<Value>> {
        let mut claimed_times = HashMap::new();
        for row in replay.items("signatures") {
            let pointer = format!("/sessions/{}{}", row["session"], row.str_at("path").unwrap_or_default());
            claimed_times.insert(pointer, row["atEvent"]["at"].as_i64());
        }
        for row in replay.items("measurements") {
            claimed_times.insert(row.str_at("pointer").unwrap_or_default().into(), row["atMeasurement"]["at"].as_i64());
        }
        let known: HashSet<_> = time_targets(replay)?.into_iter().collect();
        let supported = preservation.is_supported();
        let first_proof = self.rounds.first().map(|round| round.upper);
        let mut decisions = Vec::new();
        for (i, round) in self.rounds.iter().enumerate() {
            decisions.push(json!({ "ruleId": "Time.Quorum", "ruleVersion": 1, "evidence": format!("/timeRounds/{i}"),
                                   "result": round.status.as_str(), "reason": round.reason.as_str() }));
            for (j, target) in round.targets.iter().enumerate() {
                if !known.contains(target) {
                    bail!("Unknown or substituted time target");
                }
                let claimed_at = claimed_times.get(&format!("/sessions/{}{}", target.session, target.path)).copied().flatten();
                let (result, reason) = match supported {
                    true if claimed_at.is_some() && claimed_at > first_proof => ("chronologyConflict", "EVENT_AFTER_PROOF"),
                    true => ("supported", "REPLAY_MATCH"),
                    false => ("unproven", "NO_CONTINUITY"),
                };
                decisions.push(json!({ "ruleId": "Time.Target", "ruleVersion": 1, "evidence": format!("/timeRounds/{i}/targets/{j}"),
                                       "claimedAt": claimed_at, "result": result, "reason": reason }));
            }
        }
        let reason = match (self.rounds.is_empty(), supported) {
            (true, _) => "NO_QUORUM_PROOF",
            (false, true) => "CONTINUOUS",
            (false, false) => "NO_CONTINUITY",
        };
        decisions.push(json!({ "ruleId": "Time.Continuity", "ruleVersion": 1, "evidence": "/preservation",
                               "result": preservation.as_str(), "reason": reason }));
        Ok(decisions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::rfc3161::tests::{POLICY, RSA_TSA};
    use crate::audit::testing::{key, package, public, timeline, year};
    use crate::audit::{append_time_round, time_round_request};

    fn authority(key: &CoseKey, holder: &str) -> TimeAuthority {
        TimeAuthority { key_id: cose::key_id(key).unwrap(), holder: holder.into(), rfc3161: None }
    }

    /// Key 6 is another key of the holder of key 4.
    fn quorum(required: usize) -> TimeQuorum {
        let authorities = [(4, "A"), (5, "B"), (6, "A")].map(|(byte, holder)| authority(&key(byte), holder)).into();
        TimeQuorum { required, max_uncertainty_ms: 2000, authorities }
    }

    fn round(archive: &[u8], votes: &[(u8, i64, i64)]) -> Vec<u8> {
        let request = time_round_request(archive, &[], Digest::Sha384).unwrap();
        let tokens = votes.iter().map(|(byte, at, uncertainty)| request.sign(*at, *uncertainty, &key(*byte)).unwrap()).collect();
        append_time_round(archive, &request, tokens).unwrap()
    }

    fn verify(archive: &[u8], quorum: &TimeQuorum, now: i64) -> Result<Vec<AssessedRound>> {
        let keys = [4, 5, 6].map(public);
        let archive = TimeArchive::read(archive)?;
        Ok(verify_time_rounds(&archive, &timeline(json!([])), quorum, &keys, &[&public(3)], now)?.rounds)
    }

    #[test]
    fn independent_holders_have_to_agree() {
        let (t, now) = (year(2027), year(2029));
        use {Preservation as P, RoundReason as R};
        for (votes, expected) in [
            (vec![(4, t, 10), (5, t + 5, 10)], (P::Preserved, R::QuorumMet)),
            (vec![(4, t, 1), (6, t, 1)], (P::Unproven, R::InsufficientHolders)),
            (vec![(4, t, 10), (5, t + 21, 10)], (P::Broken, R::TimeConflict)),
            (vec![(4, t, 10), (5, t, 2001)], (P::Unproven, R::ExcessiveUncertainty)),
            (vec![(4, t, 10), (5, now + 1000, 1)], (P::Broken, R::FutureTime)),
            (vec![(4, now - 5, 10), (5, now - 3, 10)], (P::Unproven, R::NotYetSettled)),
        ] {
            let rounds = verify(&round(&package(), &votes), &quorum(2), now).unwrap();
            assert_eq!((rounds[0].status, rounds[0].reason), expected, "{votes:?}");
        }
        let rounds = verify(&round(&package(), &[(4, t, 10), (5, t + 5, 10)]), &quorum(2), now).unwrap();
        assert_eq!((rounds[0].lower, rounds[0].upper, &rounds[0].json["holders"]), (t - 10, t + 15, &json!(["A", "B"])));
    }

    #[test]
    fn a_later_round_takes_over_before_the_algorithms_fail() {
        // ES384 is deprecated from 2030 and forbidden from 2035.
        let first = round(&package(), &[(4, year(2027), 10)]);
        let status = |archive: &[u8], now| verify(archive, &quorum(1), now).unwrap().iter().map(|round| round.status).collect::<Vec<_>>();
        assert_eq!(status(&first, year(2031)), [Preservation::RenewalRequired]);
        assert_eq!(status(&first, year(2036)), [Preservation::Broken]);
        assert_eq!(status(&round(&first, &[(5, year(2029), 10)]), year(2036)), [Preservation::Preserved, Preservation::Broken]);
        let overlapping = verify(&round(&first, &[(5, year(2027) + 15, 10)]), &quorum(1), year(2028)).unwrap();
        assert_eq!(overlapping[0].reason, RoundReason::RoundOrder);
    }

    #[test]
    fn authorities_must_be_selected_and_independent() {
        let archive = round(&package(), &[(4, year(2027), 0), (5, year(2027), 0)]);
        let verify = |quorum: &TimeQuorum| verify(&archive, quorum, year(2029));
        assert!(verify(&quorum(2)).is_ok());
        assert!(verify(&quorum(0)).is_err());
        assert!(verify(&quorum(3)).is_err(), "unreachable");
        for change in [
            |list: &mut Vec<TimeAuthority>| _ = list.remove(0),
            |list: &mut Vec<TimeAuthority>| list.push(list[0].clone()),
            |list: &mut Vec<TimeAuthority>| list.push(authority(&key(7), "C")),
            |list: &mut Vec<TimeAuthority>| list[1].holder = " B".into(),
            |list: &mut Vec<TimeAuthority>| list[1].rfc3161 = Some((TsaCertificate::parse(RSA_TSA).unwrap(), POLICY.into())),
        ] {
            let mut quorum = quorum(1);
            change(&mut quorum.authorities);
            assert!(verify(&quorum).is_err());
        }
        let producer = verify_time_rounds(&TimeArchive::read(&archive).unwrap(), &timeline(json!([])), &quorum(1), &[4, 5, 6].map(public),
                                          &[&public(5)], year(2029));
        assert!(producer.is_err());
    }

    #[test]
    fn rfc3161_and_cose_count_equally() {
        let certificate = TsaCertificate::parse(RSA_TSA).unwrap();
        let key_id = certificate.key_id();
        let package = package();
        let request = time_round_request(&package, &[], Digest::Sha384).unwrap();
        assert_eq!(request.to_bytes(), include_bytes!("../../tests/fixtures/time/request.json"));
        let token = include_bytes!("../../tests/fixtures/time/response.tsr").to_vec();
        let at = certificate.verify(&token, &request.to_bytes(), POLICY).unwrap().time.issued_at;
        let tokens = vec![TimeToken { format: TokenFormat::Rfc3161, key_id: key_id.clone(), bytes: token },
                          request.sign(at, 1, &key(4)).unwrap()];
        let archive = TimeArchive::read(&append_time_round(&package, &request, tokens).unwrap()).unwrap();
        let mut quorum = quorum(2);
        quorum.authorities.push(TimeAuthority { key_id: key_id.clone(), holder: "TSA".into(),
                                                rfc3161: Some((certificate, POLICY.into())) });
        let timeline = timeline(json!([{ "keyId": key_id, "validFrom": 0, "validUntil": year(2060), "revokedFrom": null,
                                         "checkedThrough": year(2050) }]));
        let evidence = verify_time_rounds(&archive, &timeline, &quorum, &[4, 5, 6].map(public), &[&public(3)], year(2029)).unwrap();
        assert_eq!((evidence.rounds[0].upper, &evidence.rounds[0].json["holders"]), (at + 501, &json!(["A", "TSA"])));
        assert_eq!(evidence.rounds[0].json["votes"][0]["cmsHashAtIssue"], "acceptable");
        assert_eq!(evidence.policy["authorities"][3]["policyOid"], POLICY);
    }

    #[test]
    fn targets_are_compared_with_the_replayed_evidence() {
        let row = json!({ "session": 0, "path": "/measurements/0", "signature": "validSignature", "payloadSha256": "0".repeat(64),
                          "role": "meter", "profile": null, "atEvent": { "at": 100 } });
        let replay = json!({ "signatures": [row], "measurements": [] });
        let evidence = |targets: Vec<TimeTarget>| {
            let json = json!({ "roundSha512": "" });
            let round = AssessedRound { targets, lower: 40, upper: 50, status: Preservation::Preserved, reason: RoundReason::QuorumMet,
                                        json };
            TimeEvidence { policy: Value::Null, rounds: vec![round] }
        };
        let targets = time_targets(&replay).unwrap();
        let decisions = evidence(targets.clone()).decisions(Preservation::Preserved, &replay).unwrap();
        let reasons: Vec<_> = decisions.iter().map(|decision| decision["reason"].as_str().unwrap()).collect();
        assert_eq!(reasons, ["QUORUM_MET", "EVENT_AFTER_PROOF", "EVENT_AFTER_PROOF", "CONTINUOUS"]);
        let decisions = evidence(targets.clone()).decisions(Preservation::Broken, &replay).unwrap();
        assert_eq!(decisions[1]["result"], "unproven");
        let forged = TimeTarget { sha256: "f".repeat(64), ..targets[0].clone() };
        assert!(evidence(vec![forged]).decisions(Preservation::Preserved, &replay).is_err());
    }
}
