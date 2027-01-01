/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Rounds of time stamps: several independent authorities confirm the same
//! archive, so that no single one has to be trusted. A round names what it
//! dates, and an authority answers with COSE or with RFC 3161.

use std::collections::HashSet;

use vanaheimr_cose::CoseKey;

use crate::bytes::{from_hex, to_hex};
use crate::error::{bail, Error, Result};
use crate::json::{self, json, JsonExt, Value};
use crate::model::text_enum;

use super::endorsement::Package;
use super::fields::{count, exact, instant, is_instant, is_lower_hex};
use super::log::{slots, Log, Slot};
use super::timestamps::{check_hash, TimestampArchive, MAX_TOKEN_SIZE};
use super::{archive, cose, from_cbor, to_cbor, Digest};

const CONTEXT: &str = "https://open.charging.cloud/contexts/evqi/timeRound/v1";
const CONTENT_TYPE: &str = "application/vnd.openchargingcloud.evqi-time-round+cbor";
const BASE_PATH: &str = "base.vepl";
const MAX_ROUNDS: usize = 64;
const MAX_ENDORSEMENTS: usize = 64;
const MAX_ROUND_SIZE: usize = 8 * 1024 * 1024;
const MAX_TARGETS: usize = 4096;
const MAX_TARGET_PATH: usize = 256;
const MAX_TOKENS: usize = 32;

fn time_path(position: usize) -> String {
    format!("rounds/{:04}.json", position + 1)
}

text_enum! {
    /// What the time of a round is about.
    TimeTargetKind { Reading = "reading", Event = "event", Signature = "signature" }
}
text_enum! {
    /// How an authority confirms the time.
    TokenFormat { Cose = "cose", Rfc3161 = "rfc3161" }
}

/// A part of the evidence that a time round dates. Only a claim until the
/// verification finds the same digest at this path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TimeTarget {
    pub kind: TimeTargetKind,
    pub session: u64,
    /// Below the session, starting with a slash.
    pub path: String,
    pub sha256: String,
}

impl TimeTarget {
    fn from_json(json: &Value) -> Option<Self> {
        Some(Self {
            kind: json.str_at("kind")?.parse().ok()?,
            session: count(json.get("session"))?,
            path: json.str_at("path")?.into(),
            sha256: json.str_at("sha256")?.into(),
        })
    }

    pub fn to_json(&self) -> Value {
        json!({ "kind": self.kind.as_str(), "session": self.session, "path": self.path, "sha256": self.sha256 })
    }
}

/// All targets a [long-term verification](super::LongTermReport) has checked.
pub fn time_targets(report: &Value) -> Result<Vec<TimeTarget>> {
    let mut targets = Vec::new();
    for row in report.items("measurements") {
        let pointer = row.str_at("pointer").and_then(|pointer| pointer.strip_prefix("/sessions/")?.split_once('/'));
        let Some((Ok(session), path)) = pointer.map(|(session, path)| (session.parse(), path)) else { bail!("Invalid OCMF target path") };
        let sha256 = row.str_at("documentSha256").unwrap_or_default();
        targets.extend([TimeTargetKind::Reading, TimeTargetKind::Signature]
            .map(|kind| TimeTarget { kind, session, path: format!("/{path}"), sha256: sha256.into() }));
    }
    for row in report.items("signatures") {
        let (Some("validSignature"), Some(sha256)) = (row.str_at("signature"), row.str_at("payloadSha256")) else { continue };
        let session = count(row.get("session")).unwrap_or_default();
        let is_reading = row.str_at("role") == Some("meter") || row.str_at("profile") == Some("measurement");
        targets.extend([TimeTargetKind::Signature, if is_reading { TimeTargetKind::Reading } else { TimeTargetKind::Event }]
            .map(|kind| TimeTarget { kind, session, path: row.str_at("path").unwrap_or_default().into(), sha256: sha256.into() }));
    }
    Ok(targets)
}

/// What the authorities of a round confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeRoundRequest {
    pub hash: Digest,
    pub base_digest: String,
    pub previous_digests: Vec<String>,
    pub targets: Vec<TimeTarget>,
}

impl TimeRoundRequest {
    pub fn from_json(json: &Value) -> Result<Self> {
        let json = exact(Some(json), &["hash", "baseDigest", "previousDigests", "targets"], "time round request")?;
        let read = || {
            let list = |key: &str| json[key].as_array();
            Some(Self {
                hash: json["hash"].as_str()?.parse().ok()?,
                base_digest: json["baseDigest"].as_str()?.into(),
                previous_digests: list("previousDigests")?.iter().map(|digest| digest.as_str().map(String::from)).collect::<Option<_>>()?,
                targets: list("targets")?.iter().map(TimeTarget::from_json).collect::<Option<_>>()?,
            })
        };
        read().ok_or_else(|| Error::new("Invalid time round request"))
    }

    pub fn to_json(&self) -> Value {
        json!({ "hash": self.hash.as_str(), "baseDigest": self.base_digest, "previousDigests": self.previous_digests,
                "targets": self.targets.iter().map(TimeTarget::to_json).collect::<Vec<_>>() })
    }

    /// The bytes an RFC 3161 authority confirms. With COSE it signs their
    /// digest together with the time.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut json = self.to_json();
        json["@context"] = json!(CONTEXT);
        json::canonical(&json).into_bytes()
    }

    fn to_payload(&self, issued_at: i64, uncertainty_ms: i64) -> Result<Vec<u8>> {
        // The two sums cannot overflow, as `&&` checks the operands first.
        if !(is_instant(issued_at) && is_instant(uncertainty_ms) && is_instant(issued_at - uncertainty_ms)
             && is_instant(issued_at + uncertainty_ms)) {
            bail!("Invalid time interval");
        }
        to_cbor(&json!({ "@context": CONTEXT, "hash": self.hash.as_str(), "digest": check_hash(self.hash)?.hex(&self.to_bytes()),
                         "issuedAt": issued_at, "uncertaintyMs": uncertainty_ms }))
    }

    /// The operation of a time authority. `issued_at` is its own trusted time in
    /// Unix milliseconds.
    pub fn sign(&self, issued_at: i64, uncertainty_ms: i64, key: &CoseKey) -> Result<TimeToken> {
        let bytes = cose::sign(&self.to_payload(issued_at, uncertainty_ms)?, key, CONTENT_TYPE)?;
        Ok(TimeToken { format: TokenFormat::Cose, key_id: cose::key_id(key)?, bytes })
    }
}

/// The answer of one time authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeToken {
    pub format: TokenFormat,
    /// Of the COSE key, or the SHA-256 digest of the public key of an RFC 3161 authority.
    pub key_id: String,
    pub bytes: Vec<u8>,
}

/// A time an authority has confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedTime {
    pub issued_at: i64,
    pub uncertainty_ms: i64,
    pub algorithm: &'static str,
    /// The number of an RFC 3161 time stamp, hexadecimal.
    pub serial: Option<String>,
}

pub(crate) fn verify_cose_token(request: &TimeRoundRequest, token: &TimeToken, key: &CoseKey) -> Result<ConfirmedTime> {
    let Some(signed) = cose::verify(&token.bytes, key, CONTENT_TYPE) else { bail!("Invalid time round signature") };
    let payload = from_cbor(&signed.payload)?;
    match (instant(payload.get("issuedAt")), instant(payload.get("uncertaintyMs"))) {
        (Some(issued_at), Some(uncertainty_ms)) if request.to_payload(issued_at, uncertainty_ms)? == signed.payload => {
            Ok(ConfirmedTime { issued_at, uncertainty_ms, algorithm: signed.algorithm, serial: None })
        }
        _ => bail!("Wrong time round commitment"),
    }
}

#[derive(Debug, Clone)]
pub(crate) struct TimeRound {
    pub request: TimeRoundRequest,
    pub tokens: Vec<TimeToken>,
    pub position: usize,
}

/// An archive with or without time rounds. Its signatures are not checked yet.
#[derive(Debug, Clone)]
pub(crate) struct TimeArchive {
    /// The archive before the first round.
    pub serial: TimestampArchive,
    pub log: Log,
    pub rounds: Vec<TimeRound>,
}

impl TimeArchive {
    pub fn read(bytes: &[u8]) -> Result<Self> {
        let files = archive::decode(bytes)?;
        let base = files.get(BASE_PATH).map_or(bytes, Vec::as_slice);
        let mut archive = Self { serial: TimestampArchive::read(base)?, log: Log::new(base.to_vec()), rounds: Vec::new() };
        if !files.contains_key(BASE_PATH) {
            return Ok(archive);
        }
        let package = archive.serial.package().to_vec();
        let mut package = Package::new(&package);
        for slot in slots(&files, time_path, MAX_ROUNDS + MAX_ENDORSEMENTS)? {
            match slot {
                Slot::Time(round) => archive.read_round(round)?,
                Slot::Endorsement(bytes, report) => archive.endorse_with(bytes, report, &mut package)?,
            }
        }
        Ok(archive)
    }

    pub fn request(&mut self, targets: &[TimeTarget], hash: Digest) -> Result<TimeRoundRequest> {
        if self.rounds.len() >= MAX_ROUNDS || targets.len() > MAX_TARGETS {
            bail!("Too many time rounds or targets");
        }
        let mut seen = HashSet::new();
        if !targets.iter().all(|target| target.path.starts_with('/') && target.path.encode_utf16().count() <= MAX_TARGET_PATH
            && is_lower_hex(&target.sha256, 64) && seen.insert(target))
        {
            bail!("Invalid or duplicate time target");
        }
        let (base, previous) = self.log.digests(check_hash(hash)?).clone();
        Ok(TimeRoundRequest { hash, base_digest: base, previous_digests: previous, targets: targets.to_vec() })
    }

    fn read_round(&mut self, raw: &[u8]) -> Result<()> {
        let invalid = || Error::new("Invalid time round");
        if raw.len() > MAX_ROUND_SIZE {
            return Err(invalid());
        }
        let round = json::parse(std::str::from_utf8(raw).map_err(|_| invalid())?)?;
        let claimed = TimeRoundRequest::from_json(&round["request"])?;
        let tokens: Option<Vec<_>> = round.items("tokens").map(|token| {
            let hex = token.str_at("hex").filter(|hex| hex.len() <= 2 * MAX_TOKEN_SIZE)?;
            Some(TimeToken { format: token.str_at("format")?.parse().ok()?, key_id: token.str_at("keyId")?.into(),
                             bytes: from_hex(hex).ok()? })
        }).collect();
        let request = self.request(&claimed.targets, claimed.hash)?;
        // Whatever the parser above tolerated makes a difference here.
        if self.push(request, tokens.ok_or_else(invalid)?)? != raw {
            bail!("Time round does not bind the full archive");
        }
        Ok(())
    }

    /// Returns the bytes of the new entry.
    fn push(&mut self, request: TimeRoundRequest, tokens: Vec<TimeToken>) -> Result<&[u8]> {
        let mut seen = HashSet::new();
        let valid = |token: &TimeToken| is_lower_hex(&token.key_id, 64) && (1..=MAX_TOKEN_SIZE).contains(&token.bytes.len());
        if !(1..=MAX_TOKENS).contains(&tokens.len()) || !tokens.iter().all(|token| valid(token) && seen.insert(&token.key_id)) {
            bail!("Invalid or repeated time token");
        }
        let raw = json::canonical(&json!({
            "request": request.to_json(),
            "tokens": tokens.iter().map(|token| json!({ "format": token.format.as_str(), "keyId": token.key_id,
                                                        "hex": to_hex(&token.bytes) }))
                .collect::<Vec<_>>(),
        })).into_bytes();
        if raw.len() > MAX_ROUND_SIZE {
            bail!("Time round too large");
        }
        self.rounds.push(TimeRound { request, tokens, position: self.log.entries.len() });
        self.log.entries.push(raw);
        Ok(self.log.entries.last().map(Vec::as_slice).unwrap_or_default())
    }

    fn endorse_with(&mut self, endorsement: &[u8], report: Option<&[u8]>, package: &mut Package<'_>) -> Result<()> {
        if self.rounds.is_empty() || self.log.endorsements.len() >= MAX_ENDORSEMENTS {
            bail!("Invalid time round inventory");
        }
        self.log.endorse(endorsement, report, package, &self.serial.log.endorsements)
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        self.log.to_archive(BASE_PATH, time_path)
    }
}

/// Starts the next round. `hash` may be SHA-384 or SHA-512.
pub fn time_round_request(archive: &[u8], targets: &[TimeTarget], hash: Digest) -> Result<TimeRoundRequest> {
    TimeArchive::read(archive)?.request(targets, hash)
}

/// Adds a round. Whether its authorities can be trusted is not checked here.
pub fn append_time_round(archive: &[u8], request: &TimeRoundRequest, tokens: Vec<TimeToken>) -> Result<Vec<u8>> {
    let mut archive = TimeArchive::read(archive)?;
    if archive.request(&request.targets, request.hash)? != *request {
        bail!("Time round request mismatch");
    }
    archive.push(request.clone(), tokens)?;
    archive.to_bytes()
}

/// Adds a signed endorsement, and the report its signer obtained.
pub(crate) fn append_endorsement(bytes: &[u8], endorsement: &[u8], report: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut archive = TimeArchive::read(bytes)?;
    if archive.rounds.is_empty() {
        archive.serial.endorse(endorsement, report)?;
        return archive.serial.to_bytes();
    }
    let package = archive.serial.package().to_vec();
    archive.endorse_with(endorsement, report, &mut Package::new(&package))?;
    archive.to_bytes()
}

/// Whether `after` is `before` with nothing but new entries at the end.
pub fn is_extension(before: &[u8], after: &[u8]) -> Result<bool> {
    let (before, after) = (TimeArchive::read(before)?, TimeArchive::read(after)?);
    Ok(if before.rounds.is_empty() { before.serial.log.is_prefix_of(&after.serial.log) } else { before.log.is_prefix_of(&after.log) })
}

/// The unchanged package inside an archive.
pub fn original_package(archive: &[u8]) -> Result<Vec<u8>> {
    Ok(TimeArchive::read(archive)?.serial.log.base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::endorsement::tests::acknowledged;
    use crate::audit::endorsement::{Endorsement, ENDORSEMENT_CONTENT_TYPE};
    use crate::audit::testing::{key, package, public};
    use crate::audit::{append_timestamp, timestamp_request};

    fn target() -> TimeTarget {
        TimeTarget { kind: TimeTargetKind::Reading, session: 0, path: "/measurements/0/readings/0".into(), sha256: "0".repeat(64) }
    }

    fn round(archive: &[u8], at: i64) -> Vec<u8> {
        let request = time_round_request(archive, &[target()], Digest::Sha384).unwrap();
        append_time_round(archive, &request, vec![request.sign(at, 10, &key(4)).unwrap(), request.sign(at, 20, &key(5)).unwrap()]).unwrap()
    }

    #[test]
    fn rounds_cover_everything_before_them() {
        let package = package();
        let base = append_timestamp(&package, &timestamp_request(&package, Digest::Sha384).unwrap().sign(1, &key(4)).unwrap()).unwrap();
        let first = round(&base, 1000);
        let envelope = cose::sign(&Endorsement::new(&acknowledged(&package)).unwrap().to_bytes().unwrap(), &key(6),
                                  ENDORSEMENT_CONTENT_TYPE).unwrap();
        let endorsed = append_endorsement(&first, &envelope, None).unwrap();
        assert!(append_endorsement(&endorsed, &envelope, None).is_err(), "repeated");
        let second = round(&endorsed, 2000);
        let archive = TimeArchive::read(&second).unwrap();
        assert_eq!((archive.rounds.len(), archive.log.entries.len(), archive.rounds[1].position), (2, 3, 2));
        assert_eq!((archive.to_bytes().unwrap(), original_package(&second).unwrap()), (second.clone(), package.clone()));

        let states = [&package, &base, &first, &endorsed, &second];
        for (i, before) in states.iter().enumerate() {
            for (j, after) in states.iter().enumerate() {
                assert_eq!(is_extension(before, after).unwrap(), i <= j, "{i} {j}");
            }
        }
        let files = archive::decode(&second).unwrap();
        for path in files.keys() {
            let mut changed = files.clone();
            changed.remove(path);
            // Without its last entry the archive is a valid older one.
            assert_eq!(TimeArchive::read(&archive::encode(&changed).unwrap()).is_err(), path != "rounds/0003.json", "{path}");
            changed = files.clone();
            changed.get_mut(path).unwrap().push(b' ');
            assert!(TimeArchive::read(&archive::encode(&changed).unwrap()).is_err(), "{path}");
        }
    }

    #[test]
    fn requests_and_tokens_are_checked() {
        let package = package();
        let request = |targets: &[TimeTarget]| time_round_request(&package, targets, Digest::Sha512);
        assert!(request(&[target(), target()]).is_err());
        assert!(request(&[TimeTarget { path: "a".into(), ..target() }]).is_err());
        assert!(request(&[TimeTarget { sha256: "0".into(), ..target() }]).is_err());
        assert!(time_round_request(&package, &[], Digest::Sha256).is_err());

        let request = request(&[]).unwrap();
        let token = request.sign(1000, 1000, &key(4)).unwrap();
        assert!(request.sign(1000, 1001, &key(4)).is_err());
        let time = verify_cose_token(&request, &token, &public(4)).unwrap();
        assert_eq!((time.issued_at, time.uncertainty_ms, time.algorithm), (1000, 1000, "ES384"));
        assert!(verify_cose_token(&request, &token, &public(5)).is_err());
        assert!(verify_cose_token(&TimeRoundRequest { targets: vec![target()], ..request.clone() }, &token, &public(4)).is_err());
        assert!(append_time_round(&package, &request, vec![token.clone(), token]).is_err());
        assert!(append_time_round(&package, &request, Vec::new()).is_err());
    }
}
