/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Serial time stamps: each one covers the package and all earlier entries.

use vanaheimr_cose::CoseKey;

use crate::error::{bail, Result};
use crate::json::{json, Value};

use super::endorsement::Package;
use super::fields::{exact, instant, is_instant, is_lower_hex};
use super::log::{slots, Log, Slot};
use super::{archive, cose, from_cbor, to_cbor, Digest};

pub const TIMESTAMP_CONTEXT: &str = "https://open.charging.cloud/contexts/evqi/evidenceTimestamp/v1";
pub const TIMESTAMP_CONTENT_TYPE: &str = "application/vnd.openchargingcloud.evqi-evidence-timestamp+cbor";

pub(crate) const MAX_TOKEN_SIZE: usize = 65536;
/// Time stamps and endorsements together.
const MAX_ENTRIES: usize = 64;
const PACKAGE_PATH: &str = "evidence.vep";

fn time_path(position: usize) -> String {
    format!("timestamps/{:04}.cose", position + 1)
}

/// The hash algorithm of time evidence. SHA-256 would not outlast it.
pub(crate) fn check_hash(hash: Digest) -> Result<Digest> {
    match hash {
        Digest::Sha256 => bail!("Unsupported timestamp digest"),
        hash => Ok(hash),
    }
}

/// What a time authority has to sign. It never sees the evidence itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampRequest {
    pub hash: Digest,
    /// Hexadecimal, as all digests here.
    pub package_digest: String,
    pub previous_digests: Vec<String>,
}

impl TimestampRequest {
    pub fn from_json(json: &Value) -> Result<Self> {
        let json = exact(Some(json), &["hash", "packageDigest", "previousDigests"], "timestamp request")?;
        let (hash, package, previous) = (json["hash"].as_str(), json["packageDigest"].as_str(), json["previousDigests"].as_array());
        let previous = previous.and_then(|list| list.iter().map(|digest| digest.as_str().map(String::from)).collect());
        let request = match (hash.and_then(|hash| hash.parse().ok()), package, previous) {
            (Some(hash), Some(package), Some(previous_digests)) => Self { hash, package_digest: package.into(), previous_digests },
            _ => bail!("Invalid evidence timestamp request"),
        };
        request.to_payload(0)?;
        Ok(request)
    }

    pub fn to_json(&self) -> Value {
        json!({ "hash": self.hash.as_str(), "packageDigest": self.package_digest, "previousDigests": self.previous_digests })
    }

    /// The operation of the time authority, which supplies its own trusted time
    /// in Unix milliseconds.
    pub fn sign(&self, issued_at: i64, authority: &CoseKey) -> Result<Vec<u8>> {
        cose::sign(&self.to_payload(issued_at)?, authority, TIMESTAMP_CONTENT_TYPE)
    }

    fn to_payload(&self, issued_at: i64) -> Result<Vec<u8>> {
        let digits = check_hash(self.hash)?.hex_length();
        if !is_instant(issued_at) || self.previous_digests.len() >= MAX_ENTRIES || !is_lower_hex(&self.package_digest, digits)
            || !self.previous_digests.iter().all(|digest| is_lower_hex(digest, digits))
        {
            bail!("Invalid evidence timestamp request");
        }
        let mut stamp = self.to_json();
        stamp["@context"] = json!(TIMESTAMP_CONTEXT);
        stamp["issuedAt"] = json!(issued_at);
        to_cbor(&stamp)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Timestamp {
    pub hash: Digest,
    pub issued_at: i64,
    pub key_id: String,
    pub position: usize,
}

/// A package with its serial time stamps and endorsements. Their signatures
/// are not checked yet.
#[derive(Debug, Clone)]
pub(crate) struct TimestampArchive {
    pub log: Log,
    pub timestamps: Vec<Timestamp>,
}

impl TimestampArchive {
    pub fn read(bytes: &[u8]) -> Result<Self> {
        let files = archive::decode(bytes)?;
        let Some(package) = files.get(PACKAGE_PATH) else {
            if !files.contains_key("manifest.mcbor") || !files.contains_key("reports/verification.mcbor") {
                bail!("Expected an evidence package");
            }
            return Ok(Self { log: Log::new(bytes.to_vec()), timestamps: Vec::new() });
        };
        let mut archive = Self { log: Log::new(package.clone()), timestamps: Vec::new() };
        let mut package = Package::new(package);
        for slot in slots(&files, time_path, MAX_ENTRIES)? {
            match slot {
                Slot::Time(token) => archive.append(token)?,
                Slot::Endorsement(bytes, report) => archive.log.endorse(bytes, report, &mut package, &[])?,
            }
        }
        Ok(archive)
    }

    pub fn package(&self) -> &[u8] {
        &self.log.base
    }

    pub fn request(&mut self, hash: Digest) -> Result<TimestampRequest> {
        if self.log.entries.len() >= MAX_ENTRIES {
            bail!("Timestamp chain limit exceeded");
        }
        let (package, previous) = self.log.digests(check_hash(hash)?).clone();
        Ok(TimestampRequest { hash, package_digest: package, previous_digests: previous })
    }

    fn append(&mut self, token: &[u8]) -> Result<()> {
        if !(1..=MAX_TOKEN_SIZE).contains(&token.len()) {
            bail!("Timestamp chain limit exceeded");
        }
        let Some(envelope) = cose::open(token, TIMESTAMP_CONTENT_TYPE) else { bail!("Invalid timestamp envelope") };
        let stamp = from_cbor(&envelope.payload)?;
        let (Some(hash), Some(issued_at)) = (stamp["hash"].as_str().and_then(|hash| hash.parse().ok()),
                                             instant(stamp.get("issuedAt"))) else {
            bail!("Invalid timestamp envelope");
        };
        if self.request(hash)?.to_payload(issued_at)? != envelope.payload {
            bail!("Timestamp does not bind this package and its complete history");
        }
        if self.timestamps.last().is_some_and(|last| issued_at <= last.issued_at) {
            bail!("Timestamp times must strictly increase");
        }
        self.timestamps.push(Timestamp { hash, issued_at, key_id: envelope.key_id, position: self.log.entries.len() });
        self.log.entries.push(token.to_vec());
        Ok(())
    }

    pub fn endorse(&mut self, endorsement: &[u8], report: Option<&[u8]>) -> Result<()> {
        if self.log.entries.len() >= MAX_ENTRIES {
            bail!("Timestamp chain limit exceeded");
        }
        let package = self.log.base.clone();
        self.log.endorse(endorsement, report, &mut Package::new(&package), &[])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.log.to_archive(PACKAGE_PATH, time_path)
    }
}

/// What the next serial time stamp of an archive has to cover. `hash` may be
/// SHA-384 or SHA-512.
pub fn timestamp_request(archive: &[u8], hash: Digest) -> Result<TimestampRequest> {
    TimestampArchive::read(archive)?.request(hash)
}

/// Adds a time stamp. Whether its signer can be trusted is not checked here.
pub fn append_timestamp(archive: &[u8], token: &[u8]) -> Result<Vec<u8>> {
    let mut archive = TimestampArchive::read(archive)?;
    archive.append(token)?;
    archive.to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::endorsement::tests::{acknowledged, replayed};
    use crate::audit::endorsement::{Endorsement, ENDORSEMENT_CONTENT_TYPE};
    use crate::audit::testing::{key, package};

    fn endorse(archive: &[u8], endorsement: &Value, report: Option<&[u8]>) -> Result<Vec<u8>> {
        let endorsement = cose::sign(&Endorsement::new(endorsement)?.to_bytes()?, &key(5), ENDORSEMENT_CONTENT_TYPE)?;
        let mut archive = TimestampArchive::read(archive)?;
        archive.endorse(&endorsement, report)?;
        archive.to_bytes()
    }

    fn stamp(archive: &[u8], hash: Digest, at: i64) -> Result<Vec<u8>> {
        append_timestamp(archive, &timestamp_request(archive, hash)?.sign(at, &key(4))?)
    }

    #[test]
    fn time_stamps_cover_everything_before_them() {
        let package = package();
        let first = stamp(&package, Digest::Sha384, 1000).unwrap();
        let endorsed = endorse(&first, &acknowledged(&package), None).unwrap();
        let second = stamp(&endorsed, Digest::Sha512, 2000).unwrap();
        let archive = TimestampArchive::read(&second).unwrap();
        assert_eq!((archive.package(), archive.log.entries.len(), archive.timestamps.len()), (&package[..], 3, 2));
        assert_eq!(archive.to_bytes().unwrap(), second);
        assert!(stamp(&second, Digest::Sha384, 2000).is_err());
        assert!(stamp(&second, Digest::Sha256, 3000).is_err());
        assert!(endorse(&second, &acknowledged(&package), None).is_err(), "repeated");
        // A stamp for an earlier state of the archive.
        assert!(append_timestamp(&second, &timestamp_request(&first, Digest::Sha384).unwrap().sign(3000, &key(4)).unwrap()).is_err());

        let files = archive::decode(&second).unwrap();
        // Without its last entry the archive is a valid older one.
        for path in files.keys().filter(|path| *path != "timestamps/0003.cose") {
            let mut missing = files.clone();
            missing.remove(path);
            assert!(TimestampArchive::read(&archive::encode(&missing).unwrap()).is_err(), "{path}");
        }
        let mut extended = files;
        extended.insert("endorsements/0001.report.json".into(), Vec::new());
        assert!(TimestampArchive::read(&archive::encode(&extended).unwrap()).is_err());
    }

    #[test]
    fn refusals_need_their_report() {
        let package = package();
        let mut refusal = replayed(&package);
        refusal["replay"]["findingsMatch"] = json!(false);
        refusal["replay"]["reportMatches"] = json!(false);
        refusal["replay"]["reproduced"] = json!(false);
        refusal["replay"]["actualReportDigest"] = json!(Digest::Sha384.labelled(b"other"));
        assert!(endorse(&package, &refusal, None).is_err());
        assert!(endorse(&package, &refusal, Some(b"wrong")).is_err());
        assert!(endorse(&package, &acknowledged(&package), Some(b"other")).is_err());
        let archive = TimestampArchive::read(&endorse(&package, &refusal, Some(b"other")).unwrap()).unwrap();
        assert_eq!(archive.log.endorsements[0].report.as_deref(), Some(&b"other"[..]));
    }

    #[test]
    fn requests_are_checked() {
        let request = timestamp_request(&package(), Digest::Sha384).unwrap();
        assert_eq!(TimestampRequest::from_json(&request.to_json()).unwrap(), request);
        assert!(request.sign(-1, &key(4)).is_err());
        let mut json = request.to_json();
        json["packageDigest"] = json!("00");
        assert!(TimestampRequest::from_json(&json).is_err());
    }
}
