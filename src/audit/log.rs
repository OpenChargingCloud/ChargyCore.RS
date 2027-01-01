/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The entries around evidence, in the order they were added. Every time
//! evidence covers the content and all earlier entries, so nothing can be
//! changed, removed or inserted later without invalidating it.

use std::collections::HashMap;

use crate::error::{bail, Result};

use super::archive::Entries;
use super::endorsement::{EndorsementEnvelope, Package};
use super::Digest;

/// An endorsement in an archive.
#[derive(Debug, Clone)]
pub(crate) struct StoredEndorsement {
    pub envelope: EndorsementEnvelope,
    /// Among the entries of its log.
    pub position: usize,
    /// The report the signer obtained, whose digest the endorsement contains.
    pub report: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Log {
    /// What the entries are about.
    pub base: Vec<u8>,
    pub entries: Vec<Vec<u8>>,
    pub endorsements: Vec<StoredEndorsement>,
    /// Of the base and the entries. Every entry is hashed only once per
    /// algorithm, which keeps long archives fast.
    digests: HashMap<Digest, (String, Vec<String>)>,
}

/// One entry of an archive file.
pub(crate) enum Slot<'a> {
    Time(&'a [u8]),
    Endorsement(&'a [u8], Option<&'a [u8]>),
}

fn endorsement_path(position: usize) -> String {
    format!("endorsements/{:04}.cose", position + 1)
}

fn report_path(position: usize) -> String {
    format!("endorsements/{:04}.report.json", position + 1)
}

/// All entries of a file except its base, without gaps and without files that
/// belong to none of them.
pub(crate) fn slots(entries: &Entries, time_path: fn(usize) -> String, max: usize) -> Result<Vec<Slot<'_>>> {
    let get = |path: String| entries.get(&path).map(Vec::as_slice);
    let mut slots = Vec::new();
    let mut files = 1;
    while files < entries.len() && slots.len() < max {
        let i = slots.len();
        slots.push(match (get(time_path(i)), get(endorsement_path(i)), get(report_path(i))) {
            (Some(time), None, None) => Slot::Time(time),
            (None, Some(endorsement), report) => {
                files += usize::from(report.is_some());
                Slot::Endorsement(endorsement, report)
            }
            _ => bail!("Unexpected or missing entry in evidence archive"),
        });
        files += 1;
    }
    if slots.is_empty() || files != entries.len() {
        bail!("Unexpected number of entries in evidence archive");
    }
    Ok(slots)
}

impl Log {
    pub fn new(base: Vec<u8>) -> Self {
        Self { base, ..Self::default() }
    }

    /// Of the base and of all entries, hexadecimal.
    pub fn digests(&mut self, algorithm: Digest) -> &(String, Vec<String>) {
        let digests = self.digests.entry(algorithm).or_insert_with(|| (algorithm.hex(&self.base), Vec::new()));
        let done = digests.1.len();
        digests.1.extend(self.entries.iter().skip(done).map(|entry| algorithm.hex(entry)));
        digests
    }

    /// `earlier` are endorsements outside of this log.
    pub fn endorse(&mut self, bytes: &[u8], report: Option<&[u8]>, package: &mut Package<'_>, earlier: &[StoredEndorsement]) -> Result<()> {
        let envelope = EndorsementEnvelope::parse(bytes)?;
        package.check(&envelope.endorsement)?;
        if earlier.iter().chain(&self.endorsements).any(|e| e.envelope.bytes == bytes) {
            bail!("Repeated endorsement");
        }
        let replay = &envelope.endorsement.as_json()["replay"];
        match (report, replay["actualReportDigest"].as_str()) {
            // A refusal nobody can check says nothing.
            (None, _) if replay["findingsMatch"] == false => {
                bail!("A replayed endorsement whose findings differ requires the replayed report beside it");
            }
            (None, _) => {}
            (Some(_), None) => bail!("A replayed report belongs to a replayed endorsement"),
            (Some(report), Some(digest)) => {
                if Digest::of_label(digest).is_none_or(|algorithm| algorithm.labelled(report) != digest) {
                    bail!("Replayed report does not match the endorsement's actualReportDigest");
                }
            }
        }
        self.endorsements.push(StoredEndorsement { envelope, position: self.entries.len(), report: report.map(<[u8]>::to_vec) });
        self.entries.push(bytes.to_vec());
        Ok(())
    }

    pub fn to_archive(&self, base_path: &str, time_path: fn(usize) -> String) -> Result<Vec<u8>> {
        let mut files = Entries::from([(base_path.to_string(), self.base.clone())]);
        for (position, bytes) in self.entries.iter().enumerate() {
            files.insert(time_path(position), bytes.clone());
        }
        for endorsement in &self.endorsements {
            if let Some(bytes) = files.remove(&time_path(endorsement.position)) {
                files.insert(endorsement_path(endorsement.position), bytes);
            }
            files.extend(endorsement.report.clone().map(|report| (report_path(endorsement.position), report)));
        }
        super::archive::encode(&files)
    }

    /// Whether `other` has the same entries, and possibly more.
    pub fn is_prefix_of(&self, other: &Self) -> bool {
        self.base == other.base && other.entries.starts_with(&self.entries) && self.endorsements.iter().all(|endorsement| {
            other.endorsements.iter().any(|e| e.position == endorsement.position && e.report == endorsement.report)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every renewal covers all earlier entries. Hashing them again each time
    /// would make reading an archive quadratic in its size.
    #[test]
    fn every_entry_is_hashed_once() {
        let mut log = Log::new(b"base".to_vec());
        for i in 0..48u8 {
            log.entries.push(vec![i]);
            let algorithm = if i % 2 == 0 { Digest::Sha384 } else { Digest::Sha512 };
            let digests = log.digests(algorithm).clone();
            assert_eq!(digests, (algorithm.hex(b"base"), (0..=i).map(|j| algorithm.hex(&[j])).collect()));
        }
        // An entry that was hashed is not read a second time.
        let before = log.digests(Digest::Sha512).clone();
        log.entries[0] = b"changed".to_vec();
        assert_eq!(log.digests(Digest::Sha512), &before);
        assert_eq!(log.digests(Digest::Sha256).1[0], Digest::Sha256.hex(b"changed"));
    }
}
