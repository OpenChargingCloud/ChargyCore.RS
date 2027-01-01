/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Evidence that stays verifiable for decades.
//!
//! An evidence package holds the files of a verification, its policy and its
//! report. Around the unchanged package grows an archive: endorsements of
//! those who repeated the verification, and time evidence, which has to be
//! renewed before its algorithms become weak. An archive proves nothing by
//! itself. It is always checked against keys and rules the reader selected.

pub mod archive;
mod cose;
mod decisions;
mod endorsement;
mod endorsements;
mod fields;
mod history;
mod identity;
mod log;
mod long_term;
#[cfg(test)]
mod long_term_tests;
mod package;
#[cfg(test)]
mod package_tests;
mod policy;
mod quorum;
mod report;
#[cfg(test)]
mod report_tests;
mod rfc3161;
mod rounds;
#[cfg(test)]
mod tests;
mod timestamps;

pub use cose::key_id;
pub use decisions::decision_log;
pub use endorsement::{
    ApplicationCheckResult, Endorsement, EndorsementRole, EndorsementStatement, ManifestSignature, ENDORSEMENT_CONTENT_TYPE,
    ENDORSEMENT_CONTEXT, MAX_ENDORSEMENT_SIZE,
};
pub use endorsements::{
    add_endorsement, create_endorsement, preview_endorsement, verify_endorsements, ApplicationCheck, EndorsementAssessment,
    EndorsementInput, EndorsementSignature, ReplayRecord,
};
pub use history::HistoricalStatus;
pub use identity::{
    application_artifact, build_digest, ApplicationIdentity, ApplicationRelease, Software, APPLICATION_IDENTITY_CONTEXT,
    MAX_APPLICATION_ARTIFACTS, MAX_APPLICATION_COMPONENTS,
};
pub use long_term::{verify_long_term, LongTermOptions, LongTermReport, LONG_TERM_REPORT_CONTENT_TYPE};
pub use package::{
    create_package, open_package, report_differences, reproduce_package, EvidencePackage, PackageOptions, PackageTrust, ReplayPolicy,
    Reproduction, SoftwareEvidence, MANIFEST_CONTENT_TYPE,
};
pub use policy::{AlgorithmStatus, CryptoAssessment, KeyStatus, PolicyTimeline, Preservation};
pub use quorum::{TimeAuthority, TimeQuorum};
pub use report::{
    component_inventory, create_report, repeat_report, LocalReport, MeterKeyTrust, ReportOptions, VerificationPolicy, VerificationReport,
    REPORT_CONTENT_TYPE,
};
pub use rfc3161::{rfc3161_request, Rfc3161Timestamp, TsaCertificate};
pub use rounds::{
    append_time_round, is_extension, original_package, time_round_request, time_targets, ConfirmedTime, TimeRoundRequest, TimeTarget,
    TimeTargetKind, TimeToken, TokenFormat,
};
pub use timestamps::{append_timestamp, timestamp_request, TimestampRequest, TIMESTAMP_CONTENT_TYPE, TIMESTAMP_CONTEXT};

use crate::bytes::{sha256, sha384, sha512, to_hex};
use crate::error::Result;
use crate::json::{self, Value};
use crate::model::text_enum;

text_enum! {
    /// The hash algorithms of evidence. Documents name the algorithm of every
    /// digest, so that a new one needs no new format.
    Digest { Sha256 = "SHA-256", Sha384 = "SHA-384", Sha512 = "SHA-512" }
}

impl Digest {
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha256(data),
            Self::Sha384 => sha384(data),
            Self::Sha512 => sha512(data),
        }
    }

    pub(crate) fn hex(self, data: &[u8]) -> String {
        to_hex(&self.hash(data))
    }

    /// `SHA-512:…`
    pub fn labelled(self, data: &[u8]) -> String {
        format!("{self}:{}", self.hex(data))
    }

    /// The algorithm of a [labelled](Self::labelled) digest, if it is well-formed.
    pub(crate) fn of_label(label: &str) -> Option<Self> {
        let (name, digits) = label.split_once(':')?;
        let digest: Self = name.parse().ok()?;
        fields::is_lower_hex(digits, digest.hex_length()).then_some(digest)
    }

    pub(crate) const fn hex_length(self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha384 => 96,
            Self::Sha512 => 128,
        }
    }
}

/// The deterministic binary form of a JSON document, which signatures cover.
pub(crate) fn to_cbor(value: &Value) -> Result<Vec<u8>> {
    Ok(metrological_cbor::from_json(&json::canonical(value))?)
}

/// Accepts more than [`to_cbor`] writes. Callers compare the bytes.
pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Value> {
    json::parse(&metrological_cbor::to_json(&metrological_cbor::decode(bytes)?)?)
}

#[cfg(test)]
pub(crate) mod testing {
    use super::PolicyTimeline;
    use crate::json::{json, Value};
    use crate::time::days_from_civil;
    use vanaheimr_cose::{CoseAlgorithm, CoseCurve, CoseKey, CoseKeyParts};

    /// A signing key whose scalar consists of the same byte everywhere.
    pub fn key(byte: u8) -> CoseKey {
        let parts = CoseKeyParts { algorithm: Some(CoseAlgorithm::Es384), ..CoseKeyParts::default() };
        CoseKey::from_private_scalar(CoseCurve::P384, &[byte; 48], parts).unwrap()
    }

    /// A small package, signed with key 3.
    pub fn package() -> Vec<u8> {
        include_bytes!("../../tests/fixtures/time/alfen.vep").to_vec()
    }

    pub fn public(byte: u8) -> CoseKey {
        key(byte).public_key().unwrap()
    }
    /// Its first instant in Unix milliseconds.
    pub fn year(year: i64) -> i64 {
        days_from_civil(year, 1, 1) * 86_400_000
    }

    /// The keys 3 to 6 and all algorithms are fine, except that ES384 becomes
    /// deprecated in 2030 and forbidden in 2035.
    pub fn timeline(more_keys: Value) -> PolicyTimeline {
        let algorithms = ["ES384", "SHA-256", "SHA-384", "SHA-512", "RSASSA-PKCS1-v1_5-SHA256", "ECDSA-secp256r1-SHA256"].map(|algorithm| {
            let limit = |limit| (algorithm == "ES384").then(|| year(limit));
            json!({ "algorithm": algorithm, "validFrom": 0, "deprecatedFrom": limit(2030), "forbiddenFrom": limit(2035) })
        });
        let mut keys = more_keys;
        keys.as_array_mut().unwrap().extend((3..=6).map(|byte| {
            json!({ "keyId": super::key_id(&key(byte)).unwrap(), "validFrom": 0, "validUntil": year(2060), "revokedFrom": null,
                    "checkedThrough": year(2050) })
        }));
        PolicyTimeline::new(&json!({ "id": "test", "version": 1, "algorithms": algorithms, "keys": keys })).unwrap()
    }
}
