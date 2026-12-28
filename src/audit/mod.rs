/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
mod endorsement;
mod fields;
mod identity;

pub use cose::key_id;
pub use endorsement::{Endorsement, EndorsementRole, EndorsementStatement, ENDORSEMENT_CONTENT_TYPE, ENDORSEMENT_CONTEXT, MAX_ENDORSEMENT_SIZE};
pub use identity::{
    application_artifact, build_digest, ApplicationIdentity, ApplicationRelease, Software, APPLICATION_IDENTITY_CONTEXT,
    MAX_APPLICATION_ARTIFACTS, MAX_APPLICATION_COMPONENTS,
};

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
    use vanaheimr_cose::{CoseAlgorithm, CoseCurve, CoseKey, CoseKeyParts};

    /// A signing key whose scalar consists of the same byte everywhere.
    pub fn key(byte: u8) -> CoseKey {
        let parts = CoseKeyParts { algorithm: Some(CoseAlgorithm::Es384), ..CoseKeyParts::default() };
        CoseKey::from_private_scalar(CoseCurve::P384, &[byte; 48], parts).unwrap()
    }

    pub fn public(byte: u8) -> CoseKey {
        key(byte).public_key().unwrap()
    }
}
