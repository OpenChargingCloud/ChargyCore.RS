/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Facts about signatures that only a verification that just ran can state.
//! The result it writes into the record does not contain them.

use std::collections::BTreeSet;
use std::fmt::Debug;

/// What a valid signature was made with. Only a verifier creates it, a file
/// cannot claim it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureMaterial {
    pub profile: String,
    pub algorithm: String,
    /// SHA-256 of the public key.
    pub key_id: String,
    pub payload_sha256: String,
}

/// Which meter a signed reading names, and when, for formats that sign it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedScope {
    pub subject: String,
    /// Unix milliseconds.
    pub at: Option<i64>,
}

/// Who had to sign a receipt of a vehicle, and what the receipt states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptScope {
    pub profile: String,
    /// `chargingStation`, `electricVehicle`, `stationCountersignature` or `unknown`.
    pub role: &'static str,
    pub subject: Option<String>,
    pub timestamp: Option<String>,
    /// Also for signatures that are not valid, when the key was known.
    pub material: Option<SignatureMaterial>,
}

/// A signature under a checkpoint of a transparency log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointCandidate {
    pub role: String,
    pub signer: Option<String>,
    /// Unix milliseconds.
    pub signed_at: i64,
    pub key_id: String,
    pub algorithm: String,
    pub revoked_from: Option<i64>,
}

/// Those who signed and witnessed a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointQuorum {
    pub signed_by: Vec<String>,
    pub witnessed_by: Vec<String>,
}

/// A verified checkpoint that can be verified again with fewer signatures.
pub trait CheckpointReplay: Debug + Send + Sync {
    fn candidates(&self) -> &[CheckpointCandidate];
    fn required_witnesses(&self) -> usize;
    /// With only these candidates, by index. `None` if they are not enough.
    fn verify(&self, candidates: &BTreeSet<usize>) -> Option<CheckpointQuorum>;
}
