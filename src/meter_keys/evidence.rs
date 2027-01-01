/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::policy::{is_instant, is_trimmed, validate_bindings, Association, MeterKeyBinding};
use crate::bytes::{sha256, to_hex};
use crate::import::trim;
use crate::json::{json, parse_without_duplicate_keys, JsonExt, Value};
use crate::model::text_enum;

text_enum! {
    /// Why a proof was not accepted.
    EvidenceFailure {
        UnknownContext = "unknown-context",
        ProviderUnavailable = "provider-unavailable",
        UnsupportedPolicy = "unsupported-policy",
        InvalidJson = "invalid-json",
        InvalidRequest = "invalid-request",
        AmbiguousVerifier = "ambiguous-verifier",
        TrustRejected = "trust-rejected",
        ProofRejected = "proof-rejected",
        BindingMismatch = "binding-mismatch",
        VerifierError = "verifier-error",
        /// The record does not tell which session the proof belongs to.
        AmbiguousSession = "ambiguous-session",
        /// The proof is about another session or EVSE.
        WrapperMismatch = "wrapper-mismatch",
        /// Sessions of this format, or without a single meter, have no proofs.
        UnsupportedSession = "unsupported-session",
    }
}

impl EvidenceFailure {
    /// Whether this says nothing about the proof itself.
    pub const fn is_unsupported(self) -> bool {
        matches!(self, Self::UnknownContext | Self::ProviderUnavailable | Self::UnsupportedPolicy | Self::UnsupportedSession)
    }
}

/// A proof as it was written, because its signatures cover the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKeyEvidence<'a> {
    pub context: &'a str,
    pub json: &'a str,
    /// A statement about the keys of the publisher that came with the proof.
    /// It is only as good as its signature by a key the verifier trusts.
    pub key_statement: Option<&'a str>,
}

/// What a proof has to be about. All times are Unix milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRequest {
    pub evse_id: String,
    pub meter_serial_number: String,
    /// For example `OCMF`.
    pub signature_method: String,
    pub roaming_network_id: Option<String>,
    pub association: Association,
    pub evaluated_at: i64,
    /// A historical attestation has to cover all of them.
    pub measurement_times: Vec<i64>,
}

/// How far a published statement is known to others than its publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    pub commit_id: String,
    /// `missing`, `rno-checkpoint` or `witnessed-checkpoint`.
    pub publication: String,
    pub checkpoint_id: Option<String>,
    pub witnessed_by: Vec<String>,
}

impl Publication {
    pub(super) fn to_json(&self) -> Value {
        json!({ "commitId": self.commit_id, "publication": self.publication,
               "witnessedBy": self.witnessed_by, "checkpointId": self.checkpoint_id })
    }
}

/// What a verifier found in a proof.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedEvidence {
    pub bindings: Vec<MeterKeyBinding>,
    pub publications: Vec<Publication>,
}

/// Verifies one kind of proofs. What it trusts is its own configuration,
/// never something a proof brings along.
pub trait EvidenceVerifier: Send + Sync {
    /// The `@context` of each kind of proof it knows.
    fn supported_contexts(&self) -> Vec<&str>;
    fn supports(&self, context: &str) -> bool {
        self.supported_contexts().contains(&context)
    }
    /// SHA-256 of the verifier's configuration in lower-case hex, so that a
    /// report can tell which trust anchors were used.
    fn policy_sha256(&self) -> &str;
    fn verify(&self, evidence: PublicKeyEvidence<'_>, request: &EvidenceRequest) -> Result<VerifiedEvidence, EvidenceFailure>;
}

impl EvidenceRequest {
    fn is_valid(&self) -> bool {
        let covers_past = || !self.measurement_times.is_empty()
            && self.measurement_times.iter().all(|time| (0..=self.evaluated_at).contains(time));
        [&self.evse_id, &self.meter_serial_number, &self.signature_method].into_iter().all(|text| is_trimmed(text))
            && is_instant(self.evaluated_at)
            && (self.association == Association::CurrentSnapshot || covers_past())
    }

    /// Every requested time needs exactly one binding, and nothing else may be
    /// among them.
    fn matches(&self, bindings: &[MeterKeyBinding]) -> bool {
        let historical = self.association == Association::HistoricalAttestation;
        let mut times: std::collections::HashSet<i64> = self.measurement_times.iter().copied().collect();
        let all_match = bindings.iter().all(|binding| {
            let e = &binding.evidence;
            binding.evse_id == self.evse_id && binding.meter_serial_number == self.meter_serial_number
                && self.roaming_network_id.as_ref().is_none_or(|network| *network == e.roaming_network_id)
                && binding.signature_method.as_ref() == Some(&self.signature_method)
                && e.verified_at <= self.evaluated_at && e.valid_until >= self.evaluated_at
                && (!historical || e.measurement_times.iter().all(|time| {
                    times.remove(time) && e.attestation_valid_until.is_none_or(|until| *time <= until)
                }))
        });
        all_match && if historical { times.is_empty() } else { bindings.len() == 1 }
    }
}

/// Hands a proof to the only verifier that knows its `@context`. When that one
/// refuses it, no other source is asked.
pub fn verify_public_key_evidence(json: &str, request: &EvidenceRequest, verifiers: &[std::sync::Arc<dyn EvidenceVerifier>],
                                  key_statement: Option<&str>) -> Result<VerifiedEvidence, EvidenceFailure> {
    let document = parse_without_duplicate_keys(json).map_err(|_| EvidenceFailure::InvalidJson)?;
    let context = document.str_at("@context").filter(|context| !trim(context).is_empty()).ok_or(EvidenceFailure::InvalidJson)?;
    if !request.is_valid() {
        return Err(EvidenceFailure::InvalidRequest);
    }
    let mut candidates = verifiers.iter().filter(|verifier| verifier.supports(context));
    let verifier = candidates.next().ok_or(EvidenceFailure::UnknownContext)?;
    if candidates.next().is_some() {
        return Err(EvidenceFailure::AmbiguousVerifier);
    }
    let result = verifier.verify(PublicKeyEvidence { context, json, key_statement }, request)?;
    validate_bindings(&result.bindings, request.association).map_err(|_| EvidenceFailure::VerifierError)?;
    if !request.matches(&result.bindings) {
        return Err(EvidenceFailure::BindingMismatch);
    }
    Ok(result)
}

/// SHA-256 of a text as hex.
pub(super) fn hash(text: &str) -> String {
    to_hex(&sha256(text.as_bytes()))
}
