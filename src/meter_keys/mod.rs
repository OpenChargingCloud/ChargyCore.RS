/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Whether the public key of a meter really belongs to this meter.
//!
//! A record can bring any key along, so a valid signature alone does not prove
//! where a reading comes from. That needs a source outside of the record: keys
//! the application trusts, or proofs in the record that a verifier checks
//! against its own trust anchors. Give one of them to
//! [`Chargy::with_meter_key_policy`](crate::Chargy::with_meter_key_policy),
//! and every session gets `keyTrust` and `keyEvidence` in the dimensions of
//! its result.

mod embedded;
mod evidence;
mod policy;
mod session;
mod signed_key;
mod trust;
#[cfg(test)]
mod tests;

pub use embedded::{evidence_failure, ProofCheck, ProofLocation, ProofStatus};
pub use evidence::{verify_public_key_evidence, EvidenceFailure, EvidenceRequest, EvidenceVerifier,
    Publication, PublicKeyEvidence, VerifiedEvidence};
pub use policy::{Association, BindingEvidence, BoundKey, KeySource, MeterKeyBinding, MeterKeyPolicy, Requirements, Revocation};
pub use session::{verify_historical_session, verify_session_with_meter_key, BoundResult, BoundStatus, HistoricalResult, ReadingPhase};
pub use signed_key::{check_meter_key_signature, MeterKeySignature};
pub use trust::{association_failure, DocumentCheck, MeterKeyEvidence, MeterKeySource, MeterKeyTrustStatus};
pub(crate) use embedded::{find_proofs, EmbeddedProof};
pub(crate) use session::material as session_material;

use crate::i18n::I18n;
use crate::json::{JsonExt, Value};

/// Judges the keys of a verified session and adds the outcome to the
/// dimensions of its result.
pub(crate) fn judge(i18n: &I18n, session: &mut Value, proofs: &[EmbeddedProof], policy: &MeterKeyPolicy) {
    let conflict = session["verificationResult"]["dimensions"].str_at("publicKey") == Some("conflict");
    let (evidence, checks) = match &policy.source {
        KeySource::Bindings(bindings) => (trust::evaluate(i18n, session, &policy.requirements, bindings, conflict), None),
        KeySource::EmbeddedProofs(verifiers) => {
            let (bindings, checks) = embedded::resolve(session, proofs, &policy.requirements, verifiers);
            (trust::evaluate(i18n, session, &policy.requirements, &bindings, conflict), Some(checks))
        }
    };
    let status = checks.as_deref().and_then(evidence_failure).unwrap_or_else(|| evidence.status());
    let dimensions = &mut session["verificationResult"]["dimensions"];
    dimensions["keyTrust"] = status.into();
    dimensions["keyEvidence"] = evidence.to_json();
    if let Some(checks) = checks {
        dimensions["proofChecks"] = checks.iter().map(ProofCheck::to_json).collect();
    }
}
