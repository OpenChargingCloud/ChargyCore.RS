/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Proofs within records: `publicKeyEvidence` holds them directly,
//! `poiEvidence` wraps one for a session.

use std::sync::Arc;

use super::evidence::{hash, verify_public_key_evidence, EvidenceFailure, EvidenceRequest, EvidenceVerifier, Publication};
use super::policy::{Association, MeterKeyBinding, Requirements};
use super::trust::{single_meter, MeterKeyTrustStatus};
use crate::formats::contexts;
use crate::json::{self, json, JsonExt, Value};
use crate::model::text_enum;
use crate::time::parse_date;

const WRAPPER_CONTEXT: &str = "https://open.charging.cloud/contexts/chargy/poiEvidence/v1";

text_enum! {
    /// Where a proof was found.
    ProofLocation {
        Record = "record",
        Session = "session",
    }
}

text_enum! {
    ProofStatus {
        Verified = "verified",
        Invalid = "invalid",
        Unsupported = "unsupported",
    }
}

/// The text of a proof as it is in the file. Sessions can share it.
#[derive(Debug, Default, PartialEq, Eq)]
struct ProofText {
    json: String,
    sha256: Option<String>,
    context: Option<String>,
}

impl ProofText {
    fn new(json: String) -> Arc<Self> {
        let sha256 = (!json.is_empty()).then(|| hash(&json));
        let context = json::parse(&json).ok().and_then(|proof| proof.str_at("@context").map(str::to_string));
        Arc::new(Self { json, sha256, context })
    }
}

/// A proof for a session. It is kept with the origin of the session, as
/// another file of the same import can have a session with the same identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EmbeddedProof {
    location: ProofLocation,
    text: Arc<ProofText>,
    statement: Option<String>,
    network: Option<String>,
    failure: Option<EvidenceFailure>,
}

/// The outcome for one proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofCheck {
    pub location: ProofLocation,
    pub context: Option<String>,
    pub evidence_sha256: Option<String>,
    pub verifier_policy_sha256: Option<String>,
    /// `None` when the proof is valid.
    pub failure: Option<EvidenceFailure>,
    pub commit_ids: Vec<String>,
    pub publications: Vec<Publication>,
}

impl ProofCheck {
    pub fn status(&self) -> ProofStatus {
        match self.failure {
            None => ProofStatus::Verified,
            Some(failure) if failure.is_unsupported() => ProofStatus::Unsupported,
            Some(_) => ProofStatus::Invalid,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "location": self.location.as_str(), "context": self.context, "evidenceSha256": self.evidence_sha256,
            "verifierPolicySha256": self.verifier_policy_sha256, "status": self.status().as_str(),
            "reason": self.failure.map(EvidenceFailure::as_str),
            "commitIds": self.commit_ids,
            "publications": self.publications.iter().map(Publication::to_json).collect::<Value>(),
        })
    }
}

/// What the proofs mean for the session. A single one that is not accepted
/// outweighs all others.
pub fn evidence_failure(checks: &[ProofCheck]) -> Option<MeterKeyTrustStatus> {
    let any = |status| checks.iter().any(|check| check.status() == status);
    if any(ProofStatus::Invalid) {
        Some(MeterKeyTrustStatus::InvalidEvidence)
    } else {
        any(ProofStatus::Unsupported).then_some(MeterKeyTrustStatus::Unsupported)
    }
}

/// A part of a document, together with its text.
#[derive(Clone, Copy)]
struct Part<'a> {
    value: &'a Value,
    text: &'a str,
}

impl<'a> Part<'a> {
    fn get(self, key: &str) -> Option<Self> {
        let value = self.value.get(key)?;
        let text = json::raw_children(self.text).into_iter()
            .find(|(name, _)| serde_json::from_str::<String>(name).is_ok_and(|name| name == key))?.1;
        Some(Self { value, text })
    }

    fn items(self) -> impl Iterator<Item = Self> {
        self.value.as_array().into_iter().flatten().zip(json::raw_children(self.text)).map(|(value, (_, text))| Self { value, text })
    }

    /// A proof can be an object, or a text that contains it.
    fn proof(self) -> String {
        match self.value {
            Value::String(text) => text.clone(),
            Value::Object(_) => self.text.to_string(),
            _ => String::new(),
        }
    }
}

/// Where proofs can be: the document, or one of its sessions.
struct Container<'a> {
    location: ProofLocation,
    /// `Err` when it does not tell the session, or is no list.
    direct: Option<Result<Vec<Arc<ProofText>>, EvidenceFailure>>,
    wrapper: Option<(Part<'a>, Arc<ProofText>)>,
    /// The document has several sessions, so the proof must name one.
    shared: bool,
}

impl<'a> Container<'a> {
    fn new(part: Part<'a>, location: ProofLocation, shared: bool) -> Self {
        let direct = part.get("publicKeyEvidence").map(|direct| {
            if shared || !direct.value.is_array() {
                return Err(EvidenceFailure::AmbiguousSession);
            }
            Ok(direct.items().map(|item| ProofText::new(item.proof())).collect())
        });
        let wrapper = part.get("poiEvidence").map(|wrapper| (wrapper, ProofText::new(wrapper.proof())));
        Self { location, direct, wrapper, shared }
    }
}

/// Finds the proofs for each of the sessions. `text` is the file they were
/// read from and has no duplicate keys. Only when the document itself is a
/// record, its sessions can contain proofs of their own.
pub(crate) fn find_proofs(text: &str, document: &Value, sessions: &[Value], is_record: bool,
                          association: Association) -> Vec<Arc<[EmbeddedProof]>> {
    let document = Part { value: document, text };
    let shared = sessions.len() != 1;
    let outer = Container::new(document, ProofLocation::Record, shared);
    let named = outer.wrapper.as_ref().and_then(|(wrapper, _)| wrapper.value.str_at("sessionId"));
    // The session the document names, when exactly one has this identifier.
    let mut candidates = sessions.iter().enumerate().filter(|(_, session)| named.is_some() && session.str_at("@id") == named);
    let target = candidates.next().filter(|_| candidates.next().is_none()).map(|(index, _)| index);

    let mut originals = if is_record { document.get("chargingSessions") } else { None }.into_iter().flat_map(Part::items);
    sessions.iter().enumerate().map(|(index, session)| {
        let mut proofs = Vec::new();
        outer.collect(session, target.map(|target| target == index), association, &mut proofs);
        if let Some(original) = originals.next() {
            Container::new(original, ProofLocation::Session, false).collect(session, None, association, &mut proofs);
        }
        proofs.into()
    }).collect()
}

impl Container<'_> {
    /// `is_target` tells for a shared document whether it names this session,
    /// `None` when it names none.
    fn collect(&self, session: &Value, is_target: Option<bool>, association: Association, proofs: &mut Vec<EmbeddedProof>) {
        let location = self.location;
        let mut add = |text: &Arc<ProofText>, failure| {
            proofs.push(EmbeddedProof { location, text: text.clone(), statement: None, network: None, failure });
        };
        match &self.direct {
            Some(Err(failure)) => add(&Arc::default(), Some(*failure)),
            Some(Ok(direct)) => direct.iter().for_each(|text| add(text, None)),
            None => {}
        }
        let Some((wrapper, text)) = &self.wrapper else { return };
        match is_target {
            None if self.shared => return add(text, Some(EvidenceFailure::AmbiguousSession)),
            Some(false) if self.shared => return,
            _ => {}
        }
        let (id, network) = (wrapper.value.get("sessionId"), wrapper.value.get("roamingNetworkId"));
        if wrapper.value.str_at("@context") != Some(WRAPPER_CONTEXT)
            || wrapper.value.get("EVSEId") != session.get("EVSEId")
            || id.is_some_and(|id| Some(id) != session.get("@id"))
            || network.is_some_and(|network| !network.is_string())
        {
            return add(text, Some(EvidenceFailure::WrapperMismatch));
        }
        let key = match association {
            Association::HistoricalAttestation => "historicalEvidence",
            Association::CurrentSnapshot => "chargingStationProof",
        };
        if let Some(proof) = wrapper.get(key) {
            let statement = wrapper.get("bootstrap").and_then(|bootstrap| bootstrap.get("keyStatement")?.get("keyStatement"));
            proofs.push(EmbeddedProof {
                location, text: ProofText::new(proof.proof()), statement: statement.map(Part::proof),
                network: network.and_then(Value::as_str).map(Into::into), failure: None,
            });
        }
    }
}

/// Verifies the proofs of a session. Returns the bindings they prove, or none
/// when one of the proofs is not accepted.
pub(super) fn resolve(session: &Value, proofs: &[EmbeddedProof], requirements: &Requirements,
                      verifiers: &[Arc<dyn EvidenceVerifier>]) -> (Vec<MeterKeyBinding>, Vec<ProofCheck>) {
    let mut times = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for reading in session.items("measurements").flat_map(|measurement| measurement.items("values")) {
        // A time that cannot be read cannot be covered either.
        let time = reading.str_at("timestamp").and_then(parse_date).unwrap_or(-1);
        if seen.insert(time) {
            times.push(time);
        }
    }
    let evse_id = session.str_at("EVSEId").filter(|id| !id.is_empty());
    let meter = single_meter(session).filter(|meter| !meter.is_empty());
    let request = evse_id.zip(meter).filter(|_| session.str_at("@context") == Some(contexts::OCMF)).map(|(evse_id, meter)| EvidenceRequest {
        evse_id: evse_id.into(), meter_serial_number: meter.into(), signature_method: "OCMF".into(), roaming_network_id: None,
        association: requirements.association, evaluated_at: requirements.evaluated_at, measurement_times: times,
    });

    let (mut bindings, mut checks) = (Vec::new(), Vec::new());
    for proof in proofs {
        let ProofText { json, sha256, context } = &*proof.text;
        let mut providers = verifiers.iter().filter(|verifier| context.as_deref().is_some_and(|context| verifier.supports(context)));
        let provider = providers.next().filter(|_| providers.next().is_none());
        let result = match (proof.failure, &request) {
            (Some(failure), _) => Err(failure),
            (None, None) => Err(EvidenceFailure::UnsupportedSession),
            (None, Some(request)) => {
                let request = EvidenceRequest { roaming_network_id: proof.network.clone(), ..request.clone() };
                verify_public_key_evidence(json, &request, verifiers, proof.statement.as_deref())
            }
        };
        let failure = result.as_ref().err().copied();
        let accepted = result.unwrap_or_default();
        let mut commit_ids: Vec<String> = Vec::new();
        for binding in &accepted.bindings {
            if !commit_ids.contains(&binding.evidence.commit_id) {
                commit_ids.push(binding.evidence.commit_id.clone());
            }
        }
        checks.push(ProofCheck {
            location: proof.location, context: context.clone(), evidence_sha256: sha256.clone(),
            verifier_policy_sha256: provider.map(|provider| provider.policy_sha256().into()), failure, commit_ids,
            publications: accepted.publications,
        });
        bindings.extend(accepted.bindings);
    }
    if evidence_failure(&checks).is_some() {
        bindings.clear();
    }
    (bindings, checks)
}
