/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::sync::{Arc, Mutex};

use super::*;
use crate::json::{json, parse, JsonExt, Value};
use crate::time::parse_date;
use crate::{Chargy, InputFile, Outcome};

const SESSION: &str = include_str!("../../tests/fixtures/meter-keys/completed-session-with-evse-proof.chargy");
const HISTORICAL_SESSION: &str = include_str!("../../tests/fixtures/meter-keys/historical-session.chargy");
const POLICY: &str = include_str!("../../tests/fixtures/meter-keys/historical.key-policy.json");
const REPORT: &str = include_str!("../../tests/fixtures/meter-keys/historical.report.json");

const START: i64 = 1793490081000;
const END: i64 = 1793491881000;
const NOW: i64 = 1793492181000;

/// Stands for an authorization by somebody else. The key is the one in the
/// file, but the file is never the reason to trust it.
fn binding(times: &[i64], operator: &str) -> MeterKeyBinding {
    MeterKeyBinding {
        signature_method: None,
        evse_id: "DE*POI*E1*1".into(), charging_station_id: "DE*POI*S1".into(), meter_id: "DE*POI*M1".into(),
        meter_serial_number: "CHARGY-POI-METER-001".into(),
        key: BoundKey {
            id: "key".into(), id_scheme: "sha256-spki".into(), canonical_id: "key".into(),
            value: parse(SESSION).unwrap().str_at("publicKey").unwrap().into(),
            encodings: ["SubjectPublicKeyInfo", "DER", "base64"].map(Into::into).to_vec(), algorithm: "ECDSA-secp256r1".into(),
        },
        evidence: BindingEvidence {
            association: Association::HistoricalAttestation, verified_at: NOW, valid_until: NOW + 1000, measurement_times: times.to_vec(),
            historical_statement_digest: Some("statement".into()), attestation_valid_until: Some(END), roaming_network_id: "CHARGY-POI-DEMO".into(),
            roaming_network_operator_id: operator.into(), commit_id: "commit".into(), revision: 1, tree_root: "root".into(),
            key_statement_digest: "digest".into(),
        },
    }
}

fn both() -> MeterKeyBinding {
    binding(&[START, END], "RNO-1")
}

fn policy(bindings: Vec<MeterKeyBinding>) -> MeterKeyPolicy {
    MeterKeyPolicy { requirements: Requirements::new(Association::HistoricalAttestation, NOW), source: KeySource::Bindings(bindings) }
}

#[test]
fn mistakes_in_a_policy() {
    assert!(policy(vec![both()]).validate().is_ok());
    assert!(MeterKeyPolicy::from_json(&parse(POLICY).unwrap()).is_ok());
    let broken = |change: fn(&mut MeterKeyPolicy)| {
        let mut policy = policy(vec![both()]);
        change(&mut policy);
        assert!(Chargy::default().with_meter_key_policy(policy).is_err());
    };
    broken(|p| p.requirements.minimum_operators = 0);
    broken(|p| p.requirements.evaluated_at = -1);
    broken(|p| p.requirements.association = Association::CurrentSnapshot);
    broken(|p| p.requirements.revocations.push(Revocation { spki_sha256: "wrong".into(), effective_at: NOW }));
    broken(|p| p.source = KeySource::Bindings(vec![binding(&[], "RNO-1")]));
    broken(|p| p.source = KeySource::Bindings(vec![binding(&[START], " RNO-1")]));
    broken(|p| p.source = KeySource::EmbeddedProofs(vec![Verifier::new("not a digest", |_, _| Err(EvidenceFailure::ProofRejected))]));
}

#[test]
fn coverage_of_the_readings() {
    use MeterKeyTrustStatus::*;
    let source = |times: &[i64], operator: &str| MeterKeySource {
        roaming_network_id: "n".into(), roaming_network_operator_id: operator.into(), commit_id: "c".into(), revision: 1, tree_root: "r".into(),
        key_statement_digest: "d".into(), historical_statement_digest: None, attestation_valid_until: None, verified_at: 5, valid_until: 20,
        charging_station_id: "s".into(), meter_id: "m".into(), key_id: "k".into(), spki_sha256: Some("a".into()), revoked_from: None,
        measurement_times: times.to_vec(),
    };
    let check = |quorum, times: &[i64], sources: &[MeterKeySource]| association_failure(Association::HistoricalAttestation, 10, quorum, times, sources);
    let changed = |change: fn(&mut MeterKeySource)| {
        let mut source = source(&[1, 2], "A");
        change(&mut source);
        check(1, &[1, 2], &[source])
    };
    assert_eq!(check(1, &[1, 2], &[source(&[1], "A"), source(&[2], "A")]), None);
    assert_eq!(check(2, &[1, 2], &[source(&[1, 2], "A"), source(&[1, 2], "B")]), None);
    assert_eq!(check(2, &[1, 2], &[source(&[1, 2], "A"), source(&[1], "B")]), Some(InsufficientQuorum));
    assert_eq!(check(2, &[1], &[source(&[1], "A"), source(&[1], "A")]), Some(Ambiguous));
    assert_eq!(check(1, &[1, 1], &[source(&[1], "A")]), Some(Ambiguous));
    assert_eq!(check(1, &[1, 2], &[source(&[1], "A")]), Some(Missing));
    assert_eq!(check(1, &[], &[]), Some(Missing));
    assert_eq!(check(1, &[1], &[source(&[1, 2], "A")]), Some(RecordConflict));
    assert_eq!(changed(|s| s.spki_sha256 = None), Some(Unsupported));
    assert_eq!(changed(|s| s.verified_at = 11), Some(EvidenceExpired));
    assert_eq!(changed(|s| s.valid_until = 9), Some(EvidenceExpired));
    assert_eq!(changed(|s| s.attestation_valid_until = Some(1)), Some(EvidenceExpired));
    assert_eq!(changed(|s| s.revoked_from = Some(2)), Some(Revoked));
    assert_eq!(changed(|s| s.revoked_from = Some(3)), None);
    let mut foreign = source(&[2], "B");
    foreign.spki_sha256 = Some("b".into());
    assert_eq!(check(1, &[1, 2], &[source(&[1], "A"), foreign]), Some(KeyConflict));
    // For a snapshot it counts whether the key is revoked now.
    let revoked = MeterKeySource { revoked_from: Some(10), ..source(&[1], "A") };
    assert_eq!(association_failure(Association::CurrentSnapshot, 10, 1, &[1], &[revoked]), Some(Revoked));
}

type Verify = fn(PublicKeyEvidence<'_>, &EvidenceRequest) -> Result<VerifiedEvidence, EvidenceFailure>;

/// Accepts proofs with the context `example` and keeps their texts.
struct Verifier {
    digest: String,
    verify: Verify,
    seen: Mutex<Vec<(String, Option<String>)>>,
}

impl Verifier {
    fn new(digest: &str, verify: Verify) -> Arc<Self> {
        Arc::new(Self { digest: digest.into(), verify, seen: Mutex::default() })
    }
}

impl EvidenceVerifier for Verifier {
    fn supports(&self, context: &str) -> bool {
        context == "example"
    }
    fn policy_sha256(&self) -> &str {
        &self.digest
    }
    fn verify(&self, evidence: PublicKeyEvidence<'_>, request: &EvidenceRequest) -> Result<VerifiedEvidence, EvidenceFailure> {
        self.seen.lock().unwrap().push((evidence.json.into(), evidence.key_statement.map(Into::into)));
        (self.verify)(evidence, request)
    }
}

fn accept(_: PublicKeyEvidence<'_>, request: &EvidenceRequest) -> Result<VerifiedEvidence, EvidenceFailure> {
    let mut binding = binding(&request.measurement_times, "RNO-1");
    binding.signature_method = Some("OCMF".into());
    binding.evidence.association = request.association;
    Ok(VerifiedEvidence { bindings: vec![binding], publications: Vec::new() })
}

#[test]
fn one_verifier_decides() {
    let request = EvidenceRequest {
        evse_id: "DE*POI*E1*1".into(), meter_serial_number: "CHARGY-POI-METER-001".into(), signature_method: "OCMF".into(),
        roaming_network_id: None, association: Association::HistoricalAttestation, evaluated_at: NOW, measurement_times: vec![START, END],
    };
    let verifier: Arc<dyn EvidenceVerifier> = Verifier::new(&"1".repeat(64), accept);
    let verify = |json: &str, request: &EvidenceRequest, verifiers: &[Arc<dyn EvidenceVerifier>]| {
        verify_public_key_evidence(json, request, verifiers, None).map(|evidence| evidence.bindings.len())
    };
    let proof = r#"{"@context":"example"}"#;
    let one = std::slice::from_ref(&verifier);
    assert_eq!(verify(proof, &request, one), Ok(1));
    assert_eq!(verify(proof, &request, &[]), Err(EvidenceFailure::UnknownContext));
    assert_eq!(verify(r#"{"@context":"other"}"#, &request, one), Err(EvidenceFailure::UnknownContext));
    assert_eq!(verify(proof, &request, &[verifier.clone(), verifier.clone()]), Err(EvidenceFailure::AmbiguousVerifier));
    for json in ["{}", "null", "[]", "{", r#"{"@context":1}"#, r#"{"@context":" "}"#, r#"{"@context":"x","@context":"example"}"#] {
        assert_eq!(verify(json, &request, one), Err(EvidenceFailure::InvalidJson), "{json}");
    }
    let changed = |change: fn(&mut EvidenceRequest)| {
        let mut request = request.clone();
        change(&mut request);
        verify(proof, &request, one)
    };
    assert_eq!(changed(|r| r.measurement_times.clear()), Err(EvidenceFailure::InvalidRequest));
    assert_eq!(changed(|r| r.measurement_times.push(NOW + 1)), Err(EvidenceFailure::InvalidRequest));
    assert_eq!(changed(|r| r.evse_id.clear()), Err(EvidenceFailure::InvalidRequest));
    assert_eq!(changed(|r| r.evse_id = "other".into()), Err(EvidenceFailure::BindingMismatch));
    assert_eq!(changed(|r| r.signature_method = "GDF".into()), Err(EvidenceFailure::BindingMismatch));
    assert_eq!(changed(|r| r.roaming_network_id = Some("other".into())), Err(EvidenceFailure::BindingMismatch));
    // The verifier answers for less than what was asked.
    let partial: Arc<dyn EvidenceVerifier> = Verifier::new(&"1".repeat(64), |evidence, request| {
        accept(evidence, &EvidenceRequest { measurement_times: request.measurement_times[..1].to_vec(), ..request.clone() })
    });
    assert_eq!(verify(proof, &request, &[partial]), Err(EvidenceFailure::BindingMismatch));
}

/// The checks of the proofs per session of a file.
fn checks(verifier: &Arc<Verifier>, document: &str) -> Vec<Value> {
    let policy = MeterKeyPolicy {
        requirements: Requirements::new(Association::HistoricalAttestation, NOW), source: KeySource::EmbeddedProofs(vec![verifier.clone()]),
    };
    match Chargy::default().with_meter_key_policy(policy).unwrap().verify(&[InputFile::new("a.json", document)]) {
        Outcome::Record(record) => record.sessions().map(|session| {
            let dimensions = &session.json["verificationResult"]["dimensions"];
            json!([dimensions["keyTrust"], dimensions["proofChecks"].as_array().unwrap().iter()
                .map(|check| json!([check["location"], check["reason"]])).collect::<Value>()])
        }).collect(),
        _ => Vec::new(),
    }
}

#[test]
fn proofs_belong_to_one_session() {
    let verifier = Verifier::new(&"1".repeat(64), |_, _| Err(EvidenceFailure::ProofRejected));
    let series = json!([{ "energyMeterId": "M", "values": [{ "timestamp": "2026-06-01T10:00:00Z", "value": 1 }] }]);
    let session = |id: &str| json!({ "@id": id, "@context": crate::formats::contexts::OCMF, "EVSEId": "E", "measurements": series });
    let record = |sessions: Value, more: &str| {
        let text = json!({ "@context": crate::formats::contexts::RECORD, "@id": "r", "chargingSessions": sessions }).to_string();
        format!("{}{more}}}", &text[..text.len() - 1])
    };
    let wrapper = |more: &str| {
        format!(r#","poiEvidence":{{"@context":"https://open.charging.cloud/contexts/chargy/poiEvidence/v1","EVSEId":"E"{more},
            "bootstrap":{{"keyStatement":{{"keyStatement":{{"n":2.50}}}}}},"historicalEvidence":{{"@context":"example","amount":1.50}}}}"#)
    };
    let one = json!([session("a")]);
    let two = json!([session("a"), session("b")]);
    let outcome = |status: &str, reason: &str| json!([status, [["record", reason]]]);
    let rejected = outcome("invalid-evidence", "proof-rejected");
    let ambiguous = outcome("invalid-evidence", "ambiguous-session");

    assert_eq!(checks(&verifier, &record(one.clone(), &wrapper(""))), [rejected.clone()]);
    // The signature of the proof covers its text, not only the numbers in it.
    assert_eq!(*verifier.seen.lock().unwrap(), [(r#"{"@context":"example","amount":1.50}"#.to_string(), Some(r#"{"n":2.50}"#.to_string()))]);
    assert_eq!(checks(&verifier, &record(one.clone(), &wrapper(r#","sessionId":"b""#))), [outcome("invalid-evidence", "wrapper-mismatch")]);
    assert_eq!(checks(&verifier, &record(one.clone(), &wrapper(r#","roamingNetworkId":1"#))), [outcome("invalid-evidence", "wrapper-mismatch")]);
    assert_eq!(checks(&verifier, &record(two.clone(), &wrapper(""))), [ambiguous.clone(), ambiguous.clone()]);
    assert_eq!(checks(&verifier, &record(two.clone(), &wrapper(r#","sessionId":"b""#))), [json!(["unsupported", []]), rejected.clone()]);
    assert_eq!(checks(&verifier, &record(json!([session("a"), session("a")]), &wrapper(r#","sessionId":"a""#))), [ambiguous.clone(), ambiguous.clone()]);
    assert_eq!(checks(&verifier, &record(one.clone(), r#","publicKeyEvidence":{}"#)), [ambiguous.clone()]);
    assert_eq!(checks(&verifier, &record(two, r#","publicKeyEvidence":[]"#)), [ambiguous.clone(), ambiguous]);
    assert_eq!(checks(&verifier, &record(one.clone(), r#","publicKeyEvidence":["{\"@context\":\"example\"}"]"#)), [rejected]);
    assert_eq!(checks(&verifier, &record(one.clone(), r#","publicKeyEvidence":[{"@context":"x"}]"#)), [outcome("unsupported", "unknown-context")]);
    let mut own = session("a");
    own["publicKeyEvidence"] = json!([{ "@context": "example" }, 1]);
    assert_eq!(checks(&verifier, &record(json!([own]), "")),
        [json!(["invalid-evidence", [["session", "proof-rejected"], ["session", "invalid-json"]]])]);
    // Two proofs under one name have no single meaning.
    assert!(checks(&verifier, &record(one, r#","poiEvidence":{},"poiEvidence":{}"#)).is_empty());
}
