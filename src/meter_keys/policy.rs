/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::fmt;
use std::sync::Arc;

use super::EvidenceVerifier;
use crate::error::{bail, Error, Result};
use crate::json::{JsonExt, Value};
use crate::model::text_enum;

text_enum! {
    /// What a source says about a key and a meter.
    Association {
        /// They belong together now. This does not tell which key the meter
        /// had when it signed.
        CurrentSnapshot = "current-snapshot",
        /// They belonged together when the readings were taken.
        HistoricalAttestation = "historical-attestation",
    }
}

/// How keys of meters are judged. All times are Unix milliseconds.
#[derive(Debug, Clone, PartialEq)]
pub struct Requirements {
    pub association: Association,
    /// The time for which validity periods are checked.
    pub evaluated_at: i64,
    /// How many independent operators have to agree.
    pub minimum_operators: usize,
    pub revocations: Vec<Revocation>,
}

impl Requirements {
    pub fn new(association: Association, evaluated_at: i64) -> Self {
        Self { association, evaluated_at, minimum_operators: 1, revocations: Vec::new() }
    }
}

/// A key that is no longer trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    /// SHA-256 of the SubjectPublicKeyInfo in lower-case hex.
    pub spki_sha256: String,
    pub effective_at: i64,
}

/// Where the trust in the keys comes from.
#[derive(Clone)]
pub enum KeySource {
    /// Keys the application trusts. Never fill this from a record or a report.
    Bindings(Vec<MeterKeyBinding>),
    /// Proofs within the records, checked by these verifiers.
    EmbeddedProofs(Vec<Arc<dyn EvidenceVerifier>>),
}

impl fmt::Debug for KeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bindings(bindings) => f.debug_tuple("Bindings").field(bindings).finish(),
            Self::EmbeddedProofs(verifiers) => {
                f.debug_list().entries(verifiers.iter().map(|verifier| verifier.policy_sha256())).finish()
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct MeterKeyPolicy {
    pub requirements: Requirements,
    pub source: KeySource,
}

/// A public key as it was published.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoundKey {
    pub id: String,
    pub id_scheme: String,
    pub canonical_id: String,
    pub value: String,
    /// For example `["SubjectPublicKeyInfo", "DER", "base64"]`.
    pub encodings: Vec<String>,
    /// For example `ECDSA-secp256r1`.
    pub algorithm: String,
}

/// Who published a binding, and for which time it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingEvidence {
    pub association: Association,
    pub verified_at: i64,
    pub valid_until: i64,
    /// The readings a historical attestation covers.
    pub measurement_times: Vec<i64>,
    pub historical_statement_digest: Option<String>,
    pub attestation_valid_until: Option<i64>,
    pub roaming_network_id: String,
    pub roaming_network_operator_id: String,
    pub commit_id: String,
    pub revision: u64,
    pub tree_root: String,
    pub key_statement_digest: String,
}

/// A meter at an EVSE and its public key, from a source the application
/// trusts. That a document contains such data does not make it trustworthy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeterKeyBinding {
    /// `None` when the source does not say it.
    pub signature_method: Option<String>,
    pub evse_id: String,
    pub charging_station_id: String,
    pub meter_id: String,
    pub meter_serial_number: String,
    pub key: BoundKey,
    pub evidence: BindingEvidence,
}

/// A time ECMAScript can express, not before 1970.
pub(super) fn is_instant(time: i64) -> bool {
    (0..=8_640_000_000_000_000).contains(&time)
}

pub(super) fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn is_trimmed(text: &str) -> bool {
    !text.is_empty() && crate::import::trim(text) == text
}

impl MeterKeyPolicy {
    /// Fails for mistakes of the application. They are not a property of a
    /// record, so no record may be judged with them.
    pub fn validate(&self) -> Result<()> {
        let requirements = &self.requirements;
        if !is_instant(requirements.evaluated_at) || requirements.minimum_operators == 0 {
            bail!("Invalid meter-key evaluation time, association or quorum");
        }
        if requirements.revocations.iter().any(|r| !is_sha256(&r.spki_sha256) || !is_instant(r.effective_at)) {
            bail!("Invalid meter-key revocation");
        }
        match &self.source {
            KeySource::Bindings(bindings) => validate_bindings(bindings, requirements.association),
            KeySource::EmbeddedProofs(verifiers) if verifiers.iter().all(|verifier| is_sha256(verifier.policy_sha256())) => Ok(()),
            KeySource::EmbeddedProofs(_) => bail!("Missing verifier policy digest"),
        }
    }
}

pub(super) fn validate_bindings(bindings: &[MeterKeyBinding], association: Association) -> Result<()> {
    let is_valid = |binding: &MeterKeyBinding| {
        let e = &binding.evidence;
        e.association == association
            && [e.verified_at, e.valid_until].into_iter().chain(e.attestation_valid_until).all(is_instant)
            && [&e.roaming_network_operator_id, &e.roaming_network_id, &e.commit_id, &e.key_statement_digest, &e.tree_root,
                &binding.evse_id, &binding.meter_serial_number, &binding.meter_id, &binding.charging_station_id, &binding.key.id]
                .into_iter().all(|text| is_trimmed(text))
            && (association == Association::CurrentSnapshot
                || (!e.measurement_times.is_empty() && e.measurement_times.iter().all(|time| is_instant(*time))))
    };
    if !bindings.iter().all(is_valid) {
        bail!("Invalid meter-key binding or mismatched association");
    }
    Ok(())
}

/// Policies as JSON, the way they are stored next to an application.
impl MeterKeyPolicy {
    /// Reads `{ association, evaluatedAt, bindings: […], minimumOperators?,
    /// revocations? }`. Never use this for a part of a record.
    pub fn from_json(json: &Value) -> Result<Self> {
        let requirements = Requirements {
            association: text(json, "association")?.parse()?,
            evaluated_at: integer(json, "evaluatedAt")?,
            minimum_operators: match json.get("minimumOperators") {
                None => 1,
                Some(_) => usize::try_from(integer(json, "minimumOperators")?).unwrap_or_default(),
            },
            revocations: list(json, "revocations", json.has("revocations"))?.map(|revocation| Ok(Revocation {
                spki_sha256: text(revocation, "spkiSha256")?, effective_at: integer(revocation, "effectiveAt")?,
            })).collect::<Result<_>>()?,
        };
        let bindings = json.arr_at("bindings").ok_or_else(|| missing("bindings"))?;
        let bindings = bindings.iter().map(MeterKeyBinding::from_json).collect::<Result<_>>()?;
        let policy = Self { requirements, source: KeySource::Bindings(bindings) };
        policy.validate().map(|()| policy)
    }
}

impl MeterKeyBinding {
    pub fn from_json(json: &Value) -> Result<Self> {
        let (key, e) = (&json["key"], &json["evidence"]);
        let optional = |owner: &Value, name| owner.str_at(name).map(Into::into);
        Ok(Self {
            signature_method: optional(json, "signatureMethod"),
            evse_id: text(json, "evseId")?,
            charging_station_id: text(json, "chargingStationId")?,
            meter_id: text(json, "meterId")?,
            meter_serial_number: text(json, "meterSerialNumber")?,
            key: BoundKey {
                id: text(key, "id")?,
                id_scheme: text(key, "idScheme")?,
                canonical_id: text(key, "canonicalId")?,
                value: text(key, "value")?,
                encodings: list(key, "encodings", true)?.map(|step| step.as_str().map(Into::into).ok_or_else(|| missing("encodings")))
                    .collect::<Result<_>>()?,
                algorithm: text(key, "algorithm")?,
            },
            evidence: BindingEvidence {
                association: text(e, "association")?.parse()?,
                verified_at: integer(e, "verifiedAt")?,
                valid_until: integer(e, "validUntil")?,
                measurement_times: times(e)?,
                historical_statement_digest: optional(e, "historicalStatementDigest"),
                attestation_valid_until: e.get("attestationValidUntil").map(|_| integer(e, "attestationValidUntil")).transpose()?,
                roaming_network_id: text(e, "roamingNetworkId")?,
                roaming_network_operator_id: text(e, "roamingNetworkOperatorId")?,
                commit_id: text(e, "commitId")?,
                revision: u64::try_from(integer(e, "revision")?).map_err(|_| missing("revision"))?,
                tree_root: text(e, "treeRoot")?,
                key_statement_digest: text(e, "keyStatementDigest")?,
            },
        })
    }
}

pub(super) fn missing(name: &str) -> Error {
    Error::new(format!("Invalid or missing '{name}' in a meter-key policy"))
}

pub(super) fn text(owner: &Value, name: &str) -> Result<String> {
    owner.str_at(name).map(Into::into).ok_or_else(|| missing(name))
}

/// Something else than a list must not count as an empty one.
fn list<'v>(owner: &'v Value, name: &str, required: bool) -> Result<impl Iterator<Item = &'v Value>> {
    if required && !owner.get(name).is_some_and(Value::is_array) {
        return Err(missing(name));
    }
    Ok(owner.items(name))
}

/// The member `measurementTimes`, which may be missing.
pub(super) fn times(owner: &Value) -> Result<Vec<i64>> {
    owner.items("measurementTimes").map(|time| whole(time).ok_or_else(|| missing("measurementTimes"))).collect()
}

fn whole(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_f64().filter(|n| n.fract() == 0.0 && n.abs() < 9e15).map(|n| n as i64))
}

pub(super) fn integer(owner: &Value, name: &str) -> Result<i64> {
    owner.get(name).and_then(whole).ok_or_else(|| missing(name))
}
