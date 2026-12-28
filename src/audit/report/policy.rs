/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The rules and keys a verification is based on, and the form in which they
//! are archived. Reports contain only their digests.

use super::hash;
use crate::dcc::TrustPolicy;
use crate::document_signatures::DocumentPublicKey;
use crate::error::{bail, ensure, Error, Result};
use crate::json::{self, canonical, json, JsonExt, ObjectBuilder, Value};
use crate::meter_keys::{KeySource, MeterKeyPolicy};
use crate::{Chargy, ValidationRules};

/// Why the keys of meters are trusted.
#[derive(Debug, Clone)]
pub enum MeterKeyTrust {
    /// Keys the application trusts, see [`MeterKeyPolicy::from_json`].
    Bindings(Value),
    /// Proofs within the records. Such a policy consists of program code and
    /// cannot be archived.
    Proofs(MeterKeyPolicy),
}

/// What the application decides about a verification. All parts are JSON, the
/// form in which they are archived and in which their digests are calculated.
/// `None` leaves a question open, or takes the defaults of this library.
#[derive(Debug, Clone, Default)]
pub struct VerificationPolicy {
    /// See [`ValidationRules`].
    pub validation_rules: Option<Value>,
    /// The keys of vehicles and other signers: `[{ algorithm, encodings, value,
    /// keyUsage, id?, subject?, source?, energyMeterIds?, certificateRole? }]`.
    pub ev_public_keys: Option<Value>,
    pub meter_key_trust: Option<MeterKeyTrust>,
    /// See [`TrustPolicy::from_json`].
    pub dcc_trust: Option<Value>,
}

impl VerificationPolicy {
    /// To pin a policy that was reviewed before. Never take the digest from the
    /// package it is needed for.
    pub fn sha256(&self) -> Result<String> {
        Ok(super::digest(self.archive()?.as_bytes()))
    }

    /// The archived form.
    pub(crate) fn archive(&self) -> Result<String> {
        let meter_key_trust = match &self.meter_key_trust {
            None => &Value::Null,
            Some(MeterKeyTrust::Bindings(bindings)) => bindings,
            Some(MeterKeyTrust::Proofs(_)) => bail!("A policy with verifiers for embedded proofs is not serializable"),
        };
        let policy = ObjectBuilder::new()
            .set("validationRules", self.rules().as_json().clone())
            .set("evPublicKeys", self.ev_public_keys.clone().unwrap_or_default())
            .set("meterKeyTrust", meter_key_trust.clone())
            .opt("dccTrust", self.dcc_trust.as_ref().map(normalize_certificate_policy));
        Ok(canonical(&policy.build()))
    }

    /// Reads an archived policy whose digest the reader has approved.
    pub(crate) fn restore(text: &str, approved_sha256: &str) -> Result<Self> {
        ensure!(super::digest(text.as_bytes()) == approved_sha256, "The policy of the package is not the independently approved one");
        let mut archived = json::parse(text)?;
        let mut take = |name: &str| archived.get_mut(name).map(Value::take);
        let not_null = |value: Option<Value>| value.filter(|value| !value.is_null());
        let trust = not_null(take("meterKeyTrust"));
        if let Some(verifiers) = trust.as_ref().and_then(|trust| trust.get("verifiers")) {
            // The proofs would have to be checked by someone, so ignoring them
            // is not an option.
            bail!("The policy needs a verifier for embedded proofs this library does not have: {}",
                  verifiers.get(0).and_then(|verifier| verifier.str_at("verifier")).unwrap_or("unknown"));
        }
        let policy = Self {
            validation_rules: not_null(take("validationRules")),
            ev_public_keys: not_null(take("evPublicKeys")),
            meter_key_trust: trust.map(MeterKeyTrust::Bindings),
            dcc_trust: take("dccTrust"),
        };
        ensure!(policy.archive()? == text, "Invalid archived policy");
        Ok(policy)
    }

    pub(super) fn rules(&self) -> ValidationRules {
        self.validation_rules.clone().map_or_else(ValidationRules::default, ValidationRules::new)
    }

    /// A verifier with this policy. Without `certificates` it does not look at
    /// calibration certificates.
    pub(super) fn verifier(&self, certificates: bool) -> Result<Chargy> {
        let mut chargy = Chargy::new(["en"]).with_validation_rules(self.rules());
        if let Some(keys) = &self.ev_public_keys {
            let keys = keys.as_array().ok_or_else(|| Error::new("The public keys of vehicles must be a list"))?;
            chargy = chargy.with_ev_public_keys(keys.iter().map(vehicle_key).collect::<Result<_>>()?);
        }
        if !certificates {
            chargy = chargy.with_dcc_trust(None);
        } else if let Some(trust) = &self.dcc_trust {
            chargy = chargy.with_dcc_trust(Some(TrustPolicy::from_json(&normalize_certificate_policy(trust))?));
        }
        match &self.meter_key_trust {
            None => Ok(chargy),
            Some(MeterKeyTrust::Bindings(bindings)) => chargy.with_meter_key_policy(MeterKeyPolicy::from_json(bindings)?),
            Some(MeterKeyTrust::Proofs(policy)) => chargy.with_meter_key_policy(policy.clone()),
        }
    }

    pub(super) fn meter_key_digest(&self) -> Option<String> {
        self.meter_key_trust.as_ref().map(|trust| match trust {
            MeterKeyTrust::Bindings(bindings) => hash(bindings),
            MeterKeyTrust::Proofs(policy) => hash(&describe_proofs(policy)),
        })
    }

    /// Which keys the verification relied on, for an audit.
    pub(super) fn trust_profile(&self) -> Result<Value> {
        let mut anchors = Vec::new();
        let mut add = |kind: &str, value: &Value| anchors.push(json!({ "kind": kind, "sha256": hash(value) }));
        self.ev_public_keys.iter().flat_map(|keys| keys.as_array().into_iter().flatten()).for_each(|key| add("ev-key", key));
        let bindings = match &self.meter_key_trust {
            Some(MeterKeyTrust::Bindings(bindings)) => bindings,
            _ => &Value::Null,
        };
        bindings.items("bindings").for_each(|binding| add("meter-key", &binding["key"]));
        if let Some(trust) = &self.dcc_trust {
            normalize_certificate_policy(trust).items("trustedKeys").for_each(|key| add("dcc-key", key));
        }
        Ok(json!({ "profile": "evqi-trust/v1", "configurationSha256": self.sha256()?, "association": bindings["association"],
                   "evaluatedAt": bindings["evaluatedAt"], "anchors": anchors }))
    }
}

fn describe_proofs(policy: &MeterKeyPolicy) -> Value {
    let requirements = &policy.requirements;
    let verifiers = match &policy.source {
        KeySource::EmbeddedProofs(verifiers) => &verifiers[..],
        KeySource::Bindings(_) => &[],
    };
    let revocations: Vec<_> = requirements.revocations.iter()
        .map(|revocation| json!({ "spkiSha256": revocation.spki_sha256, "effectiveAt": revocation.effective_at })).collect();
    ObjectBuilder::new()
        .set("association", requirements.association.as_str())
        .set("evaluatedAt", requirements.evaluated_at)
        .opt("minimumOperators", Some(requirements.minimum_operators).filter(|minimum| *minimum != 1))
        .opt("revocations", Some(revocations).filter(|revocations| !revocations.is_empty()))
        .set("verifiers", verifiers.iter().map(|verifier| {
            json!({ "supportedContexts": verifier.supported_contexts(), "policySha256": verifier.policy_sha256() })
        }).collect::<Value>())
        .build()
}

fn vehicle_key(key: &Value) -> Result<DocumentPublicKey> {
    let text = |name: &str| key.str_at(name).map(ToString::to_string);
    let list = |name: &str| key.arr_at(name).map(|items| items.iter().filter_map(Value::as_str).map(Into::into).collect::<Vec<_>>());
    match (text("algorithm"), list("encodings"), text("value")) {
        (Some(algorithm), Some(encodings), Some(value)) => Ok(DocumentPublicKey {
            id: text("id"), subject: text("subject"), source: text("source"), energy_meter_ids: list("energyMeterIds"),
            certificate_role: text("certificateRole"), algorithm, encodings, value, key_usage: list("keyUsage").unwrap_or_default(),
        }),
        _ => bail!("A public key of a vehicle needs an algorithm, encodings and a value"),
    }
}

/// The same policy in only one notation: known members, hexadecimal digits in
/// lower case, and no byte order marks.
pub(super) fn normalize_certificate_policy(policy: &Value) -> Value {
    let lower = |key: &Value, name: &str| key.str_at(name).map(|hex| hex.trim().to_lowercase());
    let keys: Vec<_> = policy.items("trustedKeys").map(|key| {
        let copy = |name: &str| key.get(name).cloned();
        ObjectBuilder::new()
            .opt("keyId", copy("keyId")).opt("laboratoryCode", copy("laboratoryCode")).opt("algorithm", copy("algorithm"))
            .opt("spkiHex", lower(key, "spkiHex")).opt("publicKeyPem", copy("publicKeyPem"))
            .opt("rawPublicKeyHex", lower(key, "rawPublicKeyHex")).build()
    }).collect();
    let certificates: Vec<_> = policy.items("certificates").map(|certificate| {
        let text = certificate.str_at("xml").unwrap_or_default();
        let binary = text.strip_prefix(BINARY_CERTIFICATE).map(str::trim).filter(|hex| {
            hex.len() >= 4 && hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit())
        });
        let text = match binary {
            Some(hex) => format!("{BINARY_CERTIFICATE}{}", hex.to_lowercase()),
            None => text.strip_prefix('\u{feff}').unwrap_or(text).to_string(),
        };
        ObjectBuilder::new().opt("name", certificate.get("name").cloned()).set("xml", text).build()
    }).collect();
    let mut normalized = ObjectBuilder::new().set("trustedKeys", keys);
    for name in ["signaturePolicy", "allowFinalReleaseVersion", "maxCalibrationAgeDays", "requireFirmwareMatch"] {
        normalized = normalized.opt(name, policy.get(name).cloned());
    }
    normalized.opt("certificates", Some(certificates).filter(|certificates| !certificates.is_empty())).build()
}

/// Marks a certificate in metrological CBOR within a text.
const BINARY_CERTIFICATE: &str = "mcbor-hex:";
