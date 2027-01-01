/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A live link and its updates. Every update has to refer to the document
//! before it, and to contain all of its readings.
//!
//! The signatures prove that all documents have the same author. Who that is,
//! only [`Authority`] can tell.

use std::collections::HashSet;

use super::CONTEXT;
use crate::bytes::{sha256, to_hex};
use crate::document_signatures::{collect_public_keys, verify_document_with_keys, DocumentPublicKey, DocumentSignaturesStatus};
use crate::error::{bail, Error, Result};
use crate::json::{canonical, json, parse, JsonExt, Value};
use crate::time::parse_date;

const MAX_DOCUMENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_READINGS: usize = 2000;

/// A live link with valid signatures of its own keys.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct LiveSessionDocument {
    pub json: Value,
    pub id: String,
    pub evse_id: String,
    pub meter_serial_number: String,
    /// All OCMF documents of the session so far.
    pub readings: Vec<String>,
    /// SHA-256 of the canonical JSON, by which the next document refers to it.
    pub reference: String,
}

/// The charging station operator of a session and its keys, known from another
/// source than the live link.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Authority {
    pub operator_id: String,
    pub charging_station_id: String,
    pub evse_id: String,
    pub keys: Vec<DocumentPublicKey>,
}

fn object<'a>(owner: &'a Value, key: &str) -> Result<&'a Value> {
    owner.get(key).filter(|value| value.is_object()).ok_or_else(|| Error::new(format!("Expected a live-session object '{key}'")))
}

fn text<'a>(owner: &'a Value, key: &str) -> Result<&'a str> {
    owner.str_at(key).filter(|text| !text.is_empty()).ok_or_else(|| Error::new(format!("Missing live-session identity '{key}'")))
}

fn signing_keys(keys: Vec<DocumentPublicKey>) -> Vec<DocumentPublicKey> {
    keys.into_iter().filter(|key| key.key_usage.iter().any(|usage| usage == "signCTRs")).collect()
}

impl LiveSessionDocument {
    /// `now` in Unix milliseconds.
    pub fn read(document: &str, now: i64) -> Result<Self> {
        if document.len() > MAX_DOCUMENT_BYTES {
            bail!("The live-session document is too large");
        }
        let json = parse(document)?;
        if json.str_at("@context") != Some(CONTEXT) {
            bail!("Unsupported live-session context");
        }
        let created = parse_date(text(&json, "created")?);
        match (created, parse_date(text(&json, "lastUpdated")?)) {
            (Some(created), Some(updated)) if created <= updated && updated <= now => {}
            _ => bail!("Invalid/future live-session timestamps"),
        }
        let evse = object(object(&json, "chargingStation")?, "EVSE")?;
        let meter = object(evse, "energyMeter")?;
        object(&json, "chargingStationOperator")?;

        let signatures = json.items("signatures");
        if signatures.len() == 0
            || !signatures.clone().all(|signature| signature["signedData"]["excludedProperties"] == json!(["signatures"])) {
            bail!("The signatures have to cover the complete document");
        }
        let readings = match json.get("signedMeterValues") {
            None => Vec::new(),
            Some(section) if section["encodings"] == json!(["OCMF"]) => section.arr_at("values").and_then(|values|
                values.iter().map(|value|
                    value.as_str().filter(|raw| raw.starts_with("OCMF|")).map(str::to_string)).collect::<Option<Vec<_>>>())
                .ok_or_else(|| Error::new("The meter values have to be original OCMF documents"))?,
            Some(_) => bail!("The meter values have to be original OCMF documents"),
        };
        if readings.len() > MAX_READINGS || readings.iter().collect::<HashSet<_>>().len() != readings.len() {
            bail!("Duplicate or excessive live readings");
        }
        if json.get("docRefIdGeneration").is_some_and(|steps| !steps.is_null() && *steps != json!(["SHA-256", "hex"])) {
            bail!("Unsupported live document reference pipeline");
        }
        let document = Self {
            id: text(&json, "@id")?.into(),
            evse_id: text(evse, "@id")?.into(),
            meter_serial_number: text(meter, "serialNumber")?.into(),
            readings,
            reference: to_hex(&sha256(canonical(&json).as_bytes())),
            json,
        };
        if !document.is_signed_by(&document.keys()) {
            bail!("Live document signature is not valid with the keys of the operator in the document");
        }
        Ok(document)
    }

    /// Reads the next document of the session. It must have the same keys.
    pub fn read_update(&self, document: &str, now: i64) -> Result<Self> {
        let next = Self::read(document, now)?;
        self.check_update(&next)?;
        if !next.is_signed_by(&self.keys()) {
            bail!("Live CPO document key changed without an authorized transition");
        }
        Ok(next)
    }

    fn operator(&self) -> &Value {
        &self.json["chargingStationOperator"]
    }

    fn keys(&self) -> Vec<DocumentPublicKey> {
        signing_keys(collect_public_keys(&json!({ "chargingStationOperator": self.operator() })))
    }

    fn is_signed_by(&self, keys: &[DocumentPublicKey]) -> bool {
        verify_document_with_keys(&self.json, keys).status == DocumentSignaturesStatus::AllValid
    }

    fn check_update(&self, next: &Self) -> Result<()> {
        if self.id != next.id || self.evse_id != next.evse_id || self.meter_serial_number != next.meter_serial_number
            || ["created", "chargingSessionId"].iter().any(|key| self.json.get(key) != next.json.get(key))
            || self.operator().get("@id") != next.operator().get("@id")
        {
            bail!("Live-session identity changed");
        }
        let updated = |document: &Self| document.json.str_at("lastUpdated").and_then(parse_date);
        if updated(next) <= updated(self) || text(&next.json, "updates")?.to_lowercase() != self.reference {
            bail!("Live update does not follow the original accepted predecessor");
        }
        if !next.readings.starts_with(&self.readings) {
            bail!("Previously received signed readings were removed, reordered or replaced");
        }
        Ok(())
    }
}

impl Authority {
    /// Reads a document that has to be signed by this operator. A new key may
    /// only follow on `previous` when one of the old keys signed as well.
    pub fn read(&self, document: &str, previous: Option<&LiveSessionDocument>, now: i64) -> Result<LiveSessionDocument> {
        let current = LiveSessionDocument::read(document, now)?;
        let ids = [(current.operator(), &self.operator_id), (&current.json["chargingStation"], &self.charging_station_id)];
        if current.evse_id != self.evse_id || ids.iter().any(|(owner, id)| owner.str_at("@id") != Some(id.as_str())) {
            bail!("The live document does not belong to the authorized operator, station and EVSE");
        }
        if !current.is_signed_by(&signing_keys(self.keys.clone())) {
            bail!("The live document signature is not authorized by the proven operator");
        }
        if let Some(previous) = previous {
            previous.check_update(&current)?;
            if verify_document_with_keys(&current.json, &previous.keys()).valid_count() == 0 {
                bail!("A new document key requires a co-signature of an old key");
            }
        }
        Ok(current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vanaheimr_cose::eddsa::{eddsa_public_key_for, eddsa_sign};
    use vanaheimr_cose::CoseCurve::Ed25519;

    const WAITING: &str = include_str!("../../tests/fixtures/live-session/00-waiting.json");
    const STARTED: &str = include_str!("../../tests/fixtures/live-session/01-start.json");
    const RUNNING: &str = include_str!("../../tests/fixtures/live-session/02-intermediate.json");

    fn now() -> i64 {
        parse_date("2026-11-01T00:16:21Z").unwrap()
    }

    fn read(document: &str) -> LiveSessionDocument {
        LiveSessionDocument::read(document, now()).unwrap()
    }

    /// The keys of the fixtures come from such seeds as well.
    fn key(seed: u8) -> (Value, String) {
        let public = eddsa_public_key_for(Ed25519, &[seed; 32]).unwrap();
        let info = crate::crypto::der::encode_public_key_info("1.3.101.112", None, &public);
        (json!({ "algorithm": "EdDSA-Ed25519", "encodings": ["raw", "hex"], "value": to_hex(&public),
            "keyUsage": ["signCTRs"] }), to_hex(&sha256(&info)))
    }

    /// The next document of `previous`, signed with these keys.
    fn follow(previous: &str, seeds: &[u8]) -> String {
        let before = read(previous);
        let mut json = before.json.clone();
        json.as_object_mut().unwrap().remove("signatures");
        json["lastUpdated"] = crate::time::to_iso_string(parse_date(before.json.str_at("lastUpdated").unwrap()).unwrap() + 1000).into();
        json["updates"] = before.reference.to_uppercase().into();
        json["chargingStationOperator"]["publicKeys"] = seeds.iter().map(|seed| key(*seed).0).collect();
        let message = canonical(&json);
        json["signatures"] = seeds.iter().map(|seed| json!({
            "keyId": key(*seed).1, "algorithm": "EdDSA-Ed25519", "signedData": { "excludedProperties": ["signatures"] },
            "encodings": ["hex"], "value": to_hex(&eddsa_sign(Ed25519, message.as_bytes(), &[*seed; 32]).unwrap()),
        })).collect();
        json.to_string()
    }

    fn authority(seeds: &[u8]) -> Authority {
        let keys = json!({ "publicKeys": seeds.iter().map(|seed| key(*seed).0).collect::<Value>() });
        Authority {
            operator_id: "DE*POI".into(), charging_station_id: "DE*POI*S1".into(), evse_id: "DE*POI*E1*1".into(),
            keys: collect_public_keys(&keys),
        }
    }

    #[test]
    fn updates_follow_each_other() {
        let waiting = read(WAITING);
        let started = waiting.read_update(STARTED, now()).unwrap();
        let running = started.read_update(RUNNING, now()).unwrap();
        assert_eq!((waiting.readings.len(), started.readings.len(), running.readings.len()), (0, 1, 2));

        assert!(waiting.read_update(RUNNING, now()).unwrap_err().to_string().contains("predecessor"));
        assert!(waiting.read_update(WAITING, now()).is_err());
        assert!(LiveSessionDocument::read(WAITING, 0).unwrap_err().to_string().contains("future"));
    }

    #[test]
    fn changed_documents_are_refused() {
        for (key, value) in [
            ("lastUpdated", json!("2026-11-01T00:05:02Z")), ("docRefIdGeneration", json!(["MD5", "hex"])),
            ("signedMeterValues", Value::Null), ("signatures", json!([])), ("@context", json!([CONTEXT])),
        ] {
            let mut document = parse(STARTED).unwrap();
            document[key] = value;
            document["signatureVerification"] = json!({ "status": "allValid" });
            assert!(LiveSessionDocument::read(&document.to_string(), now()).is_err(), "{key}");
        }
    }

    #[test]
    fn readings_cannot_disappear() {
        let mut started = read(&follow(STARTED, &[161]));
        started.readings.insert(0, "OCMF|a|b".into());
        let next = follow(&follow(STARTED, &[161]), &[161]);
        assert!(started.read_update(&next, now()).unwrap_err().to_string().contains("removed"));
    }

    #[test]
    fn only_the_operator_is_authorized() {
        assert!(authority(&[161]).read(WAITING, None, now()).is_ok());
        // A valid signature of somebody else.
        let forged = follow(WAITING, &[199]);
        assert!(LiveSessionDocument::read(&forged, now()).is_ok());
        assert!(authority(&[161]).read(&forged, None, now()).is_err());
        assert!(Authority { operator_id: "FOREIGN".into(), ..authority(&[161]) }.read(WAITING, None, now()).is_err());
        let mut other_usage = authority(&[161]);
        other_usage.keys[0].key_usage = vec!["priceStatements".into()];
        assert!(other_usage.read(WAITING, None, now()).is_err());
    }

    #[test]
    fn an_old_key_introduces_the_new_one() {
        let (started, both) = (read(STARTED), authority(&[161, 162]));
        let bridge = follow(STARTED, &[161, 162]);
        let after = follow(&bridge, &[162]);
        let bridged = both.read(&bridge, Some(&started), now()).unwrap();
        assert_eq!(both.read(&after, Some(&bridged), now()).unwrap().readings.len(), 1);
        assert!(both.read(&follow(STARTED, &[162]), Some(&started), now()).unwrap_err().to_string().contains("co-signature"));
        assert!(authority(&[161]).read(&bridge, Some(&started), now()).is_err());
        assert!(started.read_update(&follow(STARTED, &[162]), now()).is_err());
    }
}
