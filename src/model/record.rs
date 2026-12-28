/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use crate::decimal::Decimal;
use crate::devices::Devices;
use crate::error::Result;
use crate::json::{json, JsonExt, Object, Value};
use crate::meter_keys::EmbeddedProof;
use crate::model::{
    CheckpointReplay, ReceiptScope, SessionCryptoResult, SessionVerificationResult, SignatureMaterial, SignedScope, VerificationResult,
};

/// A file as it arrived.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct InputFile {
    pub name: String,
    pub media_type: Option<String>,
    pub data: Vec<u8>,
    /// How the file was recognized while unpacking.
    pub info: Option<String>,
    /// Why the file could not be unpacked.
    pub exception: Option<String>,
    /// The archive the file came from. Keys only accompany the documents they
    /// were packed with.
    pub(crate) scope: usize,
}

impl InputFile {
    pub fn new(name: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        Self { name: name.into(), data: data.into(), ..Self::default() }
    }
    pub fn with_media_type(mut self, media_type: impl Into<String>) -> Self {
        self.media_type = Some(media_type.into());
        self
    }
}

/// Facts about a session that are not part of the document, so that no input
/// file can state them.
#[derive(Debug, Clone, Default)]
pub struct SessionOrigin {
    /// The unpacked file the session was read from.
    pub file: Option<Arc<InputFile>>,
    /// Proofs within the file about the key of the meter.
    pub(crate) proofs: Arc<[EmbeddedProof]>,
    /// The record that declares keys and issuers for the session. `None` means
    /// the record the session is part of.
    pub document: Option<Arc<Value>>,
    /// The same for receipts copied from another record, by JSON pointer
    /// relative to the session.
    pub receipt_documents: HashMap<String, Arc<Value>>,
    /// Billing data next to an Alfen data set, which its signature does not cover.
    pub unsigned_costs: BTreeSet<&'static str>,
    /// The verifiers that ran, by module.
    pub verified_by: Vec<&'static str>,
    /// Set when the session as a whole is signed.
    pub signature: Option<SignatureMaterial>,
    /// Set for signed readings, by index of the measurement and the value.
    pub reading_signatures: HashMap<(usize, usize), SignatureMaterial>,
    /// What the signatures of readings say about the meter, by the same index.
    pub reading_scopes: HashMap<(usize, usize), SignedScope>,
    /// By JSON pointer to the signature inside the session, for example
    /// `/evConfirmations/0/signatures/1`.
    pub receipt_scopes: HashMap<String, ReceiptScope>,
    /// By index in `proofChecks` and in its `publications`.
    pub checkpoints: HashMap<(usize, usize), Arc<dyn CheckpointReplay>>,
}

impl SessionOrigin {
    pub(crate) fn track(&mut self, module: &'static str) {
        if !self.verified_by.contains(&module) {
            self.verified_by.push(module);
        }
    }
}

/// A charge transparency record: the JSON document, and per charging session
/// what is known about its origin.
///
/// The document stays JSON because its signatures cover JSON, including
/// members this library does not know.
#[derive(Debug, Clone, Default)]
pub struct Record {
    pub json: Value,
    /// One entry per element of `chargingSessions`.
    pub origins: Vec<SessionOrigin>,
    /// Stations and meters. Empty before the record was verified.
    pub devices: Devices,
}

pub fn is_charge_transparency_record(data: &Value) -> bool {
    data.arr_at("chargingSessions").is_some_and(|sessions| sessions.iter().all(|s| s.str_at("@id").is_some()))
        && ["begin", "end"].iter().all(|key| data.get(key).is_none_or(Value::is_string))
}

impl Record {
    /// `None` when the document is no charge transparency record.
    pub fn new(json: Value) -> Option<Self> {
        is_charge_transparency_record(&json).then(|| {
            let count = json.items("chargingSessions").len();
            Self { json, origins: vec![SessionOrigin::default(); count], devices: Devices::default() }
        })
    }

    pub fn id(&self) -> &str {
        self.json.str_at("@id").unwrap_or_default()
    }

    pub fn sessions(&self) -> impl ExactSizeIterator<Item = Session<'_>> {
        self.json.items("chargingSessions").zip(&self.origins).map(|(json, origin)| Session { json, origin })
    }

    pub fn warnings(&self) -> &[Value] {
        self.json.arr_at("warnings").map_or(&[], Vec::as_slice)
    }

    pub fn errors(&self) -> &[Value] {
        self.json.arr_at("errors").map_or(&[], Vec::as_slice)
    }

    pub(crate) fn push_issue(&mut self, list: &str, issue: Value) {
        push(&mut self.json, list, issue);
    }

    /// The working copy for a verification: readings as plain decimals, all
    /// other members exactly as in the document. `NaN` marks a reading its
    /// container did not state. It never has an energy.
    pub(crate) fn verification_copy(&self) -> Result<Self> {
        let mut copy = self.clone();
        let mut failure = Ok(());
        for session in copy.json.get_mut("chargingSessions").and_then(Value::as_array_mut).into_iter().flatten() {
            for_each_reading(session, |reading| match Decimal::from_json(reading.get("value").unwrap_or(&Value::Null)) {
                Ok(value) => {
                    reading.insert("value".into(), value.into());
                }
                Err(_) if reading.get("value").and_then(Value::as_str) == Some("NaN") => {}
                Err(e) => failure = Err(e),
            });
        }
        failure.map(|()| copy)
    }
}

/// Appends to an array member and creates it when it is missing.
pub(crate) fn push(object: &mut Value, list: &str, item: Value) {
    if let Some(members) = object.as_object_mut() {
        match members.get_mut(list) {
            Some(Value::Array(items)) => items.push(item),
            _ => {
                members.insert(list.into(), json!([item]));
            }
        }
    }
}

pub(crate) fn for_each_reading(session: &mut Value, mut f: impl FnMut(&mut Object)) {
    for measurement in session.get_mut("measurements").and_then(Value::as_array_mut).into_iter().flatten() {
        for value in measurement.get_mut("values").and_then(Value::as_array_mut).into_iter().flatten() {
            if let Some(reading) = value.as_object_mut() {
                f(reading);
            }
        }
    }
}

/// A charging session of a verified record.
#[derive(Debug, Clone, Copy)]
pub struct Session<'a> {
    pub json: &'a Value,
    pub origin: &'a SessionOrigin,
}

impl<'a> Session<'a> {
    pub fn id(&self) -> &'a str {
        self.json.str_at("@id").unwrap_or_default()
    }
    pub fn evse_id(&self) -> Option<&'a str> {
        self.json.str_at("EVSEId")
    }
    /// `Unvalidated` before the record was verified.
    pub fn status(&self) -> SessionVerificationResult {
        self.json.get("verificationResult").and_then(|r| r.str_at("status")).and_then(|s| s.parse().ok())
            .unwrap_or(SessionVerificationResult::Unvalidated)
    }
    pub fn measurements(&self) -> impl Iterator<Item = Measurement<'a>> {
        self.json.items("measurements").map(|json| Measurement { json })
    }
}

/// The readings of one register.
#[derive(Debug, Clone, Copy)]
pub struct Measurement<'a> {
    pub json: &'a Value,
}

impl<'a> Measurement<'a> {
    pub fn meter_id(&self) -> Option<&'a str> {
        self.json.str_at("energyMeterId")
    }
    pub fn obis(&self) -> Option<&'a str> {
        self.json.str_at("obis")
    }
    pub fn readings(&self) -> impl Iterator<Item = Reading<'a>> {
        self.json.items("values").map(|json| Reading { json })
    }
}

/// A single meter reading.
#[derive(Debug, Clone, Copy)]
pub struct Reading<'a> {
    pub json: &'a Value,
}

impl<'a> Reading<'a> {
    pub fn timestamp(&self) -> Option<&'a str> {
        self.json.str_at("timestamp")
    }
    pub fn value(&self) -> Option<Decimal> {
        Decimal::from_json(self.json.get("value")?).ok()
    }
    pub fn status(&self) -> Option<VerificationResult> {
        self.json.get("result")?.str_at("status")?.parse().ok()
    }
}

/// What a parser made of a document.
#[derive(Debug, Clone)]
pub enum Parsed {
    Record(Record),
    Failed(SessionCryptoResult),
}

impl Parsed {
    /// See [`SessionCryptoResult::certainty`].
    pub fn certainty(&self) -> f64 {
        match self {
            Self::Record(record) => record.json.num_at("certainty").unwrap_or(0.0),
            Self::Failed(result) => result.certainty,
        }
    }
}
