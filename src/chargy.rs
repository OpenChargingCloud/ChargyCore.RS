/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::fmt;
use std::sync::Arc;

use crate::detection::{detect, invalid_data_set, public_keys_only, Detected};
use crate::devices::Devices;
use crate::document_signatures::DocumentPublicKey;
use crate::error::{Error, Result};
use crate::formats::{reading_details, Details, ReadingContext};
use crate::i18n::I18n;
use crate::import::{read_qr_codes, unpack_archives, unpack_pdfs, Scopes, MAX_KEY_ATTEMPTS};
use crate::json::Value;
use crate::merge;
use crate::meter_keys::MeterKeyPolicy;
use crate::model::{push, InputFile, Issue, Level, Record, SessionCryptoResult, SessionVerificationResult};
use crate::verification::{self, DetachedKeys, Trust, ValidationRules};
use crate::{dcc, live_link};

/// What the files turned out to be.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// A verified record. Whether its sessions are valid is stated per session.
    Record(Record),
    /// A document about a session that is still running.
    LiveLink(Value),
    /// A link to a record.
    Url(Value),
    PublicKey(Value),
    /// `{ publicKeys: […] }`
    PublicKeys(Value),
    /// The format was recognized, or nearly so, but the document is broken.
    Failed(SessionCryptoResult),
    /// Nothing this library knows.
    Unrecognized,
}

type UrlResolver = Arc<dyn Fn(Value) -> Value + Send + Sync>;

/// Verifies charge transparency records.
///
/// A verification changes nothing in here, so one instance can serve many
/// threads at once.
#[derive(Clone)]
pub struct Chargy {
    i18n: I18n,
    rules: ValidationRules,
    url_resolver: Option<UrlResolver>,
    ev_public_keys: Vec<DocumentPublicKey>,
    dcc_trust: Option<dcc::TrustPolicy>,
    meter_key_policy: Option<Arc<MeterKeyPolicy>>,
}

impl fmt::Debug for Chargy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Chargy").field("languages", &self.i18n.languages()).field("rules", &self.rules).finish_non_exhaustive()
    }
}

impl Default for Chargy {
    fn default() -> Self {
        Self::new(["en"])
    }
}

impl Chargy {
    /// Messages contain the text for each of these languages. The first one
    /// that is available is used for single texts.
    pub fn new<S: Into<String>>(languages: impl IntoIterator<Item = S>) -> Self {
        Self::with_i18n(I18n::new(languages))
    }

    pub fn with_i18n(i18n: I18n) -> Self {
        Self {
            i18n,
            rules: ValidationRules::default(),
            url_resolver: None,
            ev_public_keys: Vec::new(),
            dcc_trust: Some(dcc::TrustPolicy::default()),
            meter_key_policy: None,
        }
    }

    pub fn with_validation_rules(mut self, rules: ValidationRules) -> Self {
        self.rules = rules;
        self
    }

    /// Called for a document that is just a link. This library itself never
    /// opens a network connection.
    pub fn with_url_resolver(mut self, resolver: impl Fn(Value) -> Value + Send + Sync + 'static) -> Self {
        self.url_resolver = Some(Arc::new(resolver));
        self
    }

    /// Public keys of vehicles and other signers the application trusts.
    pub fn with_ev_public_keys(mut self, keys: Vec<DocumentPublicKey>) -> Self {
        self.ev_public_keys = keys;
        self
    }

    /// Which calibration certificates are accepted. With `None` they are not
    /// looked at.
    pub fn with_dcc_trust(mut self, trust: Option<dcc::TrustPolicy>) -> Self {
        self.dcc_trust = trust;
        self
    }

    /// Judges whether the keys of the meters are trusted. Fails when the
    /// policy itself is not valid.
    pub fn with_meter_key_policy(mut self, policy: MeterKeyPolicy) -> Result<Self> {
        policy.validate()?;
        self.meter_key_policy = Some(Arc::new(policy));
        Ok(self)
    }

    pub fn i18n(&self) -> &I18n {
        &self.i18n
    }
    pub fn validation_rules(&self) -> &ValidationRules {
        &self.rules
    }
    pub fn ev_public_keys(&self) -> &[DocumentPublicKey] {
        &self.ev_public_keys
    }

    pub fn meter_key_policy(&self) -> Option<&MeterKeyPolicy> {
        self.meter_key_policy.as_deref()
    }

    /// Recognizes, unpacks and verifies files that belong together: records,
    /// archives, pictures of QR codes, PDF files and public keys.
    pub fn verify(&self, files: &[InputFile]) -> Outcome {
        let nothing_found = |status| Outcome::Failed(self.i18n.failure(status, "No charge transparency records found!"));
        let mut scopes = Scopes::new();
        let unpacked = unpack_pdfs(files, &mut scopes);
        let unpacked = read_qr_codes(unpack_archives(unpacked, &mut scopes));
        let (mut detected, certificates) = detect(&self.i18n, unpacked, &mut scopes, self.meter_key_policy());

        if let Some(resolver) = &self.url_resolver {
            for Detected { outcome, .. } in &mut detected {
                if let Outcome::Url(url) = outcome {
                    *url = resolver(url.take());
                }
            }
        }
        if let Some(keys) = public_keys_only(&detected) {
            return keys;
        }
        if files.is_empty() || (detected.is_empty() && !certificates.is_empty()) {
            return nothing_found(SessionVerificationResult::NoChargeTransparencyRecordsFound);
        }
        let certificate_trust = self.dcc_trust.clone().map(|mut trust| {
            trust.certificates.extend(certificates);
            trust
        });
        let trust = Trust { certificates: certificate_trust.as_ref(), meter_keys: self.meter_key_policy() };
        if detected.len() == 1 {
            return match detected.remove(0).outcome {
                Outcome::Record(record) => match verification::verify(self, &record, &DetachedKeys::default(), trust) {
                    Ok(record) => Outcome::Record(record),
                    Err(result) => Outcome::Failed(result),
                },
                other => other,
            };
        }
        self.combine(detected, &mut scopes, trust)
            .map_or_else(|| nothing_found(SessionVerificationResult::InvalidSessionFormat), Outcome::Record)
    }

    /// Verifies every record for itself, with its own keys and issuers, before
    /// their sessions come together.
    fn combine(&self, detected: Vec<Detected>, scopes: &mut Scopes, trust: Trust<'_>) -> Option<Record> {
        let mut merged = merge::empty();
        let mut devices = Devices::default();
        let mut first = true;
        let sessions: usize = detected.iter().map(|detected| if let Outcome::Record(record) = &detected.outcome { record.sessions().len() } else { 0 }).sum();
        for Detected { file, outcome } in detected {
            let failure = match outcome {
                Outcome::Record(record) => {
                    let keys = scopes.of(&file).public_keys.clone();
                    let keys = DetachedKeys { try_all: keys.len().saturating_mul(sessions) <= MAX_KEY_ATTEMPTS, keys };
                    match verification::verify(self, &record, &keys, trust) {
                        Ok(record) => {
                            merge::merge_into(&mut merged, &record, first);
                            devices.include(record.devices);
                            first = false;
                            continue;
                        }
                        Err(result) => Outcome::Failed(result),
                    }
                }
                Outcome::PublicKey(key) => {
                    push(&mut merged.json, "publicKeys", key);
                    continue;
                }
                Outcome::PublicKeys(lookup) => {
                    for key in lookup["publicKeys"].as_array().into_iter().flatten() {
                        push(&mut merged.json, "publicKeys", key.clone());
                    }
                    continue;
                }
                other => other,
            };
            push(&mut merged.json, "invalidDataSets", invalid_data_set(&file, failure));
        }
        if !merged.json["chargingSessions"].is_array() {
            return None;
        }
        for id in devices.conflicting_meter_ids() {
            let text = format!("Conflicting public keys for energy meter '{id}' in the combined lookup.");
            merged.push_issue("errors", Issue::new(self.i18n.multilanguage(&text), Level::High).with_code("AMBIGUOUS_METER_KEY").to_json());
        }
        merged.devices = devices;
        Some(merged)
    }

    /// Verifies a record again, for example with other settings.
    pub fn verify_record(&self, record: &Record) -> std::result::Result<Record, SessionCryptoResult> {
        let trust = Trust { certificates: self.dcc_trust.as_ref(), meter_keys: self.meter_key_policy() };
        verification::verify(self, record, &DetachedKeys::default(), trust)
    }

    /// The verified meter values of a live link. `None` when it has none.
    pub fn verify_live_link_meter_values(&self, live_link: &Value) -> Option<Record> {
        verification::verify(self, &live_link::meter_values(&self.i18n, live_link)?, &DetachedKeys::default(), Trust::default()).ok()
    }

    /// Explains how a reading was verified: the signed fields and their bytes,
    /// the hash, the public key and the signature.
    pub fn reading_details(&self, record: &Record, session: usize, measurement: usize, value: usize) -> Result<Value> {
        let missing = || Error::new("Invalid measurement!");
        let session = record.json["chargingSessions"].get(session).ok_or_else(missing)?;
        let series = session["measurements"].get(measurement).ok_or_else(missing)?;
        let reading = series["values"].get(value).ok_or_else(missing)?;
        let details = Details { i18n: &self.i18n, language: self.i18n.languages().first().map_or("en", String::as_str) };
        reading_details(&details, ReadingContext { session, measurement: series, reading, measurement_index: measurement, index: value })
    }
}
