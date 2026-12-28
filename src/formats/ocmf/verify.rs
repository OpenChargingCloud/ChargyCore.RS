/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::collections::HashMap;
use std::rc::Rc;

use super::document::Document;
use super::signature::Candidate;
use super::{import, Import, MAX_EXPANSION};
use crate::decimal::same_decimal;
use crate::formats::{combine, reading_status, Verifier};
use crate::json::{json, stringify, JsonExt, Value};
use crate::model::{SessionCryptoResult, SessionOrigin, SessionVerificationResult, VerificationResult};
use crate::session_checks::ocmf_supplementary_series;

/// Checks the readings of a session.
///
/// A reading that the parser just read has its result already. A record that
/// was stored as JSON never has one: its original documents are read and
/// verified again, and must sign exactly the readings the record shows.
pub(crate) fn verify(verifier: &Verifier<'_>, session: &mut Value, _origin: &mut SessionOrigin) -> SessionCryptoResult {
    let mut originals = Originals { verifier, known: HashMap::new(), expansion: 0 };
    let supplementary = |session: &Value| ocmf_supplementary_series(session.arr_at("measurements").map_or(&[], Vec::as_slice));
    let known_supplementary = supplementary(session);
    let mut status = None;
    for index in 0..session.items("measurements").len() {
        let count = session["measurements"][index].items("values").len();
        let mut series = SessionVerificationResult::AtLeastTwoMeasurementsRequired;
        if count > 1 || known_supplementary.contains(&index) {
            for reading in 0..count {
                if let Some((result, document)) = originals.verify(&session["measurements"][index], reading) {
                    let reading = &mut session["measurements"][index]["values"][reading];
                    if let Some(result) = result {
                        reading["result"] = result;
                    }
                    if let Some(document) = document {
                        reading["ocmfDocument"] = document;
                    }
                }
            }
            series = series_status(&session["measurements"][index]);
            // The document read again decides, not the copy of the record.
            if series == SessionVerificationResult::ValidSignature && count == 1 && !supplementary(session).contains(&index) {
                series = SessionVerificationResult::AtLeastTwoMeasurementsRequired;
            }
        }
        status = combine(status, series);
    }
    SessionCryptoResult::new(status.unwrap_or(SessionVerificationResult::Unvalidated)).with_certainty(0.5)
}

/// The first reading without a valid signature decides.
fn series_status(measurement: &Value) -> SessionVerificationResult {
    use SessionVerificationResult as Session;
    let mut status = Session::Unvalidated;
    for reading in measurement.items("values") {
        status = match reading_status(reading) {
            Some(VerificationResult::EnergyMeterNotFound) => Session::EnergyMeterNotFound,
            Some(VerificationResult::UnknownSignatureFormat) => Session::UnknownSignatureFormat,
            Some(VerificationResult::PublicKeyNotFound) => Session::PublicKeyNotFound,
            Some(VerificationResult::UnknownPublicKeyFormat) => Session::UnknownPublicKeyFormat,
            Some(VerificationResult::InvalidPublicKey) => Session::InvalidPublicKey,
            Some(VerificationResult::InvalidSignature) => Session::InvalidSignature,
            // The signature is valid, but not for the reading of the record.
            Some(VerificationResult::InvalidMeasurement) => Session::InvalidMeasurement,
            Some(VerificationResult::ValidSignature) => Session::ValidSignature,
            _ => status,
        };
        if status != Session::ValidSignature {
            break;
        }
    }
    status
}

/// The original documents of a stored record. A document can sign several
/// readings, so it is only read once.
struct Originals<'a> {
    verifier: &'a Verifier<'a>,
    known: HashMap<String, Rc<Option<Import>>>,
    expansion: usize,
}

impl Originals<'_> {
    fn read(&mut self, raw: &str, key: &Value, encoding: Option<&str>) -> Rc<Option<Import>> {
        let id = stringify(&json!([raw, key, encoding]));
        if let Some(import) = self.known.get(&id) {
            return import.clone();
        }
        let keys = key.as_array().map_or(std::slice::from_ref(key), Vec::as_slice);
        let candidates: Vec<Candidate<'_>> = keys.iter().map(|key| Candidate { key, encoding }).collect();
        let import = Rc::new(import(self.verifier.i18n, &[raw], &candidates, &Value::Null, false).ok());
        self.expansion += import.as_ref().as_ref().map_or(0, |import| import.expansion);
        if self.expansion > MAX_EXPANSION {
            self.known.clear();
            self.expansion = 0;
        }
        self.known.insert(id, import.clone());
        import
    }

    /// The result of a reading, and the document as it was read now. `None`
    /// when the reading has a result, or when there is nothing to verify. An
    /// empty list of keys gives no result, but the document is replaced, so
    /// that the status the record states is not shown.
    fn verify(&mut self, measurement: &Value, index: usize) -> Option<(Option<Value>, Option<Value>)> {
        let reading = measurement.items("values").nth(index).filter(|reading| reading.get("result").is_none())?;
        let document = reading.get("ocmfDocument")?;
        let raw = document.str_at("raw").filter(|raw| !raw.is_empty())?;
        let key = document.get("publicKey").filter(|key| !key.is_null())?;
        let encoding = document.str_at("publicKeyEncoding");
        let import = self.read(raw, key, encoding);
        let has_no_key = key.as_array().is_some_and(Vec::is_empty);
        let is_unchecked = |document: &Document| has_no_key && document.status == VerificationResult::PublicKeyNotFound;
        let status = |status: VerificationResult| Some((Some(json!({ "status": status.as_str() })), None));
        let Some(Import { record, documents, .. }) = import.as_ref() else { return status(VerificationResult::InvalidSignature) };

        let document_of = |signed: &Value| documents.get(signed.get("ocmfDocument")?.as_u64()? as usize);
        let series = || record.items("chargingSessions").flat_map(|session| session.items("measurements"));
        let signed = series()
            .filter(|series| ["obis", "unit", "currentType"].iter().all(|key| series.get(key) == measurement.get(key)))
            .flat_map(|series| series.items("values")).find(|signed| same_signed_reading(reading, signed));
        if let Some(signed) = signed {
            let Some(document) = document_of(signed) else { return Some((signed.get("result").cloned(), None)) };
            if is_unchecked(document) {
                let mut document = document.to_json();
                document["validationStatus"] = VerificationResult::Unvalidated.as_str().into();
                if let Some(encoding) = encoding {
                    document["publicKeyEncoding"] = encoding.into();
                }
                return Some((None, Some(document)));
            }
            let result = signed.get("result").filter(|_| document.status != VerificationResult::Unvalidated);
            return Some((result.cloned(), Some(document.to_json())));
        }
        // A valid document that does not sign this reading proves nothing.
        let found = series().flat_map(|series| series.items("values")).filter_map(document_of).find(|document| document.raw == raw);
        if found.is_some_and(is_unchecked) {
            return None;
        }
        status(match found.map(|document| document.status) {
            None | Some(VerificationResult::ValidSignature) => VerificationResult::InvalidMeasurement,
            Some(status) => status,
        })
    }
}

/// Whether a reading that is shown is the one a document signs: every field
/// that comes from the signed payload has to be the same.
pub(crate) fn same_signed_reading(shown: &Value, signed: &Value) -> bool {
    ["timestamp", "timeSync", "transaction", "transactionType", "pagination", "errorIndex", "errorFlags", "status"].iter()
        .all(|key| shown.get(key).unwrap_or(&Value::Null) == signed.get(key).unwrap_or(&Value::Null))
        && same_decimal(shown.get("value"), signed.get("value"))
        && (!shown.has("cumulatedLoss") && !signed.has("cumulatedLoss")
            || same_decimal(shown.get("cumulatedLoss"), signed.get("cumulatedLoss")))
}
