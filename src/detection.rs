/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Recognizes the format of a document.

use std::sync::Arc;

use crate::formats::ocmf::ExternalKey;
use crate::formats::{alfen, charge_it, charge_point, contexts, mennekes, ocmf, ocpi, pcdf, ptb, safe_xml, xml_container};
use crate::i18n::I18n;
use crate::import::{key_id_from_file_name, parse_key_file, trim, KeyFile, Scopes};
use crate::json::{self, json, JsonExt, Value};
use crate::model::{
    for_each_reading, is_charge_transparency_record, is_public_key, is_public_key_lookup, InputFile, Parsed, Record,
    SessionCryptoResult, SessionOrigin, SessionVerificationResult,
};
use crate::meter_keys::{self, Association, EmbeddedProof, KeySource, MeterKeyPolicy};
use crate::{dcc, live_link, xml, Outcome};

/// The context of a document that is just a link.
pub const URL_CONTEXT: &str = "https://open.charging.cloud/contexts/URL";

/// A file and what it is. Records are not verified yet.
pub(crate) struct Detected {
    pub file: InputFile,
    pub outcome: Outcome,
    /// Several different keys could belong to the document.
    pub ambiguous_keys: bool,
}

impl From<Parsed> for Outcome {
    fn from(parsed: Parsed) -> Self {
        match parsed {
            Parsed::Record(record) => Self::Record(record),
            Parsed::Failed(result) => Self::Failed(result),
        }
    }
}

fn text_of(file: &InputFile) -> String {
    trim(&String::from_utf8_lossy(&file.data)).to_string()
}

fn needs_key(text: &str) -> bool {
    text.starts_with("OCMF") || text.starts_with("\"OCMF") || pcdf::is_pcdf(text)
}

/// The content of `"…"` when it starts with `prefix`, with or without quotes.
fn unquoted<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.starts_with(prefix) {
        return Some(text);
    }
    text.strip_prefix('"')?.strip_suffix('"').filter(|inner| inner.starts_with(prefix))
}

/// Recognizes all files. Calibration certificates are returned separately,
/// they only accompany records.
/// Proofs in records are only collected for a policy that uses them.
pub(crate) fn detect(i18n: &I18n, files: Vec<InputFile>, scopes: &mut Scopes,
                     policy: Option<&MeterKeyPolicy>) -> (Vec<Detected>, Vec<dcc::Certificate>) {
    let proofs = policy.filter(|policy| matches!(policy.source, KeySource::EmbeddedProofs(_)))
        .map(|policy| policy.requirements.association);
    // All keys first, so that the order of the files does not matter.
    let mut texts = Vec::with_capacity(files.len());
    for file in &files {
        let text = text_of(file);
        let key = parse_key_file(&file.name, &text);
        let scope = scopes.of(file);
        if let Some(KeyFile::Key { hex, .. }) = &key {
            scope.raw.entry(key_id_from_file_name(&file.name)).or_default().insert(hex.to_lowercase());
        } else if needs_key(&text) {
            scope.documents += 1;
        }
        texts.push((text, key));
    }

    let mut detected = Vec::new();
    let mut certificates = Vec::new();
    for (file, (text, key)) in files.into_iter().zip(texts) {
        if dcc::is_certificate_mcbor(&file.data) || (text.starts_with('<') && dcc::is_certificate_xml(&text)) {
            certificates.push(dcc::Certificate { name: Some(file.name), data: file.data });
            continue;
        }
        let scope = scopes.of(&file);
        // A key without a name of its own belongs to the only document.
        let candidates = scope.raw.get(&key_id_from_file_name(&file.name))
            .or_else(|| if scope.documents == 1 && scope.raw.len() == 1 { scope.raw.get("") } else { None });
        let companion = candidates.filter(|keys| keys.len() == 1).and_then(|keys| keys.first()).cloned();
        let ambiguous_keys = candidates.is_some_and(|keys| keys.len() > 1) && needs_key(&text);

        // A text with replacement characters is not what was signed.
        let proofs = proofs.map(|association| (association, std::str::from_utf8(&file.data).is_ok()));
        let mut outcome = detect_text(i18n, &text, key, companion.as_deref(), proofs);
        match &mut outcome {
            Outcome::Record(record) => {
                let source = Arc::new(file.clone());
                for origin in &mut record.origins {
                    origin.file = Some(source.clone());
                }
            }
            Outcome::PublicKey(key) => scope.public_keys.push(key.clone()),
            Outcome::PublicKeys(lookup) => scope.public_keys.extend(lookup.items("publicKeys").cloned()),
            _ => {}
        }
        detected.push(Detected { file, outcome, ambiguous_keys });
    }
    (detected, certificates)
}

fn detect_text(i18n: &I18n, text: &str, key: Option<KeyFile>, companion: Option<&str>, proofs: Option<(Association, bool)>) -> Outcome {
    if text.starts_with('<') {
        return detect_xml(i18n, text);
    }
    if let Some(document) = unquoted(text, "OCMF") {
        return ocmf::parse(i18n, document, ExternalKey { value: companion, encoding: companion.map(|_| "hex") }).into();
    }
    if pcdf::is_pcdf(text) {
        return pcdf::parse(i18n, text, companion).into();
    }
    if let Some(data_set) = unquoted(text, "AP;") {
        return alfen::parse(i18n, &[data_set], &json!({})).into();
    }
    match key {
        Some(KeyFile::Key { lookup, .. }) => return Outcome::PublicKeys(lookup),
        Some(KeyFile::Broken(reason)) => {
            return Outcome::Failed(i18n.failure(SessionVerificationResult::InvalidPublicKey, "UnknownOrInvalidPublicKeyFormat")
                .with_exception(reason));
        }
        None => {}
    }
    if text.starts_with('{') && text.ends_with('}') {
        return match detect_json(i18n, text, proofs) {
            Ok(outcome) => outcome,
            Err(e) => Outcome::Failed(i18n.invalid_format("UnknownOrInvalidJSONChargeTransparencyFormat", e)),
        };
    }
    if is_web_address(text) {
        return Outcome::Url(json!({ "@context": URL_CONTEXT, "url": text }));
    }
    Outcome::Unrecognized
}

pub(crate) fn is_web_address(text: &str) -> bool {
    !text.contains(' ') && url::Url::parse(text).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
}

fn detect_xml(i18n: &I18n, text: &str) -> Outcome {
    let document = match xml::parse(text) {
        Ok(document) => document,
        Err(e) => return Outcome::Failed(i18n.invalid_format("UnknownOrInvalidXMLChargeTransparencyFormat", e)),
    };
    match xml::default_namespace(&document) {
        Some("http://www.mennekes.de/Mennekes.EdlVerification.xsd") => mennekes::parse(i18n, &document),
        Some("http://transparenz.software/schema/2018/07" | "https://open.charging.cloud/CTR/2020/01") => safe_xml::parse(i18n, &document),
        Some(_) => return Outcome::Unrecognized,
        // Version 1.0 of the transparency software does not understand its own
        // namespace, so files without one are common.
        None => match document.root_element().tag_name().name() {
            "signedMeterValues" => xml_container::parse(i18n, &document),
            "ChargingProcess" | "Billing" => mennekes::parse(i18n, &document),
            _ => safe_xml::parse(i18n, &document),
        },
    }.into()
}

fn detect_json(i18n: &I18n, text: &str, proofs: Option<(Association, bool)>) -> crate::Result<Outcome> {
    let mut document = match proofs {
        None => json::parse(text)?,
        Some((_, true)) => json::parse_without_duplicate_keys(text)?,
        Some((_, false)) => crate::error::bail!("The document is not valid UTF-8."),
    };
    let context = document.get("@context").cloned();
    let starts_with = |prefix: &str| context.as_ref().and_then(Value::as_str).is_some_and(|c| c.starts_with(prefix));
    let has_no_context = context.as_ref().is_none_or(|c| c.as_str() == Some(""));

    if live_link::is_live_link(&document) {
        live_link::verify_signatures(i18n, &mut document);
        return Ok(Outcome::LiveLink(document));
    }
    if document.str_at("format") == Some("ptb") {
        let mut parsed = ptb::parse(i18n, &document);
        if let (Parsed::Record(record), Some((association, _))) = (&mut parsed, proofs) {
            let sessions = record.json.arr_at("chargingSessions").map_or(&[][..], Vec::as_slice);
            add_proofs(&mut record.origins, meter_keys::find_proofs(text, &document, sessions, false, association));
        }
        return Ok(parsed.into());
    }
    if starts_with(contexts::RECORD) || context.as_ref().and_then(Value::as_array).is_some_and(|c| c.iter().any(|v| v == contexts::RECORD)) {
        if !is_charge_transparency_record(&document) {
            crate::error::bail!("Expected chargingSessions to be an array of objects with string @id. Optional begin and end must be strings.");
        }
        let sessions = document.arr_at("chargingSessions").map_or(&[][..], Vec::as_slice);
        let found = proofs.map(|(association, _)| meter_keys::find_proofs(text, &document, sessions, true, association));
        remove_reading_results(&mut document);
        return Ok(Record::new(document).map_or(Outcome::Unrecognized, |mut record| {
            add_proofs(&mut record.origins, found.unwrap_or_default());
            Outcome::Record(record)
        }));
    }
    if has_no_context && document.str_at("encoding_method") == Some("OCMF") && document.has("signed_values") {
        return Ok(ocpi::parse(i18n, &document).into());
    }
    if has_no_context || !context.as_ref().is_some_and(Value::is_string) {
        // Certainty only ranks how well a format fits. Whether the signatures
        // are valid turns out later.
        let candidates = [charge_it::parse(i18n, &document), charge_point::parse(i18n, &document), ocpi::parse(i18n, &document)];
        let best = candidates.into_iter().reduce(|best, next| if next.certainty() > best.certainty() { next } else { best });
        return Ok(best.map_or(Outcome::Unrecognized, Outcome::from));
    }
    if starts_with("https://open.charging.cloud/contexts/publicKey+json") {
        return Ok(if is_public_key(&document) {
            Outcome::PublicKey(document)
        } else if is_public_key_lookup(&document) {
            Outcome::PublicKeys(document)
        } else {
            Outcome::Failed(i18n.failure(SessionVerificationResult::InvalidPublicKey, "UnknownOrInvalidPublicKeyFormat"))
        });
    }
    if context.as_ref().is_some_and(|c| c == "https://open.charging.cloud/contexts/ocpi-2.1") {
        return Ok(ocpi::parse(i18n, &document).into());
    }
    if ["https://www.lichtblick.de", "https://www.eneco.com", "https://www.chargeit-mobility.com"].iter()
        .any(|vendor| starts_with(&format!("{vendor}/contexts/charging-station-json")))
    {
        return Ok(charge_it::parse(i18n, &document).into());
    }
    Ok(Outcome::Unrecognized)
}

fn add_proofs(origins: &mut [SessionOrigin], proofs: Vec<Arc<[EmbeddedProof]>>) {
    for (origin, proofs) in origins.iter_mut().zip(proofs) {
        origin.proofs = proofs;
    }
}

/// A document cannot bring along the outcome of its own verification.
fn remove_reading_results(record: &mut Value) {
    for session in record.get_mut("chargingSessions").and_then(Value::as_array_mut).into_iter().flatten() {
        for_each_reading(session, |reading| {
            reading.remove("result");
        });
    }
}

/// All files are public keys, nothing else.
pub(crate) fn public_keys_only(detected: &[Detected]) -> Option<Outcome> {
    let mut keys = Vec::new();
    for Detected { outcome, .. } in detected {
        match outcome {
            Outcome::PublicKey(key) => keys.push(key.clone()),
            Outcome::PublicKeys(lookup) if detected.len() == 1 => return Some(Outcome::PublicKeys(lookup.clone())),
            Outcome::PublicKeys(lookup) => keys.extend(lookup.items("publicKeys").cloned()),
            _ => return None,
        }
    }
    (!keys.is_empty()).then(|| Outcome::PublicKeys(json!({ "publicKeys": keys })))
}

/// A file without a record, as it is listed in a combined record.
pub(crate) fn invalid_data_set(file: &InputFile, outcome: Outcome) -> Value {
    let mut entry = json!({ "name": file.name });
    for (key, value) in [("type", &file.media_type), ("info", &file.info), ("exception", &file.exception)] {
        if let Some(value) = value {
            entry[key] = value.as_str().into();
        }
    }
    let result = match outcome {
        Outcome::Failed(result) => SessionCryptoResult::to_json(&result),
        Outcome::LiveLink(document) | Outcome::Url(document) => document,
        _ => return entry,
    };
    entry["result"] = result;
    entry
}
