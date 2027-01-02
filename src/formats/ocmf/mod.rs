/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! OCMF, the Open Charge Metering Format of the SAFE initiative.
//!
//! A document `OCMF|{payload}|{signature}` signs one or more meter readings. A
//! file can hold the documents of several charging sessions.

mod details;
mod document;
mod keys;
mod place;
mod record;
mod signature;
mod tariff;
#[cfg(test)]
mod tests;
mod transactions;
mod verify;

pub(crate) use details::details;
pub(crate) use keys::profile_key;
pub use tariff::parse_ocmf_tariff_texts;
pub(crate) use verify::{same_signed_reading, verify};

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use self::document::Document;
use self::signature::{check_any, Candidate, Keys};
use super::parsed;
use crate::i18n::I18n;
use crate::import::trim;
use crate::json::{json, stringify, JsonExt, Value};
use crate::model::{push, Issue, Level, Parsed, SessionCryptoResult, SessionVerificationResult};

/// Every reading of a record comes with its document. The product of readings
/// and size is limited, so that a small file cannot fill the memory.
const MAX_EXPANSION: usize = 32 << 20;

/// A public key and how it is encoded, for example `hex`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ExternalKey<'a> {
    pub value: Option<&'a str>,
    pub encoding: Option<&'a str>,
}

/// One file, which can contain several OCMF documents, with the key files that
/// came with it.
pub(crate) fn parse(i18n: &I18n, document: &str, keys: &[&str]) -> Parsed {
    match keys {
        [] => parse_all(i18n, &[document], ExternalKey::default(), &Value::Null),
        keys => parse_with_any(i18n, &[document], keys),
    }
}

/// The documents of a session with the key that is stated for them.
/// `container` holds what a surrounding format knows.
pub(crate) fn parse_all(i18n: &I18n, documents: &[&str], key: ExternalKey<'_>, container: &Value) -> Parsed {
    finish(i18n, import_with(i18n, documents, key, container, false))
}

/// The documents of a session, each of which can be signed with any of the
/// keys. They are hexadecimal.
pub(crate) fn parse_with_any(i18n: &I18n, documents: &[&str], keys: &[&str]) -> Parsed {
    let keys: Vec<Value> = keys.iter().map(|key| (*key).into()).collect();
    finish(i18n, import(i18n, documents, Keys::AnyOf(&keys, Some("hex")), &Value::Null, false))
}

/// As [`parse_all`], for a format that states one complete document of the
/// same session per entry. Fails instead of returning a part of them.
pub(super) fn parse_exactly(i18n: &I18n, documents: &[&str], key: ExternalKey<'_>, container: &Value) -> Parsed {
    finish(i18n, import_with(i18n, documents, key, container, true))
}

/// A record whose readings name their document by its index.
struct Import {
    record: Value,
    documents: Vec<Document>,
    expansion: usize,
}

fn finish(i18n: &I18n, import: Result<Import, SessionCryptoResult>) -> Parsed {
    let Import { mut record, documents, .. } = match import {
        Ok(import) => import,
        Err(failure) => return Parsed::Failed(failure),
    };
    for session in record.get_mut("chargingSessions").and_then(Value::as_array_mut).into_iter().flatten() {
        crate::model::for_each_reading(session, |reading| {
            if let Some(document) = reading.get_mut("ocmfDocument") {
                *document = document.as_u64().and_then(|index| documents.get(index as usize)).map_or(Value::Null, Document::to_json);
            }
        });
    }
    parsed(i18n, record)
}

fn import_with(i18n: &I18n, texts: &[&str], key: ExternalKey<'_>, container: &Value, exact: bool)
    -> Result<Import, SessionCryptoResult>
{
    let value: Option<Value> = key.value.map(Into::into);
    let Some(value) = &value else {
        let mut import = import(i18n, texts, Keys::None, container, exact)?;
        // The documents still state how keys are written here.
        for document in &mut import.documents {
            document.public_key_encoding = key.encoding.map(Into::into);
        }
        return Ok(import);
    };
    import(i18n, texts, Keys::One(Candidate { key: value, encoding: key.encoding }), container, exact)
}

fn import(i18n: &I18n, texts: &[&str], keys: Keys<'_>, container: &Value, exact: bool)
    -> Result<Import, SessionCryptoResult>
{
    let unreadable = |reason: &str| invalid(i18n, &(i18n.localized("The given OCMF data could not be parsed") + reason));
    if texts.is_empty() {
        return Err(unreadable("!"));
    }
    let mut documents = document::read(&texts.join("\n")).map_err(|e| unreadable(&format!(": {e}")))?;
    let expansion = documents.iter()
        .map(|document| document.raw.len().saturating_mul(document.payload.items("RD").len()))
        .fold(0, usize::saturating_add);
    if expansion > MAX_EXPANSION {
        return Err(unreadable(": Too many meter readings in one document!"));
    }
    for document in &mut documents {
        check_any(i18n, document, keys);
    }

    let transactions = transactions(&documents);
    if exact && (transactions.len() != 1 || documents.len() != texts.len()
        || documents.iter().zip(texts).any(|(document, text)| document.raw != trim(text)))
    {
        return Err(invalid(i18n, "MissingOrInvalidSignedValues"));
    }
    let count = transactions.len();
    let mut failure = None;
    let mut records = Vec::new();
    for transaction in transactions {
        // All versions 1.x have the same structure. The version may be missing.
        let version = transaction.first().and_then(|first| documents[*first].payload.get("FV"));
        let known = version.is_none_or(|version| ["0.1", "1.0", "1.1", "1.2", "1.3", "1.4"].iter().any(|known| version == known));
        let record = if known {
            record::build(i18n, &documents, &transaction, container)
        } else {
            Err(invalid(i18n, "Unknown OCMF version!"))
        };
        match record {
            Ok(record) => records.push(record),
            Err(e) => failure = failure.or(Some(e)),
        }
    }
    let incomplete = records.len() < count || has_unread_data(texts, &documents);
    let mut record = match records.len() {
        0 => return Err(failure.unwrap_or_else(|| unreadable("!"))),
        1 => records.remove(0),
        _ => record::combine(&records),
    };
    if incomplete {
        let message = i18n.multilanguage("Verification_OCMFRecordsUnreadable");
        push(&mut record, "errors", Issue::new(message, Level::High).with_code("OCMF_RECORDS_UNREADABLE").to_json());
    }
    Ok(Import { record, documents, expansion })
}

fn invalid(i18n: &I18n, message: &str) -> SessionCryptoResult {
    i18n.failure(SessionVerificationResult::InvalidSessionFormat, message)
}

/// A file can hold several charging sessions, also of the same user at the
/// same meter. Each becomes a session of its own.
fn transactions(documents: &[Document]) -> Vec<Vec<usize>> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut known = HashMap::new();
    for (index, Document { payload, .. }) in documents.iter().enumerate() {
        // The tariff may change within a session. The members of an array
        // cannot be confused, whatever characters the texts contain.
        let key = ["FV", "GI", "GS", "GV", "MV", "MM", "MS", "MF", "IS", "IL", "IT", "ID", "CF", "CT", "CI"].map(|name| {
            let absent = if name == "IS" { Value::Null } else { "".into() };
            payload.get(name).filter(|value| !value.is_null()).cloned().unwrap_or(absent)
        });
        let group = *known.entry(stringify(&json!(key))).or_insert(groups.len());
        if group == groups.len() {
            groups.push(Vec::new());
        }
        groups[group].push(index);
    }
    let mut transactions: Vec<_> = groups.into_iter().flat_map(|group| transactions::split(documents, group)).collect();
    transactions.sort_by_key(|transaction| transaction.first().copied());
    transactions
}

/// Whether an entry holds something that was not read as an OCMF document.
/// Text around readable documents is no document of its own.
fn has_unread_data(texts: &[&str], documents: &[Document]) -> bool {
    static HEADER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"OCMF\s*\|").expect("valid pattern"));
    let mut offset = 0;
    texts.iter().any(|text| {
        let trimmed = trim(text);
        let start = offset + (trimmed.as_ptr() as usize - text.as_ptr() as usize);
        let end = start + trimmed.len();
        offset += text.len() + 1;
        let first = documents.partition_point(|document| document.range.end <= start);
        let inside = || documents[first..].iter().map(|document| &document.range).take_while(|range| range.start < end);
        // One document can be spread over several entries.
        if trimmed.is_empty() || inside().any(|range| range.start <= start && end <= range.end) {
            return false;
        }
        let (mut rest, mut at) = (String::new(), start);
        for range in inside().filter(|range| start <= range.start && range.end <= end) {
            rest.push_str(&trimmed[at - start..range.start - start]);
            at = range.end;
        }
        rest.push_str(&trimmed[at - start..]);
        rest.len() == trimmed.len() || HEADER.is_match(&rest)
    })
}
