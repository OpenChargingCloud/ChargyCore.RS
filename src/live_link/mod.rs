/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Live links: documents about a session that is still running.

mod continuity;
mod public_keys;
mod transports;

pub use continuity::{Authority, LiveSessionDocument};
pub use public_keys::{read_public_key, LiveLinkPublicKey, UnusableKey};
pub(crate) use public_keys::decode_public_key;
pub use transports::{is_custom_header_value, is_live_transport, DEFAULT_REFRESH_SECONDS};

use crate::document_signatures::{verify_document, verify_embedded, DocumentSignatureStatus, DocumentSignaturesResult};
use crate::i18n::I18n;
use crate::json::{JsonExt, Value};
use crate::model::{push, Issue, Level, Record};

pub const CONTEXT: &str = "https://open.charging.cloud/contexts/chargeTransparency/live/link/1.0";

pub fn is_live_link(data: &Value) -> bool {
    data.str_at("created").is_some()
        && data.arr_at("liveTransports").is_some()
        && data.get("@context").is_some_and(|context| context.as_str() == Some(CONTEXT)
            || context.as_array().is_some_and(|c| c.iter().all(Value::is_string) && c.iter().any(|v| v == CONTEXT)))
}

/// Verifies the signatures of the document and adds the results to it.
///
/// Problems are only warnings, because the readings have signatures of their
/// own. A log message is signed by its sender, for example the grid operator
/// who limits the power. This tells that nobody invented the message, which
/// the signature of the document cannot.
pub(crate) fn verify_signatures(i18n: &I18n, live_link: &mut Value) {
    let result = verify_document(live_link);
    let mut problems = problems("DocumentSignature", &result);
    for message in live_link.items("legallyRelevantLogMessages").filter(|message| message.is_object()) {
        problems.extend(self::problems("LogMessageSignature", &verify_embedded(message, live_link, "signatures", None)));
    }
    live_link["signatureVerification"] = result.to_json();
    let mut reported = Vec::new();
    for (message, level) in problems {
        // The same problem twice is not worth two messages.
        if !reported.contains(&message) {
            push(live_link, "warnings", Issue::new(i18n.multilanguage(&message), level).to_json());
            reported.push(message);
        }
    }
}

fn problems(what: &str, result: &DocumentSignaturesResult) -> Vec<(String, Level)> {
    if result.signatures.is_empty() {
        return vec![(format!("{what}_Missing"), Level::Low)];
    }
    result.signatures.iter().filter_map(|signature| {
        let (problem, level) = match signature.status {
            DocumentSignatureStatus::ValidSignature => return None,
            DocumentSignatureStatus::InvalidSignature => ("Mismatch", Level::High),
            // These say that the signature cannot be judged, not that it is wrong.
            DocumentSignatureStatus::UnknownPublicKey | DocumentSignatureStatus::AmbiguousPublicKey => ("UnknownPublicKey", Level::Medium),
            DocumentSignatureStatus::UnsupportedAlgorithm => ("UnsupportedAlgorithm", Level::Medium),
            DocumentSignatureStatus::Malformed => ("Malformed", Level::Medium),
        };
        Some((format!("{what}_{problem}"), level))
    }).collect()
}

/// The meter values a live link carries, as a record that is not verified yet.
pub(crate) fn meter_values(_i18n: &I18n, _live_link: &Value) -> Option<Record> {
    None
}
