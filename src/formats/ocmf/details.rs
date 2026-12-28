/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::keys::{leading_hex, raw_bytes};
use super::signature::Algorithm;
use crate::bytes::{from_base64, to_hex};
use crate::crypto::RawAlgorithm;
use crate::display::groups;
use crate::error::{bail, Result};
use crate::formats::{reading_status, Details, ReadingContext};
use crate::json::{json, JsonExt, ObjectBuilder, Value};
use crate::model::{algorithm_name, VerificationResult};

const NO_HASH: &str = "0x00000000000000000000000000000000000";

fn groups_or<'a>(text: &str, empty: &'a str) -> std::borrow::Cow<'a, str> {
    if text.is_empty() { empty.into() } else { groups(text).into() }
}

/// The names of the fields of a document in English, as OCMF defines them.
fn labels() -> Value {
    json!({
        "payload": {
            "FV": "Format Version", "GI": "Gateway Identification", "GS": "Gateway Serial", "GV": "Gateway Version",
            "PG": "Pagination", "MV": "Meter Vendor", "MM": "Meter Model", "MS": "Meter Serial", "MF": "Meter Firmware",
            "IS": "Identification Status", "IL": "Identification Level", "IF": "Identification Flags", "IT": "Identification Type",
            "ID": "Identification Data", "TT": "Tariff Text", "LC": "Loss Compensation", "CT": "Charge Point Identification Type",
            "CI": "Charge Point Identification", "RD": "Reading",
        },
        "readings": {
            "TM": "Time", "TX": "Transaction", "RV": "Reading Value", "RI": "Reading Identification", "RU": "Reading Unit",
            "RT": "Reading Current Type", "CL": "Cumulated Loss", "EI": "Error Index", "EF": "Error Flags", "ST": "Status",
        },
        "signature": {
            "SA": "Signature Algorithm", "SE": "Signature Encoding", "SM": "Signature Mime Type", "SD": "Signature Data",
        },
    })
}

pub(crate) fn details(d: &Details<'_>, context: ReadingContext<'_>) -> Result<Value> {
    let Some(document) = context.reading.get("ocmfDocument").filter(|document| document.is_object()) else { bail!("Invalid measurement!") };
    let empty = json!({});
    let signature = document.get("signature").unwrap_or(&empty);
    let text = |name: &str| d.i18n.localized(name);
    let public_key = document.get("publicKey").filter(|key| !key.is_null());
    let curve = public_key.filter(|key| key.is_object()).map(|key| algorithm_name(key.get("algorithm")).unwrap_or_default());
    let badge = reading_status(context.reading).map(|status| match status {
        VerificationResult::PublicKeyNotFound => d.badge(false, &text("Public key not found")),
        VerificationResult::InvalidPublicKey => d.badge(false, &text("Invalid public key")),
        VerificationResult::ValidSignature => d.badge(true, &text("Valid signature")),
        _ => d.badge(false, &text("Invalid signature")),
    });
    Ok(ObjectBuilder::new()
        .set("intro", d.intro("OCMFCrypt01", &curve.map(|curve| format!("({curve}) ")).unwrap_or_default()))
        .set("plainText", json!({
            "kind": "ocmf",
            "header": format!("{} (OCMF|<{}>|<{}>)", text("Plain text"), text("payload"), text("signature")),
            "raw": document.str_at("raw").unwrap_or_default(),
            "payload": document.get("payload"),
            "signature": signature,
            "labels": labels(),
        }))
        .set("hashedPlainText", json!({
            "header": format!("{} ({})", text("Hashed payload"), document.str_at("hashAlgorithm").unwrap_or_default()),
            "value": groups_or(document.str_at("hashValue").unwrap_or_default(), NO_HASH),
        }))
        .opt("publicKey", public_key.map(|key| shown_key(&text("Public Key"), key)))
        .opt("expectedSignature", match signature.str_at("SD").filter(|data| !data.is_empty()) {
            Some(data) => Some(shown_signature(&text("Expected signature"), signature, data, document.get("signatureRS"))?),
            None => None,
        })
        .opt("signatureCheck", badge)
        .build())
}

fn shown_key(header: &str, key: &Value) -> Value {
    if let Some(text) = key.as_str() {
        return json!({ "header": header, "kind": "plain", "value": text });
    }
    let part = |name: &str| groups_or(key.str_at(name).unwrap_or_default(), "-");
    let algorithm = algorithm_name(key.get("algorithm")).unwrap_or_default();
    json!({
        "header": format!("{header} ({algorithm}, {})", key.str_at("encoding").unwrap_or("-")),
        "kind": "derXY",
        "value": part("value"),
        "x": part("x"),
        "y": part("y"),
    })
}

/// The signature in hexadecimal notation, whatever encoding the document has.
fn shown_signature(header: &str, signature: &Value, data: &str, components: Option<&Value>) -> Result<Value> {
    let algorithm = Algorithm::of(signature);
    let encoding = signature.str_at("SE");
    let mut bytes = match (algorithm, encoding.map(str::to_lowercase).as_deref()) {
        (Some(Algorithm::Raw(_) | Algorithm::Composite(_)), Some("base64")) => from_base64(data),
        (Some(Algorithm::Raw(_) | Algorithm::Composite(_)), _) => leading_hex(data),
        _ => Vec::new(),
    };
    if bytes.is_empty() {
        bytes = raw_bytes(data, encoding)?;
    }
    let hex = to_hex(&bytes).to_uppercase();
    let (format, label, parts) = match algorithm {
        Some(Algorithm::Raw(algorithm @ (RawAlgorithm::Ed25519 | RawAlgorithm::Ed448))) => {
            let halves = (bytes.len() == algorithm.signature_size()).then(|| hex.split_at(hex.len() / 2));
            ("RS, hex", "raw", halves.map(|(r, s)| (r.to_string(), s.to_string())))
        }
        Some(Algorithm::Raw(_) | Algorithm::Composite(_)) => ("raw, hex", "raw", None),
        _ => {
            let part = |name: &str| Some(format!("{:0>56}", components?.str_at(name)?.to_lowercase()));
            ("rs, hex", "der", part("r").zip(part("s")))
        }
    };
    let header = format!("{header} ({format})");
    let value = groups_or(&hex, "-");
    Ok(match parts {
        Some((r, s)) => json!({ "header": header, "kind": "derRS", "valueLabel": label, "value": value, "r": groups(&r), "s": groups(&s) }),
        None => json!({ "header": header, "kind": "plain", "value": format!("{label}: {value}") }),
    })
}
