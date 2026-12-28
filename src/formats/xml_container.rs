/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! `signedMeterValues` without a namespace: complete EDL data sets in XML.

use super::{contexts, parsed};
use crate::bytes::{from_base64, from_hex, to_base64, to_hex};
use crate::decimal::Decimal;
use crate::error::{bail, Error, Result};
use crate::i18n::I18n;
use crate::json::{json, Value};
use crate::model::{Parsed, SessionVerificationResult};
use crate::obis::{measurement_name, parse_obis};
use crate::time::to_iso_string;
use crate::xml::{text_content, Document, Node};

/// The child elements, when there is nothing else that could be read
/// differently: no namespaces and no text in between.
fn elements<'a, 'i>(parent: Node<'a, 'i>) -> Result<Vec<Node<'a, 'i>>> {
    for node in parent.children() {
        let ambiguous = if node.is_element() { node.tag_name().namespace().is_some_and(|uri| !uri.is_empty()) }
                        else { node.is_text() && !node.text().unwrap_or_default().trim().is_empty() };
        if ambiguous {
            bail!("Ambiguous XML structure");
        }
    }
    Ok(parent.children().filter(Node::is_element).collect())
}

fn field<'a, 'i>(children: &[Node<'a, 'i>], name: &str) -> Result<Node<'a, 'i>> {
    children.iter().find(|node| node.tag_name().name() == name).copied()
        .filter(|node| !node.children().any(|child| child.is_element()))
        .ok_or_else(|| Error::new("Expected a single text field"))
}

/// Binary data in its only spelling, because a tolerant decoder would ignore
/// characters somebody added.
fn binary(children: &[Node<'_, '_>], name: &str, length: usize) -> Result<Vec<u8>> {
    let node = field(children, name)?;
    let text: String = text_content(node).chars().filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n')).collect();
    let (bytes, canonical) = match node.attribute("encoding").map(|e| e.trim().to_lowercase()).as_deref() {
        Some("hex") => {
            let bytes = from_hex(&text).unwrap_or_default();
            let canonical = to_hex(&bytes) == text.to_lowercase();
            (bytes, canonical)
        }
        Some("base64") => {
            let bytes = from_base64(&text);
            let canonical = to_base64(&bytes) == text;
            (bytes, canonical)
        }
        _ => bail!("Unsupported EDL encoding"),
    };
    if bytes.len() != length || !canonical {
        bail!("Non-canonical EDL field");
    }
    Ok(bytes)
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    data[offset..offset + 4].iter().rev().fold(0, |n, b| n << 8 | u32::from(*b))
}

/// EDL counts the seconds of a wall clock without telling its zone. The
/// explicit offset zero keeps that number, it is no statement about UTC.
fn timestamp(data: &[u8], offset: usize) -> String {
    to_iso_string(i64::from(u32_at(data, offset)) * 1_000).replace('Z', "+00:00")
}

/// Everything all readings of a session have in common.
#[derive(PartialEq)]
struct Frame {
    key: String,
    meter: String,
    obis: String,
    scale: i8,
    authorization: String,
    start: String,
}

fn reading(element: Node<'_, '_>) -> Result<(Frame, Value)> {
    let fields = elements(element)?;
    let text = |name| field(&fields, name).map(|node| text_content(node).trim().to_string());
    if element.tag_name().name() != "signedMeterValue" || fields.len() != 5
        || text("signatureMethod")? != "ECDSA192SHA256" || text("encodingMethod")? != "EDL"
    {
        bail!("Unsupported EDL profile");
    }
    let key = binary(&fields, "publicKey", 48)?;
    let signature = binary(&fields, "meterValueSignature", 50)?;
    let bytes = binary(&fields, "encodedMeterValue", 320)?;
    if bytes[29] != 30 || bytes[173..].iter().any(|b| *b != 0) || signature[48..] != bytes[39..41] {
        bail!("Unsupported EDL unit, padding or logbook index");
    }
    let value = bytes[31..39].iter().rev().fold(0u64, |n, b| n << 8 | u64::from(*b));
    Ok((
        Frame {
            key: to_hex(&key),
            meter: to_hex(&bytes[..10]),
            obis: parse_obis(&to_hex(&bytes[23..29]))?,
            scale: bytes[30] as i8,
            authorization: to_hex(&bytes[41..169]),
            start: timestamp(&bytes, 169),
        },
        json!({
            "timestamp": timestamp(&bytes, 10),
            "value": Value::from(Decimal::from(value)),
            "infoStatus": to_hex(&bytes[14..15]),
            "secondsIndex": u32_at(&bytes, 15),
            "paginationId": format!("{:08x}", u32_at(&bytes, 19)),
            "logBookIndex": to_hex(&bytes[39..41]),
            "signatures": [{ "r": to_hex(&signature[..24]), "s": to_hex(&signature[24..48]) }],
        }),
    ))
}

fn parse_container(document: &Document<'_>) -> Result<Value> {
    let root = document.root_element();
    if document.input_text().contains("<!DOCTYPE") || root.tag_name().namespace().is_some_and(|uri| !uri.is_empty())
        || root.tag_name().name() != "signedMeterValues"
    {
        bail!("Expected a namespace-free EDL container");
    }
    let readings = elements(root)?.into_iter().map(reading).collect::<Result<Vec<_>>>()?;
    let (Some((frame, first)), Some((_, last))) = (readings.first(), readings.last()) else {
        bail!("Incomplete or mixed EDL session");
    };
    if readings.len() < 2 || readings.iter().any(|(other, _)| other != frame) {
        bail!("Incomplete or mixed EDL session");
    }
    let pagination = |reading: &Value| reading["paginationId"].as_str().unwrap_or_default().to_string();
    let id = format!("{}/{}/{}", frame.meter, pagination(first), pagination(last));
    Ok(json!({
        "@id": id, "@context": contexts::RECORD, "certainty": 1,
        "chargingStations": [{ "@id": "", "energyMeters": [{
            "@id": frame.meter,
            "publicKeys": [{ "algorithm": "secp192r1", "format": "SEC1", "encoding": "hex", "value": format!("04{}", frame.key) }],
        }] }],
        "chargingSessions": [{
            "@id": id, "@context": contexts::EDL_XML, "begin": first["timestamp"], "end": last["timestamp"],
            "authorizationStart": { "@id": frame.authorization, "timestamp": frame.start },
            "measurements": [{
                "energyMeterId": frame.meter, "obis": frame.obis, "name": measurement_name(&frame.obis),
                "unit": "Wh", "unitEncoded": 30, "scale": frame.scale,
                "values": readings.iter().map(|(_, value)| value).collect::<Vec<_>>(),
            }],
        }],
    }))
}

pub(crate) fn parse(i18n: &I18n, document: &Document<'_>) -> Parsed {
    match parse_container(document) {
        Ok(json) => parsed(i18n, json),
        Err(_) => Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, "UnknownOrInvalidChargingSessionFormat")),
    }
}
