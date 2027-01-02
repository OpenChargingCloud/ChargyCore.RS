/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Finds the documents `OCMF|{payload}|{signature}` in a text.

use std::ops::Range;

use super::signature::{Algorithm, Decoded};
use crate::error::{bail, Result};
use crate::json::{parse_without_duplicate_keys, ObjectBuilder, Value};
use crate::model::{Issue, VerificationResult};

/// A signed document, and what is known about its signature.
#[derive(Debug)]
pub(crate) struct Document {
    /// Where the document is in the text.
    pub range: Range<usize>,
    pub raw: String,
    /// The signed bytes. OCMF has no canonical form, so this is the payload
    /// exactly as it arrived.
    pub raw_payload: String,
    pub payload: Value,
    pub signature: Value,
    /// `None` for an algorithm nobody knows.
    pub(super) algorithm: Option<Algorithm>,
    pub hash: Vec<u8>,
    pub(super) decoded: Option<Decoded>,
    /// Why the signature cannot be checked with any key.
    pub(super) refusal: Option<(&'static str, String)>,
    /// A text, or its coordinates once it was understood.
    pub public_key: Option<Value>,
    pub public_key_encoding: Option<String>,
    pub status: VerificationResult,
    pub errors: Vec<Issue>,
}

impl Document {
    fn new(text: &str, range: Range<usize>, raw_payload: &str, payload: Value, signature: Value) -> Self {
        let algorithm = Algorithm::of(&signature);
        let decoded = Decoded::read(&signature, algorithm);
        let unknown = |what: &str, field: &str| {
            let details = format!("Unsupported signature {what} '{}'.", crate::json::text_of(signature.get(field)).unwrap_or_default());
            (VerificationResult::UnknownSignatureFormat, Some(("Verification_UnknownSignatureFormat", details)))
        };
        let (status, refusal) = match (&decoded, algorithm) {
            (_, None) => unknown("algorithm", "SA"),
            (Ok((_, false)), _) => unknown("encoding", "SE"),
            (Err(e), _) => (VerificationResult::InvalidSignature, Some(("Verification_SignatureMalformed", e.to_string()))),
            _ => (VerificationResult::PublicKeyNotFound, None),
        };
        Self {
            raw: text[range.clone()].into(),
            range,
            raw_payload: raw_payload.into(),
            payload,
            hash: algorithm.map(|algorithm| algorithm.hash(raw_payload.as_bytes())).unwrap_or_default(),
            signature,
            algorithm,
            decoded: decoded.ok().and_then(|(decoded, _)| decoded),
            refusal,
            public_key: None,
            public_key_encoding: None,
            status,
            errors: Vec::new(),
        }
    }

    pub fn to_json(&self) -> Value {
        ObjectBuilder::new()
            .set("@context", "OCMF")
            .set("raw", self.raw.as_str())
            .set("rawPayload", self.raw_payload.as_str())
            .set("payload", self.payload.clone())
            .set("signature", self.signature.clone())
            .set("hashAlgorithm", self.algorithm.map_or("?", Algorithm::hash_name))
            .set("hashValue", if self.algorithm.is_some() { crate::bytes::to_hex(&self.hash) } else { "?".into() })
            .opt("publicKey", self.public_key.clone())
            .opt("publicKeyEncoding", self.public_key_encoding.clone())
            .set("validationStatus", self.status)
            .opt("signatureRS", self.decoded.as_ref().and_then(|decoded| decoded.components(&self.signature["SD"])))
            .opt("validationErrors", (!self.errors.is_empty()).then(|| self.errors.iter().map(Issue::to_json).collect::<Vec<_>>()))
            .build()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Part {
    Outside,
    Header,
    Payload,
    Middle,
    Signature,
}

/// All documents of a text. Whatever is between them is skipped.
pub(super) fn read(text: &str) -> Result<Vec<Document>> {
    let mut documents = Vec::new();
    let (mut part, mut start, mut object) = (Part::Outside, 0, 0);
    let (mut depth, mut in_string, mut escaped) = (0i64, false, false);
    let mut payload = None;
    for (at, byte) in text.bytes().enumerate() {
        match part {
            Part::Outside => {
                if byte == b'F' && text.as_bytes()[..=at].ends_with(b"OCMF") {
                    (part, start) = (Part::Header, at - 3);
                }
                continue;
            }
            Part::Header | Part::Middle => {
                if byte == b'|' {
                    part = if part == Part::Header { Part::Payload } else { Part::Signature };
                    (in_string, escaped) = (false, false);
                }
                continue;
            }
            Part::Payload | Part::Signature => {}
        }
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            _ if in_string => {}
            b'{' => {
                depth += 1;
                if depth == 1 {
                    object = at;
                }
            }
            b'}' => {
                depth -= 1;
                if depth != 0 {
                    continue;
                }
                let json = &text[object..=at];
                let number = documents.len() + 1;
                let parsed = parse_without_duplicate_keys(json);
                if part == Part::Payload {
                    let Ok(value) = parsed else { bail!("The {number}. OCMF payload is not a valid JSON document!") };
                    payload = Some((json, value));
                    part = Part::Middle;
                } else {
                    let Ok(signature) = parsed else { bail!("The {number}. OCMF signature is not a valid JSON document!") };
                    if let Some((json, payload)) = payload.take() {
                        documents.push(Document::new(text, start..at + 1, json, payload, signature));
                    }
                    part = Part::Outside;
                }
            }
            _ => {}
        }
    }
    if documents.is_empty() {
        bail!("No valid OCMF data found!");
    }
    Ok(documents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delimiters_inside_of_json_texts() {
        let text = "junk OCMF|{\"FV\":\"1.0\",\"TT\":\"a|b}{\\\"\u{e4}\"}\n|\n{\"SD\":\"}|OCMF|{\"} OCMF|{\"PG\":\"T1\"}|{}";
        let documents = read(text).unwrap();
        assert_eq!(documents.len(), 2);
        assert_eq!(documents[0].payload["TT"], "a|b}{\"\u{e4}");
        assert_eq!(documents[0].raw_payload, "{\"FV\":\"1.0\",\"TT\":\"a|b}{\\\"\u{e4}\"}");
        assert!(documents[0].raw.starts_with("OCMF|") && documents[0].raw.ends_with("|OCMF|{\"}"));
        assert_eq!(documents[1].raw, "OCMF|{\"PG\":\"T1\"}|{}");
    }

    #[test]
    fn broken_documents() {
        for (text, reason) in [
            ("", "No valid OCMF data found!"), ("OCMF|{}", "No valid OCMF data found!"), ("OCMF|{}|{", "No valid OCMF data found!"),
            ("OCMF|{\"a\":}|{}", "The 1. OCMF payload is not a valid JSON document!"),
            ("OCMF|{\"a\":1,\"\\u0061\":2}|{}", "The 1. OCMF payload is not a valid JSON document!"),
            ("OCMF|{}|{}OCMF|{}|{x}", "The 2. OCMF signature is not a valid JSON document!"),
        ] {
            assert_eq!(read(text).unwrap_err().message(), reason, "{text}");
        }
        // A brace too much shifts the depth.
        assert!(read("OCMF|}}{}|{}").is_err());
    }
}
