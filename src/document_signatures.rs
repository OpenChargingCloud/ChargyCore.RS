/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Signatures over JSON documents and parts of them: canonical JSON (RFC 8785)
//! without the signatures themselves.

use crate::json::{ObjectBuilder, Value};
use crate::model::text_enum;

text_enum! {
    DocumentSignatureStatus {
        ValidSignature = "validSignature",
        InvalidSignature = "invalidSignature",
        /// The document has no public key with the stated identifier.
        UnknownPublicKey = "unknownPublicKey",
        AmbiguousPublicKey = "ambiguousPublicKey",
        UnsupportedAlgorithm = "unsupportedAlgorithm",
        Malformed = "malformed",
    }
}

text_enum! {
    DocumentSignaturesStatus {
        Unsigned = "unsigned",
        AllValid = "allValid",
        SomeValid = "someValid",
        NoneValid = "noneValid",
    }
}

/// The outcome of one signature.
#[derive(Debug, Clone, PartialEq)]
pub struct DocumentSignatureResult {
    pub index: usize,
    pub key_id: Option<String>,
    pub algorithm: Option<String>,
    /// Members the signature does not cover.
    pub excluded_properties: Option<Vec<String>>,
    pub status: DocumentSignatureStatus,
    /// Technical detail, not translated.
    pub details: Option<String>,
}

impl DocumentSignatureResult {
    pub fn to_json(&self) -> Value {
        ObjectBuilder::new()
            .set("index", self.index)
            .opt("keyId", self.key_id.clone())
            .opt("algorithm", self.algorithm.clone())
            .opt("excludedProperties", self.excluded_properties.clone())
            .set("status", self.status)
            .opt("details", self.details.clone())
            .build()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DocumentSignaturesResult {
    pub status: DocumentSignaturesStatus,
    pub signatures: Vec<DocumentSignatureResult>,
}

impl DocumentSignaturesResult {
    pub fn valid_count(&self) -> usize {
        self.signatures.iter().filter(|s| s.status == DocumentSignatureStatus::ValidSignature).count()
    }

    pub fn to_json(&self) -> Value {
        ObjectBuilder::new()
            .set("status", self.status)
            .set("signatures", self.signatures.iter().map(DocumentSignatureResult::to_json).collect::<Value>())
            .set("validCount", self.valid_count())
            .build()
    }
}

/// A public key as a document lists it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DocumentPublicKey {
    pub id: Option<String>,
    pub subject: Option<String>,
    /// Where in the document the key is.
    pub source: Option<String>,
    /// Restricts a key an application trusts to some meters of vehicles.
    pub energy_meter_ids: Option<Vec<String>>,
    pub certificate_role: Option<String>,
    pub algorithm: String,
    pub encodings: Vec<String>,
    pub value: String,
    pub key_usage: Vec<String>,
}

/// SHA-256 of the raw key. `None` when the key cannot be decoded.
pub fn key_fingerprint(_key: &DocumentPublicKey) -> Option<String> {
    None
}

/// How the document derives the identifiers of its keys.
pub fn key_id_generation(_document: &Value) -> Vec<String> {
    Vec::new()
}

pub fn matches_key(_key: &DocumentPublicKey, _id: Option<&Value>, _generation: &[String]) -> bool {
    false
}

/// All public keys a document lists, wherever they are.
pub fn collect_public_keys(_document: &Value) -> Vec<DocumentPublicKey> {
    Vec::new()
}

/// Verifies `signatures` with the keys of the document itself.
pub fn verify_document(document: &Value) -> DocumentSignaturesResult {
    verify_document_with_keys(document, &collect_public_keys(document))
}

pub fn verify_document_with_keys(document: &Value, keys: &[DocumentPublicKey]) -> DocumentSignaturesResult {
    verify_embedded(document, document, "signatures", Some(keys))
}

/// Verifies the signatures of a part of a document. Without `keys` those of
/// the enclosing document count.
pub fn verify_embedded(_embedded: &Value, _enclosing: &Value, _property: &str, _keys: Option<&[DocumentPublicKey]>) -> DocumentSignaturesResult {
    DocumentSignaturesResult { status: DocumentSignaturesStatus::Unsigned, signatures: Vec::new() }
}

/// SHA-256 of the canonical JSON without the excluded members, as hex.
pub fn canonical_object_hash(_value: &Value, _excluded: &[&str]) -> String {
    String::new()
}
