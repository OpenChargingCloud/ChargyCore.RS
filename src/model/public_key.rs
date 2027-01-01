/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Guards for public keys in JSON.

use crate::json::{JsonExt, Value};

/// `null` and a missing member are both allowed.
fn optional_string(data: &Value, key: &str) -> bool {
    data.get(key).is_none_or(|v| v.is_string() || v.is_null())
}

fn missing_or(data: &Value, key: &str, check: impl Fn(&Value) -> bool) -> bool {
    data.get(key).is_none_or(check)
}

fn string_or_strings(value: &Value) -> bool {
    value.is_string() || value.as_array().is_some_and(|items| items.iter().all(Value::is_string))
}

pub fn is_oid_info(value: &Value) -> bool {
    value.str_at("oid").is_some() && value.str_at("name").is_some()
}

fn string_or_oid(value: &Value) -> bool {
    value.is_string() || is_oid_info(value)
}

/// The name of an algorithm given as text or as `{ oid, name }`.
pub fn algorithm_name(value: Option<&Value>) -> Option<&str> {
    let value = value?;
    value.as_str().or_else(|| value.str_at("name"))
}

fn is_subject(value: &Value) -> bool {
    string_or_strings(value) || value.as_object().is_some_and(|members| members.values().all(string_or_strings))
}

fn is_encoded_value(value: &Value) -> bool {
    value.is_string()
        || (value.str_at("value").is_some() && optional_string(value, "format") && optional_string(value, "encoding"))
}

pub fn is_public_key(data: &Value) -> bool {
    data.is_object()
        && missing_or(data, "@context", string_or_strings)
        && missing_or(data, "subject", is_subject)
        && match data.get("value") {
            Some(value) => value.is_string() && data.get("algorithm").is_some_and(string_or_oid),
            None => data.get("x").is_some() && data.get("y").is_some(),
        }
        && missing_or(data, "certainty", Value::is_number)
        && missing_or(data, "type", string_or_oid)
        && missing_or(data, "encoding", Value::is_string)
        && missing_or(data, "signatures", |v| v.as_array().is_some_and(|s| s.iter().all(is_public_key_signature)))
}

/// A key given by its coordinates.
pub fn is_public_key_xy(data: &Value) -> bool {
    is_public_key(data) && data.str_at("x").is_some() && data.str_at("y").is_some()
}

pub fn is_public_key_lookup(data: &Value) -> bool {
    data.arr_at("publicKeys").is_some()
}

pub fn is_public_key_signature(data: &Value) -> bool {
    data.is_object()
        && ["@id", "format", "encoding", "timestamp", "issuer", "signer", "notBefore", "notAfter"]
            .iter().all(|key| optional_string(data, key))
        && missing_or(data, "@context", string_or_strings)
        && missing_or(data, "algorithm", string_or_oid)
        && missing_or(data, "value", Value::is_string)
        && missing_or(data, "publicKey", is_encoded_value)
        && missing_or(data, "signature", is_encoded_value)
        && missing_or(data, "keyUsage", |v| v.as_array().is_some_and(|u| u.iter().all(Value::is_string)))
        && missing_or(data, "operations", Value::is_object)
        && missing_or(data, "comment", Value::is_object)
        && ["value", "signature", "algorithm", "timestamp", "issuer", "signer", "keyUsage"]
            .iter().any(|key| data.get(key).is_some())
}
