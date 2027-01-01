/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! JSON as JavaScript reads and writes it.
//!
//! Signatures of charge transparency records cover canonical JSON made by
//! `JSON.parse` and `JSON.stringify`. Numbers are therefore IEEE 754 doubles
//! here, and they are written the way ECMAScript writes them.

use std::collections::HashSet;

pub use serde_json::{json, Map, Number, Value};

use crate::error::{Error, Result};

pub type Object = Map<String, Value>;

const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// `JSON.parse`: every number becomes the nearest double.
pub fn parse(text: &str) -> Result<Value> {
    let mut value: Value = serde_json::from_str(text).map_err(|e| Error::new(e.to_string()))?;
    normalize_numbers(&mut value);
    Ok(value)
}

fn normalize_numbers(value: &mut Value) {
    match value {
        Value::Number(n) => *value = number(n.as_f64().unwrap_or(f64::NAN)),
        Value::Array(items) => items.iter_mut().for_each(normalize_numbers),
        Value::Object(members) => members.values_mut().for_each(normalize_numbers),
        _ => {}
    }
}

/// A JavaScript number as JSON value. `NaN` and the infinities become `null`,
/// as in `JSON.stringify`.
pub fn number(value: f64) -> Value {
    if value.fract() == 0.0 && value.abs() <= MAX_SAFE_INTEGER {
        Value::from(value as i64)
    } else {
        Number::from_f64(value).map_or(Value::Null, Value::Number)
    }
}

/// `Number.prototype.toString()`.
pub fn number_to_string(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    if value == 0.0 {
        return "0".into();
    }
    // Rust prints the shortest digits that read back as the same double, which
    // is the rule of ECMAScript as well. Only the notation differs.
    let scientific = format!("{:e}", value.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let digits = mantissa.replace('.', "");
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let text = notation(&digits, exponent, -7, 21);
    if value < 0.0 { format!("-{text}") } else { text }
}

/// Digits `d.ddd × 10^exponent` in positional or exponential notation.
pub(crate) fn notation(digits: &str, exponent: i32, exp_neg: i32, exp_pos: i32) -> String {
    let len = digits.len() as i32;
    if exponent <= exp_neg || exponent >= exp_pos {
        let sign = if exponent < 0 { '-' } else { '+' };
        let (first, rest) = digits.split_at(1);
        let point = if rest.is_empty() { "" } else { "." };
        format!("{first}{point}{rest}e{sign}{}", exponent.abs())
    } else if exponent < 0 {
        format!("0.{}{digits}", "0".repeat((-exponent - 1) as usize))
    } else if len <= exponent + 1 {
        format!("{digits}{}", "0".repeat((exponent + 1 - len) as usize))
    } else {
        let (whole, fraction) = digits.split_at((exponent + 1) as usize);
        format!("{whole}.{fraction}")
    }
}

/// `JSON.stringify(value)`.
pub fn stringify(value: &Value) -> String {
    let mut out = String::new();
    write(value, false, &mut out);
    out
}

/// Members sorted by UTF-16 code units, without insignificant white space
/// (RFC 8785).
pub fn canonical(value: &Value) -> String {
    let mut out = String::new();
    write(value, true, &mut out);
    out
}

fn write(value: &Value, sorted: bool, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number_to_string(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, sorted, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut entries: Vec<_> = members.iter().collect();
            if sorted {
                entries.sort_by(|(a, _), (b, _)| compare_utf16(a, b));
            }
            out.push('{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write(item, sorted, out);
            }
            out.push('}');
        }
    }
}

fn write_string(text: &str, out: &mut String) {
    // serde_json escapes exactly what JSON.stringify escapes.
    out.push_str(&serde_json::to_string(text).unwrap_or_default());
}

/// The order of the JavaScript operator `<` on strings.
pub fn compare_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Parses JSON and rejects objects that contain a member name twice, also when
/// it is spelled with escapes. Parsers disagree on which of the two counts, so
/// a signed document with duplicates has no single meaning.
pub fn parse_without_duplicate_keys(text: &str) -> Result<Value> {
    let parsed = parse(text)?;
    check_duplicate_keys(text)?;
    Ok(parsed)
}

fn check_duplicate_keys(text: &str) -> Result<()> {
    enum Frame {
        Object { keys: HashSet<String>, expect_key: bool },
        Array,
    }
    let bytes = text.as_bytes();
    let mut stack: Vec<Frame> = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'{' => stack.push(Frame::Object { keys: HashSet::new(), expect_key: true }),
            b'[' => stack.push(Frame::Array),
            b'}' | b']' => {
                stack.pop();
            }
            b',' => {
                if let Some(Frame::Object { expect_key, .. }) = stack.last_mut() {
                    *expect_key = true;
                }
            }
            b'"' => {
                let start = index;
                index += 1;
                while index < bytes.len() && bytes[index] != b'"' {
                    index += if bytes[index] == b'\\' { 2 } else { 1 };
                }
                if let Some(Frame::Object { keys, expect_key }) = stack.last_mut() {
                    if *expect_key {
                        *expect_key = false;
                        let key: String = serde_json::from_str(&text[start..=index])
                            .map_err(|e| Error::new(e.to_string()))?;
                        if !keys.insert(key.clone()) {
                            return Err(Error::new(format!("Duplicate JSON property key: {key}")));
                        }
                    }
                }
            }
            _ => {}
        }
        index += 1;
    }
    Ok(())
}

/// The texts of the values in an object or a list, for signatures that cover
/// the text and not the values. The members of an object come with their names
/// as they are written, in quotes. `text` must be valid JSON.
pub(crate) fn raw_children(text: &str) -> Vec<(&str, &str)> {
    let bytes = text.as_bytes();
    let mut children = Vec::new();
    let (mut depth, mut start, mut index, mut key) = (0, 0, 0, "");
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'"' {
                    index += if bytes[index] == b'\\' { 2 } else { 1 };
                }
            }
            b'{' | b'[' => {
                depth += 1;
                if depth == 1 {
                    start = index + 1;
                }
            }
            b':' if depth == 1 => {
                key = text[start..index].trim();
                start = index + 1;
            }
            end @ (b',' | b'}' | b']') => {
                if depth == 1 {
                    let value = text[start..index].trim();
                    if !value.is_empty() {
                        children.push((key, value));
                    }
                    start = index + 1;
                }
                if end != b',' {
                    depth -= 1;
                }
            }
            _ => {}
        }
        index += 1;
    }
    children
}

/// Short access to optional members. A missing member and a member of another
/// type are both `None`; `null` is not a string, a number or an object.
pub trait JsonExt {
    fn str_at(&self, key: &str) -> Option<&str>;
    fn num_at(&self, key: &str) -> Option<f64>;
    fn bool_at(&self, key: &str) -> Option<bool>;
    fn arr_at(&self, key: &str) -> Option<&Vec<Value>>;
    fn obj_at(&self, key: &str) -> Option<&Object>;
    /// The elements of an array member, or nothing.
    fn items(&self, key: &str) -> std::slice::Iter<'_, Value> {
        self.arr_at(key).map_or([].iter(), |items| items.iter())
    }
    /// Whether the member exists and is not `null` (`value != null`).
    fn has(&self, key: &str) -> bool;
}

impl JsonExt for Value {
    fn str_at(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }
    fn num_at(&self, key: &str) -> Option<f64> {
        self.get(key)?.as_f64()
    }
    fn bool_at(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }
    fn arr_at(&self, key: &str) -> Option<&Vec<Value>> {
        self.get(key)?.as_array()
    }
    fn obj_at(&self, key: &str) -> Option<&Object> {
        self.get(key)?.as_object()
    }
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| !v.is_null())
    }
}

impl JsonExt for Object {
    fn str_at(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }
    fn num_at(&self, key: &str) -> Option<f64> {
        self.get(key)?.as_f64()
    }
    fn bool_at(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }
    fn arr_at(&self, key: &str) -> Option<&Vec<Value>> {
        self.get(key)?.as_array()
    }
    fn obj_at(&self, key: &str) -> Option<&Object> {
        self.get(key)?.as_object()
    }
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| !v.is_null())
    }
}

/// `String(value)` for the scalar values, `None` for a missing or null value.
pub fn text_of(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(number_to_string(n.as_f64()?)),
        Value::Bool(b) => Some(b.to_string()),
        other => Some(stringify(other)),
    }
}

/// Builds an object and leaves out members without a value, the way
/// `JSON.stringify` drops `undefined`.
#[derive(Debug, Default, Clone)]
pub struct ObjectBuilder(Object);

impl ObjectBuilder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.0.insert(key.into(), value.into());
        self
    }
    pub fn opt<T: Into<Value>>(mut self, key: &str, value: Option<T>) -> Self {
        if let Some(value) = value {
            self.0.insert(key.into(), value.into());
        }
        self
    }
    pub fn build(self) -> Value {
        Value::Object(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_look_like_javascript() {
        for (value, text) in [
            (1.0, "1"), (0.1, "0.1"), (1e21, "1e+21"), (1e20, "100000000000000000000"),
            (1.5e-7, "1.5e-7"), (0.000001, "0.000001"), (-12.25, "-12.25"), (-0.0, "0"),
            (123456789012345680000.0, "123456789012345680000"), (5e-324, "5e-324"),
        ] {
            assert_eq!(number_to_string(value), text);
        }
    }

    #[test]
    fn parsing_rounds_to_doubles() {
        assert_eq!(stringify(&parse("[1.0, 9007199254740993, 1e2]").unwrap()), "[1,9007199254740992,100]");
    }

    #[test]
    fn canonical_json_sorts_by_utf16() {
        // U+10000 is a surrogate pair and sorts before U+FFFF.
        let value = parse("{\"\u{ffff}\":1,\"\u{10000}\":2,\"b\":[{\"z\":1,\"a\":2}]}").unwrap();
        assert_eq!(canonical(&value), "{\"b\":[{\"a\":2,\"z\":1}],\"\u{10000}\":2,\"\u{ffff}\":1}");
    }

    #[test]
    fn texts_of_values() {
        let text = r#" { "a" : 1.50 , "\u0062":{"x":[1, 2],"y":"},\""}, "c":[ ] } "#;
        assert_eq!(raw_children(text), [("\"a\"", "1.50"), ("\"\\u0062\"", r#"{"x":[1, 2],"y":"},\""}"#), ("\"c\"", "[ ]")]);
        assert_eq!(raw_children("[1, [2,3] ,\"é\"]"), [("", "1"), ("", "[2,3]"), ("", "\"é\"")]);
        assert_eq!(raw_children("[ ]"), []);
    }

    #[test]
    fn duplicate_keys_are_found_behind_escapes() {
        assert!(parse_without_duplicate_keys(r#"{"RV":1,"\u0052V":2}"#).is_err());
        assert!(parse_without_duplicate_keys(r#"{"a":{"b":1},"c":[{"b":"a"},{"b":"\"a"}]}"#).is_ok());
    }

    #[test]
    fn canonical_json_escapes_as_little_as_possible() {
        for (text, expected) in [
            (r#"{"z":1,"a":true,"n":{"b":2,"a":1}}"#, r#"{"a":true,"n":{"a":1,"b":2},"z":1}"#),
            (r#"[{"z":1,"a":2},"text",null,false]"#, r#"[{"a":2,"z":1},"text",null,false]"#),
            (r#"{"\u0022":"\"","\n":"\u000a\t\b\f\r","\u00e4":"\u00E4"}"#, "{\"\\n\":\"\\n\\t\\b\\f\\r\",\"\\\"\":\"\\\"\",\"ä\":\"ä\"}"),
            (r#"["\u0001\u001F\u007f\u2028","\/","\\"]"#, "[\"\\u0001\\u001f\u{7f}\u{2028}\",\"/\",\"\\\\\"]"),
            (r#"{"z":"https://example.org/z?b=2&a=1#f","t":"2026-06-07T02:30:00.123+02:00"}"#,
             r#"{"t":"2026-06-07T02:30:00.123+02:00","z":"https://example.org/z?b=2&a=1#f"}"#),
        ] {
            let value = parse(text).unwrap();
            assert_eq!(canonical(&value), expected);
            // It is its own canonical form.
            assert_eq!(canonical(&parse(expected).unwrap()), expected);
        }
        assert_eq!(canonical(&parse(r#"{"a":"ä"}"#).unwrap()).as_bytes(), [123, 34, 97, 34, 58, 34, 195, 164, 34, 125]);
        for bad in ["", "NaN", "Infinity", "undefined", "{\"a\":undefined}", "[1,]", "{'a':1}", "1 2"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// The invariant CHARGY-INV-010 of ChargyCore.TS.
    #[test]
    fn duplicate_keys_on_every_level() {
        let mut random = crate::testing::Random::new(0x010);
        for depth in 0..24 {
            let key = format!("k{}", random.next());
            // The same key in different notations.
            let escaped = format!("\\u006b{}", &key[1..]);
            let around = |content: String| (0..depth).fold(content, |inner, level| match level % 3 {
                0 => format!(r#"{{"a":1,"b":{inner}}}"#),
                1 => format!("[{inner}]"),
                _ => format!(r#"{{"b":[1,{inner},"\"{{"]}}"#),
            });
            for (first, second) in [(&key, &key), (&key, &escaped), (&escaped, &key)] {
                assert!(parse_without_duplicate_keys(&around(format!(r#"{{"{first}":1,"c":2,"{second}":1}}"#))).is_err(), "{depth} {second}");
            }
            assert!(parse_without_duplicate_keys(&around(format!(r#"{{"{key}":1,"c":{{"{key}":1}}}}"#))).is_ok(), "{depth}");
        }
    }
}
