/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Readers for the closed JSON objects of evidence documents. Unknown members
//! are errors: a signature must not cover something no reader understands.

use std::str::FromStr;

use crate::error::{bail, Result};
use crate::json::{Object, Value};

pub(crate) const MAX_TEXT: usize = 256;

/// The last instant of a JavaScript `Date`, in milliseconds since 1970.
const MAX_INSTANT: i64 = 8_640_000_000_000_000;

/// Whether `Date` can represent the UTC time in milliseconds.
pub(crate) fn is_instant(milliseconds: i64) -> bool {
    (0..=MAX_INSTANT).contains(&milliseconds)
}

pub(crate) fn instant(value: Option<&Value>) -> Option<i64> {
    let number = value?.as_f64()?;
    (number.fract() == 0.0 && (0.0..=MAX_INSTANT as f64).contains(&number)).then_some(number as i64)
}

/// A non-negative integer every JSON reader represents exactly.
pub(crate) fn count(value: Option<&Value>) -> Option<u64> {
    let number = value?.as_f64()?;
    (number.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(&number)).then_some(number as u64)
}

pub(crate) fn is_lower_hex(text: &str, digits: usize) -> bool {
    text.len() == digits && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Not empty, no white space around it, and at most `max` UTF-16 code units.
pub(crate) fn is_trimmed(text: &str, max: usize) -> bool {
    !text.is_empty() && text.encode_utf16().count() <= max && !text.starts_with(is_space) && !text.ends_with(is_space)
}

/// As [`is_trimmed`], without control characters.
pub(crate) fn is_text(text: &str, max: usize) -> bool {
    is_trimmed(text, max) && !text.chars().any(char::is_control)
}

/// White space of JavaScript, which includes the byte order mark.
fn is_space(c: char) -> bool {
    c.is_whitespace() || c == '\u{feff}'
}

pub(crate) fn is_blank(text: &str) -> bool {
    text.chars().all(is_space)
}

pub(crate) fn record<'a>(value: Option<&'a Value>, name: &str) -> Result<&'a Object> {
    match value.and_then(Value::as_object) {
        Some(object) => Ok(object),
        None => bail!("{name} must be an object"),
    }
}

/// An object with exactly these members.
pub(crate) fn exact<'a>(value: Option<&'a Value>, keys: &[&str], name: &str) -> Result<&'a Object> {
    let object = record(value, name)?;
    if object.len() != keys.len() || !keys.iter().all(|key| object.contains_key(*key)) {
        bail!("{name} must contain exactly {}", keys.join(", "));
    }
    Ok(object)
}

/// An object without other members than these.
pub(crate) fn only<'a>(value: Option<&'a Value>, keys: &[&str], name: &str) -> Result<&'a Object> {
    let object = record(value, name)?;
    if let Some(key) = object.keys().find(|key| !keys.contains(&key.as_str())) {
        bail!("unexpected field {name}.{key}");
    }
    Ok(object)
}

pub(crate) fn text<'a>(value: Option<&'a Value>, max: usize, name: &str) -> Result<&'a str> {
    match value.and_then(Value::as_str).filter(|text| is_text(text, max)) {
        Some(text) => Ok(text),
        None => bail!("{name} must be a non-empty trimmed string of at most {max} characters without control characters"),
    }
}

pub(crate) fn optional<'a, T>(value: Option<&'a Value>, read: impl FnOnce(Option<&'a Value>) -> Result<T>) -> Result<Option<T>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        value => read(value).map(Some),
    }
}

pub(crate) fn flag(value: Option<&Value>, name: &str) -> Result<bool> {
    match value {
        Some(Value::Bool(flag)) => Ok(*flag),
        _ => bail!("{name} must be a boolean"),
    }
}

pub(crate) fn choice<T: FromStr>(value: Option<&Value>, name: &str) -> Result<T> {
    match value.and_then(Value::as_str).and_then(|text| text.parse().ok()) {
        Some(choice) => Ok(choice),
        None => bail!("{name} has an unknown value"),
    }
}
