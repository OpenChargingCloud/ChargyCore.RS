/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Checks of JSON containers that have no format identifier. The share of
//! passed checks tells how certain it is that a document has the format.

use crate::i18n::I18n;
use crate::json::Value;
use crate::model::{Issue, Level, SessionCryptoResult, SessionVerificationResult};

type Kind = fn(Option<&Value>) -> bool;

/// What a member has to be, its name, and the message when it is not.
pub(super) type Field = (Kind, &'static str, &'static str);

pub(super) fn text(value: Option<&Value>) -> bool {
    value.is_some_and(Value::is_string)
}

pub(super) fn number(value: Option<&Value>) -> bool {
    value.is_some_and(Value::is_number)
}

pub(super) fn optional_text(value: Option<&Value>) -> bool {
    value.is_none_or(|v| v.is_string() || v.is_null())
}

pub(super) fn optional_list(value: Option<&Value>) -> bool {
    value.is_none_or(|v| v.is_array() || v.is_null())
}

pub(super) fn optional_url(value: Option<&Value>) -> bool {
    value.is_none_or(|v| v.is_null() || v.as_str().is_some_and(|url| url.starts_with("https://")))
}

pub(super) struct Checks<'a> {
    i18n: &'a I18n,
    /// The number of the meter value in the messages.
    pub number: usize,
    pub errors: Vec<Issue>,
    /// Checks that could not be made, because the object around them is missing.
    pub skipped: usize,
}

impl<'a> Checks<'a> {
    pub fn new(i18n: &'a I18n) -> Self {
        Self { i18n, number: 1, errors: Vec::new(), skipped: 0 }
    }

    pub fn error(&mut self, message: &str) {
        self.errors.push(Issue::new(self.i18n.multilanguage_with(message, &self.number.to_string()), Level::High));
    }

    pub fn require(&mut self, passed: bool, message: &str) {
        if !passed {
            self.error(message);
        }
    }

    pub fn fields(&mut self, object: &Value, fields: &[Field]) {
        for (is_valid, name, message) in fields {
            self.require(is_valid(object.get(name)), message);
        }
    }

    /// An object with `inner` further checks.
    pub fn object<'v>(&mut self, parent: &'v Value, name: &str, inner: usize, message: &str) -> Option<&'v Value> {
        let object = parent.get(name).filter(|value| value.is_object());
        if object.is_none() {
            self.error(message);
            self.skipped += inner;
        }
        object
    }

    pub fn certainty(&self, checks: usize) -> f64 {
        (checks as f64 - self.errors.len() as f64 - self.skipped as f64) / checks as f64
    }

    pub fn failed(self, checks: usize) -> SessionCryptoResult {
        let mut result = SessionCryptoResult::new(SessionVerificationResult::InvalidSessionFormat).with_certainty(self.certainty(checks));
        result.errors = self.errors;
        result
    }
}
