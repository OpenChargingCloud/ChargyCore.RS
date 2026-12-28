/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Texts in several languages.

use std::sync::LazyLock;

use crate::json::{Object, Value};

/// Language → text.
pub type Text = Object;

static DEFAULT: LazyLock<Object> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/i18n.json")).expect("data/i18n.json is a JSON object")
});

/// The message dictionary together with the languages of the reader.
#[derive(Debug, Clone)]
pub struct I18n {
    dictionary: Object,
    languages: Vec<String>,
}

impl Default for I18n {
    fn default() -> Self {
        Self::new(["en"])
    }
}

impl I18n {
    /// The built-in dictionary.
    pub fn new<S: Into<String>>(languages: impl IntoIterator<Item = S>) -> Self {
        Self::with_dictionary(DEFAULT.clone(), languages)
    }

    /// `dictionary` maps message keys to texts per language.
    pub fn with_dictionary<S: Into<String>>(dictionary: Object, languages: impl IntoIterator<Item = S>) -> Self {
        let mut unique: Vec<String> = Vec::new();
        for language in languages {
            let language = language.into().trim().to_string();
            if !language.is_empty() && !unique.contains(&language) {
                unique.push(language);
            }
        }
        if unique.is_empty() {
            unique.push("en".into());
        }
        Self { dictionary, languages: unique }
    }

    pub fn languages(&self) -> &[String] {
        &self.languages
    }

    /// The text in the first language that has one, then English, then any.
    pub fn best<'a>(&self, text: &'a Text) -> Option<&'a str> {
        self.languages.iter().find_map(|language| text.get(language))
            .or_else(|| text.get("en"))
            .or_else(|| text.values().next())
            .and_then(Value::as_str)
    }

    fn entry(&self, key: &str) -> Text {
        self.dictionary.get(key).and_then(Value::as_object).cloned().unwrap_or_default()
    }

    fn complete(&self, mut text: Text, fallback: &str) -> Text {
        let fallback = self.best(&text).unwrap_or(fallback).to_string();
        for language in &self.languages {
            if !text.contains_key(language) {
                text.insert(language.clone(), Value::from(fallback.clone()));
            }
        }
        text
    }

    /// The text of a message in all languages. An unknown key is its own text.
    pub fn multilanguage(&self, key: &str) -> Text {
        self.complete(self.entry(key), key)
    }

    /// As [`Self::multilanguage`], with `%p` replaced once.
    pub fn multilanguage_with(&self, key: &str, parameter: &str) -> Text {
        let text = self.entry(key).into_iter()
            .map(|(language, text)| (language, Value::from(text.as_str().unwrap_or_default().replacen("%p", parameter, 1))))
            .collect();
        self.complete(text, &key.replacen("%p", parameter, 1))
    }

    /// The text of a message in the language of the reader.
    pub fn localized(&self, key: &str) -> String {
        self.best(&self.entry(key)).unwrap_or(key).to_string()
    }

    pub fn localized_with(&self, key: &str, parameter: &str) -> String {
        self.localized(key).replacen("%p", parameter, 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_keys_and_languages_fall_back() {
        let i18n = I18n::new([" fr ", "de", "de"]);
        assert_eq!(i18n.languages(), ["fr", "de"]);
        assert_eq!(i18n.localized("from"), "von");
        assert_eq!(i18n.multilanguage("from")["fr"], "von");
        assert_eq!(i18n.multilanguage("no such key")["fr"], "no such key");
        assert_eq!(I18n::new(Vec::<String>::new()).localized("from"), "from");
    }
}
