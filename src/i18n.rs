/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
    use std::collections::BTreeSet;
    use std::path::Path;

    use regex::Regex;

    use super::*;

    /// The Rust sources below a folder, without their tests.
    fn sources(folder: &Path) -> Vec<String> {
        std::fs::read_dir(folder).unwrap().flat_map(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                return sources(&path);
            }
            let source = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            vec![source.split("#[cfg(test)]\nmod tests").next().unwrap_or_default().to_string()]
        }).collect()
    }

    /// An unknown key is its own text, so nothing else tells that a text is missing.
    #[test]
    fn every_message_has_a_german_and_an_english_text() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut sources = sources(&src.join("formats"));
        sources.extend(["chargy.rs", "detection.rs", "verification.rs"].map(|name| std::fs::read_to_string(src.join(name)).unwrap()));
        let messages = [
            r#"\b(?:multilanguage|multilanguage_with|localized|localized_with|invalid_format)\(\s*"([^"{]+)""#,
            r#"\bi18n\.(?:failure|error)\([^"\n]*"([^"{]+)""#,
            r#"\bchecks\.(?:error|require|check)\([^\n]*"([^"{]+)"\);"#,
            r#"\bchecks\.(?:object|part)\([^\n)]*, "([^"{]+)"(?:, \d+)?\)"#,
            r#"\((?:text|number|optional_\w+), "\w+", "([^"{]+)"\)"#,
        ].map(|pattern| Regex::new(pattern).unwrap());
        let keys: BTreeSet<&str> = messages.iter()
            .flat_map(|message| sources.iter().flat_map(|source| message.captures_iter(source)))
            .map(|found| found.get(1).unwrap().as_str())
            .collect();
        assert!(keys.len() > 100, "{}", keys.len());
        let has_texts = |key: &str| ["de", "en"].iter().all(|language| DEFAULT.get(key).is_some_and(|text| text[*language].is_string()));
        let missing: Vec<_> = keys.into_iter().filter(|key| !has_texts(key)).collect();
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn unknown_keys_and_languages_fall_back() {
        let i18n = I18n::new([" fr ", "de", "de"]);
        assert_eq!(i18n.languages(), ["fr", "de"]);
        assert_eq!(i18n.localized("from"), "von");
        assert_eq!(i18n.multilanguage("from")["fr"], "von");
        assert_eq!(i18n.multilanguage("no such key")["fr"], "no such key");
        assert_eq!(I18n::new(Vec::<String>::new()).localized("from"), "from");
    }

    #[test]
    fn messages_with_a_parameter() {
        let dictionary = crate::json::parse(r#"{"hello %p":{"de":"Hallo %p %p","en":"Hello %p"}}"#).unwrap();
        let i18n = I18n::with_dictionary(dictionary.as_object().unwrap().clone(), ["fr", "de"]);
        let text = i18n.multilanguage_with("hello %p", "$& %p");
        assert_eq!((text["en"].as_str(), text["de"].as_str(), text["fr"].as_str()),
                   (Some("Hello $& %p"), Some("Hallo $& %p %p"), Some("Hallo $& %p %p")));
        assert_eq!(i18n.localized_with("hello %p", "Welt"), "Hallo Welt %p");
        assert_eq!(i18n.multilanguage_with("bye %p", "x")["de"], "bye x");
    }
}
