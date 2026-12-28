/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! XML the way the DOM of a browser presents it.

pub use roxmltree::{Document, Node};

use crate::error::{Error, Result};
use crate::i18n::Text;
use crate::json::Value;

/// Entities are resolved within strict limits, external ones never.
pub fn parse(text: &str) -> Result<Document<'_>> {
    let options = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    Document::parse_with_options(text, options).map_err(|e| Error::new(e.to_string()))
}

/// The default namespace of the document. An empty one means none.
pub fn default_namespace<'a>(document: &'a Document<'_>) -> Option<&'a str> {
    document.root_element().default_namespace().filter(|uri| !uri.is_empty())
}

/// `textContent`: the text of the element and of everything in it.
pub fn text_content(node: Node<'_, '_>) -> String {
    node.descendants().filter(Node::is_text).filter_map(|n| n.text()).collect()
}

/// The text without surrounding white space, or `None` when nothing is left.
pub fn trimmed_text(node: Option<Node<'_, '_>>) -> Option<String> {
    let text = text_content(node?).trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// Child elements with this name in any namespace.
pub fn children<'a, 'i: 'a>(parent: Node<'a, 'i>, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> {
    parent.children().filter(move |n| n.is_element() && n.tag_name().name() == name)
}

pub fn child<'a, 'i: 'a>(parent: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    parent.children().find(|n| n.is_element() && n.tag_name().name() == name)
}

/// All elements below `parent` with this name in any namespace.
pub fn elements<'a, 'i: 'a>(parent: Node<'a, 'i>, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> {
    parent.descendants().skip(1).filter(move |n| n.is_element() && n.tag_name().name() == name)
}

/// Embedded XML without byte order mark and without space between elements.
pub fn normalize_text(text: &str) -> String {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find('>') {
        out.push_str(&rest[..=at]);
        rest = &rest[at + 1..];
        let next = rest.trim_start();
        if next.starts_with('<') {
            rest = next;
        }
    }
    out.push_str(rest);
    out.trim().to_string()
}

/// The `description` elements as text per language. Without a language
/// attribute the language is `und`.
pub fn description(parent: Node<'_, '_>) -> Option<Text> {
    let mut text = Text::new();
    for node in children(parent, "description") {
        let language = node.attribute("language").map(str::trim).filter(|l| !l.is_empty()).unwrap_or("und");
        if let Some(content) = trimmed_text(Some(node)) {
            text.insert(language.into(), Value::from(content));
        }
    }
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dom_views() {
        let text = "<a xmlns='urn:x'>1<b>2</b><p:b xmlns:p='urn:p'> 3 </p:b><description language='de'>x</description></a>";
        let document = parse(text).unwrap();
        let root = document.root_element();
        assert_eq!(default_namespace(&document), Some("urn:x"));
        assert_eq!(text_content(root), "12 3 x");
        assert_eq!(children(root, "b").count(), 2);
        assert_eq!(description(root).unwrap()["de"], "x");
        assert_eq!(default_namespace(&parse("<a xmlns=''/>").unwrap()), None);
        assert_eq!(normalize_text("\u{feff}<a>\r\n <b> x </b>\n</a> "), "<a><b> x </b></a>");
    }
}
