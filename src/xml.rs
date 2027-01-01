/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! XML the way the DOM of a browser presents it.

pub use roxmltree::{Document, Node};

use crate::error::{bail, Error, Result};
use crate::i18n::Text;
use crate::json::Value;

/// The parser calls itself for every level, so more of them could exhaust the stack.
const MAX_DEPTH: usize = 100;

/// The time to compare the names of attributes grows with the square of their number.
const MAX_ATTRIBUTES: usize = 128;

/// Entities are resolved within strict limits, external ones never.
pub fn parse(text: &str) -> Result<Document<'_>> {
    if exceeds_limits(text) {
        bail!("The XML elements are nested too deeply or have too many attributes");
    }
    let options = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    Document::parse_with_options(text, options).map_err(|e| Error::new(e.to_string()))
}

fn exceeds_limits(text: &str) -> bool {
    // Entities can contain each other up to ten times.
    let (mut depth, mut within_entities, mut rest) = (0usize, 0, text);
    while let Some(at) = rest.find('<') {
        rest = &rest[at..];
        let skipped = [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")].into_iter().find(|(start, _)| rest.starts_with(start));
        if let Some((start, end)) = skipped {
            let Some(end) = rest[start.len()..].find(end) else { return false };
            rest = &rest[start.len() + end..];
            continue;
        }
        let (is_declaration, is_end) = (rest.starts_with("<!"), rest.starts_with("</"));
        // A tag ends with the first bracket which is not quoted.
        let (mut quote, mut end, mut attributes) = (None, rest.len(), 0);
        for (index, char) in rest.char_indices().skip(1) {
            match (quote, char) {
                (Some(open), _) if open == char => quote = None,
                (Some(_), '<') => within_entities += 1,
                // The text of an entity can contain elements with attributes.
                (Some(_), '=') if is_declaration => attributes += 1,
                (None, '"' | '\'') => {
                    quote = Some(char);
                    attributes += usize::from(!is_declaration);
                }
                (None, '>') | (None, '[') if char == '>' || is_declaration => {
                    end = index;
                    break;
                }
                _ => {}
            }
        }
        if is_end {
            depth = depth.saturating_sub(1);
        } else if !is_declaration && !rest[..end].ends_with('/') {
            depth += 1;
        }
        if depth > MAX_DEPTH || attributes > MAX_ATTRIBUTES || within_entities > MAX_DEPTH / 10 {
            return true;
        }
        rest = &rest[end..];
    }
    false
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

    #[test]
    fn hostile_depth() {
        let nested = |start: &str, depth: usize| format!("{start}{}{}", "<a b='/>'>".repeat(depth), "</a>".repeat(depth));
        assert!(parse(&nested("", 100)).is_ok());
        for start in ["", "<!-- </a> -->", "<!DOCTYPE a [<!ENTITY e '<!--'>]>", "<?x </a> ?>"] {
            assert!(parse(&nested(start, 100)).is_ok(), "{start}");
            assert!(parse(&nested(start, 100_000)).is_err(), "{start}");
        }
        let flat = format!("<a>{}</a>", "<b/><c x='1'></c><!-- <d> --><![CDATA[<e>]]>".repeat(1000));
        assert!(parse(&flat).is_ok());
        let entity = format!("<!DOCTYPE a [<!ENTITY e \"{}{}\">]><a>&e;</a>", "<a>".repeat(5000), "</a>".repeat(5000));
        assert!(parse(&entity).is_err());
        // An element which closes itself opens no further level.
        let inner = |inner: &str| format!("{}{inner}{}", "<a>".repeat(100), "</a>".repeat(100));
        assert!(parse(&inner("<b/>")).is_ok() && parse(&inner("<b></b>")).is_err());
    }

    #[test]
    fn hostile_attributes() {
        let element = |count: usize| format!("<a{}/>", (0..count).map(|i| format!(" b{i}='1'")).collect::<String>());
        let within_entity = |count| format!("<!DOCTYPE a [<!ENTITY e \"{}\">]><a>&e;</a>", element(count));
        for document in [&element as &dyn Fn(usize) -> String, &within_entity] {
            assert!(parse(&document(128)).is_ok());
            assert!(parse(&document(129)).is_err());
            assert!(parse(&document(100_000)).is_err());
        }
        // The limit holds for each element, not for the document.
        assert!(parse(&format!("<a>{}</a>", element(100).repeat(10))).is_ok());
    }
}
