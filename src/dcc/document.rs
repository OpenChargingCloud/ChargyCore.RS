/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! An XML document that keeps its prefixes, which a canonical form needs.
//!
//! There are no document types, so there are no entities either. Everything a
//! hostile document could make huge is limited.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::error::{bail, Result};

pub const DCC: &str = "https://ptb.de/dcc";
pub const SI: &str = "https://ptb.de/si";
pub const XML: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS: &str = "http://www.w3.org/2000/xmlns/";

const MAX_LENGTH: usize = 16 * 1024 * 1024;
const MAX_ELEMENTS: usize = 250_000;
const MAX_ATTRIBUTES: usize = 128;
/// Also protects everything that walks the tree recursively.
pub const MAX_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq)]
pub struct Name {
    /// The namespace, or an empty text.
    pub ns: Rc<str>,
    pub local: String,
    pub prefix: String,
}

impl Name {
    pub fn is(&self, ns: &str, local: &str) -> bool {
        self.local == local && &*self.ns == ns
    }

    pub fn qualified(&self) -> String {
        if self.prefix.is_empty() { self.local.clone() } else { format!("{}:{}", self.prefix, self.local) }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Element(Element),
    Text(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Element {
    pub name: Name,
    pub attributes: Vec<(Name, String)>,
    /// The prefixes and namespaces this element declares.
    pub declarations: Vec<(String, Rc<str>)>,
    pub children: Vec<Node>,
    pub line: usize,
}

impl Element {
    /// An element without a prefix.
    pub fn new(ns: &str, local: &str) -> Self {
        let name = Name { ns: ns.into(), local: local.into(), prefix: String::new() };
        Self { name, attributes: Vec::new(), declarations: Vec::new(), children: Vec::new(), line: 0 }
    }

    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|node| match node {
            Node::Element(element) => Some(element),
            Node::Text(_) => None,
        })
    }

    pub fn all<'a>(&'a self, ns: &'a str, local: &'a str) -> impl Iterator<Item = &'a Element> {
        self.elements().filter(move |e| e.name.is(ns, local))
    }

    pub fn first(&self, ns: &str, local: &str) -> Option<&Element> {
        self.elements().find(|e| e.name.is(ns, local))
    }

    /// The child in the namespace of certificates.
    pub fn dcc(&self, local: &str) -> Option<&Element> {
        self.first(DCC, local)
    }

    /// The child in the namespace of the digital SI.
    pub fn si(&self, local: &str) -> Option<&Element> {
        self.first(SI, local)
    }

    pub fn attribute(&self, local: &str) -> Option<&str> {
        self.attributes.iter().find(|(name, _)| name.is("", local)).map(|(_, value)| value.as_str())
    }

    /// The text of the element and everything in it.
    pub fn text(&self) -> String {
        self.children.iter().map(|node| match node {
            Node::Text(text) => text.clone(),
            Node::Element(element) => element.text(),
        }).collect()
    }
}

/// White space as XML defines it.
pub fn is_blank(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
}

/// Without leading and trailing white space, the rest as single spaces.
pub fn collapse(text: &str) -> String {
    tokens(text).collect::<Vec<_>>().join(" ")
}

pub fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split([' ', '\t', '\n', '\r']).filter(|token| !token.is_empty())
}

fn is_name_start(c: char) -> bool {
    matches!(c, 'A'..='Z' | '_' | 'a'..='z' | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{2FF}'
        | '\u{370}'..='\u{37D}' | '\u{37F}'..='\u{1FFF}' | '\u{200C}'..='\u{200D}' | '\u{2070}'..='\u{218F}'
        | '\u{2C00}'..='\u{2FEF}' | '\u{3001}'..='\u{D7FF}' | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}'
        | '\u{10000}'..='\u{EFFFF}')
}

/// A name without a colon.
pub fn is_nc_name(text: &str) -> bool {
    let follows = |c| is_name_start(c) || matches!(c, '-' | '.' | '0'..='9' | '\u{B7}' | '\u{300}'..='\u{36F}' | '\u{203F}'..='\u{2040}');
    text.starts_with(is_name_start) && text.chars().all(follows)
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

struct Parser<'a> {
    text: &'a str,
    position: usize,
    /// The namespaces of all prefixes in scope.
    scope: HashMap<String, Rc<str>>,
    elements: usize,
    open: Vec<Open<'a>>,
    /// The line of the last element and where that one starts.
    line: (usize, usize),
}

struct Open<'a> {
    element: Element,
    tag: &'a str,
    /// What its declarations replaced.
    outer: Vec<(String, Option<Rc<str>>)>,
}

/// Parses a document. White space is kept, comments and processing
/// instructions are not.
pub fn parse(text: &str) -> Result<Element> {
    if let Some(c) = text.chars().find(|c| !is_xml_char(*c)) {
        bail!("Invalid XML character U+{:04X}", c as u32);
    }
    parse_translated(text)
}

/// The XML form of a binary certificate can have characters which no real
/// document has.
pub fn parse_translated(text: &str) -> Result<Element> {
    if text.len() > MAX_LENGTH {
        bail!("The XML document is too large");
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).replace("\r\n", "\n").replace('\r', "\n");
    let scope = HashMap::from([("xml".to_string(), Rc::from(XML))]);
    Parser { text: &text, position: 0, scope, elements: 0, open: Vec::new(), line: (1, 0) }.document()
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.position..]
    }

    fn line(&self) -> usize {
        self.text[..self.position].matches('\n').count() + 1
    }

    fn skip_space(&mut self) -> bool {
        let start = self.position;
        self.position += self.rest().len() - self.rest().trim_start_matches([' ', '\t', '\n']).len();
        self.position > start
    }

    fn take(&mut self, literal: &str) -> bool {
        let found = self.rest().starts_with(literal);
        self.position += if found { literal.len() } else { 0 };
        found
    }

    fn expect(&mut self, literal: &str) -> Result<()> {
        if !self.take(literal) {
            bail!("Expected '{literal}' at line {}", self.line());
        }
        Ok(())
    }

    fn until(&mut self, end: &str) -> Result<&'a str> {
        let Some((body, _)) = self.rest().split_once(end) else { bail!("Missing '{end}' after line {}", self.line()) };
        self.position += body.len() + end.len();
        Ok(body)
    }

    fn name(&mut self) -> &'a str {
        let rest = self.rest();
        let end = rest.find([' ', '\t', '\n', '=', '/', '>', '?', '<', '"', '\'']).unwrap_or(rest.len());
        self.position += end;
        &rest[..end]
    }

    fn document(mut self) -> Result<Element> {
        let mut root = None;
        if self.text.starts_with("<?xml") && self.text[5..].starts_with([' ', '\t', '\n', '?']) {
            self.declaration()?;
        }
        while !self.rest().is_empty() {
            if !self.rest().starts_with('<') {
                self.characters()?;
            } else if self.take("<!--") {
                let body = self.until("-->")?;
                if body.contains("--") || body.ends_with('-') {
                    bail!("'--' inside of a comment before line {}", self.line());
                }
            } else if self.take("<![CDATA[") {
                let body = self.until("]]>")?;
                self.append_text(body.into())?;
            } else if self.rest().starts_with("<!") {
                bail!("Document types and entities are not allowed (line {})", self.line());
            } else if self.take("<?") {
                self.instruction()?;
            } else if self.take("</") {
                let name = self.name();
                self.skip_space();
                self.expect(">")?;
                let Some(open) = self.open.pop().filter(|open| open.tag == name) else {
                    bail!("Unexpected closing tag '{name}' at line {}", self.line());
                };
                self.close(open, &mut root);
            } else {
                if root.is_some() {
                    bail!("More than one root element at line {}", self.line());
                }
                self.element(&mut root)?;
            }
        }
        if let Some(Open { element, .. }) = self.open.last() {
            bail!("The element '{}' at line {} is not closed", element.name.qualified(), element.line);
        }
        match root {
            Some(root) => Ok(root),
            None => bail!("The XML document has no root element"),
        }
    }

    fn declaration(&mut self) -> Result<()> {
        self.take("<?xml");
        if !self.skip_space() {
            bail!("Malformed XML declaration");
        }
        let mut seen = HashSet::new();
        let mut version = false;
        while !self.take("?>") {
            let name = self.name();
            self.skip_space();
            self.expect("=")?;
            self.skip_space();
            let value = self.quoted()?;
            self.skip_space();
            let valid = match name {
                "version" => { version = true; matches!(&*value, "1.0" | "1.1") }
                "encoding" => true,
                "standalone" => matches!(&*value, "yes" | "no"),
                _ => false,
            };
            if !valid || !seen.insert(name) {
                bail!("Invalid '{name}' in the XML declaration");
            }
        }
        if !version {
            bail!("The XML declaration states no version");
        }
        Ok(())
    }

    fn instruction(&mut self) -> Result<()> {
        let target = self.name();
        let next = self.rest();
        if !is_nc_name(target) || target.eq_ignore_ascii_case("xml") || !next.starts_with([' ', '\t', '\n']) && !next.starts_with("?>") {
            bail!("Invalid processing instruction at line {}", self.line());
        }
        self.until("?>").map(|_| ())
    }

    fn characters(&mut self) -> Result<()> {
        let rest = self.rest();
        let raw = &rest[..rest.find('<').unwrap_or(rest.len())];
        if raw.contains("]]>") {
            bail!("']]>' inside of text at line {}", self.line());
        }
        let text = self.decode(raw, false)?;
        self.position += raw.len();
        if self.open.is_empty() && is_blank(raw) {
            return Ok(());
        }
        self.append_text(text)
    }

    fn append_text(&mut self, text: String) -> Result<()> {
        match self.open.last_mut() {
            Some(open) => open.element.children.push(Node::Text(text)),
            None => bail!("Text outside of the root element at line {}", self.line()),
        }
        Ok(())
    }

    fn decode(&self, raw: &str, attribute: bool) -> Result<String> {
        let mut out = String::with_capacity(raw.len());
        let mut parts = raw.split('&');
        let plain = |text: &str| if attribute { text.replace(['\t', '\n'], " ") } else { text.to_string() };
        out.push_str(&plain(parts.next().unwrap_or_default()));
        for part in parts {
            let Some((reference, text)) = part.split_once(';') else { bail!("Unterminated reference at line {}", self.line()) };
            let number = |digits: &str, radix| {
                digits.chars().all(|c| c.is_digit(radix)).then(|| u32::from_str_radix(digits, radix).ok()).flatten()
                    .and_then(char::from_u32).filter(|c| is_xml_char(*c))
            };
            let c = match (reference, reference.strip_prefix("#x"), reference.strip_prefix('#')) {
                ("lt", ..) => Some('<'),
                ("gt", ..) => Some('>'),
                ("amp", ..) => Some('&'),
                ("apos", ..) => Some('\''),
                ("quot", ..) => Some('"'),
                (_, Some(digits), _) => number(digits, 16),
                (_, _, Some(digits)) => number(digits, 10),
                _ => None,
            };
            let Some(c) = c else { bail!("Invalid reference '&{reference};' at line {}", self.line()) };
            out.push(c);
            out.push_str(&plain(text));
        }
        Ok(out)
    }

    fn quoted(&mut self) -> Result<String> {
        let quote = if self.take("\"") { "\"" } else { self.expect("'")?; "'" };
        let raw = self.until(quote)?;
        if raw.contains('<') {
            bail!("'<' inside of an attribute before line {}", self.line());
        }
        self.decode(raw, true)
    }

    fn element(&mut self, root: &mut Option<Element>) -> Result<()> {
        self.line.0 += self.text[self.line.1..self.position].matches('\n').count();
        self.line.1 = self.position;
        let line = self.line.0;
        self.elements += 1;
        if self.elements > MAX_ELEMENTS || self.open.len() >= MAX_DEPTH {
            bail!("The XML document has too many elements");
        }
        self.take("<");
        let tag = self.name();
        let mut attributes: Vec<(&str, String)> = Vec::new();
        let empty = loop {
            let space = self.skip_space();
            if self.take("/>") {
                break true;
            }
            if self.take(">") {
                break false;
            }
            let name = self.name();
            let is_repeated = attributes.iter().any(|(other, _)| *other == name);
            if name.is_empty() || !space && !attributes.is_empty() || attributes.len() >= MAX_ATTRIBUTES || is_repeated {
                bail!("Invalid attribute '{name}' at line {}", self.line());
            }
            self.skip_space();
            self.expect("=")?;
            self.skip_space();
            let value = self.quoted()?;
            attributes.push((name, value));
        };

        let mut declarations: Vec<(String, Rc<str>)> = Vec::new();
        for (name, uri) in &attributes {
            let Some(prefix) = name.strip_prefix("xmlns:").or_else(|| (*name == "xmlns").then_some("")) else { continue };
            let is_default = *name == "xmlns";
            let reserved = uri == XML || uri == XMLNS;
            if !is_default && (!is_nc_name(prefix) || prefix == "xmlns" || uri.is_empty())
                || if prefix == "xml" { uri != XML } else { reserved } {
                bail!("Invalid namespace declaration '{name}' at line {line}");
            }
            declarations.push((prefix.into(), uri.as_str().into()));
        }
        let outer = declarations.iter()
            .map(|(prefix, uri)| (prefix.clone(), self.scope.insert(prefix.clone(), uri.clone()))).collect();

        let mut element = Element { name: self.resolve(tag, true)?, attributes: Vec::new(), declarations, children: Vec::new(), line };
        let mut seen = HashSet::new();
        for (name, value) in attributes {
            if name != "xmlns" && !name.starts_with("xmlns:") {
                let name = self.resolve(name, false)?;
                if !seen.insert((name.ns.clone(), name.local.clone())) {
                    bail!("Duplicate attribute '{}' at line {line}", name.qualified());
                }
                element.attributes.push((name, value));
            }
        }
        let open = Open { element, tag, outer };
        if empty { self.close(open, root) } else { self.open.push(open) }
        Ok(())
    }

    fn resolve(&self, raw: &str, element: bool) -> Result<Name> {
        let (prefix, local) = raw.split_once(':').unwrap_or(("", raw));
        if !is_nc_name(local) || raw.contains(':') && !is_nc_name(prefix) || prefix == "xmlns" {
            bail!("Invalid XML name '{raw}' at line {}", self.line());
        }
        let ns = match self.scope.get(prefix) {
            _ if prefix.is_empty() && !element => "".into(),
            Some(uri) => uri.clone(),
            None if prefix.is_empty() => "".into(),
            None => bail!("The XML prefix '{prefix}' is not declared (line {})", self.line()),
        };
        Ok(Name { ns, local: local.into(), prefix: prefix.into() })
    }

    fn close(&mut self, Open { element, outer, .. }: Open<'a>, root: &mut Option<Element>) {
        for (prefix, uri) in outer.into_iter().rev() {
            match uri {
                Some(uri) => self.scope.insert(prefix, uri),
                None => self.scope.remove(&prefix),
            };
        }
        match self.open.last_mut() {
            Some(parent) => parent.element.children.push(Node::Element(element)),
            None => *root = Some(element),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespaces_and_text() {
        let root = parse("\u{feff}<?xml version='1.0'?>\r\n<a xmlns='urn:x' xmlns:p='urn:p' p:n='1\t2' n='&#x41;&lt;'>
            <!-- c --><p:b xmlns:p='urn:q'/>
            <b xmlns=''><![CDATA[<&>]]></b><p:c/></a><?end?>").unwrap();
        assert_eq!(root.name.ns.as_ref(), "urn:x");
        assert_eq!(root.attributes.iter().map(|(n, v)| (&*n.ns, v.as_str())).collect::<Vec<_>>(), [("urn:p", "1 2"), ("", "A<")]);
        assert_eq!(root.elements().map(|e| (e.name.qualified(), e.name.ns.to_string(), e.line)).collect::<Vec<_>>(),
            [("p:b".into(), "urn:q".into(), 3), ("b".into(), String::new(), 4), ("p:c".into(), "urn:p".into(), 4)]);
        assert_eq!(root.first("", "b").unwrap().text(), "<&>");
    }

    #[test]
    fn hostile_documents() {
        for text in [
            "", "x", "<a>", "<a></b>", "<a/><b/>", "<!DOCTYPE a><a/>", "<a>&x;</a>", "<a>&#0;</a>", "<a>&#xD800;</a>", "<a>&amp</a>",
            "<p:a/>", "<a p:b=''/>", "<a b='' b=''/>", "<a xmlns:p='u' xmlns:q='u' p:b='' q:b=''/>", "<a b='<'/>", "<a>]]></a>",
            "<a xmlns:p=''/>", "<a xmlns:xml='u'/>", "<xmlns:a xmlns:xmlns='u'/>", "<a\u{0}/>", "<a b/>", "<a b=c/>", "</a>",
            "<", "<a", "<a b='",
            "<?xml?><a/>", "<?xml version='2.0'?><a/>", "<a><!-- -- --></a>", "<\u{e9}:\u{e9}/>",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
        assert!(parse(&"<a>".repeat(1_000_000)).is_err());
        assert!(parse(&format!("{}{}", "<a>".repeat(128), "</a>".repeat(128))).is_ok());
    }
}
