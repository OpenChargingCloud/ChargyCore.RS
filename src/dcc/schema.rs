/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The structure of a calibration certificate, as the schemas of the PTB
//! (DCC 3.4.0, D-SI 2.3.0) and of XML signatures define it.
//!
//! This reads just as much of XML Schema as these three schemas use.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::document::{self, collapse, Element};
use crate::error::{bail, Error, Result};

const XS: &str = "http://www.w3.org/2001/XMLSchema";

const SOURCES: [&str; 3] = [
    include_str!("schemas/xmldsig-core-schema.xsd"),
    include_str!("schemas/SI_Format.xsd"),
    include_str!("schemas/dcc.xsd"),
];

/// `{namespace}name`
fn key(ns: &str, local: &str) -> String {
    format!("{{{ns}}}{local}")
}

#[derive(Debug, Default)]
pub struct Facets {
    /// One of them has to match.
    patterns: Vec<Regex>,
    values: Vec<String>,
    min_length: Option<usize>,
    min: Option<f64>,
    max: Option<f64>,
}

#[derive(Debug)]
pub enum Simple {
    BuiltIn(String),
    Named(String),
    Restriction(Box<Simple>, Facets),
    List(Box<Simple>),
    Union(Vec<Simple>),
}

#[derive(Debug)]
pub struct Attribute {
    pub key: String,
    pub required: bool,
    pub prohibited: bool,
    pub kind: Simple,
}

#[derive(Debug, Default)]
pub struct Attributes {
    own: Vec<Attribute>,
    groups: Vec<String>,
}

#[derive(Debug)]
pub enum Content {
    Empty,
    /// A value of this type.
    Value(Simple),
    /// Every element at most once, in any order.
    All(Vec<Particle>),
    Children { particle: Particle, mixed: bool },
}

#[derive(Debug)]
pub struct Complex {
    pub attributes: Attributes,
    pub content: Content,
}

#[derive(Debug)]
pub enum Type {
    Any,
    Named(String),
    Simple(Simple),
    Complex(Complex),
}

#[derive(Debug)]
pub struct Declaration {
    pub key: String,
    pub kind: Type,
    is_abstract: bool,
    /// The element it may replace.
    head: Option<String>,
}

#[derive(Debug)]
pub struct Particle {
    pub min: usize,
    pub max: usize,
    pub kind: ParticleKind,
}

#[derive(Debug)]
pub enum ParticleKind {
    Element(Box<Declaration>),
    /// A global element or one that may replace it.
    Reference(String),
    /// Elements of other namespaces.
    Any { ns: String, target: String, strict: bool, skip: bool },
    Group(String),
    Sequence(Vec<Particle>),
    Choice(Vec<Particle>),
}

/// All compiled schemas.
#[derive(Debug, Default)]
pub struct Schema {
    elements: HashMap<String, Declaration>,
    simple: HashMap<String, Simple>,
    complex: HashMap<String, Complex>,
    groups: HashMap<String, Particle>,
    attributes: HashMap<String, Attributes>,
    /// What may stand for an element, including itself.
    substitutes: HashMap<String, Vec<String>>,
}

/// One schema document while it is compiled.
struct Source<'a> {
    root: &'a Element,
    target: &'a str,
}

fn xs<'a>(parent: &'a Element, local: &'a str) -> Option<&'a Element> {
    parent.first(XS, local)
}

fn required<'a>(element: &'a Element, attribute: &str) -> Result<&'a str> {
    let missing = || Error::new(format!("The schema lacks '{attribute}' at line {}", element.line));
    element.attribute(attribute).ok_or_else(missing)
}

impl Source<'_> {
    fn resolve(&self, name: &str) -> Result<String> {
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        match self.root.declarations.iter().find(|(declared, _)| declared == prefix) {
            Some((_, ns)) => Ok(key(ns, local)),
            None => bail!("The schema does not declare '{name}'"),
        }
    }

    fn is_qualified(&self, element: &Element, default: &str) -> bool {
        element.attribute("form").or(self.root.attribute(default)) == Some("qualified")
    }

    fn named_simple(&self, name: &str) -> Result<Simple> {
        let name = self.resolve(name)?;
        Ok(match name.strip_prefix(&key(XS, "")) {
            Some(local) => Simple::BuiltIn(local.into()),
            None => Simple::Named(name),
        })
    }

    /// The type in this attribute, or the one inside of the element.
    fn simple_in(&self, element: &Element, attribute: &str) -> Result<Simple> {
        match (element.attribute(attribute), xs(element, "simpleType")) {
            (Some(name), _) => self.named_simple(name),
            (None, Some(inline)) => self.simple(inline),
            (None, None) => Ok(Simple::BuiltIn("string".into())),
        }
    }

    fn simple(&self, element: &Element) -> Result<Simple> {
        if let Some(restriction) = xs(element, "restriction") {
            return Ok(Simple::Restriction(Box::new(self.simple_in(restriction, "base")?), facets(restriction)?));
        }
        if let Some(list) = xs(element, "list") {
            return Ok(Simple::List(Box::new(self.simple_in(list, "itemType")?)));
        }
        let Some(union) = xs(element, "union") else { bail!("Unknown simple type at line {} of the schema", element.line) };
        let named = document::tokens(union.attribute("memberTypes").unwrap_or_default()).map(|name| self.named_simple(name));
        named.chain(union.all(XS, "simpleType").map(|inline| self.simple(inline))).collect::<Result<_>>().map(Simple::Union)
    }

    fn attributes(&self, element: &Element) -> Result<Attributes> {
        let mut attributes = Attributes::default();
        for child in element.elements() {
            match child.name.local.as_str() {
                "attribute" => attributes.own.push(Attribute {
                    key: key(if self.is_qualified(child, "attributeFormDefault") { self.target } else { "" }, required(child, "name")?),
                    required: child.attribute("use") == Some("required"),
                    prohibited: child.attribute("use") == Some("prohibited"),
                    kind: self.simple_in(child, "type")?,
                }),
                "attributeGroup" => attributes.groups.push(self.resolve(required(child, "ref")?)?),
                _ => {}
            }
        }
        Ok(attributes)
    }

    fn complex(&self, element: &Element) -> Result<Complex> {
        if let Some(extension) = xs(element, "simpleContent").and_then(|content| xs(content, "extension")) {
            let content = Content::Value(self.named_simple(required(extension, "base")?)?);
            return Ok(Complex { attributes: self.attributes(extension)?, content });
        }
        let mixed = element.attribute("mixed") == Some("true");
        let content = if let Some(all) = xs(element, "all") {
            Content::All(all.all(XS, "element").map(|member| self.particle(member)).collect::<Result<_>>()?)
        } else if let Some(body) = element.elements().find(|e| matches!(e.name.local.as_str(), "sequence" | "choice" | "group")) {
            Content::Children { particle: self.particle(body)?, mixed }
        } else if mixed {
            bail!("Unsupported type at line {} of the schema", element.line)
        } else {
            Content::Empty
        };
        Ok(Complex { attributes: self.attributes(element)?, content })
    }

    fn declaration(&self, element: &Element, is_global: bool) -> Result<Declaration> {
        let is_qualified = is_global || self.is_qualified(element, "elementFormDefault");
        let kind = if let Some(name) = element.attribute("type") {
            let name = self.resolve(name)?;
            match name.strip_prefix(&key(XS, "")) {
                Some("anyType") => Type::Any,
                Some(local) => Type::Simple(Simple::BuiltIn(local.into())),
                None => Type::Named(name),
            }
        } else if let Some(inline) = xs(element, "complexType") {
            Type::Complex(self.complex(inline)?)
        } else if let Some(inline) = xs(element, "simpleType") {
            Type::Simple(self.simple(inline)?)
        } else {
            Type::Any
        };
        Ok(Declaration {
            key: key(if is_qualified { self.target } else { "" }, required(element, "name")?),
            kind,
            is_abstract: element.attribute("abstract") == Some("true"),
            head: element.attribute("substitutionGroup").map(|name| self.resolve(name)).transpose()?,
        })
    }

    fn particle(&self, element: &Element) -> Result<Particle> {
        let occurs = |name| match element.attribute(name) {
            None => Ok(1),
            Some("unbounded") => Ok(usize::MAX),
            Some(text) => text.parse::<usize>().map_err(|e| Error::new(format!("'{name}' of the schema: {e}"))),
        };
        let nested = || element.elements().filter(|e| e.name.local != "annotation").map(|e| self.particle(e)).collect::<Result<_>>();
        let kind = match element.name.local.as_str() {
            "element" => match element.attribute("ref") {
                Some(name) => ParticleKind::Reference(self.resolve(name)?),
                None => ParticleKind::Element(Box::new(self.declaration(element, false)?)),
            },
            "group" => ParticleKind::Group(self.resolve(required(element, "ref")?)?),
            "sequence" => ParticleKind::Sequence(nested()?),
            "choice" => ParticleKind::Choice(nested()?),
            "any" => ParticleKind::Any {
                ns: element.attribute("namespace").unwrap_or("##any").into(),
                target: self.target.into(),
                strict: !matches!(element.attribute("processContents"), Some("lax" | "skip")),
                skip: element.attribute("processContents") == Some("skip"),
            },
            other => bail!("Unsupported '{other}' at line {} of the schema", element.line),
        };
        Ok(Particle { min: occurs("minOccurs")?, max: occurs("maxOccurs")?, kind })
    }
}

fn facets(restriction: &Element) -> Result<Facets> {
    let mut facets = Facets::default();
    for facet in restriction.elements() {
        let Some(value) = facet.attribute("value") else { continue };
        let number = || value.parse::<f64>().map_err(|e| Error::new(e.to_string()));
        match facet.name.local.as_str() {
            "pattern" => {
                // Digits of other scripts are none here.
                let pattern = format!("^(?:{})$", value.replace(r"\d", "[0-9]"));
                facets.patterns.push(Regex::new(&pattern).map_err(|e| Error::new(e.to_string()))?);
            }
            "enumeration" => facets.values.push(value.into()),
            "minLength" => facets.min_length = value.parse().ok(),
            "minInclusive" => facets.min = Some(number()?),
            "maxInclusive" => facets.max = Some(number()?),
            _ => {}
        }
    }
    Ok(facets)
}

impl Schema {
    pub fn compile() -> Result<Self> {
        let mut schema = Self::default();
        for text in SOURCES {
            let root = &document::parse(text)?;
            let target = root.attribute("targetNamespace").unwrap_or_default();
            let source = Source { root, target };
            for element in root.elements() {
                let name = || required(element, "name").map(|name| key(target, name));
                match element.name.local.as_str() {
                    "simpleType" => drop(schema.simple.insert(name()?, source.simple(element)?)),
                    "complexType" => drop(schema.complex.insert(name()?, source.complex(element)?)),
                    "element" => drop(schema.elements.insert(name()?, source.declaration(element, true)?)),
                    "attributeGroup" => drop(schema.attributes.insert(name()?, source.attributes(element)?)),
                    "group" => {
                        let Some(body) = element.elements().find(|e| e.name.local != "annotation") else {
                            bail!("Empty group in the schema");
                        };
                        schema.groups.insert(name()?, source.particle(body)?);
                    }
                    _ => {}
                }
            }
        }
        for name in schema.elements.keys() {
            let members = schema.elements.values()
                .filter(|e| !e.is_abstract && (e.key == *name || e.head.as_ref() == Some(name)))
                .map(|e| e.key.clone()).collect();
            schema.substitutes.insert(name.clone(), members);
        }
        Ok(schema)
    }

    pub fn element(&self, key: &str) -> Option<&Declaration> {
        self.elements.get(key)
    }

    pub fn complex_type(&self, key: &str) -> Option<&Complex> {
        self.complex.get(key)
    }

    pub fn group(&self, key: &str) -> Option<&Particle> {
        self.groups.get(key)
    }

    /// The declaration of a child with this name.
    pub fn substitute(&self, head: &str, name: &str) -> Option<&Declaration> {
        self.substitutes.get(head)?.iter().any(|member| member == name).then(|| self.elements.get(name)).flatten()
    }

    /// The attribute with this name and the ones that are required.
    pub fn attributes<'a>(&'a self, attributes: &'a Attributes) -> Vec<&'a Attribute> {
        let mut all: Vec<_> = attributes.own.iter().collect();
        for group in attributes.groups.iter().filter_map(|name| self.attributes.get(name)) {
            for inherited in self.attributes(group) {
                if !all.iter().any(|attribute| attribute.key == inherited.key) {
                    all.push(inherited);
                }
            }
        }
        all
    }

    fn is_list(&self, simple: &Simple) -> bool {
        match simple {
            Simple::BuiltIn(name) => name == "IDREFS",
            Simple::Named(name) => self.simple.get(name).is_some_and(|simple| self.is_list(simple)),
            Simple::Restriction(base, _) => self.is_list(base),
            Simple::List(_) => true,
            Simple::Union(_) => false,
        }
    }

    fn preserves_space(&self, simple: &Simple) -> bool {
        match simple {
            Simple::BuiltIn(name) => name == "string",
            Simple::Named(name) => self.simple.get(name).is_some_and(|simple| self.preserves_space(simple)),
            Simple::Restriction(base, _) => self.preserves_space(base),
            _ => false,
        }
    }

    pub fn simple_type(&self, key: &str) -> Option<&Simple> {
        self.simple.get(key)
    }

    /// Checks a value and collects its identifiers.
    pub fn check(&self, simple: &Simple, text: &str, ids: &mut Ids) -> Result<()> {
        let collapsed;
        let value = if self.preserves_space(simple) { text } else { collapsed = collapse(text); &collapsed };
        match simple {
            Simple::Named(name) => match self.simple.get(name) {
                Some(simple) => self.check(simple, value, ids),
                None => bail!("The schema has no type '{name}'"),
            },
            Simple::BuiltIn(name) => {
                if !is_valid(name, value) {
                    bail!("'{value}' is no valid xs:{name}");
                }
                match name.as_str() {
                    "ID" if ids.defined.contains(value) => bail!("Duplicate ID '{value}'"),
                    "ID" => drop(ids.defined.insert(value.into())),
                    "IDREF" | "IDREFS" => ids.used.extend(value.split(' ').map(str::to_string)),
                    _ => {}
                }
                Ok(())
            }
            Simple::Restriction(base, facets) => {
                self.check(base, value, ids)?;
                let length = if self.is_list(base) { document::tokens(value).count() } else { value.encode_utf16().count() };
                let number = || value.replace("INF", "inf").parse::<f64>().unwrap_or(f64::NAN);
                if !facets.patterns.is_empty() && !facets.patterns.iter().any(|pattern| pattern.is_match(value))
                    || !facets.values.is_empty() && !facets.values.iter().any(|allowed| allowed == value)
                    || facets.min_length.is_some_and(|min| length < min)
                    || !facets.min.is_none_or(|min| number() >= min)
                    || !facets.max.is_none_or(|max| number() <= max) {
                    bail!("'{value}' is not allowed");
                }
                Ok(())
            }
            Simple::List(item) => document::tokens(value).try_for_each(|token| self.check(item, token, ids)),
            Simple::Union(members) => {
                // None of them is an identifier.
                if !members.iter().any(|member| self.check(member, value, &mut Ids::default()).is_ok()) {
                    bail!("'{value}' is not allowed");
                }
                Ok(())
            }
        }
    }
}

/// The identifiers of a document and the references to them.
#[derive(Debug, Default)]
pub struct Ids {
    pub defined: HashSet<String>,
    pub used: Vec<String>,
}

fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// `INF` and `NaN` are numbers here.
static DOUBLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[-+]?(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?|INF)|NaN)$").expect("a valid pattern")
});

static DURATION: LazyLock<Regex> = LazyLock::new(|| {
    let time = r"T(?:[0-9]+H)?(?:[0-9]+M)?(?:[0-9]+(?:\.[0-9]+)?S)?";
    Regex::new(&format!("^-?P(?:[0-9]+Y)?(?:[0-9]+M)?(?:[0-9]+D)?(?:{time})?$")).expect("a valid pattern")
});

static CALENDAR: LazyLock<Regex> = LazyLock::new(|| {
    let time = r"T(?:(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?|24:00:00(?:\.0+)?)";
    let zone = "Z|[+-](?:(?:0[0-9]|1[0-3]):[0-5][0-9]|14:00)";
    Regex::new(&format!("^-?([0-9]{{4,}})-([0-9]{{2}})-([0-9]{{2}})({time})?(?:{zone})?$")).expect("a valid pattern")
});

/// `2026-07-01`, with a time after it when `with_time` is set, and with an
/// optional time zone.
pub fn is_date(text: &str, with_time: bool) -> bool {
    let Some(parts) = CALENDAR.captures(text) else { return false };
    let year = &parts[1];
    let number = |text: &str| text.parse::<u32>().unwrap_or(0);
    let cycle = number(&year[year.len() - 4..]);
    let days = match number(&parts[2]) {
        2 if cycle % 4 == 0 && (cycle % 100 != 0 || cycle % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    };
    let is_year = year != "0000" && (year.len() == 4 || !year.starts_with('0'));
    is_year && parts.get(4).is_some() == with_time && (1..=days).contains(&number(&parts[3]))
}

/// Base64 with its padding. White space may be anywhere.
pub fn is_base64(text: &str) -> bool {
    let text: String = document::tokens(text).collect();
    let body = text.trim_end_matches('=');
    text.len().is_multiple_of(4) && text.len() - body.len() <= 2 && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn is_valid(name: &str, value: &str) -> bool {
    match name {
        "boolean" => matches!(value, "true" | "false" | "1" | "0"),
        "double" => DOUBLE.is_match(value),
        "integer" => is_digits(value.strip_prefix(['+', '-']).unwrap_or(value)),
        "nonNegativeInteger" => is_digits(value.strip_prefix('+').unwrap_or(value))
            || value.strip_prefix('-').is_some_and(|zeros| is_digits(zeros) && zeros.bytes().all(|b| b == b'0')),
        "positiveInteger" => {
            let digits = value.strip_prefix('+').unwrap_or(value);
            is_digits(digits) && digits.bytes().any(|b| b != b'0')
        }
        "date" => is_date(value, false),
        "dateTime" => is_date(value, true),
        "duration" => DURATION.is_match(value) && !value.ends_with(['P', 'T']),
        "base64Binary" => is_base64(value),
        "ID" | "IDREF" => document::is_nc_name(value),
        "IDREFS" => value.split(' ').all(document::is_nc_name),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_simple(schema: &Schema, simple: &Simple) {
        match simple {
            Simple::Named(name) => assert!(schema.simple.contains_key(name), "{name}"),
            Simple::Restriction(base, _) | Simple::List(base) => check_simple(schema, base),
            Simple::Union(members) => members.iter().for_each(|member| check_simple(schema, member)),
            Simple::BuiltIn(_) => {}
        }
    }

    fn check_complex(schema: &Schema, complex: &Complex) {
        schema.attributes(&complex.attributes).iter().for_each(|attribute| check_simple(schema, &attribute.kind));
        assert!(complex.attributes.groups.iter().all(|group| schema.attributes.contains_key(group)));
        match &complex.content {
            Content::Empty => {}
            Content::Value(simple) => check_simple(schema, simple),
            Content::All(members) => members.iter().for_each(|member| check_particle(schema, member)),
            Content::Children { particle, .. } => check_particle(schema, particle),
        }
    }

    fn check_element(schema: &Schema, element: &Declaration) {
        assert!(element.head.as_ref().is_none_or(|head| schema.elements[head].head.is_none()));
        match &element.kind {
            Type::Any => {}
            Type::Named(name) => assert!(schema.simple.contains_key(name) || schema.complex.contains_key(name), "{name}"),
            Type::Simple(simple) => check_simple(schema, simple),
            Type::Complex(complex) => check_complex(schema, complex),
        }
    }

    fn check_particle(schema: &Schema, particle: &Particle) {
        match &particle.kind {
            ParticleKind::Element(element) => check_element(schema, element),
            ParticleKind::Reference(name) => assert!(!schema.substitutes[name].is_empty(), "{name}"),
            ParticleKind::Any { .. } => {}
            ParticleKind::Group(name) => assert!(schema.groups.contains_key(name), "{name}"),
            ParticleKind::Sequence(parts) | ParticleKind::Choice(parts) => parts.iter().for_each(|part| check_particle(schema, part)),
        }
    }

    #[test]
    fn the_schemas_define_what_they_refer_to() {
        let schema = Schema::compile().unwrap();
        schema.elements.values().for_each(|element| check_element(&schema, element));
        schema.simple.values().for_each(|simple| check_simple(&schema, simple));
        schema.complex.values().for_each(|complex| check_complex(&schema, complex));
        schema.groups.values().for_each(|group| check_particle(&schema, group));
    }

    #[test]
    fn values_of_the_built_in_types() {
        for (name, valid, invalid) in [
            ("double", vec!["1", "-1.5e3", ".5", "5.", "INF", "-INF", "NaN"], vec!["", ".", "e1", "1e", "+NaN", "1,5", "inf"]),
            ("nonNegativeInteger", vec!["0", "-0", "+7"], vec!["-1", "", "1.0"]),
            ("positiveInteger", vec!["1", "+010"], vec!["0", "-1"]),
            ("date", vec!["2024-02-29", "2000-02-29Z", "2026-07-01+14:00", "12026-01-01"],
                vec!["2023-02-29", "2026-00-01", "2026-04-31", "0000-01-01", "02026-01-01", "2026-07-01T00:00:00", "2026-07-01+14:01"]),
            ("dateTime", vec!["2026-07-01T24:00:00.0", "2026-07-01T23:59:59.123Z"],
                vec!["2026-07-01", "2026-07-01T24:00:01", "2026-07-01T23:60:00", "2026-07-01T23:59"]),
            ("duration", vec!["P1Y", "-P1M2DT3H", "PT1.5S"], vec!["P", "PT", "P1YT", "P1.5Y", "1Y", "P1D2M"]),
            ("base64Binary", vec!["", "QUJD", "QUI=", "QUJD QQ=="], vec!["QUJ", "QUJD=", "Q===", "QU=D"]),
            ("ID", vec!["a-1"], vec!["1a", "", "a:b"]),
            ("IDREFS", vec!["a b"], vec![""]),
        ] {
            assert!(valid.iter().all(|value| is_valid(name, value)), "{name}");
            invalid.iter().for_each(|value| assert!(!is_valid(name, value), "{name} {value}"));
        }
    }
}
