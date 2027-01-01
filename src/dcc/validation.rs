/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Checks a certificate against the [schemas](super::schema).

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use super::document::{is_blank, tokens, Element, Node, DCC, XML};
use super::schema::{Complex, Content, Declaration, Ids, Particle, ParticleKind, Schema, Simple, Type};
use crate::error::{bail, Error, Result};

const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

static SCHEMA: LazyLock<Result<Schema>> = LazyLock::new(Schema::compile);

fn key(element: &Element) -> String {
    format!("{{{}}}{}", element.name.ns, element.name.local)
}

/// Checks the structure of a certificate and every value in it. With
/// `allow_final` a certificate may state the final version of the schema,
/// which has the same content as the release candidate.
pub fn validate(root: &Element, allow_final: bool) -> Result<()> {
    if !root.name.is(DCC, "digitalCalibrationCertificate") {
        bail!("The root element is '{}' and no calibration certificate", root.name.qualified());
    }
    let mut validator = Validator { schema: SCHEMA.as_ref().map_err(Error::clone)?, ids: Ids::default(), allow_final };
    let Some(declaration) = validator.schema.element(&key(root)) else { bail!("The schema has no certificates") };
    validator.element(root, declaration)?;
    match validator.ids.used.iter().find(|id| !validator.ids.defined.contains(*id)) {
        Some(id) => bail!("The document has no element with the ID '{id}'"),
        None => Ok(()),
    }
}

struct Validator {
    schema: &'static Schema,
    ids: Ids,
    allow_final: bool,
}

/// What a child was recognized as.
#[derive(Clone, Copy)]
enum Binding {
    Declared(&'static Declaration),
    Foreign { strict: bool, skip: bool },
}

impl Validator {
    fn element(&mut self, element: &Element, declaration: &'static Declaration) -> Result<()> {
        match &declaration.kind {
            Type::Any => Ok(()),
            Type::Simple(simple) => self.value(element, simple),
            Type::Complex(complex) => self.complex(element, complex),
            Type::Named(name) => match (self.schema.simple_type(name), self.schema.complex_type(name)) {
                (Some(simple), _) => self.value(element, simple),
                (_, Some(complex)) => self.complex(element, complex),
                _ => bail!("The schema has no type '{name}'"),
            },
        }
    }

    /// Whether the attribute belongs to XML itself or to its schemas.
    fn is_intrinsic(&self, (name, value): &(super::document::Name, String)) -> Result<bool> {
        if &*name.ns == XSI {
            let is_valid = match name.local.as_str() {
                "schemaLocation" => tokens(value).count().is_multiple_of(2),
                "nil" => !matches!(super::document::collapse(value).as_str(), "true" | "1"),
                "type" | "noNamespaceSchemaLocation" => true,
                _ => false,
            };
            if !is_valid {
                bail!("Invalid attribute '{}'", name.qualified());
            }
        }
        Ok(matches!(&*name.ns, XSI | XML))
    }

    fn value(&mut self, element: &Element, simple: &Simple) -> Result<()> {
        for attribute in &element.attributes {
            if !self.is_intrinsic(attribute)? {
                bail!("Line {}: unexpected attribute '{}'", element.line, attribute.0.qualified());
            }
        }
        self.content(element, simple)
    }

    fn content(&mut self, element: &Element, simple: &Simple) -> Result<()> {
        if element.elements().next().is_some() {
            bail!("Line {}: '{}' must not contain elements", element.line, element.name.qualified());
        }
        self.schema.check(simple, &element.text(), &mut self.ids)
            .map_err(|e| Error::new(format!("Line {}: invalid value of '{}': {e}", element.line, element.name.qualified())))
    }

    fn complex(&mut self, element: &Element, complex: &'static Complex) -> Result<()> {
        let name = element.name.qualified();
        let allowed = self.schema.attributes(&complex.attributes);
        let mut required = allowed.iter().filter(|attribute| attribute.required).count();
        for attribute in &element.attributes {
            if self.is_intrinsic(attribute)? {
                continue;
            }
            let (attribute, value) = attribute;
            let own = format!("{{{}}}{}", attribute.ns, attribute.local);
            let Some(declared) = allowed.iter().find(|allowed| allowed.key == own && !allowed.prohibited) else {
                bail!("Line {}: '{name}' has no attribute '{}'", element.line, attribute.qualified());
            };
            required -= usize::from(declared.required);
            let is_final = self.allow_final && attribute.local == "schemaVersion" && value == "3.4.0";
            if !(is_final && element.name.is(DCC, "digitalCalibrationCertificate")) {
                self.schema.check(&declared.kind, value, &mut self.ids)
                    .map_err(|e| {
                        let (line, attribute) = (element.line, attribute.qualified());
                        Error::new(format!("Line {line}: invalid attribute '{attribute}' of '{name}': {e}"))
                    })?;
            }
        }
        if required > 0 {
            bail!("Line {}: '{name}' lacks a required attribute", element.line);
        }

        let is_mixed = matches!(complex.content, Content::Value(_) | Content::Children { mixed: true, .. });
        if !is_mixed && element.children.iter().any(|node| matches!(node, Node::Text(text) if !is_blank(text))) {
            bail!("Line {}: unexpected text in '{name}'", element.line);
        }
        match &complex.content {
            Content::Value(simple) => self.content(element, simple),
            Content::Empty => match element.elements().next() {
                Some(child) => bail!("Line {}: '{name}' must be empty", child.line),
                None => Ok(()),
            },
            Content::All(members) => self.all(element, members),
            Content::Children { particle, .. } => self.children(element, particle),
        }
    }

    fn all(&mut self, element: &Element, members: &'static [Particle]) -> Result<()> {
        let mut missing: Vec<_> = members.iter().map(|member| (member, member.min > 0)).collect();
        let mut seen = vec![false; members.len()];
        for child in element.elements() {
            let own = key(child);
            let found = members.iter().enumerate().find_map(|(index, member)| Some((index, self.declaration(member, &own)?)));
            let Some((index, declaration)) = found.filter(|(index, _)| !std::mem::replace(&mut seen[*index], true)) else {
                bail!("Line {}: unexpected element '{}'", child.line, child.name.qualified());
            };
            missing[index].1 = false;
            self.element(child, declaration)?;
        }
        if missing.iter().any(|(_, is_missing)| *is_missing) {
            bail!("Line {}: '{}' is not complete", element.line, element.name.qualified());
        }
        Ok(())
    }

    fn children(&mut self, element: &Element, particle: &'static Particle) -> Result<()> {
        let children: Vec<_> = element.elements().map(|child| (key(child), child)).collect();
        let mut bindings = HashMap::new();
        if !self.repeat(particle, BTreeSet::from([0]), &children, &mut bindings).contains(&children.len()) {
            let furthest = bindings.keys().max().map_or(0, |index| index + 1);
            match children.get(furthest) {
                Some((_, child)) => bail!("Line {}: '{}' is not allowed at this place", child.line, child.name.qualified()),
                None => bail!("Line {}: '{}' is not complete", element.line, element.name.qualified()),
            }
        }
        for (index, (_, child)) in children.iter().enumerate() {
            match bindings.get(&index) {
                Some(Binding::Declared(declaration)) => self.element(child, declaration)?,
                Some(Binding::Foreign { strict, skip: false }) => self.foreign(child, *strict)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// Elements of other schemas are only checked when they are known.
    fn foreign(&mut self, element: &Element, strict: bool) -> Result<()> {
        if let Some(declaration) = self.schema.element(&key(element)) {
            return self.element(element, declaration);
        }
        if strict {
            bail!("Line {}: unknown element '{}'", element.line, element.name.qualified());
        }
        for attribute in &element.attributes {
            self.is_intrinsic(attribute)?;
        }
        element.elements().try_for_each(|child| self.foreign(child, false))
    }

    fn declaration(&self, particle: &'static Particle, name: &str) -> Option<&'static Declaration> {
        match &particle.kind {
            ParticleKind::Element(declaration) => Some(&**declaration).filter(|d| d.key == name),
            ParticleKind::Reference(head) => self.schema.substitute(head, name),
            _ => None,
        }
    }

    /// Where a particle can end that starts at one of these children.
    fn once(&self, particle: &'static Particle, starts: &BTreeSet<usize>, children: &[(String, &Element)],
        bindings: &mut HashMap<usize, Binding>) -> BTreeSet<usize> {
        match &particle.kind {
            ParticleKind::Element(_) | ParticleKind::Reference(_) => starts.iter().filter_map(|start| {
                let declaration = self.declaration(particle, &children.get(*start)?.0)?;
                bindings.insert(*start, Binding::Declared(declaration));
                Some(start + 1)
            }).collect(),
            ParticleKind::Any { ns, target, strict, skip } => starts.iter().filter_map(|start| {
                let own = &*children.get(*start)?.1.name.ns;
                let matches = match ns.as_str() {
                    "##any" => true,
                    "##other" => !own.is_empty() && own != target,
                    list => tokens(list).any(|allowed| own == match allowed {
                        "##targetNamespace" => target,
                        "##local" => "",
                        other => other,
                    }),
                };
                matches.then(|| {
                    bindings.entry(*start).or_insert(Binding::Foreign { strict: *strict, skip: *skip });
                    start + 1
                })
            }).collect(),
            ParticleKind::Group(name) => match self.schema.group(name) {
                Some(group) => self.repeat(group, starts.clone(), children, bindings),
                None => BTreeSet::new(),
            },
            ParticleKind::Sequence(parts) => {
                parts.iter().fold(starts.clone(), |starts, part| self.repeat(part, starts, children, bindings))
            }
            ParticleKind::Choice(parts) => {
                parts.iter().flat_map(|part| self.repeat(part, starts.clone(), children, bindings)).collect()
            }
        }
    }

    fn repeat(&self, particle: &'static Particle, starts: BTreeSet<usize>, children: &[(String, &Element)],
        bindings: &mut HashMap<usize, Binding>) -> BTreeSet<usize> {
        let mut last = starts;
        for _ in 0..particle.min {
            last = self.once(particle, &last, children, bindings);
        }
        let mut all = last.clone();
        for _ in particle.min..particle.max {
            last = self.once(particle, &last, children, bindings).into_iter().filter(|end| all.insert(*end)).collect();
            if last.is_empty() {
                break;
            }
        }
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dcc::document::parse;

    #[test]
    fn the_smallest_certificate_and_its_mistakes() {
        let xml = include_str!("../../tests/fixtures/dcc/hpc-connector-degradation/hpc-station-cable-dcc.xml");
        let is_valid = |text: &str| validate(&parse(text).unwrap(), true).is_ok();
        assert_eq!(validate(&parse(xml).unwrap(), false), Ok(()));
        for (from, to) in [
            ("schemaVersion=\"3.4.0-rc.4\"", "schemaVersion=\"3.3.0\""),
            ("schemaVersion=\"3.4.0-rc.4\"", ""),
            ("<dcc:uniqueIdentifier>", "<dcc:uniqueIdentifier>x</dcc:uniqueIdentifier><dcc:uniqueIdentifier>"),
            ("<dcc:countryCodeISO3166_1>DE<", "<dcc:countryCodeISO3166_1>de<"),
            ("<dcc:measurementResults>", "<dcc:measurementResults>text"),
            ("<dcc:measurementResults>", "<dcc:measurementResults x=\"1\">"),
            ("<si:value>", "<si:value>x"),
        ] {
            assert!(xml.contains(from), "{from}");
            assert!(!is_valid(&xml.replacen(from, to, 1)), "{to}");
        }
        let is_final = xml.replace("schemaVersion=\"3.4.0-rc.4\"", "schemaVersion=\"3.4.0\"");
        assert!(is_valid(&is_final));
        assert!(validate(&parse(&is_final).unwrap(), false).is_err());
    }
}
