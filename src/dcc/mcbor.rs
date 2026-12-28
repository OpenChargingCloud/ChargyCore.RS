/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Certificates in the binary form mCBOR-DCC. They are translated into their
//! XML form, so that everything else only has to know that one.

use std::collections::HashMap;
use std::sync::LazyLock;

use metrological_cbor::{decode_with_options, CborValue, DecodeLimits};

use super::document::{self, is_blank, is_nc_name, Element, Name, Node, DCC, SI};
use super::mcbor_si;
use super::signature::{canonical, DS, MAX_SIGNATURES};
use crate::bytes::to_base64;
use crate::error::{bail, Result};

pub const SELF_DESCRIBED: u64 = 55799;
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// The parts of a certificate, one type per line, in the order of the schema.
/// `a` is a text, `a:T` has the type `T` and `a=b` is called `b` in XML. In
/// `a[]=b:T` every item becomes an element, `a/b:T` puts them into an element
/// of their own, and that one has attributes in `a//b:T`. `@a` is an attribute,
/// `.a` the text of the element itself and `+T` stands for all parts of `T`.
const TYPES: &str = "
    Certificate = reportTitle:Text administrativeData:AdministrativeData measurementResults:MeasurementResultList comment:Comment \
        document:ByteData
    AdministrativeData = dccSoftware/software:Software refTypeDefinitions/refTypeDefinition:RefTypeDefinition coreData:CoreData \
        items:ItemList calibrationLaboratory:CalibrationLaboratory respPersons/respPerson:RespPerson customer:Contact \
        statements/statement:Statement
    Base = name:Text description:RichContent
    Refs = @id @refId @refType
    Text = contents[]=content:LocalizedString @id @refId
    LocalizedString = .value @lang +Refs
    RichContent = name:Text items:Union +Refs
    ByteData = +Base fileName mimeType data=dataBase64:bytes +Refs
    CustomXml = element:Xml +Refs
    Software = name:Text release type description:RichContent +Refs
    RefTypeDefinition = +Base namespace link release value procedure @refType
    CoreData = countryCodeISO3166_1 usedLangCodeISO639_1[] mandatoryLangCodeISO639_1[] uniqueIdentifier \
        identifications/identification:Identification receiptDate:date beginPerformanceDate:date endPerformanceDate:date \
        performanceLocation:Place issueDate:date reportAmendedSubstituted:Amendment previousReport:Hash
    Place = .value +Refs
    Amendment = typeOfChange replacedUniqueIdentifier +Refs
    ItemList = name:Text equipmentClasses[]=equipmentClass:EquipmentClass description:RichContent owner:Contact manufacturer:Contact \
        identifications/identification:Identification items[]=item:Item @id @refId
    Item = name:Text equipmentClasses[]=equipmentClass:EquipmentClass description:RichContent owner:Contact \
        installedSoftwares/software:Software manufacturer:Contact model identifications/identification:Identification \
        itemQuantities/itemQuantity:InstrumentQuantity subItems:ItemList +Refs
    EquipmentClass = reference classID link +Refs
    Identification = issuer value name:Text +Refs
    CalibrationLaboratory = calibrationLaboratoryCode contact:Contact cryptElectronicSeal:bool cryptElectronicSignature:bool \
        cryptElectronicTimeStamp:bool
    RespPerson = person:Contact description:RichContent role mainSigner:bool cryptElectronicSeal:bool cryptElectronicSignature:bool \
        cryptElectronicTimeStamp:bool +Refs
    Contact = name:Text eMail phone fax link location:Location descriptionData:ByteData +Refs
    Location = fields:Union
    PositionCoordinates = positionCoordinateSystem reference declaration:RichContent positionCoordinate1:Real \
        positionCoordinate2:Real positionCoordinate3:Real link +Refs
    Hash = referral:Text referralID procedure value description:RichContent inValidityRange:bool traceable:bool linkedReport:Hash +Refs
    Statement = +Base countryCodesISO3166[]=countryCodeISO3166_1 convention traceable:bool norms[]=norm references[]=reference \
        links[]=link declaration:RichContent valid:bool validXMLList:bools date:date period respAuthority:Contact conformity \
        conformityXMLList:texts data:Data nonSIDefinition nonSIUnit location:Location +Refs
    Context = measurands//measurand:Measurand usedMethods/usedMethod:UsedMethod usedSoftware/software:Software \
        measuringEquipments:MeasuringEquipmentList influenceConditions/influenceCondition:InfluenceCondition
    MeasurementResultList = +Context measurementMetaData/metaData:Statement measurementResults[]=measurementResult:MeasurementResult
    MeasurementResult = +Base +Context results/result:Result measurementMetaData/metaData:Statement +Refs
    Measurand = +Base informationSources//informationSource:InformationSource \
        measurandSpecifications//measurandSpecification:MeasurandSpecification +Refs
    MeasurandSpecification = +Base informationSources//informationSource:InformationSource +Refs
    InformationSource = reference referenceID link +Refs
    UsedMethod = +Base norms[]=norm references[]=reference links[]=link usedMethodQuantities/usedMethodQuantity:PrimitiveQuantity +Refs
    MeasuringEquipmentList = name:Text equipmentClasses[]=equipmentClass:EquipmentClass description:RichContent owner:Contact \
        identifications/identification:Identification items[]=measuringEquipment:MeasuringEquipment
    MeasuringEquipment = name:Text equipmentClasses[]=equipmentClass:EquipmentClass description:RichContent certificate:Hash \
        manufacturer:Contact model identifications/identification:Identification \
        measuringEquipmentQuantities/measuringEquipmentQuantity:InstrumentQuantity installedSoftware/software:Software +Refs
    InfluenceCondition = +Base status certificate:Hash data:Data +Refs
    Result = +Base data:Data +Refs
    Data = items:Union uncertainties//uncertainty:Uncertainty +Refs
    List = +Base dateTime dateTimeXMLList:texts items:Union +Context measurementMetaData/metaData:Statement \
        uncertainties//uncertainty:Uncertainty +Refs @listDimension
    RefList = +Base refs:References @id @refType @index
    Quantity = +Base value:Value relativeUncertainty:OutdatedUncertainty uncertainties//uncertainty:Uncertainty +Context \
        measurementMetaData/metaData:Statement +Refs @index
    PrimitiveQuantity = +Base value:Value +Refs @index
    InstrumentQuantity = +Base value:Value metaDataList/metaData:Statement +Refs @index
    Uncertainty = +Base content:Choice +Refs
    FormulaUncertainty = formula:Formula si:coverageFactor:decimal si:coverageProbability:probability +Refs
    RelativeUncertainty.single = values=relativeUncertaintyValue:decimals si:units=unitRelativeUncertainty:texts \
        si:coverageFactors=coverageFactor:first si:coverageProbabilities=coverageProbability:first si:distributions=distribution:first \
        +Refs
    RelativeUncertainty.xmlList = values=relativeUncertaintyValueXMLList:decimals si:units=unitRelativeUncertaintyXMLList:texts \
        si:coverageFactors=coverageFactorXMLList:decimals si:coverageProbabilities=coverageProbabilityXMLList:probabilities \
        si:distributions=distributionXMLList:texts +Refs
    Formula = expression:Choice parameters//parameter:PrimitiveQuantity variables/variable:Variable codomain:Domain +Refs
    Variable = +Base inputQuantityRefList:RefList domain:Domain +Refs
";

/// The type of what is chosen by its name.
const CHOICES: [(&str, &str); 15] = [
    ("content", "LocalizedString"), ("file", "ByteData"), ("formula", "Formula"), ("text", "RichContent"), ("byteData", "ByteData"),
    ("xml", "CustomXml"), ("quantity", "Quantity"), ("list", "List"), ("refList", "RefList"), ("further", "RichContent"),
    ("positionCoordinates", "PositionCoordinates"), ("latex", "text"), ("mathml", "CustomXml"),
    ("relativeUncertainty", "RelativeUncertainty"), ("formulaUncertainty", "FormulaUncertainty"),
];

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Form {
    One,
    Repeated,
    Wrapped,
    Attributed,
    Attribute,
    Own,
}

#[derive(Debug, Clone, Copy)]
pub struct Field {
    pub ns: &'static str,
    pub key: &'static str,
    pub name: &'static str,
    pub form: Form,
    pub kind: &'static str,
}

impl Field {
    fn parse(text: &'static str, ns: &'static str) -> Self {
        let (ns, text) = text.strip_prefix("si:").map_or((ns, text), |text| (SI, text));
        let (path, kind) = text.split_once(':').unwrap_or((text, "text"));
        let field = |key, name, form| Self { ns, key, name, form, kind };
        if let Some(name) = path.strip_prefix('@') {
            field(name, name, Form::Attribute)
        } else if let Some(name) = path.strip_prefix('.') {
            field(name, name, Form::Own)
        } else if let Some((key, name)) = path.split_once("//") {
            field(key, name, Form::Attributed)
        } else if let Some((key, name)) = path.split_once('/') {
            field(key, name, Form::Wrapped)
        } else {
            let (key, name) = path.split_once('=').unwrap_or((path, path.trim_end_matches("[]")));
            match key.strip_suffix("[]") {
                Some(key) => field(key, name, Form::Repeated),
                None => field(key, name, Form::One),
            }
        }
    }
}

pub type Types = HashMap<&'static str, Vec<Field>>;

/// Reads a table of types.
pub fn types(table: &'static str, ns: &'static str) -> Types {
    let mut types = Types::new();
    let lines: HashMap<_, _> = table.lines().filter_map(|line| line.trim().split_once(" = ")).collect();
    fn expand(fields: &'static str, ns: &'static str, lines: &HashMap<&str, &'static str>, out: &mut Vec<Field>) {
        for field in fields.split(' ') {
            match field.strip_prefix('+') {
                Some(name) => lines.get(name).into_iter().for_each(|fields| expand(fields, ns, lines, out)),
                None => out.push(Field::parse(field, ns)),
            }
        }
    }
    for (name, fields) in &lines {
        expand(fields, ns, &lines, types.entry(name).or_default());
    }
    types
}

static CERTIFICATE_TYPES: LazyLock<Types> = LazyLock::new(|| types(TYPES, DCC));

/// The members of a map which only has texts as keys.
pub struct Map<'a>(HashMap<&'a str, &'a CborValue>);

impl<'a> Map<'a> {
    pub fn read(value: &'a CborValue) -> Result<Self> {
        let CborValue::Map(entries) = value else { bail!("Expected a map") };
        entries.iter().map(|(key, value)| match key {
            CborValue::Text(key) => Ok((key.as_str(), value)),
            _ => bail!("A key is no text"),
        }).collect::<Result<_>>().map(Self)
    }

    pub fn get(&self, key: &str) -> Option<&'a CborValue> {
        self.0.get(key).copied()
    }

    pub fn required(&self, key: &str) -> Result<&'a CborValue> {
        self.get(key).ok_or_else(|| crate::error::Error::new(format!("Missing '{key}'")))
    }

    pub fn text(&self, key: &str) -> Result<&'a str> {
        text(self.required(key)?)
    }
}

pub fn text(value: &CborValue) -> Result<&str> {
    match value {
        CborValue::Text(text) => Ok(text),
        _ => bail!("Expected a text"),
    }
}

pub fn items(value: &CborValue) -> Result<&[CborValue]> {
    match value {
        CborValue::Array(items) if !items.is_empty() => Ok(items),
        _ => bail!("Expected an array which is not empty"),
    }
}

pub fn element(ns: &str, name: &str) -> Element {
    let mut element = Element::new(ns, name);
    element.name.prefix = if ns == SI { "si" } else { "dcc" }.into();
    element
}

impl Element {
    pub fn with(mut self, child: Element) -> Self {
        self.children.push(Node::Element(child));
        self
    }

    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.children.push(Node::Text(text.into()));
        self
    }
}

/// The text of a single value, or of all values of a column.
fn scalar(value: &CborValue, kind: &str) -> Result<Option<String>> {
    let column = |kind: &str| -> Result<Option<String>> {
        let texts: Vec<_> = items(value)?.iter().map(|item| Ok(scalar(item, kind)?.unwrap_or_default())).collect::<Result<_>>()?;
        if kind == "text" && texts.iter().any(|text| is_blank(text) || text.trim().contains([' ', '\t', '\n', '\r'])) {
            bail!("A text within a list contains white space");
        }
        Ok(Some(texts.join(" ")))
    };
    Ok(Some(match (kind, value) {
        ("text", _) => text(value)?.to_string(),
        ("date", _) => match text(value)? {
            date if date.trim() == date => date.to_string(),
            date => bail!("'{date}' is no valid date"),
        },
        ("bool", CborValue::Bool(value)) => value.to_string(),
        ("bytes", CborValue::Bytes(data)) => to_base64(data),
        ("int", CborValue::Int(number)) => match number.to_string() {
            number if number.trim_start_matches('-').len() < 16 => number,
            _ => bail!("The integer is too large"),
        },
        ("decimal", _) => mcbor_si::decimal(value, false)?,
        ("probability", CborValue::Float(number)) if number.is_nan() => "NaN".into(),
        ("degrees", CborValue::Float(number)) if number.is_nan() => "NaN".into(),
        ("degrees", CborValue::Float(number)) if *number == f64::INFINITY => "INF".into(),
        ("probability" | "degrees", _) => mcbor_si::decimal(value, true)?,
        // Certificates with a single value have it in a list, too.
        ("first", _) => match items(value)?.first() {
            Some(CborValue::Text(text)) => text.clone(),
            Some(CborValue::Float(number)) if number.is_nan() => "NaN".into(),
            Some(value) => mcbor_si::decimal(value, false)?,
            None => return Ok(None),
        },
        ("texts", _) => return column("text"),
        ("tokens", _) if items(value)?.iter().any(|item| text(item).is_ok_and(|text| text.contains(char::is_whitespace))) => {
            bail!("A reference contains white space")
        }
        ("tokens", _) => return column("text"),
        ("bools", _) => return column("bool"),
        ("ints", _) => return column("int"),
        ("decimals", _) => return column("decimal"),
        ("probabilities", _) => return column("probability"),
        ("bool" | "bytes" | "int", _) => bail!("Expected a value of the type '{kind}'"),
        _ => return Ok(None),
    }))
}

/// Adds everything the map contains to the element.
fn fill(element: &mut Element, map: &Map<'_>, kind: &str) -> Result<()> {
    let Some(fields) = CERTIFICATE_TYPES.get(kind) else { bail!("Unknown type '{kind}'") };
    for field in fields {
        match map.get(field.key) {
            Some(value) => add(element, field, value)?,
            // An element would only be empty.
            None if field.form == Form::Own => bail!("Missing '{}'", field.key),
            None => {}
        }
    }
    Ok(())
}

pub fn add(element: &mut Element, field: &Field, value: &CborValue) -> Result<()> {
    let added = match field.form {
        Form::One => convert(field.ns, field.name, value, field.kind)?,
        Form::Repeated => list(field, value)?,
        Form::Wrapped => {
            let mut wrapper = self::element(field.ns, field.key);
            wrapper.children = list(field, value)?;
            vec![Node::Element(wrapper)]
        }
        Form::Attributed => vec![Node::Element(attributed(field, field.key, value)?)],
        Form::Own => vec![Node::Text(text(value)?.to_string())],
        Form::Attribute => {
            let kind = match field.key {
                "refId" | "refType" => "tokens",
                "index" | "listDimension" => "int",
                _ => "text",
            };
            let value = scalar(value, kind)?.unwrap_or_default();
            element.attributes.push((plain(field.name), value));
            return Ok(());
        }
    };
    element.children.extend(added);
    Ok(())
}

/// The name of an attribute.
fn plain(name: &str) -> Name {
    Name { ns: "".into(), local: name.into(), prefix: String::new() }
}

fn list(field: &Field, value: &CborValue) -> Result<Vec<Node>> {
    let nodes = items(value)?.iter().map(|item| convert(field.ns, field.name, item, field.kind));
    Ok(nodes.collect::<Result<Vec<_>>>()?.concat())
}

/// A list which is an array, or a map with the array and its attributes.
fn attributed(field: &Field, name: &str, value: &CborValue) -> Result<Element> {
    let mut wrapper = element(field.ns, name);
    if let CborValue::Array(_) = value {
        wrapper.children = list(field, value)?;
    } else {
        let map = Map::read(value)?;
        wrapper.children = list(field, map.required("items")?)?;
        fill(&mut wrapper, &map, "Refs")?;
    }
    Ok(wrapper)
}

/// The elements a value turns into.
fn convert(ns: &str, name: &str, value: &CborValue, kind: &str) -> Result<Vec<Node>> {
    if let Some(text) = scalar(value, kind)? {
        return Ok(vec![Node::Element(element(ns, name).with_text(text))]);
    }
    let one = |element: Element| Ok(vec![Node::Element(element)]);
    match kind {
        "Union" => {
            let mut chosen = Vec::new();
            for item in match value { CborValue::Array(items) if items.is_empty() && name == "items" => &[], _ => items(value)? } {
                chosen.extend(choice(&Map::read(item)?)?);
            }
            // Contents, files and formulas have a fixed order, everything else can be mixed.
            if chosen.iter().all(|node| matches!(node, Node::Element(e) if ["content", "file", "formula"].contains(&&*e.name.local))) {
                chosen.sort_by_key(|node| if let Node::Element(element) = node { element.name.local.clone() } else { String::new() });
            }
            Ok(chosen)
        }
        "Choice" => choice(&Map::read(value)?),
        "Value" => one(quantity_value(value)?),
        "Real" => {
            let mut real = mcbor_si::quantity(value)?;
            if real.name.local != "real" {
                bail!("Expected a single quantity");
            }
            real.name = element(ns, name).name;
            one(real)
        }
        "Domain" => {
            let map = Map::read(value)?;
            let field = Field { ns: DCC, key: "quantities", name: "primitiveQuantity", form: Form::Attributed, kind: "PrimitiveQuantity" };
            match map.text("kind")? {
                "unit" => one(element(SI, "unit").with_text(map.text("unit")?)),
                kind if kind == name => one(attributed(&field, name, map.required("quantities")?)?),
                kind => bail!("Unknown kind '{kind}'"),
            }
        }
        "OutdatedUncertainty" => {
            let map = Map::read(value)?;
            let (key, expected, called) = match map.text("kind")? {
                "single" => ("real", "real", "relativeUncertaintySingle"),
                "xmlList" => ("list", "realListXMLList", "relativeUncertaintyXmlList"),
                kind => bail!("Unknown kind '{kind}'"),
            };
            let mut quantity = mcbor_si::quantity(map.required(key)?)?;
            if quantity.name.local != expected {
                bail!("Unexpected uncertainty '{}'", quantity.name.local);
            }
            quantity.name = element(DCC, called).name;
            one(element(ns, name).with(quantity))
        }
        "References" => items(value)?.iter().map(|item| {
            let mut reference = element(DCC, "ref");
            if *item != CborValue::Null {
                reference.attributes.push((plain("refId"), text(item)?.to_string()));
            }
            Ok(Node::Element(reference))
        }).collect(),
        "Xml" => one(xml(value)?),
        "Comment" => {
            let CborValue::Array(items) = value else { bail!("Expected an array") };
            let mut comment = element(ns, name);
            comment.children = items.iter().map(|item| xml(item).map(Node::Element)).collect::<Result<_>>()?;
            one(comment)
        }
        _ => {
            let map = Map::read(value)?;
            let mut element = element(ns, name);
            if kind == "RelativeUncertainty" {
                let mode = map.text("mode")?;
                let length = |key| map.required(key).and_then(items).map(<[_]>::len);
                if mode == "single" && (length("values")? != 1 || length("units")? != 1) {
                    bail!("A single uncertainty has one value and one unit");
                }
                fill(&mut element, &map, &format!("{kind}.{mode}"))?;
            } else {
                fill(&mut element, &map, kind)?;
            }
            one(element)
        }
    }
}

/// One of several possibilities, which says which one it is.
fn choice(map: &Map<'_>) -> Result<Vec<Node>> {
    let name = map.get("itemKind").or_else(|| map.get("kind")).map_or_else(|| bail!("Missing 'kind'"), text)?;
    match CHOICES.iter().find(|(key, _)| *key == name) {
        Some((_, kind)) => convert(DCC, name, map.required(name)?, kind),
        None if is_nc_name(name) => convert(DCC, name, map.required("value")?, "text"),
        None => bail!("Unknown kind '{name}'"),
    }
}

fn quantity_value(value: &CborValue) -> Result<Element> {
    let map = match value {
        CborValue::Tag(..) => return mcbor_si::quantity(value),
        _ => Map::read(value)?,
    };
    match map.get("kind").map(text).transpose()? {
        Some("noQuantity") => {
            let mut content = element(DCC, "noQuantity");
            fill(&mut content, &Map::read(map.required("content")?)?, "RichContent")?;
            Ok(content)
        }
        Some("charsXMLList") => {
            let CborValue::Array(values) = map.required("values")? else { bail!("Expected an array") };
            let values = values.iter().map(text).collect::<Result<Vec<_>>>()?;
            if values.iter().any(|value| value.is_empty() || value.contains(char::is_whitespace)) {
                bail!("The values of 'charsXMLList' contain white space");
            }
            Ok(element(DCC, "charsXMLList").with_text(values.join(" ")))
        }
        _ => mcbor_si::quantity(value),
    }
}

/// An element of another XML language. Its comments are left out.
fn xml(value: &CborValue) -> Result<Element> {
    let map = Map::read(value)?;
    let optional = |map: &Map<'_>, key| map.get(key).map_or(Ok(String::new()), |value| text(value).map(ToString::to_string));
    let name = |map: &Map<'_>| -> Result<Name> {
        let name = Name { ns: optional(map, "ns")?.into(), local: map.text("name")?.into(), prefix: optional(map, "prefix")? };
        // The names are written into a document, which they must not be able to leave.
        if !is_nc_name(&name.local) || !name.prefix.is_empty() && !is_nc_name(&name.prefix) {
            bail!("Invalid XML name");
        }
        Ok(name)
    };
    let mut element = Element { name: name(&map)?, ..Element::new("", "") };
    for attribute in map.get("attrs").map_or(Ok(&[][..]), items)? {
        let attribute = Map::read(attribute)?;
        element.attributes.push((name(&attribute)?, attribute.text("value")?.into()));
    }
    for child in map.get("children").map_or(Ok(&[][..]), items)? {
        if let CborValue::Text(text) = child {
            element.children.push(Node::Text(text.clone()));
            continue;
        }
        let members = Map::read(child)?;
        match (members.0.len(), members.get("cdata"), members.get("comment")) {
            (1, Some(data), _) => element.children.push(Node::Text(text(data)?.into())),
            (1, _, Some(comment)) => { text(comment)?; }
            _ => element.children.push(Node::Element(xml(child)?)),
        }
    }
    Ok(element)
}

/// The XML form of a certificate and how many signatures it has.
#[derive(Debug)]
pub struct Translated {
    pub xml: String,
    pub signatures: usize,
}

/// Translates a certificate, which starts with the tag for CBOR itself.
pub fn translate(data: &[u8]) -> Result<Translated> {
    let CborValue::Tag(SELF_DESCRIBED, root) = decode(data)? else { bail!("The certificate does not start with the tag of CBOR") };
    translate_root(&root)
}

/// Only the one deterministic encoding is accepted.
pub fn decode(data: &[u8]) -> Result<CborValue> {
    const LIMITS: DecodeLimits = DecodeLimits { max_input_bytes: Some(32 * 1024 * 1024), ..DecodeLimits::DEFAULT };
    decode_with_options(data, &LIMITS, true).or_else(|error| bail!("{error}"))
}

pub fn translate_root(root: &CborValue) -> Result<Translated> {
    let map = Map::read(root)?;
    let version = map.required("formatVersion")?;
    if map.text("format")? != "mCBOR-DCC" || !matches!(version, CborValue::Int(version) if version.to_string() == "1") {
        bail!("Unsupported format or version");
    }
    let mut root = element(DCC, "digitalCalibrationCertificate");
    if let Some(location) = map.get("schemaLocation") {
        let name = Name { ns: XSI.into(), local: "schemaLocation".into(), prefix: "xsi".into() };
        root.attributes.push((name, text(location)?.into()));
    }
    root.attributes.push((plain("schemaVersion"), map.text("schemaVersion")?.into()));
    fill(&mut root, &map, "Certificate")?;

    let signatures = map.get("xmlSignatures").map_or(Ok(&[][..]), items)?.iter().map(text).collect::<Result<Vec<_>>>()?;
    if signatures.len() > MAX_SIGNATURES {
        bail!("Too many signatures");
    }
    for signature in &signatures {
        let around = document::parse(&format!("<x xmlns:ds=\"{DS}\" xmlns:dcc=\"{DCC}\">{signature}</x>"))?;
        let is_alone = matches!(&around.children[..], [Node::Element(only)] if only.name.is(DS, "Signature"));
        if !is_alone {
            bail!("Expected a single XML signature");
        }
    }
    let Ok(xml) = canonical(&root, false) else { bail!("A namespace of the XML form is relative") };
    let name = "dcc:digitalCalibrationCertificate";
    let xml = xml.replacen(name, &format!("{name} xmlns:si=\"{SI}\" xmlns:ds=\"{DS}\""), 1);
    let content = xml.strip_suffix(&format!("</{name}>")).unwrap_or(&xml);
    Ok(Translated { xml: format!("{content}{}</{name}>", signatures.concat()), signatures: signatures.len() })
}
