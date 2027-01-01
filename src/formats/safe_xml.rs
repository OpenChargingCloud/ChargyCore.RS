/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The container of the S.A.F.E. transparency software: `<values>` with the
//! signed data of one session in one of several formats. Our extension tells
//! the charging station as well.

use super::{alfen, edl40, ocmf};
use crate::bytes::{from_base32, from_base64, from_hex_lossy};
use crate::error::{bail, Error, Result};
use crate::i18n::I18n;
use crate::import::trim;
use crate::json::{json, number, ObjectBuilder, Value};
use crate::model::{Issue, Level, Parsed, SessionVerificationResult};
use crate::xml::{child, description, elements, text_content, trimmed_text, Document, Node};

pub(crate) fn parse(i18n: &I18n, document: &Document<'_>) -> Parsed {
    let failed = |message: &str| Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, message));
    let root = document.root_element();
    if root.tag_name().name() != "values" {
        return failed("UnknownOrInvalidChargingSessionFormat");
    }
    let content = match Content::read(root) {
        Ok(content) => content,
        Err(e) => return failed(e.message()),
    };
    let container = container(i18n, root);
    let data_sets: Vec<&str> = content.data_sets.iter().map(String::as_str).collect();
    match content.format.as_str() {
        _ if data_sets.is_empty() => failed("UnknownOrInvalidChargingSessionFormat"),
        "alfen" => alfen::parse(i18n, &data_sets, &container),
        "ocmf" => {
            let key = ocmf::ExternalKey { value: Some(&content.public_key), encoding: Some(&content.key_encoding) };
            ocmf::parse_all(i18n, &data_sets, &[key], &container)
        }
        "edl_40_p" | "isa_edl_40_p" | "sml_edl40_p" => edl40::parse(i18n, &content.data_sets, Some(&content.public_key), &container),
        _ => failed("UnknownOrInvalidChargingSessionFormat"),
    }
}

#[derive(Default)]
struct Content {
    data_sets: Vec<String>,
    format: String,
    encoding: String,
    key_encoding: String,
    public_key: String,
}

/// The first value that is not empty is the common one of the container.
fn agree(common: &mut String, value: String, what: &str) -> Result<()> {
    if common.is_empty() {
        *common = value;
    } else if *common != value {
        bail!("Invalid mixture of different {what} within the given XML container!");
    }
    Ok(())
}

impl Content {
    fn read(root: Node<'_, '_>) -> Result<Self> {
        let attribute = |node: Option<Node<'_, '_>>, name| trim(node.and_then(|n| n.attribute(name)).unwrap_or_default()).to_lowercase();
        let mut content = Self::default();
        for value in elements(root, "value") {
            let key = elements(value, "publicKey").next();
            let Some(data) = elements(value, "signedData").next() else {
                bail!("Each value within the given XML container must contain signed data!");
            };
            agree(&mut content.format, attribute(Some(data), "format"), "signed data formats")?;
            agree(&mut content.encoding, attribute(Some(data), "encoding"), "signed data encodings")?;
            let text = text_content(data);
            let text = trim(&text);
            if text.is_empty() {
                bail!("The signed data value within the given XML container must not be empty!");
            }
            agree(&mut content.key_encoding, attribute(key, "encoding"), "public key encodings")?;
            let key = key.map(text_content).unwrap_or_default();
            agree(&mut content.public_key, key.split_whitespace().collect(), "public keys")?;
            content.data_sets.push(match content.encoding.as_str() {
                "" | "plain" => text.to_string(),
                "base32" => decoded(&from_base32(text).map_err(|e| Error::new(format!("Exception occured: {e}")))?),
                "base64" => decoded(&from_base64(text)),
                // Some people write spaces, dashes or colons between the digits.
                "hex" => decoded(&from_hex_lossy(&text.chars().filter(char::is_ascii_hexdigit).collect::<String>())),
                _ => bail!("Unkown signed data encoding within the given SAFE XML!"),
            });
        }
        Ok(content)
    }
}

fn decoded(bytes: &[u8]) -> String {
    trim(&String::from_utf8_lossy(bytes)).to_string()
}

/// The station and warnings about its description.
fn container(i18n: &I18n, root: Node<'_, '_>) -> Value {
    let mut warnings = Vec::new();
    let station = station(root, &mut |message| warnings.push(Issue::new(i18n.multilanguage(message), Level::Low).to_json()));
    ObjectBuilder::new()
        .opt("chargingStations", station.map(|station| json!([station])))
        .opt("warnings", (!warnings.is_empty()).then_some(warnings))
        .build()
}

fn identifier(node: Node<'_, '_>) -> Option<String> {
    node.attribute("id").map(trim).filter(|id| !id.is_empty()).map(str::to_string)
}

fn station(root: Node<'_, '_>, warn: &mut impl FnMut(&str)) -> Option<Value> {
    let mut stations = elements(root, "chargingStation");
    let station = stations.next()?;
    if stations.next().is_some() {
        warn("Only one chargingStation element is allowed within the given SAFE XML container!");
    }
    let Some(id) = identifier(station) else {
        warn("The chargingStation identifier within the given SAFE XML container is invalid!");
        return None;
    };
    let text = |parent: Option<Node<'_, '_>>, name: &str| trimmed_text(child(parent?, name));
    let firmware = child(station, "firmware");
    let (version, checksum) = (text(firmware, "version"), text(firmware, "checksum"));
    let location = child(station, "geoLocation");
    let degrees = |name| leading_number(&text(location, name)?);
    let location = degrees("latitude").zip(degrees("longitude")).map(|(lat, lng)| json!({ "lat": number(lat), "lng": number(lng) }));
    Some(ObjectBuilder::new()
        .set("@id", id)
        .opt("description", description(station))
        .opt("firmware", (version.is_some() || checksum.is_some())
            .then(|| ObjectBuilder::new().opt("version", version).opt("checksum", checksum).build()))
        .opt("geoLocation", location)
        .opt("EVSEs", evse(station, warn).map(|evse| json!([evse])))
        .build())
}

fn evse(station: Node<'_, '_>, warn: &mut impl FnMut(&str)) -> Option<Value> {
    let mut evses = elements(station, "EVSE");
    let Some(evse) = evses.next() else {
        warn("The EVSE element within the given SAFE XML chargingStation element is invalid!");
        return None;
    };
    if evses.next().is_some() {
        warn("Only one EVSE element is allowed within the given SAFE XML chargingStation element!");
    }
    let id = identifier(evse)?;
    let mut connectors = elements(evse, "connector");
    let connector = connectors.next().map(|connector| {
        if connectors.next().is_some() {
            warn("Only one connector element is allowed within the given SAFE XML EVSE element!");
        }
        ObjectBuilder::new().opt("@id", identifier(connector)).opt("type", trimmed_text(child(connector, "type"))).build()
    });
    if connector.is_none() {
        warn("The connector element within the given SAFE XML EVSE element is invalid!");
    }
    Some(ObjectBuilder::new()
        .set("@id", id)
        .opt("description", description(evse))
        .opt("connectors", connector.filter(|c| c.as_object().is_some_and(|c| !c.is_empty())).map(|connector| json!([connector])))
        .build())
}

/// The number a text begins with, for example `50.387945°`.
fn leading_number(text: &str) -> Option<f64> {
    let end = text.char_indices().find(|(_, c)| !matches!(c, '0'..='9' | '+' | '-' | '.' | 'e' | 'E')).map_or(text.len(), |(at, _)| at);
    (1..=end.min(64)).rev().find_map(|end| text[..end].parse::<f64>().ok()).filter(|value| value.is_finite())
}

#[cfg(test)]
mod tests {
    use super::super::testing::failure;
    use super::*;
    use crate::bytes::{to_base64, to_hex};
    use crate::json::JsonExt;

    fn container_of(xml: &str) -> Value {
        container(&I18n::new(["en"]), crate::xml::parse(xml).unwrap().root_element())
    }

    #[test]
    fn station_and_connector() {
        let station = |evse: &str| format!("<values><chargingStation id=' S1 ' xmlns='urn:x'>
            <description language='en'>Station A</description><firmware><version>3.0</version></firmware>
            <geoLocation><latitude>50.387945</latitude><longitude>10.4304 E</longitude></geoLocation>{evse}</chargingStation></values>");
        let evse = "<EVSE id='E1'><connector id='1'><type>Type-2</type></connector></EVSE>";
        assert_eq!(container_of(&station(evse)), json!({ "chargingStations": [{
            "@id": "S1", "description": { "en": "Station A" }, "firmware": { "version": "3.0" },
            "geoLocation": { "lat": 50.387945, "lng": 10.4304 },
            "EVSEs": [{ "@id": "E1", "connectors": [{ "@id": "1", "type": "Type-2" }] }],
        }] }));

        for (evse, warning) in [
            (evse.repeat(2), "Only one EVSE element is allowed within the given SAFE XML chargingStation element!"),
            (evse.replace("</EVSE>", "<connector/></EVSE>"),
             "Only one connector element is allowed within the given SAFE XML EVSE element!"),
            ("<EVSE id='E1'/>".into(), "The connector element within the given SAFE XML EVSE element is invalid!"),
            (String::new(), "The EVSE element within the given SAFE XML chargingStation element is invalid!"),
        ] {
            let container = container_of(&station(&evse));
            assert_eq!(container["warnings"], json!([{ "level": "low", "message": { "en": warning } }]));
            assert_eq!(container.items("chargingStations").len(), 1);
        }
        assert_eq!(container_of("<values><chargingStation/></values>").items("chargingStations").len(), 0);
        assert_eq!(container_of("<values/>"), json!({}));
    }

    #[test]
    fn encodings() {
        let read = |encoding: &str, text: &str| {
            let xml = format!("<values><value><signedData encoding='{encoding}'>\n {text} </signedData></value></values>");
            Content::read(crate::xml::parse(&xml).unwrap().root_element()).map(|content| content.data_sets.concat())
        };
        for (encoding, text) in [("", "foob ".to_string()), ("PLAIN", "foob".into()), ("base32", "MZXW6YQ=".into()),
                                 ("base64", to_base64(b"foob\n")), ("hex", to_hex(b"foob").replace("6f", "-6F:"))] {
            assert_eq!(read(encoding, &text).unwrap(), "foob", "{encoding}");
        }
        assert_eq!(read("rot13", "x").unwrap_err().message(), "Unkown signed data encoding within the given SAFE XML!");
        assert!(read("base32", "foob").is_err());
    }

    #[test]
    fn contradicting_values() {
        for (values, message) in [
            ("<value/>", "Each value within the given XML container must contain signed data!"),
            ("<value><signedData> </signedData></value>", "The signed data value within the given XML container must not be empty!"),
            ("<value><signedData format='OCMF'>a</signedData></value><value><signedData format='ALFEN'>a</signedData></value>",
             "Invalid mixture of different signed data formats within the given XML container!"),
            ("<value><signedData>a</signedData><publicKey>1 2</publicKey></value>
              <value><signedData>a</signedData><publicKey>1</publicKey></value>",
             "Invalid mixture of different public keys within the given XML container!"),
        ] {
            assert_eq!(failure(&format!("<values>{values}</values>")).1, message);
        }
    }

    #[test]
    fn the_connector_of_a_session() {
        use crate::formats::testing::{record, session, session_status};
        for (xml, connector, warning) in [
            (include_str!("../../tests/fixtures/SAFE/withChargyExtensions/SAFE-Testdata-02.xml"), "Type-2", None),
            (include_str!("../../tests/fixtures/SAFE/withChargyExtensions/SAFE-Testdata-02_multipleEVSEs_shouldFail.xml"), "Type-1",
             Some("Only one EVSE element is allowed within the given SAFE XML chargingStation element!")),
            (include_str!("../../tests/fixtures/SAFE/withChargyExtensions/SAFE-Testdata-02_multipleConnectors_shouldFail.xml"), "Type-2",
             Some("Only one connector element is allowed within the given SAFE XML EVSE element!")),
        ] {
            // More than is allowed warns, but the signature stays valid.
            let record = record(xml);
            assert_eq!(session_status(&record), "ValidSignature");
            let warnings = record.json.items("warnings").cloned().collect::<Vec<_>>();
            assert_eq!(warnings, warning.map(|text| json!({ "level": "low", "message": { "en": text } })).into_iter().collect::<Vec<_>>());
            let expected = json!({ "@id": "1", "type": connector });
            let station = &record.json["chargingStations"][0];
            assert_eq!((&station["@id"], &station["EVSEs"][0]["@id"]), (&json!("DE*GEF*STATION*CI*TESTS*1*A"), &json!("DE*GEF*EVSE*CI*TESTS*1*A*1")));
            assert_eq!(station["EVSEs"][0]["connectors"], json!([expected]));
            let session = session(&record);
            assert_eq!((&session["chargingStationId"], &session["EVSEId"], &session["ConnectorId"]),
                       (&station["@id"], &station["EVSEs"][0]["@id"], &json!("1")));
        }
        let firmware = "<values><chargingStation id='S'><firmware><version>1.2.3</version><checksum>deadbeef</checksum></firmware></chargingStation></values>";
        assert_eq!(container_of(firmware)["chargingStations"][0]["firmware"], json!({ "version": "1.2.3", "checksum": "deadbeef" }));
    }
}
