/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Combines the records of several files into one.

use std::sync::Arc;

use crate::json::{json, Object, Value};
use crate::model::Record;
use crate::time::parse_date;

const LISTS: [&str; 14] = [
    "contracts", "chargingStationOperators", "chargingPools", "chargingStations", "electricVehicles", "chargingTariffs",
    "publicKeys", "chargingSessions", "eMobilityProviders", "gridOperators", "mediationServices", "warnings", "errors", "invalidDataSets",
];

fn is_blank(value: Option<&Value>) -> bool {
    value.is_none_or(|v| v.is_null() || v.as_str() == Some(""))
}

/// An empty record to merge into.
pub(crate) fn empty() -> Record {
    Record { json: json!({ "@id": "", "@context": "", "certainty": 0 }), ..Record::default() }
}

/// Combines records. Everything they state is kept, also contradictions: which
/// of them is right is not for a merge to decide.
pub fn merge_records<'a>(records: impl IntoIterator<Item = &'a Record>) -> Record {
    let mut merged = empty();
    for (index, record) in records.into_iter().enumerate() {
        merge_into(&mut merged, record, index == 0);
    }
    merged
}

pub(crate) fn merge_into(merged: &mut Record, source: &Record, first: bool) {
    let (Some(target), Some(from)) = (merged.json.as_object_mut(), source.json.as_object()) else { return };

    // How key identifiers are made only holds when all records agree on it.
    match from.get("keyIdGeneration").filter(|v| v.is_array()) {
        Some(generation) if first => {
            target.insert("keyIdGeneration".into(), generation.clone());
        }
        _ if target.get("keyIdGeneration") != from.get("keyIdGeneration") => {
            target.remove("keyIdGeneration");
        }
        _ => {}
    }
    // The same holds for what an OCMF document states beside its sessions, such as
    // its tariff text. It must not appear to belong to the other sessions.
    let ocmf = from.get("ocmf").and_then(Value::as_object);
    let mut common = if first { ocmf.cloned() } else { target.get("ocmf").and_then(Value::as_object).cloned() }.unwrap_or_default();
    common.retain(|key, value| ocmf.and_then(|ocmf| ocmf.get(key)) == Some(value));
    if common.is_empty() {
        target.shift_remove("ocmf");
    } else {
        target.insert("ocmf".into(), common.into());
    }
    for key in ["@id", "@context"] {
        if let (true, Some(value)) = (is_blank(target.get(key)), from.get(key)) {
            target.insert(key.into(), value.clone());
        }
    }
    if let Some(description) = from.get("description").and_then(Value::as_object) {
        let mut texts = description.clone();
        texts.extend(target.get("description").and_then(Value::as_object).cloned().unwrap_or_default());
        target.insert("description".into(), texts.into());
    }
    merge_time(target, from, "begin", |next, previous| next < previous);
    merge_time(target, from, "end", |next, previous| next > previous);
    for key in LISTS {
        if let Some(items) = from.get(key).and_then(Value::as_array) {
            match target.get_mut(key) {
                Some(Value::Array(existing)) => existing.extend(items.iter().cloned()),
                _ => {
                    target.insert(key.into(), items.clone().into());
                }
            }
        }
    }

    // Keys and issuers of a session are those of the record it came from.
    let document = Arc::new(source.json.clone());
    merged.origins.extend(source.origins.iter().map(|origin| {
        let mut origin = origin.clone();
        origin.document.get_or_insert_with(|| document.clone());
        origin
    }));
}

fn merge_time(target: &mut Object, from: &Object, key: &str, better: fn(i64, i64) -> bool) {
    let Some(incoming) = from.get(key).and_then(Value::as_str).filter(|t| !t.is_empty()) else { return };
    let time = |text: &str| parse_date(&text.replace(',', "."));
    let replace = match target.get(key).and_then(Value::as_str).filter(|t| !t.is_empty()) {
        None => true,
        Some(current) => match (time(incoming), time(current)) {
            (Some(next), Some(previous)) => better(next, previous),
            (next, _) => next.is_some(),
        },
    };
    if replace {
        target.insert(key.into(), incoming.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocmf_details_all_records_agree_on() {
        let record = |ocmf: Value| Record::new(json!({ "@id": "a", "@context": "c", "chargingSessions": [], "ocmf": ocmf })).unwrap();
        let one = record(json!({ "formatVersion": "1.0", "meterSerial": "M", "tariffText": "one" }));
        let two = record(json!({ "formatVersion": "1.0", "meterSerial": "M", "tariffText": "two" }));
        let other = Record::new(json!({ "@id": "b", "@context": "c", "chargingSessions": [] })).unwrap();
        let merged = |records: &[&Record]| merge_records(records.iter().copied()).json.get("ocmf").cloned();
        assert_eq!(merged(&[&one]), one.json.get("ocmf").cloned());
        assert_eq!(merged(&[&one, &one]), one.json.get("ocmf").cloned());
        for records in [[&one, &two], [&two, &one]] {
            assert_eq!(merged(&records), Some(json!({ "formatVersion": "1.0", "meterSerial": "M" })));
        }
        // A record without these details agrees on none of them, wherever it stands.
        for records in [&[&one, &other][..], &[&other, &one], &[&one, &other, &one], &[&one, &record(json!({ "tariffText": "two" }))]] {
            assert_eq!(merged(records), None);
        }
    }

    #[test]
    fn keeps_everything_and_the_outer_times() {
        let record = |id: &str, begin: &str, generation: Value| Record::new(json!({
            "@id": id, "@context": "c", "begin": begin, "keyIdGeneration": generation, "chargingSessions": [{ "@id": id }],
            "description": { "en": id },
        })).unwrap();
        let a = record("a", "2020-01-02T00:00:00Z", json!(["x"]));
        let b = record("b", "2020-01-02T00:30:00+01:00", json!(["y"]));
        let merged = merge_records([&a, &b]);
        assert_eq!(merged.json["@id"], "a");
        assert_eq!(merged.json["begin"], "2020-01-02T00:30:00+01:00");
        assert_eq!(merged.json["description"]["en"], "a");
        assert!(merged.json.get("keyIdGeneration").is_none());
        assert_eq!(merged.sessions().map(|s| s.origin.document.as_ref().unwrap()["@id"].clone()).collect::<Vec<_>>(), ["a", "b"]);
    }
}
