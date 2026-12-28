/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What the software behind a report is made of. An auditor compares it with
//! the inventory of a release that comes from somewhere else.

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use super::hash;
use crate::bytes::{from_hex, to_base64};
use crate::error::{ensure, Result};
use crate::json::{self, json, JsonExt, Value};
use crate::model::Record;

/// The sources and the packages of this library: `{ sourceTreeSha256,
/// packageLockSha256, sources: [{ path, sha256 }], dependencies: [{ purl,
/// integrity }] }`. `None` when it was built without its lock file.
pub fn component_inventory() -> Option<&'static Value> {
    static INVENTORY: LazyLock<Option<Value>> = LazyLock::new(|| {
        let mut inventory = json::parse(include_str!(concat!(env!("OUT_DIR"), "/inventory.json"))).ok().filter(Value::is_object)?;
        for dependency in inventory["dependencies"].as_array_mut()? {
            let integrity = match dependency.str_at("checksum") {
                Some(checksum) => format!("sha256-{}", to_base64(&from_hex(checksum).ok()?)),
                None => format!("git-{}", dependency.str_at("commit")?),
            };
            *dependency = json!({ "purl": dependency["purl"], "integrity": integrity });
        }
        Some(inventory)
    });
    INVENTORY.as_ref()
}

/// The sources of the verifiers that ran, for each session.
pub(super) fn describe(record: Option<&Record>) -> Result<Value> {
    let inventory = component_inventory();
    ensure!(inventory.is_some(), "This build of the library has no inventory of its components");
    let mut inventory = inventory.cloned().unwrap_or_default();
    let sources: Vec<Value> = inventory.as_object_mut().and_then(|parts| parts.shift_remove("sources")).and_then(|sources| {
        if let Value::Array(sources) = sources { Some(sources) } else { None }
    }).unwrap_or_default();
    let by_session: Vec<Vec<&str>> = record.iter().flat_map(|record| &record.origins).map(|origin| {
        sources.iter().filter_map(|source| source.str_at("path")).filter(|path| path.ends_with(".rs")).filter(|path| {
            ["verification", "session_checks", "energy"].iter().chain(&origin.verified_by).any(|module| is_source_of(path, module))
        }).collect()
    }).collect();
    let used: BTreeSet<&str> = by_session.iter().flatten().copied().collect();
    inventory["bySession"] = json!(by_session);
    inventory["modules"] = sources.iter().filter(|source| source.str_at("path").is_some_and(|path| used.contains(path))).cloned().collect();
    inventory["sha256"] = hash(&inventory).into();
    Ok(inventory)
}

/// A module is a file, or a folder with files.
fn is_source_of(path: &str, module: &str) -> bool {
    let module = module.replace('-', "_");
    let path = path.strip_prefix("src/").unwrap_or_default();
    path.strip_prefix("formats/").unwrap_or(path).strip_prefix(&module).is_some_and(|rest| rest == ".rs" || rest.starts_with('/'))
}

/// Whether the software a report names has exactly these sources and packages.
/// `inventory` has the form of [`component_inventory`], and its origin must
/// have been checked by other means.
pub(super) fn matches(components: &Value, inventory: &Value) -> bool {
    let without = |value: &Value, names: &[&str]| {
        let mut value = value.clone();
        if let Some(members) = value.as_object_mut() {
            members.retain(|name, _| !names.contains(&name.as_str()));
        }
        hash(&value)
    };
    let sources: HashMap<_, _> = inventory.items("sources").map(|source| (source.str_at("path"), source.str_at("sha256"))).collect();
    sources.len() == inventory.items("sources").len()
        && inventory.get("sources").map(hash).as_deref() == inventory.str_at("sourceTreeSha256")
        && without(inventory, &["sources"]) == without(components, &["sha256", "modules", "bySession"])
        && components.str_at("sha256") == Some(&without(components, &["sha256"]))
        && components.items("modules").all(|module| sources.get(&module.str_at("path")) == Some(&module.str_at("sha256")))
}
