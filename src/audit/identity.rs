/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What an application states about itself: name, version, components and the
//! digests of its files. A claim, not a proof. Its value is that it is stored
//! next to the report and can be compared with published releases.

use crate::error::{bail, Result};
use crate::json::{self, compare_utf16, json, JsonExt, Value};

use super::fields::{choice, count, is_lower_hex, is_text, only, optional, text, MAX_TEXT};
use super::Digest;
use crate::model::text_enum;

pub const APPLICATION_IDENTITY_CONTEXT: &str = "https://open.charging.cloud/contexts/ChargyApplicationIdentity/v1";
pub const MAX_APPLICATION_ARTIFACTS: usize = 1000;
pub const MAX_APPLICATION_COMPONENTS: usize = 100;

const MAX_LONG_TEXT: usize = 2048;

text_enum! {
    /// Where an application runs.
    RuntimeKind { Browser = "browser", Electron = "electron", Node = "node", Android = "android", Ios = "ios", Other = "other" }
}

/// Name and version of a verification library or another component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Software {
    pub name: String,
    pub version: String,
}

impl Software {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self { name: name.into(), version: version.into() }
    }

    /// This library.
    pub fn this() -> Self {
        Self::new("ChargyCore.RS", crate::VERSION)
    }

    pub(crate) fn read(value: Option<&Value>, name: &str) -> Result<Self> {
        let value = only(value, &["name", "version"], name)?;
        Ok(Self::new(text(value.get("name"), MAX_TEXT, "name")?, text(value.get("version"), MAX_TEXT, "version")?))
    }

    pub(crate) fn to_json(&self) -> Value {
        json!({ "name": self.name, "version": self.version })
    }
}

/// A checked application identity in its normalized form.
#[derive(Debug, Clone, PartialEq)]
pub struct ApplicationIdentity(Value);

impl ApplicationIdentity {
    /// Missing optional members become `null`, lists are sorted, and the
    /// library that did the verification is added to the components.
    pub fn new(input: &Value, implementation: &Software) -> Result<Self> {
        let value = only(Some(input), &["@context", "application", "components", "artifacts", "runtime", "origin"], "identity")?;
        if value.get("@context").is_some_and(|context| context != APPLICATION_IDENTITY_CONTEXT) {
            bail!("Invalid application identity: unknown @context");
        }
        let application = only(value.get("application"), &["name", "version", "commit"], "application")?;
        let runtime = only(value.get("runtime"), &["kind", "description"], "runtime")?;
        let read = |item: &Value| Software::read(Some(item), "component");
        let mut components = sorted(value.get("components"), MAX_APPLICATION_COMPONENTS, read, |c| &c.name)?;
        match components.iter().find(|c| c.name == implementation.name) {
            Some(found) if found.version != implementation.version => {
                bail!("The application identity claims {} {} but the report was produced by {}",
                      found.name, found.version, implementation.version);
            }
            Some(_) => {}
            None if components.len() >= MAX_APPLICATION_COMPONENTS => bail!("Too many components in the application identity"),
            None => {
                components.push(Software::read(Some(&implementation.to_json()), "implementation")?);
                components.sort_by(|a, b| compare_utf16(&a.name, &b.name));
            }
        }
        Ok(Self(json!({
            "@context": APPLICATION_IDENTITY_CONTEXT,
            "application": {
                "name": text(application.get("name"), MAX_TEXT, "application.name")?,
                "version": text(application.get("version"), MAX_TEXT, "application.version")?,
                "commit": commit(application.get("commit"))?,
            },
            "components": components.iter().map(Software::to_json).collect::<Vec<_>>(),
            "artifacts": artifacts(value.get("artifacts"))?,
            "runtime": {
                "kind": choice::<RuntimeKind>(runtime.get("kind"), "runtime.kind")?.as_str(),
                "description": optional(runtime.get("description"), |v| text(v, MAX_LONG_TEXT, "runtime.description"))?,
            },
            "origin": optional(value.get("origin"), |v| text(v, MAX_LONG_TEXT, "origin"))?,
        })))
    }

    /// Reads only what [`to_bytes`](Self::to_bytes) writes.
    pub fn parse(bytes: &[u8], implementation: &Software) -> Result<Self> {
        let Ok(json) = std::str::from_utf8(bytes) else { bail!("The application identity is not UTF-8") };
        let identity = Self::new(&json::parse_without_duplicate_keys(json)?, implementation)?;
        if json::canonical(&identity.0) != json {
            bail!("The application identity is not in canonical, normalized form");
        }
        Ok(identity)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        json::canonical(&self.0).into_bytes()
    }

    pub fn as_json(&self) -> &Value {
        &self.0
    }

    /// Whether the claimed application is this release: same name, version and
    /// commit, and every listed file is part of it.
    pub fn matches(&self, release: &ApplicationRelease) -> bool {
        release.is_claimed_by(&self.0)
    }
}

/// A published release, which claimed identities are compared with.
#[derive(Debug, Clone, PartialEq)]
pub struct ApplicationRelease(Value);

impl ApplicationRelease {
    pub fn new(input: &Value) -> Result<Self> {
        let value = only(Some(input), &["name", "version", "commit", "artifacts"], "release")?;
        Ok(Self(json!({
            "name": text(value.get("name"), MAX_TEXT, "release.name")?,
            "version": text(value.get("version"), MAX_TEXT, "release.version")?,
            "commit": commit(value.get("commit"))?,
            "artifacts": artifacts(value.get("artifacts"))?,
        })))
    }

    pub fn as_json(&self) -> &Value {
        &self.0
    }

    /// Also for identities whose other members nobody has checked.
    pub(crate) fn is_claimed_by(&self, identity: &Value) -> bool {
        let same = |a: &Value, b: &Value, key: &str| match (a.get(key), b.get(key)) {
            (Some(Value::Number(a)), Some(Value::Number(b))) => a.as_f64() == b.as_f64(),
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        // Sorted by path when the release was checked.
        let files: Vec<_> = self.0.items("artifacts").collect();
        ["name", "version", "commit"].iter().all(|key| same(&identity["application"], &self.0, key))
            && identity.items("artifacts").all(|file| {
                let Some(path) = file.str_at("path") else { return false };
                files.binary_search_by(|candidate| compare_utf16(candidate.str_at("path").unwrap_or_default(), path))
                    .is_ok_and(|found| ["bytes", "sha256", "sha512"].iter().all(|key| same(files[found], file, key)))
            })
    }
}

/// Describes a delivered file, for the `artifacts` of an identity.
pub fn application_artifact(path: &str, data: &[u8]) -> Result<Value> {
    artifact(&json!({ "path": path, "bytes": data.len(), "sha256": Digest::Sha256.hex(data), "sha512": Digest::Sha512.hex(data) }))
        .map(|artifact| artifact.1)
}

/// One digest over all files of an application, independent of their order.
/// `None` without files.
pub fn build_digest(files: &Value, algorithm: Digest) -> Result<Option<String>> {
    let files = artifacts(Some(files))?;
    Ok(files.as_array().is_some_and(|files| !files.is_empty()).then(|| algorithm.labelled(json::canonical(&files).as_bytes())))
}

fn commit(value: Option<&Value>) -> Result<Option<&str>> {
    optional(value, |value| match value.and_then(Value::as_str) {
        Some(commit) if is_lower_hex(commit, 40) || is_lower_hex(commit, 64) => Ok(commit),
        _ => bail!("commit must be a full lowercase hexadecimal Git commit"),
    })
}

fn artifacts(value: Option<&Value>) -> Result<Value> {
    Ok(sorted(value, MAX_APPLICATION_ARTIFACTS, artifact, |a| &a.0)?.into_iter().map(|a| a.1).collect())
}

/// Path and description of a file.
fn artifact(value: &Value) -> Result<(String, Value)> {
    let value = only(Some(value), &["path", "bytes", "sha256", "sha512"], "artifact")?;
    let hash = |digest: Digest, key| match value.get(key).and_then(Value::as_str) {
        Some(hash) if is_lower_hex(hash, digest.hex_length()) => Ok(hash),
        _ => bail!("artifact.{key} must be a lowercase hexadecimal digest"),
    };
    let path = value.get("path").and_then(Value::as_str).unwrap_or_default();
    if !is_text(path, MAX_LONG_TEXT) || path.contains('\\') || has_scheme(path)
        || path.split('/').any(|segment| matches!(segment, "" | "." | ".."))
    {
        bail!("artifact.path must be a relative path with forward slashes and without empty, '.' or '..' segments");
    }
    let Some(bytes) = count(value.get("bytes")) else { bail!("artifact.bytes must be a non-negative safe integer") };
    let artifact = json!({ "path": path, "bytes": bytes, "sha256": hash(Digest::Sha256, "sha256")?,
                           "sha512": hash(Digest::Sha512, "sha512")? });
    Ok((path.into(), artifact))
}

/// `https:` or `C:`
fn has_scheme(path: &str) -> bool {
    path.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
    })
}

/// Lists are sets with one valid order. Missing means empty.
fn sorted<T>(value: Option<&Value>, max: usize, read: impl Fn(&Value) -> Result<T>, key: impl Fn(&T) -> &String) -> Result<Vec<T>> {
    let items = match value {
        None => return Ok(Vec::new()),
        Some(Value::Array(items)) if items.len() <= max => items,
        _ => bail!("Expected an array of at most {max} entries"),
    };
    let mut items = items.iter().map(read).collect::<Result<Vec<_>>>()?;
    items.sort_by(|a, b| compare_utf16(key(a), key(b)));
    if let Some(pair) = items.windows(2).find(|pair| key(&pair[0]) == key(&pair[1])) {
        bail!("Duplicate entry {}", key(&pair[0]));
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core() -> Software {
        Software::new("ChargyCore.RS", "1.0.0")
    }

    fn files() -> Value {
        json!([application_artifact("index.html", b"<!doctype html>").unwrap(),
               application_artifact("assets/index.js", b"example web bundle").unwrap()])
    }

    fn input() -> Value {
        json!({ "application": { "name": "App", "version": "2.0", "commit": "ab".repeat(20) }, "runtime": { "kind": "browser" },
                "components": [{ "name": "vue", "version": "3" }], "artifacts": files() })
    }

    #[test]
    fn identities_have_one_encoding() {
        let identity = ApplicationIdentity::new(&input(), &core()).unwrap();
        let bytes = identity.to_bytes();
        assert_eq!(ApplicationIdentity::parse(&bytes, &core()).unwrap(), identity);
        assert_eq!(identity.as_json()["components"][0]["name"], "ChargyCore.RS");
        assert_eq!(identity.as_json()["artifacts"][0]["path"], "assets/index.js");
        assert_eq!(identity.as_json()["origin"], Value::Null);
        assert!(ApplicationIdentity::parse(&bytes, &Software::new("ChargyCore.RS", "1.0.1")).is_err());
        assert!(ApplicationIdentity::parse(&[b"\xef\xbb\xbf", &bytes[..]].concat(), &core()).is_err());
        assert!(ApplicationIdentity::parse(json::canonical(&input()).as_bytes(), &core()).is_err());
    }

    #[test]
    fn hostile_identities_are_rejected() {
        for (pointer, value) in [
            ("/application/name", json!(" App")), ("/application/name", json!("a".repeat(257))), ("/application/version", json!("1\n")),
            ("/application/commit", json!("AB".repeat(20))), ("/runtime/kind", json!("toaster")), ("/artifacts/0/bytes", json!(0.5)),
            ("/artifacts/0/bytes", json!(-1)), ("/artifacts/0/path", json!("assets/index.js")), ("/artifacts/0/path", json!("../a")),
            ("/artifacts/0/path", json!("C:/a")), ("/artifacts/0/path", json!("a\\b")), ("/artifacts/0/path", json!("/a")),
            ("/artifacts/0/sha256", json!("0")), ("/components/0", json!({ "name": "a", "version": "1", "url": "x" })),
            ("/components/0", json!({ "name": "ChargyCore.RS", "version": "9" })), ("/components", json!(null)),
        ] {
            let mut identity = input();
            *identity.pointer_mut(pointer).unwrap() = value.clone();
            assert!(ApplicationIdentity::new(&identity, &core()).is_err(), "{pointer} {value}");
        }
    }

    #[test]
    fn build_digests_match_the_published_example() {
        let digest = |algorithm| build_digest(&files(), algorithm).unwrap().unwrap();
        assert_eq!(digest(Digest::Sha256), "SHA-256:5aa3a27a0b022c0c3a3d1cc9e8ad1c70446798be6b9638210fe1cc0e91b5e151");
        assert!(digest(Digest::Sha512).starts_with("SHA-512:2f81f9ce"));
        assert_eq!(build_digest(&json!([]), Digest::Sha512).unwrap(), None);
    }

    #[test]
    fn releases_cover_all_claimed_files() {
        let mut release = input()["application"].clone();
        release["artifacts"] = files();
        let identity = ApplicationIdentity::new(&input(), &core()).unwrap();
        assert!(identity.matches(&ApplicationRelease::new(&release).unwrap()));
        for (pointer, value) in [("/version", json!("2.1")), ("/commit", Value::Null), ("/artifacts/0/bytes", json!(1)),
                                 ("/artifacts", json!([]))] {
            let mut other = release.clone();
            *other.pointer_mut(pointer).unwrap() = value;
            assert!(!identity.matches(&ApplicationRelease::new(&other).unwrap()), "{pointer}");
        }
    }
}
