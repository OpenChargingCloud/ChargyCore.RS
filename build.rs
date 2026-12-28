/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Writes down what this library is built from: the hashes of its sources, and
//! the packages it uses as they are in its lock file. Reports can name them.
//! An application may still have selected other versions of these packages.

use std::path::{Path, PathBuf};
use std::{env, fs};

use sha2::{Digest, Sha256};

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|byte| format!("{byte:02x}")).collect()
}

fn files(path: &Path, found: &mut Vec<PathBuf>) {
    match fs::read_dir(path) {
        Ok(entries) => entries.for_each(|entry| files(&entry.expect("a readable folder").path(), found)),
        Err(_) => found.push(path.into()),
    }
}

/// Name, version, source and checksum of a package, and what it depends on.
struct Package<'a> {
    name: &'a str,
    version: &'a str,
    source: &'a str,
    checksum: &'a str,
    dependencies: Vec<&'a str>,
}

fn packages(lock: &str) -> Vec<Package<'_>> {
    lock.split("[[package]]").skip(1).map(|text| {
        let field = |name: &str| {
            text.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(" = \"")?.strip_suffix('"')).unwrap_or_default()
        };
        let dependencies = text.lines().filter_map(|line| line.strip_prefix(" \"")?.strip_suffix("\",")).collect();
        Package { name: field("name"), version: field("version"), source: field("source"), checksum: field("checksum"), dependencies }
    }).collect()
}

/// The packages this library uses itself. The hash of the lock file covers
/// those they depend on. A package from a Git repository has no checksum.
fn dependencies(lock: &str) -> Vec<String> {
    let packages = packages(lock);
    let own = packages.iter().find(|package| package.name == env!("CARGO_PKG_NAME")).expect("this package is in its lock file");
    let mut used: Vec<String> = own.dependencies.iter().map(|dependency| {
        let (name, version) = dependency.split_once(' ').unwrap_or((dependency, ""));
        let package = packages.iter().find(|package| package.name == name && (version.is_empty() || version.starts_with(package.version)))
            .expect("all dependencies are in the lock file");
        let commit = package.source.rsplit_once('#').map_or("", |(_, commit)| commit);
        let (key, hash) = if package.checksum.is_empty() { ("commit", commit) } else { ("checksum", package.checksum) };
        format!(r#"{{"purl":"pkg:cargo/{name}@{}","{key}":"{hash}"}}"#, package.version)
    }).collect();
    used.sort();
    used
}

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("Cargo sets it"));
    let mut found = Vec::new();
    for input in ["Cargo.toml", "Cargo.lock", "build.rs", "data", "src"] {
        println!("cargo:rerun-if-changed={input}");
        if input != "Cargo.lock" {
            files(&root.join(input), &mut found);
        }
    }
    let mut sources: Vec<(String, String)> = found.iter().map(|file| {
        let parts: Vec<_> = file.strip_prefix(&root).expect("inside the package").iter().map(|part| part.to_string_lossy()).collect();
        (parts.join("/"), sha256(&fs::read(file).expect("a readable source")))
    }).collect();
    sources.sort();
    let sources: Vec<String> = sources.iter().map(|(path, hash)| format!(r#"{{"path":"{path}","sha256":"{hash}"}}"#)).collect();
    let sources = format!("[{}]", sources.join(","));
    // A published package may come without a lock file. Then there is no inventory.
    let inventory = fs::read_to_string(root.join("Cargo.lock")).map_or_else(|_| "null".into(), |lock| {
        format!(r#"{{"sourceTreeSha256":"{}","packageLockSha256":"{}","sources":{sources},"dependencies":[{}]}}"#,
                sha256(sources.as_bytes()), sha256(lock.as_bytes()), dependencies(&lock).join(","))
    });
    let output = PathBuf::from(env::var("OUT_DIR").expect("Cargo sets it")).join("inventory.json");
    fs::write(output, inventory).expect("a writable output folder");
}
