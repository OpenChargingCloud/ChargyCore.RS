/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Public keys in files of their own.

use std::str::FromStr;

use crate::bytes::{from_base64, from_hex_lossy, is_hex, to_hex};
use crate::crypto::der::subject_public_key_info;
use crate::crypto::{composite_name, RawAlgorithm};
use crate::error::{bail, Result};
use crate::json::{json, Value};

/// A file that is a public key, even if it turned out to be a broken one.
pub(crate) enum KeyFile {
    Key {
        /// The key as a document.
        lookup: Value,
        /// The form OCMF and PCDF expect.
        hex: String,
    },
    Broken(String),
}

/// `meter1-public-key.pem` belongs to `meter1.ocmf`.
pub(crate) fn key_id_from_file_name(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
    let name = name.split('.').next().unwrap_or_default();
    let separator = |at: usize| matches!(name.as_bytes().get(at), Some(b'-' | b'_'));
    let lower = name.to_ascii_lowercase();
    for (at, _) in lower.match_indices("public") {
        let mut end = at + 6;
        if separator(end) {
            end += 1;
        }
        if lower[end..].starts_with("key") {
            let start = if at > 0 && separator(at - 1) { at - 1 } else { at };
            return format!("{}{}", &name[..start], &name[end + 3..]);
        }
    }
    name.to_string()
}

fn is_hex_key_file(name: &str, hex: &str) -> bool {
    let name = name.to_lowercase();
    ["publickey", "public-key", "public_key"].iter().any(|part| name.contains(part))
        && hex.len() >= 80 && hex.len().is_multiple_of(2) && hex.starts_with("30") && is_hex(hex)
}

/// `None` when the file is no public key at all.
pub(crate) fn parse_key_file(name: &str, text: &str) -> Option<KeyFile> {
    let pem = text.strip_prefix("-----BEGIN PUBLIC KEY-----").and_then(|t| t.strip_suffix("-----END PUBLIC KEY-----"));
    let der = match pem {
        Some(body) => from_base64(&body.lines().map(str::trim).filter(|line| !line.starts_with('#')).collect::<String>()),
        None => {
            let hex: String = text.split_whitespace().collect();
            if !is_hex_key_file(name, &hex) {
                return None;
            }
            from_hex_lossy(&hex)
        }
    };
    Some(parse_der(&key_id_from_file_name(name), &der).unwrap_or_else(|e| KeyFile::Broken(e.to_string())))
}

fn parse_der(id: &str, der: &[u8]) -> Result<KeyFile> {
    let info = subject_public_key_info(der)?;
    let key_type = info.algorithm_oid.as_str();
    let oid = info.parameter_oid.as_deref().unwrap_or(key_type);
    let mut type_name = match key_type {
        "1.2.840.10045.2.1" => "ecPublicKey",
        "1.3.101.112" | "1.3.101.113" => "EdDSA",
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => "ML-DSA",
        _ => "unknown",
    };
    let mut algorithm = match oid {
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "1.3.132.0.32" => "secp224k1",
        "1.2.840.10045.3.1.7" => "secp256r1",
        "1.3.132.0.34" => "secp384r1",
        "1.3.132.0.35" => "secp521r1",
        _ => "unknown",
    };
    if let Some(composite) = composite_name(key_type) {
        type_name = "Composite-ML-DSA";
        algorithm = composite;
    }
    let raw = RawAlgorithm::from_str(algorithm).ok();
    if let Some(expected) = raw.map(RawAlgorithm::public_key_size) {
        if info.public_key.len() != expected {
            bail!("Invalid {algorithm} public key length: expected {expected} bytes, got {}!", info.public_key.len());
        }
    }
    let value = to_hex(&info.public_key);
    let hex = if raw.is_some() { value.clone() } else { to_hex(der) };
    let key_type = if matches!(type_name, "EdDSA" | "ML-DSA") { json!(type_name) } else { json!({ "oid": key_type, "name": type_name }) };
    Ok(KeyFile::Key {
        lookup: json!({
            "@id": id,
            "@context": "https://open.charging.cloud/contexts/CTR+json",
            "publicKeys": [{
                "@id": id,
                "@context": "https://open.charging.cloud/contexts/publicKey+json",
                "subject": id,
                "type": key_type,
                "algorithm": { "oid": oid, "name": algorithm },
                "value": value,
                "certainty": 0,
            }],
        }),
        hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for (name, id) in [
            ("a/b\\meter-publicKey.pem", "meter"), ("public_key.der", ""), ("0901-Public-Key.x.y", "0901"), ("meter.ocmf", "meter"),
            ("publickeys", "s"), ("my-public-file-public-key", "my-public-file"),
        ] {
            assert_eq!(key_id_from_file_name(name), id, "{name}");
        }
    }

    #[test]
    fn pem_files() {
        let pem = "-----BEGIN PUBLIC KEY-----\n# meter\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----";
        let Some(KeyFile::Key { lookup, hex }) = parse_key_file("m-publicKey.pem", pem) else { panic!() };
        assert_eq!(lookup["publicKeys"][0]["algorithm"]["name"], "Ed25519");
        assert_eq!(hex, "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1");
        assert!(matches!(parse_key_file("x", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"), Some(KeyFile::Broken(_))));
        assert!(parse_key_file("m-publicKey.txt", "hello").is_none());
    }
}
