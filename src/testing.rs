/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What the tests of several modules need.

use std::io::Write;

use vanaheimr_cose::ecdsa::{ec2_public_key_for, ecdsa_sign};
use vanaheimr_cose::eddsa::{eddsa_public_key_for, eddsa_sign};
use vanaheimr_cose::mldsa::{mldsa_public_key_for, mldsa_sign, MldsaParam};
use vanaheimr_cose::CoseCurve;

use crate::bytes::{sha256, sha384, sha512, to_base64};
use crate::json::{canonical, json, Object, Value};

/// A file below `tests/fixtures`.
pub fn fixture(path: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(path);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn fixture_text(path: &str) -> String {
    String::from_utf8(fixture(path)).unwrap()
}

/// SplitMix64: always the same numbers for the same seed, so that a failure
/// can be repeated.
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Less than `limit`.
    pub fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    /// Both limits are included.
    pub fn between(&mut self, low: i64, high: i64) -> i64 {
        low + self.below((high - low + 1) as usize) as i64
    }

    pub fn flag(&mut self) -> bool {
        self.below(2) == 1
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    pub fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }

    /// Changes up to `most` bytes, and at least one.
    pub fn damage(&mut self, original: &[u8], most: usize) -> Vec<u8> {
        let mut bytes = original.to_vec();
        for _ in 0..=self.below(most) {
            let at = self.below(bytes.len());
            bytes[at] ^= 1 + self.below(255) as u8;
        }
        if bytes == original {
            bytes[0] ^= 1;
        }
        bytes
    }
}

/// A USTAR archive.
pub fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in files {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        header[148..156].fill(b' ');
        header[156] = b'0';
        let sum: u64 = header.iter().map(|b| u64::from(*b)).sum();
        header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        out.extend(header);
        out.extend(*data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// An entry of a ZIP archive, which can state wrong sizes.
#[derive(Clone, Copy)]
pub struct ZipFile<'a> {
    pub path: &'a str,
    pub data: &'a [u8],
    /// 0 stores the data, 8 deflates it.
    pub compression: u16,
    pub stored_size: Option<u32>,
    pub claimed_size: Option<u32>,
}

impl<'a> ZipFile<'a> {
    pub fn new(path: &'a str, data: &'a [u8]) -> Self {
        Self { path, data, compression: 0, stored_size: None, claimed_size: None }
    }
}

pub fn zip(files: &[ZipFile<'_>]) -> Vec<u8> {
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    for file in files {
        let stored = if file.compression == 8 {
            let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(file.data).unwrap();
            encoder.finish().unwrap()
        } else {
            file.data.to_vec()
        };
        let offset = out.len() as u32;
        // Version, flags, compression, time and date, checksum, both sizes, and the lengths of the name and the extra field.
        let mut header = [[20, 0, 0, 0].as_slice(), &file.compression.to_le_bytes(), &[0; 8]].concat();
        header.extend(file.stored_size.unwrap_or(stored.len() as u32).to_le_bytes());
        header.extend(file.claimed_size.unwrap_or(file.data.len() as u32).to_le_bytes());
        header.extend([file.path.len() as u8, 0, 0, 0]);
        out.extend([b"PK\x03\x04".as_slice(), header.as_slice(), file.path.as_bytes(), &stored].concat());
        directory.extend([b"PK\x01\x02\x14\0".as_slice(), header.as_slice(), &[0; 10], &offset.to_le_bytes(), file.path.as_bytes()].concat());
    }
    let (count, offset) = ((files.len() as u16).to_le_bytes(), (out.len() as u32).to_le_bytes());
    let size = (directory.len() as u32).to_le_bytes();
    out.extend(directory);
    out.extend([b"PK\x05\x06\0\0\0\0".as_slice(), &count, &count, &size, &offset, &[0, 0]].concat());
    out
}

/// The algorithms of document signatures, and the private key for a small number.
const ALGORITHMS: [(&str, &str, usize); 9] = [
    ("ECDSA-secp256k1", "-SHA256", 32),
    ("ECDSA-secp256r1", "-SHA256", 32), ("ECDSA-secp384r1", "-SHA384", 48), ("ECDSA-secp521r1", "-SHA512", 66), ("EdDSA-Ed25519", "", 32),
    ("EdDSA-Ed448", "", 57), ("ML-DSA-44", "", 32), ("ML-DSA-65", "", 32), ("ML-DSA-87", "", 32),
];

/// A key for tests, from a small number.
#[derive(Clone)]
pub struct TestKey {
    /// For example `ECDSA-secp256r1`.
    pub algorithm: &'static str,
    /// For example `-SHA256`.
    hash: &'static str,
    private: Vec<u8>,
}

impl TestKey {
    /// On P-256.
    pub fn new(scalar: u32) -> Self {
        Self::of("ECDSA-secp256r1", scalar)
    }

    pub fn of(algorithm: &str, scalar: u32) -> Self {
        let (algorithm, hash, size) = *ALGORITHMS.iter().find(|(name, _, _)| *name == algorithm).unwrap();
        let mut private = vec![0; size - 4];
        private.extend(scalar.to_be_bytes());
        Self { algorithm, hash, private }
    }

    fn curve(&self) -> CoseCurve {
        match self.algorithm {
            "ECDSA-secp256r1" => CoseCurve::P256,
            "ECDSA-secp256k1" => CoseCurve::Secp256k1,
            "ECDSA-secp384r1" => CoseCurve::P384,
            "ECDSA-secp521r1" => CoseCurve::P521,
            "EdDSA-Ed25519" => CoseCurve::Ed25519,
            _ => CoseCurve::Ed448,
        }
    }

    fn lattice(&self) -> MldsaParam {
        match self.algorithm {
            "ML-DSA-44" => MldsaParam::MlDsa44,
            "ML-DSA-65" => MldsaParam::MlDsa65,
            _ => MldsaParam::MlDsa87,
        }
    }

    /// The plain key, on a Weierstrass curve `04 || x || y`.
    pub fn public(&self) -> Vec<u8> {
        match self.algorithm.split('-').next() {
            Some("ECDSA") => ec2_public_key_for(self.curve(), &self.private),
            Some("EdDSA") => eddsa_public_key_for(self.curve(), &self.private),
            _ => mldsa_public_key_for(self.lattice(), &self.private),
        }.unwrap()
    }

    /// ECDSA signatures are in DER.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let hashed = match self.hash {
            "-SHA256" => sha256(message),
            "-SHA384" => sha384(message),
            "-SHA512" => sha512(message),
            _ if self.algorithm.starts_with("EdDSA") => return eddsa_sign(self.curve(), message, &self.private).unwrap(),
            _ => return mldsa_sign(self.lattice(), message, &self.private, &[]).unwrap(),
        };
        let signature = ecdsa_sign(self.curve(), &hashed, &self.private).unwrap();
        let element = |tag: u8, content: &[u8]| {
            let length = if content.len() < 128 { vec![content.len() as u8] } else { vec![0x81, content.len() as u8] };
            [&[tag][..], &length, content].concat()
        };
        let integer = |bytes: &[u8]| {
            let mut digits: Vec<u8> = bytes.iter().copied().skip_while(|byte| *byte == 0).collect();
            if digits[0] & 0x80 != 0 {
                digits.insert(0, 0);
            }
            element(2, &digits)
        };
        let (r, s) = signature.split_at(signature.len() / 2);
        element(0x30, &[integer(r), integer(s)].concat())
    }

    /// An entry of the `signatures` of an object.
    pub fn sign_object(&self, object: &Value, key_id: &str, excluded: &[&str]) -> Value {
        let members: Object = object.as_object().unwrap().iter().filter(|(name, _)| !excluded.contains(&name.as_str()))
            .map(|(name, value)| (name.clone(), value.clone())).collect();
        json!({
            "keyId": key_id, "algorithm": format!("{}{}", self.algorithm, self.hash),
            "signedData": { "excludedProperties": excluded, "encodings": ["JSON", "JCS", "UTF-8"] },
            "encodings": ["base64"], "value": to_base64(&self.sign(canonical(&Value::Object(members)).as_bytes())),
        })
    }
}
