/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Strict DER decoder for public keys (RFC 5280), ECDSA signatures (RFC 3279)
//! and other structures.

use num_bigint::BigUint;
use num_traits::Zero;

use crate::error::{bail, Result};

pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OBJECT_IDENTIFIER: u8 = 0x06;
pub(crate) const SEQUENCE: u8 = 0x30;

const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

/// The integers of an ECDSA signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdsaSignature {
    pub r: BigUint,
    pub s: BigUint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectPublicKeyInfo {
    pub algorithm_oid: String,
    /// The curve of an elliptic curve key.
    pub parameter_oid: Option<String>,
    pub public_key: Vec<u8>,
}

/// Splits the first element off: its tag, its content and the bytes behind it.
pub fn read(bytes: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let Some((&tag, rest)) = bytes.split_first() else { bail!("Truncated ASN.1 DER element.") };
    let Some((&first, rest)) = rest.split_first() else { bail!("Truncated ASN.1 DER length.") };
    let (length, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            bail!("Unsupported ASN.1 DER length encoding.");
        }
        if rest.len() < count {
            bail!("Truncated ASN.1 DER length.");
        }
        let (length, rest) = rest.split_at(count);
        if length[0] == 0 {
            bail!("Non-minimal ASN.1 DER length encoding.");
        }
        let length = length.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
        if length < 0x80 {
            bail!("Non-minimal ASN.1 DER long-form length.");
        }
        (length as usize, rest)
    };
    if rest.len() < length {
        bail!("Truncated ASN.1 DER value.");
    }
    let (value, rest) = rest.split_at(length);
    Ok((tag, value, rest))
}

pub fn object_identifier(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() {
        bail!("Empty ASN.1 OBJECT IDENTIFIER.");
    }
    let mut components: Vec<u64> = Vec::new();
    let mut rest = bytes.iter();
    while let Some(&first) = rest.next() {
        if first == 0x80 {
            bail!("Non-minimal ASN.1 OBJECT IDENTIFIER subidentifier.");
        }
        let (mut byte, mut value) = (first, u64::from(first & 0x7f));
        while byte & 0x80 != 0 {
            let Some(&next) = rest.next() else { bail!("Truncated ASN.1 OBJECT IDENTIFIER subidentifier.") };
            byte = next;
            value = value << 7 | u64::from(byte & 0x7f);
            if value >= 1 << 53 {
                bail!("ASN.1 OBJECT IDENTIFIER component overflow.");
            }
        }
        if components.is_empty() {
            let arc = (value / 40).min(2);
            components.extend([arc, value - arc * 40]);
        } else {
            components.push(value);
        }
    }
    Ok(components.iter().map(u64::to_string).collect::<Vec<_>>().join("."))
}

/// Reads the elements of a structure one after the other. Every method fails
/// when the next element has another type.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// The tag of the next element.
    pub fn tag(&self) -> Option<u8> {
        self.0.first().copied()
    }

    /// Nothing may follow.
    pub fn done(&self) -> Result<()> {
        if self.0.is_empty() { Ok(()) } else { bail!("Unexpected ASN.1 DER element.") }
    }

    /// The content of the next element.
    pub fn take(&mut self, tag: u8) -> Result<&'a [u8]> {
        let (actual, content, rest) = read(self.0)?;
        if actual != tag {
            bail!("Unexpected ASN.1 DER tag {actual}.");
        }
        self.0 = rest;
        Ok(content)
    }

    /// The next element including its tag and length.
    pub fn take_whole(&mut self, tag: u8) -> Result<&'a [u8]> {
        let before = self.0;
        self.take(tag)?;
        Ok(&before[..before.len() - self.0.len()])
    }

    pub fn group(&mut self, tag: u8) -> Result<Reader<'a>> {
        self.take(tag).map(Reader)
    }

    pub fn sequence(&mut self) -> Result<Reader<'a>> {
        self.group(SEQUENCE)
    }

    /// The last element, which is a structure.
    pub fn only(&mut self, tag: u8) -> Result<Reader<'a>> {
        let inner = self.group(tag)?;
        self.done()?;
        Ok(inner)
    }

    pub fn only_sequence(&mut self) -> Result<Reader<'a>> {
        self.only(SEQUENCE)
    }

    pub fn oid(&mut self) -> Result<String> {
        object_identifier(self.take(OBJECT_IDENTIFIER)?)
    }

    /// A non-negative integer of at most 6 bytes.
    pub fn integer(&mut self, tag: u8) -> Result<u64> {
        match self.take(tag)? {
            [] | [0x80..=0xff, ..] | [0, 0..=0x7f, ..] => bail!("Invalid ASN.1 DER INTEGER."),
            bytes if bytes.len() > 6 => bail!("ASN.1 DER INTEGER is too large."),
            bytes => Ok(bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b))),
        }
    }

    /// The object identifier of an AlgorithmIdentifier without parameters.
    pub fn algorithm(&mut self) -> Result<String> {
        let mut sequence = self.sequence()?;
        let oid = sequence.oid()?;
        if sequence.tag() == Some(NULL) && !sequence.take(NULL)?.is_empty() {
            bail!("Invalid ASN.1 DER NULL.");
        }
        sequence.done()?;
        Ok(oid)
    }
}

pub fn subject_public_key_info(der: &[u8]) -> Result<SubjectPublicKeyInfo> {
    let (tag, outer, trailing) = read(der)?;
    if tag != SEQUENCE {
        bail!("SubjectPublicKeyInfo must start with an ASN.1 SEQUENCE.");
    }
    if !trailing.is_empty() {
        bail!("SubjectPublicKeyInfo contains trailing data.");
    }
    let (tag, algorithm, rest) = read(outer)?;
    if tag != SEQUENCE {
        bail!("SubjectPublicKeyInfo must begin with an AlgorithmIdentifier SEQUENCE.");
    }
    let (tag, oid, parameters) = read(algorithm)?;
    if tag != OBJECT_IDENTIFIER {
        bail!("AlgorithmIdentifier must start with an OBJECT IDENTIFIER.");
    }
    let algorithm_oid = object_identifier(oid)?;
    let mut parameter_oid = None;
    if !parameters.is_empty() {
        let (tag, parameter, trailing) = read(parameters)?;
        if !trailing.is_empty() {
            bail!("AlgorithmIdentifier contains unexpected trailing parameters.");
        }
        match tag {
            OBJECT_IDENTIFIER => parameter_oid = Some(object_identifier(parameter)?),
            NULL if parameter.is_empty() => {}
            _ => bail!("Unsupported AlgorithmIdentifier parameter in SubjectPublicKeyInfo."),
        }
    }
    let (tag, bits, trailing) = read(rest)?;
    if tag != BIT_STRING {
        bail!("SubjectPublicKeyInfo must contain a BIT STRING.");
    }
    if !trailing.is_empty() {
        bail!("SubjectPublicKeyInfo contains trailing fields.");
    }
    match bits.split_first() {
        None => bail!("SubjectPublicKeyInfo BIT STRING is empty."),
        Some((&unused, _)) if unused != 0 => bail!("SubjectPublicKeyInfo BIT STRING has unused bits."),
        Some((_, [])) => bail!("SubjectPublicKeyInfo contains no key material."),
        Some((_, key)) => Ok(SubjectPublicKeyInfo { algorithm_oid, parameter_oid, public_key: key.to_vec() }),
    }
}

fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len().to_be_bytes();
    let length = &length[length.iter().take_while(|b| **b == 0).count()..];
    let mut out = vec![tag];
    match length {
        [] => out.push(0),
        [short] if *short < 0x80 => out.push(*short),
        long => {
            out.push(0x80 | long.len() as u8);
            out.extend(long);
        }
    }
    out.extend(content);
    out
}

/// `oid` has to be a valid object identifier in dotted notation.
fn encode_object_identifier(oid: &str) -> Vec<u8> {
    let mut arcs = oid.split('.').map(|arc| arc.parse::<u64>().unwrap_or(0));
    // The first two arcs share one number.
    let first = arcs.next().unwrap_or(0) * 40 + arcs.next().unwrap_or(0);
    let mut content = Vec::new();
    for arc in std::iter::once(first).chain(arcs) {
        let groups = (64 - arc.leading_zeros()).div_ceil(7).max(1);
        content.extend((0..groups).rev().map(|i| (arc >> (7 * i)) as u8 & 0x7f | if i > 0 { 0x80 } else { 0 }));
    }
    element(OBJECT_IDENTIFIER, &content)
}

/// The DER form of a key that is given as plain bytes.
pub fn encode_public_key_info(algorithm: &str, parameter: Option<&str>, public_key: &[u8]) -> Vec<u8> {
    let mut identifier = encode_object_identifier(algorithm);
    identifier.extend(parameter.map(encode_object_identifier).unwrap_or_default());
    element(SEQUENCE, &[element(SEQUENCE, &identifier), element(BIT_STRING, &[&[0], public_key].concat())].concat())
}

/// As [`encode_public_key_info`] for a point of a named elliptic curve.
pub fn encode_ec_public_key_info(curve: &str, point: &[u8]) -> Vec<u8> {
    encode_public_key_info(EC_PUBLIC_KEY, Some(curve), point)
}

/// The key of a SubjectPublicKeyInfo that is not on an elliptic curve in
/// Weierstrass form. `None` for elliptic curves and for everything broken.
pub(crate) fn raw_key_material(der: &[u8]) -> Option<Vec<u8>> {
    let content = |bytes, expected| match read(bytes) {
        Ok((tag, content, rest)) if tag == expected => Some((content, rest)),
        _ => None,
    };
    let (info, _) = content(der, SEQUENCE)?;
    let (algorithm, rest) = content(info, SEQUENCE)?;
    let (oid, _) = content(algorithm, OBJECT_IDENTIFIER)?;
    let (bits, _) = content(rest, BIT_STRING)?;
    match bits.split_first()? {
        (0, key) if object_identifier(oid).ok()? != EC_PUBLIC_KEY => Some(key.to_vec()),
        _ => None,
    }
}

fn positive_integer(bytes: &[u8]) -> Result<BigUint> {
    match bytes {
        [] => bail!("Empty ASN.1 DER INTEGER."),
        [first, ..] if first & 0x80 != 0 => bail!("Negative ASN.1 DER INTEGER is not valid for ECDSA."),
        [0, second, ..] if second & 0x80 == 0 => bail!("Non-minimal ASN.1 DER INTEGER encoding."),
        _ => {}
    }
    let value = BigUint::from_bytes_be(bytes);
    if value.is_zero() {
        bail!("ECDSA signature integer must be strictly positive.");
    }
    Ok(value)
}

pub fn ecdsa_signature(der: &[u8]) -> Result<EcdsaSignature> {
    let (tag, outer, trailing) = read(der)?;
    if tag != SEQUENCE {
        bail!("ECDSA signature must start with an ASN.1 SEQUENCE.");
    }
    if !trailing.is_empty() {
        bail!("ECDSA signature contains trailing data.");
    }
    let (tag, r, rest) = read(outer)?;
    if tag != INTEGER {
        bail!("ECDSA signature must start with an INTEGER r.");
    }
    let (tag, s, trailing) = read(rest)?;
    if tag != INTEGER {
        bail!("ECDSA signature must contain an INTEGER s.");
    }
    if !trailing.is_empty() {
        bail!("ECDSA signature contains trailing fields.");
    }
    Ok(EcdsaSignature { r: positive_integer(r)?, s: positive_integer(s)? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::from_hex;

    #[test]
    fn object_identifiers() {
        assert_eq!(object_identifier(&from_hex("2a8648ce3d030107").unwrap()).unwrap(), "1.2.840.10045.3.1.7");
        assert_eq!(object_identifier(&from_hex("2b65 70").unwrap()).unwrap(), "1.3.101.112");
        assert_eq!(object_identifier(&from_hex("883703").unwrap()).unwrap(), "2.999.3");
        for bad in ["", "80", "2a80", "2a86"] {
            assert!(object_identifier(&from_hex(bad).unwrap()).is_err(), "{bad}");
        }
    }

    #[test]
    fn public_keys_round_trip() {
        for length in [1, 65, 133, 1312, 70_000] {
            let key = vec![4; length];
            let der = encode_ec_public_key_info("1.3.36.3.3.2.8.1.1.11", &key);
            let info = subject_public_key_info(&der).unwrap();
            assert_eq!((info.parameter_oid.as_deref(), &info.public_key), (Some("1.3.36.3.3.2.8.1.1.11"), &key));
            assert_eq!(raw_key_material(&der), None);
        }
        let der = encode_public_key_info("2.16.840.1.101.3.4.3.17", None, &[1, 2]);
        assert_eq!(subject_public_key_info(&der).unwrap().algorithm_oid, "2.16.840.1.101.3.4.3.17");
        assert_eq!(raw_key_material(&der), Some(vec![1, 2]));
    }

    #[test]
    fn signatures_must_be_minimal() {
        assert!(ecdsa_signature(&from_hex("3006020101020101").unwrap()).is_ok());
        assert!(ecdsa_signature(&from_hex("300702020081020101").unwrap()).is_ok());
        for bad in ["30070202000102010100", "3007020200010201 01", "3006020100020101", "3006020181020101", "308106020101020101", "3080"] {
            assert!(ecdsa_signature(&from_hex(bad).unwrap()).is_err(), "{bad}");
        }
    }
}
