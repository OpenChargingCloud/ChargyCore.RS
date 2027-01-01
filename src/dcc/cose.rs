/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The signatures of a binary certificate: COSE_Sign (RFC 9052) with the
//! certificates of RFC 9360.

use metrological_cbor::CborValue;
use vanaheimr_cose::CoseSign;

use super::keys::{certificate_key, Algorithm, Key};
use super::mcbor::{decode, translate, SELF_DESCRIBED};
use super::signature::{check_all, invalid, Attempts, Failure, Keys, Outcome, SignaturePolicy, MAX_SIGNATURES};
use crate::bytes::{sha256, sha384, sha512};
use crate::error::{bail, Result};

const COSE_SIGN: u64 = 98;
const MEDIA_TYPE: &str = "application/vnd.ptb.dcc+cbor";

const ALGORITHM: i64 = 1;
const CRITICAL: i64 = 2;
const CONTENT_TYPE: i64 = 3;
const KEY_ID: i64 = 4;
const CHAIN: i64 = 33;
const THUMBPRINT: i64 = 34;

/// This one may be stated by its name as well.
const COMPOSITE: i64 = -58;

/// The algorithms with a number of their own. One number stands for both Edwards curves.
const NUMBERS: [(i64, &str); 15] = [
    (-7, "p256"), (-35, "p384"), (-36, "p521"), (-8, "ed25519"), (-8, "ed448"),
    (-257, "rsa-sha256"), (-258, "rsa-sha384"), (-259, "rsa-sha512"),
    (-37, "sha256-rsa-MGF1"), (-38, "sha384-rsa-MGF1"), (-39, "sha512-rsa-MGF1"),
    (-48, "ml-dsa-44"), (-49, "ml-dsa-65"), (-50, "ml-dsa-87"), (COMPOSITE, "mldsa44-ed25519-sha512"),
];

struct Headers<'a>(&'a [(CborValue, CborValue)]);

impl<'a> Headers<'a> {
    fn read(value: &'a CborValue) -> Result<Self> {
        match value {
            CborValue::Map(entries) => Ok(Self(entries)),
            _ => bail!("COSE headers are a map"),
        }
    }

    fn get(&self, label: i64) -> Option<&'a CborValue> {
        self.0.iter().find(|(key, _)| matches!(key, CborValue::Int(key) if key.to_i64() == Some(label))).map(|(_, value)| value)
    }

    fn named(&self, label: &str) -> Option<&'a CborValue> {
        self.0.iter().find(|(key, _)| matches!(key, CborValue::Text(key) if key == label)).map(|(_, value)| value)
    }

    /// Nothing that changes the meaning, and no algorithm which is not protected.
    fn check(&self, unprotected: &Self) -> Result<()> {
        if self.get(CRITICAL).is_some() || unprotected.get(CRITICAL).is_some() {
            bail!("Unsupported critical COSE header");
        }
        if unprotected.get(ALGORITHM).is_some() || unprotected.named("alg").is_some() {
            bail!("The algorithm in the COSE header is not protected");
        }
        Ok(())
    }
}

/// A signed certificate.
struct Envelope {
    protected: Vec<u8>,
    headers: CborValue,
    unprotected: CborValue,
    payload: Vec<u8>,
    signatures: Vec<CborValue>,
}

/// `None` when the certificate is not signed this way.
fn open(root: CborValue) -> Result<Option<Envelope>> {
    let root = match root {
        CborValue::Tag(SELF_DESCRIBED, inner) => *inner,
        root => root,
    };
    let CborValue::Tag(COSE_SIGN, content) = root else { return Ok(None) };
    let CborValue::Array(parts) = *content else { bail!("Malformed COSE_Sign structure") };
    let Ok(parts) = <[_; 4]>::try_from(parts) else { bail!("Malformed COSE_Sign structure") };
    let [CborValue::Bytes(protected), unprotected, CborValue::Bytes(payload), CborValue::Array(signatures)] = parts else {
        bail!("Malformed COSE_Sign structure")
    };
    if signatures.is_empty() || signatures.len() > MAX_SIGNATURES {
        bail!("COSE_Sign contains no or too many signatures");
    }
    let headers = decode(&protected)?;
    Headers::read(&unprotected)?;
    if !matches!(Headers::read(&headers)?.get(CONTENT_TYPE), Some(CborValue::Text(media_type)) if media_type == MEDIA_TYPE) {
        bail!("Invalid content type of COSE_Sign");
    }
    Ok(Some(Envelope { protected, headers, unprotected, payload, signatures }))
}

/// The certificate within its signatures, if it is signed this way.
pub fn payload(root: CborValue) -> Result<Option<Vec<u8>>> {
    Ok(open(root)?.map(|envelope| envelope.payload))
}

fn algorithms(value: Option<&CborValue>) -> Result<Vec<&'static Algorithm>> {
    let names: Vec<&str> = match value {
        Some(CborValue::Int(number)) => NUMBERS.iter().filter(|(id, _)| number.to_i64() == Some(*id)).map(|(_, name)| *name).collect(),
        Some(CborValue::Text(name)) if !NUMBERS.iter().any(|(id, other)| other == name && *id != COMPOSITE) => vec![name],
        _ => bail!("Missing or unsupported COSE algorithm"),
    };
    let found: Vec<_> = Algorithm::all().filter(|algorithm| names.contains(&algorithm.id)).collect();
    if found.is_empty() {
        bail!("Unsupported COSE algorithm");
    }
    Ok(found)
}

/// The public keys which come with a signature.
#[derive(Default)]
struct Enclosed {
    key: Option<Vec<u8>>,
    /// Whether it is the one of a certificate, which has to be the signer's.
    is_certified: bool,
}

fn bytes(value: &CborValue) -> Result<&[u8]> {
    match value {
        CborValue::Bytes(bytes) if !bytes.is_empty() => Ok(bytes),
        _ => bail!("Expected bytes in a COSE header"),
    }
}

fn enclosed(protected: &Headers<'_>, unprotected: &Headers<'_>, algorithm: &Algorithm) -> Result<Enclosed> {
    let key = unprotected.named("spki").map(bytes).transpose()?;
    let (bound, thumbprint) = (protected.get(CHAIN), protected.get(THUMBPRINT));
    if unprotected.get(THUMBPRINT).is_some() || bound.is_some() && unprotected.get(CHAIN).is_some() {
        bail!("The certificate of the signer is stated twice or not protected");
    }
    let Some(chain) = bound.or_else(|| unprotected.get(CHAIN)) else {
        if thumbprint.is_some() {
            bail!("The certificate of the signer is missing");
        }
        return Ok(Enclosed { key: key.map(<[u8]>::to_vec), is_certified: false });
    };
    if algorithm.id.starts_with("hash-ml-dsa-") {
        bail!("HashML-DSA is not allowed in certificates");
    }
    if bound.is_none() && thumbprint.is_none() {
        bail!("The certificate of the signer is not protected");
    }
    let chain = match chain {
        CborValue::Array(chain) => chain.iter().map(bytes).collect::<Result<Vec<_>>>()?,
        single => vec![bytes(single)?],
    };
    let Some(leaf) = chain.first() else { bail!("The chain of certificates is empty") };
    let subject = certificate_key(leaf)?;
    for certificate in &chain[1..] {
        certificate_key(certificate)?;
    }
    if let Some(thumbprint) = thumbprint {
        let is_same = match thumbprint {
            CborValue::Array(parts) => match &parts[..] {
                [CborValue::Int(hash), CborValue::Bytes(value)] => match hash.to_i64() {
                    Some(-16) => *value == sha256(leaf),
                    Some(-43) => *value == sha384(leaf),
                    Some(-44) => *value == sha512(leaf),
                    _ => false,
                },
                _ => false,
            },
            _ => false,
        };
        if !is_same {
            bail!("The thumbprint does not belong to the certificate of the signer");
        }
    }
    if key.is_some_and(|key| key != subject) {
        bail!("The certificate of the signer belongs to another key");
    }
    Ok(Enclosed { key: Some(subject.to_vec()), is_certified: true })
}

fn check(envelope: &Envelope, signature: &CborValue, keys: Keys<'_>, attempts: &mut Attempts)
    -> std::result::Result<&'static Algorithm, Failure> {
    let CborValue::Array(parts) = signature else { return invalid("Malformed COSE_Signature") };
    let [CborValue::Bytes(protected), unprotected, CborValue::Bytes(signature)] = &parts[..] else {
        return invalid("Malformed COSE_Signature");
    };
    let headers = if protected.is_empty() { CborValue::Map(Vec::new()) } else { decode(protected)? };
    let (headers, unprotected) = (Headers::read(&headers)?, Headers::read(unprotected)?);
    headers.check(&unprotected)?;
    if headers.get(KEY_ID).is_some_and(|id| !matches!(id, CborValue::Bytes(_))) {
        return invalid("The key ID of a COSE_Signature is a byte string");
    }
    let mut candidates = algorithms(headers.get(ALGORITHM))?;
    let enclosed = enclosed(&headers, &unprotected, candidates[0])?;
    if candidates.len() > 1 {
        let (name, length) = match signature.len() {
            64 => ("ed25519", 44),
            114 => ("ed448", 69),
            _ => return invalid("Invalid length of an EdDSA signature"),
        };
        if enclosed.key.as_ref().is_some_and(|key| key.len() != length) {
            return invalid("The public key does not match the length of the EdDSA signature");
        }
        candidates.retain(|algorithm| algorithm.id == name);
    }
    let Some(&algorithm) = candidates.first() else { return invalid("Unsupported COSE algorithm") };
    let Ok(message) = CoseSign::to_be_signed_bytes(&envelope.protected, protected, &envelope.payload, None) else {
        return invalid("The signed data can not be encoded");
    };
    let enclosed_key = enclosed.key.as_deref();
    let matched = match keys {
        Keys::Embedded => {
            let Some(key) = enclosed_key else { return Err(Failure::NoEmbeddedKey) };
            let key = Key::from_spki(algorithm, key)?;
            attempts.first_match(std::iter::once(&key), &message, signature)?.spki()
        }
        Keys::Trusted(keys) => {
            // The stated key is tried first, as the number of attempts is limited.
            let is_stated = |key: &Key| Some(key.spki().as_slice()) == enclosed_key;
            let mut keys: Vec<_> = keys.iter().filter(|key| key.algorithm == algorithm).collect();
            keys.sort_by_key(|key| !is_stated(key));
            attempts.first_match(keys.into_iter(), &message, signature)?.spki()
        }
    };
    if enclosed.is_certified && Some(matched.as_slice()) != enclosed_key {
        return invalid("The certificate of the signer belongs to another key");
    }
    Ok(algorithm)
}

/// Verifies all signatures of a binary certificate.
pub fn verify(data: &[u8], keys: Keys<'_>, policy: SignaturePolicy) -> Outcome {
    let checked = (|| {
        let Some(envelope) = open(decode(data)?)? else { return invalid("The certificate has no COSE_Sign signature") };
        let (headers, unprotected) = (Headers::read(&envelope.headers)?, Headers::read(&envelope.unprotected)?);
        headers.check(&unprotected)?;
        let is_stated = |label| headers.get(label).or(unprotected.get(label)).is_some();
        if headers.get(ALGORITHM).is_some() || is_stated(CHAIN) || is_stated(THUMBPRINT) {
            return invalid("Algorithms and certificates belong to the individual signatures");
        }
        translate(&envelope.payload)?;
        Ok(check_all(&envelope.signatures, policy, |signature, attempts| check(&envelope, signature, keys, attempts)))
    })();
    checked.unwrap_or_else(Outcome::from)
}
