/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The signature algorithms of calibration certificates and their keys.

use fips204::traits::{SerDes, Verifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87, pre_hash};
use vanaheimr_cose::hash::DigestAlgorithm;
use vanaheimr_cose::mldsa::{mldsa_verify, MldsaParam};
use vanaheimr_cose::rsa::{rsa_verify, RsaPublicKey, RsaScheme};

use super::slh_dsa::{shake256, Parameters};
use crate::bytes::{from_base64, from_hex, sha256, sha384, sha512, to_base64};
use crate::crypto::{der, Curve, PublicKey, RawAlgorithm, Signature};
use crate::error::{bail, Result};

#[derive(Debug, Clone, Copy, PartialEq)]
enum Classic {
    Ecdsa(Curve),
    Edwards(RawAlgorithm),
    Rsa(DigestAlgorithm, RsaScheme),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Classic(Classic),
    MlDsa(RawAlgorithm),
    /// ML-DSA together with a classic algorithm. An RSA key has this many bits.
    Composite(MldsaParam, Classic, usize),
    HashMlDsa(MldsaParam),
    SlhDsa,
}

/// How well an algorithm resists quantum computers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Family {
    Classic,
    PostQuantum,
    /// Both at once.
    Composite,
}

#[derive(Debug, PartialEq)]
pub struct Algorithm {
    pub id: &'static str,
    /// The last number of the object identifier, for those that belong to a
    /// common arc.
    arc: u8,
    kind: Kind,
}

const P256: Classic = Classic::Ecdsa(Curve::Secp256r1);
const P384: Classic = Classic::Ecdsa(Curve::Secp384r1);
const P521: Classic = Classic::Ecdsa(Curve::Secp521r1);
const BP256: Classic = Classic::Ecdsa(Curve::BrainpoolP256r1);
const BP384: Classic = Classic::Ecdsa(Curve::BrainpoolP384r1);
const ED25519: Classic = Classic::Edwards(RawAlgorithm::Ed25519);
const ED448: Classic = Classic::Edwards(RawAlgorithm::Ed448);
const PSS256: Classic = Classic::Rsa(DigestAlgorithm::Sha256, RsaScheme::Pss);
const PSS384: Classic = Classic::Rsa(DigestAlgorithm::Sha384, RsaScheme::Pss);
const PSS512: Classic = Classic::Rsa(DigestAlgorithm::Sha512, RsaScheme::Pss);
const PKCS256: Classic = Classic::Rsa(DigestAlgorithm::Sha256, RsaScheme::Pkcs1);
const PKCS384: Classic = Classic::Rsa(DigestAlgorithm::Sha384, RsaScheme::Pkcs1);
const PKCS512: Classic = Classic::Rsa(DigestAlgorithm::Sha512, RsaScheme::Pkcs1);

const fn classic(id: &'static str, kind: Classic) -> Algorithm {
    Algorithm { id, arc: 0, kind: Kind::Classic(kind) }
}

const fn ml_dsa(id: &'static str, arc: u8, kind: RawAlgorithm) -> Algorithm {
    Algorithm { id, arc, kind: Kind::MlDsa(kind) }
}

const fn composite(id: &'static str, arc: u8, param: MldsaParam, classic: Classic, bits: usize) -> Algorithm {
    Algorithm { id, arc, kind: Kind::Composite(param, classic, bits) }
}

const fn hash_ml_dsa(id: &'static str, arc: u8, param: MldsaParam) -> Algorithm {
    Algorithm { id, arc, kind: Kind::HashMlDsa(param) }
}

const fn slh_dsa(id: &'static str, arc: u8) -> Algorithm {
    Algorithm { id, arc, kind: Kind::SlhDsa }
}

use MldsaParam::{MlDsa44, MlDsa65, MlDsa87};

static ALGORITHMS: [Algorithm; 59] = [
    classic("p256", P256),
    classic("p384", P384),
    classic("p521", P521),
    classic("ed25519", ED25519),
    classic("ed448", ED448),
    classic("rsa-sha256", PKCS256),
    classic("rsa-sha384", PKCS384),
    classic("rsa-sha512", PKCS512),
    classic("sha256-rsa-MGF1", PSS256),
    classic("sha384-rsa-MGF1", PSS384),
    classic("sha512-rsa-MGF1", PSS512),
    ml_dsa("ml-dsa-44", 17, RawAlgorithm::MlDsa44),
    ml_dsa("ml-dsa-65", 18, RawAlgorithm::MlDsa65),
    ml_dsa("ml-dsa-87", 19, RawAlgorithm::MlDsa87),
    composite("mldsa44-rsa2048-pss-sha256", 37, MlDsa44, PSS256, 2048),
    composite("mldsa44-rsa2048-pkcs15-sha256", 38, MlDsa44, PKCS256, 2048),
    composite("mldsa44-ed25519-sha512", 39, MlDsa44, ED25519, 0),
    composite("mldsa44-ecdsa-p256-sha256", 40, MlDsa44, P256, 0),
    composite("mldsa65-rsa3072-pss-sha512", 41, MlDsa65, PSS256, 3072),
    composite("mldsa65-rsa3072-pkcs15-sha512", 42, MlDsa65, PKCS256, 3072),
    composite("mldsa65-rsa4096-pss-sha512", 43, MlDsa65, PSS384, 4096),
    composite("mldsa65-rsa4096-pkcs15-sha512", 44, MlDsa65, PKCS384, 4096),
    composite("mldsa65-ecdsa-p256-sha512", 45, MlDsa65, P256, 0),
    composite("mldsa65-ecdsa-p384-sha512", 46, MlDsa65, P384, 0),
    composite("mldsa65-ecdsa-brainpoolp256r1-sha512", 47, MlDsa65, BP256, 0),
    composite("mldsa65-ed25519-sha512", 48, MlDsa65, ED25519, 0),
    composite("mldsa87-ecdsa-p384-sha512", 49, MlDsa87, P384, 0),
    composite("mldsa87-ecdsa-brainpoolp384r1-sha512", 50, MlDsa87, BP384, 0),
    composite("mldsa87-rsa3072-pss-sha512", 52, MlDsa87, PSS256, 3072),
    composite("mldsa87-rsa4096-pss-sha512", 53, MlDsa87, PSS384, 4096),
    composite("mldsa87-ecdsa-p521-sha512", 54, MlDsa87, P521, 0),
    composite("mldsa87-ed448-shake256", 51, MlDsa87, ED448, 0),
    slh_dsa("slh-dsa-sha2-128s", 20),
    slh_dsa("slh-dsa-sha2-128f", 21),
    slh_dsa("slh-dsa-sha2-192s", 22),
    slh_dsa("slh-dsa-sha2-192f", 23),
    slh_dsa("slh-dsa-sha2-256s", 24),
    slh_dsa("slh-dsa-sha2-256f", 25),
    slh_dsa("slh-dsa-shake-128s", 26),
    slh_dsa("slh-dsa-shake-128f", 27),
    slh_dsa("slh-dsa-shake-192s", 28),
    slh_dsa("slh-dsa-shake-192f", 29),
    slh_dsa("slh-dsa-shake-256s", 30),
    slh_dsa("slh-dsa-shake-256f", 31),
    hash_ml_dsa("hash-ml-dsa-44-with-sha512", 32, MlDsa44),
    hash_ml_dsa("hash-ml-dsa-65-with-sha512", 33, MlDsa65),
    hash_ml_dsa("hash-ml-dsa-87-with-sha512", 34, MlDsa87),
    slh_dsa("hash-slh-dsa-sha2-128s-with-sha256", 35),
    slh_dsa("hash-slh-dsa-sha2-128f-with-sha256", 36),
    slh_dsa("hash-slh-dsa-sha2-192s-with-sha512", 37),
    slh_dsa("hash-slh-dsa-sha2-192f-with-sha512", 38),
    slh_dsa("hash-slh-dsa-sha2-256s-with-sha512", 39),
    slh_dsa("hash-slh-dsa-sha2-256f-with-sha512", 40),
    slh_dsa("hash-slh-dsa-shake-128s-with-shake128", 41),
    slh_dsa("hash-slh-dsa-shake-128f-with-shake128", 42),
    slh_dsa("hash-slh-dsa-shake-192s-with-shake256", 43),
    slh_dsa("hash-slh-dsa-shake-192f-with-shake256", 44),
    slh_dsa("hash-slh-dsa-shake-256s-with-shake256", 45),
    slh_dsa("hash-slh-dsa-shake-256f-with-shake256", 46),
];

impl Algorithm {
    pub fn all() -> impl Iterator<Item = &'static Self> {
        ALGORITHMS.iter()
    }

    pub fn from_id(id: &str) -> Option<&'static Self> {
        Self::all().find(|algorithm| algorithm.id == id)
    }

    /// For the algorithms of `Kind::SlhDsa`.
    fn slh_dsa(&self) -> Option<Parameters> {
        let name = self.id.trim_start_matches("hash-").strip_prefix("slh-dsa-")?;
        Parameters::from_name(name.split("-with-").next()?)
    }

    pub fn family(&self) -> Family {
        match self.kind {
            Kind::Classic(_) => Family::Classic,
            _ if self.id.starts_with("mldsa") => Family::Composite,
            _ => Family::PostQuantum,
        }
    }

    /// The identifier in an XML signature.
    pub fn uri(&self) -> String {
        let id = self.id;
        match self.kind {
            Kind::Classic(Classic::Ecdsa(curve)) => {
                let bits = match curve { Curve::Secp256r1 => 256, Curve::Secp384r1 => 384, _ => 512 };
                format!("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha{bits}")
            }
            Kind::Classic(Classic::Edwards(_)) => format!("http://www.w3.org/2021/04/xmldsig-more#eddsa-{id}"),
            Kind::Classic(Classic::Rsa(_, RsaScheme::Pss)) => format!("http://www.w3.org/2007/05/xmldsig-more#{id}"),
            Kind::Classic(_) => format!("http://www.w3.org/2001/04/xmldsig-more#{id}"),
            _ if id.starts_with("hash-") => format!("urn:oid:2.16.840.1.101.3.4.3.{}", self.arc),
            _ => format!("http://www.w3.org/2026/08/xmldsig-more#{id}"),
        }
    }

    /// The hash of the document within an XML signature, as the identifier of
    /// its algorithm and in Base64.
    pub fn digest(&self, data: &[u8]) -> (&'static str, String) {
        let is_classic = self.family() == Family::Classic;
        if self.id == "p384" || self.id.contains("sha384") {
            ("http://www.w3.org/2001/04/xmldsig-more#sha384", to_base64(&sha384(data)))
        } else if matches!(self.id, "p256" | "ed25519" | "ml-dsa-44") || is_classic && self.id.contains("sha256") {
            ("http://www.w3.org/2001/04/xmlenc#sha256", to_base64(&sha256(data)))
        } else {
            ("http://www.w3.org/2001/04/xmlenc#sha512", to_base64(&sha512(data)))
        }
    }

    /// The `AlgorithmIdentifier` of its public keys in hexadecimal notation.
    fn identifier(&self) -> String {
        match self.kind {
            Kind::Classic(Classic::Ecdsa(Curve::Secp256r1)) => "301306072a8648ce3d020106082a8648ce3d030107".into(),
            Kind::Classic(Classic::Ecdsa(Curve::Secp384r1)) => "301006072a8648ce3d020106052b81040022".into(),
            Kind::Classic(Classic::Ecdsa(_)) => "301006072a8648ce3d020106052b81040023".into(),
            Kind::Classic(Classic::Edwards(RawAlgorithm::Ed25519)) => "300506032b6570".into(),
            Kind::Classic(Classic::Edwards(_)) => "300506032b6571".into(),
            Kind::Classic(Classic::Rsa(..)) => "300d06092a864886f70d0101010500".into(),
            _ if self.family() == Family::Composite => format!("300a06082b060105050706{:02x}", self.arc),
            _ => format!("300b06096086480165030403{:02x}", self.arc),
        }
    }

    /// The separator of a composite signature: `COMPSIG-MLDSA44-Ed25519-SHA512`.
    fn label(&self) -> String {
        let parts = self.id.split('-').map(|part| match part {
            "ed25519" => "Ed25519".into(),
            "ed448" => "Ed448".into(),
            "brainpoolp256r1" => "BP256".into(),
            "brainpoolp384r1" => "BP384".into(),
            other => other.to_uppercase(),
        });
        std::iter::once("COMPSIG".to_string()).chain(parts).collect::<Vec<_>>().join("-")
    }
}

/// A public key for one algorithm.
#[derive(Debug, Clone, PartialEq)]
pub struct Key {
    pub algorithm: &'static Algorithm,
    raw: Vec<u8>,
}

fn rsa_key(der: &[u8]) -> Result<(RsaPublicKey, usize)> {
    let (0x30, body, []) = der::read(der)? else { bail!("Invalid RSA key") };
    let (2, n, rest) = der::read(body)? else { bail!("Invalid RSA key") };
    let (2, e, []) = der::read(rest)? else { bail!("Invalid RSA key") };
    let unsigned = |bytes: &[u8]| match bytes {
        [0, rest @ ..] => rest.to_vec(),
        _ => bytes.to_vec(),
    };
    let key = RsaPublicKey { n: unsigned(n), e: unsigned(e) };
    let bits = key.n.len() * 8 - key.n.first().map_or(0, |first| first.leading_zeros() as usize);
    // Larger numbers would only cost time.
    if !(2048..=16384).contains(&bits) || key.e.len() > 8 || n[0] & 0x80 != 0 || e.first().is_none_or(|b| b & 0x80 != 0) {
        bail!("Invalid size of an RSA key");
    }
    Ok((key, bits))
}

impl Classic {
    /// `bits` is the size an RSA key must have, or 0 for any.
    fn check(self, key: &[u8], bits: usize) -> Result<()> {
        match self {
            Self::Ecdsa(curve) if key.len() == 2 * curve.field_size() + 1 && key[0] == 4 => {
                PublicKey::from_bytes(curve, key)?.validated()?;
            }
            Self::Edwards(algorithm) if algorithm.is_valid_public_key(key) => {}
            Self::Rsa(..) if bits == 0 || rsa_key(key)?.1 == bits => {
                rsa_key(key)?;
            }
            _ => bail!("Invalid public key"),
        }
        Ok(())
    }

    /// The signatures of elliptic curves are DER encoded within a composite.
    fn verify(self, message: &[u8], signature: &[u8], key: &[u8], is_der: bool) -> bool {
        match self {
            Self::Ecdsa(curve) => {
                let signature = if is_der {
                    Signature::from_der(signature)
                } else if signature.len() == 2 * curve.order_size() {
                    Signature::from_bytes(curve, signature)
                } else {
                    return false;
                };
                let hash = match curve.field_size() { 32 => sha256(message), 48 => sha384(message), _ => sha512(message) };
                let key = PublicKey::from_bytes(curve, key).and_then(PublicKey::validated);
                matches!((key, signature), (Ok(key), Ok(signature)) if key.verify(&hash, &signature))
            }
            Self::Edwards(algorithm) => algorithm.verify(message, signature, key),
            Self::Rsa(hash, scheme) => {
                rsa_key(key).is_ok_and(|(key, _)| rsa_verify(hash, scheme, &key, message, signature).unwrap_or(false))
            }
        }
    }
}

impl Key {
    /// The plain key without a statement about its algorithm.
    pub fn from_raw(algorithm: &'static Algorithm, raw: &[u8]) -> Result<Self> {
        match algorithm.kind {
            Kind::Classic(classic) => classic.check(raw, 0)?,
            Kind::MlDsa(ml_dsa) if raw.len() == ml_dsa.public_key_size() => {}
            Kind::Composite(param, classic, bits) if raw.len() > param.public_key_size() => {
                classic.check(&raw[param.public_key_size()..], bits)?;
            }
            Kind::HashMlDsa(param) if raw.len() == param.public_key_size() => {}
            Kind::SlhDsa if algorithm.slh_dsa().is_some_and(|parameters| raw.len() == parameters.public_key_size()) => {}
            _ => bail!("Invalid public key"),
        }
        Ok(Self { algorithm, raw: raw.to_vec() })
    }

    /// A `SubjectPublicKeyInfo`, which must be meant for the algorithm.
    pub fn from_spki(algorithm: &'static Algorithm, spki: &[u8]) -> Result<Self> {
        let identifier = from_hex(&algorithm.identifier())?;
        let (0x30, body, []) = der::read(spki)? else { bail!("Invalid public key") };
        let Some(rest) = body.strip_prefix(identifier.as_slice()) else { bail!("The public key is not meant for '{}'", algorithm.id) };
        let (3, [0, raw @ ..], []) = der::read(rest)? else { bail!("Invalid public key") };
        Self::from_raw(algorithm, raw)
    }

    /// A public key or the one of a certificate in PEM notation.
    pub fn from_pem(algorithm: &'static Algorithm, pem: &str) -> Result<Self> {
        let body = |label: &str| {
            let text = pem.trim().strip_prefix(&format!("-----BEGIN {label}-----"))?;
            text.strip_suffix(&format!("-----END {label}-----"))
        };
        match (body("PUBLIC KEY"), body("CERTIFICATE")) {
            (Some(key), _) => Self::from_spki(algorithm, &strict_base64(key)?),
            (_, Some(certificate)) => Self::from_spki(algorithm, certificate_key(&strict_base64(certificate)?)?),
            _ => bail!("The PEM text contains no public key"),
        }
    }

    pub fn spki(&self) -> Vec<u8> {
        let identifier = from_hex(&self.algorithm.identifier()).unwrap_or_default();
        let key = tlv(3, &[&[0], self.raw.as_slice()].concat());
        tlv(0x30, &[identifier, key].concat())
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self.algorithm.kind {
            Kind::Classic(classic) => classic.verify(message, signature, &self.raw, false),
            Kind::MlDsa(ml_dsa) => ml_dsa.verify(message, signature, &self.raw),
            Kind::Composite(param, classic, _) => {
                let (Some((first, second)), Some((first_key, second_key))) =
                    (signature.split_at_checked(param.signature_size()), self.raw.split_at_checked(param.public_key_size()))
                    else { return false };
                let hash = match self.algorithm.id.rsplit('-').next() {
                    Some("sha256") => sha256(message),
                    Some("shake256") => shake256(&[message], 64),
                    _ => sha512(message),
                };
                let label = self.algorithm.label();
                // The zero is the length of a context, which certificates do not have.
                let message = [b"CompositeAlgorithmSignatures2025", label.as_bytes(), &[0], &hash].concat();
                mldsa_verify(param, first, &message, first_key, label.as_bytes()).unwrap_or(false)
                    && classic.verify(&message, second, second_key, true)
            }
            Kind::HashMlDsa(param) => match param {
                MlDsa44 => verify_hash::<ml_dsa_44::PublicKey>(message, signature, &self.raw),
                MlDsa65 => verify_hash::<ml_dsa_65::PublicKey>(message, signature, &self.raw),
                MlDsa87 => verify_hash::<ml_dsa_87::PublicKey>(message, signature, &self.raw),
            },
            Kind::SlhDsa => {
                let is_prehashed = self.algorithm.id.starts_with("hash-");
                self.algorithm.slh_dsa().is_some_and(|parameters| parameters.verify(message, signature, &self.raw, is_prehashed))
            }
        }
    }
}

/// HashML-DSA with SHA-512 and without a context.
fn verify_hash<K: Verifier + SerDes>(message: &[u8], signature: &[u8], key: &[u8]) -> bool
where
    K::ByteArray: for<'a> TryFrom<&'a [u8]>,
    K::Signature: for<'a> TryFrom<&'a [u8]>,
{
    let (Ok(key), Ok(signature)) = (key.try_into(), signature.try_into()) else { return false };
    K::try_from_bytes(key).is_ok_and(|key| key.hash_verify(&sha512(message), &signature, &[], &pre_hash::SHA2_512))
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let length: Vec<u8> = value.len().to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
    let mut out = vec![tag];
    if value.len() >= 128 {
        out.push(0x80 | length.len() as u8);
    }
    out.extend(if length.is_empty() { &[0] } else { length.as_slice() });
    out.extend(value);
    out
}

/// The `SubjectPublicKeyInfo` of an X.509 certificate.
pub fn certificate_key(certificate: &[u8]) -> Result<&[u8]> {
    let (0x30, body, []) = der::read(certificate)? else { bail!("Invalid certificate") };
    let (0x30, mut fields, rest) = der::read(body)? else { bail!("Invalid certificate") };
    let (0x30, _, rest) = der::read(rest)? else { bail!("Invalid certificate") };
    let (3, _, []) = der::read(rest)? else { bail!("Invalid certificate") };
    if let (0xA0, _, rest) = der::read(fields)? {
        fields = rest;
    }
    // Serial number, algorithm, issuer, validity and subject.
    for tag in [2, 0x30, 0x30, 0x30, 0x30] {
        let (found, _, rest) = der::read(fields)?;
        if found != tag {
            bail!("Invalid certificate");
        }
        fields = rest;
    }
    let (0x30, _, rest) = der::read(fields)? else { bail!("Invalid certificate") };
    Ok(&fields[..fields.len() - rest.len()])
}

/// White space is allowed, everything else has to be exact.
pub fn strict_base64(text: &str) -> Result<Vec<u8>> {
    if !super::schema::is_base64(text) {
        bail!("Invalid Base64");
    }
    Ok(from_base64(text))
}
