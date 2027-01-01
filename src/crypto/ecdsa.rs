/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use num_bigint::BigUint;
use vanaheimr_cose::ecdsa as cose;
use vanaheimr_cose::CoseCurve;

use super::der;
use super::weierstrass::{self, Domain};
use crate::bytes::{from_hex, to_hex};
use crate::error::{bail, Result};
use crate::json::{number_to_string, JsonExt, Value};

/// The elliptic curves of charge transparency formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Curve {
    Secp192r1,
    Secp192k1,
    Secp224k1,
    Secp256r1,
    Secp256k1,
    Secp384r1,
    Secp521r1,
    BrainpoolP256r1,
    BrainpoolP320r1,
    BrainpoolP384r1,
    BrainpoolP512r1,
}

enum Backend {
    Cose(CoseCurve),
    Own(&'static Domain),
}

impl Curve {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Secp192r1 => "secp192r1",
            Self::Secp192k1 => "secp192k1",
            Self::Secp224k1 => "secp224k1",
            Self::Secp256r1 => "secp256r1",
            Self::Secp256k1 => "secp256k1",
            Self::Secp384r1 => "secp384r1",
            Self::Secp521r1 => "secp521r1",
            Self::BrainpoolP256r1 => "brainpoolP256r1",
            Self::BrainpoolP320r1 => "brainpoolP320r1",
            Self::BrainpoolP384r1 => "brainpoolP384r1",
            Self::BrainpoolP512r1 => "brainpoolP512r1",
        }
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        Some(match oid {
            "1.2.840.10045.3.1.1" => Self::Secp192r1,
            "1.3.132.0.31" => Self::Secp192k1,
            "1.3.132.0.32" => Self::Secp224k1,
            "1.2.840.10045.3.1.7" => Self::Secp256r1,
            "1.3.132.0.10" => Self::Secp256k1,
            "1.3.132.0.34" => Self::Secp384r1,
            "1.3.132.0.35" => Self::Secp521r1,
            "1.3.36.3.3.2.8.1.1.7" => Self::BrainpoolP256r1,
            "1.3.36.3.3.2.8.1.1.9" => Self::BrainpoolP320r1,
            "1.3.36.3.3.2.8.1.1.11" => Self::BrainpoolP384r1,
            "1.3.36.3.3.2.8.1.1.13" => Self::BrainpoolP512r1,
            _ => return None,
        })
    }

    /// Bytes of a coordinate.
    pub const fn field_size(self) -> usize {
        match self {
            Self::Secp192r1 | Self::Secp192k1 => 24,
            Self::Secp224k1 => 28,
            Self::Secp256r1 | Self::Secp256k1 | Self::BrainpoolP256r1 => 32,
            Self::BrainpoolP320r1 => 40,
            Self::Secp384r1 | Self::BrainpoolP384r1 => 48,
            Self::BrainpoolP512r1 => 64,
            Self::Secp521r1 => 66,
        }
    }

    /// Bytes of `r` and of `s`.
    pub const fn order_size(self) -> usize {
        match self {
            Self::Secp224k1 => 29,
            _ => self.field_size(),
        }
    }

    const fn order_bits(self) -> usize {
        match self {
            Self::Secp521r1 => 521,
            Self::Secp224k1 => 225,
            _ => self.field_size() * 8,
        }
    }

    fn backend(self) -> Backend {
        match self {
            Self::Secp192r1 => Backend::Own(&weierstrass::SECP192R1),
            Self::Secp192k1 => Backend::Own(&weierstrass::SECP192K1),
            Self::Secp224k1 => Backend::Own(&weierstrass::SECP224K1),
            Self::Secp256r1 => Backend::Cose(CoseCurve::P256),
            Self::Secp256k1 => Backend::Cose(CoseCurve::Secp256k1),
            Self::Secp384r1 => Backend::Cose(CoseCurve::P384),
            Self::Secp521r1 => Backend::Cose(CoseCurve::P521),
            Self::BrainpoolP256r1 => Backend::Cose(CoseCurve::BrainpoolP256r1),
            Self::BrainpoolP320r1 => Backend::Cose(CoseCurve::BrainpoolP320r1),
            Self::BrainpoolP384r1 => Backend::Cose(CoseCurve::BrainpoolP384r1),
            Self::BrainpoolP512r1 => Backend::Cose(CoseCurve::BrainpoolP512r1),
        }
    }
}

/// Lenient hexadecimal text of keys and signatures: surrounding white space is
/// ignored and a leading zero may be missing.
fn hex(text: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Value is not valid hexadecimal data.");
    }
    from_hex(&if text.len().is_multiple_of(2) { text.to_string() } else { format!("0{text}") })
}

fn left_pad(bytes: &[u8], length: usize) -> Result<Vec<u8>> {
    if bytes.len() > length {
        bail!("Integer does not fit the selected curve.");
    }
    Ok([vec![0; length - bytes.len()], bytes.to_vec()].concat())
}

/// A public key with the length its curve demands. Whether it is a point of
/// the curve is what [`PublicKey::is_valid`] tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    curve: Curve,
    sec1: Vec<u8>,
}

impl PublicKey {
    /// `04 || x || y`, `02 || x`, `03 || x`, or `x || y` without a prefix.
    pub fn from_bytes(curve: Curve, bytes: &[u8]) -> Result<Self> {
        let size = curve.field_size();
        let sec1 = if bytes.len() == 2 * size { [&[4], bytes].concat() } else { bytes.to_vec() };
        match sec1.first() {
            Some(4) if sec1.len() == 2 * size + 1 => {}
            Some(2 | 3) if sec1.len() == size + 1 => {}
            _ => bail!("Public key is not a valid SEC1 point encoding for the selected curve."),
        }
        Ok(Self { curve, sec1 })
    }

    pub fn from_hex(curve: Curve, text: &str) -> Result<Self> {
        Self::from_bytes(curve, &hex(text)?)
    }

    pub fn from_coordinates(curve: Curve, x: &str, y: &str) -> Result<Self> {
        let size = curve.field_size();
        Self::from_bytes(curve, &[vec![4], left_pad(&hex(x)?, size)?, left_pad(&hex(y)?, size)?].concat())
    }

    /// Fails when the key is no point of the curve.
    pub fn validated(self) -> Result<Self> {
        if !self.is_valid() {
            bail!("Public key is not a valid point on the selected curve.");
        }
        Ok(self)
    }

    pub fn curve(&self) -> Curve {
        self.curve
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.sec1
    }

    pub fn to_hex(&self) -> String {
        to_hex(&self.sec1)
    }

    /// The affine point, or `None` when the bytes are none.
    fn point(&self) -> Option<(BigUint, BigUint)> {
        let size = self.curve.field_size();
        let x = &self.sec1[1..=size];
        let y = match (self.sec1[0], self.curve.backend()) {
            (4, _) => self.sec1[size + 1..].to_vec(),
            (prefix, Backend::Cose(curve)) => cose::ec2_decompress_y(curve, x, prefix == 3).ok()?,
            (prefix, Backend::Own(domain)) => domain.decompress(&BigUint::from_bytes_be(x), prefix == 3)?.to_bytes_be(),
        };
        Some((BigUint::from_bytes_be(x), BigUint::from_bytes_be(&y)))
    }

    pub fn is_valid(&self) -> bool {
        match self.curve.backend() {
            Backend::Cose(curve) if self.sec1[0] == 4 => cose::ec2_is_on_curve(curve, &self.sec1),
            Backend::Cose(_) => self.point().is_some(),
            Backend::Own(domain) => self.point().is_some_and(|(x, y)| domain.contains(&x, &y)),
        }
    }

    /// Whether the signature covers a message with this hash. A hash longer
    /// than the order of the curve is truncated (SEC 1, section 4.1.4).
    pub fn verify(&self, hash: &[u8], signature: &Signature) -> bool {
        let (Ok(r), Ok(s)) = (
            left_pad(&signature.r.to_bytes_be(), self.curve.order_size()),
            left_pad(&signature.s.to_bytes_be(), self.curve.order_size()),
        ) else {
            return false;
        };
        match self.curve.backend() {
            Backend::Cose(curve) => {
                // RustCrypto refuses hashes shorter than half the field, which
                // is SHA-256 on secp521r1. Leading zeros do not change the value.
                let hash = if hash.len() * 2 < self.curve.field_size() { left_pad(hash, self.curve.field_size() - 2) } else { Ok(hash.to_vec()) };
                hash.is_ok_and(|hash| cose::ecdsa_verify(curve, &[r, s].concat(), &hash, &self.sec1).unwrap_or(false))
            }
            Backend::Own(domain) => {
                let excess = (hash.len() * 8).saturating_sub(self.curve.order_bits());
                let hash = BigUint::from_bytes_be(hash) >> excess;
                self.point().is_some_and(|(x, y)| domain.verify(&hash, &signature.r, &signature.s, &x, &y))
            }
        }
    }
}

/// An ECDSA signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub r: BigUint,
    pub s: BigUint,
}

impl Signature {
    /// `r || s` of equal length, or DER. The length decides first, because a
    /// random `r` begins with the DER tag once in 256 signatures.
    pub fn from_bytes(curve: Curve, bytes: &[u8]) -> Result<Self> {
        let compact = bytes.len() == 2 * curve.order_size() || matches!(bytes.len(), 48 | 64 | 96 | 132);
        if bytes.first() == Some(&0x30) && !compact {
            return Self::from_der(bytes);
        }
        if bytes.len() != 2 * curve.order_size() {
            bail!("\"signature\" expected Uint8Array of length {}, got length={}", 2 * curve.order_size(), bytes.len());
        }
        let (r, s) = bytes.split_at(bytes.len() / 2);
        Ok(Self { r: BigUint::from_bytes_be(r), s: BigUint::from_bytes_be(s) })
    }

    pub fn from_der(bytes: &[u8]) -> Result<Self> {
        let der::EcdsaSignature { r, s } = der::ecdsa_signature(bytes)?;
        Ok(Self { r, s })
    }

    pub fn from_hex(curve: Curve, text: &str) -> Result<Self> {
        Self::from_bytes(curve, &hex(text)?)
    }

    /// Both numbers in hexadecimal notation.
    pub fn from_components(r: &str, s: &str) -> Result<Self> {
        Ok(Self { r: BigUint::from_bytes_be(&hex(r)?), s: BigUint::from_bytes_be(&hex(s)?) })
    }

    /// Hexadecimal text, a list of bytes or an object with `r` and `s`.
    pub fn from_json(curve: Curve, value: &Value) -> Result<Self> {
        if let Some(text) = value.as_str() {
            return Self::from_hex(curve, text);
        }
        if let Some(items) = value.as_array() {
            let bytes: Option<Vec<u8>> = items.iter().map(|v| v.as_f64().map(|n| crate::bytes::to_int32(n) as u8)).collect();
            if let Some(bytes) = bytes {
                return Self::from_bytes(curve, &bytes);
            }
        }
        let component = |key| match value.get(key) {
            Some(Value::String(text)) => Some(text.clone()),
            Some(Value::Number(n)) => n.as_u64().map(|n| format!("{n:x}")).or_else(|| Some(number_to_string(n.as_f64()?))),
            _ => None,
        };
        match (component("r"), component("s")) {
            (Some(r), Some(s)) => Self::from_components(&r, &s),
            _ if value.has("r") && value.has("s") => bail!("Invalid ECDSA signature component."),
            _ => bail!("Unsupported ECDSA signature representation."),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::{sha256, sha512};

    const CURVES: [(Curve, CoseCurve); 8] = [
        (Curve::Secp256r1, CoseCurve::P256), (Curve::Secp384r1, CoseCurve::P384), (Curve::Secp521r1, CoseCurve::P521),
        (Curve::Secp256k1, CoseCurve::Secp256k1), (Curve::BrainpoolP256r1, CoseCurve::BrainpoolP256r1),
        (Curve::BrainpoolP320r1, CoseCurve::BrainpoolP320r1), (Curve::BrainpoolP384r1, CoseCurve::BrainpoolP384r1),
        (Curve::BrainpoolP512r1, CoseCurve::BrainpoolP512r1),
    ];

    #[test]
    fn cose_curves_with_long_and_short_hashes() {
        for (curve, cose_curve) in CURVES {
            let private = [&vec![0; curve.order_size() - 4][..], &[1, 2, 3, 4]].concat();
            let public = PublicKey::from_bytes(curve, &cose::ec2_public_key_for(cose_curve, &private).unwrap()).unwrap();
            assert!(public.is_valid());
            let size = curve.field_size();
            let compressed = [&[2 + (public.sec1[2 * size] & 1)], &public.sec1[1..=size]].concat();
            let compressed = PublicKey::from_bytes(curve, &compressed).unwrap();
            for hash in [sha256(b"chargy"), sha512(b"chargy")] {
                // The signer has the same minimum length, see `verify`.
                let padded = if hash.len() * 2 < size { left_pad(&hash, size - 2).unwrap() } else { hash.clone() };
                let bytes = cose::ecdsa_sign(cose_curve, &padded, &private).unwrap();
                let signature = Signature::from_bytes(curve, &bytes).unwrap();
                assert!(public.verify(&hash, &signature), "{curve:?}");
                assert!(compressed.verify(&hash, &signature), "{curve:?}");
                assert!(!public.verify(&sha256(b"other"), &signature), "{curve:?}");
            }
        }
    }

    #[test]
    fn keys_and_signatures_in_all_spellings() {
        let short = Signature::from_components("1", "0a").unwrap();
        assert_eq!(Signature::from_json(Curve::Secp192r1, &crate::json::json!({"r": 1, "s": "a"})).unwrap(), short);
        assert_eq!(Signature::from_hex(Curve::Secp256r1, "300602010102010a").unwrap(), short);
        assert!(Signature::from_hex(Curve::Secp256r1, "0102").is_err());
        assert!(PublicKey::from_hex(Curve::Secp256r1, "0401").is_err());
        assert!(PublicKey::from_hex(Curve::Secp192r1, "xy").is_err());
        let key = PublicKey::from_coordinates(Curve::Secp192r1, "1", "2").unwrap();
        assert!(!key.is_valid() && key.validated().is_err());
    }
}
