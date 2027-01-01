/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! ML-DSA together with a classic algorithm (RFC 10073). A forger has to break
//! both, so both halves have to be valid.

use shake::digest::{ExtendableOutput, Update, XofReader};
use vanaheimr_cose::composite::COMPOSITE_PREFIX;

use super::{Curve, PublicKey, RawAlgorithm, Signature};
use crate::bytes::{sha384, sha512};
use crate::error::{bail, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Classic {
    Raw(RawAlgorithm),
    P384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Composite {
    pub name: &'static str,
    /// The object identifier of its keys.
    pub oid: &'static str,
    ml_dsa: RawAlgorithm,
    classic: Classic,
}

const COMPOSITES: [Composite; 5] = {
    use Classic::*;
    use RawAlgorithm::*;
    const fn composite(name: &'static str, oid: &'static str, ml_dsa: RawAlgorithm, classic: Classic) -> Composite {
        Composite { name, oid, ml_dsa, classic }
    }
    [
        composite("MLDSA44-Ed25519-SHA512", "1.3.6.1.5.5.7.6.39", MlDsa44, Raw(Ed25519)),
        composite("MLDSA65-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.46", MlDsa65, P384),
        composite("MLDSA65-Ed25519-SHA512", "1.3.6.1.5.5.7.6.48", MlDsa65, Raw(Ed25519)),
        composite("MLDSA87-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.49", MlDsa87, P384),
        composite("MLDSA87-Ed448-SHAKE256", "1.3.6.1.5.5.7.6.51", MlDsa87, Raw(Ed448)),
    ]
};

impl Composite {
    pub fn from_name(name: &str) -> Option<Self> {
        COMPOSITES.into_iter().find(|composite| composite.name == name)
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        COMPOSITES.into_iter().find(|composite| composite.oid == oid)
    }

    pub fn public_key_size(self) -> usize {
        self.ml_dsa.public_key_size() + match self.classic {
            Classic::Raw(algorithm) => algorithm.public_key_size(),
            Classic::P384 => 1 + 2 * Curve::Secp384r1.field_size(),
        }
    }

    pub fn uses_shake(self) -> bool {
        self.classic == Classic::Raw(RawAlgorithm::Ed448)
    }

    /// The hash of the message that both halves sign.
    pub fn prehash(self, message: &[u8]) -> Vec<u8> {
        if !self.uses_shake() {
            return sha512(message);
        }
        let mut hash = vec![0; 64];
        let mut shake = shake::Shake256::default();
        shake.update(message);
        shake.finalize_xof().read(&mut hash);
        hash
    }

    pub fn is_valid_public_key(self, public_key: &[u8]) -> bool {
        if public_key.len() != self.public_key_size() {
            return false;
        }
        let classic = &public_key[self.ml_dsa.public_key_size()..];
        match self.classic {
            Classic::Raw(algorithm) => algorithm.is_valid_public_key(classic),
            Classic::P384 => PublicKey::from_bytes(Curve::Secp384r1, classic).is_ok_and(|key| key.is_valid()),
        }
    }

    /// Fails when the classic half has no valid length. The context of the
    /// application is empty.
    pub fn verify(self, message: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool> {
        if signature.len() <= self.ml_dsa.signature_size() || public_key.len() != self.public_key_size() {
            return Ok(false);
        }
        let label = format!("COMPSIG-{}", self.name);
        let representative = [COMPOSITE_PREFIX, label.as_bytes(), &[0], &self.prehash(message)].concat();
        let (ml_dsa_signature, signature) = signature.split_at(self.ml_dsa.signature_size());
        let (ml_dsa_key, key) = public_key.split_at(self.ml_dsa.public_key_size());
        if !self.ml_dsa.verify_with_context(&representative, ml_dsa_signature, ml_dsa_key, label.as_bytes()) {
            return Ok(false);
        }
        match self.classic {
            Classic::Raw(algorithm) if signature.len() != algorithm.signature_size() =>
                bail!("\"signature\" expected Uint8Array of length {}, got length={}", algorithm.signature_size(), signature.len()),
            Classic::Raw(algorithm) => Ok(algorithm.verify(&representative, signature, key)),
            Classic::P384 => Ok(match (PublicKey::from_bytes(Curve::Secp384r1, key), Signature::from_der(signature)) {
                (Ok(key), Ok(signature)) => key.verify(&sha384(&representative), &signature),
                _ => false,
            }),
        }
    }
}

pub(crate) fn composite_name(oid: &str) -> Option<&'static str> {
    Composite::from_oid(oid).map(|composite| composite.name)
}

#[cfg(test)]
pub(crate) mod tests {
    use vanaheimr_cose::ecdsa::{ec2_public_key_for, ecdsa_sign};
    use vanaheimr_cose::eddsa::{eddsa_public_key_for, eddsa_sign};
    use vanaheimr_cose::mldsa::{mldsa_public_key_for, mldsa_sign, MldsaParam};
    use vanaheimr_cose::CoseCurve;

    use super::*;

    /// A signature and the key that verifies it.
    pub(crate) fn sign(name: &str, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let composite = Composite::from_name(name).unwrap();
        let label = format!("COMPSIG-{name}");
        let representative = [COMPOSITE_PREFIX, label.as_bytes(), &[0], &composite.prehash(message)].concat();
        let param = match composite.ml_dsa {
            RawAlgorithm::MlDsa44 => MldsaParam::MlDsa44,
            RawAlgorithm::MlDsa65 => MldsaParam::MlDsa65,
            _ => MldsaParam::MlDsa87,
        };
        let seed = [7; 32];
        let edwards = |curve, seed: &[u8]| (eddsa_sign(curve, &representative, seed).unwrap(), eddsa_public_key_for(curve, seed).unwrap());
        let (signature, key) = match composite.classic {
            Classic::Raw(RawAlgorithm::Ed448) => edwards(CoseCurve::Ed448, &[7; 57]),
            Classic::Raw(_) => edwards(CoseCurve::Ed25519, &seed),
            Classic::P384 => (
                der(&ecdsa_sign(CoseCurve::P384, &sha384(&representative), &[7; 48]).unwrap()),
                ec2_public_key_for(CoseCurve::P384, &[7; 48]).unwrap(),
            ),
        };
        (
            [mldsa_sign(param, &representative, &seed, label.as_bytes()).unwrap(), signature].concat(),
            [mldsa_public_key_for(param, &seed).unwrap(), key].concat(),
        )
    }

    /// `r || s` as DER.
    pub(crate) fn der(signature: &[u8]) -> Vec<u8> {
        let integers: Vec<u8> = signature.chunks(signature.len() / 2).flat_map(|n| {
            let n = &n[n.iter().take_while(|b| **b == 0).count()..];
            let zero = if n[0] & 0x80 != 0 { &[0][..] } else { &[] };
            [&[2, (zero.len() + n.len()) as u8], zero, n].concat()
        }).collect();
        let length: &[u8] = &if integers.len() < 128 { vec![integers.len() as u8] } else { vec![0x81, integers.len() as u8] };
        [&[0x30], length, &integers].concat()
    }

    #[test]
    fn both_halves_have_to_be_valid() {
        for composite in COMPOSITES {
            let (signature, key) = sign(composite.name, b"message");
            assert!(composite.is_valid_public_key(&key), "{}", composite.name);
            assert!(composite.verify(b"message", &signature, &key).unwrap(), "{}", composite.name);
            assert!(!composite.verify(b"massage", &signature, &key).unwrap());
            for at in [0, signature.len() - 1] {
                let mut forged = signature.clone();
                forged[at] ^= 1;
                assert!(!composite.verify(b"message", &forged, &key).unwrap_or(false), "{} {at}", composite.name);
            }
            assert!(!composite.verify(b"message", &signature[..composite.ml_dsa.signature_size()], &key).unwrap());
        }
    }
}
