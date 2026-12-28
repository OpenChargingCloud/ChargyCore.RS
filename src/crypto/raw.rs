/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::str::FromStr;

use vanaheimr_cose::composite::{composite_verify, CompositeScheme};
use vanaheimr_cose::eddsa::eddsa_verify;
use vanaheimr_cose::mldsa::{mldsa_verify, MldsaParam};
use vanaheimr_cose::CoseCurve;

use super::edwards;

/// Algorithms that sign the message itself instead of a hash of it. Their
/// signatures are plain bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RawAlgorithm {
    Ed25519,
    Ed448,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl RawAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    pub const fn public_key_size(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::Ed448 => 57,
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    pub const fn signature_size(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::Ed448 => 114,
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// Whether the bytes are a public key at all. ML-DSA keys are arbitrary
    /// bytes of the right length.
    pub fn is_valid_public_key(self, public_key: &[u8]) -> bool {
        public_key.len() == self.public_key_size() && match self {
            Self::Ed25519 => edwards::ED25519.contains(public_key),
            Self::Ed448 => edwards::ED448.contains(public_key),
            _ => true,
        }
    }

    /// Wrong lengths are no error: such a signature is just not valid.
    pub fn verify(self, message: &[u8], signature: &[u8], public_key: &[u8]) -> bool {
        let ml_dsa = |param| mldsa_verify(param, signature, message, public_key, &[]);
        match self {
            Self::Ed25519 => eddsa_verify(CoseCurve::Ed25519, signature, message, public_key),
            Self::Ed448 => eddsa_verify(CoseCurve::Ed448, signature, message, public_key),
            Self::MlDsa44 => ml_dsa(MldsaParam::MlDsa44),
            Self::MlDsa65 => ml_dsa(MldsaParam::MlDsa65),
            Self::MlDsa87 => ml_dsa(MldsaParam::MlDsa87),
        }
        .unwrap_or(false)
    }
}

impl FromStr for RawAlgorithm {
    type Err = crate::Error;

    fn from_str(name: &str) -> crate::Result<Self> {
        [Self::Ed25519, Self::Ed448, Self::MlDsa44, Self::MlDsa65, Self::MlDsa87]
            .into_iter()
            .find(|algorithm| algorithm.as_str() == name)
            .ok_or_else(|| crate::Error::new(format!("Unknown signature algorithm '{name}'")))
    }
}

/// ML-DSA together with a classic algorithm, by the object identifier of its
/// keys.
pub(crate) fn composite_scheme(oid: &str) -> Option<CompositeScheme> {
    [CompositeScheme::MlDsa44Ed25519].into_iter().find(|scheme| scheme.oid() == oid)
}

pub(crate) fn composite_name(oid: &str) -> Option<&'static str> {
    composite_scheme(oid).map(CompositeScheme::name)
}

/// Both halves have to be valid.
pub(crate) fn verify_composite(scheme: CompositeScheme, message: &[u8], signature: &[u8], public_key: &[u8]) -> bool {
    composite_verify(scheme, signature, message, public_key, &[]).unwrap_or(false)
}
