/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Tells whether bytes are a point of an Edwards curve.
//!
//! The signature libraries reject such keys as well, but they do not say
//! whether the key or the signature is wrong.

use std::sync::LazyLock;

use num_bigint::BigUint;
use num_traits::{One, Zero};

/// `a·x² + y² = 1 + d·x²·y²`
pub(super) struct Edwards {
    p: BigUint,
    a: BigUint,
    d: BigUint,
}

pub(super) static ED25519: LazyLock<Edwards> = LazyLock::new(|| {
    let p = (BigUint::one() << 255) - 19u8;
    // d = -121665 / 121666
    let d = (&p - 121_665u32) * BigUint::from(121_666u32).modpow(&(&p - 2u8), &p) % &p;
    Edwards { a: &p - 1u8, d, p }
});

pub(super) static ED448: LazyLock<Edwards> = LazyLock::new(|| {
    let p = (BigUint::one() << 448) - (BigUint::one() << 224) - 1u8;
    Edwards { a: BigUint::one(), d: &p - 39_081u32, p }
});

impl Edwards {
    /// `key` is `y` in little endian order. Its highest bit is the sign of `x`.
    pub fn contains(&self, key: &[u8]) -> bool {
        let Some((last, rest)) = key.split_last() else { return false };
        let y = BigUint::from_bytes_le(&[rest, &[last & 0x7f]].concat());
        if y >= self.p {
            return false;
        }
        // x² = (y² - 1) / (d·y² - a). The quotient is a square exactly when
        // the product is one.
        let y2 = &y * &y % &self.p;
        let product = (&y2 + &self.p - 1u8) * (&self.d * &y2 + &self.p - &self.a) % &self.p;
        if product.is_zero() {
            return last & 0x80 == 0;
        }
        product.modpow(&(&self.p >> 1), &self.p).is_one()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vanaheimr_cose::eddsa::eddsa_public_key_for;
    use vanaheimr_cose::CoseCurve;

    #[test]
    fn real_keys_are_points() {
        for (curve, edwards, size) in [(CoseCurve::Ed25519, &ED25519, 32), (CoseCurve::Ed448, &ED448, 57)] {
            for seed in 0..8 {
                assert!(edwards.contains(&eddsa_public_key_for(curve, &vec![seed; size]).unwrap()));
            }
            // About half of all y belong to no point.
            let points = (2..102).filter(|y| edwards.contains(&[&[*y][..], &vec![0; size - 1]].concat())).count();
            assert!((30..70).contains(&points), "{points}");
            // y = 1 is the neutral element with x = 0, which has no sign.
            let mut one = vec![0; size];
            one[0] = 1;
            assert!(edwards.contains(&one));
            one[size - 1] = 0x80;
            assert!(!edwards.contains(&one));
            assert!(!edwards.contains(&vec![0xff; size]) && !edwards.contains(&[]));
        }
    }
}
