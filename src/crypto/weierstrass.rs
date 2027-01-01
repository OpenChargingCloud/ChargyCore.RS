/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! ECDSA verification on the short Weierstrass curves without a maintained
//! implementation: secp192r1, secp192k1 and secp224k1.
//!
//! Only public values are processed here, so nothing has to run in constant
//! time. There is deliberately no way to sign.

use std::sync::LazyLock;

use num_bigint::BigUint;
use num_traits::{One, Zero};

pub(super) struct Domain {
    pub p: BigUint,
    pub n: BigUint,
    a: BigUint,
    b: BigUint,
    g: (BigUint, BigUint),
}

/// `(X/Z², Y/Z³)`; `Z = 0` is the point at infinity.
#[derive(Clone)]
struct Jacobian {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

fn hex(text: &str) -> BigUint {
    BigUint::parse_bytes(text.as_bytes(), 16).expect("curve parameters are hexadecimal")
}

/// SEC 2, section 2.2.2.
pub(super) static SECP192R1: LazyLock<Domain> = LazyLock::new(|| Domain {
    p: hex("fffffffffffffffffffffffffffffffeffffffffffffffff"),
    n: hex("ffffffffffffffffffffffff99def836146bc9b1b4d22831"),
    a: hex("fffffffffffffffffffffffffffffffefffffffffffffffc"),
    b: hex("64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1"),
    g: (hex("188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012"), hex("07192b95ffc8da78631011ed6b24cdd573f977a11e794811")),
});

/// SEC 2, section 2.2.1.
pub(super) static SECP192K1: LazyLock<Domain> = LazyLock::new(|| Domain {
    p: hex("fffffffffffffffffffffffffffffffffffffffeffffee37"),
    n: hex("fffffffffffffffffffffffe26f2fc170f69466a74defd8d"),
    a: hex("0"),
    b: hex("3"),
    g: (hex("db4ff10ec057e9ae26b07d0280b7f4341da5d1b1eae06c7d"), hex("9b2f2f6d9c5628a7844163d015be86344082aa88d95e2f9d")),
});

/// SEC 2, section 2.3.1. Its order has 225 bits, one more than its field.
pub(super) static SECP224K1: LazyLock<Domain> = LazyLock::new(|| Domain {
    p: hex("fffffffffffffffffffffffffffffffffffffffffffffffeffffe56d"),
    n: hex("010000000000000000000000000001dce8d2ec6184caf0a971769fb1f7"),
    a: hex("0"),
    b: hex("5"),
    g: (hex("a1455b334df099df30fc28a169a467e9e47075a90f7e650eb6b7a45c"), hex("7e089fed7fba344282cafbd6f7e319f7c0b0bd59e2ca4bdb556d61a5")),
});

impl Domain {
    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + &self.p - b) % &self.p
    }

    fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        a * b % &self.p
    }

    fn right_side(&self, x: &BigUint) -> BigUint {
        ((x * x + &self.a) * x + &self.b) % &self.p
    }

    /// Whether `(x, y)` is a reduced point of the curve. All three curves have
    /// the cofactor 1, so every such point has the full order.
    pub fn contains(&self, x: &BigUint, y: &BigUint) -> bool {
        x < &self.p && y < &self.p && self.mul(y, y) == self.right_side(x)
    }

    pub fn decompress(&self, x: &BigUint, odd: bool) -> Option<BigUint> {
        // All three primes are 3 mod 4, except the one of secp224k1.
        if x >= &self.p || &self.p % 4u8 != BigUint::from(3u8) {
            return None;
        }
        let y = self.right_side(x).modpow(&((&self.p + 1u8) >> 2), &self.p);
        let y = if y.bit(0) == odd { y } else { &self.p - y };
        self.contains(x, &y).then_some(y)
    }

    fn double(&self, q: &Jacobian) -> Jacobian {
        let y2 = self.mul(&q.y, &q.y);
        let s = self.mul(&(&q.x * 4u8), &y2);
        let z2 = self.mul(&q.z, &q.z);
        let m = (&q.x * &q.x * 3u8 + &self.a * &z2 * &z2) % &self.p;
        let x = self.sub(&self.mul(&m, &m), &(&s * 2u8 % &self.p));
        let y = self.sub(&self.mul(&m, &self.sub(&s, &x)), &(&y2 * &y2 * 8u8 % &self.p));
        Jacobian { x, y, z: self.mul(&(&q.y * 2u8), &q.z) }
    }

    fn add(&self, a: &Jacobian, b: &Jacobian) -> Jacobian {
        if a.z.is_zero() {
            return b.clone();
        }
        if b.z.is_zero() {
            return a.clone();
        }
        let (za, zb) = (self.mul(&a.z, &a.z), self.mul(&b.z, &b.z));
        let (ua, ub) = (self.mul(&a.x, &zb), self.mul(&b.x, &za));
        let (sa, sb) = (self.mul(&a.y, &(&zb * &b.z)), self.mul(&b.y, &(&za * &a.z)));
        if ua == ub {
            return if sa == sb { self.double(a) } else { Jacobian { x: One::one(), y: One::one(), z: Zero::zero() } };
        }
        let (h, r) = (self.sub(&ub, &ua), self.sub(&sb, &sa));
        let h2 = self.mul(&h, &h);
        let h3 = self.mul(&h2, &h);
        let v = self.mul(&ua, &h2);
        let x = self.sub(&self.mul(&r, &r), &((&h3 + &v * 2u8) % &self.p));
        let y = self.sub(&self.mul(&r, &self.sub(&v, &x)), &self.mul(&sa, &h3));
        Jacobian { x, y, z: self.mul(&(&a.z * &b.z), &h) }
    }

    /// `u·G + v·Q`
    fn double_scalar(&self, u: &BigUint, v: &BigUint, q: &Jacobian) -> Jacobian {
        let g = Jacobian { x: self.g.0.clone(), y: self.g.1.clone(), z: One::one() };
        let both = self.add(&g, q);
        let mut sum = Jacobian { x: One::one(), y: One::one(), z: Zero::zero() };
        for bit in (0..u.bits().max(v.bits())).rev() {
            sum = self.double(&sum);
            match (u.bit(bit), v.bit(bit)) {
                (true, true) => sum = self.add(&sum, &both),
                (true, false) => sum = self.add(&sum, &g),
                (false, true) => sum = self.add(&sum, q),
                (false, false) => {}
            }
        }
        sum
    }

    /// `hash` is the integer of the leftmost bits of the hash.
    pub fn verify(&self, hash: &BigUint, r: &BigUint, s: &BigUint, x: &BigUint, y: &BigUint) -> bool {
        let in_range = |v: &BigUint| !v.is_zero() && v < &self.n;
        if !in_range(r) || !in_range(s) || !self.contains(x, y) {
            return false;
        }
        let Some(w) = s.modinv(&self.n) else { return false };
        let q = Jacobian { x: x.clone(), y: y.clone(), z: One::one() };
        let point = self.double_scalar(&(hash * &w % &self.n), &(r * &w % &self.n), &q);
        let Some(z) = point.z.modinv(&self.p) else { return false };
        self.mul(&point.x, &(&z * &z)) % &self.n == *r
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bytes::sha256;
    use crate::crypto::Curve;

    /// The public point of a small private key, and its DER signature of the message.
    pub(crate) fn sign_outdated(curve: Curve, private: u32, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let d: &Domain = if curve == Curve::Secp192r1 { &SECP192R1 } else { &SECP192K1 };
        let (x, y) = public(d, &private.into());
        let (r, s) = sign(d, &BigUint::from_bytes_be(&sha256(message)[..24]), &private.into(), &hex("fedcba987654321"));
        let fixed = |number: &BigUint| [vec![0; 24 - number.to_bytes_be().len()], number.to_bytes_be()].concat();
        // One more byte keeps the numbers positive.
        let numbers = [r, s].map(|number| {
            let bytes = number.to_bytes_be();
            let bytes = if bytes[0] > 0x7f { [vec![0], bytes].concat() } else { bytes };
            [vec![2, bytes.len() as u8], bytes].concat()
        }).concat();
        ([vec![4], fixed(&x), fixed(&y)].concat(), [vec![0x30, numbers.len() as u8], numbers].concat())
    }

    fn public(d: &Domain, private: &BigUint) -> (BigUint, BigUint) {
        let g = Jacobian { x: d.g.0.clone(), y: d.g.1.clone(), z: One::one() };
        let point = d.double_scalar(private, &BigUint::zero(), &g);
        let z = point.z.modinv(&d.p).unwrap();
        (d.mul(&point.x, &(&z * &z)), d.mul(&point.y, &(&z * &z * &z)))
    }

    /// Signs with a fixed nonce, which is fine for a test and nowhere else.
    fn sign(d: &Domain, hash: &BigUint, private: &BigUint, nonce: &BigUint) -> (BigUint, BigUint) {
        let r = public(d, nonce).0 % &d.n;
        let s = nonce.modinv(&d.n).unwrap() * (hash + &r * private) % &d.n;
        (r, s)
    }

    #[test]
    fn all_curves_verify_and_reject() {
        for d in [&*SECP192R1, &*SECP192K1, &*SECP224K1] {
            assert!(d.contains(&d.g.0, &d.g.1));
            let g = Jacobian { x: d.g.0.clone(), y: d.g.1.clone(), z: One::one() };
            // n·G is the point at infinity, which proves order and arithmetic.
            assert!(d.double_scalar(&d.n, &BigUint::zero(), &g).z.is_zero());
            let (hash, private) = (hex("0123456789abcdef0123456789abcdef"), hex("123456789abcdef"));
            let (x, y) = public(d, &private);
            let (r, s) = sign(d, &hash, &private, &hex("fedcba987654321"));
            assert!(d.verify(&hash, &r, &s, &x, &y));
            assert!(d.verify(&hash, &r, &(&d.n - &s), &x, &y));
            assert!(!d.verify(&(&hash + 1u8), &r, &s, &x, &y));
            assert!(!d.verify(&hash, &r, &(&s + &d.n), &x, &y));
            assert!(!d.verify(&hash, &BigUint::zero(), &s, &x, &y));
            assert!(!d.verify(&hash, &r, &s, &x, &(&y + 1u8)));
        }
        let (x, y) = &SECP192R1.g;
        assert_eq!(SECP192R1.decompress(x, y.bit(0)).as_ref(), Some(y));
        assert_eq!(SECP192R1.decompress(x, !y.bit(0)), Some(&SECP192R1.p - y));
    }

    #[test]
    fn coordinates_must_be_reduced_points() {
        for d in [&*SECP192R1, &*SECP192K1, &*SECP224K1] {
            let ((x, y), zero, one) = (&d.g, &BigUint::zero(), &BigUint::one());
            for (x, y) in [(&(x + &d.p), y), (x, &(y + &d.p)), (&d.p, y), (zero, zero), (x, &(y + 1u8)), (x, zero)] {
                assert!(!d.contains(x, y));
                assert!(!d.verify(one, one, one, x, y));
            }
            assert!(d.contains(x, &(&d.p - y)));
        }
    }

    #[test]
    fn numbers_outside_of_the_order_are_refused() {
        for d in [&*SECP192R1, &*SECP192K1, &*SECP224K1] {
            // With the private key 1, the hash 0 and the nonce 1 both numbers are the x of the generator.
            let (x, y) = &d.g;
            let valid = x % &d.n;
            assert!(d.verify(&BigUint::zero(), &valid, &valid, x, y));
            for bad in [BigUint::zero(), d.n.clone(), &valid + &d.n] {
                assert!(!d.verify(&BigUint::zero(), &bad, &valid, x, y));
                assert!(!d.verify(&BigUint::zero(), &valid, &bad, x, y));
            }
        }
    }

    #[test]
    fn the_point_at_infinity_is_no_signature() {
        for d in [&*SECP192R1, &*SECP192K1, &*SECP224K1] {
            // u = v, and the key is the negative generator.
            let (x, y) = (&d.g.0, &(&d.p - &d.g.1));
            let (r, s) = (BigUint::from(5u8), BigUint::from(7u8));
            assert!(d.contains(x, y));
            let w = s.modinv(&d.n).unwrap();
            let q = Jacobian { x: x.clone(), y: y.clone(), z: One::one() };
            assert!(d.double_scalar(&(&r * &w % &d.n), &(&r * &w % &d.n), &q).z.is_zero());
            assert!(!d.verify(&r, &r, &s, x, y));
        }
    }
}
