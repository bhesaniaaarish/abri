// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Second curve engine, with arithmetic independent of the first.
//!
//! The first curve engine ([`crate::curves`]) multiplies with the `p256`, `p384` and
//! `curve25519-dalek` crates. This engine recomputes `d * G` with textbook affine formulas over
//! arbitrary-precision integers from the `num-bigint` crate, with the curve constants of SEC 2
//! (equal to FIPS 186-5) and RFC 8032 written out here and checked against the first engine in
//! the tests. A fault in the field or group arithmetic of one engine therefore cannot make both
//! confirm a wrong claim. The engine handles public data only (canary points and claimed
//! scalars) and is not constant time.

use abri_core::{Error, Result};
use num_bigint::BigUint;

/// Name and version of the arithmetic library: the lineage of this engine.
pub const ENGINE: &str = "num-bigint-0.4.8";

fn hex(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 16).expect("curve constants are valid hexadecimal")
}

/// A NIST prime curve `y^2 = x^3 - 3x + b` over GF(p) with generator `G` of prime order `n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nist {
    /// P-256 (secp256r1).
    P256,
    /// P-384 (secp384r1).
    P384,
}

struct Weierstrass {
    p: BigUint,
    b: BigUint,
    g: (BigUint, BigUint),
    n: BigUint,
    len: usize,
}

type Affine = Option<(BigUint, BigUint)>;

impl Nist {
    fn params(self) -> Weierstrass {
        match self {
            Nist::P256 => Weierstrass {
                p: hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
                b: hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
                g: (
                    hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
                    hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
                ),
                n: hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
                len: 32,
            },
            Nist::P384 => Weierstrass {
                p: hex(concat!(
                    "ffffffffffffffffffffffffffffffffffffffffffffffff",
                    "fffffffffffffffeffffffff0000000000000000ffffffff"
                )),
                b: hex(concat!(
                    "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe814112",
                    "0314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"
                )),
                g: (
                    hex(concat!(
                        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98",
                        "59f741e082542a385502f25dbf55296c3a545e3872760ab7"
                    )),
                    hex(concat!(
                        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c",
                        "e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
                    )),
                ),
                n: hex(concat!(
                    "ffffffffffffffffffffffffffffffffffffffffffffffff",
                    "c7634d81f4372ddf581a0db248b0a77aecec196accc52973"
                )),
                len: 48,
            },
        }
    }
}

impl Weierstrass {
    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        ((a % &self.p) + &self.p - (b % &self.p)) % &self.p
    }

    fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a * b) % &self.p
    }

    fn div(&self, a: &BigUint, b: &BigUint) -> Option<BigUint> {
        b.modinv(&self.p).map(|inv| self.mul(a, &inv))
    }

    fn on_curve(&self, x: &BigUint, y: &BigUint) -> bool {
        let three = BigUint::from(3u8);
        let rhs = (self.mul(&self.mul(x, x), x) + &self.p * 3u8 - self.mul(&three, x) + &self.b)
            % &self.p;
        self.mul(y, y) == rhs
    }

    fn double(&self, pt: &Affine) -> Affine {
        let (x, y) = pt.as_ref()?;
        if *y == BigUint::ZERO {
            return None;
        }
        // lambda = (3x^2 + a) / 2y with a = -3.
        let num = self.sub(
            &self.mul(&BigUint::from(3u8), &self.mul(x, x)),
            &BigUint::from(3u8),
        );
        let lambda = self.div(&num, &self.mul(&BigUint::from(2u8), y))?;
        let x3 = self.sub(
            &self.mul(&lambda, &lambda),
            &self.mul(&BigUint::from(2u8), x),
        );
        let y3 = self.sub(&self.mul(&lambda, &self.sub(x, &x3)), y);
        Some((x3, y3))
    }

    fn add(&self, a: &Affine, b: &Affine) -> Affine {
        match (a, b) {
            (None, q) | (q, None) => q.clone(),
            (Some((x1, y1)), Some((x2, y2))) => {
                if x1 == x2 {
                    if (y1 + y2) % &self.p == BigUint::ZERO {
                        return None;
                    }
                    return self.double(a);
                }
                let lambda = self.div(&self.sub(y2, y1), &self.sub(x2, x1))?;
                let x3 = self.sub(&self.sub(&self.mul(&lambda, &lambda), x1), x2);
                let y3 = self.sub(&self.mul(&lambda, &self.sub(x1, &x3)), y1);
                Some((x3, y3))
            }
        }
    }

    /// Most-significant-bit-first double and add of the generator.
    fn mul_generator(&self, k: &BigUint) -> Affine {
        let g = Some(self.g.clone());
        let mut acc: Affine = None;
        for i in (0..k.bits()).rev() {
            acc = self.double(&acc);
            if k.bit(i) {
                acc = self.add(&acc, &g);
            }
        }
        acc
    }
}

/// Returns true when `d * G` equals `q` on `curve`, where `q` is an uncompressed SEC1 point and
/// `d` a big-endian scalar of the curve's length.
///
/// # Errors
///
/// Returns [`Error::InvalidPublicKey`] when `q` is not an uncompressed point on the curve,
/// [`Error::InvalidLength`] for a scalar of the wrong length and [`Error::InvalidSecretKey`]
/// for a scalar outside `1 .. n`.
pub fn check_nist(curve: Nist, q: &[u8], d: &[u8]) -> Result<bool> {
    let c = curve.params();
    if q.len() != 1 + 2 * c.len || q[0] != 4 {
        return Err(Error::InvalidPublicKey);
    }
    let x = BigUint::from_bytes_be(&q[1..1 + c.len]);
    let y = BigUint::from_bytes_be(&q[1 + c.len..]);
    if x >= c.p || y >= c.p || !c.on_curve(&x, &y) {
        return Err(Error::InvalidPublicKey);
    }
    if d.len() != c.len {
        return Err(Error::InvalidLength {
            what: "scalar",
            expected: c.len,
            actual: d.len(),
        });
    }
    let k = BigUint::from_bytes_be(d);
    if k == BigUint::ZERO || k >= c.n {
        return Err(Error::InvalidSecretKey);
    }
    Ok(c.mul_generator(&k) == Some((x, y)))
}

/// Edwards25519: `-x^2 + y^2 = 1 + d x^2 y^2` over GF(2^255 - 19), base point `B` of prime order
/// `l` (RFC 8032 Section 5.1).
struct Edwards {
    p: BigUint,
    d: BigUint,
    l: BigUint,
    sqrt_m1: BigUint,
    base: (BigUint, BigUint),
}

impl Edwards {
    fn new() -> Self {
        let p = (BigUint::from(1u8) << 255u32) - BigUint::from(19u8);
        let inv = |a: u32| BigUint::from(a).modinv(&p).expect("p is prime");
        let d = ((&p - BigUint::from(121_665u32)) * inv(121_666)) % &p;
        let l = (BigUint::from(1u8) << 252u32)
            + BigUint::parse_bytes(b"27742317777372353535851937790883648493", 10)
                .expect("decimal constant");
        let sqrt_m1 = BigUint::from(2u8).modpow(&((&p - 1u8) >> 2u32), &p);
        let y = (BigUint::from(4u8) * inv(5)) % &p;
        let mut e = Self {
            p,
            d,
            l,
            sqrt_m1,
            base: (BigUint::ZERO, BigUint::ZERO),
        };
        let x = e.recover_x(&y, false).expect("the base point decodes");
        e.base = (x, y);
        e
    }

    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        ((a % &self.p) + &self.p - (b % &self.p)) % &self.p
    }

    fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a * b) % &self.p
    }

    /// Recovers `x` from `y` and its sign bit (RFC 8032 Section 5.1.3).
    fn recover_x(&self, y: &BigUint, sign: bool) -> Option<BigUint> {
        if *y >= self.p {
            return None;
        }
        let y2 = self.mul(y, y);
        let u = self.sub(&y2, &BigUint::from(1u8));
        let v = (self.mul(&self.d, &y2) + 1u8) % &self.p;
        let x2 = self.mul(&u, &v.modinv(&self.p)?);
        if x2 == BigUint::ZERO {
            return if sign { None } else { Some(BigUint::ZERO) };
        }
        let mut x = x2.modpow(&((&self.p + 3u8) >> 3u32), &self.p);
        if self.mul(&x, &x) != x2 {
            x = self.mul(&x, &self.sqrt_m1);
        }
        if self.mul(&x, &x) != x2 {
            return None;
        }
        if x.bit(0) != sign {
            x = &self.p - x;
        }
        Some(x)
    }

    fn add(&self, a: &(BigUint, BigUint), b: &(BigUint, BigUint)) -> (BigUint, BigUint) {
        let (x1, y1) = a;
        let (x2, y2) = b;
        let t = self.mul(&self.d, &self.mul(&self.mul(x1, x2), &self.mul(y1, y2)));
        let one = BigUint::from(1u8);
        let x3 = self.mul(
            &((self.mul(x1, y2) + self.mul(y1, x2)) % &self.p),
            &((&one + &t) % &self.p)
                .modinv(&self.p)
                .expect("complete formula"),
        );
        let y3 = self.mul(
            &((self.mul(y1, y2) + self.mul(x1, x2)) % &self.p),
            &self
                .sub(&one, &t)
                .modinv(&self.p)
                .expect("complete formula"),
        );
        (x3, y3)
    }

    fn scalar_mul(&self, k: &BigUint, pt: &(BigUint, BigUint)) -> (BigUint, BigUint) {
        let mut acc = (BigUint::ZERO, BigUint::from(1u8));
        for i in (0..k.bits()).rev() {
            acc = self.add(&acc, &acc);
            if k.bit(i) {
                acc = self.add(&acc, pt);
            }
        }
        acc
    }
}

/// Returns true when `d * B` equals `q` on Edwards25519, where `q` is a compressed point and
/// `d` a 32-byte little-endian canonical scalar.
///
/// # Errors
///
/// Returns [`Error::InvalidPublicKey`] when `q` does not decode to a point of prime order other
/// than the identity, [`Error::InvalidLength`] for a scalar of the wrong length and
/// [`Error::InvalidSecretKey`] for a scalar outside `1 .. l`.
pub fn check_ed25519(q: &[u8], d: &[u8]) -> Result<bool> {
    let e = Edwards::new();
    let bytes: [u8; 32] = q.try_into().map_err(|_| Error::InvalidPublicKey)?;
    let sign = bytes[31] & 0x80 != 0;
    let mut ybytes = bytes;
    ybytes[31] &= 0x7f;
    let y = BigUint::from_bytes_le(&ybytes);
    let x = e.recover_x(&y, sign).ok_or(Error::InvalidPublicKey)?;
    let point = (x, y);
    let identity = (BigUint::ZERO, BigUint::from(1u8));
    if point == identity || e.scalar_mul(&e.l, &point) != identity {
        return Err(Error::InvalidPublicKey);
    }
    if d.len() != 32 {
        return Err(Error::InvalidLength {
            what: "scalar",
            expected: 32,
            actual: d.len(),
        });
    }
    let k = BigUint::from_bytes_le(d);
    if k == BigUint::ZERO || k >= e.l {
        return Err(Error::InvalidSecretKey);
    }
    Ok(e.scalar_mul(&k, &e.base) == point)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curves::{ed25519, nist256, nist384};

    #[test]
    fn constants_match_the_first_engine() {
        // The generator: 1 * G encoded by the first engine.
        for (curve, len) in [(Nist::P256, 32usize), (Nist::P384, 48)] {
            let c = curve.params();
            let mut one = vec![0u8; len];
            one[len - 1] = 1;
            let g = match curve {
                Nist::P256 => nist256::public_from_scalar(&one).unwrap(),
                Nist::P384 => nist384::public_from_scalar(&one).unwrap(),
            };
            assert_eq!(BigUint::from_bytes_be(&g[1..1 + len]), c.g.0);
            assert_eq!(BigUint::from_bytes_be(&g[1 + len..]), c.g.1);
            assert!(c.on_curve(&c.g.0, &c.g.1));
            // n is the order: (n - 1) * G = -G and n * G is the point at infinity.
            let minus = c.mul_generator(&(&c.n - 1u8)).unwrap();
            assert_eq!(minus.0, c.g.0);
            assert_eq!(minus.1, &c.p - &c.g.1);
            assert_eq!(c.mul_generator(&c.n), None);
        }
        let e = Edwards::new();
        let mut one = [0u8; 32];
        one[0] = 1;
        let b = ed25519::public_from_scalar(&one).unwrap();
        assert!(check_ed25519(&b, &one).unwrap());
        assert_eq!(
            e.scalar_mul(&e.l, &e.base),
            (BigUint::ZERO, BigUint::from(1u8))
        );
    }

    #[test]
    fn both_engines_agree_on_random_scalars() {
        for seed in 1u8..6 {
            let mut d48 = [0u8; 48];
            let mut d32 = [0u8; 32];
            for (i, b) in d48.iter_mut().enumerate() {
                *b = (i as u8)
                    .wrapping_mul(29)
                    .wrapping_add(seed.wrapping_mul(71));
            }
            d48[0] &= 0x7f;
            for (i, b) in d32.iter_mut().enumerate() {
                *b = (i as u8)
                    .wrapping_mul(37)
                    .wrapping_add(seed.wrapping_mul(13));
            }
            d32[0] &= 0x7f;
            let q = nist384::public_from_scalar(&d48).unwrap();
            assert!(check_nist(Nist::P384, &q, &d48).unwrap());
            let q = nist256::public_from_scalar(&d32).unwrap();
            assert!(check_nist(Nist::P256, &q, &d32).unwrap());
            let mut le = d32;
            le[31] &= 0x0f;
            let q = ed25519::public_from_scalar(&le).unwrap();
            assert!(check_ed25519(&q, &le).unwrap());
            le[0] ^= 1;
            assert!(!check_ed25519(&q, &le).unwrap());
        }
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        let q = nist384::derive("x").unwrap();
        assert!(check_nist(Nist::P384, &q, &[1u8; 47]).is_err());
        assert!(check_nist(Nist::P384, &q, &[0u8; 48]).is_err());
        assert!(check_nist(Nist::P384, &q, &[0xffu8; 48]).is_err());
        let mut bad = q.clone();
        bad[60] ^= 1;
        assert_eq!(
            check_nist(Nist::P384, &bad, &[1u8; 48]),
            Err(Error::InvalidPublicKey)
        );
        assert!(!check_nist(Nist::P384, &q, &[1u8; 48]).unwrap());
        assert!(check_ed25519(&[0u8; 32], &[1u8; 32]).is_err());
        let mut id = [0u8; 32];
        id[0] = 1;
        assert!(check_ed25519(&id, &[1u8; 32]).is_err(), "identity");
        assert!(check_ed25519(&ed25519::derive("x").unwrap(), &[0xffu8; 32]).is_err());
    }
}
