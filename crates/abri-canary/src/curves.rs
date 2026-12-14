// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Keyless curve points.
//!
//! The P-384 canary point is the RFC 9380 `hash_to_curve` output of suite
//! `P384_XMD:SHA-384_SSWU_RO_` on a public label, so nobody knows its discrete logarithm. The
//! P-256 sentinel uses suite `P256_XMD:SHA-256_SSWU_RO_`. The Ed25519 sentinel hashes the label
//! to a candidate `y` coordinate by try and increment and clears the cofactor, which is not an
//! RFC 9380 suite but leaves a prime-order point of unknown logarithm. A valid claim is a
//! scalar `d` with `d * G = Q`, which is a solution of the elliptic curve discrete logarithm
//! problem on that curve.

use abri_core::{lp, Error, Result};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar as EdScalar;
use curve25519_dalek::traits::IsIdentity;

use crate::hashes::HashFn;
use crate::labels;

macro_rules! nist_curve {
    ($m:ident, $krate:ident, $curve:ident, $dst:expr, $scalar_len:expr, $name:expr) => {
        /// Operations on one NIST curve.
        pub mod $m {
            use super::*;
            #[allow(unused_imports)]
            use ::elliptic_curve::ff::Field as _;
            use ::elliptic_curve::sec1::{FromSec1Point, Sec1Point, ToSec1Point};
            use ::$krate::elliptic_curve::group::Group;
            use ::$krate::elliptic_curve::PrimeField;
            use ::$krate::hash2curve::GroupDigest;
            use ::$krate::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
            type EncodedPoint = Sec1Point<::$krate::$curve>;

            /// Length of a scalar in bytes.
            pub const SCALAR_LEN: usize = $scalar_len;
            /// Length of an uncompressed SEC1 point in bytes.
            pub const POINT_LEN: usize = 1 + 2 * $scalar_len;
            /// Name of the engine crate and version.
            pub const ENGINE: &str = $name;

            /// Returns the RFC 9380 hash to curve output for `msg` under `dst`.
            ///
            /// # Errors
            ///
            /// Returns [`Error::Backend`] when `expand_message` rejects the inputs.
            pub fn hash_to_point(msg: &[u8], dst: &[u8]) -> Result<ProjectivePoint> {
                <::$krate::$curve as GroupDigest>::hash_from_bytes(&[msg], &[dst])
                    .map_err(|_| Error::Backend("hash to curve failed"))
            }

            /// Encodes a point as uncompressed SEC1.
            pub fn encode(p: &ProjectivePoint) -> Vec<u8> {
                p.to_affine().to_sec1_point(false).as_bytes().to_vec()
            }

            /// Decodes and fully validates an uncompressed SEC1 point (on curve, not identity).
            ///
            /// # Errors
            ///
            /// Returns [`Error::InvalidPublicKey`] for anything else.
            pub fn decode(bytes: &[u8]) -> Result<ProjectivePoint> {
                if bytes.len() != POINT_LEN || bytes[0] != 4 {
                    return Err(Error::InvalidPublicKey);
                }
                let ep = EncodedPoint::from_bytes(bytes).map_err(|_| Error::InvalidPublicKey)?;
                let aff: Option<AffinePoint> = Option::from(AffinePoint::from_sec1_point(&ep));
                let p = ProjectivePoint::from(aff.ok_or(Error::InvalidPublicKey)?);
                if bool::from(p.is_identity()) {
                    return Err(Error::InvalidPublicKey);
                }
                Ok(p)
            }

            /// Derives the keyless canary point for `label`, as uncompressed SEC1.
            ///
            /// # Errors
            ///
            /// Returns [`Error::Backend`] when hashing to the curve fails.
            pub fn derive(label: &str) -> Result<Vec<u8>> {
                Ok(encode(&hash_to_point(label.as_bytes(), $dst.as_bytes())?))
            }

            fn scalar(bytes: &[u8]) -> Result<Scalar> {
                if bytes.len() != SCALAR_LEN {
                    return Err(Error::InvalidLength {
                        what: "scalar",
                        expected: SCALAR_LEN,
                        actual: bytes.len(),
                    });
                }
                let fb = FieldBytes::try_from(bytes).map_err(|_| Error::InvalidSecretKey)?;
                let s: Option<Scalar> = Option::from(Scalar::from_repr(fb));
                let s = s.ok_or(Error::InvalidSecretKey)?;
                if bool::from(s.is_zero()) {
                    return Err(Error::InvalidSecretKey);
                }
                Ok(s)
            }

            /// Engine one: returns true when `d * G` equals `q` using the crate's scalar
            /// multiplication.
            ///
            /// # Errors
            ///
            /// Returns an error for a malformed scalar or point.
            pub fn check_mul(q: &[u8], d: &[u8]) -> Result<bool> {
                let q = decode(q)?;
                let s = scalar(d)?;
                Ok(ProjectivePoint::generator() * s == q)
            }

            /// Engine two: returns true when `d * G` equals `q` using a most-significant-bit
            /// double-and-add loop over point doubling and addition.
            ///
            /// # Errors
            ///
            /// Returns an error for a malformed scalar or point.
            pub fn check_ladder(q: &[u8], d: &[u8]) -> Result<bool> {
                let q = decode(q)?;
                scalar(d)?;
                let g = ProjectivePoint::generator();
                let mut acc = ProjectivePoint::identity();
                for byte in d {
                    for i in (0..8).rev() {
                        acc = acc.double();
                        if (byte >> i) & 1 == 1 {
                            acc += g;
                        }
                    }
                }
                Ok(acc == q)
            }

            /// Returns `d * G` as uncompressed SEC1; used by tests and by claimants.
            ///
            /// # Errors
            ///
            /// Returns an error for a malformed scalar.
            pub fn public_from_scalar(d: &[u8]) -> Result<Vec<u8>> {
                Ok(encode(&(ProjectivePoint::generator() * scalar(d)?)))
            }
        }
    };
}

nist_curve!(nist384, p384, NistP384, labels::P384_DST, 48, "p384-0.14.0");
nist_curve!(nist256, p256, NistP256, labels::P256_DST, 32, "p256-0.14.0");

/// Keyless Ed25519 sentinel point and its claim checks.
pub mod ed25519 {
    use super::*;

    /// Length of a compressed point and of a scalar in bytes.
    pub const LEN: usize = 32;
    /// Name of the engine crate and version.
    pub const ENGINE: &str = "curve25519-dalek-5.1.0";

    /// Derives the keyless sentinel point for `label` as a compressed Edwards point of prime order.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Backend`] if no candidate decompresses within 1,000 attempts, which
    /// cannot happen in practice.
    pub fn derive(label: &str) -> Result<Vec<u8>> {
        for counter in 0u32..1000 {
            let mut input = lp(labels::ED25519.as_bytes());
            input.extend_from_slice(&lp(label.as_bytes()));
            input.extend_from_slice(&counter.to_be_bytes());
            let h = HashFn::Sha512.digest_primary(&input);
            let mut y = [0u8; 32];
            y.copy_from_slice(&h[..32]);
            if let Some(p) = CompressedEdwardsY(y).decompress() {
                let p = p.mul_by_cofactor();
                if !p.is_identity() {
                    return Ok(p.compress().to_bytes().to_vec());
                }
            }
        }
        Err(Error::Backend("no Ed25519 candidate"))
    }

    /// Decodes a point and requires prime order and a non-identity value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPublicKey`] otherwise.
    pub fn decode(bytes: &[u8]) -> Result<EdwardsPoint> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidPublicKey)?;
        let p = CompressedEdwardsY(arr)
            .decompress()
            .ok_or(Error::InvalidPublicKey)?;
        if p.is_identity() || !p.is_torsion_free() {
            return Err(Error::InvalidPublicKey);
        }
        Ok(p)
    }

    fn scalar(bytes: &[u8]) -> Result<EdScalar> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidLength {
            what: "scalar",
            expected: 32,
            actual: bytes.len(),
        })?;
        let s: Option<EdScalar> = Option::from(EdScalar::from_canonical_bytes(arr));
        let s = s.ok_or(Error::InvalidSecretKey)?;
        if s == EdScalar::ZERO {
            return Err(Error::InvalidSecretKey);
        }
        Ok(s)
    }

    /// Engine one: `mul_base` against the precomputed basepoint table. The scalar is 32 bytes,
    /// little endian and canonical.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed scalar or point.
    pub fn check_mul(q: &[u8], d: &[u8]) -> Result<bool> {
        let q = decode(q)?;
        Ok(EdwardsPoint::mul_base(&scalar(d)?) == q)
    }

    /// Engine two: most-significant-bit double-and-add over point addition.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed scalar or point.
    pub fn check_ladder(q: &[u8], d: &[u8]) -> Result<bool> {
        let q = decode(q)?;
        scalar(d)?;
        let mut acc = EdwardsPoint::default();
        for byte in d.iter().rev() {
            for i in (0..8).rev() {
                acc = acc + acc;
                if (byte >> i) & 1 == 1 {
                    acc += ED25519_BASEPOINT_POINT;
                }
            }
        }
        Ok(acc == q)
    }

    /// Returns `d * B` compressed; used by tests and claimants.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed scalar.
    pub fn public_from_scalar(d: &[u8]) -> Result<Vec<u8>> {
        Ok(EdwardsPoint::mul_base(&scalar(d)?)
            .compress()
            .to_bytes()
            .to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 9380 Appendix J.2.1, suite P384_XMD:SHA-384_SSWU_RO_, msg = "".
    #[test]
    fn rfc9380_p384_known_answer() {
        let dst = b"QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_";
        let p = nist384::hash_to_point(b"", dst).unwrap();
        let enc = nist384::encode(&p);
        assert_eq!(
            enc[1..49],
            hex("eb9fe1b4f4e14e7140803c1d99d0a93cd823d2b024040f9c067a8eca1f5a2eeac9ad604973527a356f3fa3aeff0e4d83")[..]
        );
        assert_eq!(
            enc[49..],
            hex("0c21708cff382b7f4643c07b105c2eaec2cead93a917d825601e63c8f21f6abd9abc22c93c2bed6f235954b25048bb1a")[..]
        );
    }

    /// RFC 9380 Appendix J.1.1, suite P256_XMD:SHA-256_SSWU_RO_, msg = "".
    #[test]
    fn rfc9380_p256_known_answer() {
        let dst = b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_";
        let enc = nist256::encode(&nist256::hash_to_point(b"", dst).unwrap());
        assert_eq!(
            enc[1..33],
            hex("2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4")[..]
        );
        assert_eq!(
            enc[33..],
            hex("8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415")[..]
        );
    }

    #[test]
    fn derived_points_are_valid_deterministic_and_label_bound() {
        for (a, b) in [
            (
                nist384::derive("one").unwrap(),
                nist384::derive("two").unwrap(),
            ),
            (
                nist256::derive("one").unwrap(),
                nist256::derive("two").unwrap(),
            ),
            (
                ed25519::derive("one").unwrap(),
                ed25519::derive("two").unwrap(),
            ),
        ] {
            assert_ne!(a, b);
        }
        assert_eq!(
            nist384::derive("one").unwrap(),
            nist384::derive("one").unwrap()
        );
        assert_eq!(nist384::derive("x").unwrap().len(), nist384::POINT_LEN);
        assert_eq!(nist384::POINT_LEN, 97);
        assert!(nist384::decode(&nist384::derive("x").unwrap()).is_ok());
        assert!(nist256::decode(&nist256::derive("x").unwrap()).is_ok());
        assert!(ed25519::decode(&ed25519::derive("x").unwrap()).is_ok());
    }

    #[test]
    fn both_engines_confirm_a_known_scalar_and_reject_a_wrong_one() {
        let mut d = vec![0u8; 48];
        d[47] = 5;
        let q = nist384::public_from_scalar(&d).unwrap();
        assert!(nist384::check_mul(&q, &d).unwrap());
        assert!(nist384::check_ladder(&q, &d).unwrap());
        d[47] = 6;
        assert!(!nist384::check_mul(&q, &d).unwrap());
        assert!(!nist384::check_ladder(&q, &d).unwrap());

        let mut d = vec![0u8; 32];
        d[31] = 77;
        let q = nist256::public_from_scalar(&d).unwrap();
        assert!(nist256::check_mul(&q, &d).unwrap() && nist256::check_ladder(&q, &d).unwrap());

        let mut d = vec![0u8; 32];
        d[0] = 9;
        d[5] = 3;
        let q = ed25519::public_from_scalar(&d).unwrap();
        assert!(ed25519::check_mul(&q, &d).unwrap() && ed25519::check_ladder(&q, &d).unwrap());
        d[0] = 10;
        assert!(!ed25519::check_mul(&q, &d).unwrap() && !ed25519::check_ladder(&q, &d).unwrap());
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        let q = nist384::derive("x").unwrap();
        assert!(nist384::check_mul(&q, &[1u8; 47]).is_err());
        assert!(nist384::check_mul(&q, &[0u8; 48]).is_err());
        assert!(nist384::check_mul(&q, &[0xFFu8; 48]).is_err());
        let mut bad = q.clone();
        bad[60] ^= 1;
        assert!(nist384::decode(&bad).is_err());
        assert!(nist384::decode(&q[..96]).is_err());
        assert!(ed25519::decode(&[0u8; 32]).is_err());
        let mut id = [0u8; 32];
        id[0] = 1;
        assert!(ed25519::decode(&id).is_err());
        assert!(ed25519::check_mul(&ed25519::derive("x").unwrap(), &[0xFFu8; 32]).is_err());
    }
}
