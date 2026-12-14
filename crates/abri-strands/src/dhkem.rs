// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! DHKEM(P-384, HKDF-SHA384), the elliptic-curve strand, and DHKEM(X25519,
//! HKDF-SHA256), the reduced-size sentinel of the elliptic-curve family, both as specified in
//! RFC 9180 Section 4.1.
//!
//! Both strands run on the `hpke` crate, whose `Encap` and `Decap` are reachable through its
//! `Kem` trait. The test suite cross-checks them against an independent
//! implementation of RFC 9180 Section 4.1 built on `p384`, `x25519-dalek` and `hkdf`, and checks
//! the X25519 strand against the RFC 9180 test vectors.
//!
//! Key generation runs `DeriveKeyPair` on input keying material of `Nsk` bytes, and encapsulation
//! derives its ephemeral key the same way from its coins, so the deterministic variants reproduce
//! published vectors. P-384 public keys and encapsulated keys are uncompressed SEC1 points of 97
//! bytes and are fully validated: points off the curve, the point at infinity, out-of-range
//! coordinates and every other encoding are rejected. The shared secret is 48 bytes. The X25519
//! strand rejects an all-zero Diffie-Hellman output, as RFC 9180 Section 7.1.4 requires.

use abri_core::alg::{P384_DHKEM_EK_LEN, P384_DHKEM_ENC_LEN, P384_DHKEM_SS_LEN, X25519_LEN};
use abri_core::zeroize::Zeroize;
use abri_core::{AlgId, Error, ImplId, Result, Zeroizing};
use hpke::kem::{DhP384HkdfSha384, X25519HkdfSha256};
use hpke::{Deserializable, Kem as HpkeKem, Serializable};

use crate::util::{check_len, FixedRng};
use crate::StrandExt;

/// DHKEM(P-384) decapsulation key length: a scalar in big-endian form (`Nsk`).
pub const P384_DHKEM_DK_LEN: usize = 48;

/// DHKEM(X25519) decapsulation key length (`Nsk`).
pub const X25519_DHKEM_DK_LEN: usize = 32;

const HPKE_IMPLEMENTATION: &str = "hpke@0.15.2";
const HPKE_VERSION: u32 = 15_002;

/// `DeriveKeyPair(ikm)`, returning the serialized public and private keys.
fn derive<K: HpkeKem>(ikm: &[u8]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let (sk, pk) = K::derive_keypair(ikm);
    let mut sk_bytes = sk.to_bytes();
    let dk = Zeroizing::new(sk_bytes.to_vec());
    sk_bytes.as_mut_slice().zeroize();
    (pk.to_bytes().to_vec(), dk)
}

/// `Encap(pkR)` with the ephemeral key derived from `coins`.
fn encap<K: HpkeKem>(ek: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let pk =
        <K::PublicKey as Deserializable>::from_bytes(ek).map_err(|_| Error::InvalidPublicKey)?;
    let mut rng = FixedRng::new(coins);
    let result = K::encap_with_rng(&pk, None, &mut rng);
    let consumed = rng.finish();
    let (mut ss, enc) = result.map_err(|_| Error::InvalidPublicKey)?;
    let out = Zeroizing::new(ss.0.to_vec());
    ss.0.as_mut_slice().zeroize();
    consumed?;
    Ok((enc.to_bytes().to_vec(), out))
}

/// `Decap(enc, skR)`.
fn decap<K: HpkeKem>(dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let sk =
        <K::PrivateKey as Deserializable>::from_bytes(dk).map_err(|_| Error::InvalidSecretKey)?;
    let enc =
        <K::EncappedKey as Deserializable>::from_bytes(ct).map_err(|_| Error::InvalidCiphertext)?;
    let mut ss = K::decap(&sk, None, &enc).map_err(|_| Error::InvalidCiphertext)?;
    let out = Zeroizing::new(ss.0.to_vec());
    ss.0.as_mut_slice().zeroize();
    Ok(out)
}

/// DHKEM(P-384, HKDF-SHA384) of RFC 9180, the elliptic-curve strand.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct P384DhKem;

impl P384DhKem {
    fn alg_id(&self) -> AlgId {
        AlgId::P384Ecdh
    }

    fn ek_size(&self) -> usize {
        P384_DHKEM_EK_LEN
    }

    fn ct_size(&self) -> usize {
        P384_DHKEM_ENC_LEN
    }

    /// Checks the length and decodes the point (on the curve, not the point at infinity, every
    /// coordinate in range), as RFC 9180 requires of a public key.
    fn check_ek_inner(&self, ek: &[u8]) -> Result<()> {
        check_len("P-384 encapsulation key", P384_DHKEM_EK_LEN, ek.len())?;
        <<DhP384HkdfSha384 as HpkeKem>::PublicKey as Deserializable>::from_bytes(ek)
            .map(|_| ())
            .map_err(|_| Error::InvalidPublicKey)
    }

    fn decaps_inner(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check_len("P-384 decapsulation key", P384_DHKEM_DK_LEN, dk.len())?;
        check_len("P-384 encapsulated key", P384_DHKEM_ENC_LEN, ct.len())?;
        decap::<DhP384HkdfSha384>(dk, ct)
    }
}

impl_kem_strand!(P384DhKem);

impl StrandExt for P384DhKem {
    fn implementation(&self) -> ImplId {
        ImplId::new(AlgId::P384Ecdh, HPKE_IMPLEMENTATION, HPKE_VERSION)
    }

    fn dk_len(&self) -> usize {
        P384_DHKEM_DK_LEN
    }

    fn ss_len(&self) -> usize {
        P384_DHKEM_SS_LEN
    }

    fn keygen_seed_len(&self) -> usize {
        P384_DHKEM_DK_LEN
    }

    fn encaps_coins_len(&self) -> usize {
        P384_DHKEM_DK_LEN
    }

    fn keygen_derand(&self, seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len("P-384 input keying material", P384_DHKEM_DK_LEN, seed.len())?;
        Ok(derive::<DhP384HkdfSha384>(seed))
    }

    fn encaps_derand(&self, ek: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len("P-384 encapsulation key", P384_DHKEM_EK_LEN, ek.len())?;
        check_len(
            "P-384 ephemeral input keying material",
            P384_DHKEM_DK_LEN,
            coins.len(),
        )?;
        encap::<DhP384HkdfSha384>(ek, coins)
    }
}

/// DHKEM(X25519, HKDF-SHA256) of RFC 9180, kept only as a reduced-size sentinel of the
/// elliptic-curve family.
///
/// A sentinel is never counted toward a floor; it gives an earlier signal of an elliptic-curve
/// break than the deployed P-384 strand.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct X25519DhKem;

impl X25519DhKem {
    fn alg_id(&self) -> AlgId {
        AlgId::X25519
    }

    fn ek_size(&self) -> usize {
        X25519_LEN
    }

    fn ct_size(&self) -> usize {
        X25519_LEN
    }

    /// Checks the length and refuses the all-zero key (every 32-byte string is an X25519
    /// public key; the all-zero shared secret of a low-order key is refused at encapsulation).
    fn check_ek_inner(&self, ek: &[u8]) -> Result<()> {
        check_len("X25519 encapsulation key", X25519_LEN, ek.len())?;
        if ek.iter().all(|b| *b == 0) {
            return Err(Error::InvalidPublicKey);
        }
        <<X25519HkdfSha256 as HpkeKem>::PublicKey as Deserializable>::from_bytes(ek)
            .map(|_| ())
            .map_err(|_| Error::InvalidPublicKey)
    }

    fn decaps_inner(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check_len("X25519 decapsulation key", X25519_DHKEM_DK_LEN, dk.len())?;
        check_len("X25519 encapsulated key", X25519_LEN, ct.len())?;
        decap::<X25519HkdfSha256>(dk, ct)
    }
}

impl_kem_strand!(X25519DhKem);

impl StrandExt for X25519DhKem {
    fn implementation(&self) -> ImplId {
        ImplId::new(AlgId::X25519, HPKE_IMPLEMENTATION, HPKE_VERSION)
    }

    fn dk_len(&self) -> usize {
        X25519_DHKEM_DK_LEN
    }

    fn ss_len(&self) -> usize {
        X25519_LEN
    }

    fn keygen_seed_len(&self) -> usize {
        X25519_DHKEM_DK_LEN
    }

    fn encaps_coins_len(&self) -> usize {
        X25519_DHKEM_DK_LEN
    }

    fn keygen_derand(&self, seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len(
            "X25519 input keying material",
            X25519_DHKEM_DK_LEN,
            seed.len(),
        )?;
        Ok(derive::<X25519HkdfSha256>(seed))
    }

    fn encaps_derand(&self, ek: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len("X25519 encapsulation key", X25519_LEN, ek.len())?;
        check_len(
            "X25519 ephemeral input keying material",
            X25519_DHKEM_DK_LEN,
            coins.len(),
        )?;
        encap::<X25519HkdfSha256>(ek, coins)
    }
}
