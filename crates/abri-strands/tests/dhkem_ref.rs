// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Independent implementation of RFC 9180 Section 4.1 (DeriveKeyPair, Encap and Decap of DHKEM)
//! on `p384`, `x25519-dalek` and `hkdf`, used to cross-check the strands that run on the `hpke`
//! crate.
//!
//! The reference is first anchored to the RFC 9180 X25519 vectors, which exercise the same
//! labeled extract and expand code as the P-384 suite; it then must agree with the P-384 strand
//! byte for byte on keys, encapsulated keys and shared secrets, in both directions.

mod common;

use abri_core::{AlgId, KemStrand};
use abri_strands::{P384DhKem, StrandExt, X25519DhKem};
use common::hex;
use hkdf::Hkdf;
use p384::elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest, Sha256, Sha384};

#[derive(Clone, Copy)]
enum Kdf {
    Sha256,
    Sha384,
}

/// A DHKEM suite: the KEM identifier, its KDF and `Nsecret`.
struct Suite {
    kem_id: u16,
    kdf: Kdf,
    n_secret: usize,
}

const P384: Suite = Suite {
    kem_id: 0x0011,
    kdf: Kdf::Sha384,
    n_secret: 48,
};
const X25519: Suite = Suite {
    kem_id: 0x0020,
    kdf: Kdf::Sha256,
    n_secret: 32,
};

impl Suite {
    fn suite_id(&self) -> Vec<u8> {
        [b"KEM".as_slice(), &self.kem_id.to_be_bytes()].concat()
    }

    fn extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self.kdf {
            Kdf::Sha256 => Hkdf::<Sha256>::extract(Some(salt), ikm).0.to_vec(),
            Kdf::Sha384 => Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec(),
        }
    }

    fn expand(&self, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut okm = vec![0u8; len];
        match self.kdf {
            Kdf::Sha256 => Hkdf::<Sha256>::from_prk(prk)
                .unwrap()
                .expand(info, &mut okm)
                .unwrap(),
            Kdf::Sha384 => Hkdf::<Sha384>::from_prk(prk)
                .unwrap()
                .expand(info, &mut okm)
                .unwrap(),
        }
        okm
    }

    /// `LabeledExtract(salt, label, ikm)`.
    fn labeled_extract(&self, salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
        self.extract(
            salt,
            &[b"HPKE-v1".as_slice(), &self.suite_id(), label, ikm].concat(),
        )
    }

    /// `LabeledExpand(prk, label, info, L)`.
    fn labeled_expand(&self, prk: &[u8], label: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let l = u16::try_from(len).unwrap().to_be_bytes();
        self.expand(
            prk,
            &[l.as_slice(), b"HPKE-v1", &self.suite_id(), label, info].concat(),
            len,
        )
    }

    /// `ExtractAndExpand(dh, kem_context)`.
    fn extract_and_expand(&self, dh: &[u8], kem_context: &[u8]) -> Vec<u8> {
        let prk = self.labeled_extract(b"", b"eae_prk", dh);
        self.labeled_expand(&prk, b"shared_secret", kem_context, self.n_secret)
    }
}

/// `SerializePublicKey` for P-384: the uncompressed SEC1 point.
fn p384_serialize(pk: &p384::PublicKey) -> Vec<u8> {
    pk.as_affine().to_sec1_point(false).as_bytes().to_vec()
}

/// `DeserializePublicKey` for P-384: only the uncompressed form, fully validated.
fn p384_deserialize(bytes: &[u8]) -> Option<p384::PublicKey> {
    if bytes.len() != 97 || bytes[0] != 0x04 {
        return None;
    }
    p384::PublicKey::from_sec1_bytes(bytes).ok()
}

/// `DeriveKeyPair(ikm)` for P-384; the candidate bitmask is 0xFF, so it leaves the bytes as they
/// are.
fn p384_derive(ikm: &[u8]) -> (p384::SecretKey, Vec<u8>) {
    let prk = P384.labeled_extract(b"", b"dkp_prk", ikm);
    for counter in 0u8..=255 {
        let bytes = P384.labeled_expand(&prk, b"candidate", &[counter], 48);
        if let Ok(sk) = p384::SecretKey::from_slice(&bytes) {
            let pk = p384_serialize(&sk.public_key());
            return (sk, pk);
        }
    }
    panic!("DeriveKeyPairError");
}

fn p384_dh(sk: &p384::SecretKey, pk: &p384::PublicKey) -> Vec<u8> {
    p384::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine())
        .raw_secret_bytes()
        .to_vec()
}

/// `Encap(pkR)` with the ephemeral key derived from `ikm_e`; returns `(enc, shared_secret)`.
fn p384_encap(pk_rm: &[u8], ikm_e: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let pk_r = p384_deserialize(pk_rm).expect("valid recipient key");
    let (sk_e, enc) = p384_derive(ikm_e);
    let dh = p384_dh(&sk_e, &pk_r);
    let ss = P384.extract_and_expand(&dh, &[enc.as_slice(), pk_rm].concat());
    (enc, ss)
}

/// `Decap(enc, skR)`.
fn p384_decap(enc: &[u8], sk_r: &p384::SecretKey) -> Option<Vec<u8>> {
    let pk_e = p384_deserialize(enc)?;
    let dh = p384_dh(sk_r, &pk_e);
    let pk_rm = p384_serialize(&sk_r.public_key());
    Some(P384.extract_and_expand(&dh, &[enc, pk_rm.as_slice()].concat()))
}

/// `DeriveKeyPair(ikm)` for X25519.
fn x25519_derive(ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = X25519.labeled_extract(b"", b"dkp_prk", ikm);
    let sk: [u8; 32] = X25519
        .labeled_expand(&prk, b"sk", b"", 32)
        .try_into()
        .unwrap();
    (
        sk,
        x25519_dalek::x25519(sk, x25519_dalek::X25519_BASEPOINT_BYTES),
    )
}

/// `Encap(pkR)` for X25519; returns `(enc, shared_secret)`.
fn x25519_encap(pk_rm: &[u8; 32], ikm_e: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (sk_e, pk_e) = x25519_derive(ikm_e);
    let dh = x25519_dalek::x25519(sk_e, *pk_rm);
    assert_ne!(dh, [0u8; 32]);
    (
        pk_e.to_vec(),
        X25519.extract_and_expand(&dh, &[pk_e.as_slice(), pk_rm].concat()),
    )
}

/// Deterministic test inputs of `len` bytes.
fn ikm(tag: &str, i: u32, len: usize) -> Vec<u8> {
    let mut h = Sha384::new();
    h.update(tag.as_bytes());
    h.update(i.to_be_bytes());
    h.finalize()[..len].to_vec()
}

#[test]
fn reference_reproduces_the_rfc9180_x25519_vectors() {
    // RFC 9180 Appendix A.1.1.
    let ikm_r = hex("6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037");
    let ikm_e = hex("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
    let (sk_r, pk_r) = x25519_derive(&ikm_r);
    assert_eq!(
        sk_r.to_vec(),
        hex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")
    );
    assert_eq!(
        pk_r.to_vec(),
        hex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
    );
    let (enc, ss) = x25519_encap(&pk_r, &ikm_e);
    assert_eq!(
        enc,
        hex("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
    );
    assert_eq!(
        ss,
        hex("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc")
    );
}

#[test]
fn p384_strand_agrees_with_the_reference_in_both_directions() {
    let s = P384DhKem;
    assert_eq!(s.alg(), AlgId::P384Ecdh);
    for i in 0..12 {
        let ikm_r = ikm("recipient", i, 48);
        let ikm_e = ikm("ephemeral", i, 48);
        let (sk_ref, pk_ref) = p384_derive(&ikm_r);
        let (ek, dk) = s.keygen_derand(&ikm_r).unwrap();
        assert_eq!(ek, pk_ref, "DeriveKeyPair public key {i}");
        assert_eq!(
            dk.as_slice(),
            sk_ref.to_bytes().as_slice(),
            "DeriveKeyPair private key {i}"
        );

        let (enc, ss) = s.encaps_derand(&ek, &ikm_e).unwrap();
        let (enc_ref, ss_ref) = p384_encap(&pk_ref, &ikm_e);
        assert_eq!(enc, enc_ref, "Encap enc {i}");
        assert_eq!(*ss, ss_ref, "Encap shared secret {i}");
        assert_eq!(enc.len(), 97);
        assert_eq!(ss.len(), 48);

        assert_eq!(
            p384_decap(&enc, &sk_ref).unwrap(),
            *ss,
            "reference Decap of strand enc {i}"
        );
        assert_eq!(
            *s.decaps(&dk, &enc_ref).unwrap(),
            ss_ref,
            "strand Decap of reference enc {i}"
        );
    }
}

#[test]
fn p384_random_keys_agree_with_the_reference() {
    let s = P384DhKem;
    for _ in 0..4 {
        let (ek, dk) = s.keygen().unwrap();
        let (enc, ss) = s.encaps(&ek).unwrap();
        let sk_ref = p384::SecretKey::from_slice(&dk).unwrap();
        assert_eq!(p384_serialize(&sk_ref.public_key()), ek);
        assert_eq!(p384_decap(&enc, &sk_ref).unwrap(), *ss);
    }
}

#[test]
fn x25519_strand_agrees_with_the_reference() {
    let s = X25519DhKem;
    for i in 0..12 {
        let ikm_r = ikm("recipient", i, 32);
        let ikm_e = ikm("ephemeral", i, 32);
        let (sk_ref, pk_ref) = x25519_derive(&ikm_r);
        let (ek, dk) = s.keygen_derand(&ikm_r).unwrap();
        assert_eq!(ek, pk_ref.to_vec());
        // RFC 9180 Section 7.1.2: SerializePrivateKey clamps X25519 private keys.
        assert_eq!(dk.to_vec(), common::clamp25519(&sk_ref));
        let (enc, ss) = s.encaps_derand(&ek, &ikm_e).unwrap();
        let (enc_ref, ss_ref) = x25519_encap(&pk_ref, &ikm_e);
        assert_eq!(enc, enc_ref);
        assert_eq!(*ss, ss_ref);
        assert_eq!(*s.decaps(&dk, &enc).unwrap(), ss_ref);
    }
}
