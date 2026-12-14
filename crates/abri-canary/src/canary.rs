// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The [`Canary`] record and its constructors.
//!
//! A canary is a public challenge whose answer nobody knows unless a primitive is broken. Every
//! field is public data: a derived curve point, a derived verifying key, a derived hash target,
//! or an encapsulation key, ciphertext and digest of a destroyed answer. No field is, or can be
//! turned into, a usable secret.

use abri_core::enc::decode_exact;
use abri_core::{
    ct_eq, digest2, lp, AlgId, AlgKind, Decoder, Encoder, Error, Group, ImplId, Result,
};

use crate::curves::{ed25519, nist256, nist384};
use crate::destroyed;
use crate::hashes::{self, HashFamily, HashFn};
use crate::labels;
use crate::ladder::Rung;

/// What a verified claim against a canary says about the world.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Subject {
    /// One algorithm.
    Alg(AlgId),
    /// A construction group, such as all 384-bit curves.
    Group(Group),
    /// A hash family.
    Hash(HashFamily),
}

/// Kind of a canary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanaryKind {
    /// Keyless P-384 point from RFC 9380 hash to curve.
    KeylessP384,
    /// Keyless P-256 sentinel point (256-bit curves are on Watch).
    KeylessP256,
    /// Keyless Ed25519 sentinel point (256-bit curves are on Watch).
    KeylessEd25519,
    /// Keyless SLH-DSA verifying key of the given parameter set.
    KeylessSlhDsa(AlgId),
    /// Hash target of the given function, kept to `bits` leading bits.
    HashTarget(HashFn, u16),
    /// Destroyed-randomness KEM canary of the given strand algorithm.
    KemDestroyed(AlgId),
    /// Keyless ML-DSA verifying key of the given parameter set (validation scope): only `rho`
    /// and `t1` derived from the label are published, so an accepted signature proves a
    /// verifier or validation flaw of the engine that accepted it.
    KeylessMlDsa(AlgId),
    /// Destroyed-randomness ML-DSA canary: a verifying key and a commitment to its secret
    /// vectors `s1 || s2`.
    SigDestroyed(AlgId),
    /// Destroyed-randomness cipher canary (AES-256-GCM or ChaCha20-Poly1305): nonce, public
    /// plaintext, ciphertext and a commitment to the key.
    CipherDestroyed(AlgId),
}

impl CanaryKind {
    fn encode(&self, e: &mut Encoder) {
        match *self {
            CanaryKind::KeylessP384 => e.put_u8(1).put_u16(0).put_u16(0),
            CanaryKind::KeylessP256 => e.put_u8(2).put_u16(0).put_u16(0),
            CanaryKind::KeylessEd25519 => e.put_u8(3).put_u16(0).put_u16(0),
            CanaryKind::KeylessSlhDsa(a) => e.put_u8(4).put_u16(a.code()).put_u16(0),
            CanaryKind::HashTarget(h, bits) => {
                e.put_u8(5).put_u16(u16::from(h.code())).put_u16(bits)
            }
            CanaryKind::KemDestroyed(a) => e.put_u8(6).put_u16(a.code()).put_u16(0),
            CanaryKind::KeylessMlDsa(a) => e.put_u8(7).put_u16(a.code()).put_u16(0),
            CanaryKind::SigDestroyed(a) => e.put_u8(8).put_u16(a.code()).put_u16(0),
            CanaryKind::CipherDestroyed(a) => e.put_u8(9).put_u16(a.code()).put_u16(0),
        };
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        let tag = d.get_u8()?;
        let a = d.get_u16()?;
        let b = d.get_u16()?;
        let alg = || AlgId::from_code(a).ok_or(Error::UnknownAlgorithm(a));
        match tag {
            1..=3 if a == 0 && b == 0 => Ok(match tag {
                1 => CanaryKind::KeylessP384,
                2 => CanaryKind::KeylessP256,
                _ => CanaryKind::KeylessEd25519,
            }),
            4 if b == 0 => Ok(CanaryKind::KeylessSlhDsa(alg()?)),
            5 => {
                let h = u8::try_from(a)
                    .ok()
                    .and_then(HashFn::from_code)
                    .ok_or(Error::NonCanonical("hash function code"))?;
                Ok(CanaryKind::HashTarget(h, b))
            }
            6 if b == 0 => Ok(CanaryKind::KemDestroyed(alg()?)),
            7 if b == 0 => Ok(CanaryKind::KeylessMlDsa(alg()?)),
            8 if b == 0 => Ok(CanaryKind::SigDestroyed(alg()?)),
            9 if b == 0 => Ok(CanaryKind::CipherDestroyed(alg()?)),
            _ => Err(Error::NonCanonical("canary kind")),
        }
    }
}

/// A canary: public data only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canary {
    /// Kind of the canary.
    pub kind: CanaryKind,
    /// Public label from which a keyless canary is derived; a random tag for a KEM canary.
    pub label: String,
    /// Implementation that produced a KEM canary; `None` for mathematical canaries.
    pub implementation: Option<ImplId>,
    /// Public point, verifying key, hash target or encapsulation key.
    pub public: Vec<u8>,
    /// Ciphertext of a KEM canary; empty otherwise.
    pub aux: Vec<u8>,
    /// Dual digest of the destroyed shared secret of a KEM canary; `None` otherwise.
    pub answer: Option<[u8; 64]>,
}

fn slh_material(alg: AlgId, label: &str) -> Result<Vec<u8>> {
    let len = alg.public_key_len().ok_or(Error::Unsupported(alg))?;
    let mut seed = lp(labels::SLH_DSA.as_bytes());
    seed.extend_from_slice(&lp(alg.name().as_bytes()));
    seed.extend_from_slice(&lp(label.as_bytes()));
    match alg {
        AlgId::SlhDsaSha2_128s | AlgId::SlhDsaSha2_256s => Ok(hashes::shake256_primary(&seed, len)),
        AlgId::SlhDsaShake128s | AlgId::SlhDsaShake256s => {
            Ok(HashFn::Sha512.digest_primary(&seed)[..len].to_vec())
        }
        other => Err(Error::Unsupported(other)),
    }
}

fn slh_material_second(alg: AlgId, label: &str) -> Result<Vec<u8>> {
    let len = alg.public_key_len().ok_or(Error::Unsupported(alg))?;
    let mut seed = lp(labels::SLH_DSA.as_bytes());
    seed.extend_from_slice(&lp(alg.name().as_bytes()));
    seed.extend_from_slice(&lp(label.as_bytes()));
    match alg {
        AlgId::SlhDsaSha2_128s | AlgId::SlhDsaSha2_256s => Ok(hashes::shake256_second(&seed, len)),
        AlgId::SlhDsaShake128s | AlgId::SlhDsaShake256s => {
            Ok(HashFn::Sha512.digest_second(&seed)[..len].to_vec())
        }
        other => Err(Error::Unsupported(other)),
    }
}

impl Canary {
    /// Creates the keyless P-384 canary of `label` (RFC 9380 `P384_XMD:SHA-384_SSWU_RO_`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Backend`] when hashing to the curve fails.
    pub fn keyless_p384(label: &str) -> Result<Self> {
        Ok(Self::math(
            CanaryKind::KeylessP384,
            label,
            nist384::derive(label)?,
        ))
    }

    /// Creates the keyless P-256 sentinel canary of `label`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Backend`] when hashing to the curve fails.
    pub fn keyless_p256(label: &str) -> Result<Self> {
        Ok(Self::math(
            CanaryKind::KeylessP256,
            label,
            nist256::derive(label)?,
        ))
    }

    /// Creates the keyless Ed25519 sentinel canary of `label`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Backend`] when no candidate point is found.
    pub fn keyless_ed25519(label: &str) -> Result<Self> {
        Ok(Self::math(
            CanaryKind::KeylessEd25519,
            label,
            ed25519::derive(label)?,
        ))
    }

    /// Creates the keyless SLH-DSA canary of `alg` and `label`: a verifying key made of hash
    /// output from the other hash family (SHAKE256 for the SHA-2 sets, SHA-512 for the SHAKE
    /// sets), so no signing key exists.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] when `alg` is not an SLH-DSA parameter set.
    pub fn keyless_slh_dsa(alg: AlgId, label: &str) -> Result<Self> {
        Ok(Self::math(
            CanaryKind::KeylessSlhDsa(alg),
            label,
            slh_material(alg, label)?,
        ))
    }

    /// Creates the hash target canary of `hash` for `label`, kept to `bits` bits, derived under
    /// the other hash family.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NonCanonical`] when `bits` is out of range.
    pub fn hash_target(hash: HashFn, bits: u16, label: &str) -> Result<Self> {
        Ok(Self::math(
            CanaryKind::HashTarget(hash, bits),
            label,
            hashes::derive_target(hash, bits, label)?,
        ))
    }

    /// Creates the validation-scope keyless ML-DSA canary of `label` (Table 8): the verifying
    /// key `rho || t1` is derived from the label, so no signing key exists, and a signature that
    /// an engine accepts proves a fault of that engine.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] when `alg` is not ML-DSA-65 or ML-DSA-87.
    pub fn keyless_ml_dsa(alg: AlgId, label: &str) -> Result<Self> {
        Ok(Self::math(
            CanaryKind::KeylessMlDsa(alg),
            label,
            destroyed::keyless_ml_dsa_key(alg, label, false)?,
        ))
    }

    /// Creates a destroyed-randomness ML-DSA canary (see [`crate::destroyed::ml_dsa`]).
    ///
    /// # Errors
    ///
    /// See [`crate::destroyed::ml_dsa`].
    pub fn destroyed_ml_dsa(alg: AlgId) -> Result<Self> {
        destroyed::ml_dsa(alg)
    }

    /// Creates a destroyed-randomness cipher canary (see [`crate::destroyed::cipher`]).
    ///
    /// # Errors
    ///
    /// See [`crate::destroyed::cipher`].
    pub fn destroyed_cipher(alg: AlgId) -> Result<Self> {
        destroyed::cipher(alg)
    }

    fn math(kind: CanaryKind, label: &str, public: Vec<u8>) -> Self {
        Self {
            kind,
            label: label.to_owned(),
            implementation: None,
            public,
            aux: Vec::new(),
            answer: None,
        }
    }

    /// Returns what a verified claim against this canary says about the world.
    pub fn subject(&self) -> Subject {
        match self.kind {
            CanaryKind::KeylessP384 => Subject::Group(Group::Ec384),
            CanaryKind::KeylessP256 | CanaryKind::KeylessEd25519 => Subject::Group(Group::Ec256),
            CanaryKind::KeylessSlhDsa(a)
            | CanaryKind::KemDestroyed(a)
            | CanaryKind::KeylessMlDsa(a)
            | CanaryKind::SigDestroyed(a)
            | CanaryKind::CipherDestroyed(a) => Subject::Alg(a),
            CanaryKind::HashTarget(h, _) => Subject::Hash(h.family()),
        }
    }

    /// Returns the rung of the canary relative to its subject: [`Rung::Deployed`] at the full
    /// deployed width, otherwise [`Rung::Intermediate`] (a hash target of at least half the
    /// digest) or [`Rung::Reduced`]. Only a claim at the deployed rung speaks for an algorithm or
    /// implementation; a claim on a lower rung is a calibration result.
    ///
    /// The P-256 and Ed25519 sentinels are at the deployed width of their own subject, the
    /// 256-bit group, which holds only sentinels; on a curve ladder they serve as the reduced
    /// and intermediate rungs of the elliptic-curve family, and the ladder caps their alert.
    pub fn rung(&self) -> Rung {
        match self.kind {
            CanaryKind::HashTarget(h, bits) => {
                let full = (h.digest_len() * 8) as u16;
                if bits >= full {
                    Rung::Deployed
                } else if bits >= full / 2 {
                    Rung::Intermediate
                } else {
                    Rung::Reduced
                }
            }
            _ => Rung::Deployed,
        }
    }

    /// Returns the algorithms that fall with a verified claim at algorithm scope.
    pub fn affected_algs(&self) -> Vec<AlgId> {
        match self.subject() {
            Subject::Alg(a) => vec![a],
            Subject::Group(g) => AlgId::ALL.into_iter().filter(|a| a.group() == g).collect(),
            Subject::Hash(HashFamily::Sha2) => vec![
                AlgId::SlhDsaSha2_128s,
                AlgId::SlhDsaSha2_256s,
                AlgId::LmsSha256M32H5,
            ],
            Subject::Hash(HashFamily::Sha3) => vec![AlgId::SlhDsaShake128s, AlgId::SlhDsaShake256s],
        }
    }

    fn body(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        self.kind.encode(&mut e);
        e.put_str(&self.label);
        match &self.implementation {
            Some(i) => {
                e.put_bool(true);
                i.encode(&mut e);
            }
            None => {
                e.put_bool(false);
            }
        }
        e.put_bytes(&self.public).put_bytes(&self.aux);
        match &self.answer {
            Some(a) => e.put_bool(true).put_bytes(a),
            None => e.put_bool(false),
        };
        e.finish()
    }

    /// Returns the canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        self.body()
    }

    /// Decodes and validates a canary.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed encoding, trailing bytes, or a canary that fails
    /// [`Canary::validate`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let c = decode_exact(bytes, |d| {
            let kind = CanaryKind::decode(d)?;
            let label = d.get_str()?.to_owned();
            let implementation = if d.get_bool()? {
                Some(ImplId::decode(d)?)
            } else {
                None
            };
            let public = d.get_bytes()?.to_vec();
            let aux = d.get_bytes()?.to_vec();
            let answer = if d.get_bool()? {
                Some(
                    d.get_array::<64>()
                        .map_err(|_| Error::NonCanonical("answer digest"))?,
                )
            } else {
                None
            };
            Ok(Canary {
                kind,
                label,
                implementation,
                public,
                aux,
                answer,
            })
        })?;
        c.validate()?;
        Ok(c)
    }

    /// Returns the 64-byte canary identifier, `digest2(ID, [encoding])`.
    pub fn id(&self) -> [u8; 64] {
        digest2(labels::ID, &[&self.body()])
    }

    /// Checks the canary: a keyless canary must equal its derivation from the label (computed
    /// again with the second hash engine where one exists), and a KEM canary must have the
    /// lengths of its algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NonCanonical`] or [`Error::InvalidLength`] when a field is wrong.
    pub fn validate(&self) -> Result<()> {
        let math_ok = |expect: Vec<u8>| -> Result<()> {
            if self.implementation.is_some() || !self.aux.is_empty() || self.answer.is_some() {
                return Err(Error::NonCanonical(
                    "mathematical canary carries KEM fields",
                ));
            }
            if ct_eq(&expect, &self.public) {
                Ok(())
            } else {
                Err(Error::NonCanonical(
                    "canary is not the derivation of its label",
                ))
            }
        };
        match self.kind {
            CanaryKind::KeylessP384 => math_ok(nist384::derive(&self.label)?),
            CanaryKind::KeylessP256 => math_ok(nist256::derive(&self.label)?),
            CanaryKind::KeylessEd25519 => math_ok(ed25519::derive(&self.label)?),
            CanaryKind::KeylessSlhDsa(a) => {
                let first = slh_material(a, &self.label)?;
                if first != slh_material_second(a, &self.label)? {
                    return Err(Error::Backend("hash engines disagree"));
                }
                math_ok(first)
            }
            CanaryKind::HashTarget(h, bits) => {
                let first = hashes::derive_target(h, bits, &self.label)?;
                if first != hashes::derive_target_second(h, bits, &self.label)? {
                    return Err(Error::Backend("hash engines disagree"));
                }
                math_ok(first)
            }
            CanaryKind::KeylessMlDsa(a) => {
                let first = destroyed::keyless_ml_dsa_key(a, &self.label, false)?;
                if first != destroyed::keyless_ml_dsa_key(a, &self.label, true)? {
                    return Err(Error::Backend("hash engines disagree"));
                }
                math_ok(first)
            }
            CanaryKind::SigDestroyed(a) => {
                destroyed::ml_dsa_level(a)?;
                self.check_destroyed_fields(a)?;
                Self::check_len("verifying key", self.public.len(), a.public_key_len())?;
                if !self.aux.is_empty() {
                    return Err(Error::NonCanonical("signature canary carries a ciphertext"));
                }
                Ok(())
            }
            CanaryKind::CipherDestroyed(a) => {
                if !destroyed::is_cipher(a) {
                    return Err(Error::Unsupported(a));
                }
                self.check_destroyed_fields(a)?;
                Self::check_len(
                    "nonce and plaintext",
                    self.public.len(),
                    Some(destroyed::CIPHER_NONCE_LEN + destroyed::CIPHER_PLAINTEXT_LEN),
                )?;
                Self::check_len("ciphertext", self.aux.len(), Some(destroyed::CIPHER_CT_LEN))?;
                let plaintext = &self.public[destroyed::CIPHER_NONCE_LEN..];
                let first = destroyed::cipher_plaintext(a, &self.label, false);
                if first != destroyed::cipher_plaintext(a, &self.label, true) {
                    return Err(Error::Backend("hash engines disagree"));
                }
                if !ct_eq(&first, plaintext) {
                    return Err(Error::NonCanonical(
                        "cipher canary plaintext is not the derivation of its label",
                    ));
                }
                Ok(())
            }
            CanaryKind::KemDestroyed(a) => {
                if a.kind() != AlgKind::Kem {
                    return Err(Error::NonCanonical("not a KEM"));
                }
                let imp = self
                    .implementation
                    .as_ref()
                    .ok_or(Error::NonCanonical("missing implementation"))?;
                if imp.alg != a || self.answer.is_none() {
                    return Err(Error::NonCanonical("KEM canary fields"));
                }
                for (what, got, want) in [
                    ("encapsulation key", self.public.len(), a.public_key_len()),
                    ("ciphertext", self.aux.len(), a.ciphertext_len()),
                ] {
                    let want = want.ok_or(Error::Unsupported(a))?;
                    if got != want {
                        return Err(Error::InvalidLength {
                            what,
                            expected: want,
                            actual: got,
                        });
                    }
                }
                Ok(())
            }
        }
    }
}

impl Canary {
    fn check_destroyed_fields(&self, alg: AlgId) -> Result<()> {
        let imp = self
            .implementation
            .as_ref()
            .ok_or(Error::NonCanonical("missing implementation"))?;
        if imp.alg != alg || self.answer.is_none() {
            return Err(Error::NonCanonical("destroyed-randomness canary fields"));
        }
        Ok(())
    }

    fn check_len(what: &'static str, got: usize, want: Option<usize>) -> Result<()> {
        let want = want.ok_or(Error::NonCanonical("unknown length"))?;
        if got != want {
            return Err(Error::InvalidLength {
                what,
                expected: want,
                actual: got,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_keyless_kind_round_trips_and_validates() {
        let all = [
            Canary::keyless_p384("lbl").unwrap(),
            Canary::keyless_p256("lbl").unwrap(),
            Canary::keyless_ed25519("lbl").unwrap(),
            Canary::keyless_slh_dsa(AlgId::SlhDsaSha2_128s, "lbl").unwrap(),
            Canary::keyless_slh_dsa(AlgId::SlhDsaSha2_256s, "lbl").unwrap(),
            Canary::keyless_slh_dsa(AlgId::SlhDsaShake128s, "lbl").unwrap(),
            Canary::keyless_slh_dsa(AlgId::SlhDsaShake256s, "lbl").unwrap(),
            Canary::hash_target(HashFn::Sha256, 256, "lbl").unwrap(),
            Canary::hash_target(HashFn::Sha3_512, 64, "lbl").unwrap(),
        ];
        let mut ids = std::collections::BTreeSet::new();
        for c in &all {
            c.validate().unwrap();
            assert_eq!(&Canary::decode(&c.encode()).unwrap(), c);
            assert!(ids.insert(c.id()));
            assert!(c.implementation.is_none() && c.answer.is_none());
        }
        assert_eq!(all[0].public.len(), 97);
        assert_eq!(all[3].public.len(), 32);
        assert_eq!(all[4].public.len(), 64);
    }

    #[test]
    fn a_tampered_or_truncated_canary_is_rejected() {
        let c = Canary::keyless_p384("lbl").unwrap();
        let bytes = c.encode();
        for i in [bytes.len() - 1, bytes.len() / 2] {
            let mut t = bytes.clone();
            t[i] ^= 1;
            assert!(Canary::decode(&t).is_err());
        }
        assert!(Canary::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(Canary::decode(&extra).is_err());
        // A point whose discrete logarithm is known is not the derivation of its label.
        let mut known = c.clone();
        let mut d = vec![0u8; 48];
        d[47] = 3;
        known.public = nist384::public_from_scalar(&d).unwrap();
        assert!(known.validate().is_err());
        // Unknown kind tag.
        let mut e = Encoder::new();
        e.put_u8(42).put_u16(0).put_u16(0);
        assert!(Canary::decode(&e.finish()).is_err());
    }

    #[test]
    fn subjects_and_affected_algorithms() {
        assert_eq!(
            Canary::keyless_p384("a").unwrap().subject(),
            Subject::Group(Group::Ec384)
        );
        assert!(Canary::keyless_p384("a")
            .unwrap()
            .affected_algs()
            .contains(&AlgId::EcdsaP384));
        let ed = Canary::keyless_ed25519("a").unwrap();
        assert_eq!(ed.subject(), Subject::Group(Group::Ec256));
        assert!(ed.affected_algs().contains(&AlgId::X25519));
        let h = Canary::hash_target(HashFn::Sha256, 128, "a").unwrap();
        assert_eq!(h.subject(), Subject::Hash(HashFamily::Sha2));
        assert_eq!(h.rung(), Rung::Intermediate);
        assert_eq!(
            Canary::hash_target(HashFn::Sha256, 48, "a").unwrap().rung(),
            Rung::Reduced
        );
        assert_eq!(
            Canary::hash_target(HashFn::Sha3_512, 512, "a")
                .unwrap()
                .rung(),
            Rung::Deployed
        );
        assert_eq!(ed.rung(), Rung::Deployed);
        assert!(h.affected_algs().contains(&AlgId::SlhDsaSha2_128s));
        assert!(Canary::keyless_slh_dsa(AlgId::MlDsa65, "a").is_err());
    }
}
