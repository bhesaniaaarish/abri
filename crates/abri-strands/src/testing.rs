// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Insecure, size-faithful test strands for the tests of the layers above the weave.
//!
//! **These strands provide no security.** Anyone who sees an encapsulation key and a ciphertext
//! can compute the shared secret. They exist so that envelope, policy and facade tests can build
//! wraps of the exact sizes of the real profiles quickly and deterministically. The module is
//! compiled only with the `testing` feature, which production builds must leave off, and every
//! test strand reports the implementation name [`TEST_IMPLEMENTATION`], which no policy should
//! ever mark Active.
//!
//! A test strand behaves like a key encapsulation mechanism with implicit rejection: a tampered
//! ciphertext or a wrong decapsulation key yields a different shared secret, and inputs of the
//! wrong length are errors.

use abri_core::{AlgId, AlgKind, Error, ImplId, Result, Zeroizing};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use crate::util::check_len;
use crate::StrandExt;

/// Implementation name reported by every test strand.
pub const TEST_IMPLEMENTATION: &str = "abri-strands-testing-INSECURE";

/// Length of a test strand's key generation seed, which is also its decapsulation key.
pub const TEST_SEED_LEN: usize = 32;

/// Length of a test strand's encapsulation coins, which open every ciphertext.
pub const TEST_COINS_LEN: usize = 32;

/// An insecure strand with the sizes of a real key encapsulation mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TestStrand {
    alg: AlgId,
    ek_len: usize,
    ct_len: usize,
    ss_len: usize,
}

impl TestStrand {
    /// Creates a test strand that reports `alg` and has its encapsulation key, ciphertext and
    /// shared secret lengths.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] when `alg` is not a key encapsulation mechanism.
    pub fn new(alg: AlgId) -> Result<Self> {
        match (
            alg.public_key_len(),
            alg.ciphertext_len(),
            alg.shared_secret_len(),
        ) {
            (Some(ek), Some(ct), Some(ss)) if alg.kind() == AlgKind::Kem => {
                Self::with_sizes(alg, ek, ct, ss)
            }
            _ => Err(Error::Unsupported(alg)),
        }
    }

    /// Creates a test strand that reports `alg` with explicit sizes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] when `alg` is not a key encapsulation mechanism, when
    /// `ek_len` is zero, when `ct_len` is shorter than [`TEST_COINS_LEN`], or when `ss_len` is not
    /// between 1 and 64.
    pub fn with_sizes(alg: AlgId, ek_len: usize, ct_len: usize, ss_len: usize) -> Result<Self> {
        if alg.kind() != AlgKind::Kem
            || ek_len == 0
            || ct_len < TEST_COINS_LEN
            || !(1..=64).contains(&ss_len)
        {
            return Err(Error::Unsupported(alg));
        }
        Ok(Self {
            alg,
            ek_len,
            ct_len,
            ss_len,
        })
    }

    /// Writes SHAKE256 of a domain byte, the algorithm code and the length-prefixed parts.
    fn xof(&self, domain: u8, parts: &[&[u8]], out: &mut [u8]) {
        let mut h = Shake256::default();
        h.update(&[domain]);
        h.update(&self.alg.code().to_be_bytes());
        for part in parts {
            h.update(&(part.len() as u64).to_be_bytes());
            h.update(part);
        }
        h.finalize_xof().read(out);
    }

    fn derive_ek(&self, dk: &[u8]) -> Vec<u8> {
        let mut ek = vec![0u8; self.ek_len];
        self.xof(0, &[dk], &mut ek);
        ek
    }

    fn secret(&self, ek: &[u8], ct: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut ss = Zeroizing::new(vec![0u8; self.ss_len]);
        self.xof(2, &[ek, ct], &mut ss);
        ss
    }

    fn alg_id(&self) -> AlgId {
        self.alg
    }

    fn ek_size(&self) -> usize {
        self.ek_len
    }

    fn ct_size(&self) -> usize {
        self.ct_len
    }

    fn check_ek_inner(&self, ek: &[u8]) -> Result<()> {
        check_len("test encapsulation key", self.ek_len, ek.len())
    }

    fn decaps_inner(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check_len("test decapsulation key", TEST_SEED_LEN, dk.len())?;
        check_len("test ciphertext", self.ct_len, ct.len())?;
        Ok(self.secret(&self.derive_ek(dk), ct))
    }
}

impl_kem_strand!(TestStrand);

impl StrandExt for TestStrand {
    fn implementation(&self) -> ImplId {
        ImplId::new(self.alg, TEST_IMPLEMENTATION, 0)
    }

    fn dk_len(&self) -> usize {
        TEST_SEED_LEN
    }

    fn ss_len(&self) -> usize {
        self.ss_len
    }

    fn keygen_seed_len(&self) -> usize {
        TEST_SEED_LEN
    }

    fn encaps_coins_len(&self) -> usize {
        TEST_COINS_LEN
    }

    fn keygen_derand(&self, seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len("test key generation seed", TEST_SEED_LEN, seed.len())?;
        Ok((self.derive_ek(seed), Zeroizing::new(seed.to_vec())))
    }

    fn encaps_derand(&self, ek: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len("test encapsulation key", self.ek_len, ek.len())?;
        check_len("test encapsulation randomness", TEST_COINS_LEN, coins.len())?;
        let mut ct = vec![0u8; self.ct_len];
        ct[..TEST_COINS_LEN].copy_from_slice(coins);
        self.xof(1, &[coins], &mut ct[TEST_COINS_LEN..]);
        let ss = self.secret(ek, &ct);
        Ok((ct, ss))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abri_core::KemStrand;

    #[test]
    fn test_strands_have_the_real_sizes_and_round_trip() {
        for alg in AlgId::ALL.into_iter().filter(|a| a.kind() == AlgKind::Kem) {
            let s = TestStrand::new(alg).unwrap();
            let (ek, dk) = s.keygen().unwrap();
            let (ct, ss) = s.encaps(&ek).unwrap();
            assert_eq!(Some(ek.len()), alg.public_key_len(), "{alg}");
            assert_eq!(Some(ct.len()), alg.ciphertext_len(), "{alg}");
            assert_eq!(Some(ss.len()), alg.shared_secret_len(), "{alg}");
            assert_eq!(*s.decaps(&dk, &ct).unwrap(), *ss);
            assert_eq!(s.implementation().implementation, TEST_IMPLEMENTATION);
            assert_eq!(s.alg(), alg);
        }
    }

    #[test]
    fn test_strands_reject_tampering_wrong_keys_and_bad_lengths() {
        let s = TestStrand::new(AlgId::MlKem768).unwrap();
        let (ek, dk) = s.keygen_derand(&[1; 32]).unwrap();
        let (ct, ss) = s.encaps_derand(&ek, &[2; 32]).unwrap();
        assert_eq!(
            s.encaps_derand(&ek, &[2; 32]).unwrap().0,
            ct,
            "deterministic"
        );
        for i in [0, 31, 32, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            assert_ne!(*s.decaps(&dk, &bad).unwrap(), *ss, "byte {i}");
        }
        let (_, other) = s.keygen_derand(&[3; 32]).unwrap();
        assert_ne!(*s.decaps(&other, &ct).unwrap(), *ss);
        assert!(s.encaps(&ek[1..]).is_err());
        assert!(s.decaps(&dk, &ct[1..]).is_err());
        assert!(s.decaps(&dk[1..], &ct).is_err());
        assert!(s.keygen_derand(&[0; 31]).is_err());
        assert!(s.encaps_derand(&ek, &[0; 33]).is_err());
    }

    #[test]
    fn test_strands_accept_only_kem_algorithms_and_sane_sizes() {
        assert_eq!(
            TestStrand::new(AlgId::MlDsa65),
            Err(Error::Unsupported(AlgId::MlDsa65))
        );
        assert_eq!(
            TestStrand::new(AlgId::SecretStrand),
            Err(Error::Unsupported(AlgId::SecretStrand))
        );
        assert!(TestStrand::with_sizes(AlgId::X25519, 32, 31, 32).is_err());
        assert!(TestStrand::with_sizes(AlgId::X25519, 0, 32, 32).is_err());
        assert!(TestStrand::with_sizes(AlgId::X25519, 32, 32, 65).is_err());
        assert!(TestStrand::with_sizes(AlgId::X25519, 32, 32, 32).is_ok());
    }
}
