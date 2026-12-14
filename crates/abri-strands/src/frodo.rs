// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! FrodoKEM-976 and FrodoKEM-1344 in the salted form of ISO/IEC 18033-2 Amendment 2, the
//! unstructured LWE strands of the Default and Maximum profiles.
//!
//! The strands use the AES-128 variant of the public matrix generation, so the unstructured
//! lattice strand does not share its matrix expansion with the Keccak-based ML-KEM and HQC
//! strands. The salted form appends a salt of twice the security parameter to every ciphertext
//! (48 bytes for FrodoKEM-976 and 64 bytes for FrodoKEM-1344), which the ciphertext lengths of
//! the white paper include. Decapsulation uses implicit rejection: an invalid ciphertext yields a
//! pseudorandom secret.
//!
//! The deterministic variants take the key generation seed `s || seedSE || z` and the
//! encapsulation coins `mu || salt` in the layout of the reference implementation, so they
//! reproduce the published known-answer tests.

use abri_core::alg::{
    FRODO_KEM_1344_CT_LEN, FRODO_KEM_1344_EK_LEN, FRODO_KEM_1344_SS_LEN, FRODO_KEM_976_CT_LEN,
    FRODO_KEM_976_EK_LEN, FRODO_KEM_976_SS_LEN,
};
use abri_core::{AlgId, Error, ImplId, Result, Zeroizing};
use frodo_kem_rs::Algorithm;

use crate::util::check_len;
use crate::StrandExt;

/// FrodoKEM-976 decapsulation key length.
pub const FRODO_KEM_976_DK_LEN: usize = 31_296;

/// FrodoKEM-1344 decapsulation key length.
pub const FRODO_KEM_1344_DK_LEN: usize = 43_088;

/// Length of the seed for the public matrix, `seedA`, in bytes.
const SEED_A_LEN: usize = 16;

/// A FrodoKEM parameter set, salted, with AES-128 matrix generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FrodoSet {
    /// FrodoKEM-976, NIST security category 3.
    FrodoKem976,
    /// FrodoKEM-1344, NIST security category 5.
    FrodoKem1344,
}

impl FrodoSet {
    /// Returns the algorithm identity of this parameter set.
    pub const fn alg(self) -> AlgId {
        match self {
            Self::FrodoKem976 => AlgId::FrodoKem976,
            Self::FrodoKem1344 => AlgId::FrodoKem1344,
        }
    }

    /// Returns the parameter set of `alg`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] when `alg` is not a FrodoKEM parameter set.
    pub fn from_alg(alg: AlgId) -> Result<Self> {
        match alg {
            AlgId::FrodoKem976 => Ok(Self::FrodoKem976),
            AlgId::FrodoKem1344 => Ok(Self::FrodoKem1344),
            other => Err(Error::Unsupported(other)),
        }
    }

    const fn algorithm(self) -> Algorithm {
        match self {
            Self::FrodoKem976 => Algorithm::FrodoKem976Aes,
            Self::FrodoKem1344 => Algorithm::FrodoKem1344Aes,
        }
    }

    /// Returns the encapsulation key length.
    pub const fn ek_len(self) -> usize {
        match self {
            Self::FrodoKem976 => FRODO_KEM_976_EK_LEN,
            Self::FrodoKem1344 => FRODO_KEM_1344_EK_LEN,
        }
    }

    /// Returns the ciphertext length, including the salt.
    pub const fn ct_len(self) -> usize {
        match self {
            Self::FrodoKem976 => FRODO_KEM_976_CT_LEN,
            Self::FrodoKem1344 => FRODO_KEM_1344_CT_LEN,
        }
    }

    /// Returns the shared secret length.
    pub const fn ss_len(self) -> usize {
        match self {
            Self::FrodoKem976 => FRODO_KEM_976_SS_LEN,
            Self::FrodoKem1344 => FRODO_KEM_1344_SS_LEN,
        }
    }

    /// Returns the decapsulation key length.
    pub const fn dk_len(self) -> usize {
        match self {
            Self::FrodoKem976 => FRODO_KEM_976_DK_LEN,
            Self::FrodoKem1344 => FRODO_KEM_1344_DK_LEN,
        }
    }

    /// Returns the length of the key generation seed `s || seedSE || z`: the security parameter
    /// for `s`, twice the security parameter for `seedSE` and 16 bytes for `z`.
    pub const fn seed_len(self) -> usize {
        3 * self.ss_len() + SEED_A_LEN
    }

    /// Returns the length of the encapsulated message `mu`.
    pub const fn mu_len(self) -> usize {
        match self {
            Self::FrodoKem976 => 24,
            Self::FrodoKem1344 => 32,
        }
    }

    /// Returns the salt length, twice the security parameter.
    pub const fn salt_len(self) -> usize {
        2 * self.ss_len()
    }

    /// Returns the length of the encapsulation coins `mu || salt`.
    pub const fn coins_len(self) -> usize {
        self.mu_len() + self.salt_len()
    }
}

/// Salted FrodoKEM with AES-128 matrix generation, on `frodo-kem-rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrodoKem {
    set: FrodoSet,
}

impl FrodoKem {
    /// Creates the strand for the parameter set `set`.
    pub const fn new(set: FrodoSet) -> Self {
        Self { set }
    }

    /// Returns the parameter set.
    pub const fn set(&self) -> FrodoSet {
        self.set
    }

    fn alg_id(&self) -> AlgId {
        self.set.alg()
    }

    fn ek_size(&self) -> usize {
        self.set.ek_len()
    }

    fn ct_size(&self) -> usize {
        self.set.ct_len()
    }

    /// Checks the length and decodes the key. Every packed matrix entry is a valid residue
    /// (q is 2^15 or 2^16, packed in as many bits), so decoding is the whole structural check.
    fn check_ek_inner(&self, ek: &[u8]) -> Result<()> {
        check_len("FrodoKEM encapsulation key", self.set.ek_len(), ek.len())?;
        self.set
            .algorithm()
            .encryption_key_from_bytes(ek)
            .map(|_| ())
            .map_err(|_| Error::InvalidPublicKey)
    }

    fn decaps_inner(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check_len("FrodoKEM decapsulation key", self.set.dk_len(), dk.len())?;
        check_len("FrodoKEM ciphertext", self.set.ct_len(), ct.len())?;
        let alg = self.set.algorithm();
        let sk = alg
            .decryption_key_from_bytes(dk)
            .map_err(|_| Error::InvalidSecretKey)?;
        let ct = alg
            .ciphertext_from_bytes(ct)
            .map_err(|_| Error::InvalidCiphertext)?;
        let ss = alg
            .decapsulate_shared_secret(&sk, &ct)
            .map_err(|_| Error::InvalidCiphertext)?;
        Ok(Zeroizing::new(ss.value().to_vec()))
    }
}

impl_kem_strand!(FrodoKem);

impl StrandExt for FrodoKem {
    fn implementation(&self) -> ImplId {
        ImplId::new(self.set.alg(), "frodo-kem-rs@0.10.0", 10_000)
    }

    fn dk_len(&self) -> usize {
        self.set.dk_len()
    }

    fn ss_len(&self) -> usize {
        self.set.ss_len()
    }

    fn keygen_seed_len(&self) -> usize {
        self.set.seed_len()
    }

    fn encaps_coins_len(&self) -> usize {
        self.set.coins_len()
    }

    fn keygen_derand(&self, seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len(
            "FrodoKEM key generation seed",
            self.set.seed_len(),
            seed.len(),
        )?;
        let (pk, sk) = self
            .set
            .algorithm()
            .generate_keypair_from_seed(seed)
            .map_err(|_| Error::Backend("FrodoKEM key generation failed"))?;
        Ok((pk.value().to_vec(), Zeroizing::new(sk.value().to_vec())))
    }

    fn encaps_derand(&self, ek: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len("FrodoKEM encapsulation key", self.set.ek_len(), ek.len())?;
        check_len(
            "FrodoKEM encapsulation randomness",
            self.set.coins_len(),
            coins.len(),
        )?;
        let alg = self.set.algorithm();
        let pk = alg
            .encryption_key_from_bytes(ek)
            .map_err(|_| Error::InvalidPublicKey)?;
        let (mu, salt) = coins.split_at(self.set.mu_len());
        let (ct, ss) = alg
            .encapsulate(&pk, mu, salt)
            .map_err(|_| Error::Backend("FrodoKEM encapsulation failed"))?;
        Ok((ct.value().to_vec(), Zeroizing::new(ss.value().to_vec())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_sizes_match_the_engine() {
        for set in [FrodoSet::FrodoKem976, FrodoSet::FrodoKem1344] {
            let p = set.algorithm().params();
            assert_eq!(p.encryption_key_length, set.ek_len());
            assert_eq!(p.decryption_key_length, set.dk_len());
            assert_eq!(p.ciphertext_length, set.ct_len());
            assert_eq!(p.shared_secret_length, set.ss_len());
            assert_eq!(p.key_seed_length, set.seed_len());
            assert_eq!(p.message_length, set.mu_len());
            assert_eq!(p.salt_length, set.salt_len());
            assert_eq!(FrodoSet::from_alg(set.alg()), Ok(set));
        }
        assert_eq!(FrodoSet::FrodoKem976.seed_len(), 88);
        assert_eq!(FrodoSet::FrodoKem976.coins_len(), 72);
        assert_eq!(FrodoSet::FrodoKem1344.seed_len(), 112);
        assert_eq!(FrodoSet::FrodoKem1344.coins_len(), 96);
        assert_eq!(
            FrodoSet::from_alg(AlgId::MlKem768),
            Err(Error::Unsupported(AlgId::MlKem768))
        );
    }
}
