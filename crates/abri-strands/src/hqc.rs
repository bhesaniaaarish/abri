// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! HQC-3 and HQC-5, the Candidate code-based strands of the Default and Maximum profiles, on `hqc-kem` with the 2025 parameters.
//!
//! A Candidate strand protects every wrap it is woven into but counts toward no floor until a
//! signed advisory marks it Active. The strands are compiled in behind the `hqc` feature, which is
//! on by default. Decapsulation uses implicit rejection.
//!
//! The deterministic variants take the 32-byte key generation seed and the encapsulation coins
//! `m || salt` (24 or 32 bytes of message and a 16-byte salt) in the order in which the reference
//! implementation draws them, so they reproduce the published known-answer tests.

use abri_core::alg::{HQC_3_CT_LEN, HQC_3_EK_LEN, HQC_5_CT_LEN, HQC_5_EK_LEN, HQC_SS_LEN};
use abri_core::{AlgId, Error, ImplId, Result, Zeroizing};

use crate::util::check_len;
use crate::StrandExt;

/// HQC-3 decapsulation key length.
pub const HQC_3_DK_LEN: usize = 4_602;

/// HQC-5 decapsulation key length.
pub const HQC_5_DK_LEN: usize = 7_333;

/// Length of the HQC key generation seed.
pub const HQC_SEED_LEN: usize = 32;

/// Length of the HQC encapsulation salt.
pub const HQC_SALT_LEN: usize = 16;

/// An HQC parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HqcSet {
    /// HQC-3, NIST security category 3.
    Hqc3,
    /// HQC-5, NIST security category 5.
    Hqc5,
}

impl HqcSet {
    /// Returns the algorithm identity of this parameter set.
    pub const fn alg(self) -> AlgId {
        match self {
            Self::Hqc3 => AlgId::Hqc3,
            Self::Hqc5 => AlgId::Hqc5,
        }
    }

    /// Returns the parameter set of `alg`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] when `alg` is not an HQC parameter set.
    pub fn from_alg(alg: AlgId) -> Result<Self> {
        match alg {
            AlgId::Hqc3 => Ok(Self::Hqc3),
            AlgId::Hqc5 => Ok(Self::Hqc5),
            other => Err(Error::Unsupported(other)),
        }
    }

    /// Returns the encapsulation key length.
    pub const fn ek_len(self) -> usize {
        match self {
            Self::Hqc3 => HQC_3_EK_LEN,
            Self::Hqc5 => HQC_5_EK_LEN,
        }
    }

    /// Returns the ciphertext length.
    pub const fn ct_len(self) -> usize {
        match self {
            Self::Hqc3 => HQC_3_CT_LEN,
            Self::Hqc5 => HQC_5_CT_LEN,
        }
    }

    /// Returns the decapsulation key length.
    pub const fn dk_len(self) -> usize {
        match self {
            Self::Hqc3 => HQC_3_DK_LEN,
            Self::Hqc5 => HQC_5_DK_LEN,
        }
    }

    /// Returns the length of the encapsulated message `m`.
    pub const fn message_len(self) -> usize {
        match self {
            Self::Hqc3 => 24,
            Self::Hqc5 => 32,
        }
    }

    /// Returns the length of the encapsulation coins `m || salt`.
    pub const fn coins_len(self) -> usize {
        self.message_len() + HQC_SALT_LEN
    }
}

/// Generates the `hqc-kem` operations of one parameter set.
macro_rules! hqc_set {
    ($name:ident, $m:ident) => {
        mod $name {
            use super::{HQC_SALT_LEN, HQC_SEED_LEN};
            use abri_core::{Error, Result, Zeroizing};
            use hqc_kem::$m as kem;

            pub(super) fn keygen(seed: &[u8; HQC_SEED_LEN]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
                let (ek, dk) = kem::generate_key_deterministic(seed);
                (ek.as_ref().to_vec(), Zeroizing::new(dk.as_ref().to_vec()))
            }

            pub(super) fn encaps(
                ek: &[u8],
                m: &[u8],
                salt: &[u8; HQC_SALT_LEN],
            ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
                let ek =
                    kem::EncapsulationKey::try_from(ek).map_err(|_| Error::InvalidPublicKey)?;
                let (ct, ss) = ek
                    .encapsulate_deterministic(m, salt)
                    .map_err(|_| Error::Backend("HQC encapsulation failed"))?;
                Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
            }

            pub(super) fn decaps(dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
                let dk =
                    kem::DecapsulationKey::try_from(dk).map_err(|_| Error::InvalidSecretKey)?;
                let ct = kem::Ciphertext::try_from(ct).map_err(|_| Error::InvalidCiphertext)?;
                let ss = dk.decapsulate(&ct);
                Ok(Zeroizing::new(ss.as_ref().to_vec()))
            }
        }
    };
}

hqc_set!(hqc192_ops, hqc192);
hqc_set!(hqc256_ops, hqc256);

/// HQC, a Candidate code-based strand, on `hqc-kem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hqc {
    set: HqcSet,
}

impl Hqc {
    /// Creates the strand for the parameter set `set`.
    pub const fn new(set: HqcSet) -> Self {
        Self { set }
    }

    /// Returns the parameter set.
    pub const fn set(&self) -> HqcSet {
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

    /// Checks the length and the structure `seed (32) || s`, where `s` packs a vector of `n`
    /// bits (n = 35,851 for HQC-3 and 57,637 for HQC-5) into whole bytes: the unused high bits of
    /// its last byte must be zero.
    fn check_ek_inner(&self, ek: &[u8]) -> Result<()> {
        check_len("HQC encapsulation key", self.set.ek_len(), ek.len())?;
        let n_bits: usize = match self.set {
            HqcSet::Hqc3 => 35_851,
            HqcSet::Hqc5 => 57_637,
        };
        let used = n_bits % 8;
        let last = *ek.last().ok_or(Error::InvalidPublicKey)?;
        if used != 0 && last >> used != 0 {
            return Err(Error::InvalidPublicKey);
        }
        Ok(())
    }

    fn decaps_inner(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check_len("HQC decapsulation key", self.set.dk_len(), dk.len())?;
        check_len("HQC ciphertext", self.set.ct_len(), ct.len())?;
        match self.set {
            HqcSet::Hqc3 => hqc192_ops::decaps(dk, ct),
            HqcSet::Hqc5 => hqc256_ops::decaps(dk, ct),
        }
    }
}

impl_kem_strand!(Hqc);

impl StrandExt for Hqc {
    fn implementation(&self) -> ImplId {
        ImplId::new(self.set.alg(), "hqc-kem@0.1.0-rc.2", 1_000)
    }

    fn dk_len(&self) -> usize {
        self.set.dk_len()
    }

    fn ss_len(&self) -> usize {
        HQC_SS_LEN
    }

    fn keygen_seed_len(&self) -> usize {
        HQC_SEED_LEN
    }

    fn encaps_coins_len(&self) -> usize {
        self.set.coins_len()
    }

    fn keygen_derand(&self, seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let seed = <&[u8; HQC_SEED_LEN]>::try_from(seed).map_err(|_| Error::InvalidLength {
            what: "HQC key generation seed",
            expected: HQC_SEED_LEN,
            actual: seed.len(),
        })?;
        Ok(match self.set {
            HqcSet::Hqc3 => hqc192_ops::keygen(seed),
            HqcSet::Hqc5 => hqc256_ops::keygen(seed),
        })
    }

    fn encaps_derand(&self, ek: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len("HQC encapsulation key", self.set.ek_len(), ek.len())?;
        check_len(
            "HQC encapsulation randomness",
            self.set.coins_len(),
            coins.len(),
        )?;
        let (m, salt) = coins.split_at(self.set.message_len());
        let salt = <&[u8; HQC_SALT_LEN]>::try_from(salt).map_err(|_| Error::InvalidLength {
            what: "HQC salt",
            expected: HQC_SALT_LEN,
            actual: salt.len(),
        })?;
        match self.set {
            HqcSet::Hqc3 => hqc192_ops::encaps(ek, m, salt),
            HqcSet::Hqc5 => hqc256_ops::encaps(ek, m, salt),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_sizes_match_the_engine() {
        assert_eq!(hqc_kem::hqc192::PUBLIC_KEY_SIZE, HqcSet::Hqc3.ek_len());
        assert_eq!(hqc_kem::hqc192::SECRET_KEY_SIZE, HqcSet::Hqc3.dk_len());
        assert_eq!(hqc_kem::hqc192::CIPHERTEXT_SIZE, HqcSet::Hqc3.ct_len());
        assert_eq!(hqc_kem::hqc192::MESSAGE_SIZE, HqcSet::Hqc3.message_len());
        assert_eq!(hqc_kem::hqc256::PUBLIC_KEY_SIZE, HqcSet::Hqc5.ek_len());
        assert_eq!(hqc_kem::hqc256::SECRET_KEY_SIZE, HqcSet::Hqc5.dk_len());
        assert_eq!(hqc_kem::hqc256::CIPHERTEXT_SIZE, HqcSet::Hqc5.ct_len());
        assert_eq!(hqc_kem::hqc256::MESSAGE_SIZE, HqcSet::Hqc5.message_len());
        assert_eq!(hqc_kem::hqc192::SALT_SIZE, HQC_SALT_LEN);
        assert_eq!(hqc_kem::hqc192::SHARED_SECRET_SIZE, HQC_SS_LEN);
        for set in [HqcSet::Hqc3, HqcSet::Hqc5] {
            assert_eq!(HqcSet::from_alg(set.alg()), Ok(set));
        }
        assert_eq!(
            HqcSet::from_alg(AlgId::X25519),
            Err(Error::Unsupported(AlgId::X25519))
        );
    }
}
