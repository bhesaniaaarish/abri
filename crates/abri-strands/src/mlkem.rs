// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! ML-KEM-768 and ML-KEM-1024 (FIPS 203) on two independent engines.
//!
//! The primary engine is `libcrux-ml-kem`, whose portable implementation is verified with hax
//! and F*; the twin engine is RustCrypto `ml-kem`, from a separate code lineage.
//! [`LibcruxMlKem`] and [`RustCryptoMlKem`] each run one engine. [`TwinMlKem`] runs both through
//! the deterministic interfaces of FIPS 203 (`ML-KEM.KeyGen_internal` and
//! `ML-KEM.Encaps_internal`) and through decapsulation, compares their canonical outputs in
//! constant time, and fails closed with [`crate::TWIN_DISAGREEMENT`] when they differ.
//!
//! # Key formats
//!
//! Key generation returns the 64-byte seed `d || z` as the decapsulation key: both engines expand
//! it identically, and the IETF ML-KEM key formats prefer it. Decapsulation also accepts the
//! expanded decapsulation key of FIPS 203 (2,400 bytes for ML-KEM-768 and 3,168 bytes for
//! ML-KEM-1024) after the hash check of FIPS 203 Section 7.3, so that keys exported by other
//! implementations, and decapsulation keys presented as canary claims, can be used. Every
//! encapsulation key passes the modulus check of FIPS 203 Section 7.2 before use.

use core::fmt;

use abri_core::alg::{
    ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, ML_KEM_SS_LEN,
};
use abri_core::{ct_eq, AlgId, Error, ImplId, Result, Zeroizing};

use crate::util::check_len;
use crate::{StrandExt, TWIN_DISAGREEMENT};

/// Length of the key generation seed `d || z`, which is also the decapsulation key that key
/// generation returns.
pub const ML_KEM_SEED_LEN: usize = 64;

/// Length of the encapsulation randomness `m`.
pub const ML_KEM_COINS_LEN: usize = 32;

/// Length of an expanded ML-KEM-768 decapsulation key (FIPS 203).
pub const ML_KEM_768_EXPANDED_DK_LEN: usize = 2_400;

/// Length of an expanded ML-KEM-1024 decapsulation key (FIPS 203).
pub const ML_KEM_1024_EXPANDED_DK_LEN: usize = 3_168;

/// Version number of the twin construction in [`ImplId`], for `abri-strands` 0.1.0.
const TWIN_VERSION: u32 = 1_000;

/// An ML-KEM parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MlKemSet {
    /// ML-KEM-768, NIST security category 3.
    MlKem768,
    /// ML-KEM-1024, NIST security category 5.
    MlKem1024,
}

impl MlKemSet {
    /// Returns the algorithm identity of this parameter set.
    pub const fn alg(self) -> AlgId {
        match self {
            Self::MlKem768 => AlgId::MlKem768,
            Self::MlKem1024 => AlgId::MlKem1024,
        }
    }

    /// Returns the parameter set of `alg`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] when `alg` is not an ML-KEM parameter set.
    pub fn from_alg(alg: AlgId) -> Result<Self> {
        match alg {
            AlgId::MlKem768 => Ok(Self::MlKem768),
            AlgId::MlKem1024 => Ok(Self::MlKem1024),
            other => Err(Error::Unsupported(other)),
        }
    }

    /// Returns the encapsulation key length.
    pub const fn ek_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_EK_LEN,
            Self::MlKem1024 => ML_KEM_1024_EK_LEN,
        }
    }

    /// Returns the ciphertext length.
    pub const fn ct_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_CT_LEN,
            Self::MlKem1024 => ML_KEM_1024_CT_LEN,
        }
    }

    /// Returns the length of the expanded decapsulation key of FIPS 203.
    pub const fn expanded_dk_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_EXPANDED_DK_LEN,
            Self::MlKem1024 => ML_KEM_1024_EXPANDED_DK_LEN,
        }
    }
}

/// A decapsulation key in one of its two accepted forms.
enum DkForm<'a> {
    /// The 64-byte seed `d || z`.
    Seed(&'a [u8; ML_KEM_SEED_LEN]),
    /// The expanded form of FIPS 203, not yet checked.
    Expanded(&'a [u8]),
}

fn dk_form(set: MlKemSet, dk: &[u8]) -> Result<DkForm<'_>> {
    if let Ok(seed) = <&[u8; ML_KEM_SEED_LEN]>::try_from(dk) {
        Ok(DkForm::Seed(seed))
    } else if dk.len() == set.expanded_dk_len() {
        Ok(DkForm::Expanded(dk))
    } else {
        Err(Error::InvalidLength {
            what: "ML-KEM decapsulation key",
            expected: ML_KEM_SEED_LEN,
            actual: dk.len(),
        })
    }
}

fn seed_array(seed: &[u8]) -> Result<&[u8; ML_KEM_SEED_LEN]> {
    <&[u8; ML_KEM_SEED_LEN]>::try_from(seed).map_err(|_| Error::InvalidLength {
        what: "ML-KEM key generation seed",
        expected: ML_KEM_SEED_LEN,
        actual: seed.len(),
    })
}

fn coins_array(coins: &[u8]) -> Result<&[u8; ML_KEM_COINS_LEN]> {
    <&[u8; ML_KEM_COINS_LEN]>::try_from(coins).map_err(|_| Error::InvalidLength {
        what: "ML-KEM encapsulation randomness",
        expected: ML_KEM_COINS_LEN,
        actual: coins.len(),
    })
}

fn check_ek(set: MlKemSet, ek: &[u8]) -> Result<()> {
    check_len("ML-KEM encapsulation key", set.ek_len(), ek.len())
}

fn check_ct(set: MlKemSet, ct: &[u8]) -> Result<()> {
    check_len("ML-KEM ciphertext", set.ct_len(), ct.len())
}

/// A shared secret held in a zeroizing buffer.
type SharedKey = Zeroizing<[u8; ML_KEM_SS_LEN]>;

/// One ML-KEM implementation behind the deterministic interfaces of FIPS 203. Inputs reach an
/// engine only after their lengths have been checked.
trait Engine: Send + Sync {
    /// Returns the implementation name, with its exact version, and the encoded version.
    fn id(&self) -> (&'static str, u32);

    /// Runs `ML-KEM.KeyGen_internal(d, z)` and returns the encapsulation key and the expanded
    /// decapsulation key.
    fn keygen(&self, set: MlKemSet, seed: &[u8; ML_KEM_SEED_LEN]) -> (Vec<u8>, Zeroizing<Vec<u8>>);

    /// Runs the encapsulation key check of FIPS 203 Section 7.2.
    fn check_ek(&self, set: MlKemSet, ek: &[u8]) -> Result<()>;

    /// Runs `ML-KEM.Encaps_internal(ek, m)` after the encapsulation key check.
    fn encaps(
        &self,
        set: MlKemSet,
        ek: &[u8],
        m: &[u8; ML_KEM_COINS_LEN],
    ) -> Result<(Vec<u8>, SharedKey)>;

    /// Decapsulates `ct` with a decapsulation key in either form, after the decapsulation key
    /// check of FIPS 203 Section 7.3 for the expanded form.
    fn decaps(&self, set: MlKemSet, dk: &DkForm<'_>, ct: &[u8]) -> Result<SharedKey>;
}

/// Generates the `libcrux-ml-kem` operations of one parameter set.
macro_rules! libcrux_set {
    ($name:ident, $m:ident, $pk:ident, $sk:ident, $ct:ident) => {
        mod $name {
            use super::{DkForm, SharedKey, ML_KEM_COINS_LEN, ML_KEM_SEED_LEN};
            use abri_core::zeroize::Zeroize;
            use abri_core::{Error, Result, Zeroizing};
            use libcrux_ml_kem::$m::{self as kem, $ct, $pk, $sk};

            pub(super) fn keygen(seed: &[u8; ML_KEM_SEED_LEN]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
                let (sk, pk) = kem::generate_key_pair(*seed).into_parts();
                (
                    pk.as_slice().to_vec(),
                    Zeroizing::new(sk.as_slice().to_vec()),
                )
            }

            fn public_key(ek: &[u8]) -> Result<$pk> {
                let pk = $pk::try_from(ek).map_err(|_| Error::InvalidPublicKey)?;
                if kem::validate_public_key(&pk) {
                    Ok(pk)
                } else {
                    Err(Error::InvalidPublicKey)
                }
            }

            pub(super) fn check_ek(ek: &[u8]) -> Result<()> {
                public_key(ek).map(|_| ())
            }

            pub(super) fn encaps(
                ek: &[u8],
                m: &[u8; ML_KEM_COINS_LEN],
            ) -> Result<(Vec<u8>, SharedKey)> {
                let pk = public_key(ek)?;
                let (ct, mut ss) = kem::encapsulate(&pk, *m);
                let out = Zeroizing::new(ss);
                ss.zeroize();
                Ok((ct.as_slice().to_vec(), out))
            }

            pub(super) fn decaps(dk: &DkForm<'_>, ct: &[u8]) -> Result<SharedKey> {
                let ct = $ct::try_from(ct).map_err(|_| Error::InvalidCiphertext)?;
                let sk: $sk = match dk {
                    DkForm::Seed(seed) => kem::generate_key_pair(**seed).into_parts().0,
                    DkForm::Expanded(bytes) => {
                        let sk = $sk::try_from(*bytes).map_err(|_| Error::InvalidSecretKey)?;
                        if !kem::validate_private_key(&sk, &ct) {
                            return Err(Error::InvalidSecretKey);
                        }
                        sk
                    }
                };
                let mut ss = kem::decapsulate(&sk, &ct);
                let out = Zeroizing::new(ss);
                ss.zeroize();
                Ok(out)
            }
        }
    };
}

libcrux_set!(
    libcrux768,
    mlkem768,
    MlKem768PublicKey,
    MlKem768PrivateKey,
    MlKem768Ciphertext
);
libcrux_set!(
    libcrux1024,
    mlkem1024,
    MlKem1024PublicKey,
    MlKem1024PrivateKey,
    MlKem1024Ciphertext
);

/// Generates the RustCrypto `ml-kem` operations of one parameter set.
macro_rules! rustcrypto_set {
    ($name:ident, $p:ident) => {
        // The expanded key form is deprecated upstream in favour of seeds; it is used here only
        // for the twin comparison and for expanded keys supplied by callers.
        #[allow(deprecated)]
        mod $name {
            use super::{DkForm, SharedKey, ML_KEM_COINS_LEN, ML_KEM_SEED_LEN};
            use abri_core::alg::ML_KEM_SS_LEN;
            use abri_core::zeroize::Zeroize;
            use abri_core::{Error, Result, Zeroizing};
            use ml_kem::kem::{Decapsulate, KeyExport};
            use ml_kem::{$p, ExpandedKeyEncoding, Seed, B32};

            type Dk = ml_kem::DecapsulationKey<$p>;
            type Ek = ml_kem::EncapsulationKey<$p>;

            fn from_seed(seed: &[u8; ML_KEM_SEED_LEN]) -> Dk {
                let mut s = Seed::from(*seed);
                let dk = Dk::from_seed(s);
                s.as_mut_slice().zeroize();
                dk
            }

            fn copy_secret(ss: &mut [u8]) -> SharedKey {
                let mut out = Zeroizing::new([0u8; ML_KEM_SS_LEN]);
                out.copy_from_slice(ss);
                ss.zeroize();
                out
            }

            pub(super) fn keygen(seed: &[u8; ML_KEM_SEED_LEN]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
                let dk = from_seed(seed);
                let ek = dk.encapsulation_key().to_bytes();
                let mut expanded = dk.to_expanded_bytes();
                let out = Zeroizing::new(expanded.to_vec());
                expanded.as_mut_slice().zeroize();
                (ek.to_vec(), out)
            }

            fn public_key(ek: &[u8]) -> Result<Ek> {
                let key =
                    ml_kem::kem::Key::<Ek>::try_from(ek).map_err(|_| Error::InvalidPublicKey)?;
                Ek::new(&key).map_err(|_| Error::InvalidPublicKey)
            }

            pub(super) fn check_ek(ek: &[u8]) -> Result<()> {
                public_key(ek).map(|_| ())
            }

            pub(super) fn encaps(
                ek: &[u8],
                m: &[u8; ML_KEM_COINS_LEN],
            ) -> Result<(Vec<u8>, SharedKey)> {
                let ek = public_key(ek)?;
                let mut coins = B32::from(*m);
                let (ct, mut ss) = ek.encapsulate_deterministic(&coins);
                coins.as_mut_slice().zeroize();
                Ok((ct.to_vec(), copy_secret(ss.as_mut_slice())))
            }

            pub(super) fn decaps(dk: &DkForm<'_>, ct: &[u8]) -> Result<SharedKey> {
                let ct = ml_kem::kem::Ciphertext::<$p>::try_from(ct)
                    .map_err(|_| Error::InvalidCiphertext)?;
                let key = match dk {
                    DkForm::Seed(seed) => from_seed(seed),
                    DkForm::Expanded(bytes) => {
                        let mut expanded = ml_kem::ExpandedDecapsulationKey::<$p>::try_from(*bytes)
                            .map_err(|_| Error::InvalidSecretKey)?;
                        let key = Dk::from_expanded(&expanded);
                        expanded.as_mut_slice().zeroize();
                        key.map_err(|_| Error::InvalidSecretKey)?
                    }
                };
                let mut ss = key.decapsulate(&ct);
                Ok(copy_secret(ss.as_mut_slice()))
            }
        }
    };
}

rustcrypto_set!(rustcrypto768, MlKem768);
rustcrypto_set!(rustcrypto1024, MlKem1024);

/// The primary engine, `libcrux-ml-kem`.
struct LibcruxEngine;

impl Engine for LibcruxEngine {
    fn id(&self) -> (&'static str, u32) {
        ("libcrux-ml-kem@0.0.13", 13)
    }

    fn keygen(&self, set: MlKemSet, seed: &[u8; ML_KEM_SEED_LEN]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        match set {
            MlKemSet::MlKem768 => libcrux768::keygen(seed),
            MlKemSet::MlKem1024 => libcrux1024::keygen(seed),
        }
    }

    fn check_ek(&self, set: MlKemSet, ek: &[u8]) -> Result<()> {
        match set {
            MlKemSet::MlKem768 => libcrux768::check_ek(ek),
            MlKemSet::MlKem1024 => libcrux1024::check_ek(ek),
        }
    }

    fn encaps(
        &self,
        set: MlKemSet,
        ek: &[u8],
        m: &[u8; ML_KEM_COINS_LEN],
    ) -> Result<(Vec<u8>, SharedKey)> {
        match set {
            MlKemSet::MlKem768 => libcrux768::encaps(ek, m),
            MlKemSet::MlKem1024 => libcrux1024::encaps(ek, m),
        }
    }

    fn decaps(&self, set: MlKemSet, dk: &DkForm<'_>, ct: &[u8]) -> Result<SharedKey> {
        match set {
            MlKemSet::MlKem768 => libcrux768::decaps(dk, ct),
            MlKemSet::MlKem1024 => libcrux1024::decaps(dk, ct),
        }
    }
}

/// The twin engine, RustCrypto `ml-kem`.
struct RustCryptoEngine;

impl Engine for RustCryptoEngine {
    fn id(&self) -> (&'static str, u32) {
        ("ml-kem@0.3.7", 3_007)
    }

    fn keygen(&self, set: MlKemSet, seed: &[u8; ML_KEM_SEED_LEN]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        match set {
            MlKemSet::MlKem768 => rustcrypto768::keygen(seed),
            MlKemSet::MlKem1024 => rustcrypto1024::keygen(seed),
        }
    }

    fn check_ek(&self, set: MlKemSet, ek: &[u8]) -> Result<()> {
        match set {
            MlKemSet::MlKem768 => rustcrypto768::check_ek(ek),
            MlKemSet::MlKem1024 => rustcrypto1024::check_ek(ek),
        }
    }

    fn encaps(
        &self,
        set: MlKemSet,
        ek: &[u8],
        m: &[u8; ML_KEM_COINS_LEN],
    ) -> Result<(Vec<u8>, SharedKey)> {
        match set {
            MlKemSet::MlKem768 => rustcrypto768::encaps(ek, m),
            MlKemSet::MlKem1024 => rustcrypto1024::encaps(ek, m),
        }
    }

    fn decaps(&self, set: MlKemSet, dk: &DkForm<'_>, ct: &[u8]) -> Result<SharedKey> {
        match set {
            MlKemSet::MlKem768 => rustcrypto768::decaps(dk, ct),
            MlKemSet::MlKem1024 => rustcrypto1024::decaps(dk, ct),
        }
    }
}

/// Generates a public strand type that runs one engine.
macro_rules! single_engine_strand {
    ($(#[$doc:meta])* $name:ident, $engine:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name {
            set: MlKemSet,
        }

        impl $name {
            /// Creates the strand for the parameter set `set`.
            pub const fn new(set: MlKemSet) -> Self {
                Self { set }
            }

            /// Returns the parameter set.
            pub const fn set(&self) -> MlKemSet {
                self.set
            }

            /// Expands a 64-byte seed `d || z` into the expanded decapsulation key of FIPS 203.
            ///
            /// # Errors
            ///
            /// Returns [`Error::InvalidLength`] when `seed` is not 64 bytes long.
            pub fn expand_dk(&self, seed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
                let seed = seed_array(seed)?;
                Ok($engine.keygen(self.set, seed).1)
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

            fn check_ek_inner(&self, ek: &[u8]) -> Result<()> {
                check_ek(self.set, ek)?;
                $engine.check_ek(self.set, ek)
            }

            fn decaps_inner(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
                let dk = dk_form(self.set, dk)?;
                check_ct(self.set, ct)?;
                Ok(Zeroizing::new($engine.decaps(self.set, &dk, ct)?.to_vec()))
            }
        }

        impl_kem_strand!($name);

        impl StrandExt for $name {
            fn implementation(&self) -> ImplId {
                let (name, version) = $engine.id();
                ImplId::new(self.set.alg(), name, version)
            }

            fn dk_len(&self) -> usize {
                ML_KEM_SEED_LEN
            }

            fn ss_len(&self) -> usize {
                ML_KEM_SS_LEN
            }

            fn keygen_seed_len(&self) -> usize {
                ML_KEM_SEED_LEN
            }

            fn encaps_coins_len(&self) -> usize {
                ML_KEM_COINS_LEN
            }

            fn keygen_derand(&self, seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
                let seed = seed_array(seed)?;
                let (ek, _expanded) = $engine.keygen(self.set, seed);
                Ok((ek, Zeroizing::new(seed.to_vec())))
            }

            fn encaps_derand(&self, ek: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
                check_ek(self.set, ek)?;
                let m = coins_array(coins)?;
                let (ct, ss) = $engine.encaps(self.set, ek, m)?;
                Ok((ct, Zeroizing::new(ss.to_vec())))
            }
        }
    };
}

single_engine_strand!(
    /// ML-KEM on the primary engine, `libcrux-ml-kem`, verified with hax and F*.
    ///
    /// Key generation returns the 64-byte seed `d || z` as the decapsulation key; decapsulation
    /// also accepts the expanded form of FIPS 203 (see the module documentation).
    LibcruxMlKem,
    LibcruxEngine
);

single_engine_strand!(
    /// ML-KEM on the twin engine, RustCrypto `ml-kem`.
    ///
    /// Keys are interchangeable with [`LibcruxMlKem`] and [`TwinMlKem`]; policy selects the
    /// implementation by its [`ImplId`].
    RustCryptoMlKem,
    RustCryptoEngine
);

/// ML-KEM on both engines, failing closed when they disagree.
///
/// Key generation, encapsulation and decapsulation each run on `libcrux-ml-kem` and on RustCrypto
/// `ml-kem` with the same inputs. Key generation compares the encapsulation keys and the expanded
/// decapsulation keys, encapsulation compares the key check results, ciphertexts and shared
/// secrets, and decapsulation compares the shared secrets; comparisons of secrets run in constant
/// time. Any difference returns [`Error::Backend`] with [`TWIN_DISAGREEMENT`] and no output.
#[derive(Clone, Copy)]
pub struct TwinMlKem {
    set: MlKemSet,
    engines: [&'static dyn Engine; 2],
}

impl fmt::Debug for TwinMlKem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwinMlKem")
            .field("set", &self.set)
            .field("engines", &[self.engines[0].id().0, self.engines[1].id().0])
            .finish()
    }
}

/// Returns an error unless both engine outputs are equal, comparing in constant time.
fn agree(a: &[u8], b: &[u8]) -> Result<()> {
    if ct_eq(a, b) {
        Ok(())
    } else {
        Err(Error::Backend(TWIN_DISAGREEMENT))
    }
}

/// Combines the results of both engines: both succeed, or both fail with the same error.
fn both<T>(a: Result<T>, b: Result<T>) -> Result<(T, T)> {
    match (a, b) {
        (Ok(a), Ok(b)) => Ok((a, b)),
        (Err(ea), Err(eb)) if ea == eb => Err(ea),
        _ => Err(Error::Backend(TWIN_DISAGREEMENT)),
    }
}

impl TwinMlKem {
    /// Creates the twin strand for the parameter set `set`.
    pub const fn new(set: MlKemSet) -> Self {
        Self {
            set,
            engines: [&LibcruxEngine, &RustCryptoEngine],
        }
    }

    #[cfg(test)]
    const fn with_engines(set: MlKemSet, a: &'static dyn Engine, b: &'static dyn Engine) -> Self {
        Self {
            set,
            engines: [a, b],
        }
    }

    /// Returns the parameter set.
    pub const fn set(&self) -> MlKemSet {
        self.set
    }

    /// Expands a 64-byte seed `d || z` into the expanded decapsulation key of FIPS 203, with both
    /// engines.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] when `seed` is not 64 bytes long, and [`Error::Backend`]
    /// with [`TWIN_DISAGREEMENT`] when the engines disagree.
    pub fn expand_dk(&self, seed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let seed = seed_array(seed)?;
        Ok(self.keygen_both(seed)?.1)
    }

    fn keygen_both(&self, seed: &[u8; ML_KEM_SEED_LEN]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let (ek_a, dk_a) = self.engines[0].keygen(self.set, seed);
        let (ek_b, dk_b) = self.engines[1].keygen(self.set, seed);
        agree(&ek_a, &ek_b)?;
        agree(&dk_a, &dk_b)?;
        Ok((ek_a, dk_a))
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

    fn check_ek_inner(&self, ek: &[u8]) -> Result<()> {
        check_ek(self.set, ek)?;
        both(
            self.engines[0].check_ek(self.set, ek),
            self.engines[1].check_ek(self.set, ek),
        )?;
        Ok(())
    }

    fn decaps_inner(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let dk = dk_form(self.set, dk)?;
        check_ct(self.set, ct)?;
        let (a, b) = both(
            self.engines[0].decaps(self.set, &dk, ct),
            self.engines[1].decaps(self.set, &dk, ct),
        )?;
        agree(&a[..], &b[..])?;
        Ok(Zeroizing::new(a.to_vec()))
    }
}

impl_kem_strand!(TwinMlKem);

impl StrandExt for TwinMlKem {
    fn implementation(&self) -> ImplId {
        let (a, _) = self.engines[0].id();
        let (b, _) = self.engines[1].id();
        ImplId::new(self.set.alg(), format!("twin({a},{b})"), TWIN_VERSION)
    }

    fn dk_len(&self) -> usize {
        ML_KEM_SEED_LEN
    }

    fn ss_len(&self) -> usize {
        ML_KEM_SS_LEN
    }

    fn keygen_seed_len(&self) -> usize {
        ML_KEM_SEED_LEN
    }

    fn encaps_coins_len(&self) -> usize {
        ML_KEM_COINS_LEN
    }

    fn keygen_derand(&self, seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let seed = seed_array(seed)?;
        let (ek, _expanded) = self.keygen_both(seed)?;
        Ok((ek, Zeroizing::new(seed.to_vec())))
    }

    fn encaps_derand(&self, ek: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_ek(self.set, ek)?;
        let m = coins_array(coins)?;
        both(
            self.engines[0].check_ek(self.set, ek),
            self.engines[1].check_ek(self.set, ek),
        )?;
        let ((ct_a, ss_a), (ct_b, ss_b)) = both(
            self.engines[0].encaps(self.set, ek, m),
            self.engines[1].encaps(self.set, ek, m),
        )?;
        agree(&ct_a, &ct_b)?;
        agree(&ss_a[..], &ss_b[..])?;
        Ok((ct_a, Zeroizing::new(ss_a.to_vec())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abri_core::KemStrand;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fault {
        EncapsulationKey,
        ExpandedKey,
        RejectEk,
        Ciphertext,
        EncapsSecret,
        DecapsSecret,
        DecapsError,
    }

    /// The primary engine with one injected fault.
    struct Faulty(Fault);

    impl Engine for Faulty {
        fn id(&self) -> (&'static str, u32) {
            ("faulty", 0)
        }

        fn keygen(
            &self,
            set: MlKemSet,
            seed: &[u8; ML_KEM_SEED_LEN],
        ) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
            let (mut ek, mut dk) = LibcruxEngine.keygen(set, seed);
            match self.0 {
                Fault::EncapsulationKey => ek[5] ^= 1,
                Fault::ExpandedKey => dk[7] ^= 1,
                _ => {}
            }
            (ek, dk)
        }

        fn check_ek(&self, set: MlKemSet, ek: &[u8]) -> Result<()> {
            if self.0 == Fault::RejectEk {
                Err(Error::InvalidPublicKey)
            } else {
                LibcruxEngine.check_ek(set, ek)
            }
        }

        fn encaps(
            &self,
            set: MlKemSet,
            ek: &[u8],
            m: &[u8; ML_KEM_COINS_LEN],
        ) -> Result<(Vec<u8>, SharedKey)> {
            let (mut ct, mut ss) = LibcruxEngine.encaps(set, ek, m)?;
            match self.0 {
                Fault::Ciphertext => ct[0] ^= 1,
                Fault::EncapsSecret => ss[0] ^= 1,
                _ => {}
            }
            Ok((ct, ss))
        }

        fn decaps(&self, set: MlKemSet, dk: &DkForm<'_>, ct: &[u8]) -> Result<SharedKey> {
            match self.0 {
                Fault::DecapsError => Err(Error::InvalidCiphertext),
                Fault::DecapsSecret => {
                    let mut ss = LibcruxEngine.decaps(set, dk, ct)?;
                    ss[31] ^= 0x80;
                    Ok(ss)
                }
                _ => LibcruxEngine.decaps(set, dk, ct),
            }
        }
    }

    static F_EK: Faulty = Faulty(Fault::EncapsulationKey);
    static F_DK: Faulty = Faulty(Fault::ExpandedKey);
    static F_REJECT: Faulty = Faulty(Fault::RejectEk);
    static F_CT: Faulty = Faulty(Fault::Ciphertext);
    static F_ENC_SS: Faulty = Faulty(Fault::EncapsSecret);
    static F_DEC_SS: Faulty = Faulty(Fault::DecapsSecret);
    static F_DEC_ERR: Faulty = Faulty(Fault::DecapsError);

    const DISAGREE: Error = Error::Backend(TWIN_DISAGREEMENT);

    fn seed(tag: u8) -> [u8; ML_KEM_SEED_LEN] {
        core::array::from_fn(|i| tag ^ (i as u8).wrapping_mul(29))
    }

    #[test]
    fn engines_agree_on_every_operation_for_both_sets() {
        for set in [MlKemSet::MlKem768, MlKemSet::MlKem1024] {
            for tag in 0..4u8 {
                let s = seed(tag);
                let (ek_a, dk_a) = LibcruxEngine.keygen(set, &s);
                let (ek_b, dk_b) = RustCryptoEngine.keygen(set, &s);
                assert_eq!(ek_a, ek_b);
                assert_eq!(*dk_a, *dk_b);
                assert_eq!(ek_a.len(), set.ek_len());
                assert_eq!(dk_a.len(), set.expanded_dk_len());
                let m = [tag.wrapping_add(7); ML_KEM_COINS_LEN];
                let (ct_a, ss_a) = LibcruxEngine.encaps(set, &ek_a, &m).unwrap();
                let (ct_b, ss_b) = RustCryptoEngine.encaps(set, &ek_b, &m).unwrap();
                assert_eq!(ct_a, ct_b);
                assert_eq!(*ss_a, *ss_b);
                for dk in [DkForm::Seed(&s), DkForm::Expanded(&dk_a)] {
                    assert_eq!(*LibcruxEngine.decaps(set, &dk, &ct_a).unwrap(), *ss_a);
                    assert_eq!(*RustCryptoEngine.decaps(set, &dk, &ct_a).unwrap(), *ss_a);
                }
                let mut bad = ct_a.clone();
                bad[3] ^= 0x10;
                let rej_a = LibcruxEngine.decaps(set, &DkForm::Seed(&s), &bad).unwrap();
                let rej_b = RustCryptoEngine
                    .decaps(set, &DkForm::Seed(&s), &bad)
                    .unwrap();
                assert_eq!(*rej_a, *rej_b, "implicit rejection values must match");
                assert_ne!(*rej_a, *ss_a);
            }
        }
    }

    #[test]
    fn healthy_twin_round_trips_and_names_both_engines() {
        let twin = TwinMlKem::new(MlKemSet::MlKem768);
        let (ek, dk) = twin.keygen().unwrap();
        let (ct, ss) = twin.encaps(&ek).unwrap();
        assert_eq!(*twin.decaps(&dk, &ct).unwrap(), *ss);
        let id = twin.implementation();
        assert_eq!(
            id.implementation,
            "twin(libcrux-ml-kem@0.0.13,ml-kem@0.3.7)"
        );
        assert_eq!(id.version, TWIN_VERSION);
        assert!(format!("{twin:?}").contains("libcrux-ml-kem@0.0.13"));
    }

    #[test]
    fn twin_fails_closed_on_key_generation_disagreement() {
        for fault in [&F_EK, &F_DK] {
            let twin = TwinMlKem::with_engines(MlKemSet::MlKem768, &LibcruxEngine, fault);
            assert_eq!(twin.keygen_derand(&seed(1)).unwrap_err(), DISAGREE);
            assert_eq!(twin.expand_dk(&seed(1)).unwrap_err(), DISAGREE);
            assert_eq!(twin.keygen().unwrap_err(), DISAGREE);
            let swapped = TwinMlKem::with_engines(MlKemSet::MlKem768, fault, &RustCryptoEngine);
            assert_eq!(swapped.keygen_derand(&seed(1)).unwrap_err(), DISAGREE);
        }
    }

    #[test]
    fn twin_fails_closed_on_encapsulation_disagreement() {
        let (ek, _) = LibcruxMlKem::new(MlKemSet::MlKem1024)
            .keygen_derand(&seed(2))
            .unwrap();
        for fault in [&F_REJECT, &F_CT, &F_ENC_SS] {
            let twin = TwinMlKem::with_engines(MlKemSet::MlKem1024, &RustCryptoEngine, fault);
            assert_eq!(
                twin.encaps_derand(&ek, &[9; ML_KEM_COINS_LEN]).unwrap_err(),
                DISAGREE
            );
            assert_eq!(twin.encaps(&ek).unwrap_err(), DISAGREE);
        }
    }

    #[test]
    fn twin_fails_closed_on_decapsulation_disagreement() {
        let healthy = TwinMlKem::new(MlKemSet::MlKem768);
        let (ek, dk) = healthy.keygen_derand(&seed(3)).unwrap();
        let (ct, _) = healthy.encaps_derand(&ek, &[4; ML_KEM_COINS_LEN]).unwrap();
        let expanded = healthy.expand_dk(&dk).unwrap();
        for fault in [&F_DEC_SS, &F_DEC_ERR] {
            let twin = TwinMlKem::with_engines(MlKemSet::MlKem768, &LibcruxEngine, fault);
            assert_eq!(twin.decaps(&dk, &ct).unwrap_err(), DISAGREE);
            assert_eq!(twin.decaps(&expanded, &ct).unwrap_err(), DISAGREE);
        }
    }

    #[test]
    fn twin_reports_input_errors_on_which_both_engines_agree() {
        let twin = TwinMlKem::new(MlKemSet::MlKem768);
        let (mut ek, dk) = twin.keygen_derand(&seed(4)).unwrap();
        ek[0] = 0xFF;
        ek[1] |= 0x0F;
        assert_eq!(twin.encaps(&ek).unwrap_err(), Error::InvalidPublicKey);
        let mut expanded = twin.expand_dk(&dk).unwrap();
        expanded[2_340] ^= 1;
        let ct = vec![0u8; ML_KEM_768_CT_LEN];
        assert_eq!(
            twin.decaps(&expanded, &ct).unwrap_err(),
            Error::InvalidSecretKey
        );
    }

    #[test]
    fn decapsulation_key_forms_and_lengths() {
        let set = MlKemSet::MlKem768;
        assert!(matches!(dk_form(set, &[0u8; 64]), Ok(DkForm::Seed(_))));
        assert!(matches!(
            dk_form(set, &[0u8; 2_400]),
            Ok(DkForm::Expanded(_))
        ));
        assert!(dk_form(set, &[0u8; 3_168]).is_err());
        assert!(dk_form(MlKemSet::MlKem1024, &[0u8; 3_168]).is_ok());
        assert_eq!(
            dk_form(set, &[0u8; 63]).err(),
            Some(Error::InvalidLength {
                what: "ML-KEM decapsulation key",
                expected: 64,
                actual: 63
            })
        );
        assert_eq!(
            MlKemSet::from_alg(AlgId::MlKem1024),
            Ok(MlKemSet::MlKem1024)
        );
        assert_eq!(
            MlKemSet::from_alg(AlgId::Hqc3),
            Err(Error::Unsupported(AlgId::Hqc3))
        );
        assert_eq!(MlKemSet::MlKem1024.alg(), AlgId::MlKem1024);
    }
}
