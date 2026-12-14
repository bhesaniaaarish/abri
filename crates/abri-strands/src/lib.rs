// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Key-establishment strands of break-survivable cryptography (working name `abri`).
//!
//! Each strand is one key encapsulation mechanism of the weave. Every strand implements the
//! object-safe [`abri_core::KemStrand`] trait and the extension [`StrandExt`], which adds the
//! implementation identity to which policy assigns states, the length of every byte string the
//! strand produces, and deterministic key generation and encapsulation for tests and canaries.
//!
//! | Algorithm | Type | Engine | Encapsulation key | Ciphertext | Shared secret |
//! |---|---|---|---|---|---|
//! | ML-KEM-768 | [`LibcruxMlKem`] | `libcrux-ml-kem` (hax and F* verified) | 1,184 | 1,088 | 32 |
//! | ML-KEM-1024 | [`LibcruxMlKem`] | `libcrux-ml-kem` | 1,568 | 1,568 | 32 |
//! | ML-KEM, twin engine | [`RustCryptoMlKem`] | RustCrypto `ml-kem` | as above | as above | 32 |
//! | ML-KEM, both engines | [`TwinMlKem`] | both, failing closed on disagreement | as above | as above | 32 |
//! | FrodoKEM-976, salted, AES | [`FrodoKem`] | `frodo-kem-rs` | 15,632 | 15,792 | 24 |
//! | FrodoKEM-1344, salted, AES | [`FrodoKem`] | `frodo-kem-rs` | 21,520 | 21,696 | 32 |
//! | HQC-3, Candidate | `Hqc` (feature `hqc`) | `hqc-kem` | 4,514 | 8,978 | 32 |
//! | HQC-5, Candidate | `Hqc` (feature `hqc`) | `hqc-kem` | 7,237 | 14,421 | 32 |
//! | DHKEM(P-384, HKDF-SHA384) | [`P384DhKem`] | `hpke` | 97 | 97 | 48 |
//! | DHKEM(X25519, HKDF-SHA256), sentinel | [`X25519DhKem`] | `hpke` | 32 | 32 | 32 |
//! | Classic McEliece-6960119, Watch | `McEliece6960119` (feature `mceliece`) | `classic-mceliece-rust` | 1,047,319 | 194 | 32 |
//!
//! [`strand`] returns the primary implementation of an algorithm, and [`twin_strand`] returns the
//! strand that runs two independent engines where such a pair exists. Candidate and optional
//! strands are compiled in behind cargo features and enabled by signed policy; no code is ever
//! loaded at runtime. The `testing` feature adds insecure, size-faithful strands for
//! the tests of the layers above the weave; production builds must leave it off, and a build
//! without debug assertions that enables it fails to compile.
//!
//! The crate performs no network access, contains no unsafe code and draws randomness only from
//! the operating system. Decapsulation keys and shared secrets are returned in zeroizing buffers.
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[macro_use]
mod util;

pub mod dhkem;
pub mod frodo;
#[cfg(feature = "hqc")]
pub mod hqc;
#[cfg(feature = "mceliece")]
pub mod mceliece;
pub mod mlkem;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

// The insecure test strands must never reach an optimized build: the `testing` feature is
// refused at compile time outside debug assertions (release profiles) and outside this crate's
// own unit tests. CI builds and tests in the dev profile, where debug assertions are on.
#[cfg(all(feature = "testing", not(debug_assertions), not(test)))]
compile_error!(
    "the `testing` feature of abri-strands enables insecure strands and is refused in builds \
     without debug assertions"
);

pub use dhkem::{P384DhKem, X25519DhKem};
pub use frodo::{FrodoKem, FrodoSet};
#[cfg(feature = "hqc")]
pub use hqc::{Hqc, HqcSet};
#[cfg(feature = "mceliece")]
pub use mceliece::McEliece6960119;
pub use mlkem::{LibcruxMlKem, MlKemSet, RustCryptoMlKem, TwinMlKem};

use abri_core::{AlgId, Error, ImplId, KemStrand, Result, Zeroizing};

/// Fixed text of the [`abri_core::Error::Backend`] error that a twin strand returns when its two
/// engines disagree.
///
/// The operation fails closed and returns no output. Telemetry counts this error as a twin
/// disagreement, and policy places the implementation identity on Hold.
pub const TWIN_DISAGREEMENT: &str = "ML-KEM twin engines disagree";

/// Deterministic and descriptive operations shared by every strand of this crate.
///
/// [`KemStrand::keygen`] and [`KemStrand::encaps`] draw a seed or coins of the lengths given here
/// from the operating system and then call the deterministic variants, so both paths compute the
/// same function. The deterministic variants exist for known-answer tests and for canary
/// ceremonies; outside those, randomness must come from the operating system.
pub trait StrandExt: KemStrand {
    /// Returns the identity of the implementation, the unit to which policy assigns states.
    ///
    /// The name carries the engine crate and its exact version; the number encodes that version
    /// as `major * 1,000,000 + minor * 1,000 + patch`.
    fn implementation(&self) -> ImplId;

    /// Returns the length of the decapsulation key that key generation returns.
    fn dk_len(&self) -> usize;

    /// Returns the shared secret length.
    fn ss_len(&self) -> usize;

    /// Returns the length of the seed that [`StrandExt::keygen_derand`] takes.
    fn keygen_seed_len(&self) -> usize;

    /// Returns the length of the coins that [`StrandExt::encaps_derand`] takes.
    fn encaps_coins_len(&self) -> usize;

    /// Generates a key pair deterministically from `seed` and returns `(encapsulation key,
    /// decapsulation key)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] when `seed` is not [`StrandExt::keygen_seed_len`] bytes
    /// long, and [`Error::Backend`] when the implementation fails.
    fn keygen_derand(&self, seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;

    /// Encapsulates to `ek` deterministically with `coins` and returns `(ciphertext, shared
    /// secret)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] when `ek` or `coins` has the wrong length,
    /// [`Error::InvalidPublicKey`] when `ek` fails validation, and [`Error::Backend`] when the
    /// implementation fails or, for a twin strand, when its engines disagree.
    fn encaps_derand(&self, ek: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;
}

/// Returns the primary implementation of the key-establishment strand `alg`.
///
/// ML-KEM runs on `libcrux-ml-kem`; [`twin_strand`] returns the strand that also runs
/// the RustCrypto engine. HQC needs the `hqc` feature and Classic McEliece the `mceliece` feature.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] when `alg` is not a key encapsulation mechanism compiled into
/// this build. The pre-shared secret strand is not a key encapsulation mechanism; the envelope
/// layer handles it.
pub fn strand(alg: AlgId) -> Result<Box<dyn StrandExt>> {
    let boxed: Box<dyn StrandExt> = match alg {
        AlgId::MlKem768 => Box::new(LibcruxMlKem::new(MlKemSet::MlKem768)),
        AlgId::MlKem1024 => Box::new(LibcruxMlKem::new(MlKemSet::MlKem1024)),
        AlgId::FrodoKem976 => Box::new(FrodoKem::new(FrodoSet::FrodoKem976)),
        AlgId::FrodoKem1344 => Box::new(FrodoKem::new(FrodoSet::FrodoKem1344)),
        #[cfg(feature = "hqc")]
        AlgId::Hqc3 => Box::new(Hqc::new(HqcSet::Hqc3)),
        #[cfg(feature = "hqc")]
        AlgId::Hqc5 => Box::new(Hqc::new(HqcSet::Hqc5)),
        #[cfg(feature = "mceliece")]
        AlgId::McEliece6960119 => Box::new(McEliece6960119),
        AlgId::P384Ecdh => Box::new(P384DhKem),
        AlgId::X25519 => Box::new(X25519DhKem),
        other => return Err(Error::Unsupported(other)),
    };
    Ok(boxed)
}

/// Returns the strand that runs `alg` on two independent engines and fails closed when they
/// disagree; only ML-KEM has such a pair.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] for every algorithm other than ML-KEM-768 and ML-KEM-1024.
pub fn twin_strand(alg: AlgId) -> Result<Box<dyn StrandExt>> {
    Ok(Box::new(TwinMlKem::new(MlKemSet::from_alg(alg)?)))
}

/// Returns every key-establishment algorithm that [`strand`] supports in this build, in the
/// declaration order of [`AlgId`].
pub fn available() -> Vec<AlgId> {
    AlgId::ALL
        .into_iter()
        .filter(|alg| strand(*alg).is_ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_covers_every_compiled_kem_and_nothing_else() {
        let mut expected = vec![
            AlgId::MlKem768,
            AlgId::MlKem1024,
            AlgId::FrodoKem976,
            AlgId::FrodoKem1344,
        ];
        if cfg!(feature = "hqc") {
            expected.extend([AlgId::Hqc3, AlgId::Hqc5]);
        }
        if cfg!(feature = "mceliece") {
            expected.push(AlgId::McEliece6960119);
        }
        expected.extend([AlgId::P384Ecdh, AlgId::X25519]);
        assert_eq!(available(), expected);
        for alg in available() {
            let s = strand(alg).unwrap();
            assert_eq!(s.alg(), alg);
            assert_eq!(s.implementation().alg, alg);
            assert_eq!(Some(s.ek_len()), alg.public_key_len(), "{alg}");
            assert_eq!(Some(s.ct_len()), alg.ciphertext_len(), "{alg}");
            assert_eq!(Some(s.ss_len()), alg.shared_secret_len(), "{alg}");
        }
        for alg in [
            AlgId::SecretStrand,
            AlgId::MlDsa65,
            AlgId::EcdsaP384,
            AlgId::Aes256Gcm,
        ] {
            assert_eq!(strand(alg).err(), Some(Error::Unsupported(alg)));
        }
    }

    #[test]
    fn twin_registry_covers_ml_kem_only() {
        for alg in [AlgId::MlKem768, AlgId::MlKem1024] {
            let twin = twin_strand(alg).unwrap();
            assert_eq!(twin.alg(), alg);
            assert!(twin
                .implementation()
                .implementation
                .starts_with("twin(libcrux-ml-kem@"));
        }
        for alg in [
            AlgId::FrodoKem976,
            AlgId::P384Ecdh,
            AlgId::X25519,
            AlgId::SecretStrand,
        ] {
            assert_eq!(twin_strand(alg).err(), Some(Error::Unsupported(alg)));
        }
        assert_eq!(TWIN_DISAGREEMENT, "ML-KEM twin engines disagree");
    }

    #[test]
    fn strands_upcast_to_the_core_trait() {
        let boxed = strand(AlgId::X25519).unwrap();
        let core: &dyn KemStrand = &*boxed;
        let (ek, dk) = core.keygen().unwrap();
        let (ct, ss) = core.encaps(&ek).unwrap();
        assert_eq!(*core.decaps(&dk, &ct).unwrap(), *ss);
    }
}
