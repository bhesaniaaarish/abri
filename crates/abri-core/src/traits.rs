// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Interfaces implemented by key-establishment strands and signature components.
//!
//! Both traits are object safe, so a profile can hold `Box<dyn KemStrand>` and
//! `Box<dyn SigComponent>` values selected by signed policy among the implementations compiled
//! into the build; no code is ever loaded at runtime. Implementations draw randomness from the
//! operating system inside `keygen`, `encaps` and `sign`. Deterministic variants for tests and
//! canaries belong to the concrete types, not to these traits.

use zeroize::Zeroizing;

use crate::alg::AlgId;
use crate::error::Result;

/// A key encapsulation mechanism used as one strand of the weave.
pub trait KemStrand: Send + Sync {
    /// Returns the algorithm this strand implements.
    fn alg(&self) -> AlgId;

    /// Generates a key pair and returns `(encapsulation key, decapsulation key)`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Random`] when the operating system cannot supply randomness, or
    /// [`crate::Error::Backend`] when the implementation fails.
    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;

    /// Encapsulates to `ek` and returns `(ciphertext, shared secret)`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidLength`] or [`crate::Error::InvalidPublicKey`] when `ek`
    /// fails validation, and [`crate::Error::Random`] when randomness is unavailable.
    fn encaps(&self, ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;

    /// Decapsulates `ct` with `dk` and returns the shared secret.
    ///
    /// A mechanism with implicit rejection returns a pseudorandom secret for an invalid
    /// ciphertext instead of an error. Callers must not rely on either behaviour to detect
    /// tampering; the authenticated layers above the weave detect it.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidLength`], [`crate::Error::InvalidSecretKey`] or
    /// [`crate::Error::InvalidCiphertext`] when an input fails validation.
    fn decaps(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>>;

    /// Returns the encapsulation key length in bytes.
    fn ek_len(&self) -> usize;

    /// Validates an encapsulation key without encapsulating: its length and every structural
    /// check the mechanism defines (for ML-KEM the encapsulation key check of FIPS 203 Section
    /// 7.2, for an elliptic-curve strand point decoding and validation). Bundles are checked
    /// with it when they are imported, and every key is checked again before encapsulation.
    /// The default checks the length only.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidLength`] or [`crate::Error::InvalidPublicKey`] when `ek`
    /// fails validation.
    fn check_ek(&self, ek: &[u8]) -> Result<()> {
        if ek.len() == self.ek_len() {
            Ok(())
        } else {
            Err(crate::Error::InvalidLength {
                what: "encapsulation key",
                expected: self.ek_len(),
                actual: ek.len(),
            })
        }
    }

    /// Returns the ciphertext length in bytes.
    fn ct_len(&self) -> usize;
}

/// One component of a composite signature.
pub trait SigComponent: Send + Sync {
    /// Returns the algorithm this component implements.
    fn alg(&self) -> AlgId;

    /// Generates a key pair and returns `(verifying key, signing key)`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Random`] when the operating system cannot supply randomness, or
    /// [`crate::Error::Backend`] when the implementation fails.
    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;

    /// Signs `msg` under the context string `ctx` with the signing key `sk`.
    ///
    /// An algorithm without a native context input must bind `ctx` into the signed message or
    /// reject a non-empty `ctx`; it must never ignore `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidSecretKey`] when `sk` fails validation, and
    /// [`crate::Error::InvalidLength`] when `ctx` is longer than the algorithm allows.
    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>>;

    /// Verifies `sig` over `msg` under the context string `ctx` with the verifying key `vk`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::VerificationFailed`] when the signature does not verify, and
    /// [`crate::Error::InvalidPublicKey`] when `vk` fails validation.
    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dual::{ct_eq, digest2};
    use crate::error::Error;
    use crate::labels;
    use sha2::{Digest, Sha512_256};

    fn random_bytes(n: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; n];
        getrandom::fill(&mut out).map_err(|_| Error::Random)?;
        Ok(out)
    }

    /// Toy mechanism used only to exercise dynamic dispatch. It offers no security.
    struct ToyKem;

    impl KemStrand for ToyKem {
        fn alg(&self) -> AlgId {
            AlgId::X25519
        }
        fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let dk = Zeroizing::new(random_bytes(32)?);
            Ok((dk.to_vec(), dk))
        }
        fn encaps(&self, ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            if ek.len() != 32 {
                return Err(Error::InvalidLength {
                    what: "encapsulation key",
                    expected: 32,
                    actual: ek.len(),
                });
            }
            let ct = random_bytes(32)?;
            let ss = Sha512_256::new()
                .chain_update(ek)
                .chain_update(&ct)
                .finalize();
            Ok((ct, Zeroizing::new(ss.to_vec())))
        }
        fn decaps(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            if ct.len() != 32 {
                return Err(Error::InvalidCiphertext);
            }
            let ss = Sha512_256::new()
                .chain_update(dk)
                .chain_update(ct)
                .finalize();
            Ok(Zeroizing::new(ss.to_vec()))
        }
        fn ek_len(&self) -> usize {
            32
        }
        fn ct_len(&self) -> usize {
            32
        }
    }

    /// Toy signature used only to exercise dynamic dispatch. It offers no security.
    struct ToySig;

    fn toy_tag(key: &[u8], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        digest2(labels::AUTH, &[key, ctx, msg]).to_vec()
    }

    impl SigComponent for ToySig {
        fn alg(&self) -> AlgId {
            AlgId::Ed25519
        }
        fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let sk = Zeroizing::new(random_bytes(32)?);
            Ok((sk.to_vec(), sk))
        }
        fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
            Ok(toy_tag(sk, msg, ctx))
        }
        fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
            if ct_eq(&toy_tag(vk, msg, ctx), sig) {
                Ok(())
            } else {
                Err(Error::VerificationFailed)
            }
        }
    }

    fn assert_send_sync<T: Send + Sync + ?Sized>() {}

    #[test]
    fn traits_are_object_safe_send_and_sync() {
        assert_send_sync::<dyn KemStrand>();
        assert_send_sync::<dyn SigComponent>();

        let strands: Vec<Box<dyn KemStrand>> = vec![Box::new(ToyKem)];
        for strand in &strands {
            assert_eq!(strand.alg(), AlgId::X25519);
            let (ek, dk) = strand.keygen().unwrap();
            assert_eq!(ek.len(), strand.ek_len());
            let (ct, ss) = strand.encaps(&ek).unwrap();
            assert_eq!(ct.len(), strand.ct_len());
            assert_eq!(*strand.decaps(&dk, &ct).unwrap(), *ss);
            assert_eq!(
                strand.encaps(&ek[1..]).unwrap_err(),
                Error::InvalidLength {
                    what: "encapsulation key",
                    expected: 32,
                    actual: 31
                }
            );
            assert_eq!(
                strand.decaps(&dk, &ct[1..]).unwrap_err(),
                Error::InvalidCiphertext
            );
        }

        let signer: &dyn SigComponent = &ToySig;
        assert_eq!(signer.alg(), AlgId::Ed25519);
        let (vk, sk) = signer.keygen().unwrap();
        let sig = signer.sign(&sk, b"message", b"ctx").unwrap();
        assert_eq!(signer.verify(&vk, b"message", &sig, b"ctx"), Ok(()));
        assert_eq!(
            signer.verify(&vk, b"message", &sig, b"other"),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            signer.verify(&vk, b"messagE", &sig, b"ctx"),
            Err(Error::VerificationFailed)
        );
    }
}
