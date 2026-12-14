// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! A common interface over components and composites.

use abri_core::{Result, SigComponent, Zeroizing};

/// A signature scheme with byte-string keys: one component or a whole composite.
///
/// Batch signatures sign their root with any scheme, so the same code serves the RFC 10073
/// operational composite in normal operation and SLH-DSA after a lattice or elliptic-curve
/// compromise. The trait is object safe.
pub trait SignatureScheme: Send + Sync {
    /// Returns a stable name of the scheme.
    fn name(&self) -> &'static str;

    /// Generates a key pair and returns `(verifying key, signing key)`.
    ///
    /// # Errors
    ///
    /// Returns [`abri_core::Error::Random`] when the operating system cannot supply randomness.
    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;

    /// Signs `msg` under the context string `ctx`.
    ///
    /// # Errors
    ///
    /// Returns an error when the key or context fails validation or the scheme cannot sign.
    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>>;

    /// Verifies `sig` over `msg` under the context string `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`abri_core::Error::VerificationFailed`] when the signature does not verify.
    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()>;
}

/// Adapts any [`SigComponent`] to [`SignatureScheme`], for example to sign batch roots with
/// SLH-DSA alone. Components implement only [`SigComponent`], so method calls on
/// them are never ambiguous.
#[derive(Clone, Copy)]
pub struct ComponentScheme<'a>(pub &'a dyn SigComponent);

impl core::fmt::Debug for ComponentScheme<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("ComponentScheme")
            .field(&self.0.alg())
            .finish()
    }
}

impl SignatureScheme for ComponentScheme<'_> {
    fn name(&self) -> &'static str {
        self.0.alg().name()
    }

    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        self.0.keygen()
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        self.0.sign(sk, msg, ctx)
    }

    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        self.0.verify(vk, msg, sig, ctx)
    }
}
