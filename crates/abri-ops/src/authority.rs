// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Signing and verifying keys of the authority that signs migration, erasure and evidence
//! records. Any [`SignatureScheme`] that accepts a context string of up to 255 bytes works;
//! production use passes the authority composite. Bare ECDSA P-384 has no context input and is
//! therefore not usable here on its own.

use abri_sig::SignatureScheme;

use crate::error::{Error, Result};

/// A signing key of the authority.
#[derive(Clone, Copy)]
pub struct Signer<'a> {
    /// Identifier of the key pair, recorded in every signed record.
    pub key_id: &'a [u8],
    /// The signature scheme.
    pub scheme: &'a dyn SignatureScheme,
    /// The signing key.
    pub sk: &'a [u8],
}

/// A verifying key of the authority with the time until which its signatures are trusted.
#[derive(Clone, Copy)]
pub struct VerifyKey<'a> {
    /// Identifier of the key pair.
    pub key_id: &'a [u8],
    /// The signature scheme.
    pub scheme: &'a dyn SignatureScheme,
    /// The verifying key.
    pub vk: &'a [u8],
    /// Last second at which a signature under this key is acceptable. After this time the
    /// algorithm is considered weak, and evidence must have been renewed (RFC 4998).
    pub valid_until: u64,
}

/// A set of verifying keys indexed by key identifier.
#[derive(Clone, Default)]
pub struct KeyRing<'a> {
    keys: Vec<VerifyKey<'a>>,
}

impl<'a> KeyRing<'a> {
    /// Creates an empty ring.
    pub fn new() -> Self {
        Self { keys: Vec::new() }
    }

    /// Adds a key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] when the identifier is already present.
    pub fn add(&mut self, key: VerifyKey<'a>) -> Result<()> {
        if self.keys.iter().any(|k| k.key_id == key.key_id) {
            return Err(Error::InvalidArgument("duplicate key identifier"));
        }
        self.keys.push(key);
        Ok(())
    }

    /// Returns the key with identifier `key_id`.
    pub fn get(&self, key_id: &[u8]) -> Option<&VerifyKey<'a>> {
        self.keys.iter().find(|k| k.key_id == key_id)
    }

    /// Verifies `sig` over `msg` under the key `key_id` and the context `ctx`, and requires
    /// `at <= valid_until`. Callers pass the current time as `at`, never a time asserted by the
    /// signer: a record signed under a key that has since expired must be carried by renewed
    /// evidence ([`crate::evidence`]) to stay verifiable.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownKey`], [`Error::Verification`] or the scheme's error.
    pub fn verify(&self, key_id: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8], at: u64) -> Result<()> {
        let k = self.get(key_id).ok_or(Error::UnknownKey)?;
        if at > k.valid_until {
            return Err(Error::Verification("signature made after the key expired"));
        }
        k.scheme
            .verify(k.vk, msg, sig, ctx)
            .map_err(|_| Error::Verification("signature does not verify"))
    }
}
