// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Hooks through which a policy engine constrains sealing and opening.
//!
//! `abri-envelope` does not depend on `abri-policy`. The caller passes any implementation of
//! [`PolicyView`]; the envelope calls it at seal time and, before any key operation or
//! decryption, at open time.

use abri_core::AlgId;

/// A refusal from a [`PolicyView`]. The reason must not contain secret bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    /// Fixed description of the refusal.
    pub reason: String,
}

impl Denial {
    /// Creates a refusal.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

/// What the policy sees when a record is about to be sealed (or re-wrapped) for one recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealContext {
    /// Seal time, in seconds on the caller's clock.
    pub sealed_at: u64,
    /// Plaintext length in bytes (estimated from the body length when re-wrapping; 0 when a
    /// streamed seal does not know the length in advance).
    pub plaintext_len: u64,
    /// Intent name recorded in the header.
    pub intent: String,
    /// Profile code recorded in the header.
    pub profile: u8,
    /// Recipient identifier.
    pub recipient_id: Vec<u8>,
    /// Ratchet epoch of the relationship secret of the wrap; 0 at first contact.
    pub epoch: u64,
    /// Strands woven into this wrap, with `SecretStrand` last when the secret is used.
    pub algs: Vec<AlgId>,
    /// True when the wrap is woven under the zero secret (first contact).
    pub first_contact: bool,
    /// Chunk size in bytes.
    pub chunk_size: u32,
}

/// What the policy sees when a record is about to be opened by one recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenContext {
    /// Seal time recorded in the header.
    pub sealed_at: u64,
    /// Current time on the caller's clock.
    pub now: u64,
    /// Random record identifier.
    pub record_id: [u8; 16],
    /// Chunk size in bytes.
    pub chunk_size: u32,
    /// Intent name recorded in the header.
    pub intent: String,
    /// Profile code recorded in the header.
    pub profile: u8,
    /// True when the header announces a content signature.
    pub signed: bool,
    /// Recipient identifier of the wrap being opened.
    pub recipient_id: Vec<u8>,
    /// Ratchet epoch that the wrap locator resolved to; 0 at first contact.
    pub epoch: u64,
    /// Strands woven into the wrap.
    pub algs: Vec<AlgId>,
    /// True when the wrap was woven under the zero secret.
    pub first_contact: bool,
}

/// What the policy sees when a stream message is about to be opened or sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamContext {
    /// Window identifier.
    pub window_id: u64,
    /// Message sequence number.
    pub seq: u64,
}

/// Open-time and seal-time checks supplied by the policy engine. Every method defaults to
/// acceptance, so an implementation overrides only what it enforces.
pub trait PolicyView {
    /// Called once per recipient before a record is sealed.
    ///
    /// # Errors
    ///
    /// Returns a [`Denial`] to refuse the operation.
    fn check_seal(&self, _ctx: &SealContext) -> Result<(), Denial> {
        Ok(())
    }

    /// Called after the header is parsed and before any key operation or decryption.
    ///
    /// # Errors
    ///
    /// Returns a [`Denial`] to refuse the operation.
    fn check_open(&self, _ctx: &OpenContext) -> Result<(), Denial> {
        Ok(())
    }

    /// Called before a stream message is sealed or opened.
    ///
    /// # Errors
    ///
    /// Returns a [`Denial`] to refuse the operation.
    fn check_stream(&self, _ctx: &StreamContext) -> Result<(), Denial> {
        Ok(())
    }
}

/// A [`PolicyView`] that accepts everything.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAll;

impl PolicyView for AllowAll {}
