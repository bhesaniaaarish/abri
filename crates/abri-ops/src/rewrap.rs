// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Re-wrap, re-key and re-encrypt.
//!
//! * [`rewrap`] replaces every wrap of a record envelope (new recipient set, new strands, new
//!   relationship secrets) and copies the header and the data ciphertext byte for byte. The
//!   data key pair is unwrapped under the old recipient's keys, checked against the key
//!   commitment in the header, wrapped for the new recipients and dropped. The plaintext is
//!   never decrypted.
//! * [`HopRewrapper`] is the same operation for a payment switch: the payer seals to the switch,
//!   and the switch, inside its HSM boundary, turns the envelope into one addressed to the
//!   beneficiary bank. The data key never leaves the call, and the payload stays encrypted.
//! * [`reencrypt`] is the re-key path: it opens the record and seals the plaintext again under a
//!   fresh data key and record identifier, which is needed when the data key itself may have
//!   leaked or when the cascade parameters change. Because the identifier changes, a receiver's
//!   record replay store cannot link the new record to the old one, so re-encryption cannot keep
//!   the single-use property: [`reencrypt`] refuses a record whose intent is single-use. Relay a
//!   single-use record with [`rewrap`] or [`HopRewrapper`], which keep the identifier.
//!
//! The record format and its parsing live only in `abri_envelope::record`; this module calls
//! [`abri_envelope::parse`] once per record and [`abri_envelope::ParsedRecord::rewrap`], so the
//! wrap binding (body digest, recipients digest, strand ciphertexts, relationship and epoch) is
//! computed in one place.

use abri_envelope::{inspect, open, parse, seal, OpenRecipient, PolicyView, Recipient, SealParams};

use crate::census::envelope_digest;
use crate::error::{Error, Result};

/// The result of a re-wrap or re-encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewrapped {
    /// The new envelope.
    pub record: Vec<u8>,
    /// Identifier of the old envelope.
    pub old_id: [u8; 16],
    /// Identifier of the new envelope (equal to `old_id` for a re-wrap).
    pub new_id: [u8; 16],
    /// Digest of the old envelope.
    pub old_digest: [u8; 64],
    /// Digest of the new envelope.
    pub new_digest: [u8; 64],
}

/// Replaces every wrap of `record` with wraps for `recipients`.
///
/// `me` is the recipient whose keys open the old wrap; `now` is passed to the open-time policy
/// check. The seal-time policy check runs for every new recipient, before any key operation,
/// with the seal time, intent and profile of the original header, because the header is
/// unchanged. Each new wrap carries the relationship and epoch of its own recipient's secret.
/// The header and the data ciphertext are copied verbatim, so the envelope identifier, the body
/// digest and any content signature stay valid and the plaintext is never decrypted; the
/// recipients digest is recomputed over the new wrap set. The record is parsed once.
///
/// # Errors
///
/// Returns an error for a malformed record, a missing or unusable wrap, a key commitment
/// mismatch, a policy refusal or inconsistent new recipients.
pub fn rewrap(
    record: &[u8],
    me: &OpenRecipient<'_>,
    recipients: &[Recipient<'_>],
    now: u64,
    policy: &dyn PolicyView,
) -> Result<Rewrapped> {
    rewrap_with(record, me, recipients, now, policy, false)
}

/// Like [`rewrap`], for the holder of the pad (the owner that rotates its own key or moves the
/// data to another mailbox it controls): the data key pair is unmasked under the pad base of
/// `me`, checked against the key commitment, and masked again under the pad of every new
/// recipient. [`rewrap`] never does that: it carries the masked key `mu` unchanged, so the
/// new recipients must hold the same pad secret as the old one.
///
/// # Errors
///
/// See [`rewrap`].
pub fn rewrap_remask(
    record: &[u8],
    me: &OpenRecipient<'_>,
    recipients: &[Recipient<'_>],
    now: u64,
    policy: &dyn PolicyView,
) -> Result<Rewrapped> {
    rewrap_with(record, me, recipients, now, policy, true)
}

fn rewrap_with(
    record: &[u8],
    me: &OpenRecipient<'_>,
    recipients: &[Recipient<'_>],
    now: u64,
    policy: &dyn PolicyView,
    remask: bool,
) -> Result<Rewrapped> {
    let parsed = parse(record)?;
    let new_record = if remask {
        parsed.rewrap_remask(me, recipients, now, policy)?
    } else {
        parsed.rewrap(me, recipients, now, policy)?
    };
    let id = parsed.record_id();
    // Guard: the result must parse and keep the identifier.
    if parse(&new_record)?.record_id() != id {
        return Err(Error::Format("re-wrap changed the envelope identifier"));
    }
    Ok(Rewrapped {
        old_digest: envelope_digest(record),
        new_digest: envelope_digest(&new_record),
        old_id: id,
        new_id: id,
        record: new_record,
    })
}

/// A hop-by-hop re-wrapper, the pattern of a payment switch inside its HSM boundary.
///
/// The switch holds the recipient keys under which payers seal. For each envelope it calls
/// [`HopRewrapper::forward`] with the next hop's recipient description. Only the data key pair
/// is handled, and only inside the call; the data ciphertext is never decrypted.
pub struct HopRewrapper<'a> {
    me: OpenRecipient<'a>,
    policy: &'a dyn PolicyView,
}

impl<'a> HopRewrapper<'a> {
    /// Creates a re-wrapper that opens wraps addressed to `me`.
    pub fn new(me: OpenRecipient<'a>, policy: &'a dyn PolicyView) -> Self {
        Self { me, policy }
    }

    /// Re-wraps `record` for the next hop.
    ///
    /// # Errors
    ///
    /// See [`rewrap`].
    pub fn forward(&self, record: &[u8], next: &[Recipient<'_>], now: u64) -> Result<Rewrapped> {
        rewrap(record, &self.me, next, now, self.policy)
    }
}

/// Re-keys a record: opens it and seals the plaintext again under a fresh data key pair and a
/// fresh record identifier. `old_aad` opens the old record; `params.aad` seals the new one.
///
/// `old_intent` is the policy intent of the record being re-keyed. Its name must equal the
/// intent in the record header, and a single-use intent is refused: the new record carries a
/// fresh identifier, so no receiver's record replay store can recognise it as the same record,
/// and re-encryption would turn one single-use record into any number of fresh ones. Use
/// [`rewrap`] (or [`HopRewrapper`]) to move a single-use record; it keeps the identifier.
///
/// The check is a guard against mistakes, not an enforcement boundary: the caller supplies the
/// intent, and a caller that calls `abri_envelope::open` and `abri_envelope::seal` directly is
/// not checked.
///
/// # Errors
///
/// Returns [`Error::InvalidArgument`] when `old_intent` does not name the record's intent or is
/// single-use, and an error when opening or sealing fails. The intent checks run before any key
/// operation, so a refused record is never decrypted.
#[allow(clippy::too_many_arguments)]
pub fn reencrypt(
    record: &[u8],
    old_aad: &[u8],
    me: &OpenRecipient<'_>,
    now: u64,
    params: &SealParams<'_>,
    recipients: &[Recipient<'_>],
    policy: &dyn PolicyView,
    old_intent: &abri_policy::Intent,
) -> Result<Rewrapped> {
    let old = inspect(record)?;
    if old_intent.name != old.intent {
        return Err(Error::InvalidArgument(
            "the intent supplied does not match the intent in the record header",
        ));
    }
    if old_intent.single_use {
        return Err(Error::InvalidArgument(
            "re-encryption cannot keep single-use: it mints a new record identifier; use rewrap, which keeps the identifier",
        ));
    }
    let plaintext = open(record, old_aad, me, now, policy)?;
    let new_record = seal(&plaintext, params, recipients, policy)?;
    let new = inspect(&new_record)?;
    Ok(Rewrapped {
        old_digest: envelope_digest(record),
        new_digest: envelope_digest(&new_record),
        old_id: old.record_id,
        new_id: new.record_id,
        record: new_record,
    })
}
