// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Authority-signed migration records that link the digest of an old envelope to the digest of
//! the envelope that replaced it.
//!
//! A record is signed over its canonical body under the context [`labels::OPS_MIGRATION`]. A
//! verifier checks the signature against the authority key ring, and can check the digests
//! against the actual old and new envelopes. A chain of records proves a whole migration path
//! (for example re-wrap, then re-encrypt, then re-wrap again).

use abri_core::{ct_eq, Decoder, Encoder};
use abri_envelope::inspect;

use crate::authority::{KeyRing, Signer};
use crate::census::envelope_digest;
use crate::error::{Error, Result};
use crate::labels;

const VERSION: u8 = 1;

/// What the migration did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationKind {
    /// Wraps replaced; header and data ciphertext unchanged.
    Rewrap = 1,
    /// Data re-encrypted under a fresh data key pair.
    Reencrypt = 2,
}

impl MigrationKind {
    fn from_code(c: u8) -> Result<Self> {
        match c {
            1 => Ok(MigrationKind::Rewrap),
            2 => Ok(MigrationKind::Reencrypt),
            _ => Err(Error::Format("unknown migration kind")),
        }
    }
}

/// A signed link from an old envelope to a new one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationRecord {
    /// What was done.
    pub kind: MigrationKind,
    /// Identifier of the old envelope.
    pub old_id: [u8; 16],
    /// Identifier of the new envelope.
    pub new_id: [u8; 16],
    /// Dual-hash digest of the old envelope.
    pub old_digest: [u8; 64],
    /// Dual-hash digest of the new envelope.
    pub new_digest: [u8; 64],
    /// Time of the migration in seconds.
    pub issued_at: u64,
    /// Operator-defined reason code (for example the advisory that triggered the migration).
    pub reason: u16,
    /// Identifier of the authority key that signed.
    pub key_id: Vec<u8>,
    /// Signature over [`MigrationRecord::body`].
    pub signature: Vec<u8>,
}

impl MigrationRecord {
    /// Returns the canonical signed body.
    pub fn body(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_str(labels::OPS_MIGRATION)
            .put_u8(VERSION)
            .put_u8(self.kind as u8)
            .put_bytes(&self.old_id)
            .put_bytes(&self.new_id)
            .put_bytes(&self.old_digest)
            .put_bytes(&self.new_digest)
            .put_u64(self.issued_at)
            .put_u16(self.reason)
            .put_bytes(&self.key_id);
        e.finish()
    }

    /// Issues a signed record for the pair (`old_record`, `new_record`). The identifiers and
    /// digests are computed from the envelopes themselves.
    ///
    /// # Errors
    ///
    /// Returns an error when an envelope is malformed or signing fails.
    pub fn issue(
        kind: MigrationKind,
        old_record: &[u8],
        new_record: &[u8],
        issued_at: u64,
        reason: u16,
        signer: &Signer<'_>,
    ) -> Result<Self> {
        let old = inspect(old_record)?;
        let new = inspect(new_record)?;
        match kind {
            MigrationKind::Rewrap if old.record_id != new.record_id => {
                return Err(Error::InvalidArgument(
                    "a re-wrap keeps the envelope identifier",
                ));
            }
            MigrationKind::Reencrypt if old.record_id == new.record_id => {
                return Err(Error::InvalidArgument(
                    "a re-encryption changes the envelope identifier",
                ));
            }
            _ => {}
        }
        let mut rec = Self {
            kind,
            old_id: old.record_id,
            new_id: new.record_id,
            old_digest: envelope_digest(old_record),
            new_digest: envelope_digest(new_record),
            issued_at,
            reason,
            key_id: signer.key_id.to_vec(),
            signature: Vec::new(),
        };
        rec.signature =
            signer
                .scheme
                .sign(signer.sk, &rec.body(), labels::OPS_MIGRATION.as_bytes())?;
        Ok(rec)
    }

    /// Verifies the signature against the key ring at the current time `now`.
    ///
    /// The key must be valid at `now`, not merely at the record's own `issued_at`, which the
    /// signer chooses; a record whose key has expired stays verifiable only through renewed
    /// evidence that covers it.
    ///
    /// # Errors
    ///
    /// Returns an error when the record is issued after `now`, the key is unknown or expired at
    /// `now`, or the signature does not verify (any change to a field fails).
    pub fn verify(&self, ring: &KeyRing<'_>, now: u64) -> Result<()> {
        if self.issued_at > now {
            return Err(Error::Verification("migration record issued in the future"));
        }
        ring.verify(
            &self.key_id,
            &self.body(),
            &self.signature,
            labels::OPS_MIGRATION.as_bytes(),
            now,
        )
    }

    /// Verifies the signature at the current time `now` and checks that the digests and
    /// identifiers match the actual envelopes.
    ///
    /// # Errors
    ///
    /// Returns an error when the signature fails or an envelope does not match.
    pub fn verify_envelopes(
        &self,
        ring: &KeyRing<'_>,
        old_record: &[u8],
        new_record: &[u8],
        now: u64,
    ) -> Result<()> {
        self.verify(ring, now)?;
        if !ct_eq(&self.old_digest, &envelope_digest(old_record)) {
            return Err(Error::Verification("old envelope digest differs"));
        }
        if !ct_eq(&self.new_digest, &envelope_digest(new_record)) {
            return Err(Error::Verification("new envelope digest differs"));
        }
        if inspect(old_record)?.record_id != self.old_id
            || inspect(new_record)?.record_id != self.new_id
        {
            return Err(Error::Verification("envelope identifier differs"));
        }
        Ok(())
    }

    /// Returns the canonical encoding: body fields followed by the signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_bytes(&self.body()).put_bytes(&self.signature);
        e.finish()
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed or non-canonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let body = d.get_bytes()?;
        let signature = d.get_bytes()?.to_vec();
        d.end()?;
        let mut b = Decoder::new(body);
        if b.get_str()? != labels::OPS_MIGRATION || b.get_u8()? != VERSION {
            return Err(Error::Format("not a migration record"));
        }
        let rec = Self {
            kind: MigrationKind::from_code(b.get_u8()?)?,
            old_id: b
                .get_bytes()?
                .try_into()
                .map_err(|_| Error::Format("id length"))?,
            new_id: b
                .get_bytes()?
                .try_into()
                .map_err(|_| Error::Format("id length"))?,
            old_digest: b
                .get_bytes()?
                .try_into()
                .map_err(|_| Error::Format("digest length"))?,
            new_digest: b
                .get_bytes()?
                .try_into()
                .map_err(|_| Error::Format("digest length"))?,
            issued_at: b.get_u64()?,
            reason: b.get_u16()?,
            key_id: b.get_bytes()?.to_vec(),
            signature,
        };
        b.end()?;
        Ok(rec)
    }
}

/// Verifies a chain of migration records at the current time `now`: every record verifies at
/// `now`, issue times do not decrease, and each record's new digest is the next record's old
/// digest.
///
/// # Errors
///
/// Returns an error for an empty chain, a broken link or a failing signature.
pub fn verify_chain(chain: &[MigrationRecord], ring: &KeyRing<'_>, now: u64) -> Result<()> {
    if chain.is_empty() {
        return Err(Error::InvalidArgument("empty migration chain"));
    }
    for (i, r) in chain.iter().enumerate() {
        r.verify(ring, now)?;
        if let Some(next) = chain.get(i + 1) {
            if !ct_eq(&r.new_digest, &next.old_digest) {
                return Err(Error::Verification("migration chain is broken"));
            }
            if next.issued_at < r.issued_at {
                return Err(Error::Verification(
                    "migration chain runs backwards in time",
                ));
            }
        }
    }
    Ok(())
}
