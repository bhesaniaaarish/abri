// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Crypto-shredding: destroying a subject's key pair so that every record sealed only to that
//! subject becomes unrecoverable, and recording the erasure.
//!
//! The helper destroys the decapsulation keys and the relationship secret (overwrite with
//! zeros, then release), updates the census ledger, and returns an [`ErasureRecord`] that names
//! the key set by a public fingerprint, lists the envelopes that became unrecoverable and the
//! ones that other recipients can still open, and can be signed by the authority.
//!
//! Crypto-shredding is sound only if no other copy of the keys exists (backups, HSM exports,
//! escrow). The record states what the caller destroyed; it cannot prove that no copy remains.

use abri_core::zeroize::Zeroize;
use abri_core::{ct_eq, digest2, AlgId, Decoder, Encoder, KeyPair, Zeroizing};

use crate::authority::{KeyRing, Signer};
use crate::census::Ledger;
use crate::error::{Error, Result};
use crate::labels;

const VERSION: u8 = 1;

/// One strand key pair: algorithm, public encapsulation key, private decapsulation key.
pub type StrandKeys = (AlgId, Vec<u8>, Zeroizing<Vec<u8>>);

/// The key material of one subject (a customer, a storage identity, a device).
pub struct SubjectKeys {
    subject_id: Vec<u8>,
    strands: Vec<StrandKeys>,
    secret: Option<KeyPair>,
    destroyed: bool,
}

impl SubjectKeys {
    /// Creates an empty key set for `subject_id`, which must equal the recipient identifier used
    /// in the subject's wraps.
    pub fn new(subject_id: &[u8]) -> Self {
        Self {
            subject_id: subject_id.to_vec(),
            strands: Vec::new(),
            secret: None,
            destroyed: false,
        }
    }

    /// Adds a strand key pair: the algorithm, the public encapsulation key and the private
    /// decapsulation key.
    pub fn add_strand(&mut self, alg: AlgId, ek: Vec<u8>, dk: Zeroizing<Vec<u8>>) {
        self.strands.push((alg, ek, dk));
    }

    /// Sets the relationship secret pair.
    pub fn set_secret(&mut self, secret: KeyPair) {
        self.secret = Some(secret);
    }

    /// Returns the subject identifier.
    pub fn subject_id(&self) -> &[u8] {
        &self.subject_id
    }

    /// Returns the strand keys `(alg, ek, dk)`.
    pub fn strands(&self) -> &[StrandKeys] {
        &self.strands
    }

    /// Returns the relationship secret, if any.
    pub fn secret(&self) -> Option<&KeyPair> {
        self.secret.as_ref()
    }

    /// Returns true after [`SubjectKeys::destroy`].
    pub fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    /// Returns a public fingerprint of the key set: the subject, every algorithm and every
    /// encapsulation key, and whether a secret existed. It reveals no private key.
    pub fn fingerprint(&self) -> [u8; 64] {
        let mut e = Encoder::new();
        e.put_bytes(&self.subject_id)
            .put_u32(self.strands.len() as u32);
        for (alg, ek, _) in &self.strands {
            e.put_u16(alg.code()).put_bytes(ek);
        }
        e.put_bool(self.secret.is_some());
        digest2(labels::OPS_KEYSET, &[e.as_bytes()])
    }

    /// Destroys every private key: overwrites it with zeros and releases it. Public keys stay,
    /// so the fingerprint is unchanged.
    pub fn destroy(&mut self) {
        for (_, _, dk) in &mut self.strands {
            dk.zeroize();
        }
        self.strands.iter_mut().for_each(|(_, _, dk)| dk.clear());
        if let Some(s) = &mut self.secret {
            s.zeroize();
        }
        self.secret = None;
        self.destroyed = true;
    }
}

/// A record of one erasure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureRecord {
    /// The subject whose keys were destroyed.
    pub subject_id: Vec<u8>,
    /// Fingerprint of the destroyed key set.
    pub key_fingerprint: [u8; 64],
    /// Time of the destruction in seconds.
    pub erased_at: u64,
    /// Operator-defined reason code (for example a deletion request).
    pub reason: u16,
    /// Envelopes that no recipient can open any more.
    pub unrecoverable: Vec<[u8; 16]>,
    /// Envelopes that other recipients can still open (the subject's wrap is now dead).
    pub still_readable: Vec<[u8; 16]>,
    /// Authority key identifier; empty while unsigned.
    pub key_id: Vec<u8>,
    /// Authority signature over [`ErasureRecord::body`]; empty while unsigned.
    pub signature: Vec<u8>,
}

impl ErasureRecord {
    /// Returns the canonical signed body.
    pub fn body(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_str(labels::OPS_ERASURE)
            .put_u8(VERSION)
            .put_bytes(&self.subject_id)
            .put_bytes(&self.key_fingerprint)
            .put_u64(self.erased_at)
            .put_u16(self.reason)
            .put_u32(self.unrecoverable.len() as u32);
        for id in &self.unrecoverable {
            e.put_bytes(id);
        }
        e.put_u32(self.still_readable.len() as u32);
        for id in &self.still_readable {
            e.put_bytes(id);
        }
        e.put_bytes(&self.key_id);
        e.finish()
    }

    /// Signs the record with the authority key.
    ///
    /// # Errors
    ///
    /// Returns the signature scheme's error.
    pub fn sign(&mut self, signer: &Signer<'_>) -> Result<()> {
        self.key_id = signer.key_id.to_vec();
        self.signature =
            signer
                .scheme
                .sign(signer.sk, &self.body(), labels::OPS_ERASURE.as_bytes())?;
        Ok(())
    }

    /// Verifies the authority signature at the current time `now`.
    ///
    /// The key must be valid at `now`, not merely at the record's own `erased_at`, which the
    /// signer chooses.
    ///
    /// # Errors
    ///
    /// Returns an error when the record is unsigned, dated after `now`, the key is unknown or
    /// expired at `now`, or the signature fails.
    pub fn verify(&self, ring: &KeyRing<'_>, now: u64) -> Result<()> {
        if self.signature.is_empty() {
            return Err(Error::Verification("erasure record is unsigned"));
        }
        if self.erased_at > now {
            return Err(Error::Verification("erasure record dated in the future"));
        }
        ring.verify(
            &self.key_id,
            &self.body(),
            &self.signature,
            labels::OPS_ERASURE.as_bytes(),
            now,
        )
    }

    /// Returns true when `fingerprint` is the one this record names.
    pub fn names(&self, fingerprint: &[u8; 64]) -> bool {
        ct_eq(&self.key_fingerprint, fingerprint)
    }

    /// Returns the canonical encoding.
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
        if b.get_str()? != labels::OPS_ERASURE || b.get_u8()? != VERSION {
            return Err(Error::Format("not an erasure record"));
        }
        let subject_id = b.get_bytes()?.to_vec();
        let key_fingerprint: [u8; 64] = b
            .get_bytes()?
            .try_into()
            .map_err(|_| Error::Format("fingerprint length"))?;
        let erased_at = b.get_u64()?;
        let reason = b.get_u16()?;
        let ids = |b: &mut Decoder<'_>| -> Result<Vec<[u8; 16]>> {
            let n = b.get_u32()? as usize;
            let mut v = Vec::new();
            for _ in 0..n {
                v.push(
                    b.get_bytes()?
                        .try_into()
                        .map_err(|_| Error::Format("id length"))?,
                );
            }
            Ok(v)
        };
        let unrecoverable = ids(&mut b)?;
        let still_readable = ids(&mut b)?;
        let key_id = b.get_bytes()?.to_vec();
        b.end()?;
        Ok(Self {
            subject_id,
            key_fingerprint,
            erased_at,
            reason,
            unrecoverable,
            still_readable,
            key_id,
            signature,
        })
    }
}

/// Destroys `keys` and records the erasure in `ledger`. The keys are consumed.
///
/// # Errors
///
/// Returns an error when the keys were already destroyed.
pub fn shred(
    mut keys: SubjectKeys,
    ledger: &mut Ledger,
    erased_at: u64,
    reason: u16,
) -> Result<ErasureRecord> {
    if keys.destroyed {
        return Err(Error::InvalidArgument("keys were already destroyed"));
    }
    let key_fingerprint = keys.fingerprint();
    let subject_id = keys.subject_id.clone();
    keys.destroy();
    let (unrecoverable, still_readable) = ledger.erase_recipient(&subject_id);
    Ok(ErasureRecord {
        subject_id,
        key_fingerprint,
        erased_at,
        reason,
        unrecoverable,
        still_readable,
        key_id: Vec::new(),
        signature: Vec::new(),
    })
}
