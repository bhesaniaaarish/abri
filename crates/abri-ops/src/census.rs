// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The census ledger: every sealed envelope, with its seal-time profile, its secrecy lifetime,
//! the algorithms that protect it and the recipients that can still open it.
//!
//! The ledger answers the operational questions of a break: which envelopes use a strand that
//! is now suspect, which of them must stay secret beyond the date the strand is expected to
//! fall, and which are already unrecoverable after crypto-shredding.

use std::collections::BTreeMap;

use abri_core::{digest2, AlgId, Decoder, Encoder};

use crate::error::{Error, Result};
use crate::labels;

/// Format version of an encoded ledger.
pub const LEDGER_VERSION: u8 = 1;

/// Returns the digest that identifies one exact encoding of an envelope.
pub fn envelope_digest(record: &[u8]) -> [u8; 64] {
    digest2(labels::OPS_ENV_DIGEST, &[record])
}

/// Profile that was in force when an envelope was sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Profile {
    /// Smallest wraps, short secrecy lifetimes.
    Compact = 1,
    /// Default profile.
    Default = 2,
    /// Maximum profile.
    Maximum = 3,
}

impl Profile {
    fn from_code(c: u8) -> Result<Self> {
        match c {
            1 => Ok(Profile::Compact),
            2 => Ok(Profile::Default),
            3 => Ok(Profile::Maximum),
            _ => Err(Error::Format("unknown profile code")),
        }
    }
}

/// Life-cycle status of a census entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The envelope can still be opened by at least one recipient.
    Live,
    /// The envelope was re-encrypted into another envelope; this one should be deleted.
    Superseded,
    /// Every recipient key was destroyed; the data is unrecoverable.
    Erased,
}

impl Status {
    fn code(self) -> u8 {
        match self {
            Status::Live => 0,
            Status::Superseded => 1,
            Status::Erased => 2,
        }
    }
    fn from_code(c: u8) -> Result<Self> {
        match c {
            0 => Ok(Status::Live),
            1 => Ok(Status::Superseded),
            2 => Ok(Status::Erased),
            _ => Err(Error::Format("unknown status code")),
        }
    }
}

/// One sealed envelope in the census.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CensusEntry {
    /// The envelope identifier (the record id in its header).
    pub id: [u8; 16],
    /// Digest of the current encoding; changes at every re-wrap.
    pub digest: [u8; 64],
    /// Seal time in seconds.
    pub sealed_at: u64,
    /// Profile at seal time.
    pub profile: Profile,
    /// Seconds the data must stay secret, counted from `sealed_at`.
    pub secrecy_lifetime: u64,
    /// Algorithms in the current wraps, without duplicates.
    pub algs: Vec<AlgId>,
    /// Recipients that can still open the envelope.
    pub recipients: Vec<Vec<u8>>,
    /// Recipients whose keys were ever destroyed, kept across re-wraps. This is history, not
    /// the current access list: an id may also appear in `recipients` if a later re-wrap
    /// granted it again.
    pub erased: Vec<Vec<u8>>,
    /// Number of re-wraps applied since sealing.
    pub generation: u32,
    /// Life-cycle status.
    pub status: Status,
    /// The envelope that replaced this one, when superseded.
    pub successor: Option<[u8; 16]>,
}

impl CensusEntry {
    /// Returns the time until which the data must stay secret (saturating).
    pub fn secret_until(&self) -> u64 {
        self.sealed_at.saturating_add(self.secrecy_lifetime)
    }
}

/// The census ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ledger {
    entries: BTreeMap<[u8; 16], CensusEntry>,
}

/// Identifier, seal time, algorithms and recipients of an envelope.
type Summary = ([u8; 16], u64, Vec<AlgId>, Vec<Vec<u8>>);

fn summarize(record: &[u8]) -> Result<Summary> {
    let info = abri_envelope::inspect(record)?;
    let mut algs: Vec<AlgId> = Vec::new();
    for w in &info.wraps {
        for a in &w.algs {
            if !algs.contains(a) {
                algs.push(*a);
            }
        }
    }
    let recipients = info.wraps.iter().map(|w| w.recipient_id.clone()).collect();
    Ok((info.record_id, info.sealed_at, algs, recipients))
}

impl Ledger {
    /// Creates an empty ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when the ledger is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the entry of envelope `id`.
    pub fn get(&self, id: &[u8; 16]) -> Option<&CensusEntry> {
        self.entries.get(id)
    }

    /// Iterates over every entry in identifier order.
    pub fn iter(&self) -> impl Iterator<Item = &CensusEntry> {
        self.entries.values()
    }

    /// Iterates over the live entries.
    pub fn live(&self) -> impl Iterator<Item = &CensusEntry> {
        self.entries.values().filter(|e| e.status == Status::Live)
    }

    /// Registers a sealed envelope with its seal-time profile and secrecy lifetime in seconds.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed envelope or one that is already registered.
    pub fn register(
        &mut self,
        record: &[u8],
        profile: Profile,
        secrecy_lifetime: u64,
    ) -> Result<[u8; 16]> {
        let (id, sealed_at, algs, recipients) = summarize(record)?;
        if self.entries.contains_key(&id) {
            return Err(Error::DuplicateEnvelope);
        }
        self.entries.insert(
            id,
            CensusEntry {
                id,
                digest: envelope_digest(record),
                sealed_at,
                profile,
                secrecy_lifetime,
                algs,
                recipients,
                erased: Vec::new(),
                generation: 0,
                status: Status::Live,
                successor: None,
            },
        );
        Ok(id)
    }

    /// Records a re-wrap: the envelope keeps its identifier and data, and gets new wraps.
    ///
    /// # Errors
    ///
    /// Returns an error when the envelope is unknown, not live, or `new_record` has another
    /// identifier.
    pub fn record_rewrap(&mut self, new_record: &[u8]) -> Result<()> {
        let (id, _, algs, recipients) = summarize(new_record)?;
        let e = self.entries.get_mut(&id).ok_or(Error::UnknownEnvelope)?;
        if e.status != Status::Live {
            return Err(Error::InvalidArgument("envelope is not live"));
        }
        e.digest = envelope_digest(new_record);
        e.algs = algs;
        e.recipients = recipients;
        // Keep `erased`: crypto-shred evidence survives re-wraps (L-12).
        e.generation = e.generation.saturating_add(1);
        Ok(())
    }

    /// Records a re-encryption: `old_id` becomes superseded and the new envelope is registered
    /// with the given profile and a secrecy lifetime that carries the old absolute deadline
    /// (`old.secret_until()`) forward unchanged. The ledger never records a shorter requirement
    /// than it held before.
    ///
    /// # Errors
    ///
    /// Returns an error when the old envelope is unknown or not live, or the new one is
    /// malformed or already registered. Returns [`Error::InvalidArgument`] when the new
    /// envelope is sealed at or after the old secrecy deadline: recording it would either
    /// shrink the requirement to zero or need a deadline the old record never had. Re-encrypting
    /// data whose obligation has already lapsed is therefore refused; register the new envelope
    /// with [`Ledger::register`] and an explicit lifetime instead.
    pub fn record_reencrypt(
        &mut self,
        old_id: &[u8; 16],
        new_record: &[u8],
        profile: Profile,
    ) -> Result<[u8; 16]> {
        let lifetime = {
            let old = self.entries.get(old_id).ok_or(Error::UnknownEnvelope)?;
            if old.status != Status::Live {
                return Err(Error::InvalidArgument("envelope is not live"));
            }
            // Keep the remaining requirement: the new envelope must outlast the old deadline.
            old.secret_until()
        };
        let (_, new_sealed_at, _, _) = summarize(new_record)?;
        if new_sealed_at >= lifetime {
            return Err(Error::InvalidArgument(
                "re-encryption after the secrecy deadline: the new record cannot outlast the \
                 old requirement, and rewriting it to 'now' would launder the obligation",
            ));
        }
        // Cannot underflow: new_sealed_at < lifetime is checked above.
        let new_id = self.register(new_record, profile, lifetime - new_sealed_at)?;
        let old = self.entries.get_mut(old_id).ok_or(Error::UnknownEnvelope)?;
        old.status = Status::Superseded;
        old.successor = Some(new_id);
        Ok(new_id)
    }

    /// Records that `recipient` lost its keys. Returns `(unrecoverable, still readable)`: the
    /// envelopes that no recipient can open any more, and the envelopes that other recipients
    /// still can.
    pub fn erase_recipient(&mut self, recipient: &[u8]) -> (Vec<[u8; 16]>, Vec<[u8; 16]>) {
        let mut gone = Vec::new();
        let mut readable = Vec::new();
        for e in self.entries.values_mut() {
            if e.status != Status::Live {
                continue;
            }
            if let Some(pos) = e.recipients.iter().position(|r| r == recipient) {
                let r = e.recipients.remove(pos);
                if !e.erased.contains(&r) {
                    e.erased.push(r);
                }
                if e.recipients.is_empty() {
                    e.status = Status::Erased;
                    gone.push(e.id);
                } else {
                    readable.push(e.id);
                }
            }
        }
        (gone, readable)
    }

    /// Returns the live envelopes that use an algorithm for which `broken` is true, most
    /// urgent first (longest remaining secrecy requirement first).
    pub fn exposed_to(&self, broken: &dyn Fn(AlgId) -> bool) -> Vec<&CensusEntry> {
        let mut v: Vec<&CensusEntry> = self
            .live()
            .filter(|e| e.algs.iter().any(|a| broken(*a)))
            .collect();
        v.sort_by(|a, b| {
            b.secret_until()
                .cmp(&a.secret_until())
                .then(a.id.cmp(&b.id))
        });
        v
    }

    /// Returns the live envelopes that must stay secret beyond `deadline`, for example the date
    /// at which a strand family is expected to fall.
    pub fn outliving(&self, deadline: u64) -> Vec<&CensusEntry> {
        let mut v: Vec<&CensusEntry> = self
            .live()
            .filter(|e| e.secret_until() > deadline)
            .collect();
        v.sort_by(|a, b| {
            b.secret_until()
                .cmp(&a.secret_until())
                .then(a.id.cmp(&b.id))
        });
        v
    }

    /// Returns the live envelopes that need migration: they use a broken algorithm and must
    /// stay secret beyond `deadline`.
    pub fn needing_migration(
        &self,
        broken: &dyn Fn(AlgId) -> bool,
        deadline: u64,
    ) -> Vec<&CensusEntry> {
        self.exposed_to(broken)
            .into_iter()
            .filter(|e| e.secret_until() > deadline)
            .collect()
    }

    /// Returns the canonical encoding of the ledger.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u8(LEDGER_VERSION).put_u32(self.entries.len() as u32);
        for c in self.entries.values() {
            e.put_bytes(&c.id)
                .put_bytes(&c.digest)
                .put_u64(c.sealed_at)
                .put_u8(c.profile as u8)
                .put_u64(c.secrecy_lifetime)
                .put_u16(c.algs.len() as u16);
            for a in &c.algs {
                e.put_u16(a.code());
            }
            e.put_u32(c.recipients.len() as u32);
            for r in &c.recipients {
                e.put_bytes(r);
            }
            e.put_u32(c.erased.len() as u32);
            for r in &c.erased {
                e.put_bytes(r);
            }
            e.put_u32(c.generation).put_u8(c.status.code());
            e.put_bytes(c.successor.as_ref().map_or(&[][..], |s| &s[..]));
        }
        e.finish()
    }

    /// Decodes a ledger.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed or non-canonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.get_u8()? != LEDGER_VERSION {
            return Err(Error::Format("unknown ledger version"));
        }
        let n = d.get_u32()? as usize;
        let mut entries = BTreeMap::new();
        for _ in 0..n {
            let id: [u8; 16] = d
                .get_bytes()?
                .try_into()
                .map_err(|_| Error::Format("envelope id length"))?;
            let digest: [u8; 64] = d
                .get_bytes()?
                .try_into()
                .map_err(|_| Error::Format("digest length"))?;
            let sealed_at = d.get_u64()?;
            let profile = Profile::from_code(d.get_u8()?)?;
            let secrecy_lifetime = d.get_u64()?;
            let na = usize::from(d.get_u16()?);
            let mut algs = Vec::new();
            for _ in 0..na {
                let code = d.get_u16()?;
                algs.push(AlgId::from_code(code).ok_or(abri_core::Error::UnknownAlgorithm(code))?);
            }
            let nr = d.get_u32()? as usize;
            let mut recipients = Vec::new();
            for _ in 0..nr {
                recipients.push(d.get_bytes()?.to_vec());
            }
            let ne = d.get_u32()? as usize;
            let mut erased = Vec::new();
            for _ in 0..ne {
                erased.push(d.get_bytes()?.to_vec());
            }
            let generation = d.get_u32()?;
            let status = Status::from_code(d.get_u8()?)?;
            let succ = d.get_bytes()?;
            let successor = match succ.len() {
                0 => None,
                16 => Some(
                    <[u8; 16]>::try_from(succ).map_err(|_| Error::Format("successor length"))?,
                ),
                _ => return Err(Error::Format("successor length")),
            };
            let entry = CensusEntry {
                id,
                digest,
                sealed_at,
                profile,
                secrecy_lifetime,
                algs,
                recipients,
                erased,
                generation,
                status,
                successor,
            };
            if entries.insert(id, entry).is_some() {
                return Err(Error::Format("duplicate census entry"));
            }
        }
        d.end()?;
        Ok(Self { entries })
    }

    /// Returns a dual-hash digest of the whole ledger, for anchoring in an evidence tree.
    pub fn digest(&self) -> [u8; 64] {
        digest2(labels::OPS_CENSUS, &[&self.encode()])
    }
}
