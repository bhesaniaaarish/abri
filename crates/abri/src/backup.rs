// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Backups and long-term evidence: the census ledger helpers and the archive authority.
//!
//! A backup is an ordinary envelope sealed under the `backup-archive` intent (Maximum profile).
//! The evidence record proves that the exact ciphertext existed at a given time: it is made over
//! the sealed envelope, so no plaintext is read. When the signing algorithms age, the
//! authority renews the timestamp (a new tree and a new key over the hash of the old stamp), and
//! when the hash functions age, it renews the hash tree (the data hashed under a new scheme).
//!
//! The engine methods [`Engine::archive`], [`Engine::renew_timestamp`] and
//! [`Engine::renew_hash_tree`] stamp at the current time, or, with a trust anchor, at the
//! certified time of the anchor's newest checkpoint, under a key that must be an active
//! delegation of scope `ABRI-SCOPE-ARCHIVE-v1`; the anchor must be fresh and its newest
//! checkpoint at most the stamp lag old. [`Engine::verify_evidence`] verifies at
//! the current time and, with a trust anchor (which must be fresh), rejects any stamp
//! whose time is not the certified time of a checkpoint in the anchor's history or whose key
//! was not delegated at that checkpoint. [`Engine::accept_evidence`] is the check of the party
//! that receives a record as it is issued or renewed: it also rejects a newest stamp whose time
//! is older than the anchor's newest checkpoint by more than the stamp lag.
//!
//! What an anchored stamp time proves: that the stamp was made by a key delegated at the
//! checkpoint it names, no earlier than that checkpoint's certified time. Nothing binds the
//! stamped root to the log, so a holder of a delegated archive key can sign later with the
//! time of any earlier checkpoint of its delegation; only the at-issue check bounds that, to
//! the stamp lag, and only for the party that runs it when the record is issued.
//!
//! Migration and erasure records are verified with [`Engine::verify_migration`],
//! [`Engine::verify_migration_chain`] and [`Engine::verify_erasure`], which also require a fresh
//! anchor and their signing keys to be active delegations of the matching scope when an anchor
//! is configured.

use abri_ops::{
    Archiver, ErasureRecord, EvidenceRecord, HashScheme, KeyRing, Ledger, MigrationRecord, Signer,
    VerifyKey,
};
use abri_policy::Profile;
use abri_sig::{AuthorityComposite, SignatureScheme};

use crate::anchor::DelegateScope;
use crate::authority::{AuthorityKey, AuthorityPublic};
use crate::engine::{unpack, Engine};
use crate::error::{Error, Result};

/// A signing authority for evidence records: the three-way authority composite (ML-DSA,
/// ECDSA P-384 and SLH-DSA).
pub struct ArchiveAuthority {
    key_id: Vec<u8>,
    scheme: AuthorityComposite,
    key: AuthorityKey,
}

impl core::fmt::Debug for ArchiveAuthority {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ArchiveAuthority")
            .field("key_id", &String::from_utf8_lossy(&self.key_id))
            .field("scheme", &self.scheme.name())
            .finish_non_exhaustive()
    }
}

impl ArchiveAuthority {
    /// Generates an authority key: the Maximum suite (ML-DSA-87, P-384, SLH-DSA-SHA2-256s) for
    /// `Profile::Maximum`, and the ML-DSA-65 suite otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error when key generation fails.
    pub fn generate(key_id: impl AsRef<[u8]>, profile: Profile) -> Result<Self> {
        Ok(Self::from_key(key_id, AuthorityKey::generate_for(profile)?))
    }

    /// Creates an authority from an existing authority-composite key.
    pub fn from_key(key_id: impl AsRef<[u8]>, key: AuthorityKey) -> Self {
        Self {
            key_id: key_id.as_ref().to_vec(),
            scheme: AuthorityComposite::new(key.suite()),
            key,
        }
    }

    /// Returns the verifying key, which a key event log delegates with the scope
    /// `ABRI-SCOPE-ARCHIVE-v1`.
    pub fn verifying_key(&self) -> &[u8] {
        self.key.verifying_key()
    }

    /// Returns the public half of the authority key.
    pub fn public(&self) -> AuthorityPublic {
        self.key.public()
    }

    /// Returns the key identifier recorded in every evidence stamp.
    pub fn key_id(&self) -> &[u8] {
        &self.key_id
    }

    /// Returns the signer for `Archiver::new`.
    pub fn signer(&self) -> Signer<'_> {
        Signer {
            key_id: &self.key_id,
            scheme: &self.scheme,
            sk: self.key.secret_key(),
        }
    }

    /// Returns the verifying key for a `KeyRing`, trusted until `valid_until` (Unix seconds).
    pub fn verify_key(&self, valid_until: u64) -> VerifyKey<'_> {
        VerifyKey {
            key_id: &self.key_id,
            scheme: &self.scheme,
            vk: self.key.verifying_key(),
            valid_until,
        }
    }

    /// Returns an archiver that signs with this authority on the twin ML-DSA engine (no
    /// policy; [`Engine::archive`] signs on the engine its policy selects).
    pub fn archiver(&self) -> Archiver<'_> {
        Archiver::new(self.signer())
    }
}

impl Engine {
    /// Signs with `authority` on the ML-DSA engine that the policy selects.
    fn with_archiver<T>(
        &self,
        authority: &ArchiveAuthority,
        f: impl FnOnce(Archiver<'_>) -> Result<T>,
    ) -> Result<T> {
        let public = authority.key.public();
        let engine = self.authority_engine_for(&public.algs(), abri_policy::EngineUse::Seal)?;
        let scheme = AuthorityComposite::with_engine(public.suite(), engine);
        f(Archiver::new(Signer {
            key_id: &authority.key_id,
            scheme: &scheme,
            sk: authority.key.secret_key(),
        }))
    }
}

fn ops_profile(p: Profile) -> abri_ops::Profile {
    match p {
        Profile::Compact => abri_ops::Profile::Compact,
        Profile::Default => abri_ops::Profile::Default,
        Profile::Maximum => abri_ops::Profile::Maximum,
    }
}

impl Engine {
    /// Registers a sealed envelope in the census ledger with the profile and secrecy lifetime of
    /// its intent. Returns the record identifier.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed or already registered envelope.
    pub fn census_register(&self, ledger: &mut Ledger, envelope: &[u8]) -> Result<[u8; 16]> {
        let record = unpack(envelope)?.record;
        let intent = abri_envelope::parse(record)?.intent();
        let it = self
            .intent(intent)
            .ok_or_else(|| abri_policy::PolicyError::UnknownIntent(intent.to_string()))?;
        Ok(ledger.register(record, ops_profile(it.profile), it.secrecy_secs)?)
    }

    /// Records a re-wrap of an envelope in the census ledger (same record identifier, new wraps).
    ///
    /// # Errors
    ///
    /// Returns an error when the envelope is unknown to the ledger or malformed.
    pub fn census_rewrap(&self, ledger: &mut Ledger, new_envelope: &[u8]) -> Result<()> {
        let record = unpack(new_envelope)?.record;
        Ok(ledger.record_rewrap(record)?)
    }
}

impl Engine {
    /// Returns the issue time of a stamp by `authority`: the certified time of the anchor's
    /// newest checkpoint when a trust anchor is configured (the anchor must be fresh, its newest
    /// checkpoint at most the stamp lag old, and the key an active archive delegation), the
    /// current time otherwise.
    fn stamp_time(&self, authority: &ArchiveAuthority) -> Result<u64> {
        let now = self.now()?;
        match self.trust_anchor() {
            Some(a) => {
                let t = a.stamp_time(now)?;
                a.require_delegate(authority.verifying_key(), DelegateScope::Archive)?;
                Ok(t)
            }
            None => Ok(now),
        }
    }

    /// Archives data objects under `authority` (one tree, one signature, one record each), at
    /// the time chosen as described in the module documentation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] when an anchor is configured and is stale or does not delegate
    /// the key, and the archiver's errors.
    pub fn archive(
        &self,
        authority: &ArchiveAuthority,
        scheme: HashScheme,
        objects: &[&[u8]],
    ) -> Result<Vec<EvidenceRecord>> {
        let t = self.stamp_time(authority)?;
        self.with_archiver(authority, |a| Ok(a.archive(scheme, objects, t)?))
    }

    /// Timestamp renewal of `records` under `authority`, at the time chosen as for
    /// [`Engine::archive`].
    ///
    /// # Errors
    ///
    /// See [`Engine::archive`].
    pub fn renew_timestamp(
        &self,
        authority: &ArchiveAuthority,
        records: &[EvidenceRecord],
    ) -> Result<Vec<EvidenceRecord>> {
        let t = self.stamp_time(authority)?;
        self.with_archiver(authority, |a| Ok(a.renew_timestamp(records, t)?))
    }

    /// Hash-tree renewal of `records` (with their data objects) under `authority` and
    /// `new_scheme`, at the time chosen as for [`Engine::archive`].
    ///
    /// # Errors
    ///
    /// See [`Engine::archive`].
    pub fn renew_hash_tree(
        &self,
        authority: &ArchiveAuthority,
        records: &[EvidenceRecord],
        objects: &[&[u8]],
        new_scheme: HashScheme,
    ) -> Result<Vec<EvidenceRecord>> {
        let t = self.stamp_time(authority)?;
        self.with_archiver(authority, |a| {
            Ok(a.renew_hash_tree(records, objects, new_scheme, t)?)
        })
    }

    /// Verifies an evidence record at the current time (RFC 4998 rules of `abri_ops`). With a
    /// trust anchor, the anchor must be fresh, every stamp must carry the certified time of a
    /// checkpoint in the anchor's history under a key delegated for archive stamps at that
    /// checkpoint, and the newest stamp's key must still be an active archive delegation. A
    /// stamp time is thereby bounded below by its key's delegation, not by when it was made
    /// (see the module documentation and [`Engine::accept_evidence`]).
    ///
    /// # Errors
    ///
    /// Returns the verification error of `abri_ops`, or [`Error::Anchor`].
    pub fn verify_evidence(
        &self,
        record: &EvidenceRecord,
        data: Option<&[u8]>,
        ring: &KeyRing<'_>,
    ) -> Result<()> {
        let now = self.now()?;
        record.verify(data, ring, now)?;
        if let Some(a) = self.trust_anchor() {
            a.require_fresh(now)?;
            for s in &record.stamps {
                let cp = a.checkpoint_at(s.issued_at).ok_or(Error::Anchor(
                    "a stamp time is not covered by a certified checkpoint",
                ))?;
                let key = ring.get(&s.key_id).ok_or(abri_ops::Error::UnknownKey)?;
                if !cp.is_delegate(key.vk, DelegateScope::Archive) {
                    return Err(Error::Anchor(
                        "a stamp key was not delegated at the checkpoint of its time",
                    ));
                }
            }
            let last = record
                .latest()
                .ok_or(Error::Format("empty evidence record"))?;
            let key = ring.get(&last.key_id).ok_or(abri_ops::Error::UnknownKey)?;
            a.require_delegate(key.vk, DelegateScope::Archive)?;
        }
        Ok(())
    }

    /// Verifies an evidence record as it is issued or renewed: as
    /// [`Engine::verify_evidence`], and, with a trust anchor, the newest stamp's time must not
    /// be older than the anchor's newest certified checkpoint by more than the stamp lag
    /// ([`crate::AnchorPin::with_stamp_lag`]). A stamp backdated to an earlier checkpoint of its
    /// key's delegation is refused here, by the party that receives it at issue; a later
    /// verifier can no longer tell, which is why archives hand records over at issue.
    ///
    /// # Errors
    ///
    /// As for [`Engine::verify_evidence`], and [`Error::Anchor`] for a stamp older than the lag.
    pub fn accept_evidence(
        &self,
        record: &EvidenceRecord,
        data: Option<&[u8]>,
        ring: &KeyRing<'_>,
    ) -> Result<()> {
        self.verify_evidence(record, data, ring)?;
        if let Some(a) = self.trust_anchor() {
            let last = record
                .latest()
                .ok_or(Error::Format("empty evidence record"))?;
            if last.issued_at.saturating_add(a.stamp_lag_secs()) < a.checkpoint().time {
                return Err(Error::Anchor(
                    "the newest stamp is older than the anchor's checkpoint by more than the lag",
                ));
            }
        }
        Ok(())
    }

    fn require_record_key(
        &self,
        ring: &KeyRing<'_>,
        key_id: &[u8],
        scope: DelegateScope,
    ) -> Result<()> {
        if let Some(a) = self.trust_anchor() {
            a.require_fresh(self.now()?)?;
            let key = ring.get(key_id).ok_or(abri_ops::Error::UnknownKey)?;
            a.require_delegate(key.vk, scope)?;
        }
        Ok(())
    }

    /// Verifies a migration record at the current time; with a trust anchor the anchor must be
    /// fresh and the key an active delegation of scope [`DelegateScope::Migration`].
    ///
    /// # Errors
    ///
    /// Returns the verification error of `abri_ops`, or [`Error::Anchor`].
    pub fn verify_migration(&self, record: &MigrationRecord, ring: &KeyRing<'_>) -> Result<()> {
        self.require_record_key(ring, &record.key_id, DelegateScope::Migration)?;
        Ok(record.verify(ring, self.now()?)?)
    }

    /// Verifies a chain of migration records at the current time, as
    /// [`Engine::verify_migration`] does for each.
    ///
    /// # Errors
    ///
    /// See [`Engine::verify_migration`].
    pub fn verify_migration_chain(
        &self,
        chain: &[MigrationRecord],
        ring: &KeyRing<'_>,
    ) -> Result<()> {
        for r in chain {
            self.require_record_key(ring, &r.key_id, DelegateScope::Migration)?;
        }
        Ok(abri_ops::verify_chain(chain, ring, self.now()?)?)
    }

    /// Verifies an erasure record at the current time; with a trust anchor the anchor must be
    /// fresh and the key an active delegation of scope [`DelegateScope::Erasure`].
    ///
    /// # Errors
    ///
    /// Returns the verification error of `abri_ops`, or [`Error::Anchor`].
    pub fn verify_erasure(&self, record: &ErasureRecord, ring: &KeyRing<'_>) -> Result<()> {
        self.require_record_key(ring, &record.key_id, DelegateScope::Erasure)?;
        Ok(record.verify(ring, self.now()?)?)
    }
}

/// Returns the digest that identifies one exact envelope, the data object of an evidence record.
pub fn envelope_digest(envelope: &[u8]) -> [u8; 64] {
    abri_ops::envelope_digest(envelope)
}

/// Returns the record envelope inside a facade envelope, for use with `abri_ops` directly.
///
/// # Errors
///
/// Returns an error for a malformed envelope.
pub fn record_of(envelope: &[u8]) -> Result<&[u8]> {
    let u = unpack(envelope).map_err(|_| Error::Format("envelope"))?;
    Ok(u.record)
}
