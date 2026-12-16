// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The state machine of a key event log.
//!
//! [`KelState`] holds everything the rules need and changes only through the `apply_*`
//! methods, each of which validates first and mutates only on success. The methods perform
//! no signature checks (the [`crate::Kel`] does those before it calls them), which makes the
//! rules checkable exhaustively by the model check in this crate.
//!
//! Rules:
//!
//! * positions are allocated deterministically ([`crate::types::escape_positions`]); an escape
//!   must publish exactly the allocated positions, and every counter, the generation and every
//!   time sum use checked arithmetic;
//! * an escape names the current position of its chain and reveals an encoding `X` that
//!   matches both halves of the commitment there, so a replayed or already used escape names a
//!   stale position; the successor key named in `X` becomes the authority key;
//! * a primary escape takes effect at once: it replaces the authority key and both chains,
//!   cancels a pending reserve escape and a pending witness rotation, and revokes every earlier
//!   delegation and bundle;
//! * a reserve escape becomes pending; the first certified checkpoint `c` that covers it sets
//!   `due = c + D`, and it takes effect at checkpoint `due`, when the authority key, the fresh
//!   primary commitment and the next reserve commitment replace the old ones and every earlier
//!   delegation and bundle is revoked;
//! * a witness rotation follows the same delay: the outgoing set certifies the `D` checkpoints
//!   after the one that first covers it, including the checkpoint at which it takes effect.
//!   It is refused while a reserve escape is pending, and any escape appended before it takes
//!   effect (primary or reserve, certified or not) cancels it, so the set in force stays the
//!   previous one; a thief of the authority key therefore cannot replace the witnesses before
//!   a reserve escape submitted within the delay matures;
//! * advisory-issuer delegations take effect with the same delay: an issuer is in force from
//!   checkpoint `c + D`, where `c` is the first certified checkpoint that covers it; a reserve
//!   escape cancels every issuer not yet in force, new issuers are refused while a reserve
//!   escape is pending, and a key is never delegated twice for one kind (and scope), so a thief
//!   of the authority key cannot add issuers that an escape within the delay does not cancel;
//! * advisory heads: one live head per advisory sequence number, each the successor of the last
//!   live head (the first live head of a generation takes any number), so the issuers' log
//!   commits to one advisory per number within a generation; the last live head
//!   may be revoked while no certified checkpoint covers it, and every escape that takes effect
//!   voids every head of earlier generations, as it voids delegations, so a head written with a
//!   stolen authority key never outlives the escape;
//! * a revocation of an advisory issuer that would leave fewer issuers in force than the floor
//!   (default 3) does not take effect at once: it waits `D` certified checkpoints after the first
//!   one that covers it, any escape cancels it, and the advisory threshold is computed over the
//!   issuer set at the start of the delay and never over fewer than the issuer floor, including
//!   after an escape, so a thief of the authority key can neither empty the set nor shrink the
//!   quorum to a single forged signature, and a single issuer is never the whole quorum;
//! * a pending reserve escape freezes revocations, witness rotations and new issuers, and a
//!   second reserve escape is refused; only a primary escape overrides it;
//! * after an escape has taken effect the new authority may log an erratum that withdraws a
//!   specific advisory head of an earlier generation;
//! * checkpoints carry exactly the validity `V` fixed at inception and certified times at
//!   least one witness period `P` apart.

use crate::error::{KelError, Result};
use crate::event::{EscapeBody, Inception, RevocationTarget};
use crate::lifeboat::check_slot;
use crate::types::{
    check_families, escape_positions, BundleKind, Cadence, Chain, ControllerId, DelegationKind,
    LifeboatCommit, WitnessConfig, DEFAULT_ISSUER_FLOOR, DIGEST_LEN, INCEPTION_POSITIONS,
    MIN_RESERVE_DELAY,
};

/// A delegation or advisory-issuer key recorded in the log.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Delegation {
    /// Sequence number of the delegating event.
    pub seq: u64,
    /// Kind.
    pub kind: DelegationKind,
    /// Verifying key.
    pub key: Vec<u8>,
    /// Scope bytes.
    pub scope: Vec<u8>,
    /// False once an escape or a revocation has revoked it.
    pub active: bool,
    /// Advisory issuers only: number of the certified checkpoint from which the issuer is in
    /// force, `c + D` for the first certified checkpoint `c` that covers the delegation; `None`
    /// until then. Other delegations take effect once certified and keep `None`.
    pub due: Option<u64>,
}

/// A bundle certification recorded in the log.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BundleRecord {
    /// Sequence number of the certifying event.
    pub seq: u64,
    /// The bundle fingerprint.
    pub fingerprint: [u8; DIGEST_LEN],
    /// What the bundle contains.
    pub kind: BundleKind,
    /// Last second at which the bundle may be used.
    pub valid_until: u64,
    /// False once revoked, superseded by a later certification, or voided by an escape.
    pub active: bool,
}

/// A reserve escape waiting out its delay.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PendingReserve {
    /// Sequence number of the reserve escape event.
    pub seq: u64,
    /// Number of the certified checkpoint at which it takes effect: `c + D` for the first
    /// certified checkpoint `c` that covers the escape, `None` until then.
    pub due: Option<u64>,
    /// Authority key installed on taking effect (the committed successor).
    pub new_authority: Vec<u8>,
    /// Fresh primary commitment installed on taking effect.
    pub fresh_primary: LifeboatCommit,
    /// Next reserve commitment installed on taking effect.
    pub next_reserve: LifeboatCommit,
}

/// A witness-set rotation waiting out its delay.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PendingRotation {
    /// Sequence number of the rotation event.
    pub seq: u64,
    /// Number of the certified checkpoint at which the new set takes over (`c + D` as for a
    /// reserve escape), `None` until a certified checkpoint covers the rotation.
    pub due: Option<u64>,
    /// The incoming witness set.
    pub witnesses: WitnessConfig,
}

/// An issuer revocation waiting out its delay: the revocation would take the advisory issuers
/// in force below the floor, so it takes effect `D` certified checkpoints after the first one
/// that covers it, and any escape cancels it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PendingRevocation {
    /// Sequence number of the revocation event.
    pub seq: u64,
    /// Number of the certified checkpoint at which it takes effect, `None` until covered.
    pub due: Option<u64>,
    /// Sequence number of the delegation that it revokes.
    pub target: u64,
}

/// An erratum recorded in the log: the advisory head `seq` with hash `digest` is withdrawn.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ErratumRecord {
    /// Sequence number of the erratum event.
    pub event_seq: u64,
    /// Advisory sequence number of the withdrawn head.
    pub advisory_seq: u64,
    /// Advisory hash of the withdrawn head.
    pub digest: [u8; DIGEST_LEN],
}

/// The head of an advisory chain recorded in the log: advisory `seq` has the advisory
/// hash `digest`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AdvisoryHead {
    /// Sequence number of the recording event.
    pub event_seq: u64,
    /// Sequence number of the advisory.
    pub seq: u64,
    /// Advisory hash (`abri_policy::Advisory::hash`).
    pub digest: [u8; DIGEST_LEN],
    /// False once revoked before certification, or voided by an escape.
    pub active: bool,
}

/// What a certified checkpoint changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckpointEffects {
    /// A pending reserve escape took effect.
    pub reserve_matured: bool,
    /// A pending witness rotation took effect; later checkpoints need the new set.
    pub witnesses_rotated: bool,
    /// A pending issuer revocation took effect.
    pub revocations_matured: bool,
}

/// State derived from a key event log.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KelState {
    /// The controller.
    pub controller: ControllerId,
    /// Digest of the inception event.
    pub inception: [u8; DIGEST_LEN],
    /// Current authority verifying key.
    pub authority: Vec<u8>,
    /// Generation id: number of escapes that have taken effect.
    pub generation: u32,
    /// Current primary lifeboat commitment.
    pub primary: LifeboatCommit,
    /// Current reserve lifeboat commitment.
    pub reserve: LifeboatCommit,
    /// Reserve escape waiting out its delay, if any.
    pub pending: Option<PendingReserve>,
    /// Every delegation ever made, with its revocation flag.
    pub delegations: Vec<Delegation>,
    /// Every bundle certification ever made, with its flag.
    pub bundles: Vec<BundleRecord>,
    /// Every advisory head recorded, in log order, with its flag; the live ones have
    /// consecutive advisory sequence numbers.
    pub advisory_heads: Vec<AdvisoryHead>,
    /// Reserve delay `D` in certified checkpoints.
    pub reserve_delay: u32,
    /// Witness period and checkpoint validity.
    pub cadence: Cadence,
    /// Witness set in force.
    pub witnesses: WitnessConfig,
    /// Witness rotation waiting out its delay, if any.
    pub pending_rotation: Option<PendingRotation>,
    /// Number of certified checkpoints so far.
    pub checkpoints: u64,
    /// Certified time of the last checkpoint.
    pub last_time: Option<u64>,
    /// Number of events covered by the last certified checkpoint.
    pub covered: u64,
    /// Number of events so far.
    pub event_count: u64,
    /// Digest of the last event.
    pub head: [u8; DIGEST_LEN],
    /// Delegations and bundles with a smaller sequence number than this are void.
    pub last_effect: u64,
    /// Issuer revocations waiting out their delay.
    pub pending_revocations: Vec<PendingRevocation>,
    /// Floor of the advisory issuers in force (see [`crate::types::DEFAULT_ISSUER_FLOOR`]).
    pub issuer_floor: usize,
    /// Largest number of advisory issuers in force before any revocation of an in-force
    /// issuer since the last escape (zero in a new log; the issuer floor after an escape). The advisory
    /// threshold is computed over at least this many issuers, so removing issuers never
    /// lowers the quorum; only an escape resets it.
    pub quorum_basis: usize,
    /// Errata logged, in log order.
    pub errata: Vec<ErratumRecord>,
}

fn commit_slot(controller: ControllerId, chain: Chain, c: &LifeboatCommit) -> Result<()> {
    check_slot(controller, chain, c.position)?;
    check_families(&c.families)
}

impl KelState {
    /// Starts a state from a verified inception event.
    ///
    /// # Errors
    ///
    /// Fails when the positions are not `(0, 0)` and `(0, 1)`, a family list fails the
    /// diversity rule, the delay is below two, the cadence is not `0 < P < V`, the authority
    /// key is empty or the witness set is malformed.
    pub fn incept(
        controller: ControllerId,
        digest: [u8; DIGEST_LEN],
        inc: &Inception,
    ) -> Result<Self> {
        if inc.authority.is_empty() {
            return Err(KelError::InvalidInception("empty authority key"));
        }
        if inc.reserve_delay < MIN_RESERVE_DELAY {
            return Err(KelError::InvalidInception(
                "reserve delay must be at least two checkpoints",
            ));
        }
        if inc.primary.position != INCEPTION_POSITIONS.0
            || inc.reserve.position != INCEPTION_POSITIONS.1
        {
            return Err(KelError::InvalidInception(
                "inception lifeboats sit at (0, 0) and (0, 1)",
            ));
        }
        commit_slot(ControllerId::ZERO, Chain::Primary, &inc.primary)?;
        commit_slot(ControllerId::ZERO, Chain::Reserve, &inc.reserve)?;
        inc.cadence.validate()?;
        inc.witnesses.validate()?;
        Ok(Self {
            controller,
            inception: digest,
            authority: inc.authority.clone(),
            generation: 0,
            primary: inc.primary.clone(),
            reserve: inc.reserve.clone(),
            pending: None,
            delegations: Vec::new(),
            bundles: Vec::new(),
            advisory_heads: Vec::new(),
            reserve_delay: inc.reserve_delay,
            cadence: inc.cadence,
            witnesses: inc.witnesses.clone(),
            pending_rotation: None,
            checkpoints: 0,
            last_time: None,
            covered: 0,
            event_count: 1,
            head: digest,
            last_effect: 0,
            pending_revocations: Vec::new(),
            issuer_floor: DEFAULT_ISSUER_FLOOR,
            quorum_basis: 0,
            errata: Vec::new(),
        })
    }

    /// Number of advisory issuers in force at the last certified checkpoint.
    pub fn issuers_in_force(&self) -> usize {
        self.delegations
            .iter()
            .filter(|d| self.issuer_in_force(d))
            .count()
    }

    /// The advisory threshold: a strict majority of the issuers in force, computed over at
    /// least [`KelState::quorum_basis`] issuers and never over fewer than
    /// [`KelState::issuer_floor`]. It never falls when an issuer is revoked; a revocation that
    /// would leave fewer issuers in force than this threshold waits out the delay, so the
    /// advisory channel is never halted before an escape can cancel it. With the default floor
    /// 3 the threshold is at least 2, so a single issuer is never the whole quorum, including
    /// right after an escape. Below the floor the threshold is `issuer_floor / 2 + 1`; it is not
    /// unsatisfiable (two issuers meet threshold 2 under floor 3).
    pub fn advisory_threshold(&self) -> usize {
        self.issuers_in_force()
            .max(self.quorum_basis)
            .max(self.issuer_floor)
            / 2
            + 1
    }

    /// Positions that an escape through `chain` must publish now.
    ///
    /// # Errors
    ///
    /// [`KelError::Exhausted`] when the generation is `u32::MAX`.
    pub fn next_positions(
        &self,
        chain: Chain,
    ) -> Result<(crate::types::Position, crate::types::Position)> {
        escape_positions(chain, self.generation)
    }

    fn next_count(&self) -> Result<u64> {
        self.event_count
            .checked_add(1)
            .ok_or(KelError::Exhausted("event count"))
    }

    /// Records a delegation or advisory issuer.
    ///
    /// A key with an active delegation of the same kind is refused (for a delegate key, of the
    /// same kind and scope), so one key never counts twice in a quorum. An
    /// advisory issuer is in force only from checkpoint `c + D` ([`Delegation::due`]) and is
    /// refused while a reserve escape is pending.
    ///
    /// # Errors
    ///
    /// Fails for an empty key, a duplicate, an advisory issuer while a reserve escape is
    /// pending, or an exhausted event counter.
    pub fn apply_delegation(
        &mut self,
        digest: [u8; DIGEST_LEN],
        kind: DelegationKind,
        key: &[u8],
        scope: &[u8],
    ) -> Result<()> {
        if key.is_empty() {
            return Err(KelError::InvalidEvent("empty delegate key"));
        }
        let duplicate = self.delegations.iter().any(|d| {
            d.active
                && d.kind == kind
                && d.key == key
                && (kind == DelegationKind::AdvisoryIssuer || d.scope == scope)
        });
        if duplicate {
            return Err(KelError::InvalidEvent(
                "the key already has an active delegation of this kind",
            ));
        }
        #[cfg(feature = "mutants")]
        let frozen = !abri_core::mutant::is(abri_core::mutant::Mutant::R28PendingEscape);
        #[cfg(not(feature = "mutants"))]
        let frozen = true;
        if frozen && kind == DelegationKind::AdvisoryIssuer && self.pending.is_some() {
            // The authority key may be a thief's: no issuer joins while the reserve escape
            // that would void it is under way.
            return Err(KelError::ReservePending);
        }
        let count = self.next_count()?;
        self.delegations.push(Delegation {
            seq: self.event_count,
            kind,
            key: key.to_vec(),
            scope: scope.to_vec(),
            active: true,
            due: None,
        });
        self.event_count = count;
        self.head = digest;
        Ok(())
    }

    /// True when `d` is an active advisory issuer whose delay has passed at the last certified
    /// checkpoint of this state.
    pub fn issuer_in_force(&self, d: &Delegation) -> bool {
        d.active
            && d.kind == DelegationKind::AdvisoryIssuer
            && d.due.is_some_and(|due| self.checkpoints >= due)
    }

    /// Records a bundle certification. A fingerprint with an active certification may only be
    /// certified again with the same kind and a later end of validity; the earlier record is
    /// then superseded.
    ///
    /// # Errors
    ///
    /// Fails for an all-zero fingerprint, a re-certification that changes the kind or does not
    /// extend the validity, or an exhausted event counter.
    pub fn apply_bundle_certification(
        &mut self,
        digest: [u8; DIGEST_LEN],
        fingerprint: &[u8; DIGEST_LEN],
        kind: BundleKind,
        valid_until: u64,
    ) -> Result<()> {
        if fingerprint == &[0u8; DIGEST_LEN] {
            return Err(KelError::InvalidEvent("empty bundle fingerprint"));
        }
        let existing = self
            .bundles
            .iter()
            .position(|b| b.active && &b.fingerprint == fingerprint);
        if let Some(i) = existing {
            let b = &self.bundles[i];
            if b.kind != kind || valid_until <= b.valid_until {
                return Err(KelError::InvalidEvent(
                    "re-certification must keep the kind and extend the validity",
                ));
            }
        }
        let count = self.next_count()?;
        if let Some(i) = existing {
            self.bundles[i].active = false;
        }
        self.bundles.push(BundleRecord {
            seq: self.event_count,
            fingerprint: *fingerprint,
            kind,
            valid_until,
            active: true,
        });
        self.event_count = count;
        self.head = digest;
        Ok(())
    }

    /// Records a revocation of an active bundle certification, an active delegation, or the last
    /// live advisory head while no certified checkpoint covers it (an operator's correction of
    /// a head written in error; a certified head is cleared only by an escape).
    ///
    /// # Errors
    ///
    /// Fails when no active target matches, the head is not the last live one or is certified,
    /// or for an exhausted event counter.
    pub fn apply_revocation(
        &mut self,
        digest: [u8; DIGEST_LEN],
        target: &RevocationTarget,
    ) -> Result<()> {
        #[cfg(feature = "mutants")]
        let frozen = !abri_core::mutant::is(abri_core::mutant::Mutant::R28PendingEscape);
        #[cfg(not(feature = "mutants"))]
        let frozen = true;
        if frozen && self.pending.is_some() {
            // A reserve escape is under way: the authority key may be a thief's, so nothing is
            // revoked until the escape matures or a primary escape overrides it.
            return Err(KelError::ReservePending);
        }
        let count = self.next_count()?;
        match target {
            RevocationTarget::Bundle(fp) => {
                let b = self
                    .bundles
                    .iter_mut()
                    .find(|b| b.active && &b.fingerprint == fp)
                    .ok_or(KelError::InvalidEvent(
                        "no active bundle with this fingerprint",
                    ))?;
                b.active = false;
            }
            RevocationTarget::Delegation(seq) => {
                let idx = self
                    .delegations
                    .iter()
                    .position(|d| d.active && d.seq == *seq)
                    .ok_or(KelError::InvalidEvent(
                        "no active delegation at this sequence",
                    ))?;
                if self.pending_revocations.iter().any(|p| p.target == *seq) {
                    return Err(KelError::InvalidEvent("this revocation is already pending"));
                }
                let d = &self.delegations[idx];
                if self.issuer_in_force(d) {
                    let in_force = self.issuers_in_force();
                    let doomed = self
                        .pending_revocations
                        .iter()
                        .filter(|p| p.target != *seq)
                        .count();
                    let remaining = in_force.saturating_sub(doomed + 1);
                    // FIX-M2 (audit M-1): the advisory quorum is a property of the issuer set
                    // before the removal. Raise the basis to the pre-revocation count first, so
                    // the threshold can only hold or rise; only an escape resets it.
                    self.quorum_basis = self.quorum_basis.max(in_force);
                    let threshold = self.quorum_basis / 2 + 1;
                    // A revocation that would leave fewer issuers in force than the threshold
                    // would halt the advisory channel; like a below-floor revocation it waits
                    // out the delay, and any escape cancels it. A log that disabled the floor
                    // (`Kel::with_issuer_floor(0)`) keeps immediate revocations.
                    let halts = self.issuer_floor > 0 && remaining < threshold;
                    if remaining < self.issuer_floor || halts {
                        self.pending_revocations.push(PendingRevocation {
                            seq: self.event_count,
                            due: None,
                            target: *seq,
                        });
                        self.event_count = count;
                        self.head = digest;
                        return Ok(());
                    }
                }
                self.delegations[idx].active = false;
            }
            RevocationTarget::AdvisoryHead(seq) => {
                let covered = self.covered;
                let h = self
                    .advisory_heads
                    .iter_mut()
                    .rev()
                    .find(|h| h.active)
                    .filter(|h| h.seq == *seq)
                    .ok_or(KelError::InvalidEvent(
                        "only the last live advisory head may be revoked",
                    ))?;
                if h.event_seq < covered {
                    // A certified head may already have witnessed an advisory: revoking it
                    // would let the log record two advisories for one number.
                    return Err(KelError::InvalidEvent(
                        "a certified advisory head is revoked only by an escape",
                    ));
                }
                h.active = false;
            }
        }
        self.event_count = count;
        self.head = digest;
        Ok(())
    }

    /// Records an advisory head: advisory `seq` of the issuers' chain has hash `head`.
    ///
    /// The number must be the successor of the last live head, so no number is skipped or
    /// pre-empted; when no head is live (a new log, or after an escape voided the
    /// heads of earlier generations, or after the only live head was revoked) any number from
    /// one is accepted, so the controller resumes the chain where its relying parties stand.
    ///
    /// # Errors
    ///
    /// Fails for an all-zero hash, a number that is zero or not the successor of the last live
    /// head, or an exhausted event counter.
    pub fn apply_advisory_head(
        &mut self,
        digest: [u8; DIGEST_LEN],
        seq: u64,
        head: &[u8; DIGEST_LEN],
    ) -> Result<()> {
        if head == &[0u8; DIGEST_LEN] {
            return Err(KelError::InvalidEvent("empty advisory hash"));
        }
        let expected = match self.last_live_head() {
            Some(h) => h.seq.checked_add(1),
            None => Some(seq.max(1)),
        };
        if seq == 0 || expected != Some(seq) {
            return Err(KelError::InvalidEvent(
                "an advisory head must succeed the last live head",
            ));
        }
        let count = self.next_count()?;
        self.advisory_heads.push(AdvisoryHead {
            event_seq: self.event_count,
            seq,
            digest: *head,
            active: true,
        });
        self.event_count = count;
        self.head = digest;
        Ok(())
    }

    /// Records an erratum: the advisory head `seq` with hash `head`, recorded before the last
    /// escape took effect, is withdrawn. Relying parties roll back what only that advisory
    /// changed.
    ///
    /// # Errors
    ///
    /// Fails while a reserve escape is pending, when no escape has taken effect, when no head
    /// of an earlier generation has this number and hash, when the head is already withdrawn,
    /// or for an exhausted event counter.
    pub fn apply_erratum(
        &mut self,
        digest: [u8; DIGEST_LEN],
        seq: u64,
        head: &[u8; DIGEST_LEN],
    ) -> Result<()> {
        if self.pending.is_some() {
            return Err(KelError::ReservePending);
        }
        if self.generation == 0 {
            return Err(KelError::InvalidEvent(
                "an erratum follows an escape that has taken effect",
            ));
        }
        let last_effect = self.last_effect;
        if !self
            .advisory_heads
            .iter()
            .any(|h| h.seq == seq && &h.digest == head && !h.active && h.event_seq < last_effect)
        {
            return Err(KelError::InvalidEvent(
                "no head of an earlier generation has this number and hash",
            ));
        }
        if self
            .errata
            .iter()
            .any(|e| e.advisory_seq == seq && &e.digest == head)
        {
            return Err(KelError::InvalidEvent("the head is already withdrawn"));
        }
        let count = self.next_count()?;
        self.errata.push(ErratumRecord {
            event_seq: self.event_count,
            advisory_seq: seq,
            digest: *head,
        });
        self.event_count = count;
        self.head = digest;
        Ok(())
    }

    /// The live advisory head with the highest number, if any.
    pub fn last_live_head(&self) -> Option<&AdvisoryHead> {
        self.advisory_heads.iter().rev().find(|h| h.active)
    }

    /// The number the next advisory head must carry: the successor of the last live head, or
    /// `None` when any number from one is accepted (no head is live).
    pub fn next_advisory_seq(&self) -> Option<u64> {
        self.last_live_head().and_then(|h| h.seq.checked_add(1))
    }

    /// Records a witness-set rotation, pending until its delay has passed.
    ///
    /// # Errors
    ///
    /// Fails when a rotation or a reserve escape is pending, the set is malformed or
    /// unchanged, or the event counter is exhausted.
    pub fn apply_witness_rotation(
        &mut self,
        digest: [u8; DIGEST_LEN],
        witnesses: &WitnessConfig,
    ) -> Result<()> {
        if self.pending_rotation.is_some() {
            return Err(KelError::RotationPending);
        }
        if self.pending.is_some() {
            // A reserve escape is under way: the authority key may be in a thief's hands, and
            // the reserve escape must mature under the witnesses that saw it.
            return Err(KelError::ReservePending);
        }
        witnesses.validate()?;
        if witnesses == &self.witnesses {
            return Err(KelError::InvalidEvent(
                "rotation to the witness set in force",
            ));
        }
        let count = self.next_count()?;
        self.pending_rotation = Some(PendingRotation {
            seq: self.event_count,
            due: None,
            witnesses: witnesses.clone(),
        });
        self.event_count = count;
        self.head = digest;
        Ok(())
    }

    /// Checks an escape through `chain` against the current state without changing it.
    fn check_escape(&self, chain: Chain, esc: &EscapeBody) -> Result<()> {
        let slot = match chain {
            Chain::Primary => &self.primary,
            Chain::Reserve => &self.reserve,
        };
        let r = &esc.reveal;
        if r.chain != chain {
            return Err(KelError::InvalidEvent(
                "escape kind and lifeboat chain differ",
            ));
        }
        if r.position != slot.position {
            return Err(KelError::StalePosition);
        }
        let binding = if slot.position.generation == 0 {
            ControllerId::ZERO
        } else {
            self.controller
        };
        if r.controller != binding || r.families != slot.families {
            return Err(KelError::CommitmentMismatch);
        }
        if !slot.commitment.matches(&r.encode()) {
            return Err(KelError::CommitmentMismatch);
        }
        if r.successor.is_empty() {
            return Err(KelError::InvalidEvent("empty successor key"));
        }
        let (p, q) = escape_positions(chain, self.generation)?;
        if esc.next_primary.position != p || esc.next_reserve.position != q {
            return Err(KelError::UnexpectedPosition);
        }
        check_families(&esc.next_primary.families)?;
        check_families(&esc.next_reserve.families)?;
        Ok(())
    }

    fn revoke_all(&mut self) {
        for d in &mut self.delegations {
            d.active = false;
        }
        for b in &mut self.bundles {
            b.active = false;
        }
        for h in &mut self.advisory_heads {
            h.active = false;
        }
        self.pending_rotation = None;
        self.pending_revocations.clear();
        // An escape voids every delegation. The basis is re-armed from the floor, not zeroed,
        // so the first issuer re-delegated after the escape is not the entire quorum.
        self.quorum_basis = self.issuer_floor;
        self.last_effect = self.event_count;
    }

    /// Applies a primary escape: immediate effect, cancels a pending reserve escape and a
    /// pending witness rotation, revokes every delegation and bundle and voids every advisory
    /// head.
    ///
    /// # Errors
    ///
    /// Fails, changing nothing, when any escape rule is violated.
    pub fn apply_primary_escape(
        &mut self,
        digest: [u8; DIGEST_LEN],
        esc: &EscapeBody,
    ) -> Result<()> {
        self.check_escape(Chain::Primary, esc)?;
        let count = self.next_count()?;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(KelError::Exhausted("generation"))?;
        self.pending = None;
        self.revoke_all();
        self.generation = generation;
        self.authority = esc.reveal.successor.clone();
        self.primary = esc.next_primary.clone();
        self.reserve = esc.next_reserve.clone();
        self.event_count = count;
        self.head = digest;
        Ok(())
    }

    /// Applies a reserve escape: it becomes pending; its delay starts at the first certified
    /// checkpoint that covers it. A pending witness rotation is cancelled at once, so the
    /// witness set in force stays the one that certifies the escape, and so is every
    /// advisory issuer not yet in force. On taking effect it revokes every delegation
    /// and bundle and voids every advisory head, as a primary escape does.
    ///
    /// # Errors
    ///
    /// Fails, changing nothing, when a reserve escape is pending or any escape rule is
    /// violated.
    pub fn apply_reserve_escape(
        &mut self,
        digest: [u8; DIGEST_LEN],
        esc: &EscapeBody,
    ) -> Result<()> {
        if self.pending.is_some() {
            return Err(KelError::ReservePending);
        }
        self.check_escape(Chain::Reserve, esc)?;
        let count = self.next_count()?;
        self.pending_rotation = None;
        self.pending_revocations.clear();
        let checkpoints = self.checkpoints;
        for d in &mut self.delegations {
            if d.active
                && d.kind == DelegationKind::AdvisoryIssuer
                && !d.due.is_some_and(|due| checkpoints >= due)
            {
                d.active = false;
            }
        }
        self.pending = Some(PendingReserve {
            seq: self.event_count,
            due: None,
            new_authority: esc.reveal.successor.clone(),
            fresh_primary: esc.next_primary.clone(),
            next_reserve: esc.next_reserve.clone(),
        });
        self.event_count = count;
        self.head = digest;
        Ok(())
    }

    /// Records the next certified checkpoint, covering every event so far, with its certified
    /// (median) time and its validity.
    ///
    /// # Errors
    ///
    /// Fails, changing nothing, when the number is not the next, the checkpoint does not cover
    /// the head, the validity differs from `V`, the time is less than `P` after the previous
    /// certified time, or a counter would overflow.
    pub fn apply_checkpoint(
        &mut self,
        number: u64,
        event_count: u64,
        head: &[u8; DIGEST_LEN],
        time: u64,
        validity_secs: u64,
    ) -> Result<CheckpointEffects> {
        let expected = self
            .checkpoints
            .checked_add(1)
            .ok_or(KelError::Exhausted("checkpoint number"))?;
        if number != expected {
            return Err(KelError::CheckpointMismatch(
                "checkpoint number is not the next",
            ));
        }
        if event_count != self.event_count || head != &self.head {
            return Err(KelError::CheckpointMismatch(
                "checkpoint does not cover the log head",
            ));
        }
        if validity_secs != self.cadence.validity_secs {
            return Err(KelError::ValidityMismatch);
        }
        if let Some(last) = self.last_time {
            let earliest = last
                .checked_add(self.cadence.period_secs)
                .ok_or(KelError::Exhausted("certified time"))?;
            if time < earliest {
                return Err(KelError::CadenceViolated);
            }
        }
        time.checked_add(validity_secs)
            .ok_or(KelError::Exhausted("certified time"))?;
        let due = number
            .checked_add(u64::from(self.reserve_delay))
            .ok_or(KelError::Exhausted("checkpoint number"))?;
        let matures = |d: Option<u64>| d.is_some_and(|d| number >= d);
        let reserve_matures = self.pending.as_ref().is_some_and(|p| matures(p.due));
        let next_generation = if reserve_matures {
            self.generation
                .checked_add(1)
                .ok_or(KelError::Exhausted("generation"))?
        } else {
            self.generation
        };

        self.checkpoints = number;
        self.last_time = Some(time);
        self.covered = event_count;
        let mut effects = CheckpointEffects::default();
        if reserve_matures {
            if let Some(p) = self.pending.take() {
                self.revoke_all();
                self.generation = next_generation;
                self.authority = p.new_authority;
                self.primary = p.fresh_primary;
                self.reserve = p.next_reserve;
                effects.reserve_matured = true;
            }
        } else if let Some(p) = self.pending.as_mut() {
            p.due.get_or_insert(due);
        }
        // A rotation never takes effect while a reserve escape is pending (none can be: the
        // escape cancels it and a rotation is refused meanwhile; checked again here).
        if self.pending.is_none()
            && self
                .pending_rotation
                .as_ref()
                .is_some_and(|r| matures(r.due))
        {
            if let Some(r) = self.pending_rotation.take() {
                self.witnesses = r.witnesses;
                effects.witnesses_rotated = true;
            }
        } else if let Some(r) = self.pending_rotation.as_mut() {
            r.due.get_or_insert(due);
        }
        // Issuer revocations that would have taken the set below the floor take effect after
        // their delay; the quorum basis stays until an escape.
        let mut matured = Vec::new();
        for r in &mut self.pending_revocations {
            match r.due {
                Some(d) if number >= d => matured.push(r.target),
                Some(_) => {}
                None => r.due = Some(due),
            }
        }
        if !matured.is_empty() {
            self.pending_revocations
                .retain(|r| !matured.contains(&r.target));
            for d in &mut self.delegations {
                if matured.contains(&d.seq) {
                    d.active = false;
                }
            }
            effects.revocations_matured = true;
        }
        // Advisory issuers covered for the first time take effect at `number + D`.
        for d in &mut self.delegations {
            if d.active && d.kind == DelegationKind::AdvisoryIssuer && d.due.is_none() {
                d.due = Some(due);
            }
        }
        Ok(effects)
    }

    /// Checks the structural invariants that must hold in every reachable state.
    ///
    /// # Errors
    ///
    /// A fixed description of the first invariant that fails.
    pub fn check_invariants(&self) -> core::result::Result<(), &'static str> {
        let (p, r) = (self.primary.position, self.reserve.position);
        if p.generation != self.generation || r.generation != self.generation {
            return Err("current lifeboats must belong to the current generation");
        }
        let allocated = if self.generation == 0 {
            (p, r) == INCEPTION_POSITIONS
        } else {
            (p.index == 0 && r.index == 1) || (p.index == 2 && r.index == 3)
        };
        if !allocated {
            return Err("current lifeboats are not at allocated positions");
        }
        if check_families(&self.primary.families).is_err()
            || check_families(&self.reserve.families).is_err()
        {
            return Err("a current lifeboat fails the diversity rule");
        }
        if self.reserve_delay < MIN_RESERVE_DELAY || self.cadence.validate().is_err() {
            return Err("reserve delay or cadence out of range");
        }
        if self.witnesses.validate().is_err() {
            return Err("malformed witness set");
        }
        if self.last_time.is_some() != (self.checkpoints > 0) || self.covered > self.event_count {
            return Err("checkpoint bookkeeping inconsistent");
        }
        if let Some(pend) = &self.pending {
            let want = escape_positions(Chain::Reserve, self.generation)
                .map_err(|_| "pending escape beyond the last generation")?;
            if (pend.fresh_primary.position, pend.next_reserve.position) != want {
                return Err("pending positions not allocated");
            }
            if !due_consistent(pend.due, pend.seq, self) {
                return Err("pending reserve escape due number inconsistent");
            }
        }
        if let Some(rot) = &self.pending_rotation {
            if !due_consistent(rot.due, rot.seq, self) {
                return Err("pending rotation due number inconsistent");
            }
            if self.pending.is_some() {
                return Err("a witness rotation is pending beside a reserve escape");
            }
        }
        let live: Vec<&AdvisoryHead> = self.advisory_heads.iter().filter(|h| h.active).collect();
        if self
            .advisory_heads
            .windows(2)
            .any(|w| w[0].event_seq >= w[1].event_seq)
            || live
                .windows(2)
                .any(|w| w[0].seq.checked_add(1) != Some(w[1].seq))
            || self
                .advisory_heads
                .iter()
                .any(|h| h.seq == 0 || h.event_seq >= self.event_count)
        {
            return Err("advisory heads out of order");
        }
        if live.iter().any(|h| h.event_seq < self.last_effect) {
            return Err("an escape left an earlier advisory head live");
        }
        for d in &self.delegations {
            let issuer = d.kind == DelegationKind::AdvisoryIssuer;
            let consistent = match d.due {
                None => !issuer || !d.active || d.seq >= self.covered,
                Some(due) => {
                    issuer
                        && d.seq < self.covered
                        && due
                            <= self
                                .checkpoints
                                .saturating_add(u64::from(self.reserve_delay))
                }
            };
            if !consistent {
                return Err("advisory issuer due number inconsistent");
            }
            if issuer && d.active && self.pending.is_some() && !self.issuer_in_force(d) {
                return Err("an advisory issuer is pending beside a reserve escape");
            }
        }
        let mut keys: Vec<(DelegationKind, &[u8], &[u8])> = self
            .delegations
            .iter()
            .filter(|d| d.active)
            .map(|d| {
                let scope: &[u8] = if d.kind == DelegationKind::AdvisoryIssuer {
                    &[]
                } else {
                    &d.scope
                };
                (d.kind, d.key.as_slice(), scope)
            })
            .collect();
        keys.sort();
        if keys.windows(2).any(|w| w[0] == w[1]) {
            return Err("a key is delegated twice");
        }
        if self
            .delegations
            .iter()
            .any(|d| d.active && d.seq < self.last_effect)
        {
            return Err("an escape left an earlier delegation active");
        }
        if self
            .bundles
            .iter()
            .any(|b| b.active && b.seq < self.last_effect)
        {
            return Err("an escape left an earlier bundle active");
        }
        let mut active: Vec<&[u8; DIGEST_LEN]> = self
            .bundles
            .iter()
            .filter(|b| b.active)
            .map(|b| &b.fingerprint)
            .collect();
        active.sort();
        if active.windows(2).any(|w| w[0] == w[1]) {
            return Err("two active certifications of one bundle");
        }
        Ok(())
    }
}

/// A pending item is uncovered (`due` is `None`) exactly when no certified checkpoint covers
/// its event; once covered, its due number lies after the last checkpoint and at most `D`
/// after it.
fn due_consistent(due: Option<u64>, seq: u64, st: &KelState) -> bool {
    match due {
        None => seq >= st.covered,
        Some(d) => {
            seq < st.covered
                && d > st.checkpoints
                && d <= st.checkpoints.saturating_add(u64::from(st.reserve_delay))
        }
    }
}
