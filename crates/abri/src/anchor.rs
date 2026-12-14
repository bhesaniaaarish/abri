// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The trust anchor of an [`crate::Engine`]: the certified state of a key event log
//! (`abri-kel`), against which the facade resolves bundles, advisory issuers, record signers,
//! archive stamp keys and re-wrap targets (Sections 3.10, 3.11, 3.14 and 3.15).
//!
//! A [`TrustAnchor`] holds the [`CertifiedState`] of one controller (the organisation or scheme
//! operator that certifies its members' bundles and delegates its operational authorities) and
//! the history of the certified checkpoints it has seen, each with the delegations active at it.
//! Only the certified prefix counts: events after the newest certified checkpoint have no effect.
//!
//! With an anchor configured, the engine requires:
//!
//! * every peer bundle sealed to, re-wrapped to or accepted as a signer to be certified in the
//!   certified state (kind `Recipient` for recipients, `Recipient` or `Signing` for signers),
//!   unrevoked, not voided by an escape and valid now, and the anchor to be fresh
//!   ([`CertifiedState::is_fresh`]);
//! * every re-wrap target's bundle fingerprint to be an active delegation with the scope
//!   [`DelegateScope::Rewrap`];
//! * advisory issuers to be active advisory-issuer delegations, and migration and erasure
//!   signers, archive stamp keys and authority content signers to be active delegations of the
//!   matching [`DelegateScope`];
//! * archive stamps to carry the time of a certified checkpoint, and every stamp of an evidence
//!   record to name a checkpoint time in the history, under a key delegated at that checkpoint.
//!
//! An anchor exists only for a log that the relying party pinned ([`AnchorPin`]): the controller identifier (and, optionally, the inception digest) obtained out of
//! band, a largest checkpoint validity `V`, a smallest reserve delay `D * P` in seconds, an age
//! bound for freshness, a stamp lag and the number of checkpoints kept in the
//! history. Every anchored check requires the anchor to be fresh. Advisory issuers and
//! their threshold come from the certified log ([`TrustAnchor::advisory_issuers`],
//! [`TrustAnchor::advisory_threshold`]), and an anchored advisory must carry a witness reference
//! to a certified checkpoint that covers its advisory head ([`TrustAnchor::check_advisory_witness`],
//! a regression test covers it).
//!
//! The successor-key diversity rule that `abri-kel` leaves to the verifier's certified advisory
//! state is checked here ([`TrustAnchor::succession`]): lifeboats never commit a Compromised
//! algorithm and must keep a hash-based component that is not Compromised; a committed family on
//! Watch or later is accepted flagged (a routine escape is due); and the commitments published
//! by an escape are refused when they include such a family while the policy offers an eligible
//! alternative of the same family.

use std::collections::VecDeque;
use std::sync::Arc;

use abri_core::{AlgId, AlgState, Decoder, Encoder, Family, Group};
use abri_kel::{
    BundleKind, Certificate, Certified, CertifiedState, DelegationKind, Entry, Kel, KelScheme,
    LifeboatCommit, SignedEvent,
};
use abri_policy::{Policy, WitnessRef};
use abri_sig::{AuthorityComposite, AuthoritySuite};

use crate::error::{Error, Result};
use crate::identity::PeerBundle;

/// Magic of a key event log file ([`encode_log`]).
pub const LOG_FILE_MAGIC: &[u8; 8] = b"ABRIKEL1";

/// Largest number of entries in a log file.
const MAX_LOG_ENTRIES: usize = 1 << 20;

/// Encodes the entries of a log signed with the authority composite `suite` as a log file, the
/// format that the command-line tool reads with `--anchor`:
///
/// ```text
/// "ABRIKEL1" || u8 suite || u32 n || (u8 kind || bytes(entry))*
/// kind 1: SignedEvent::encode, kind 2: Certificate::encode
/// ```
///
/// The suite codes are those of [`crate::AuthorityPublic::to_bytes`] (1 to 4).
pub fn encode_log(suite: AuthoritySuite, entries: &[Entry]) -> Vec<u8> {
    let mut e = Encoder::new();
    for b in LOG_FILE_MAGIC {
        e.put_u8(*b);
    }
    e.put_u8(crate::authority::suite_code(suite))
        .put_u32(entries.len() as u32);
    for entry in entries {
        match entry {
            Entry::Event(s) => e.put_u8(1).put_bytes(&s.encode()),
            Entry::Checkpoint(c) => e.put_u8(2).put_bytes(&c.encode()),
        };
    }
    e.finish()
}

/// Decodes a log file into its authority suite and entries, without verifying them.
///
/// # Errors
///
/// Returns [`Error::Format`] or [`Error::Kel`] for a malformed file.
pub fn decode_log(bytes: &[u8]) -> Result<(AuthoritySuite, Vec<Entry>)> {
    let rest = bytes
        .strip_prefix(&LOG_FILE_MAGIC[..])
        .ok_or(Error::Format("not a key event log file"))?;
    let mut d = Decoder::new(rest);
    let suite = crate::authority::suite_from_code(d.get_u8()?)?;
    let n = d.get_u32()? as usize;
    if n == 0 || n > MAX_LOG_ENTRIES {
        return Err(Error::Format("log entry count"));
    }
    let mut entries = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        let kind = d.get_u8()?;
        let body = d.get_bytes()?;
        entries.push(match kind {
            1 => Entry::Event(SignedEvent::decode(body)?),
            2 => Entry::Checkpoint(Certificate::decode(body)?),
            _ => return Err(Error::Format("unknown log entry kind")),
        });
    }
    d.end()?;
    Ok((suite, entries))
}

/// The scope of a `Delegate` delegation that the facade recognises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DelegateScope {
    /// A migration-record signing key (authority verifying key).
    Migration,
    /// An erasure-record signing key (authority verifying key).
    Erasure,
    /// An archive stamp key (authority verifying key).
    Archive,
    /// A re-wrap target (the fingerprint of its peer bundle).
    Rewrap,
    /// An authority-composite content signer or endorser (authority verifying key).
    Signer,
}

impl DelegateScope {
    /// Every scope.
    pub const ALL: [DelegateScope; 5] = [
        DelegateScope::Migration,
        DelegateScope::Erasure,
        DelegateScope::Archive,
        DelegateScope::Rewrap,
        DelegateScope::Signer,
    ];

    /// Returns the scope bytes of the delegation event: a registered label.
    pub fn label(self) -> &'static str {
        match self {
            DelegateScope::Migration => crate::labels::SCOPE_MIGRATION,
            DelegateScope::Erasure => crate::labels::SCOPE_ERASURE,
            DelegateScope::Archive => crate::labels::SCOPE_ARCHIVE,
            DelegateScope::Rewrap => crate::labels::SCOPE_REWRAP,
            DelegateScope::Signer => crate::labels::SCOPE_SIGNER,
        }
    }
}

/// Default largest checkpoint validity `V` that a pin accepts: one day. A log with a longer
/// validity could withhold a revocation or an escape from relying parties for longer.
pub const DEFAULT_MAX_VALIDITY_SECS: u64 = 86_400;

/// Default smallest reserve delay `D * P`, in seconds, that a pin accepts: one hour, the least
/// time a primary custodian has to cancel a reserve escape it did not make.
pub const DEFAULT_MIN_RESERVE_DELAY_SECS: u64 = 3_600;

/// Default stamp lag, in witness periods `P`: a stamp is made only against a
/// newest checkpoint at most two periods old, and refused at issue when older than the anchor's
/// newest checkpoint by more than that.
pub const DEFAULT_STAMP_LAG_PERIODS: u64 = 2;

/// Default number of certified checkpoints that an anchor keeps in its history.
pub const DEFAULT_MAX_HISTORY: usize = 1 << 16;

/// What a relying party pins and bounds about the key event log it anchors on.
///
/// The controller identifier is mandatory: it is distributed out of band, and Theorem 8 depends
/// on it. Every [`TrustAnchor`] constructor refuses a log of another controller,
/// of another inception (when the inception digest is pinned too), with a checkpoint validity
/// `V` above [`AnchorPin::max_validity_secs`] or a reserve delay `D * P` below
/// [`AnchorPin::min_reserve_delay_secs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorPin {
    controller: [u8; 64],
    inception: Option<[u8; 64]>,
    max_validity_secs: u64,
    min_reserve_delay_secs: u64,
    max_age_secs: Option<u64>,
    stamp_lag_secs: Option<u64>,
    max_history: usize,
    max_time_drift_secs: u64,
    max_claim_head_age_secs: u64,
}

/// Default bound, in seconds, between the time that certified checkpoints advance and the time
/// that the local monotonic clock advances over the same interval.
pub const DEFAULT_MAX_TIME_DRIFT_SECS: u64 = 900;

/// A certified time that left the local monotonic clock behind (or ran ahead of it) by more
/// than the pinned bound between two accepted checkpoints. While one stands the anchor refuses
/// every decision that extends a horizon; an operator clears it after investigating
/// ([`TrustAnchor::clear_time_anomaly`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeAnomaly {
    /// Seconds that the certified time advanced since the last accepted checkpoint.
    pub certified_secs: u64,
    /// Seconds that the local monotonic clock advanced over the same interval.
    pub monotonic_secs: u64,
    /// The pinned bound.
    pub bound_secs: u64,
}

impl AnchorPin {
    /// Pins the controller identifier, with the default bounds.
    pub fn new(controller: [u8; 64]) -> Self {
        Self {
            controller,
            inception: None,
            max_validity_secs: DEFAULT_MAX_VALIDITY_SECS,
            min_reserve_delay_secs: DEFAULT_MIN_RESERVE_DELAY_SECS,
            max_age_secs: None,
            stamp_lag_secs: None,
            max_history: DEFAULT_MAX_HISTORY,
            max_time_drift_secs: DEFAULT_MAX_TIME_DRIFT_SECS,
            max_claim_head_age_secs: abri_canary::DEFAULT_MAX_CLAIM_HEAD_AGE_SECS,
        }
    }

    /// Sets the largest age of the certified checkpoint head that a keyless canary claim must
    /// carry (default [`abri_canary::DEFAULT_MAX_CLAIM_HEAD_AGE_SECS`]). A larger value is a
    /// weaker setting.
    pub fn with_max_claim_head_age(mut self, secs: u64) -> Self {
        self.max_claim_head_age_secs = secs;
        self
    }

    /// The pinned largest age of a claim's checkpoint head in seconds.
    pub fn max_claim_head_age_secs(&self) -> u64 {
        self.max_claim_head_age_secs
    }

    /// Sets the bound between the certified time and the local monotonic clock since the last
    /// accepted checkpoint (default [`DEFAULT_MAX_TIME_DRIFT_SECS`]). A larger bound is a
    /// weaker setting.
    pub fn with_max_time_drift(mut self, secs: u64) -> Self {
        self.max_time_drift_secs = secs;
        self
    }

    /// The pinned time drift bound in seconds.
    pub fn max_time_drift_secs(&self) -> u64 {
        self.max_time_drift_secs
    }

    /// Also pins the digest of the inception event.
    pub fn with_inception(mut self, digest: [u8; 64]) -> Self {
        self.inception = Some(digest);
        self
    }

    /// Sets the largest checkpoint validity `V` accepted (default one day).
    pub fn with_max_validity(mut self, secs: u64) -> Self {
        self.max_validity_secs = secs;
        self
    }

    /// Sets the smallest reserve delay `D * P` accepted, in seconds (default one hour).
    pub fn with_min_reserve_delay(mut self, secs: u64) -> Self {
        self.min_reserve_delay_secs = secs;
        self
    }

    /// Sets the age bound of freshness: the anchor is stale once its newest checkpoint was
    /// received more than `secs` ago (default and upper limit: the log's `V`).
    pub fn with_max_age(mut self, secs: u64) -> Self {
        self.max_age_secs = Some(secs);
        self
    }

    /// Sets the stamp lag: a stamp is made only against a newest checkpoint whose certified
    /// time is at most `secs` old, and a stamp presented at issue is refused when its time is
    /// more than `secs` older than the anchor's newest checkpoint (default:
    /// [`DEFAULT_STAMP_LAG_PERIODS`] witness periods). Relative to real time a stamp accepted at
    /// issue is at most the lag plus the anchor's age bound old.
    pub fn with_stamp_lag(mut self, secs: u64) -> Self {
        self.stamp_lag_secs = Some(secs);
        self
    }

    /// Sets the number of certified checkpoints kept in the history (at least one; default
    /// 65,536). Older checkpoints are dropped first; stamps naming them no longer verify.
    pub fn with_max_history(mut self, n: usize) -> Self {
        self.max_history = n.max(1);
        self
    }

    /// The pinned controller identifier.
    pub fn controller(&self) -> [u8; 64] {
        self.controller
    }

    /// The pinned inception digest, if any.
    pub fn inception(&self) -> Option<[u8; 64]> {
        self.inception
    }

    /// The largest checkpoint validity accepted.
    pub fn max_validity_secs(&self) -> u64 {
        self.max_validity_secs
    }

    /// The smallest reserve delay `D * P` accepted, in seconds.
    pub fn min_reserve_delay_secs(&self) -> u64 {
        self.min_reserve_delay_secs
    }

    /// One line per bound of this pin that is weaker than its default, to be logged at startup
    /// (see [`crate::bounds::startup_report`]).
    pub fn startup_report(&self) -> Vec<String> {
        crate::bounds::startup_report(self)
    }

    /// The number of checkpoints kept in the history.
    pub fn max_history(&self) -> usize {
        self.max_history
    }

    /// Fails unless the log of `state` is the pinned one and its cadence is within bounds.
    fn check(&self, state: &abri_kel::KelState) -> Result<()> {
        crate::bounds::check_pin(self)?;
        if !abri_core::ct_eq(&state.controller.0, &self.controller) {
            return Err(Error::Anchor(
                "the key event log is not of the pinned controller",
            ));
        }
        if self
            .inception
            .is_some_and(|d| !abri_core::ct_eq(&d, &state.inception))
        {
            return Err(Error::Anchor(
                "the key event log does not start with the pinned inception",
            ));
        }
        if state.cadence.validity_secs > self.max_validity_secs {
            return Err(Error::Anchor(
                "the checkpoint validity of the log exceeds the pinned bound",
            ));
        }
        let delay = state
            .cadence
            .period_secs
            .saturating_mul(u64::from(state.reserve_delay));
        if delay < self.min_reserve_delay_secs {
            return Err(Error::Anchor(
                "the reserve delay of the log is below the pinned bound",
            ));
        }
        Ok(())
    }
}

/// One certified checkpoint in the history of an anchor, with the delegations of the facade's
/// scopes that were active at it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRecord {
    /// Checkpoint number.
    pub number: u64,
    /// Certified (median witness) time.
    pub time: u64,
    /// Digest of the checkpoint body.
    pub digest: [u8; 64],
    /// Number of log events the checkpoint covers.
    pub covered: u64,
    delegates: Vec<(Vec<u8>, Vec<u8>)>,
}

impl CheckpointRecord {
    fn of(state: &CertifiedState) -> Self {
        let c = state.checkpoint();
        Self {
            number: c.number,
            time: c.time,
            digest: c.digest,
            covered: state.covered(),
            delegates: state
                .active_delegations(DelegationKind::Delegate)
                .into_iter()
                .map(|d| (d.key.clone(), d.scope.clone()))
                .collect(),
        }
    }

    /// True when `key` was an active delegation of `scope` at this checkpoint.
    pub fn is_delegate(&self, key: &[u8], scope: DelegateScope) -> bool {
        self.delegates
            .iter()
            .any(|(k, s)| k == key && s == scope.label().as_bytes())
    }
}

/// What the successor-key diversity rule says about the certified lifeboat commitments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Succession {
    /// Every committed algorithm is Active.
    Eligible,
    /// Some committed algorithms are on Watch or later (or unknown to the policy): accepted,
    /// flagged, and a routine escape is due.
    Flagged(Vec<AlgId>),
    /// The commitments cannot be accepted; fixed description.
    Ineligible(&'static str),
}

impl Succession {
    /// True when the commitments are accepted, flagged or not.
    pub fn is_accepted(&self) -> bool {
        !matches!(self, Succession::Ineligible(_))
    }

    /// True when the commitments are accepted only under the flagged exception.
    pub fn is_flagged(&self) -> bool {
        matches!(self, Succession::Flagged(_))
    }
}

/// What an operation learnt from the trust anchor, reported in [`crate::Opened::anchor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorUse {
    /// Controller identifier of the anchor's key event log.
    pub controller: [u8; 64],
    /// Number of the newest certified checkpoint.
    pub checkpoint: u64,
    /// Certified time of that checkpoint.
    pub time: u64,
    /// True when the lifeboat commitments are accepted only under the flagged exception.
    pub flagged: bool,
}

/// The certified state of a pinned key event log with the history of its certified
/// checkpoints.
#[derive(Clone)]
pub struct TrustAnchor {
    state: CertifiedState,
    history: VecDeque<CheckpointRecord>,
    pin: AnchorPin,
    /// Certified time and monotonic reading at the last accepted checkpoint.
    time_base: Option<(u64, u64)>,
    time_anomaly: Option<TimeAnomaly>,
}

impl core::fmt::Debug for TrustAnchor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TrustAnchor")
            .field("controller", &crate::hex(&self.controller()[..16]))
            .field("generation", &self.state.generation())
            .field("checkpoint", &self.state.checkpoint().number)
            .field("history", &self.history.len())
            .finish()
    }
}

impl TrustAnchor {
    /// Creates an anchor from the certified state of a log of the pinned controller. The
    /// history holds only its newest checkpoint; use [`TrustAnchor::from_entries`] to verify
    /// archive stamps of older checkpoints.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] when the log is not the pinned one or its cadence is out of
    /// the pinned bounds.
    pub fn new(state: CertifiedState, pin: &AnchorPin) -> Result<Self> {
        pin.check(state.state())?;
        let history = VecDeque::from([CheckpointRecord::of(&state)]);
        Ok(Self {
            state,
            history,
            pin: pin.clone(),
            time_base: None,
            time_anomaly: None,
        })
    }

    /// Verifies a whole log from its entries (every checkpoint recorded as received at local time
    /// `received_at`) and creates an anchor whose history holds its certified checkpoints (the
    /// newest [`AnchorPin::max_history`] of them).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] when the inception is not the pinned one, the cadence is out
    /// of the pinned bounds or no checkpoint certifies the log, and [`Error::Kel`] when an
    /// entry does not verify.
    pub fn from_entries(
        scheme: Arc<dyn KelScheme>,
        entries: &[Entry],
        received_at: u64,
        pin: &AnchorPin,
    ) -> Result<Self> {
        let (kel, history) = replay_pinned(scheme, entries, received_at, pin)?;
        let state = kel
            .certified()
            .cloned()
            .ok_or(Error::Anchor("no certified checkpoint"))?;
        Ok(Self {
            state,
            history,
            pin: pin.clone(),
            time_base: None,
            time_anomaly: None,
        })
    }

    /// Verifies a log file ([`encode_log`]) signed with an authority composite and creates an
    /// anchor with its history, every checkpoint recorded as received at `received_at`.
    ///
    /// # Errors
    ///
    /// See [`decode_log`] and [`TrustAnchor::from_entries`].
    pub fn from_log_file(bytes: &[u8], received_at: u64, pin: &AnchorPin) -> Result<Self> {
        let (suite, entries) = decode_log(bytes)?;
        Self::from_entries(
            Arc::new(AuthorityComposite::new(suite)),
            &entries,
            received_at,
            pin,
        )
    }

    /// Creates an anchor from the certified state of a verified log, with its history.
    ///
    /// # Errors
    ///
    /// See [`TrustAnchor::from_entries`].
    pub fn from_kel(
        scheme: Arc<dyn KelScheme>,
        kel: &Kel,
        received_at: u64,
        pin: &AnchorPin,
    ) -> Result<Self> {
        Self::from_entries(scheme, kel.entries(), received_at, pin)
    }

    fn push_record(&mut self, record: CheckpointRecord) {
        self.history.push_back(record);
        while self.history.len() > self.pin.max_history {
            self.history.pop_front();
        }
    }

    /// Moves the anchor to a newer certified state of the same controller, appending its
    /// checkpoint to the history. Checkpoints between the anchor's newest one and the new one
    /// are not recorded; use [`TrustAnchor::advance_with_entries`] to keep them (stamps made at
    /// them verify only then). The engine method [`crate::Engine::advance_trust_anchor`] also
    /// checks the commitments published by an escape.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] for another controller or a checkpoint that is not newer
    /// (rollback).
    pub fn advance(&mut self, state: CertifiedState) -> Result<()> {
        if state.controller() != self.state.controller() {
            return Err(Error::Anchor(
                "the certified state is of another controller",
            ));
        }
        if state.checkpoint().number <= self.state.checkpoint().number {
            return Err(Error::Anchor(
                "the certified state is not newer than the anchor",
            ));
        }
        self.pin.check(state.state())?;
        self.push_record(CheckpointRecord::of(&state));
        self.state = state;
        Ok(())
    }

    /// Moves the anchor to the newest certified state of the whole log `entries` (verified
    /// from its inception, every new checkpoint recorded as received at `received_at`) and
    /// appends every certified checkpoint after the anchor's newest one to the history
    ///. The log must contain the anchor's newest checkpoint unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] for a log of another controller, a log that does not contain
    /// the anchor's newest checkpoint or is not newer, and [`Error::Kel`] when an entry does not
    /// verify; the anchor is unchanged on error.
    pub fn advance_with_entries(
        &mut self,
        scheme: Arc<dyn KelScheme>,
        entries: &[Entry],
        received_at: u64,
    ) -> Result<()> {
        let (kel, records) = replay_pinned(scheme, entries, received_at, &self.pin)?;
        let state = kel
            .certified()
            .cloned()
            .ok_or(Error::Anchor("no certified checkpoint"))?;
        let mine = self.state.checkpoint();
        let contains = entries.iter().any(|e| {
            matches!(e, Entry::Checkpoint(c)
                if c.body.number == mine.number && c.body.digest() == mine.digest)
        });
        if !contains {
            return Err(Error::Anchor(
                "the log does not contain the anchor's newest checkpoint",
            ));
        }
        if state.checkpoint().number <= mine.number {
            return Err(Error::Anchor(
                "the certified state is not newer than the anchor",
            ));
        }
        let mut next = self.clone();
        for r in records.into_iter().filter(|r| r.number > mine.number) {
            next.push_record(r);
        }
        next.state = state;
        *self = next;
        Ok(())
    }

    /// Returns the certified state.
    pub fn state(&self) -> &CertifiedState {
        &self.state
    }

    /// Returns the controller identifier.
    pub fn controller(&self) -> [u8; 64] {
        self.state.controller().0
    }

    /// Returns the newest certified checkpoint.
    pub fn checkpoint(&self) -> &Certified {
        self.state.checkpoint()
    }

    /// Returns the certified checkpoints kept, oldest first.
    pub fn history(&self) -> Vec<&CheckpointRecord> {
        self.history.iter().collect()
    }

    /// Returns the pin of this anchor.
    pub fn pin(&self) -> &AnchorPin {
        &self.pin
    }

    /// True while the newest certified checkpoint is fresh at local time `now`: fresh for the
    /// log ([`CertifiedState::is_fresh`]) and received at most the pinned age bound ago.
    pub fn is_fresh(&self, now: u64) -> bool {
        self.time_anomaly.is_none()
            && self.state.is_fresh(now)
            && self
                .pin
                .max_age_secs
                .is_none_or(|age| now.saturating_sub(self.state.received_at()) <= age)
    }

    /// The stamp lag in seconds: the pinned value, or [`DEFAULT_STAMP_LAG_PERIODS`] witness
    /// periods of the log.
    pub fn stamp_lag_secs(&self) -> u64 {
        self.pin.stamp_lag_secs.unwrap_or_else(|| {
            self.state
                .cadence()
                .period_secs
                .saturating_mul(DEFAULT_STAMP_LAG_PERIODS)
        })
    }

    /// Fails unless the anchor is fresh at `now` and its newest checkpoint was certified at
    /// most the stamp lag before `now`: the time of a stamp made now.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] otherwise.
    pub fn stamp_time(&self, now: u64) -> Result<u64> {
        self.require_fresh(now)?;
        let t = self.checkpoint().time;
        if now.saturating_sub(t) > self.stamp_lag_secs() {
            return Err(Error::Anchor(
                "the newest certified checkpoint is older than the stamp lag",
            ));
        }
        Ok(t)
    }

    /// The keys of the advisory issuers in force in the certified log, in log order, each key
    /// once: member `i` of the advisory quorum is the `i`-th key. An issuer is in force `D`
    /// checkpoints after the first certified checkpoint that covers its delegation, so an
    /// escape within that delay cancels an issuer delegated with a stolen authority key.
    pub fn advisory_issuers(&self) -> Vec<&[u8]> {
        let mut out: Vec<&[u8]> = Vec::new();
        for d in self.state.advisory_issuers_in_force() {
            if !out.contains(&d.key.as_slice()) {
                out.push(d.key.as_slice());
            }
        }
        out
    }

    /// The advisory threshold: a strict majority of the certified issuers, `N / 2 + 1`, so
    /// that any two quorums share an issuer.
    pub fn advisory_threshold(&self) -> usize {
        self.state.advisory_threshold()
    }

    /// Compares the time that certified checkpoints advanced since the last accepted one with
    /// the local monotonic clock `mono_secs` (seconds from any fixed origin that does not go
    /// backward). Within the pinned bound the checkpoint is accepted as the new baseline;
    /// beyond it a [`TimeAnomaly`] is recorded and returned, the baseline stays, and
    /// [`TrustAnchor::require_fresh`] refuses until [`TrustAnchor::clear_time_anomaly`]. The
    /// first call sets the baseline.
    pub fn observe_time(&mut self, mono_secs: u64) -> Option<TimeAnomaly> {
        if self.time_anomaly.is_some() {
            return self.time_anomaly;
        }
        let t = self.state.checkpoint().time;
        let Some((t0, m0)) = self.time_base else {
            self.time_base = Some((t, mono_secs));
            return None;
        };
        let certified = t.saturating_sub(t0);
        let monotonic = mono_secs.saturating_sub(m0);
        if certified.abs_diff(monotonic) > self.pin.max_time_drift_secs {
            let a = TimeAnomaly {
                certified_secs: certified,
                monotonic_secs: monotonic,
                bound_secs: self.pin.max_time_drift_secs,
            };
            self.time_anomaly = Some(a);
            return Some(a);
        }
        self.time_base = Some((t, mono_secs));
        None
    }

    /// True when `head` names a checkpoint of this anchor's history (number and body digest)
    /// with the same certified time.
    pub fn is_certified_head(&self, head: &abri_canary::CheckpointHead) -> bool {
        self.history.iter().any(|r| {
            r.number == head.number
                && r.time == head.time
                && abri_core::ct_eq(&r.digest, &head.digest)
        })
    }

    /// The newest certified checkpoint as a head for a keyless canary claim.
    pub fn claim_head(&self) -> abri_canary::CheckpointHead {
        let c = self.state.checkpoint();
        abri_canary::CheckpointHead {
            number: c.number,
            digest: c.digest,
            time: c.time,
        }
    }

    /// The standing time anomaly, if any.
    pub fn time_anomaly(&self) -> Option<TimeAnomaly> {
        self.time_anomaly
    }

    /// Clears a time anomaly after an operator has investigated it and sets the baseline at
    /// the newest checkpoint and the monotonic reading `mono_secs`.
    pub fn clear_time_anomaly(&mut self, mono_secs: u64) {
        self.time_anomaly = None;
        self.time_base = Some((self.state.checkpoint().time, mono_secs));
    }

    /// True when a certified erratum withdraws the advisory with hash `advisory_hash`.
    pub fn is_advisory_withdrawn(&self, advisory_hash: &[u8; 64]) -> bool {
        self.state.is_advisory_withdrawn(advisory_hash)
    }

    /// True when `witness` names a certified checkpoint of this log kept in the history (by
    /// number and body digest) that covers the advisory head `seq` with hash `advisory_hash`. Two advisories with one sequence number cannot both pass: the log records
    /// one head per number.
    pub fn check_advisory_witness(
        &self,
        advisory_hash: &[u8; 64],
        seq: u64,
        witness: &WitnessRef,
    ) -> bool {
        if !abri_core::ct_eq(&witness.log_id, &self.controller()) {
            return false;
        }
        let Some(record) = self.history.iter().find(|r| r.number == witness.checkpoint) else {
            return false;
        };
        if !abri_core::ct_eq(&record.digest, &witness.digest) {
            return false;
        }
        self.state.advisory_head(seq).is_some_and(|h| {
            abri_core::ct_eq(&h.digest, advisory_hash) && h.event_seq < record.covered
        })
    }

    /// A witness reference to the newest certified checkpoint, for an advisory whose head it
    /// covers.
    pub fn witness_ref(&self) -> WitnessRef {
        WitnessRef {
            log_id: self.controller(),
            checkpoint: self.checkpoint().number,
            digest: self.checkpoint().digest,
        }
    }

    /// Fails unless the anchor is fresh at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] when the anchor is stale.
    pub fn require_fresh(&self, now: u64) -> Result<()> {
        if self.time_anomaly.is_some() {
            return Err(Error::Anchor(
                "the certified time left the local monotonic clock: horizon-extending decisions are refused",
            ));
        }
        if self.is_fresh(now) {
            Ok(())
        } else {
            Err(Error::Anchor("the trust anchor is stale"))
        }
    }

    /// Returns the checkpoint of the history whose certified time is exactly `time`.
    pub fn checkpoint_at(&self, time: u64) -> Option<&CheckpointRecord> {
        self.history.iter().find(|r| r.time == time)
    }

    /// Fails unless `bundle` is certified as a recipient bundle, unrevoked and valid at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] otherwise.
    pub fn check_recipient(&self, bundle: &PeerBundle, now: u64) -> Result<()> {
        if self
            .state
            .is_bundle_certified(&bundle.fingerprint(), BundleKind::Recipient, now)
        {
            Ok(())
        } else {
            Err(Error::Anchor(
                "the peer bundle is not certified as a recipient bundle",
            ))
        }
    }

    /// Fails unless `bundle` is certified (as a signing or recipient bundle), unrevoked and valid
    /// at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] otherwise.
    pub fn check_signer(&self, bundle: &PeerBundle, now: u64) -> Result<()> {
        let fp = bundle.fingerprint();
        if self
            .state
            .is_bundle_certified(&fp, BundleKind::Signing, now)
            || self
                .state
                .is_bundle_certified(&fp, BundleKind::Recipient, now)
        {
            Ok(())
        } else {
            Err(Error::Anchor("the signer bundle is not certified"))
        }
    }

    /// True when `key` is an active delegation of `scope` in the certified state.
    pub fn is_delegate(&self, key: &[u8], scope: DelegateScope) -> bool {
        self.state
            .active_delegations(DelegationKind::Delegate)
            .iter()
            .any(|d| d.key == key && d.scope == scope.label().as_bytes())
    }

    /// Fails unless `key` is an active delegation of `scope`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] otherwise.
    pub fn require_delegate(&self, key: &[u8], scope: DelegateScope) -> Result<()> {
        if self.is_delegate(key, scope) {
            Ok(())
        } else {
            Err(Error::Anchor(
                "the key is not an active delegation of the required scope",
            ))
        }
    }

    /// True when `key` is an advisory issuer in force in the certified state.
    pub fn is_advisory_issuer(&self, key: &[u8]) -> bool {
        self.state.is_advisory_issuer_in_force(key)
    }

    fn commitments(&self) -> Vec<&LifeboatCommit> {
        let s = self.state.state();
        let mut out = vec![&s.primary, &s.reserve];
        if let Some(p) = self.state.pending_reserve() {
            out.push(&p.fresh_primary);
            out.push(&p.next_reserve);
        }
        out
    }

    /// Applies the successor-key diversity rule to the certified lifeboat commitments (primary,
    /// reserve, and those of a pending reserve escape) under the algorithm-scope states of
    /// `policy`:
    ///
    /// * [`Succession::Ineligible`] when a committed algorithm is Compromised, or a commitment
    ///   has no hash-based algorithm below Compromised;
    /// * [`Succession::Flagged`] with the committed algorithms that are on Watch or later, or
    ///   unknown to the policy;
    /// * [`Succession::Eligible`] otherwise.
    pub fn succession(&self, policy: &Policy) -> Succession {
        let reg = policy.registry();
        let mut flagged = Vec::new();
        for c in self.commitments() {
            let mut hash_based = false;
            for &alg in &c.families {
                let state = reg.alg_state(alg);
                if state == Some(AlgState::Compromised) {
                    return Succession::Ineligible("a lifeboat commits a Compromised algorithm");
                }
                if alg.family() == Family::HashBased {
                    hash_based = true;
                }
                if state != Some(AlgState::Active) && !flagged.contains(&alg) {
                    flagged.push(alg);
                }
            }
            if !hash_based {
                return Succession::Ineligible("a lifeboat commits no usable hash-based algorithm");
            }
        }
        if flagged.is_empty() {
            Succession::Eligible
        } else {
            Succession::Flagged(flagged)
        }
    }

    /// As [`TrustAnchor::succession`], for commitments just published by an escape: a committed
    /// algorithm that is not Active is refused when the policy registers an Active signature
    /// algorithm of the same family that the controller could have committed instead (never a
    /// 256-bit sentinel or LMS); otherwise it is accepted flagged.
    pub fn succession_after_escape(&self, policy: &Policy) -> Succession {
        let base = self.succession(policy);
        let Succession::Flagged(algs) = &base else {
            return base;
        };
        let reg = policy.registry();
        for a in algs {
            let alternative = reg.algs().any(|(b, entry)| {
                b != a
                    && b.family() == a.family()
                    && b.kind() == a.kind()
                    && b.group() != Group::Ec256
                    && *b != AlgId::LmsSha256M32H5
                    && entry.state == AlgState::Active
            });
            if alternative {
                return Succession::Ineligible(
                    "an escape committed a family on Watch while an eligible alternative exists",
                );
            }
        }
        base
    }

    /// Returns what an operation reports about this anchor under `policy`.
    pub fn usage(&self, policy: &Policy) -> AnchorUse {
        AnchorUse {
            controller: self.controller(),
            checkpoint: self.checkpoint().number,
            time: self.checkpoint().time,
            flagged: self.succession(policy).is_flagged(),
        }
    }
}

/// Verifies `entries` from a pinned inception (the pin is checked right after the inception,
/// before the rest of the log is verified) and returns the log with the records of its
/// certified checkpoints, the newest [`AnchorPin::max_history`] of them.
fn replay_pinned(
    scheme: Arc<dyn KelScheme>,
    entries: &[Entry],
    received_at: u64,
    pin: &AnchorPin,
) -> Result<(Kel, VecDeque<CheckpointRecord>)> {
    let mut records = VecDeque::new();
    let mut it = entries.iter();
    let Some(Entry::Event(first)) = it.next() else {
        return Err(Error::Anchor("the log must start with an inception"));
    };
    let mut kel = Kel::incept(scheme, first.clone())?;
    pin.check(kel.tentative_state())?;
    for e in it {
        match e {
            Entry::Event(s) => kel.append_event(s.clone())?,
            Entry::Checkpoint(c) => {
                kel.append_checkpoint(c.clone(), received_at)?;
                let state = kel.certified().expect("a checkpoint was just certified");
                records.push_back(CheckpointRecord::of(state));
                if records.len() > pin.max_history {
                    records.pop_front();
                }
            }
        }
    }
    Ok((kel, records))
}
