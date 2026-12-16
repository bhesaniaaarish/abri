// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The certified prefix of a log: what relying parties may act on.
//!
//! A [`crate::Kel`] keeps the state after every appended event (used only to build and check
//! further appends) and, separately, a [`CertifiedState`]: a snapshot taken at the newest
//! certified checkpoint, which covers every event before it. Events after that checkpoint form
//! the pending suffix and have no effect for relying parties until a checkpoint certifies
//! them. Staleness is judged from the local time at which the newest checkpoint was received.

use crate::checkpoint::Certified;
use crate::state::{AdvisoryHead, BundleRecord, Delegation, KelState, PendingReserve};
use crate::types::{BundleKind, Cadence, ControllerId, DelegationKind, WitnessConfig, DIGEST_LEN};

/// The state of the certified prefix of a log, with the newest certified checkpoint and the
/// local time at which it was received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedState {
    state: KelState,
    checkpoint: Certified,
    received_at: u64,
}

impl CertifiedState {
    pub(crate) fn new(state: KelState, checkpoint: Certified, received_at: u64) -> Self {
        Self {
            state,
            checkpoint,
            received_at,
        }
    }

    /// The controller.
    pub fn controller(&self) -> ControllerId {
        self.state.controller
    }

    /// Digest of the inception event, which a relying party may pin beside the controller
    /// identifier.
    pub fn inception_digest(&self) -> [u8; DIGEST_LEN] {
        self.state.inception
    }

    /// Reserve delay `D` in certified checkpoints.
    pub fn reserve_delay(&self) -> u32 {
        self.state.reserve_delay
    }

    /// Number of events covered by the newest certified checkpoint.
    pub fn covered(&self) -> u64 {
        self.state.covered
    }

    /// The live head of advisory `seq`, if the certified prefix holds one: recorded in the
    /// current generation and not revoked. Heads of earlier generations are void.
    pub fn advisory_head(&self, seq: u64) -> Option<&AdvisoryHead> {
        self.state
            .advisory_heads
            .iter()
            .find(|h| h.active && h.seq == seq)
    }

    /// The number the next advisory head must carry in this certified prefix, or `None` when no
    /// head is live and any number from one is accepted.
    pub fn next_advisory_seq(&self) -> Option<u64> {
        self.state.next_advisory_seq()
    }

    /// The authority verifying key in force in the certified prefix.
    pub fn authority(&self) -> &[u8] {
        &self.state.authority
    }

    /// The generation (number of escapes that have taken effect) in the certified prefix.
    pub fn generation(&self) -> u32 {
        self.state.generation
    }

    /// The newest certified checkpoint.
    pub fn checkpoint(&self) -> &Certified {
        &self.checkpoint
    }

    /// Local time at which the newest certified checkpoint was received.
    pub fn received_at(&self) -> u64 {
        self.received_at
    }

    /// Witness period and checkpoint validity.
    pub fn cadence(&self) -> Cadence {
        self.state.cadence
    }

    /// The witness set in force after the newest certified checkpoint.
    pub fn witnesses(&self) -> &WitnessConfig {
        &self.state.witnesses
    }

    /// A certified reserve escape that is waiting out its delay, if any: a relying party may
    /// raise an alarm, but the escape has no effect until it matures.
    pub fn pending_reserve(&self) -> Option<&PendingReserve> {
        self.state.pending.as_ref()
    }

    /// The whole certified state, read only.
    pub fn state(&self) -> &KelState {
        &self.state
    }

    /// True while the newest certified checkpoint is fresh: it was received no later than the
    /// end of its validity, and at most `V` seconds have passed on the local clock since it was
    /// received (`now` and the receipt time come from the same local clock). A relying party
    /// raises an alarm once this turns false, which detects withholding of later checkpoints.
    pub fn is_fresh(&self, now: u64) -> bool {
        now >= self.received_at
            && now - self.received_at <= self.state.cadence.validity_secs
            && self.received_at <= self.checkpoint.valid_until
    }

    /// The active certification of the bundle with this fingerprint, if any.
    pub fn bundle(&self, fingerprint: &[u8; DIGEST_LEN]) -> Option<&BundleRecord> {
        self.state
            .bundles
            .iter()
            .find(|b| b.active && &b.fingerprint == fingerprint)
    }

    /// True when the bundle with this fingerprint is certified as `kind`, unrevoked, not
    /// voided by an escape, and valid at time `at`.
    pub fn is_bundle_certified(
        &self,
        fingerprint: &[u8; DIGEST_LEN],
        kind: BundleKind,
        at: u64,
    ) -> bool {
        self.bundle(fingerprint)
            .is_some_and(|b| b.kind == kind && at <= b.valid_until)
    }

    /// The active delegations of `kind`, in log order.
    pub fn active_delegations(&self, kind: DelegationKind) -> Vec<&Delegation> {
        self.state
            .delegations
            .iter()
            .filter(|d| d.active && d.kind == kind)
            .collect()
    }

    /// True when `key` is an active delegate key.
    pub fn is_active_delegate(&self, key: &[u8]) -> bool {
        self.active_delegations(DelegationKind::Delegate)
            .iter()
            .any(|d| d.key == key)
    }

    /// True when `key` is an active advisory issuer, in force or still waiting out its delay.
    pub fn is_active_advisory_issuer(&self, key: &[u8]) -> bool {
        self.active_delegations(DelegationKind::AdvisoryIssuer)
            .iter()
            .any(|d| d.key == key)
    }

    /// The advisory issuers in force, in log order: active, and certified at least `D`
    /// checkpoints ago ([`Delegation::due`]). A key appears at most once.
    pub fn advisory_issuers_in_force(&self) -> Vec<&Delegation> {
        self.state
            .delegations
            .iter()
            .filter(|d| self.state.issuer_in_force(d))
            .collect()
    }

    /// The advisory threshold of the certified prefix: a strict majority of the issuers in
    /// force, computed over at least the issuer set at the start of a delayed revocation and
    /// never over fewer than the issuer floor, including after an escape.
    pub fn advisory_threshold(&self) -> usize {
        self.state.advisory_threshold()
    }

    /// True when an erratum of the certified prefix withdraws the advisory with this hash.
    pub fn is_advisory_withdrawn(&self, advisory_hash: &[u8; DIGEST_LEN]) -> bool {
        self.state.errata.iter().any(|e| &e.digest == advisory_hash)
    }

    /// The errata of the certified prefix, in log order.
    pub fn errata(&self) -> &[crate::state::ErratumRecord] {
        &self.state.errata
    }

    /// Issuer revocations of the certified prefix that are waiting out their delay.
    pub fn pending_revocations(&self) -> &[crate::state::PendingRevocation] {
        &self.state.pending_revocations
    }

    /// True when `key` is an advisory issuer in force.
    pub fn is_advisory_issuer_in_force(&self, key: &[u8]) -> bool {
        self.advisory_issuers_in_force()
            .iter()
            .any(|d| d.key == key)
    }
}
