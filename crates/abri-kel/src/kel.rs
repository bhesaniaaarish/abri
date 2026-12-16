// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The verified key event log.
//!
//! [`Kel`] couples a [`KelState`] with signature verification. Appends are transactional: an
//! entry that fails any check leaves the log unchanged. Relying parties act only on
//! [`Kel::certified`], the state of the prefix covered by the newest certified checkpoint;
//! [`Kel::tentative_state`] includes the uncertified suffix and serves only to build and check
//! appends.
//!
//! Signature rules:
//!
//! * inception, delegation, bundle certification, revocation, witness rotation and advisory
//!   head: the authority signature of the key in force (the new key at inception) verifies
//!   over the event digest;
//! * escape: the cheap state rules run first (current position, encoding `X` matching both
//!   commitment halves, controller binding, allocated next positions, diversity rule and the
//!   log scheme's family list); then the ceremony LMS signature must verify under the revealed
//!   LMS key over the escape statement `S`, which no log state enters; and the committed
//!   successor key must sign the event digest, which covers `seq` and `prev`. The old
//!   authority key plays no part, because an escape assumes it is lost;
//! * checkpoint: the body must be the next checkpoint of the log with validity `V`, the
//!   certificate must verify against the witness set in force (the outgoing set when a
//!   rotation takes effect at this checkpoint), and its certified time must be at least `P`
//!   after the previous certified time.

use std::sync::Arc;

use abri_core::SigComponent;
use abri_sig::LmsOneTime;

use crate::alert::KelAlert;
use crate::certified::CertifiedState;
use crate::checkpoint::{Certificate, Certified, CheckpointBody};
use crate::error::{KelError, Result};
use crate::event::{Event, EventBody, SignedEvent};
use crate::labels;
use crate::scheme::KelScheme;
use crate::state::{CheckpointEffects, KelState};
use crate::types::{ControllerId, LifeboatCommit, DEFAULT_ISSUER_FLOOR, DIGEST_LEN};

/// An entry of the log: an event or a certified checkpoint.
///
/// Escape and inception events hold lifeboat commitments inline, so the event variant is
/// several hundred bytes larger than the checkpoint variant; entries are kept once per log
/// entry, so boxing would only add an allocation per event.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A signed event.
    Event(SignedEvent),
    /// A checkpoint certificate covering every event so far.
    Checkpoint(Certificate),
}

/// A verified key event log of one controller.
#[derive(Clone)]
pub struct Kel {
    scheme: Arc<dyn KelScheme>,
    state: KelState,
    entries: Vec<Entry>,
    certified: Option<CertifiedState>,
    alerts: Vec<KelAlert>,
}

impl core::fmt::Debug for Kel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Kel")
            .field("generation", &self.state.generation)
            .field("events", &self.state.event_count)
            .field("checkpoints", &self.state.checkpoints)
            .finish_non_exhaustive()
    }
}

impl Kel {
    /// Checks that a published commitment names the component algorithms of this log's
    /// scheme, so that the successor key it commits can be verified here.
    fn check_scheme_families(&self, c: &LifeboatCommit) -> Result<()> {
        check_scheme_families(self.scheme.as_ref(), c)
    }

    /// Starts a log from a signed inception event. The controller identifier is the dual
    /// digest of the inception event.
    ///
    /// # Errors
    ///
    /// Fails when the event is not a well-formed, correctly signed inception whose lifeboat
    /// family lists match the scheme.
    pub fn incept(scheme: Arc<dyn KelScheme>, signed: SignedEvent) -> Result<Self> {
        let ev = &signed.event;
        let EventBody::Inception(inc) = &ev.body else {
            return Err(KelError::InvalidInception(
                "first event must be an inception",
            ));
        };
        if ev.controller != ControllerId::ZERO || ev.seq != 0 || ev.prev != [0u8; DIGEST_LEN] {
            return Err(KelError::InvalidInception(
                "inception position fields must be zero",
            ));
        }
        if !signed.escape_signature.is_empty() {
            return Err(KelError::InvalidInception("unexpected escape signature"));
        }
        let digest = ev.digest();
        let state = KelState::incept(ev.controller_id(), digest, inc)?;
        check_scheme_families(scheme.as_ref(), &inc.primary)?;
        check_scheme_families(scheme.as_ref(), &inc.reserve)?;
        scheme
            .verify(
                &inc.authority,
                &digest,
                &signed.signature,
                labels::EVENT.as_bytes(),
            )
            .map_err(|_| KelError::BadSignature("inception"))?;
        Ok(Self {
            scheme,
            state,
            entries: vec![Entry::Event(signed)],
            certified: None,
            alerts: Vec::new(),
        })
    }

    /// Rebuilds and verifies a log from its entries. Every checkpoint is recorded as received
    /// at local time `received_at`.
    ///
    /// # Errors
    ///
    /// Fails at the first entry that does not verify.
    pub fn replay(scheme: Arc<dyn KelScheme>, entries: &[Entry], received_at: u64) -> Result<Self> {
        let mut it = entries.iter();
        let Some(Entry::Event(first)) = it.next() else {
            return Err(KelError::InvalidInception(
                "log must start with an inception",
            ));
        };
        let mut kel = Kel::incept(scheme, first.clone())?;
        for e in it {
            match e {
                Entry::Event(s) => kel.append_event(s.clone())?,
                Entry::Checkpoint(c) => {
                    kel.append_checkpoint(c.clone(), received_at)?;
                }
            }
        }
        Ok(kel)
    }

    /// The state after every appended event, certified or not. It serves to build and check
    /// appends; relying parties use [`Kel::certified`].
    pub fn tentative_state(&self) -> &KelState {
        &self.state
    }

    /// The state of the certified prefix, or `None` before the first certified checkpoint.
    pub fn certified(&self) -> Option<&CertifiedState> {
        self.certified.as_ref()
    }

    /// The controller identifier.
    pub fn controller(&self) -> ControllerId {
        self.state.controller
    }

    /// All entries in order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The most recent certified checkpoint, if any.
    pub fn latest_certified(&self) -> Option<&Certified> {
        self.certified.as_ref().map(CertifiedState::checkpoint)
    }

    /// True when a certified checkpoint exists and is fresh at local time `now` (see
    /// [`CertifiedState::is_fresh`]). Senders use this for the no-network freshness rule.
    pub fn is_fresh(&self, now: u64) -> bool {
        self.certified.as_ref().is_some_and(|c| c.is_fresh(now))
    }

    /// Builds the next event of this log around `body`.
    pub fn next_event(&self, body: EventBody) -> Event {
        Event {
            controller: self.state.controller,
            seq: self.state.event_count,
            prev: self.state.head,
            body,
        }
    }

    /// Builds the body of the next checkpoint, covering every event so far, with the validity
    /// `V` fixed at inception.
    pub fn next_checkpoint_body(&self) -> CheckpointBody {
        CheckpointBody {
            controller: self.state.controller,
            number: self.state.checkpoints.saturating_add(1),
            prev: self
                .latest_certified()
                .map_or([0u8; DIGEST_LEN], |c| c.digest),
            event_count: self.state.event_count,
            head: self.state.head,
            validity_secs: self.state.cadence.validity_secs,
        }
    }

    /// Checks that `body` is exactly the next checkpoint of this log: controller, number,
    /// previous checkpoint digest, event count, head (so it extends the head of the previous
    /// checkpoint) and the validity `V`.
    ///
    /// # Errors
    ///
    /// [`KelError::WrongController`], [`KelError::CheckpointMismatch`] naming the first field
    /// that differs, or [`KelError::ValidityMismatch`].
    pub fn check_body(&self, body: &CheckpointBody) -> Result<()> {
        if body.controller != self.state.controller {
            return Err(KelError::WrongController);
        }
        let want = self.next_checkpoint_body();
        if self.state.checkpoints == u64::MAX || body.number != want.number {
            return Err(KelError::CheckpointMismatch(
                "checkpoint number is not the next",
            ));
        }
        if body.prev != want.prev {
            return Err(KelError::CheckpointMismatch(
                "previous checkpoint digest differs",
            ));
        }
        if body.event_count != want.event_count || body.head != want.head {
            return Err(KelError::CheckpointMismatch(
                "checkpoint does not cover the log head",
            ));
        }
        if body.validity_secs != want.validity_secs {
            return Err(KelError::ValidityMismatch);
        }
        Ok(())
    }

    /// Verifies and appends an event to the pending suffix.
    ///
    /// # Errors
    ///
    /// Fails, leaving the log unchanged, when the event is not the next event of this
    /// controller, a rule of [`KelState`] is violated or a signature does not verify.
    pub fn append_event(&mut self, signed: SignedEvent) -> Result<()> {
        let ev = &signed.event;
        if ev.controller != self.state.controller {
            return Err(KelError::WrongController);
        }
        if ev.seq != self.state.event_count {
            return Err(KelError::BadSequence {
                expected: self.state.event_count,
                actual: ev.seq,
            });
        }
        if ev.prev != self.state.head {
            return Err(KelError::BadPrevious);
        }
        let digest = ev.digest();
        let mut next = self.state.clone();
        match &ev.body {
            EventBody::Inception(_) => {
                return Err(KelError::InvalidEvent("inception only starts a log"));
            }
            EventBody::PrimaryEscape(esc) | EventBody::ReserveEscape(esc) => {
                if matches!(ev.body, EventBody::PrimaryEscape(_)) {
                    next.apply_primary_escape(digest, esc)?;
                } else {
                    next.apply_reserve_escape(digest, esc)?;
                }
                self.check_scheme_families(&esc.next_primary)?;
                self.check_scheme_families(&esc.next_reserve)?;
                LmsOneTime
                    .verify(
                        &esc.reveal.lms_key,
                        &esc.statement(self.state.controller),
                        &signed.escape_signature,
                        b"",
                    )
                    .map_err(|_| KelError::BadEscapeSignature)?;
                self.scheme
                    .verify(
                        &esc.reveal.successor,
                        &digest,
                        &signed.signature,
                        labels::POSSESSION.as_bytes(),
                    )
                    .map_err(|_| KelError::BadSignature("successor authorisation"))?;
            }
            body => {
                if !signed.escape_signature.is_empty() {
                    return Err(KelError::InvalidEvent("unexpected escape signature"));
                }
                match body {
                    EventBody::Delegation { kind, key, scope } => {
                        next.apply_delegation(digest, *kind, key, scope)?;
                    }
                    EventBody::BundleCertification {
                        fingerprint,
                        kind,
                        valid_until,
                    } => {
                        next.apply_bundle_certification(digest, fingerprint, *kind, *valid_until)?;
                    }
                    EventBody::Revocation(target) => {
                        next.apply_revocation(digest, target)?;
                    }
                    EventBody::WitnessRotation(w) => {
                        next.apply_witness_rotation(digest, w)?;
                    }
                    EventBody::AdvisoryHead { seq, digest: head } => {
                        next.apply_advisory_head(digest, *seq, head)?;
                    }
                    EventBody::Erratum { seq, digest: head } => {
                        next.apply_erratum(digest, *seq, head)?;
                    }
                    EventBody::Inception(_)
                    | EventBody::PrimaryEscape(_)
                    | EventBody::ReserveEscape(_) => {
                        unreachable!("handled above")
                    }
                }
                self.scheme
                    .verify(
                        &self.state.authority,
                        &digest,
                        &signed.signature,
                        labels::EVENT.as_bytes(),
                    )
                    .map_err(|_| KelError::BadSignature("authority"))?;
            }
        }
        self.raise_event_alerts(&next, &signed.event);
        self.state = next;
        self.entries.push(Entry::Event(signed));
        Ok(())
    }

    /// Raises the alerts of `event`, which moved the state from `self.state` to `next`.
    fn raise_event_alerts(&mut self, next: &KelState, event: &Event) {
        let before = &self.state;
        if before.pending_rotation.is_none() {
            if let Some(r) = &next.pending_rotation {
                self.alerts
                    .push(KelAlert::WitnessSetChangePending { seq: r.seq });
            }
        } else if next.pending_rotation.is_none()
            && matches!(
                event.body,
                EventBody::PrimaryEscape(_) | EventBody::ReserveEscape(_)
            )
        {
            self.alerts.push(KelAlert::WitnessSetChangeCancelled);
        }
        if matches!(event.body, EventBody::ReserveEscape(_)) {
            self.alerts
                .push(KelAlert::ReserveEscapePending { seq: event.seq });
        }
        if next.pending_revocations.len() > before.pending_revocations.len() {
            if let Some(r) = next.pending_revocations.last() {
                self.alerts
                    .push(KelAlert::IssuerRevocationDelayed { target: r.target });
            }
        } else if !before.pending_revocations.is_empty() && next.pending_revocations.is_empty() {
            self.alerts.push(KelAlert::IssuerRevocationCancelled {
                count: before.pending_revocations.len(),
            });
        }
        if let EventBody::Erratum { seq, .. } = &event.body {
            self.alerts
                .push(KelAlert::ErratumLogged { advisory_seq: *seq });
        }
    }

    /// Returns the alerts raised since the last call and clears them. Replaying a log raises
    /// its alerts again.
    pub fn drain_alerts(&mut self) -> Vec<KelAlert> {
        core::mem::take(&mut self.alerts)
    }

    /// Sets the floor of the advisory issuers in force (default
    /// [`crate::types::DEFAULT_ISSUER_FLOOR`]), for a log that has had no event after its
    /// inception. The floor bounds the advisory threshold from below and decides when an
    /// issuer revocation is delayed.
    ///
    /// # Errors
    ///
    /// Fails for a floor below [`crate::types::DEFAULT_ISSUER_FLOOR`] (use
    /// [`Kel::with_weak_issuer_floor`] for a lab or test log), and once the log holds an event
    /// after its inception.
    pub fn with_issuer_floor(self, floor: usize) -> Result<Self> {
        if floor < DEFAULT_ISSUER_FLOOR {
            return Err(KelError::InvalidEvent(
                "an issuer floor below 3 needs with_weak_issuer_floor",
            ));
        }
        self.set_issuer_floor(floor)
    }

    /// Sets an issuer floor below [`crate::types::DEFAULT_ISSUER_FLOOR`]. Lab and test use
    /// only: a floor of 0 or 1 lets a single issuer be the whole advisory quorum and disables
    /// the delayed revocation of the last issuers; the caller reports the weaker setting.
    ///
    /// # Errors
    ///
    /// Fails once the log holds an event after its inception.
    pub fn with_weak_issuer_floor(self, floor: usize) -> Result<Self> {
        self.set_issuer_floor(floor)
    }

    fn set_issuer_floor(mut self, floor: usize) -> Result<Self> {
        if self.state.event_count != 1 {
            return Err(KelError::InvalidEvent(
                "the issuer floor is set before the first event",
            ));
        }
        self.state.issuer_floor = floor;
        Ok(self)
    }

    /// Verifies and appends a checkpoint certificate received at local time `received_at`,
    /// making every event so far certified. Returns what the checkpoint changed.
    ///
    /// # Errors
    ///
    /// Fails, leaving the log unchanged, when the body is not the next checkpoint of this
    /// log, its validity is not `V`, the certificate does not verify against the witness set
    /// in force, or the certified time is less than `P` after the previous certified time.
    pub fn append_checkpoint(
        &mut self,
        cert: Certificate,
        received_at: u64,
    ) -> Result<CheckpointEffects> {
        self.check_body(&cert.body)?;
        if !crate::scheme::has_post_quantum_component(&self.scheme.components()) {
            return Err(KelError::WitnessNotPostQuantum);
        }
        let certified = cert.verify(self.scheme.as_ref(), &self.state.witnesses)?;
        let mut next = self.state.clone();
        let effects = next.apply_checkpoint(
            cert.body.number,
            cert.body.event_count,
            &cert.body.head,
            certified.time,
            cert.body.validity_secs,
        )?;
        if effects.witnesses_rotated {
            self.alerts.push(KelAlert::WitnessSetChanged {
                checkpoint: cert.body.number,
            });
        }
        if effects.revocations_matured {
            self.alerts.push(KelAlert::IssuerRevocationMatured {
                checkpoint: cert.body.number,
            });
        }
        self.certified = Some(CertifiedState::new(next.clone(), certified, received_at));
        self.state = next;
        self.entries.push(Entry::Checkpoint(cert));
        Ok(effects)
    }
}

fn check_scheme_families(scheme: &dyn KelScheme, c: &LifeboatCommit) -> Result<()> {
    if c.families != scheme.components() {
        return Err(KelError::NotDiverse(
            "family list differs from the components of the log scheme",
        ));
    }
    Ok(())
}
