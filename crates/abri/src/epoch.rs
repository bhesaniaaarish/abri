// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The ratchet window of a relationship secret and the stepping cadence of the sender.
//!
//! The receiver keeps the last `K` epochs (default [`DEFAULT_RETAINED_EPOCHS`]) beside the
//! committed one, so an envelope that a lagging sender sealed into a recent epoch still opens.
//! An epoch is erased only when it is older than the window **and** past its transit deadline
//! (the time that an envelope sealed into it may still be in flight); no epoch more than
//! [`MAX_EPOCH_BEHIND`] behind the committed one is ever kept, whatever the deadline says.
//!
//! One authenticated envelope advances the committed epoch by at most [`MAX_COMMIT_STEP`], and
//! at most once per [`MIN_COMMIT_INTERVAL_SECS`], so a holder of the relationship secret (the
//! peer, or a switch in the middle) that seals at the largest distance walks the receiver away
//! from an honest sender at a bounded, detectable pace, and the window still covers the honest
//! sender while it does. The sender steps by [`SenderCadence`]: at most one epoch per
//! [`DEFAULT_STEP_PERIOD_SECS`], on the first seal after the period (never on a clock of its
//! own), and never to an epoch more than `K - 1` ahead of the newest epoch that the receiver is
//! known to hold, so it cannot seal into an epoch that the receiver has already erased or will
//! not reach. A signed resynchronization event is not part of this design (see the roadmap in
//! the white paper); a receiver that is further behind than the window is re-provisioned over
//! the dual-control channel.
//!
//! The retained epochs are held in memory with the secret, and persisted with it: identity file
//! version 4 stores the window (keep, transit deadline, last commit and every retained epoch),
//! and a key store writes the same window next to the 152-byte secret. A restart therefore
//! keeps the records of the last epochs openable. The portable 152-byte exchange form of a
//! secret carries no window. Neither file detects that a whole older copy was restored; see
//! `Identity::epoch_checkpoint`.

use std::collections::VecDeque;

use abri_core::KeyPair;

use crate::error::{Error, Result};

/// Number of earlier epochs that a receiver retains by default.
pub const DEFAULT_RETAINED_EPOCHS: usize = 8;

/// Largest distance behind the committed epoch at which any epoch is kept or opened,
/// whatever the transit deadline says. It is also the largest retention that can be set.
pub const MAX_EPOCH_BEHIND: u64 = 32;

/// The bound that the window enforces: [`MAX_EPOCH_BEHIND`], or no bound under the TEST-ONLY
/// mutant R22.
#[cfg(feature = "mutants")]
pub(crate) fn max_behind() -> u64 {
    if abri_core::mutant::is(abri_core::mutant::Mutant::R22EpochWindow) {
        u64::MAX
    } else {
        MAX_EPOCH_BEHIND
    }
}

/// The bound that the window enforces: [`MAX_EPOCH_BEHIND`].
#[cfg(not(feature = "mutants"))]
#[inline]
pub(crate) const fn max_behind() -> u64 {
    MAX_EPOCH_BEHIND
}

/// Largest number of epochs that one authenticated envelope advances the committed epoch.
pub const MAX_COMMIT_STEP: u64 = 2;

/// Default transit deadline of an epoch, in seconds from the moment it was superseded: an
/// envelope sealed into it may still be in flight for this long.
pub const DEFAULT_TRANSIT_SECS: u64 = 86_400;

/// Default period of the sender's stepping cadence, in seconds.
pub const DEFAULT_STEP_PERIOD_SECS: u64 = 86_400;

/// Smallest time between two commits that advance the committed epoch, in seconds.
pub const MIN_COMMIT_INTERVAL_SECS: u64 = DEFAULT_STEP_PERIOD_SECS / 2;

/// One superseded epoch.
#[derive(Clone)]
struct Retained {
    epoch: u64,
    pair: KeyPair,
    superseded_at: u64,
}

/// The persisted form of a [`RatchetWindow`].
pub(crate) struct WindowState {
    pub(crate) keep: u64,
    pub(crate) transit_secs: u64,
    pub(crate) last_commit_at: u64,
    pub(crate) retained: Vec<(u64, KeyPair, u64)>,
}

/// The retained epochs of one relationship secret.
#[derive(Clone)]
pub(crate) struct RatchetWindow {
    retained: VecDeque<Retained>,
    keep: usize,
    transit_secs: u64,
    last_commit_at: Option<u64>,
}

impl Default for RatchetWindow {
    fn default() -> Self {
        Self {
            retained: VecDeque::new(),
            keep: DEFAULT_RETAINED_EPOCHS,
            transit_secs: DEFAULT_TRANSIT_SECS,
            last_commit_at: None,
        }
    }
}

impl RatchetWindow {
    pub(crate) fn configure(&mut self, keep: usize, transit_secs: u64) {
        self.keep = keep.min(max_behind() as usize);
        self.transit_secs = transit_secs;
    }

    /// Erases every epoch that is outside the window and past its deadline, and every epoch
    /// more than [`MAX_EPOCH_BEHIND`] behind `committed`.
    pub(crate) fn prune(&mut self, committed: u64, now: u64) {
        let (keep, transit) = (self.keep as u64, self.transit_secs);
        self.retained.retain(|r| {
            let behind = committed.saturating_sub(r.epoch);
            behind <= max_behind()
                && (behind <= keep || now < r.superseded_at.saturating_add(transit))
        });
    }

    /// The pair of `epoch`, when it is retained and still servable at `now`.
    pub(crate) fn get(&self, epoch: u64, committed: u64, now: u64) -> Option<&KeyPair> {
        let behind = committed.checked_sub(epoch)?;
        if behind == 0 || behind > max_behind() {
            return None;
        }
        self.retained
            .iter()
            .find(|r| r.epoch == epoch)
            .filter(|r| {
                behind <= self.keep as u64
                    || now < r.superseded_at.saturating_add(self.transit_secs)
            })
            .map(|r| &r.pair)
    }

    pub(crate) fn push(&mut self, epoch: u64, pair: KeyPair, now: u64) {
        self.retained.push_back(Retained {
            epoch,
            pair,
            superseded_at: now,
        });
    }

    pub(crate) fn clear(&mut self) {
        self.retained.clear();
        self.last_commit_at = None;
    }

    pub(crate) fn may_commit(&self, now: u64) -> bool {
        self.last_commit_at
            .is_none_or(|t| now >= t.saturating_add(MIN_COMMIT_INTERVAL_SECS))
    }

    pub(crate) fn committed_at(&mut self, now: u64) {
        self.last_commit_at = Some(now);
    }

    pub(crate) fn epochs(&self) -> Vec<u64> {
        self.retained.iter().map(|r| r.epoch).collect()
    }

    /// The window as it is persisted with an identity: the retention settings, the time of the
    /// last commit (`u64::MAX` when none) and every retained epoch with its secret and the time
    /// it was superseded.
    pub(crate) fn export(&self) -> WindowState {
        WindowState {
            keep: self.keep as u64,
            transit_secs: self.transit_secs,
            last_commit_at: self.last_commit_at.unwrap_or(u64::MAX),
            retained: self
                .retained
                .iter()
                .map(|r| (r.epoch, r.pair.clone(), r.superseded_at))
                .collect(),
        }
    }

    /// Rebuilds a window from a persisted state; the retained epochs are the ones that were
    /// present when the identity was saved, so a restart does not erase the transit window.
    pub(crate) fn import(state: WindowState) -> Self {
        let mut w = Self::default();
        w.configure(
            usize::try_from(state.keep).unwrap_or(usize::MAX),
            state.transit_secs,
        );
        w.last_commit_at = (state.last_commit_at != u64::MAX).then_some(state.last_commit_at);
        for (epoch, pair, superseded_at) in state.retained {
            w.retained.push_back(Retained {
                epoch,
                pair,
                superseded_at,
            });
        }
        w
    }
}

/// What [`crate::SecretStrand::commit_epoch`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochCommit {
    /// The opened epoch is not ahead of the committed one: nothing changed.
    Unchanged,
    /// The committed epoch moved from `from` to `to`, at most [`MAX_COMMIT_STEP`] epochs;
    /// `behind` is how many epochs the opened envelope is still ahead of `to`.
    Committed {
        /// Committed epoch before.
        from: u64,
        /// Committed epoch after.
        to: u64,
        /// Epochs between `to` and the opened envelope's epoch.
        behind: u64,
    },
    /// The previous commit is less than [`MIN_COMMIT_INTERVAL_SECS`] old: the envelope was
    /// opened and the committed epoch stays.
    Deferred,
}

/// The stepping cadence of a sender.
///
/// The sender steps its secret by one epoch on the first seal after `period_secs` since its
/// last step, and never to an epoch more than `max_ahead` beyond the newest epoch that the
/// receiver is known to hold ([`SenderCadence::acknowledge`]). A sender that has not heard from
/// the receiver stays within `max_ahead` of the provisioning epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenderCadence {
    period_secs: u64,
    max_ahead: u64,
    last_step_at: u64,
    acknowledged: u64,
}

impl SenderCadence {
    /// Starts a cadence at `epoch` (the provisioning epoch, which the receiver holds) and time
    /// `now`, with the default period and a distance of [`DEFAULT_RETAINED_EPOCHS`] minus one.
    pub fn new(epoch: u64, now: u64) -> Self {
        Self {
            period_secs: DEFAULT_STEP_PERIOD_SECS,
            max_ahead: DEFAULT_RETAINED_EPOCHS as u64 - 1,
            last_step_at: now,
            acknowledged: epoch,
        }
    }

    /// Sets the period (at least one second) and the largest distance ahead of the
    /// acknowledged epoch (at most `MAX_EPOCH_BEHIND - 1`). A shorter period or a larger
    /// distance is a weaker setting.
    pub fn with_limits(mut self, period_secs: u64, max_ahead: u64) -> Self {
        self.period_secs = period_secs.max(1);
        self.max_ahead = max_ahead.min(MAX_EPOCH_BEHIND - 1);
        self
    }

    /// Records that the receiver holds `epoch` (it sent an envelope that names it, or an
    /// operator confirmed it).
    pub fn acknowledge(&mut self, epoch: u64) {
        self.acknowledged = self.acknowledged.max(epoch);
    }

    /// The newest epoch that the receiver is known to hold.
    pub fn acknowledged(&self) -> u64 {
        self.acknowledged
    }

    /// True when a seal at `now` steps the secret: the period has passed.
    pub fn is_due(&self, now: u64) -> bool {
        now >= self.last_step_at.saturating_add(self.period_secs)
    }

    /// Fails when sealing into `epoch` would target an epoch that the receiver may already
    /// have erased or may never reach: more than `max_ahead` beyond the acknowledged epoch.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EpochTooFar`].
    pub fn check_seal(&self, epoch: u64) -> Result<()> {
        if epoch > self.acknowledged.saturating_add(self.max_ahead) {
            return Err(Error::EpochTooFar);
        }
        Ok(())
    }

    /// Steps `secret` by one epoch when a step is due at `now` and the distance allows it, and
    /// returns whether it stepped. Call it once before each seal.
    ///
    /// # Errors
    ///
    /// Returns an error when the epoch counter would overflow.
    pub fn step(
        &mut self,
        secret: &mut crate::SecretStrand,
        context: &[u8],
        now: u64,
    ) -> Result<bool> {
        if !self.is_due(now) || self.check_seal(secret.epoch().saturating_add(1)).is_err() {
            return Ok(false);
        }
        secret.advance(context)?;
        self.last_step_at = now;
        Ok(true)
    }
}
