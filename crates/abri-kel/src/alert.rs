// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Alerts that a log raises when a change of the trust base is announced, delayed, cancelled or
//! completed, so that an operator sees a thief at work inside the delay and can escape.

/// An alert raised by [`crate::Kel`]; drain them with [`crate::Kel::drain_alerts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KelAlert {
    /// A witness-set change was logged and waits out the reserve delay.
    WitnessSetChangePending {
        /// Sequence number of the rotation event.
        seq: u64,
    },
    /// A pending witness-set change was cancelled by an escape.
    WitnessSetChangeCancelled,
    /// A witness-set change took effect at a certified checkpoint.
    WitnessSetChanged {
        /// Number of the checkpoint at which it took effect.
        checkpoint: u64,
    },
    /// A reserve escape was logged and waits out the reserve delay.
    ReserveEscapePending {
        /// Sequence number of the escape event.
        seq: u64,
    },
    /// An issuer revocation that would go below the floor, or leave fewer issuers in force
    /// than the advisory threshold, was logged and waits out the reserve delay.
    IssuerRevocationDelayed {
        /// Sequence number of the revoked delegation.
        target: u64,
    },
    /// Delayed issuer revocations were cancelled by an escape.
    IssuerRevocationCancelled {
        /// Number of revocations cancelled.
        count: usize,
    },
    /// A delayed issuer revocation took effect at a certified checkpoint.
    IssuerRevocationMatured {
        /// Number of the checkpoint at which it took effect.
        checkpoint: u64,
    },
    /// An erratum withdrawing an advisory head was logged.
    ErratumLogged {
        /// Advisory sequence number of the withdrawn head.
        advisory_seq: u64,
    },
}
