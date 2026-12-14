// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Key event log of break-survivable cryptography (working name `abri`).
//!
//! A controller keeps an append-only log of events:
//!
//! * inception, which fixes the first authority key, the primary and reserve lifeboat
//!   commitments, the witness set, the witness period `P`, the checkpoint validity `V`
//!   (`0 < P < V`) and the reserve delay `D` (at least two);
//! * delegation of delegate keys and advisory-issuer keys, certification of bundles by
//!   fingerprint, revocation of a certified bundle or a delegation, rotation of the witness
//!   set (refused while a reserve escape is pending, cancelled by any escape before it takes
//!   effect) and advisory heads (one per advisory sequence number), all signed by the current
//!   authority key (`abri_sig::AuthorityComposite` in practice);
//! * primary escape: reveals the lifeboat encoding `X`, whose dual commitment
//!   `C = SHA3-512(X) || SHA-512(X)` is in the log, carries the escape statement signature
//!   made by the one-time LMS key at the lifeboat ceremony, and is authorised by the committed
//!   successor authority key, which becomes the authority key; it publishes the next primary
//!   and reserve commitments, takes effect at once and cancels a pending reserve escape;
//! * reserve escape: the same through the reserve lifeboat, but it takes effect only `D`
//!   certified checkpoints after the first certified checkpoint that covers it, and carries
//!   the fresh primary commitment that restores the primary chain when it does.
//!
//! An escape that takes effect revokes every earlier delegation, advisory-issuer key and
//! bundle, and cancels a pending witness rotation. Positions are allocated deterministically
//! and every other value is rejected; all counters use checked arithmetic.
//!
//! The lifeboat ceremony ([`LifeboatKeys`], [`Lifeboat`]) generates a successor authority key
//! with a hash-based component and a one-time LMS key, commits to both, and later signs the
//! escape statement exactly once with the LMS key, which is then destroyed; the statement
//! depends on no log state, so an escape that loses a race is re-signed by the successor key
//! alone and no one-time key ever signs twice.
//!
//! Checkpoints are cosigned by `w = 2f + 1` of `W = 3f + 1` distinct witnesses with their
//! time readings; the certified time is the median, bounded by a permitted skew. Honest
//! witnesses follow the cadence rule (one checkpoint per period `P`, only near their own
//! clock, only with validity `V`), and verifiers reject certificates that break it. An honest
//! witness signs one body per number, so no two conflicting checkpoints certify while at most
//! `f` witnesses are faulty. Relying parties act only on the certified prefix
//! ([`CertifiedState`]) and judge staleness from the local time of receipt.
//!
//! The rules live in [`KelState`] without any cryptography, so that the exhaustive bounded
//! model check in this crate's tests explores the real transition code. The
//! matching TLA+ specification is in `docs/formal/Kel.tla` (workspace root).
//!
//! The crate performs no network access, contains no unsafe code and draws randomness only
//! from the operating system (through `abri-sig` and `abri-core`).
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod alert;
pub mod certified;
pub mod checkpoint;
pub mod error;
pub mod event;
pub mod kel;
pub mod labels;
pub mod lifeboat;
pub mod scheme;
pub mod state;
pub mod types;

#[cfg(test)]
mod model;
#[cfg(test)]
mod tests;

pub use alert::KelAlert;
pub use certified::CertifiedState;
pub use checkpoint::{
    cosign_message, sign_cosignature, Certificate, Certified, CheckpointBody, Clock, Cosignature,
    FileGuardStore, GuardStore, ManualClock, SystemClock, Witness, WitnessGuard,
};
pub use error::{KelError, Result};
pub use event::{
    escape_statement, EscapeBody, Event, EventBody, Inception, LifeboatReveal, RevocationTarget,
    SignedEvent,
};
pub use kel::{Entry, Kel};
pub use lifeboat::{Lifeboat, LifeboatKeys};
pub use scheme::KelScheme;
pub use state::{
    AdvisoryHead, BundleRecord, CheckpointEffects, Delegation, ErratumRecord, KelState,
    PendingReserve, PendingRevocation, PendingRotation,
};
pub use types::{
    check_families, escape_positions, BundleKind, Cadence, Chain, Commitment, ControllerId,
    DelegationKind, FamilyList, LifeboatCommit, Position, WitnessConfig, CLOCK_TOLERANCE_SECS,
    COMMITMENT_LEN, DEFAULT_ISSUER_FLOOR, INCEPTION_POSITIONS, MIN_RESERVE_DELAY,
};
