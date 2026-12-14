// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Errors of the key event log. Messages are fixed descriptions and never carry key material.

/// Errors raised while building, verifying or replaying a key event log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KelError {
    /// A field failed strict decoding or a primitive reported an error.
    #[error("encoding or primitive error: {0}")]
    Core(#[from] abri_core::Error),
    /// The inception event is malformed.
    #[error("invalid inception: {0}")]
    InvalidInception(&'static str),
    /// The event belongs to another controller.
    #[error("event belongs to a different controller")]
    WrongController,
    /// The sequence number is not the next one.
    #[error("bad sequence number: expected {expected}, got {actual}")]
    BadSequence {
        /// Sequence number the log expects.
        expected: u64,
        /// Sequence number carried by the event.
        actual: u64,
    },
    /// The event does not chain to the head of the log.
    #[error("event does not extend the log head")]
    BadPrevious,
    /// An authority signature did not verify.
    #[error("authority signature did not verify: {0}")]
    BadSignature(&'static str),
    /// The sealed one-time escape signature did not verify.
    #[error("escape signature did not verify")]
    BadEscapeSignature,
    /// The revealed lifeboat key does not hash to the committed value.
    #[error("revealed lifeboat key does not match its commitment")]
    CommitmentMismatch,
    /// The escape names a lifeboat position that is not the current one (replayed or used).
    #[error("lifeboat position is not the current position")]
    StalePosition,
    /// A newly published lifeboat position differs from the deterministic allocation.
    #[error("lifeboat position differs from the allocated position")]
    UnexpectedPosition,
    /// A counter or the generation would overflow.
    #[error("{0} exhausted")]
    Exhausted(&'static str),
    /// A lifeboat family list fails the diversity rule or differs from the scheme.
    #[error("lifeboat families not acceptable: {0}")]
    NotDiverse(&'static str),
    /// A reserve escape is already waiting out its delay.
    #[error("a reserve escape is already pending")]
    ReservePending,
    /// A witness-set rotation is already waiting out its delay.
    #[error("a witness-set rotation is already pending")]
    RotationPending,
    /// The witness set is malformed.
    #[error("invalid witness set: {0}")]
    InvalidWitnessSet(&'static str),
    /// A cosignature names a witness outside the set.
    #[error("cosignature names unknown witness {0}")]
    UnknownWitness(u32),
    /// A witness appears twice, or the witness indices are not strictly increasing.
    #[error("duplicate or unordered witness cosignature")]
    DuplicateWitness,
    /// The signature scheme that verifies witness cosignatures has no post-quantum component, so
    /// a quorum position could be satisfied by a classical signature alone.
    #[error("witness cosignatures need a post-quantum component")]
    WitnessNotPostQuantum,
    /// Fewer than w = 2f + 1 valid cosignatures.
    #[error("quorum not reached: {have} of {need} cosignatures")]
    QuorumNotReached {
        /// Cosignatures present.
        have: usize,
        /// Cosignatures required.
        need: usize,
    },
    /// A cosigner time lies too far from the median.
    #[error("cosigner time exceeds the permitted skew")]
    SkewExceeded,
    /// The certified time is less than one witness period after the previous certified time
    /// (this includes a certified time that moves backward).
    #[error("certified time is less than one witness period after the previous one")]
    CadenceViolated,
    /// The checkpoint validity differs from the validity fixed at inception.
    #[error("checkpoint validity differs from the validity fixed at inception")]
    ValidityMismatch,
    /// A time or validity period overflowed.
    #[error("time value overflow")]
    TimeOverflow,
    /// The checkpoint does not extend the log.
    #[error("checkpoint inconsistent with the log: {0}")]
    CheckpointMismatch(&'static str),
    /// An honest witness refuses a second, different checkpoint for the same number.
    #[error("witness already signed a conflicting checkpoint")]
    WitnessConflict,
    /// An honest witness refuses to sign.
    #[error("witness refuses: {0}")]
    WitnessRefused(&'static str),
    /// The event body is not valid at this point.
    #[error("event not valid here: {0}")]
    InvalidEvent(&'static str),
    /// A witness guard could not be loaded or stored durably.
    #[error("witness guard storage: {0}")]
    GuardStore(&'static str),
}

/// Result type of this crate.
pub type Result<T> = core::result::Result<T, KelError>;
