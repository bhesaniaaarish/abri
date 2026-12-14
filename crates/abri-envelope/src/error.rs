// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Error type of `abri-envelope`. Messages never contain secret bytes.

/// Errors raised by `abri-envelope`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An error from `abri-core` or from a strand.
    #[error(transparent)]
    Core(#[from] abri_core::Error),
    /// The input is malformed; the text is a fixed description.
    #[error("malformed envelope: {0}")]
    Format(&'static str),
    /// Authenticated decryption failed, or an AEAD layer failed.
    #[error("authentication failed")]
    Aead,
    /// The data key does not match the key commitment in the header.
    #[error("key commitment mismatch")]
    KeyCommitment,
    /// The decrypted plaintext does not match the plaintext commitment in the signed header.
    #[error("plaintext commitment mismatch")]
    PlaintextCommitment,
    /// The open-time or seal-time policy check refused the operation.
    #[error("refused by policy: {0}")]
    Policy(String),
    /// No wrap in the record is addressed to this recipient.
    #[error("no wrap for this recipient")]
    NoWrap,
    /// The wrap is woven under a relationship secret and the opener supplied none: the
    /// relationship secret is not installed.
    #[error("the relationship secret of the wrap is not installed")]
    NoSecret,
    /// The wrap locator does not resolve under the given relationship root to the given epoch.
    #[error("the wrap locator does not match the relationship secret")]
    Locator,
    /// The caller supplied inconsistent or unusable arguments; fixed description.
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
    /// A hop-by-hop re-wrap that carries the masked payload was asked for a record whose pad is
    /// derived from the relationship secret: the next recipient could not derive the same pad.
    /// Seal to the ingress with an independent pad secret shared end to end, or use the
    /// re-wrap that re-masks (which needs the pad base).
    #[error("a record masked under a relationship pad cannot be carried to another recipient")]
    PadNotCarriable,
    /// A stream message repeats a sequence number or falls behind the replay window.
    #[error("replayed or stale stream message")]
    Replay,
    /// A stream message is further ahead of the replay window than the window limits allow.
    #[error("stream message too far ahead of the replay window")]
    SeqTooFar,
    /// The stream sequence space is exhausted.
    #[error("stream sequence exhausted")]
    SequenceExhausted,
    /// A stream window reached its message or byte limit and must be replaced by a new window.
    #[error("stream window limit reached: {0}")]
    WindowExhausted(&'static str),
    /// A stream window is older than its age limit and must be replaced by a new window.
    #[error("stream window expired")]
    WindowExpired,
    /// The relationship secret would have to advance more than `MAX_EPOCH_AHEAD` epochs.
    #[error("the requested epoch is too far ahead of the relationship secret")]
    EpochTooFar,
    /// A replay store failed (for example a shared or persistent store); fixed description.
    #[error("replay store failure: {0}")]
    Store(&'static str),
    /// Reading the input or writing the output of a streamed seal or open failed; the text is
    /// the kind of the operating system error.
    #[error("input or output error: {0}")]
    Io(String),
    /// A streamed seal or open would exceed the plaintext limit that the caller set.
    #[error("the stream is longer than the configured maximum")]
    TooLarge,
    /// A staging sink refused more plaintext because its buffer limit is reached.
    #[error("the plaintext is longer than the buffer of the staging sink")]
    BufferFull,
    /// The operating system random number generator failed.
    #[error("operating system randomness is unavailable")]
    Random,
}

/// Result type that uses [`Error`].
pub type Result<T> = core::result::Result<T, Error>;
