// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Error type of `abri-ops`. Messages never contain secret bytes.

/// Errors raised by `abri-ops`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An error from `abri-core`, a strand or a signature scheme.
    #[error(transparent)]
    Core(#[from] abri_core::Error),
    /// An error from the envelope layer.
    #[error(transparent)]
    Envelope(#[from] abri_envelope::Error),
    /// An input is malformed; the text is a fixed description.
    #[error("malformed input: {0}")]
    Format(&'static str),
    /// The caller supplied inconsistent arguments; fixed description.
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
    /// A signature, digest, proof or chain check failed; fixed description.
    #[error("verification failed: {0}")]
    Verification(&'static str),
    /// The census ledger has no such envelope.
    #[error("envelope is not in the census")]
    UnknownEnvelope,
    /// The census ledger already holds this envelope.
    #[error("envelope is already in the census")]
    DuplicateEnvelope,
    /// The verifying key is not in the key ring.
    #[error("unknown authority key")]
    UnknownKey,
    /// The data object is needed to verify this evidence record.
    #[error("the data object is required to verify this evidence record")]
    DataRequired,
}

/// Result type that uses [`Error`].
pub type Result<T> = core::result::Result<T, Error>;
