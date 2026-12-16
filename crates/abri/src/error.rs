// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Error type of the facade. Messages never contain secret bytes.

use abri_core::AlgId;

/// Errors raised by the `abri` facade.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An error from `abri-core`, a strand or a signature scheme.
    #[error(transparent)]
    Core(#[from] abri_core::Error),
    /// An error from the envelope layer.
    #[error(transparent)]
    Envelope(#[from] abri_envelope::Error),
    /// A refusal by the algorithm policy.
    #[error(transparent)]
    Policy(#[from] abri_policy::PolicyError),
    /// An error from the lifecycle operations.
    #[error(transparent)]
    Ops(#[from] abri_ops::Error),
    /// An error from the key event log.
    #[error(transparent)]
    Kel(#[from] abri_kel::KelError),
    /// The trust anchor refuses: a bundle that is not certified, a key that is not an active
    /// delegation of the required scope, a stale anchor, a stamp time that no certified
    /// checkpoint covers, or lifeboat commitments that break the diversity rule; fixed
    /// description.
    #[error("refused by the trust anchor: {0}")]
    Anchor(&'static str),
    /// The policy is in worst-case authenticity mode (a production lattice or elliptic-curve
    /// algorithm is Compromised): operational composite signatures are neither made nor
    /// accepted; use an authority-composite key or the pairwise relationship secret.
    #[error("operational signatures are refused in worst-case authenticity mode")]
    OperationalRefused,
    /// The identity state is older than the external checkpoint: the file was restored from an
    /// earlier backup, or a relationship that the checkpoint names is missing.
    #[error("the identity state is older than the external checkpoint (rollback)")]
    Rollback,
    /// An input is malformed; the text is a fixed description.
    #[error("malformed input: {0}")]
    Format(&'static str),
    /// The caller supplied inconsistent arguments; fixed description.
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
    /// No recipient was given.
    #[error("no recipient")]
    NoRecipient,
    /// The peer bundle holds no public key for a strand that the policy requires.
    #[error("the peer bundle has no key for {0}")]
    MissingKey(AlgId),
    /// The identity holds no key for a strand that the envelope uses.
    #[error("the identity has no key for {0}")]
    MissingIdentityKey(AlgId),
    /// The identity has no relationship secret for the recipient identifier of the wrap.
    #[error("no relationship secret is installed for this recipient")]
    NoSecret,
    /// The bundle is past its validity period.
    #[error("the peer bundle is past its validity period")]
    BundleExpired,
    /// A signature did not verify.
    #[error("signature does not verify")]
    BadSignature,
    /// The record was sealed under a relationship secret epoch that this identity has already
    /// ratcheted past, so the key is gone by design.
    #[error("the relationship secret has been ratcheted past the epoch of this record")]
    EpochPassed,
    /// A stream message belongs to another window or direction.
    #[error("stream message does not belong to this session")]
    StreamMismatch,
    /// A password hash string is malformed.
    #[error("malformed password hash")]
    PasswordFormat,
    /// Password hashing failed (parameters or memory).
    #[error("password hashing failed: {0}")]
    PasswordHash(String),
    /// Reading or writing a key file failed.
    #[error("input or output error: {0}")]
    Io(String),
    /// The pass phrase is wrong or the key file is damaged.
    #[error("the key file cannot be opened with this pass phrase")]
    Unlock,
    /// The envelope cannot be opened. Every opening failure is reported with this one error,
    /// so that an unauthenticated prober learns nothing about installed secrets, ratchet epochs
    /// or replay state; the detailed cause goes only to the engine's failure log hook.
    #[error("the envelope cannot be opened")]
    OpenFailed,
    /// The relationship secret would have to advance more than `MAX_EPOCH_AHEAD` epochs.
    #[error("the epoch is too far ahead of the relationship secret")]
    EpochTooFar,
    /// The system clock is unavailable; time is never assumed to be zero.
    #[error("the system clock is unavailable")]
    Clock,
    /// The envelope is longer than the engine accepts (when sealing: the sealed envelope would
    /// be; the size is public, so this cause is reported distinctly there). Remedy: seal
    /// smaller segments, or raise the limit (`Engine::with_max_envelope_len`,
    /// `--max-envelope-mib` of the command line tool, `abri_engine_set_max_envelope`).
    #[error("the envelope is longer than the configured maximum ({} MiB by default); seal smaller segments or raise the limit (Engine::with_max_envelope_len, --max-envelope-mib, abri_engine_set_max_envelope)", crate::engine::DEFAULT_MAX_ENVELOPE_LEN / (1024 * 1024))]
    TooLarge,
    /// A stream is longer than the engine accepts. Remedy: raise the limit
    /// (`Engine::with_max_stream_len`, `--max-stream-gib` of the command line tool,
    /// `abri_engine_set_max_stream`).
    #[error("the stream is longer than the configured maximum ({} GiB by default); raise the limit (Engine::with_max_stream_len, --max-stream-gib, abri_engine_set_max_stream)", crate::engine::DEFAULT_MAX_STREAM_LEN / (1024 * 1024 * 1024))]
    StreamTooLarge,
    /// The plaintext of a streamed open is longer than the memory buffer that may hold it until
    /// the stream has been verified ([`crate::MemorySink`]), and the input cannot be read twice.
    /// Nothing was released. Remedy: open from a seekable input ([`crate::Engine::open_stream`]
    /// reads it twice), open into a file ([`crate::FileSink`], `--out <file>` of the command
    /// line tool, `abri_open_to_path`), or raise the buffer limit.
    #[error("the streamed plaintext is longer than the buffer that holds it until verification, and the input cannot be read twice; open into a file or from a seekable input, or raise the limit")]
    BufferLimit,
    /// The envelope does not match what the receiver expects (intent, signer or first
    /// contact); fixed description.
    #[error("the envelope does not match the expectation: {0}")]
    NotExpected(&'static str),
    /// A stream handshake was refused (replayed or stale); fixed description.
    #[error("stream handshake refused: {0}")]
    Handshake(&'static str),
    /// The joined secret does not match the expected key check value, or the components
    /// disagree.
    #[error("the dual-control components do not match the key check value")]
    KeyCheckValue,
    /// Argon2id parameters are outside the accepted range (too weak for an identity file, or
    /// too costly for untrusted input); fixed description.
    #[error("unacceptable password hashing parameters: {0}")]
    Parameters(&'static str),
    /// A secret is already installed under this relationship identifier; replacing it needs an
    /// explicit replacement with the installed secret's key check value
    /// ([`crate::Identity::replace_secret_for`]).
    #[error("a secret is already installed under this relationship identifier")]
    RelationshipExists,
    /// No implementation identity of the algorithm may run for this operation under the policy,
    /// among the engines compiled into this build.
    #[error("no permitted engine for {0:?}")]
    NoEngine(AlgId),
    /// The wrap's locator matches none of the relationships installed for the addressed
    /// mailbox, or the mailbox holds more relationships than the engine searches.
    #[error("the wrap names no installed relationship")]
    UnknownRelationship,
    /// Warning, never a failure: an operator setting is weaker than its default (see
    /// [`crate::Engine::weak_settings`]); the text names the setting.
    #[error("weaker than the default: {0}")]
    WeakSetting(&'static str),
    /// A single-use record was already opened (record replay store).
    #[error("the record was already opened")]
    Replayed,
    /// A record replay store is full or cannot be written; fixed description.
    #[error("record replay store failure: {0}")]
    ReplayStore(&'static str),
    /// The record's seal time is further in the future than the configured skew allows.
    #[error("the record claims a seal time in the future")]
    SealedInFuture,
    /// The record is older than its intent's secrecy lifetime on the receiver's clock. A
    /// failure for a strict intent; a warning (failure log only) for a continuity intent.
    #[error("the record is past its intent's secrecy horizon")]
    PastHorizon,
    /// The intent requires a content signature and none was given or required.
    #[error("the intent requires a content signature")]
    SignatureRequired,
    /// Warning, never a failure: the header profile code is above the profile that the
    /// wrap's strands meet under the receiver's policy. Reported to the failure log hook by an
    /// open that succeeded; see [`crate::Opened::profile_diverges`].
    #[error("the header profile is above the profile the strands meet")]
    ProfileMismatch,
    /// Event, never a failure: the certified time of an accepted checkpoint advanced by a
    /// different amount than the local monotonic clock, by more than the pinned bound. The
    /// anchor refuses horizon-extending decisions until an operator clears it.
    #[error("time anomaly: certified time advanced {certified_secs} s, the local monotonic clock {monotonic_secs} s (bound {bound_secs} s)")]
    TimeAnomaly {
        /// Seconds the certified time advanced since the last accepted checkpoint.
        certified_secs: u64,
        /// Seconds the local monotonic clock advanced over the same interval.
        monotonic_secs: u64,
        /// The pinned bound in seconds.
        bound_secs: u64,
    },
    /// Event, never a failure: a certified erratum withdrew advisory `seq` and the state
    /// changes that only it caused were rolled back.
    #[error("advisory {seq} was withdrawn by a certified erratum ({deltas} deltas, state changed: {state_changed})")]
    AdvisoryWithdrawn {
        /// Sequence number of the withdrawn advisory.
        seq: u64,
        /// Number of deltas that the advisory carried.
        deltas: usize,
        /// True when the signed policy changed.
        state_changed: bool,
    },
}

/// The coarse status class of an [`Error`], one per status code of the C API. Every variant of
/// [`Error`] is classified by [`Error::class`] with no wildcard, so adding a variant forces a
/// decision here. Deliberately not `#[non_exhaustive]`: bindings match it exhaustively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorClass {
    /// Malformed input.
    Format,
    /// Invalid or inconsistent argument.
    Argument,
    /// A length or size limit was exceeded.
    Length,
    /// Reading or writing failed.
    Io,
    /// A streamed open needed a larger buffer than allowed.
    Buffer,
    /// A cryptographic or authentication check failed (including every collapsed open failure).
    Crypto,
    /// The policy or trust anchor refuses the request.
    Policy,
    /// An authenticated single-use record was already opened.
    Replay,
    /// Any other failure, and the warning or event variants that are never returned as failures.
    Internal,
}

impl Error {
    /// The status class of this error. Exhaustive by construction (no wildcard arm).
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::Format(_) | Self::PasswordFormat => ErrorClass::Format,
            Self::InvalidArgument(_) | Self::Parameters(_) => ErrorClass::Argument,
            Self::TooLarge | Self::StreamTooLarge => ErrorClass::Length,
            Self::Io(_) => ErrorClass::Io,
            Self::BufferLimit => ErrorClass::Buffer,
            Self::Core(_)
            | Self::Envelope(_)
            | Self::Kel(_)
            | Self::BadSignature
            | Self::EpochPassed
            | Self::StreamMismatch
            | Self::Unlock
            | Self::OpenFailed
            | Self::EpochTooFar
            | Self::KeyCheckValue
            | Self::NotExpected(_)
            | Self::UnknownRelationship
            | Self::ProfileMismatch
            | Self::Handshake(_)
            | Self::SealedInFuture
            | Self::PastHorizon => ErrorClass::Crypto,
            Self::Policy(_)
            | Self::Anchor(_)
            | Self::OperationalRefused
            | Self::Rollback
            | Self::NoRecipient
            | Self::MissingKey(_)
            | Self::MissingIdentityKey(_)
            | Self::NoSecret
            | Self::BundleExpired
            | Self::RelationshipExists
            | Self::NoEngine(_)
            | Self::SignatureRequired => ErrorClass::Policy,
            Self::Replayed => ErrorClass::Replay,
            // Store full or unwritable is an operational fault, not a replay: an operator must
            // be able to alert on it separately from "already used".
            Self::ReplayStore(_)
            | Self::Ops(_)
            | Self::PasswordHash(_)
            | Self::Clock
            | Self::WeakSetting(_)
            | Self::TimeAnomaly { .. }
            | Self::AdvisoryWithdrawn { .. } => ErrorClass::Internal,
        }
    }
}

/// Result type that uses [`Error`].
pub type Result<T> = core::result::Result<T, Error>;
