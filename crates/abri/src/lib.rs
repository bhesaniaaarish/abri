// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Plug-and-play facade of Abri.
//!
//! | You want to | Use |
//! |---|---|
//! | Create keys, share the public part, save and load | [`Identity`], [`PeerBundle`] |
//! | Protect a record or a message | [`Engine::seal`], [`Engine::open`] with an [`Expect`] |
//! | Prove to every recipient who wrote the content | [`Engine::seal_signed`], [`Expect::signed_by`] |
//! | Relay a message through a payment switch without reading it | [`Engine::rewrap`] |
//! | Protect API traffic | [`StreamSession`], [`StreamAcceptor`] |
//! | Protect personal data in a database | [`Engine::seal_field`], [`BlindIndexKey`], [`HoneyLedger`] |
//! | Keep identities, secrets and peer bundles in a file, memory, an HSM or a key service | [`KeyStore`], [`FileKeyStore`], [`Engine::with_key_store`] |
//! | Seal or open data of any size, releasing nothing before the whole stream is verified | [`Engine::seal_stream`], [`Engine::open_stream_into`] with a [`FileSink`] or [`MemorySink`], [`Engine::open_stream`] (seekable input, two passes) |
//! | Store passwords | [`PasswordStore`] (Argon2id, never encryption) |
//! | Archive with long-term evidence | [`Engine::seal`] with `backup-archive`, [`ArchiveAuthority`] |
//! | React to a weakness signal | [`Engine::observe`] |
//! | Resolve bundles and authorities through a certified key event log | [`TrustAnchor`], [`Engine::with_trust_anchor`] |
//! | Sign content, endorsements and advisories with a hash-based component | [`AuthorityKey`], [`Engine::seal_authority_signed`], [`sign_advisory`] |
//!
//! A [`Preset`] names the intents of one kind of system; [`Engine::new`] loads all of them plus
//! the generic `compact`, `default` and `maximum` intents. The secret strand is mandatory for
//! the Default and Maximum profiles: provision it with [`SecretStrand`] under dual
//! control (checking its key check value), attach it to the peer with
//! [`PeerBundle::with_secret`] and install it in the recipient with
//! [`Identity::install_secret`] under the peer label it belongs to. Each relationship has its
//! own secret, so one mailbox can serve many senders without sharing a secret between them; an
//! installed relationship is replaced only explicitly ([`Identity::replace_secret_for`]), and
//! wraps carry an unlinkable per-wrap locator instead of the relationship identifier.
//!
//! A receiver always states what it expects ([`Expect`]): the intents it accepts, optionally the
//! signers it requires, and whether first contact is acceptable. [`Engine::open`] returns an
//! [`Opened`] that reports what authenticated the data, and every opening failure is the single
//! error [`Error::OpenFailed`].
//!
//! The crate makes no network call and contains no unsafe code.
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod anchor;
pub mod authority;
pub mod backup;
pub mod bounds;
pub mod endorse;
pub mod engine;
pub mod epoch;
pub mod error;
pub mod fields;
pub mod fsio;
pub mod guarantee;
pub mod honey;
pub mod identity;
pub mod keystore;
pub mod labels;
pub mod password;
pub mod preset;
pub mod replay;
pub mod secret;
pub(crate) mod select;
pub mod sink;
pub mod stream;

pub use abri_envelope::MAX_SEQ_AHEAD;
pub use anchor::{
    decode_log, encode_log, AnchorPin, AnchorUse, CheckpointRecord, DelegateScope, Succession,
    TimeAnomaly, TrustAnchor, DEFAULT_MAX_HISTORY, DEFAULT_MAX_TIME_DRIFT_SECS,
    DEFAULT_MAX_VALIDITY_SECS, DEFAULT_MIN_RESERVE_DELAY_SECS, DEFAULT_STAMP_LAG_PERIODS,
    LOG_FILE_MAGIC,
};
pub use authority::{suite_for, AuthorityKey, AuthorityPublic};
pub use backup::{envelope_digest, record_of, ArchiveAuthority};
pub use endorse::{
    endorse, endorse_authority, endorser_of, verify_endorsed, verify_endorsed_authority,
    ENDORSEMENT_CONTEXT,
};
pub use engine::{
    authority_quorum, inspect, inspect_stream, sign_advisory, unpack, Engine, EnvelopeInfo, Expect,
    Opened, SignerKind, StreamOpened, StreamOptions, StreamSealed, StreamSigner, Unpacked,
    ADVISORY_CONTEXT, DEFAULT_MAX_ENVELOPE_LEN, DEFAULT_MAX_FUTURE_SKEW_SECS,
    DEFAULT_MAX_REWRAP_RECIPIENTS, DEFAULT_MAX_STREAM_LEN, ENVELOPE_VERSION,
    STREAM_ENVELOPE_VERSION,
};
pub use epoch::{
    EpochCommit, SenderCadence, DEFAULT_RETAINED_EPOCHS, DEFAULT_STEP_PERIOD_SECS,
    DEFAULT_TRANSIT_SECS, MAX_COMMIT_STEP, MAX_EPOCH_BEHIND, MIN_COMMIT_INTERVAL_SECS,
};
pub use error::{Error, ErrorClass, Result};
pub use fields::{padded_len, BlindIndex, BlindIndexKey, FieldPadding, FieldRef, Normalizer};
pub use guarantee::Guarantee;
pub use honey::{detection_probability, HoneyAlert, HoneyLedger};
pub use identity::{
    Identity, PeerBundle, RelationshipInfo, BUNDLE_CONTEXT, DEFAULT_BUNDLE_VALIDITY_SECS,
    MAX_PEER_LABEL, MAX_RELATIONSHIPS,
};
pub use keystore::{
    load_with_secrets, valid_name, FileKeyStore, KeyStore, MemoryKeyStore, StoredSecret,
    MAX_NAME_LEN,
};
pub use password::{PasswordParams, PasswordStore, Verdict, PEPPER_INTENT};
pub use preset::{
    all_intents, default_intents, default_policy, preset_policy, IntentSpec, Preset,
    DEFAULT_POLICY_VALIDITY_SECS, LOCAL_POLICY_VALIDITY_SECS,
};
pub use replay::{
    FileRecordReplayStore, GenerationCheckpoint, MemoryRecordReplayStore, MissingStore,
    RecordReplayStore, RecordStoreKey, StoreOptions, DEFAULT_RECORD_STORE_CAPACITY,
};
pub use secret::{
    PadSecret, SecretComponent, SecretStrand, CHECK_VALUE_LEN, COMPONENT_LEN, RELATIONSHIP_LEN,
    SECRET_LEN,
};
pub use sink::{set_unnamed_linker, FileSink, MemorySink, OpenSink, Staging, UnnamedLinker};
pub use stream::{
    MemoryReplayStore, Receiver, ReplayStore, Role, Sender, StreamAcceptor, StreamSession,
    WindowLimits, WindowRef, WindowSecret, DEFAULT_ACCEPTOR_CAPACITY,
    DEFAULT_HANDSHAKES_PER_SENDER, DEFAULT_HANDSHAKE_MAX_AGE_SECS, DEFAULT_SENDER_RATE_PERIOD_SECS,
    MAX_WINDOW_ID, MESSAGE_OVERHEAD,
};

/// The building blocks, for callers that need more than the facade offers.
pub use abri_core::{AlgId, AlgState, ImplId, Zeroizing};
pub use abri_envelope::PadMode;
pub use abri_envelope::MAX_EPOCH_AHEAD;
pub use abri_kel as kel;
pub use abri_ops as ops;
pub use abri_policy::{Advisory, AuthMode, Delta, Detector, Policy, Profile, SafeAction, Signal};
pub use abri_sig::AuthoritySuite;

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 15)] as char);
    }
    s
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| {
            let hi = (p[0] as char).to_digit(16)?;
            let lo = (p[1] as char).to_digit(16)?;
            Some((hi * 16 + lo) as u8)
        })
        .collect()
}

/// Compiles and runs the Rust code in the workspace README as a doctest.
#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
pub struct ReadmeDoctests;
