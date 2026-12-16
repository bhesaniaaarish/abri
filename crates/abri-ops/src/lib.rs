// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Lifecycle operations of break-survivable cryptography.
//!
//! * [`census`]: the ledger of sealed envelopes with seal-time profile and secrecy lifetime,
//!   queried to find what a break exposes.
//! * [`rewrap`](mod@rewrap): replace the wraps of a record envelope without touching the data ciphertext
//!   ([`rewrap::rewrap`], and [`rewrap::HopRewrapper`] for the hop-by-hop pattern of a payment
//!   switch inside its HSM boundary), and re-key by re-encryption ([`rewrap::reencrypt`]).
//! * [`migration`]: authority-signed records linking old and new envelope digests.
//! * [`evidence`]: dual-hash evidence trees with timestamp and hash-tree renewal (RFC 4998
//!   pattern) and chain verification.
//! * [`shred`](mod@shred): crypto-shredding of a subject's key pair with an erasure record.
//! * [`authority`]: signing keys and the verifying key ring used by the signed records.
//!
//! The crate has no network access and no unsafe code.
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod authority;
pub mod census;
pub mod error;
pub mod evidence;
pub mod labels;
pub mod migration;
pub mod rewrap;
pub mod shred;

pub use authority::{KeyRing, Signer, VerifyKey};
pub use census::{envelope_digest, CensusEntry, Ledger, Profile, Status};
pub use error::{Error, Result};
pub use evidence::{ArchiveTimestamp, Archiver, EvidenceRecord, HashScheme, StampKind};
pub use migration::{verify_chain, MigrationKind, MigrationRecord};
pub use rewrap::{
    reencrypt, relay_hop_aad, rewrap, rewrap_remask, HopRewrapper, Rewrapped, RELAY_HOP_PREFIX,
};
pub use shred::{shred, ErasureRecord, SubjectKeys};
