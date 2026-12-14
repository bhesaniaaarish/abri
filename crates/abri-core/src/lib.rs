// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Foundation of break-survivable cryptography (working name `abri`).
//!
//! This crate holds the shared contract that every other `abri` crate builds on:
//!
//! * [`enc`]: strict canonical encoding with length-prefixed fields and no trailing bytes;
//! * [`labels`]: every domain-separation label, each starting with `ABRI-` and ending with
//!   a version;
//! * [`dual`]: dual-construction primitives, in which a Keccak construction and a SHA-2
//!   construction run side by side under independent key halves, so that every result
//!   stays sound while either hash family holds;
//! * [`alg`]: stable algorithm identities, families, construction groups, lifecycle states
//!   and fixed sizes;
//! * [`traits`]: the object-safe [`KemStrand`] and [`SigComponent`] interfaces;
//! * [`error`]: the shared [`Error`] type.
//!
//! The crate performs no network access, contains no unsafe code and draws randomness
//! only from the operating system.
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod alg;
pub mod dual;
pub mod enc;
pub mod error;
pub mod labels;
#[cfg(feature = "mutants")]
pub mod mutant;
pub mod traits;

#[cfg(test)]
mod test_util;

pub use alg::{AlgId, AlgKind, AlgState, Family, Group, ImplId};
pub use dual::{
    ct_eq, dcommit, digest2, dkdf, dkdf_pair, dkdf_split, ek_digest, lp, weave, weave_digests,
    KeyPair, StreamDigest2, WeaveStrand,
};
pub use enc::{Decoder, Encoder, SecretEncoder};
pub use error::{Error, Result};
pub use traits::{KemStrand, SigComponent};

/// The `subtle` crate, re-exported so that dependants share its constant-time types.
pub use subtle;
/// The `zeroize` crate, re-exported so that dependants share its zeroizing types.
pub use zeroize;
/// The zeroizing wrapper used for secrets throughout this crate's interface.
pub use zeroize::Zeroizing;
