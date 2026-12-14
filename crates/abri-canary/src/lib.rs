// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Canaries of break-survivable cryptography (working name `abri`).
//!
//! A canary is a public challenge whose answer nobody knows unless a primitive is broken. This
//! crate builds and checks them; it never changes an algorithm state, it only reports what the
//! evidence supports, and the policy layer decides.
//!
//! * [`curves`]: the keyless P-384 point from RFC 9380 `hash_to_curve`
//!   (`P384_XMD:SHA-384_SSWU_RO_`) on a public label, so nobody knows the scalar; sentinel
//!   keyless points on P-256 and Ed25519 (256-bit curves are on Watch);
//! * [`canary`]: the [`Canary`] record, including keyless SLH-DSA verifying keys derived from a
//!   label, and the encoding that keeps only public data;
//! * [`hashes`]: hash targets derived under the other hash family (SHA-2 targets from
//!   SHAKE256, SHA-3 targets from SHA-512), optionally truncated;
//! * [`kem`]: destroyed-randomness canaries for every KEM strand, which keep only a digest of
//!   the answer;
//! * [`destroyed`]: destroyed-randomness canaries for ML-DSA, AES-256-GCM and
//!   ChaCha20-Poly1305, which keep only a commitment to what a break would reveal, and the
//!   validation-scope keyless ML-DSA canary;
//! * [`claim`]: claim verification mapped to scope (calibration below the deployed width,
//!   algorithm or implementation at it), rung, and engine lineages (a claim confirmed by fewer
//!   than two independent lineages may only trigger a Hold, a calibration claim only a Watch
//!   alarm);
//! * [`bigcurve`]: a second curve engine whose arithmetic is independent of the curve crates;
//! * [`ladder`]: sentinel ladder records with reduced, intermediate and deployed rungs;
//! * [`honey`]: the honey-record ledger and the detection bound `1 - (1 - h/N)^m`.
//!
//! No canary stores a usable secret: every field is public, a digest, or a ciphertext whose
//! key was destroyed.
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod bigcurve;
pub mod canary;
pub mod claim;
pub mod curves;
pub mod destroyed;
pub mod hashes;
pub mod honey;
pub mod kem;
pub mod labels;
pub mod ladder;

pub use abri_core::{Error, Result};
pub use canary::{Canary, CanaryKind, Subject};
pub use claim::{
    check_head, Action, Assessment, BoundClaim, CheckpointHead, CipherEngine, Claim, ClaimBoard,
    ClaimEngine, ClaimVerifier, CurveEngine, Evidence, HashEngine, KemAnswerEngine,
    MlDsaVerifyEngine, Scope, SlhDsaEngine, Verdict, DEFAULT_MAX_CLAIM_HEAD_AGE_SECS,
};
pub use hashes::{HashFamily, HashFn};
pub use honey::{
    detection_bound, detection_exact, honey_needed, records_needed, Detection, HoneyEntry,
    HoneyLedger,
};
pub use ladder::{LadderRecord, LadderRung, Rung, RungStatus};
