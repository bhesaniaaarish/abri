// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Signed, forward-only algorithm policy for break-survivable cryptography.
//!
//! * [`registry`]: forward-only states (`Candidate < Active < Watch < Deprecated <
//!   Compromised`) at algorithm scope, which governs counting and opening, and at implementation
//!   scope, which only selects the engine that may run; retirement of identities; and the
//!   reversible Hold overlay, under which a strand stays woven and stops counting unless the
//!   floor needs it;
//! * [`profile`]: Compact, Default and Maximum with primary, optional and standby strands, floors,
//!   reduced floors and horizons; the floor counts distinct Active families, groups collapsed,
//!   and counts the secret strand as the Symmetric family;
//! * [`intent`]: named data classes loaded from TOML (strict or continuity), with the horizon
//!   horizon rule;
//! * [`advisory`]: hash-chained advisories with M-of-N signatures (2M > N) through
//!   [`QuorumVerifier`], issuer keys behind [`IssuerKey`], and witness references;
//! * [`policy`]: the [`Policy`] itself (a signed global policy and a raise-only local overlay),
//!   seal and open checks with flags, stale-policy grace and the worst-case authenticity switch;
//! * [`detector`]: a telemetry detector whose [`SafeAction`] type cannot express anything unsafe.
//!
//! All time is passed in as Unix seconds, so every check is deterministic. The crate performs no
//! network access and contains no unsafe code. Invariants are checked by an exhaustive bounded
//! model check in the test suite; the matching TLA+ specification is `docs/formal/Policy.tla` at
//! the workspace root.
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod advisory;
pub mod detector;
pub mod error;
pub mod intent;
pub mod labels;
pub mod policy;
pub mod profile;
pub mod registry;

#[cfg(test)]
mod model;

pub use advisory::{
    Advisory, AdvisorySignature, Delta, IssuerKey, IssuerQuorum, QuorumVerifier, WitnessRef,
};
pub use detector::{ClaimEvidence, Detector, DetectorConfig, SafeAction, Signal};
pub use error::{PolicyError, Result};
pub use intent::{parse_intents, valid_intent_name, Intent};
pub use policy::{
    AuthMode, Flag, OpenPlan, OperationalAuth, Policy, SealContext, SealPlan, Staleness,
    Withdrawal, MAX_WITHDRAWABLE,
};
pub use profile::{Floor, Profile, ProfileSpec, StrandRole, StrandSpec};
pub use registry::{AlgEntry, EngineUse, Entry, Registry};
