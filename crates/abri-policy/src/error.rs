// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Error type of the policy crate. Messages carry names, numbers and fixed text only.

use abri_core::{AlgId, AlgState};

use crate::profile::Profile;

/// Errors raised by the policy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// A state change would move backward.
    #[error("state of {alg} cannot move backward from {from} to {to}")]
    StateRegression {
        /// Algorithm concerned.
        alg: AlgId,
        /// Current state.
        from: AlgState,
        /// Requested state.
        to: AlgState,
    },
    /// The implementation is already registered.
    #[error("implementation of {0} is already registered")]
    AlreadyRegistered(AlgId),
    /// The implementation or algorithm is not registered.
    #[error("{0} is not registered")]
    UnknownImpl(AlgId),
    /// The intent name is not defined.
    #[error("unknown intent {0:?}")]
    UnknownIntent(String),
    /// The intent configuration is invalid.
    #[error("invalid intent configuration: {0}")]
    InvalidIntent(String),
    /// A profile may only be raised.
    #[error("a profile can only be raised, not moved from {from} to {to}")]
    ProfileLowered {
        /// Current profile.
        from: Profile,
        /// Requested profile.
        to: Profile,
    },
    /// Seal time plus secrecy lifetime passes the profile horizon.
    #[error(
        "secrecy lifetime of {lifetime_secs} s from {now} passes the profile horizon {horizon}"
    )]
    HorizonExceeded {
        /// Seal time, Unix seconds.
        now: u64,
        /// Required secrecy lifetime in seconds.
        lifetime_secs: u64,
        /// Horizon of the profile, Unix seconds.
        horizon: u64,
    },
    /// Too few counted families or groups.
    #[error("floor not met: {families} families and {groups} groups counted, {need_families} and {need_groups} required")]
    FloorNotMet {
        /// Counted families.
        families: usize,
        /// Counted groups.
        groups: usize,
        /// Required families.
        need_families: usize,
        /// Required groups.
        need_groups: usize,
    },
    /// The secret strand is mandatory here and is absent or not counted.
    #[error("the secret strand is required for this seal")]
    SecretStrandRequired,
    /// First contact may seal only short-lived Compact data.
    #[error("first contact may seal only short-lived Compact data")]
    FirstContactRestricted,
    /// The policy is stale past its grace period and the intent is strict.
    ///
    /// Remedy: apply a newer signed advisory. A policy that has applied any advisory (even one
    /// later withdrawn) cannot be renewed locally and returns [`PolicyError::NotRenewable`];
    /// only a locally managed policy with no advisory applied can be renewed
    /// (`Engine::renew_default_policy`, `abri_engine_renew`).
    #[error("policy is stale beyond the grace period and the intent is strict; apply a newer signed advisory (a policy that has applied any advisory cannot be renewed locally), or, for a locally managed policy with no advisory applied, renew it (Engine::renew_default_policy, abri_engine_renew)")]
    StalePolicy,
    /// A policy that follows an advisory chain cannot be renewed locally: its freshness comes
    /// from signed advisories only.
    #[error("this policy follows an advisory chain and is renewed by a newer signed advisory, not locally")]
    NotRenewable,
    /// A compromised algorithm may be opened only by the migration orchestrator.
    #[error("{0} is compromised and opens only inside migration")]
    CompromisedAlgorithm(AlgId),
    /// No implementation identity of the algorithm may run for this use (implementation-scope
    /// states, retirement).
    #[error("no implementation of {0} may run for this use")]
    NoEngine(AlgId),
    /// The quorum parameters are unsafe: M must satisfy 1 <= M <= N and 2M > N, so two quorums
    /// always intersect.
    #[error("unsafe quorum: {threshold} of {signers} signers")]
    WeakQuorum {
        /// Threshold M.
        threshold: usize,
        /// Number of signers N.
        signers: usize,
    },
    /// A signer index is repeated or outside the quorum; nothing was verified.
    #[error("signer index {0} is repeated or outside the quorum")]
    BadSigner(u16),
    /// The advisory carries no witness reference although the local policy requires one.
    #[error("the advisory carries no witness reference")]
    WitnessRequired,
    /// The witness reference of the advisory does not check.
    #[error("the advisory witness reference does not check")]
    WitnessInvalid,
    /// An advisory issuer key is not acceptable (for example it has no hash-based component).
    #[error("invalid advisory issuer: {0}")]
    InvalidIssuer(&'static str),
    /// Automation may not take this action because it would refuse a seal that is accepted now.
    #[error("automation refused: {0}")]
    AutomationRefused(&'static str),
    /// The advisory sequence number does not follow the chain head.
    #[error("advisory sequence {got} does not follow {head}")]
    BadSequence {
        /// Sequence received.
        got: u64,
        /// Sequence of the chain head.
        head: u64,
    },
    /// The advisory does not extend the chain head hash.
    #[error("advisory does not extend the chain head")]
    BadChain,
    /// Too few valid signatures.
    #[error("quorum not reached: {valid} valid signers of {needed} required")]
    QuorumNotReached {
        /// Distinct valid signers.
        valid: usize,
        /// Threshold M.
        needed: usize,
    },
    /// The advisory's policy hash differs from the result of applying its deltas.
    #[error("advisory policy hash does not match the resulting policy")]
    PolicyHashMismatch,
    /// The advisory was issued after the current time plus the allowed skew.
    #[error("advisory is issued in the future")]
    IssuedInFuture,
    /// The advisory issue time is earlier than the previous advisory.
    #[error("advisory issue time moves backward")]
    IssuedBackward,
    /// The advisory encoding is malformed.
    #[error("malformed advisory: {0}")]
    Malformed(&'static str),
    /// The TOML text could not be parsed.
    #[error("configuration parse error: {0}")]
    Toml(String),
}

impl From<abri_core::Error> for PolicyError {
    fn from(e: abri_core::Error) -> Self {
        let _ = e;
        PolicyError::Malformed("canonical encoding")
    }
}

/// Result type of this crate.
pub type Result<T> = core::result::Result<T, PolicyError>;
