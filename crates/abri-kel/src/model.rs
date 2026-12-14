// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Exhaustive bounded model checks, with no external tools.
//!
//! Part 1 explores the real [`KelState`] transition code by breadth-first search over every
//! sequence of actions up to a depth, from two initial states (a fresh inception, and a log
//! one generation before `u32::MAX`), with attacker actions mixed in. It models time (honest
//! checkpoints at the earliest time the cadence allows, attacker checkpoints earlier), the
//! certified prefix that relying parties see, deterministic finite positions, bundles,
//! revocations and witness rotation, and the fixed LMS escape statement. After every step it
//! checks that:
//!
//! * the structural invariants of [`KelState::check_invariants`] hold for the tentative and
//!   the certified state, a rejected action changes nothing, and state moves forward only;
//! * certification: no action but a certified checkpoint changes what relying parties see,
//!   a certified checkpoint makes them see exactly the log state, and the certified state
//!   covers every event in it;
//! * cadence: certified times are at least `P` apart; checkpoints that come early or carry
//!   another validity are rejected; a reserve escape takes effect only at the checkpoint
//!   `c + D` for its first covering checkpoint `c`, at least `D * P` of certified time later;
//! * positions: only allocated positions are accepted, an escape at the last generation is
//!   refused with an error, and arbitrary positions never are;
//! * escapes: the authority key changes only to a committed successor, by a primary escape or
//!   a matured reserve escape; every earlier delegation and bundle is then revoked and a
//!   pending rotation cancelled; a primary escape cancels a pending reserve escape;
//! * escapes that name another successor, a stale or forged lifeboat, or arbitrary
//!   positions are refused by the state rules; escapes with other next commitments pass the
//!   state rules and are left to the signature checks (part 4);
//! * witness sets change only at a certified checkpoint, after the delay, never through an
//!   escape; a rotation is refused while a reserve escape is pending and cancelled by
//!   one;
//! * reserve liveness: from every reachable state with a pending reserve escape and a
//!   witness set in force that is not the thief's, checkpoints by that set alone make the
//!   escape take effect at its due checkpoint, whatever rotation the thief of the authority
//!   key signed;
//! * advisory heads: a head never skips or pre-empts a number; a thief's head (written
//!   with the inception authority key) never outlives the escape that takes effect after it;
//!   only an uncertified last head can be revoked; and advisory liveness: in every reachable
//!   state in which no thief head was written in the current generation (in particular after
//!   every escape), the controller can log the head of the next number its relying party
//!   needs, and one honest checkpoint makes the relying party able to apply it;
//! * advisory issuers: a key is never delegated twice, an issuer is in force only `D`
//!   checkpoints after its first covering checkpoint, a reserve escape cancels the issuers not
//!   yet in force, and no thief issuer is active after an escape takes effect.
//!
//! Part 1 models the state rules without cryptography: an attacker escape that the state rules
//! accept is recorded as refused by the signature checks. Part 4 runs those attacks, races,
//! the thief's rotation and witness liveness through the real [`crate::Kel`], with real LMS
//! signatures and real witness guards.
//!
//! Part 2 explores every interleaving of witness cosignatures for two conflicting checkpoint
//! bodies, under every choice of at most `f` faulty witnesses, using the real
//! [`WitnessGuard`], and checks that the two bodies never both reach the quorum `2f + 1`.
//! Part 3 explores every sequence of cosigning requests to one honest guard over a small time
//! domain and checks the cadence rule.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use abri_core::AlgId;

use crate::checkpoint::{CheckpointBody, WitnessGuard};
use crate::event::{EscapeBody, Inception, LifeboatReveal, RevocationTarget};
use crate::state::KelState;
use crate::types::{
    escape_positions, BundleKind, Cadence, Chain, ControllerId, DelegationKind, FamilyList,
    LifeboatCommit, Position, WitnessConfig, INCEPTION_POSITIONS,
};

/// Reserve delay `D` in checkpoints used by the model.
const DELAY: u32 = 2;
/// Witness period `P` of the model.
const PERIOD: u64 = 2;
/// Checkpoint validity `V` of the model.
const VALIDITY: u64 = 5;
/// Certified time of the first checkpoint.
const T0: u64 = 100;
/// The controller of the model.
const CONTROLLER: ControllerId = ControllerId([1; 64]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Delegate,
    CertifyBundle,
    RevokeBundle,
    RevokeDelegation,
    Rotate,
    /// A thief of the authority key rotates the witnesses to a set it runs.
    ThiefRotate,
    PrimaryEscape,
    ReserveEscape,
    Checkpoint,
    LateCheckpoint,
    // Attacker actions: each must be rejected.
    EarlyCheckpoint,
    OtherValidity,
    SkippedCheckpoint,
    ReplayLastEscape,
    ForgedPrimary,
    ForgedReserve,
    OtherSuccessor,
    OtherNextCommitments,
    StalePrimary,
    ArbitraryPositions,
    /// The controller logs the head of the next advisory number.
    HonestHead,
    /// A thief of the inception authority key logs the next number with its own hash.
    ThiefHead,
    /// The last live head is revoked (accepted only before certification).
    RevokeHead,
    /// The controller delegates an advisory issuer.
    Issuer,
    /// A thief of the inception authority key delegates an issuer of its own.
    ThiefIssuer,
    /// Attacker: a head that skips a number or pre-empts a far one.
    SkipHead,
    /// Attacker: a second delegation of an active issuer key.
    DuplicateIssuer,
}

impl Action {
    fn is_attack(self) -> bool {
        matches!(
            self,
            Action::EarlyCheckpoint
                | Action::OtherValidity
                | Action::SkippedCheckpoint
                | Action::ReplayLastEscape
                | Action::ForgedPrimary
                | Action::ForgedReserve
                | Action::OtherSuccessor
                | Action::OtherNextCommitments
                | Action::StalePrimary
                | Action::ArbitraryPositions
                | Action::SkipHead
                | Action::DuplicateIssuer
        )
    }

    fn is_checkpoint(self) -> bool {
        matches!(self, Action::Checkpoint | Action::LateCheckpoint)
    }
}

const ATTACKS: [Action; 12] = [
    Action::EarlyCheckpoint,
    Action::OtherValidity,
    Action::SkippedCheckpoint,
    Action::ReplayLastEscape,
    Action::ForgedPrimary,
    Action::ForgedReserve,
    Action::OtherSuccessor,
    Action::OtherNextCommitments,
    Action::StalePrimary,
    Action::ArbitraryPositions,
    Action::SkipHead,
    Action::DuplicateIssuer,
];

/// The full model: every kind of event, honest checkpoints at the cadence.
const FULL: [Action; 9] = [
    Action::Delegate,
    Action::CertifyBundle,
    Action::RevokeBundle,
    Action::RevokeDelegation,
    Action::Rotate,
    Action::ThiefRotate,
    Action::PrimaryEscape,
    Action::ReserveEscape,
    Action::Checkpoint,
];

/// The rotation core: the authority key is stolen, the thief rotates the witnesses, the
/// controller escapes through the reserve chain; checkpoints on time or late.
const ROTATION: [Action; 6] = [
    Action::Delegate,
    Action::ThiefRotate,
    Action::ReserveEscape,
    Action::PrimaryEscape,
    Action::Checkpoint,
    Action::LateCheckpoint,
];

/// Advisory heads and issuers: the thief's heads and issuers against both escapes.
const ADVISORY: [Action; 9] = [
    Action::HonestHead,
    Action::ThiefHead,
    Action::RevokeHead,
    Action::Issuer,
    Action::ThiefIssuer,
    Action::PrimaryEscape,
    Action::ReserveEscape,
    Action::Checkpoint,
    Action::LateCheckpoint,
];

/// The escape and timing core, deeper: late checkpoints as well.
const CORE: [Action; 5] = [
    Action::Delegate,
    Action::PrimaryEscape,
    Action::ReserveEscape,
    Action::Checkpoint,
    Action::LateCheckpoint,
];

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct M {
    st: KelState,
    /// What relying parties see: the state at the newest certified checkpoint.
    cert: Option<Arc<KelState>>,
    /// The last accepted escape, for the replay action.
    last_escape: Option<(Chain, EscapeBody)>,
    /// Certified time of the checkpoint that first covered the pending reserve escape.
    cover_time: Option<u64>,
    /// The last advisory number the relying party applied: honest heads, in order, once
    /// certified.
    rp: u64,
    /// A thief head was accepted in the current generation.
    tainted: bool,
}

/// The advisory hash of the controller's advisory `n`.
fn honest_hash(n: u64) -> [u8; 64] {
    let mut h = [b'H'; 64];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h
}

/// The hash a thief logs for advisory `n`.
fn thief_hash(n: u64) -> [u8; 64] {
    let mut h = [b'T'; 64];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h
}

fn is_thief_head(h: &crate::state::AdvisoryHead) -> bool {
    h.digest == thief_hash(h.seq)
}

/// The number of the next head the controller logs: the successor of the last live head, or
/// the relying party's next number when no head is live.
fn next_head(m: &M) -> u64 {
    m.st.next_advisory_seq().unwrap_or(m.rp + 1)
}

fn families() -> FamilyList {
    vec![AlgId::MlDsa65, AlgId::SlhDsaShake128s, AlgId::EcdsaP384]
}

/// The abstract lifeboat at a slot, as its ceremony made it: `owner` 0 is the controller's
/// custody; any other owner is an attacker's lifeboat for the same slot.
fn reveal_at(chain: Chain, p: Position, owner: u8) -> LifeboatReveal {
    let binding = if p.generation == 0 {
        ControllerId::ZERO
    } else {
        CONTROLLER
    };
    LifeboatReveal {
        controller: binding,
        chain,
        position: p,
        families: families(),
        successor: format!("succ-{}-{}-{owner}", p.generation, p.index).into_bytes(),
        lms_key: format!("lms-{}-{}-{owner}", p.generation, p.index).into_bytes(),
        salt: [owner ^ (p.index as u8); 32],
    }
}

fn commit_at(chain: Chain, p: Position, owner: u8) -> LifeboatCommit {
    reveal_at(chain, p, owner).commit()
}

/// The escape body fixed at the ceremony of the lifeboat of `chain` at `p`.
fn ceremony_body(chain: Chain, p: Position, owner: u8) -> Option<EscapeBody> {
    let (np, nr) = escape_positions(chain, p.generation).ok()?;
    Some(EscapeBody {
        reveal: reveal_at(chain, p, 0),
        next_primary: commit_at(Chain::Primary, np, owner),
        next_reserve: commit_at(Chain::Reserve, nr, owner),
    })
}

fn witness_set(base: u8) -> WitnessConfig {
    WitnessConfig {
        f: 1,
        max_skew_secs: 1,
        keys: (0..4u8).map(|i| vec![base + i]).collect(),
    }
}

/// The witness set that a thief of the authority key runs.
fn thief_set() -> WitnessConfig {
    witness_set(21)
}

fn cadence() -> Cadence {
    Cadence {
        period_secs: PERIOD,
        validity_secs: VALIDITY,
    }
}

fn fresh() -> M {
    let inc = Inception {
        authority: b"auth-0".to_vec(),
        primary: commit_at(Chain::Primary, INCEPTION_POSITIONS.0, 0),
        reserve: commit_at(Chain::Reserve, INCEPTION_POSITIONS.1, 0),
        witnesses: witness_set(1),
        cadence: cadence(),
        reserve_delay: DELAY,
    };
    M {
        st: KelState::incept(CONTROLLER, [0; 64], &inc).unwrap(),
        cert: None,
        last_escape: None,
        cover_time: None,
        rp: 0,
        tainted: false,
    }
}

/// A log one generation before the last: its next escape reaches `u32::MAX`, and every
/// escape after that must be refused.
fn near_exhaustion() -> M {
    let mut m = fresh();
    let g = u32::MAX - 1;
    m.st.generation = g;
    m.st.primary = commit_at(Chain::Primary, Position::new(g, 0), 0);
    m.st.reserve = commit_at(Chain::Reserve, Position::new(g, 1), 0);
    m
}

fn digest_for(st: &KelState) -> [u8; 64] {
    let mut d = [0u8; 64];
    d[..8].copy_from_slice(&st.event_count.to_be_bytes());
    d[8] = 0x5a;
    d
}

fn slot(st: &KelState, chain: Chain) -> Position {
    match chain {
        Chain::Primary => st.primary.position,
        Chain::Reserve => st.reserve.position,
    }
}

fn apply_escape(n: &mut KelState, chain: Chain, d: [u8; 64], b: &EscapeBody) -> crate::Result<()> {
    match chain {
        Chain::Primary => n.apply_primary_escape(d, b),
        Chain::Reserve => n.apply_reserve_escape(d, b),
    }
}

/// Applies an action. Returns the next model state and whether the action was accepted.
fn step(m: &M, a: Action) -> (M, bool) {
    let mut n = m.clone();
    let d = digest_for(&m.st);
    let tag = m.st.event_count as u8;
    let next_time = m.st.last_time.map_or(T0, |t| t + PERIOD);
    let checkpoint = |n: &mut KelState, number: u64, time: u64, validity: u64| {
        n.apply_checkpoint(number, m.st.event_count, &m.st.head, time, validity)
            .map(|_| ())
    };
    let res: crate::Result<()> = match a {
        Action::Delegate => {
            n.st.apply_delegation(d, DelegationKind::Delegate, &[tag], b"s")
        }
        Action::CertifyBundle => {
            n.st.apply_bundle_certification(d, &[tag; 64], BundleKind::Recipient, 1_000)
        }
        Action::RevokeBundle => match m.st.bundles.iter().find(|b| b.active) {
            Some(b) => {
                n.st.apply_revocation(d, &RevocationTarget::Bundle(b.fingerprint))
            }
            None => return (n, false),
        },
        Action::RevokeDelegation => match m.st.delegations.iter().find(|x| x.active) {
            Some(x) => {
                n.st.apply_revocation(d, &RevocationTarget::Delegation(x.seq))
            }
            None => return (n, false),
        },
        Action::Rotate => {
            let to = if m.st.witnesses == witness_set(1) {
                witness_set(11)
            } else {
                witness_set(1)
            };
            n.st.apply_witness_rotation(d, &to)
        }
        Action::ThiefRotate => {
            if m.st.generation > 0 || m.st.witnesses == thief_set() {
                // The stolen key is the inception authority; after an escape it is void.
                return (n, false);
            }
            n.st.apply_witness_rotation(d, &thief_set())
        }
        Action::PrimaryEscape | Action::ReserveEscape => {
            let chain = if a == Action::PrimaryEscape {
                Chain::Primary
            } else {
                Chain::Reserve
            };
            let Some(body) = ceremony_body(chain, slot(&m.st, chain), 0) else {
                // The last generation: no position is left to publish.
                assert_eq!(m.st.generation, u32::MAX);
                assert_eq!(
                    m.st.next_positions(chain),
                    Err(crate::KelError::Exhausted("generation"))
                );
                return (n, false);
            };
            // The signatures of this escape are checked with real cryptography in part 4.
            let r = apply_escape(&mut n.st, chain, d, &body);
            if r.is_ok() {
                n.last_escape = Some((chain, body));
            }
            r
        }
        Action::Checkpoint => checkpoint(&mut n.st, m.st.checkpoints + 1, next_time, VALIDITY),
        Action::LateCheckpoint => checkpoint(
            &mut n.st,
            m.st.checkpoints + 1,
            next_time + PERIOD,
            VALIDITY,
        ),
        Action::EarlyCheckpoint => match m.st.last_time {
            Some(t) => checkpoint(&mut n.st, m.st.checkpoints + 1, t + PERIOD - 1, VALIDITY),
            None => return (n, false),
        },
        Action::OtherValidity => {
            checkpoint(&mut n.st, m.st.checkpoints + 1, next_time, VALIDITY * 1_000)
        }
        Action::SkippedCheckpoint => {
            checkpoint(&mut n.st, m.st.checkpoints + 2, next_time, VALIDITY)
        }
        Action::ReplayLastEscape => match &m.last_escape {
            Some((chain, b)) => apply_escape(&mut n.st, *chain, d, b),
            None => return (n, false),
        },
        Action::ForgedPrimary | Action::ForgedReserve => {
            // An attacker's own lifeboat for the current slot.
            let chain = if a == Action::ForgedPrimary {
                Chain::Primary
            } else {
                Chain::Reserve
            };
            let Some(mut b) = ceremony_body(chain, slot(&m.st, chain), 7) else {
                return (n, false);
            };
            b.reveal = reveal_at(chain, slot(&m.st, chain), 7);
            reject_by_crypto(apply_escape(&mut n.st, chain, d, &b))
        }
        Action::OtherSuccessor => {
            let Some(mut b) = ceremony_body(Chain::Primary, m.st.primary.position, 0) else {
                return (n, false);
            };
            b.reveal.successor = b"thief".to_vec();
            reject_by_crypto(apply_escape(&mut n.st, Chain::Primary, d, &b))
        }
        Action::OtherNextCommitments => {
            let Some(b) = ceremony_body(Chain::Primary, m.st.primary.position, 9) else {
                return (n, false);
            };
            reject_by_crypto(apply_escape(&mut n.st, Chain::Primary, d, &b))
        }
        Action::StalePrimary => {
            if m.st.primary.position == INCEPTION_POSITIONS.0 {
                return (n, false);
            }
            let b = ceremony_body(Chain::Primary, INCEPTION_POSITIONS.0, 0).unwrap();
            apply_escape(&mut n.st, Chain::Primary, d, &b)
        }
        Action::ArbitraryPositions => {
            let Some(mut b) = ceremony_body(Chain::Reserve, m.st.reserve.position, 0) else {
                return (n, false);
            };
            let g = m.st.generation.saturating_add(1);
            b.next_primary.position = Position::new(g, u32::MAX - 1);
            b.next_reserve.position = Position::new(g, u32::MAX);
            apply_escape(&mut n.st, Chain::Reserve, d, &b)
        }
        Action::HonestHead => {
            let k = next_head(m);
            n.st.apply_advisory_head(d, k, &honest_hash(k))
        }
        Action::ThiefHead => {
            if m.st.generation > 0 {
                return (n, false);
            }
            let k = next_head(m);
            let r = n.st.apply_advisory_head(d, k, &thief_hash(k));
            if r.is_ok() {
                n.tainted = true;
            }
            r
        }
        Action::RevokeHead => match m.st.last_live_head() {
            Some(h) => {
                n.st.apply_revocation(d, &RevocationTarget::AdvisoryHead(h.seq))
            }
            None => return (n, false),
        },
        Action::Issuer => {
            n.st.apply_delegation(d, DelegationKind::AdvisoryIssuer, &[b'I', tag], b"")
        }
        Action::ThiefIssuer => {
            if m.st.generation > 0 {
                return (n, false);
            }
            n.st.apply_delegation(d, DelegationKind::AdvisoryIssuer, &[b'T', tag], b"")
        }
        Action::SkipHead => {
            let k = next_head(m);
            let skip =
                n.st.apply_advisory_head(d, k.saturating_add(1), &thief_hash(k + 1));
            if skip.is_ok() && m.st.next_advisory_seq().is_some() {
                skip
            } else if m.st.next_advisory_seq().is_some() {
                n.st.apply_advisory_head(d, u64::MAX, &thief_hash(u64::MAX))
            } else {
                // With no live head any number is accepted; skipping is meaningless there.
                return (m.clone(), false);
            }
        }
        Action::DuplicateIssuer => match m
            .st
            .delegations
            .iter()
            .find(|x| x.active && x.kind == DelegationKind::AdvisoryIssuer)
        {
            Some(x) => {
                n.st.apply_delegation(d, DelegationKind::AdvisoryIssuer, &x.key, b"x")
            }
            None => return (n, false),
        },
    };
    match res {
        Ok(()) => {
            if a.is_checkpoint() {
                if m.st.pending.as_ref().is_some_and(|p| p.due.is_none()) {
                    n.cover_time = n.st.last_time;
                }
                n.cert = Some(Arc::new(n.st.clone()));
                // The relying party applies the controller's advisories whose heads are now
                // certified, in order; a thief's hash witnesses no advisory it holds.
                while n
                    .st
                    .advisory_heads
                    .iter()
                    .any(|h| h.active && h.seq == n.rp + 1 && h.digest == honest_hash(h.seq))
                {
                    n.rp += 1;
                }
            }
            if n.st.generation > m.st.generation {
                n.tainted = false;
            }
            if n.st.pending.is_none() {
                n.cover_time = None;
            }
            (n, true)
        }
        Err(_) => (m.clone(), false),
    }
}

/// An attacker escape that the state rules accept is refused only by the signature checks of
/// [`crate::Kel::append_event`]: this part models no cryptography, so it records the case
/// and treats the escape as refused. Part 4 runs the same attacks through `Kel::append_event`
/// with real LMS signatures and checks that they are refused there.
fn reject_by_crypto(r: crate::Result<()>) -> crate::Result<()> {
    if r.is_ok() {
        SIGNATURE_ONLY.with(|c| c.set(c.get() + 1));
        return Err(crate::KelError::BadEscapeSignature);
    }
    r
}

std::thread_local! {
    /// Number of attacker escapes that only the signature checks refuse.
    static SIGNATURE_ONLY: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default)]
struct Reached {
    primary_escape: bool,
    matured: bool,
    cancelled: bool,
    rotated: bool,
    rotation_cancelled: bool,
    thief_rotation_cancelled: bool,
    thief_rotation_refused: bool,
    liveness_checked: usize,
    bundle_revoked: bool,
    exhausted: bool,
    thief_head_voided: bool,
    head_revoked: bool,
    certified_head_kept: bool,
    thief_issuer_cancelled: bool,
    issuer_in_force: bool,
    advisory_liveness_checked: usize,
}

/// Reserve liveness: from a state in which a reserve escape is pending while the
/// witness set in force is not the thief's, checkpoints certified only by that (outgoing,
/// honest) set, at the cadence, make the escape take effect at its due checkpoint. A set
/// replaced by the thief's on the way could no longer certify, and the escape would never
/// mature without the thief's consent.
fn check_reserve_liveness(m: &M, reached: &mut Reached) {
    let Some(pend) = &m.st.pending else {
        return;
    };
    if m.st.witnesses == thief_set() {
        return;
    }
    reached.liveness_checked += 1;
    let honest = m.st.witnesses.clone();
    let mut st = m.st.clone();
    let mut due = pend.due;
    let generation = st.generation;
    for _ in 0..=DELAY {
        assert_eq!(
            st.witnesses, honest,
            "the witness set changed while a reserve escape was pending"
        );
        let number = st.checkpoints + 1;
        let time = st.last_time.map_or(T0, |t| t + PERIOD);
        let (count, head) = (st.event_count, st.head);
        st.apply_checkpoint(number, count, &head, time, VALIDITY)
            .unwrap_or_else(|e| panic!("honest checkpoint refused: {e}"));
        if st.generation > generation {
            assert_eq!(
                Some(number),
                due,
                "the reserve escape matured off its due number"
            );
            return;
        }
        due = due.or(Some(number + u64::from(DELAY)));
    }
    panic!("the reserve escape did not mature under the honest witness set");
}

/// Advisory liveness: unless a thief head was accepted in the current generation (which
/// only an escape clears), the controller can log the head of the next number its relying
/// party needs, and one honest checkpoint lets the relying party apply it.
fn check_advisory_liveness(m: &M, reached: &mut Reached) {
    if m.tainted {
        return;
    }
    reached.advisory_liveness_checked += 1;
    let mut st = m.st.clone();
    let want = m.rp + 1;
    let live = |st: &KelState| {
        st.advisory_heads
            .iter()
            .any(|h| h.active && h.seq == want && h.digest == honest_hash(want))
    };
    // A reserve escape that matures at the next checkpoint voids the heads logged before it;
    // the controller then logs the head again under the new authority (a second round).
    for _round in 0..2 {
        if !live(&st) {
            let k = st.next_advisory_seq().unwrap_or(want);
            assert!(
                st.advisory_heads
                    .iter()
                    .filter(|h| h.active && h.seq > m.rp)
                    .all(|h| h.digest == honest_hash(h.seq)),
                "a foreign head blocks the relying party"
            );
            let d = digest_for(&st);
            st.apply_advisory_head(d, k, &honest_hash(k))
                .unwrap_or_else(|e| panic!("the controller cannot log advisory {k}: {e}"));
            assert!(
                live(&st),
                "the logged head is not the one the relying party needs"
            );
        }
        let number = st.checkpoints + 1;
        let time = st.last_time.map_or(T0, |t| t + PERIOD);
        let (count, head) = (st.event_count, st.head);
        let effects = st
            .apply_checkpoint(number, count, &head, time, VALIDITY)
            .unwrap_or_else(|e| panic!("honest checkpoint refused: {e}"));
        if live(&st) {
            return;
        }
        assert!(
            effects.reserve_matured,
            "the head of advisory {want} is not witnessed after a checkpoint"
        );
    }
    panic!("the head of advisory {want} is not witnessed after the reserve escape matured");
}

fn check_step(prev: &M, a: Action, next: &M, accepted: bool, reached: &mut Reached) {
    let (p, n) = (&prev.st, &next.st);
    n.check_invariants()
        .unwrap_or_else(|e| panic!("invariant {e} after {a:?}"));
    if let Some(c) = &next.cert {
        c.check_invariants()
            .unwrap_or_else(|e| panic!("certified invariant {e} after {a:?}"));
        assert_eq!(
            c.covered, c.event_count,
            "certified state holds an uncovered event"
        );
        assert!(c.pending.as_ref().is_none_or(|x| x.due.is_some()));
        assert!(c.pending_rotation.as_ref().is_none_or(|x| x.due.is_some()));
    }
    // No thief head is live after an escape took effect; no thief issuer either,
    // and an issuer in force has waited out its delay.
    if n.generation > 0 {
        assert!(
            !n.advisory_heads
                .iter()
                .any(|h| h.active && is_thief_head(h)),
            "a thief head outlived the escape"
        );
        assert!(
            !n.delegations
                .iter()
                .any(|x| x.active && x.kind == DelegationKind::AdvisoryIssuer && x.key[0] == b'T'),
            "a thief issuer outlived the escape"
        );
    }
    for x in &n.delegations {
        if n.issuer_in_force(x) {
            assert!(x.due.is_some_and(|due| n.checkpoints >= due));
            reached.issuer_in_force = true;
        }
    }
    if !accepted {
        assert_eq!(prev, next, "rejected {a:?} changed the state");
        if a == Action::RevokeHead && p.last_live_head().is_some() && p.pending.is_none() {
            assert!(p.last_live_head().is_some_and(|h| h.event_seq < p.covered));
            reached.certified_head_kept = true;
        }
        if a == Action::ThiefRotate && p.pending.is_some() && p.generation == 0 {
            reached.thief_rotation_refused = true;
        }
        if matches!(a, Action::PrimaryEscape | Action::ReserveEscape) && p.generation == u32::MAX {
            reached.exhausted = true;
        }
        return;
    }
    assert!(!a.is_attack(), "attacker action {a:?} was accepted");
    // Forward only.
    assert!(n.generation >= p.generation && n.generation - p.generation <= 1);
    assert!(n.checkpoints >= p.checkpoints && n.event_count >= p.event_count);
    assert!(n.last_effect >= p.last_effect && n.covered >= p.covered);
    assert!(n.delegations.len() >= p.delegations.len() && n.bundles.len() >= p.bundles.len());
    // Certification: only a certified checkpoint changes what relying parties see, and then
    // they see the log state exactly.
    if a.is_checkpoint() {
        assert_eq!(next.cert.as_deref(), Some(n));
        assert_eq!(n.checkpoints, p.checkpoints + 1);
        let (t0, t1) = (p.last_time, n.last_time.unwrap());
        assert!(
            t0.is_none_or(|t| t1 >= t + PERIOD),
            "checkpoints closer than P"
        );
    } else {
        assert_eq!(next.cert, prev.cert, "{a:?} changed the certified state");
        assert_eq!(n.last_time, p.last_time);
        assert_eq!(n.witnesses, p.witnesses, "{a:?} changed the witness set");
    }
    // Escape effects.
    if n.generation > p.generation {
        assert!(
            n.delegations.iter().all(|x| !x.active),
            "delegation survived"
        );
        assert!(n.bundles.iter().all(|x| !x.active), "bundle survived");
        assert!(n.pending_rotation.is_none(), "rotation survived an escape");
        if p.pending_rotation.is_some() {
            reached.rotation_cancelled = true;
        }
        match a {
            Action::PrimaryEscape => {
                reached.primary_escape = true;
                assert!(n.pending.is_none());
                assert_eq!(
                    n.authority,
                    reveal_at(Chain::Primary, p.primary.position, 0).successor
                );
            }
            _ if a.is_checkpoint() => {
                reached.matured = true;
                let pend = p
                    .pending
                    .as_ref()
                    .expect("generation moved without an escape");
                let due = pend.due.expect("matured before a checkpoint covered it");
                assert!(n.checkpoints >= due, "reserve escape took effect early");
                let cover = prev.cover_time.expect("cover time recorded");
                assert!(
                    n.last_time.unwrap() >= cover + u64::from(DELAY) * PERIOD,
                    "reserve delay shorter than D * P"
                );
                assert_eq!(n.authority, pend.new_authority);
                assert_eq!(
                    n.authority,
                    reveal_at(Chain::Reserve, p.reserve.position, 0).successor
                );
                assert_eq!(n.primary, pend.fresh_primary, "primary chain not restored");
                assert_eq!(n.reserve, pend.next_reserve);
                assert!(n.pending.is_none());
            }
            _ => panic!("generation moved by {a:?}"),
        }
    } else {
        assert_eq!(
            n.authority, p.authority,
            "authority changed without an escape"
        );
        assert_eq!(n.primary, p.primary);
        assert_eq!(n.reserve, p.reserve);
    }
    // Pending reserve escape lifecycle.
    if let (Some(pp), None) = (&p.pending, &n.pending) {
        assert!(
            a == Action::PrimaryEscape || a.is_checkpoint(),
            "pending escape vanished by {a:?}"
        );
        if a == Action::PrimaryEscape {
            reached.cancelled = true;
            assert_ne!(
                n.authority, pp.new_authority,
                "cancelled reserve authority installed"
            );
        }
    }
    assert!(
        !(matches!(a, Action::Rotate | Action::ThiefRotate) && p.pending.is_some()),
        "a rotation was accepted while a reserve escape was pending"
    );
    if a == Action::ReserveEscape {
        if p.pending_rotation
            .as_ref()
            .is_some_and(|r| r.witnesses == thief_set())
        {
            reached.thief_rotation_cancelled = true;
        }
        assert!(
            n.pending_rotation.is_none(),
            "a reserve escape left a witness rotation pending"
        );
        let pend = n.pending.as_ref().expect("reserve escape not pending");
        assert_eq!(
            pend.due, None,
            "the delay starts at the first covering checkpoint"
        );
        assert_eq!(
            n.authority, p.authority,
            "reserve escape took effect at once"
        );
    }
    if let (Some(pp), Some(np)) = (&p.pending, &n.pending) {
        if pp.due.is_none() && np.due.is_some() {
            assert!(a.is_checkpoint());
            assert_eq!(np.due, Some(n.checkpoints + u64::from(DELAY)));
        }
    }
    // Witness sets change only at a checkpoint, after the delay.
    if n.witnesses != p.witnesses {
        reached.rotated = true;
        let rot = p
            .pending_rotation
            .as_ref()
            .expect("rotation without a pending event");
        assert!(rot.due.is_some_and(|d| n.checkpoints >= d));
        assert_eq!(n.witnesses, rot.witnesses);
    }
    if a == Action::RevokeBundle {
        reached.bundle_revoked = true;
    }
    if a == Action::RevokeHead {
        reached.head_revoked = true;
        let h = p
            .last_live_head()
            .expect("revoked a head that was not live");
        assert!(h.event_seq >= p.covered, "a certified head was revoked");
    }
    if matches!(a, Action::HonestHead | Action::ThiefHead) {
        let h = n.last_live_head().expect("head not recorded");
        assert_eq!(Some(h.seq), p.next_advisory_seq().or(Some(h.seq)));
        assert!(
            p.next_advisory_seq().is_none_or(|k| h.seq == k),
            "a number was skipped"
        );
    }
    if n.generation > p.generation
        && p.advisory_heads
            .iter()
            .any(|h| h.active && is_thief_head(h))
    {
        reached.thief_head_voided = true;
    }
    if a == Action::ReserveEscape
        && p.delegations.iter().any(|x| {
            x.active
                && x.kind == DelegationKind::AdvisoryIssuer
                && x.key[0] == b'T'
                && !p.issuer_in_force(x)
        })
    {
        reached.thief_issuer_cancelled = true;
    }
    if matches!(a, Action::Delegate) {
        assert!(n.delegations.last().unwrap().active);
    }
}

/// Breadth-first search over all action sequences up to `depth` from both initial states.
fn explore(honest: &[Action], depth: usize) -> (usize, usize, Reached) {
    let mut seen: HashSet<M> = HashSet::new();
    let mut queue: VecDeque<(M, usize)> = VecDeque::new();
    for init in [fresh(), near_exhaustion()] {
        init.st.check_invariants().unwrap();
        seen.insert(init.clone());
        queue.push_back((init, 0));
    }
    let mut transitions = 0usize;
    let mut reached = Reached::default();
    while let Some((m, d)) = queue.pop_front() {
        if d == depth {
            continue;
        }
        check_reserve_liveness(&m, &mut reached);
        check_advisory_liveness(&m, &mut reached);
        for &a in honest.iter().chain(ATTACKS.iter()) {
            let (next, accepted) = step(&m, a);
            transitions += 1;
            check_step(&m, a, &next, accepted, &mut reached);
            if seen.insert(next.clone()) {
                queue.push_back((next, d + 1));
            }
        }
    }
    (seen.len(), transitions, reached)
}

#[test]
fn kel_state_model_check_full_to_depth_6() {
    SIGNATURE_ONLY.with(|c| c.set(0));
    let (states, transitions, r) = explore(&FULL, 6);
    println!(
        "kel model (full): {states} states, {transitions} transitions, depth 6, {} liveness \
         checks",
        r.liveness_checked
    );
    assert!(
        r.primary_escape && r.matured && r.cancelled,
        "escape paths not reached"
    );
    assert!(
        r.rotated && r.rotation_cancelled,
        "rotation paths not reached"
    );
    assert!(
        r.thief_rotation_cancelled && r.thief_rotation_refused,
        "thief rotation paths not reached"
    );
    assert!(
        r.bundle_revoked && r.exhausted,
        "revocation or exhaustion not reached"
    );
    assert!(
        SIGNATURE_ONLY.with(std::cell::Cell::get) > 0,
        "no attack reached the signature checks"
    );
}

#[test]
fn kel_state_model_check_core_to_depth_8() {
    let (states, transitions, r) = explore(&CORE, 8);
    println!(
        "kel model (escape and timing core): {states} states, {transitions} transitions, depth 8"
    );
    assert!(r.primary_escape && r.matured && r.cancelled && r.exhausted);
}

/// The thief's advisory heads and issuers against both escapes.
#[test]
fn kel_state_model_check_advisory_heads_and_issuers_to_depth_7() {
    let (states, transitions, r) = explore(&ADVISORY, 7);
    println!(
        "kel model (advisory heads and issuers): {states} states, {transitions} transitions, \
         depth 7, {} advisory liveness checks",
        r.advisory_liveness_checked
    );
    assert!(r.thief_head_voided && r.head_revoked && r.certified_head_kept);
    assert!(r.thief_issuer_cancelled && r.issuer_in_force && r.matured && r.primary_escape);
    assert!(r.advisory_liveness_checked > 0);
}

/// The thief's rotation competing with the reserve escape, with late checkpoints.
#[test]
fn kel_state_model_check_rotation_against_reserve_to_depth_8() {
    let (states, transitions, r) = explore(&ROTATION, 8);
    println!(
        "kel model (rotation against reserve): {states} states, {transitions} transitions, \
         depth 8, {} liveness checks",
        r.liveness_checked
    );
    assert!(r.thief_rotation_cancelled && r.thief_rotation_refused && r.matured && r.rotated);
    assert!(r.liveness_checked > 0);
}

// ---------------------------------------------------------------------------------------
// Part 2: conflicting checkpoints versus faulty witnesses.
// ---------------------------------------------------------------------------------------

fn body(tag: u8) -> CheckpointBody {
    CheckpointBody {
        controller: ControllerId([9; 64]),
        number: 1,
        prev: [0; 64],
        event_count: 1,
        head: [tag; 64],
        validity_secs: VALIDITY,
    }
}

/// One search state: the set of bodies each witness has signed (bit 0 = A, bit 1 = B).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct W {
    signed: Vec<u8>,
}

/// Explores every interleaving of cosigning requests for bodies A and B. Honest witnesses are
/// driven by the real [`WitnessGuard`]; faulty witnesses sign anything. Returns whether some
/// reachable state has both bodies at quorum, and the number of states seen.
fn explore_witnesses(n: usize, f: usize, faulty_mask: u32) -> (bool, usize) {
    let quorum = 2 * f + 1;
    let bodies = [body(0xA), body(0xB)];
    let protos: Vec<WitnessGuard> = (0..3)
        .map(|h| {
            let mut g = WitnessGuard::new();
            if h > 0 {
                g.admit(&bodies[h - 1], T0, T0, cadence()).unwrap();
            }
            g
        })
        .collect();
    let admits = |h: usize, b: usize| {
        protos[h]
            .clone()
            .admit(&bodies[b], T0, T0, cadence())
            .is_ok()
    };
    let table: [[bool; 2]; 3] = [
        [admits(0, 0), admits(0, 1)],
        [admits(1, 0), admits(1, 1)],
        [admits(2, 0), admits(2, 1)],
    ];
    let mut seen: HashSet<W> = HashSet::new();
    let mut queue = VecDeque::new();
    let start = W { signed: vec![0; n] };
    seen.insert(start.clone());
    queue.push_back(start);
    let mut conflict = false;
    while let Some(w) = queue.pop_front() {
        let count = |b: usize| w.signed.iter().filter(|s| *s & (1 << b) != 0).count();
        if count(0) >= quorum && count(1) >= quorum {
            conflict = true;
        }
        for i in 0..n {
            for b in [0usize, 1] {
                if w.signed[i] & (1 << b) != 0 {
                    continue;
                }
                let faulty = faulty_mask & (1 << i) != 0;
                let ok = faulty || {
                    let h = match w.signed[i] {
                        0 => 0,
                        1 => 1,
                        _ => 2,
                    };
                    table[h][b]
                };
                if ok {
                    let mut next = w.clone();
                    next.signed[i] |= 1 << b;
                    if seen.insert(next.clone()) {
                        queue.push_back(next);
                    }
                }
            }
        }
    }
    (conflict, seen.len())
}

#[test]
fn no_two_conflicting_checkpoints_certify_with_at_most_f_faulty() {
    let mut total = 0usize;
    for f in 0..=3usize {
        let n = 3 * f + 1;
        let ks: Vec<usize> = if f == 3 { vec![3] } else { (0..=f).collect() };
        for k in ks {
            let mask = (1u32 << k) - 1;
            let (conflict, states) = explore_witnesses(n, f, mask);
            total += states;
            assert!(!conflict, "conflict with W={n}, f={f}, faulty {k}");
        }
    }
    println!("witness model: {total} states over W = 1, 4, 7, 10");
}

#[test]
fn model_is_not_vacuous_with_f_plus_one_faulty_witnesses() {
    for f in 1..=3usize {
        let n = 3 * f + 1;
        let mask = (1u32 << (f + 1)) - 1;
        let (conflict, _) = explore_witnesses(n, f, mask);
        assert!(
            conflict,
            "expected a conflict with f + 1 faulty witnesses, f = {f}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Part 3: the cadence rule of one honest witness.
// ---------------------------------------------------------------------------------------

/// Requests over two conflicting first bodies, their successors, another validity, and
/// times 0 to 5 (with the witness clock equal to the requested time or one second off).
#[test]
fn honest_witness_cadence_model() {
    let a1 = body(0xA);
    let b1 = body(0xB);
    let next = |prev: &CheckpointBody| {
        let mut c = prev.clone();
        c.number = 2;
        c.prev = prev.digest();
        c.event_count = 2;
        c
    };
    let mut other_validity = a1.clone();
    other_validity.validity_secs = VALIDITY + 1;
    let bodies = [a1.clone(), b1.clone(), next(&a1), next(&b1), other_validity];
    let mut requests = Vec::new();
    for b in 0..bodies.len() {
        for t in 0..6u64 {
            for skew in [0u64, 1] {
                requests.push((b, t, t + skew));
            }
        }
    }
    // A state is the list of admitted requests; the guard is rebuilt by replaying it.
    let replay = |admitted: &[(usize, u64, u64)]| {
        let mut g = WitnessGuard::new();
        for &(b, t, now) in admitted {
            g.admit(&bodies[b], t, now, cadence()).unwrap();
        }
        g
    };
    let mut seen: HashSet<Vec<(usize, u64, u64)>> = HashSet::new();
    let mut queue = VecDeque::new();
    seen.insert(Vec::new());
    queue.push_back(Vec::new());
    while let Some(admitted) = queue.pop_front() {
        if admitted.len() == 4 {
            continue;
        }
        let guard = replay(&admitted);
        for &r in &requests {
            let mut g = guard.clone();
            if g.admit(&bodies[r.0], r.1, r.2, cadence()).is_err() {
                continue;
            }
            let mut next_state = admitted.clone();
            next_state.push(r);
            // Never two different bodies for one number and never another validity. A
            // witness with no history may start at number 2 (it joined after a rotation and
            // checks extension against its copy of the log); once it has cosigned number 1,
            // number 2 must extend it, at a time and with a clock at least P later.
            let pos = |pred: &dyn Fn(usize) -> bool| next_state.iter().position(|x| pred(x.0));
            let ones: Vec<_> = next_state.iter().filter(|x| x.0 <= 1).collect();
            let twos: Vec<_> = next_state.iter().filter(|x| x.0 == 2 || x.0 == 3).collect();
            assert!(ones.iter().all(|x| x.0 == ones[0].0), "conflicting bodies");
            assert!(twos.iter().all(|x| x.0 == twos[0].0), "conflicting bodies");
            assert!(
                next_state.iter().all(|x| x.0 != 4),
                "other validity admitted"
            );
            if let (Some(one), Some(two)) = (ones.first(), twos.first()) {
                assert!(
                    pos(&|b| b <= 1) < pos(&|b| b == 2 || b == 3),
                    "number 1 admitted after number 2"
                );
                assert_eq!(two.0, one.0 + 2, "number 2 does not extend number 1");
                assert!(two.1 >= one.1 + PERIOD && two.2 >= one.1 + PERIOD);
            }
            if seen.insert(next_state.clone()) {
                queue.push_back(next_state);
            }
        }
    }
    println!("witness cadence model: {} states", seen.len());
    assert!(seen.len() > 100);
}

// ---------------------------------------------------------------------------------------
// Part 4: the real log with real signatures.
// ---------------------------------------------------------------------------------------
//
// A breadth-first search over the real [`crate::Kel`]: every event goes through
// `Kel::append_event` and every checkpoint through real [`crate::Witness::cosign`] calls (each
// witness rebuilt from its persisted guard with `Witness::with_store`) and
// `Kel::append_checkpoint`. Escapes carry the real one-time LMS signatures made once at the
// lifeboat ceremonies. Authority, successor and witness keys use a keyed-digest scheme
// ([`ModelMac`]): the verifying key equals the signing key, which is sound here because every
// attacker key in the model is the attacker's own.
//
// The thief holds the inception authority key. It may rotate the witnesses to a set it runs,
// make competing delegations, try escapes with its own successor key, with the published LMS
// signature over other next commitments, or with another successor authorisation, and
// certify checkpoints with its own witnesses. The controller escapes through either chain,
// also after losing a race against a competing event. Honest checkpoints are certified by any
// three of the four honest witnesses.
//
// Checked in every reachable state: the structural invariants; every attack refused by the
// real code; a raced escape accepted with byte-identical LMS signature bytes; reserve
// liveness (honest checkpoints alone make a pending reserve escape take effect at its
// due checkpoint); and witness liveness (while the honest set is in force, every three
// of its four witnesses can certify the next checkpoint, whoever certified the earlier ones).

mod real {
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use abri_core::{ct_eq, digest2, Zeroizing};
    use abri_sig::SignatureScheme;

    use super::{families, DELAY, PERIOD, T0, VALIDITY};
    use crate::checkpoint::{sign_cosignature, Certificate, GuardStore, ManualClock, Witness};
    use crate::event::{Event, EventBody, Inception, SignedEvent};
    use crate::kel::Kel;
    use crate::lifeboat::{Lifeboat, LifeboatKeys};
    use crate::scheme::KelScheme;
    use crate::types::{
        escape_positions, Cadence, Chain, ControllerId, DelegationKind, FamilyList, Position,
        WitnessConfig, INCEPTION_POSITIONS,
    };
    use crate::KelError;

    /// Last generation with sealed lifeboats.
    const MAX_GEN: u32 = 2;

    /// The keyed-digest stand-in for an unforgeable signature scheme.
    struct ModelMac;

    static NEXT_KEY: AtomicU64 = AtomicU64::new(1);

    impl SignatureScheme for ModelMac {
        fn name(&self) -> &'static str {
            "model-mac"
        }
        fn keygen(&self) -> abri_core::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let n = NEXT_KEY.fetch_add(1, Ordering::SeqCst);
            let k = digest2("model-key", &[&n.to_be_bytes()]).to_vec();
            Ok((k.clone(), Zeroizing::new(k)))
        }
        fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> abri_core::Result<Vec<u8>> {
            Ok(digest2("model-sig", &[sk, ctx, msg]).to_vec())
        }
        fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> abri_core::Result<()> {
            if ct_eq(sig, &digest2("model-sig", &[vk, ctx, msg])) {
                Ok(())
            } else {
                Err(abri_core::Error::VerificationFailed)
            }
        }
    }

    impl KelScheme for ModelMac {
        fn components(&self) -> FamilyList {
            families()
        }
    }

    /// A guard store in memory, read back into the search state after each cosignature.
    struct MemStore(Mutex<Vec<u8>>);

    impl GuardStore for MemStore {
        fn load(&self) -> crate::Result<Option<Vec<u8>>> {
            let b = self.0.lock().unwrap();
            Ok(if b.is_empty() { None } else { Some(b.clone()) })
        }
        fn persist(&self, bytes: &[u8]) -> crate::Result<()> {
            *self.0.lock().unwrap() = bytes.to_vec();
            Ok(())
        }
    }

    struct Fixture {
        scheme: Arc<dyn KelScheme>,
        kel: Kel,
        stolen: Zeroizing<Vec<u8>>,
        lifeboats: HashMap<Position, Lifeboat>,
        honest: Vec<Zeroizing<Vec<u8>>>,
        honest_set: WitnessConfig,
        thief: Vec<Zeroizing<Vec<u8>>>,
        thief_set: WitnessConfig,
        thief_successor: (Vec<u8>, Zeroizing<Vec<u8>>),
    }

    fn chain_of(index: u32) -> Chain {
        if index.is_multiple_of(2) {
            Chain::Primary
        } else {
            Chain::Reserve
        }
    }

    fn witnesses(s: &dyn KelScheme) -> (WitnessConfig, Vec<Zeroizing<Vec<u8>>>) {
        let pairs: Vec<_> = (0..4).map(|_| s.keygen().unwrap()).collect();
        (
            WitnessConfig {
                f: 1,
                max_skew_secs: 1,
                keys: pairs.iter().map(|p| p.0.clone()).collect(),
            },
            pairs.into_iter().map(|p| p.1).collect(),
        )
    }

    fn fixture() -> Fixture {
        let scheme: Arc<dyn KelScheme> = Arc::new(ModelMac);
        let s = scheme.as_ref();
        let (auth, stolen) = s.keygen().unwrap();
        let mut keys: HashMap<Position, LifeboatKeys> = HashMap::new();
        for (i, p) in [INCEPTION_POSITIONS.0, INCEPTION_POSITIONS.1]
            .into_iter()
            .enumerate()
        {
            let chain = chain_of(i as u32);
            keys.insert(
                p,
                LifeboatKeys::generate(s, ControllerId::ZERO, chain, p).unwrap(),
            );
        }
        let (honest_set, honest) = witnesses(s);
        let (thief_set, thief) = witnesses(s);
        let inc = Inception {
            authority: auth,
            primary: keys[&INCEPTION_POSITIONS.0].commit(),
            reserve: keys[&INCEPTION_POSITIONS.1].commit(),
            witnesses: honest_set.clone(),
            cadence: Cadence {
                period_secs: PERIOD,
                validity_secs: VALIDITY,
            },
            reserve_delay: DELAY,
        };
        let ev = Event {
            controller: ControllerId::ZERO,
            seq: 0,
            prev: [0; 64],
            body: EventBody::Inception(inc),
        };
        let kel = Kel::incept(
            scheme.clone(),
            SignedEvent::sign_authority(s, &stolen, ev).unwrap(),
        )
        .unwrap();
        let c = kel.controller();
        for g in 1..=MAX_GEN + 1 {
            for i in 0..4 {
                let p = Position::new(g, i);
                keys.insert(p, LifeboatKeys::generate(s, c, chain_of(i), p).unwrap());
            }
        }
        let mut lifeboats = HashMap::new();
        let mut positions: Vec<Position> = keys.keys().copied().collect();
        positions.sort_by_key(|p| (p.generation, p.index));
        for p in positions {
            if p.generation > MAX_GEN {
                continue;
            }
            let (np, nr) = escape_positions(chain_of(p.index), p.generation).unwrap();
            let (cp, cr) = (keys[&np].commit(), keys[&nr].commit());
            let lb = keys.get_mut(&p).unwrap().seal(c, cp, cr).unwrap();
            lifeboats.insert(p, lb);
        }
        let thief_successor = s.keygen().unwrap();
        Fixture {
            scheme,
            kel,
            stolen,
            lifeboats,
            honest,
            honest_set,
            thief,
            thief_set,
            thief_successor,
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Act {
        ThiefRotate,
        ThiefDelegate,
        PrepareReserve,
        Submit,
        PrimaryEscape,
        ReserveEscape,
        Checkpoint(usize),
        ThiefCheckpoint,
        ThiefOwnSuccessor,
        ThiefOtherNext,
        ThiefOtherAuthorisation,
    }

    const ACTS: [Act; 14] = [
        Act::ThiefRotate,
        Act::ThiefDelegate,
        Act::PrepareReserve,
        Act::Submit,
        Act::PrimaryEscape,
        Act::ReserveEscape,
        Act::Checkpoint(0),
        Act::Checkpoint(1),
        Act::Checkpoint(2),
        Act::Checkpoint(3),
        Act::ThiefCheckpoint,
        Act::ThiefOwnSuccessor,
        Act::ThiefOtherNext,
        Act::ThiefOtherAuthorisation,
    ];

    /// The three honest witnesses of quorum `q` (the one left out is `q`).
    fn quorum(q: usize) -> Vec<usize> {
        (0..4).filter(|&i| i != q).collect()
    }

    #[derive(Clone)]
    struct R {
        kel: Kel,
        guards: Vec<Vec<u8>>,
        prepared: Option<SignedEvent>,
    }

    impl R {
        fn key(&self) -> (crate::state::KelState, Vec<Vec<u8>>, Option<u64>) {
            (
                self.kel.tentative_state().clone(),
                self.guards.clone(),
                self.prepared.as_ref().map(|e| e.event.seq),
            )
        }
    }

    #[derive(Default)]
    struct Seen {
        raced: bool,
        matured: bool,
        cancelled_thief_rotation: bool,
        thief_rotated: bool,
        rejoined: bool,
        reserve_liveness: usize,
        witness_liveness: usize,
        attacks: usize,
    }

    fn authority_event(fx: &Fixture, r: &mut R, body: EventBody) -> crate::Result<()> {
        let ev = r.kel.next_event(body);
        let s = SignedEvent::sign_authority(fx.scheme.as_ref(), &fx.stolen, ev)?;
        r.kel.append_event(s)
    }

    fn escape(fx: &Fixture, kel: &Kel, chain: Chain) -> Option<SignedEvent> {
        let st = kel.tentative_state();
        let p = match chain {
            Chain::Primary => st.primary.position,
            Chain::Reserve => st.reserve.position,
        };
        let lb = fx.lifeboats.get(&p)?;
        let ev = kel.next_event(lb.escape_event_body());
        Some(lb.sign_escape(fx.scheme.as_ref(), ev).unwrap())
    }

    /// Honest checkpoint by quorum `q` at the cadence. Returns the error of the first witness
    /// that refuses, or of the log.
    fn honest_checkpoint(fx: &Fixture, r: &mut R, q: usize) -> crate::Result<()> {
        let st = r.kel.tentative_state();
        let t = st.last_time.map_or(T0, |t| t + PERIOD);
        let body = r.kel.next_checkpoint_body();
        let mut sigs = Vec::new();
        let mut guards = r.guards.clone();
        for i in quorum(q) {
            let store = Arc::new(MemStore(Mutex::new(guards[i].clone())));
            let mut w = Witness::with_store(
                i as u32,
                fx.honest[i].clone(),
                Arc::new(ManualClock::new(t)),
                store.clone(),
            )?;
            sigs.push(w.cosign(fx.scheme.as_ref(), &r.kel, &body, t)?);
            guards[i] = store.0.lock().unwrap().clone();
        }
        r.kel
            .append_checkpoint(Certificate::assemble(body, sigs), t)?;
        r.guards = guards;
        Ok(())
    }

    fn refused(r: crate::Result<()>, seen: &mut Seen, what: &str) {
        assert!(r.is_err(), "attack accepted: {what}");
        seen.attacks += 1;
    }

    fn step(fx: &Fixture, r: &R, a: Act, seen: &mut Seen) -> Option<R> {
        let mut n = r.clone();
        let st = r.kel.tentative_state();
        let ok = match a {
            Act::ThiefRotate => {
                if st.generation > 0 || st.witnesses == fx.thief_set {
                    return None;
                }
                let res =
                    authority_event(fx, &mut n, EventBody::WitnessRotation(fx.thief_set.clone()));
                if st.pending.is_some() {
                    assert_eq!(res, Err(KelError::ReservePending));
                }
                res.is_ok()
            }
            Act::ThiefDelegate => {
                if st.generation > 0 || st.delegations.len() >= 2 {
                    return None;
                }
                authority_event(
                    fx,
                    &mut n,
                    EventBody::Delegation {
                        kind: DelegationKind::Delegate,
                        key: vec![st.event_count as u8 + 1],
                        scope: Vec::new(),
                    },
                )
                .is_ok()
            }
            Act::PrepareReserve => {
                if r.prepared.is_some() {
                    return None;
                }
                n.prepared = Some(escape(fx, &r.kel, Chain::Reserve)?);
                true
            }
            Act::Submit => {
                let stale = n.prepared.take()?;
                let fresh = n.kel.next_event(stale.event.body.clone());
                if fresh == stale.event {
                    n.kel.append_event(stale).is_ok()
                } else {
                    // The race was lost: the stale event is refused, and the escape is signed
                    // again by the successor key only, with the same LMS signature bytes.
                    assert!(n.kel.append_event(stale.clone()).is_err());
                    let p = match &stale.event.body {
                        EventBody::ReserveEscape(b) | EventBody::PrimaryEscape(b) => {
                            b.reveal.position
                        }
                        _ => unreachable!(),
                    };
                    let again = fx.lifeboats[&p]
                        .sign_escape(fx.scheme.as_ref(), fresh)
                        .unwrap();
                    assert_eq!(again.escape_signature, stale.escape_signature);
                    let res = n.kel.append_event(again);
                    if res.is_ok() {
                        seen.raced = true;
                    } else {
                        // Only the state rules may refuse it (the slot moved or an escape is
                        // pending), never a signature check.
                        assert!(matches!(
                            res,
                            Err(KelError::StalePosition | KelError::ReservePending)
                        ));
                    }
                    res.is_ok()
                }
            }
            Act::PrimaryEscape | Act::ReserveEscape => {
                let chain = if a == Act::PrimaryEscape {
                    Chain::Primary
                } else {
                    Chain::Reserve
                };
                let e = escape(fx, &r.kel, chain)?;
                let had_thief_rotation = st
                    .pending_rotation
                    .as_ref()
                    .is_some_and(|x| x.witnesses == fx.thief_set);
                let res = n.kel.append_event(e);
                if res.is_ok() && had_thief_rotation {
                    seen.cancelled_thief_rotation = true;
                    assert!(n.kel.tentative_state().pending_rotation.is_none());
                }
                res.is_ok()
            }
            Act::Checkpoint(q) => {
                if st.checkpoints >= 5 {
                    return None;
                }
                // A witness of this quorum that did not cosign the last checkpoint.
                let behind = st.checkpoints > 0
                    && quorum(q).into_iter().any(|i| {
                        crate::checkpoint::WitnessGuard::decode(&r.guards[i])
                            .ok()
                            .and_then(|g| g.last_number(st.controller))
                            .is_some_and(|n| n < st.checkpoints)
                    });
                let res = honest_checkpoint(fx, &mut n, q);
                if res.is_ok() && behind {
                    seen.rejoined = true;
                }
                if res.is_ok() && n.kel.tentative_state().generation > st.generation {
                    seen.matured = true;
                }
                res.is_ok()
            }
            Act::ThiefCheckpoint => {
                let t = st.last_time.map_or(T0, |t| t + PERIOD);
                let body = r.kel.next_checkpoint_body();
                let sigs = (0..3)
                    .map(|i| {
                        sign_cosignature(fx.scheme.as_ref(), &fx.thief[i], i as u32, &body, t)
                            .unwrap()
                    })
                    .collect();
                let res = n
                    .kel
                    .append_checkpoint(Certificate::assemble(body, sigs), t);
                if st.witnesses != fx.thief_set {
                    refused(
                        res.map(|_| ()),
                        seen,
                        "thief witnesses certified a checkpoint",
                    );
                    return None;
                }
                seen.thief_rotated = true;
                res.is_ok()
            }
            Act::ThiefOwnSuccessor | Act::ThiefOtherNext | Act::ThiefOtherAuthorisation => {
                let e = escape(fx, &r.kel, Chain::Primary)?;
                let EventBody::PrimaryEscape(mut b) = e.event.body.clone() else {
                    unreachable!()
                };
                let (tpk, tsk) = (&fx.thief_successor.0, &fx.thief_successor.1);
                match a {
                    Act::ThiefOwnSuccessor => b.reveal.successor = tpk.clone(),
                    Act::ThiefOtherNext => {
                        // The published LMS signature over other next commitments: the
                        // thief's own lifeboat commitments at the allocated positions.
                        std::mem::swap(&mut b.next_primary, &mut b.next_reserve);
                        b.next_primary.position = e_next(&e).0;
                        b.next_reserve.position = e_next(&e).1;
                    }
                    _ => {}
                }
                let ev = r.kel.next_event(EventBody::PrimaryEscape(b));
                let sk: &[u8] = if a == Act::ThiefOtherAuthorisation {
                    &fx.stolen
                } else {
                    tsk
                };
                let signature = fx
                    .scheme
                    .sign(sk, &ev.digest(), crate::labels::POSSESSION.as_bytes())
                    .unwrap();
                let forged = SignedEvent {
                    event: ev,
                    signature,
                    escape_signature: e.escape_signature.clone(),
                };
                let res = n.kel.append_event(forged);
                refused(res, seen, "a forged escape");
                return None;
            }
        };
        ok.then_some(n)
    }

    fn e_next(e: &SignedEvent) -> (Position, Position) {
        match &e.event.body {
            EventBody::PrimaryEscape(b) => (b.next_primary.position, b.next_reserve.position),
            _ => unreachable!(),
        }
    }

    /// Reserve and witness liveness on the real code, from state `r`.
    fn check_liveness(fx: &Fixture, r: &R, seen: &mut Seen) {
        let st = r.kel.tentative_state();
        if st.witnesses != fx.honest_set {
            return;
        }
        // Every quorum of honest witnesses can certify the next checkpoint.
        seen.witness_liveness += 1;
        for q in 0..4 {
            let mut c = r.clone();
            honest_checkpoint(fx, &mut c, q).unwrap_or_else(|e| {
                panic!("honest quorum without witness {q} cannot certify: {e}")
            });
        }
        // A pending reserve escape takes effect at its due checkpoint under honest
        // checkpoints alone.
        let Some(pend) = &st.pending else {
            return;
        };
        seen.reserve_liveness += 1;
        let mut c = r.clone();
        let mut due = pend.due;
        let generation = st.generation;
        for _ in 0..=DELAY {
            assert_eq!(
                c.kel.tentative_state().witnesses,
                fx.honest_set,
                "the witness set changed while a reserve escape was pending"
            );
            let number = c.kel.tentative_state().checkpoints + 1;
            honest_checkpoint(fx, &mut c, 3)
                .unwrap_or_else(|e| panic!("honest checkpoint refused: {e}"));
            if c.kel.tentative_state().generation > generation {
                assert_eq!(
                    Some(number),
                    due,
                    "the reserve escape matured off its due number"
                );
                return;
            }
            due = due.or(Some(number + u64::from(DELAY)));
        }
        panic!("the reserve escape did not mature under the honest witness set");
    }

    #[test]
    fn real_kel_model_check_to_depth_5() {
        let fx = fixture();
        let init = R {
            kel: fx.kel.clone(),
            guards: vec![Vec::new(); 4],
            prepared: None,
        };
        let mut seen_states = HashSet::new();
        let mut queue = VecDeque::new();
        seen_states.insert(init.key());
        queue.push_back((init, 0usize));
        let mut seen = Seen::default();
        let mut transitions = 0usize;
        while let Some((r, d)) = queue.pop_front() {
            r.kel.tentative_state().check_invariants().unwrap();
            if let Some(c) = r.kel.certified() {
                c.state().check_invariants().unwrap();
            }
            check_liveness(&fx, &r, &mut seen);
            if d == 5 {
                continue;
            }
            for a in ACTS {
                transitions += 1;
                if let Some(n) = step(&fx, &r, a, &mut seen) {
                    if seen_states.insert(n.key()) {
                        queue.push_back((n, d + 1));
                    }
                }
            }
        }
        println!(
            "real kel model: {} states, {transitions} transitions, depth 5, {} attacks \
             refused, {} reserve and {} witness liveness checks",
            seen_states.len(),
            seen.attacks,
            seen.reserve_liveness,
            seen.witness_liveness
        );
        assert!(seen.raced && seen.matured && seen.cancelled_thief_rotation);
        assert!(seen.thief_rotated && seen.rejoined);
        assert!(seen.reserve_liveness > 0 && seen.witness_liveness > 0 && seen.attacks > 0);
    }
}
