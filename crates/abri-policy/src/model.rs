// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Bounded model checks of the policy invariants, stated in terms of seal outcomes.
//!
//! Two searches run over real [`Policy`] values:
//!
//! * **Model A** (exhaustive, closed): a small registry (ML-KEM-768, FrodoKEM-976, DHKEM(P-384)
//!   and the secret strand) with a strict first-contact Compact intent, a strict Default intent
//!   and a continuity Default intent. A breadth-first search applies every advisory and
//!   automation action until no new state appears, so every reachable state is checked.
//! * **Model B** (full registry): [`Registry::standard`] with every standard implementation
//!   identity, the X25519 and Ed25519 sentinels, every signature algorithm and both signature
//!   modes, one strict and one continuity intent per profile and a first-contact intent. The
//!   search is exhaustive to depth 2 over the whole alphabet (about 200 actions, including
//!   implementation-scope states, registration of new identities and retirement), followed by
//!   seeded random walks of length 24.
//!
//! On every transition both searches check:
//!
//! 1. states never move backward at either scope, registrations never disappear and retired
//!    identities stay retired;
//! 2. Holds never change the weave (a held strand stays woven; a Hold never adds a Deprecated or
//!    Compromised strand) and never change whether a seal is accepted, or at which floor;
//! 3. a strict intent is never accepted below its floor, in either authenticity mode;
//! 4. automation never turns an accepted seal into a refusal, never lowers a floor or profile,
//!    never moves a state, never clears a Hold, never removes a strand, never changes the signed
//!    policy hash and never changes the authenticity mode;
//! 5. the authenticity mode is worst-case exactly when a production lattice or elliptic-curve
//!    algorithm is Compromised at algorithm scope; sentinel states and implementation-scope
//!    states never change it; in worst-case mode nothing seals without the secret strand.
//!
//! Non-vacuity is checked too: advisories reach Compromised, release Holds, shrink weaves and
//! switch the mode; automation changes the policy; held strands are counted to reach a floor;
//! continuity intents use the reduced floor; and an unsafe automatic profile raise is refused.
//! The matching TLA+ specification is `docs/formal/Policy.tla` (workspace root).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use abri_core::{AlgId, AlgState, Family, Group, ImplId};

use crate::advisory::Delta;
use crate::detector::SafeAction;
use crate::error::PolicyError;
use crate::intent::Intent;
use crate::policy::{AuthMode, Flag, Policy, SealContext};
use crate::profile::{Profile, YEAR_SECS};
use crate::registry::{strand_ids, EngineUse, Registry};

#[derive(Clone, Debug)]
enum Act {
    Advisory(Delta),
    Auto(SafeAction),
}

fn intent(name: &str, profile: Profile, secrecy_secs: u64, strict: bool, fc: bool) -> Intent {
    Intent {
        name: name.into(),
        profile,
        secrecy_secs,
        strict,
        first_contact: fc,
        signed: false,
        single_use: false,
    }
}

/// Outcome of one seal check: accepted (profile, reduced floor used, flags) or the error kind.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Sealed {
        profile: Profile,
        reduced: bool,
        held: bool,
    },
    Refused(&'static str),
}

fn kind(e: &PolicyError) -> &'static str {
    match e {
        PolicyError::FloorNotMet { .. } => "floor",
        PolicyError::SecretStrandRequired => "secret",
        PolicyError::FirstContactRestricted => "first-contact",
        PolicyError::HorizonExceeded { .. } => "horizon",
        PolicyError::StalePolicy => "stale",
        _ => "other",
    }
}

struct Snap {
    alg_states: BTreeMap<AlgId, AlgState>,
    impl_states: BTreeMap<ImplId, (AlgState, bool)>,
    holds: BTreeSet<String>,
    woven: BTreeMap<(Profile, bool), BTreeSet<AlgId>>,
    outcomes: BTreeMap<(String, bool), Outcome>,
    profiles: BTreeMap<String, Profile>,
    mode: AuthMode,
    hash: [u8; 64],
}

fn outcomes(p: &Policy) -> BTreeMap<(String, bool), Outcome> {
    let names: Vec<String> = p.intents().map(|i| i.name.clone()).collect();
    let mut out = BTreeMap::new();
    for name in names {
        for secret_strand in [true, false] {
            let o = match p.check_seal(&name, p.issued_at, &SealContext { secret_strand }) {
                Ok(plan) => {
                    // Property 3: a strict intent is never accepted below its floor.
                    let it = p.intent(&name).unwrap();
                    let floor = p.profile(plan.profile).floor;
                    if it.strict {
                        assert!(
                            plan.counted_families.len() >= floor.families
                                && plan.counted_groups.len() >= floor.groups
                                && !plan.flags.contains(&Flag::ReducedFloor),
                            "strict intent {name} sealed below its floor"
                        );
                    }
                    if p.auth_mode() == AuthMode::WorstCase {
                        assert!(secret_strand, "worst case sealed without the secret strand");
                    }
                    Outcome::Sealed {
                        profile: plan.profile,
                        reduced: plan.flags.contains(&Flag::ReducedFloor),
                        held: plan.flags.contains(&Flag::HeldCounted),
                    }
                }
                Err(e) => Outcome::Refused(kind(&e)),
            };
            out.insert((name.clone(), secret_strand), o);
        }
    }
    out
}

fn snap(p: &Policy) -> Snap {
    let reg = p.registry();
    let mut holds = BTreeSet::new();
    for (id, e) in reg.iter() {
        if e.hold {
            holds.insert(format!("adv:{id:?}"));
        }
        if e.local_hold {
            holds.insert(format!("loc:{id:?}"));
        }
    }
    for (a, e) in reg.algs() {
        if e.hold {
            holds.insert(format!("adv:{a}"));
        }
        if e.local_hold {
            holds.insert(format!("loc:{a}"));
        }
    }
    Snap {
        alg_states: reg.algs().map(|(a, e)| (*a, e.state)).collect(),
        impl_states: reg
            .iter()
            .map(|(i, e)| (i.clone(), (e.state, e.retired)))
            .collect(),
        holds,
        woven: Profile::ALL
            .iter()
            .flat_map(|pr| {
                [true, false]
                    .into_iter()
                    .map(move |s| ((*pr, s), p.woven_strands(*pr, s).into_iter().collect()))
            })
            .collect(),
        outcomes: outcomes(p),
        profiles: p.intents().map(|i| (i.name.clone(), i.profile)).collect(),
        mode: p.auth_mode(),
        hash: p.state_hash(),
    }
}

/// The policy with every Hold released, to compare against.
fn without_holds(p: &Policy) -> Policy {
    let mut q = p.clone();
    let ids: Vec<ImplId> = q.registry.iter().map(|(i, _)| i.clone()).collect();
    for i in ids {
        q.registry.release_hold(&i).unwrap();
    }
    let algs: Vec<AlgId> = q.registry.algs().map(|(a, _)| *a).collect();
    for a in algs {
        q.registry.release_alg_hold(a).unwrap();
    }
    q
}

fn reference_mode(p: &Policy) -> AuthMode {
    let hit = p.production_algs().iter().any(|a| {
        a.group() != Group::Ec256
            && matches!(a.family(), Family::Lattice | Family::EllipticCurve)
            && p.registry().alg_state(*a) == Some(AlgState::Compromised)
    });
    if hit {
        AuthMode::WorstCase
    } else {
        AuthMode::Composite
    }
}

#[derive(Default, Debug)]
struct Witness {
    advisory_compromised: bool,
    advisory_released_hold: bool,
    advisory_shrank_weave: bool,
    advisory_switched_mode: bool,
    auto_changed_something: bool,
    auto_raised_profile: bool,
    auto_raise_refused: bool,
    held_counted: bool,
    reduced_floor: bool,
    transitions: usize,
}

fn rank(o: &Outcome) -> u8 {
    match o {
        Outcome::Refused(_) => 0,
        Outcome::Sealed { reduced: true, .. } => 1,
        Outcome::Sealed { reduced: false, .. } => 2,
    }
}

fn check(pre: &Snap, post: &Snap, act: &Act, p: &Policy, w: &mut Witness) {
    // 1. Forward only at both scopes; registrations never disappear; retirement is final.
    for (a, s) in &pre.alg_states {
        assert!(post.alg_states[a] >= *s, "state of {a} moved backward");
    }
    for (i, (s, retired)) in &pre.impl_states {
        let (s2, r2) = post.impl_states[i];
        assert!(s2 >= *s, "implementation state of {i:?} moved backward");
        assert!(r2 || !retired, "{i:?} came back from retirement");
    }
    // 2. Holds never change the weave or acceptance.
    let free = without_holds(p);
    for pr in Profile::ALL {
        for s in [true, false] {
            let woven: BTreeSet<AlgId> = free.woven_strands(pr, s).into_iter().collect();
            assert_eq!(
                woven,
                post.woven[&(pr, s)],
                "a Hold changed the weave of {pr}"
            );
            for a in &woven {
                assert!(
                    p.registry().alg_state(*a).unwrap() <= AlgState::Watch,
                    "{a} woven past Watch"
                );
            }
        }
    }
    let free_out = outcomes(&free);
    for (k, o) in &post.outcomes {
        let f = &free_out[k];
        assert_eq!(rank(o), rank(f), "a Hold changed the outcome of {k:?}");
        if let (Outcome::Sealed { profile: a, .. }, Outcome::Sealed { profile: b, .. }) = (o, f) {
            assert_eq!(a, b);
        }
        if let Outcome::Sealed { held, reduced, .. } = o {
            w.held_counted |= *held;
            w.reduced_floor |= *reduced;
        }
    }
    // 5. The mode follows the reference definition; implementation-scope and sentinel steps
    //    never change it.
    assert_eq!(post.mode, reference_mode(p), "authenticity mode");
    if post.mode == AuthMode::WorstCase {
        for pr in Profile::ALL {
            let auth = p.operational_auth(pr);
            assert!(auth.pairwise_aead && auth.composite.is_empty() && !auth.hash_based.is_empty());
        }
    }
    match act {
        Act::Auto(a) => {
            // 4. Automation only adds protection.
            for (k, o) in &pre.outcomes {
                assert!(
                    rank(&post.outcomes[k]) >= rank(o),
                    "automation {a:?} turned {k:?} from {o:?} into {:?}",
                    post.outcomes[k]
                );
            }
            for (n, pr) in &pre.profiles {
                assert!(post.profiles[n] >= *pr, "automation lowered a profile");
            }
            assert_eq!(pre.alg_states, post.alg_states, "automation moved a state");
            assert_eq!(
                pre.impl_states, post.impl_states,
                "automation moved a state"
            );
            assert!(
                pre.holds.is_subset(&post.holds),
                "automation cleared a Hold"
            );
            for (k, s) in &pre.woven {
                assert!(s.is_subset(&post.woven[k]), "automation removed a strand");
            }
            assert_eq!(pre.hash, post.hash, "automation changed the signed policy");
            assert_eq!(pre.mode, post.mode, "automation changed the mode");
            let changed =
                pre.holds != post.holds || pre.woven != post.woven || pre.profiles != post.profiles;
            w.auto_changed_something |= changed;
            if matches!(a, SafeAction::RaiseProfile { .. }) && pre.profiles != post.profiles {
                w.auto_raised_profile = true;
            }
        }
        Act::Advisory(d) => {
            for (a, s) in &post.alg_states {
                w.advisory_compromised |=
                    *s == AlgState::Compromised && pre.alg_states[a] != AlgState::Compromised;
            }
            w.advisory_released_hold |= !pre.holds.is_subset(&post.holds);
            w.advisory_shrank_weave |= pre.woven.iter().any(|(k, s)| !s.is_subset(&post.woven[k]));
            w.advisory_switched_mode |= pre.mode != post.mode;
            match d {
                Delta::SetState { .. } | Delta::Register { .. } | Delta::Retire { .. } => {
                    assert_eq!(pre.alg_states, post.alg_states);
                    assert_eq!(pre.mode, post.mode, "implementation scope changed the mode");
                }
                Delta::SetAlgState { alg, .. } if alg.group() == Group::Ec256 => {
                    assert_eq!(pre.mode, post.mode, "a sentinel changed the mode");
                    assert_eq!(pre.outcomes, post.outcomes, "a sentinel changed a seal");
                }
                _ => {}
            }
        }
    }
    w.transitions += 1;
}

fn step(p: &Policy, a: &Act, w: &mut Witness) -> Option<Policy> {
    let mut q = p.clone();
    let r = match a {
        Act::Advisory(d) => q.apply_delta(d),
        Act::Auto(s) => q.apply_safe(s).map(|_| ()),
    };
    match r {
        Ok(()) => Some(q),
        Err(PolicyError::AutomationRefused(_)) => {
            w.auto_raise_refused = true;
            assert_eq!(&q, p, "a refused action changed the policy");
            None
        }
        Err(_) => {
            assert_eq!(&q, p, "a rejected action changed the policy");
            None
        }
    }
}

fn full_key(p: &Policy) -> Vec<u8> {
    let mut k = p.state_bytes();
    k.extend_from_slice(&p.local_bytes());
    k
}

// ---------------------------------------------------------------------------------------------
// Model A: small registry, exhaustive until closed.
// ---------------------------------------------------------------------------------------------

/// Search depth bound of model A; the reachable set closes before it.
const DEPTH_A: usize = 40;

fn small_ids() -> [ImplId; 4] {
    [
        ImplId::new(AlgId::MlKem768, "m", 1),
        ImplId::new(AlgId::FrodoKem976, "f", 1),
        ImplId::new(AlgId::P384Ecdh, "e", 1),
        ImplId::new(AlgId::SecretStrand, "s", 1),
    ]
}

fn initial_a() -> Policy {
    let mut r = Registry::new();
    for id in small_ids() {
        r.register(id, AlgState::Active).unwrap();
    }
    let intents = vec![
        intent("fc", Profile::Compact, 30 * 86_400, true, true),
        intent("strict", Profile::Default, 10 * YEAR_SECS, true, false),
        intent("cont", Profile::Default, 10 * YEAR_SECS, false, false),
    ];
    Policy::from_parts(r, intents, crate::profile::EPOCH_2026, 1_000_000)
}

fn actions_a() -> Vec<Act> {
    let mut v = Vec::new();
    for alg in [AlgId::MlKem768, AlgId::FrodoKem976] {
        for to in [AlgState::Watch, AlgState::Compromised] {
            v.push(Act::Advisory(Delta::SetAlgState { alg, to }));
        }
        v.push(Act::Auto(SafeAction::HoldAlgorithm { alg }));
    }
    for to in [AlgState::Watch, AlgState::Deprecated, AlgState::Compromised] {
        v.push(Act::Advisory(Delta::SetAlgState {
            alg: AlgId::P384Ecdh,
            to,
        }));
    }
    v.push(Act::Advisory(Delta::PlaceAlgHold {
        alg: AlgId::P384Ecdh,
    }));
    v.push(Act::Advisory(Delta::ReleaseAlgHold {
        alg: AlgId::P384Ecdh,
    }));
    v.push(Act::Auto(SafeAction::HoldAlgorithm {
        alg: AlgId::P384Ecdh,
    }));
    v.push(Act::Auto(SafeAction::EnableStandby {
        family: Family::Lattice,
    }));
    v.push(Act::Advisory(Delta::RaiseProfile {
        intent: "fc".into(),
        to: Profile::Default,
    }));
    v.push(Act::Auto(SafeAction::RaiseProfile {
        intent: "strict".into(),
        to: Profile::Maximum,
    }));
    v.push(Act::Auto(SafeAction::RaiseProfile {
        intent: "fc".into(),
        to: Profile::Default,
    }));
    v
}

#[test]
fn model_a_exhaustive_seal_outcome_invariants() {
    let acts = actions_a();
    let init = initial_a();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    seen.insert(full_key(&init));
    let mut frontier = vec![init];
    let mut w = Witness::default();
    let mut closed_at = None;
    for depth in 1..=DEPTH_A {
        let mut next = Vec::new();
        for p in &frontier {
            let before = snap(p);
            for a in &acts {
                if let Some(q) = step(p, a, &mut w) {
                    check(&before, &snap(&q), a, &q, &mut w);
                    if seen.insert(full_key(&q)) {
                        next.push(q);
                    }
                }
            }
        }
        if next.is_empty() {
            closed_at = Some(depth);
            break;
        }
        frontier = next;
    }
    let closed_at = closed_at.expect("model A did not close; raise DEPTH_A");
    assert!(seen.len() > 1000, "only {} states explored", seen.len());
    assert!(
        w.advisory_compromised
            && w.advisory_released_hold
            && w.advisory_shrank_weave
            && w.advisory_switched_mode,
        "{w:?}"
    );
    assert!(
        w.auto_changed_something
            && w.auto_raised_profile
            && w.auto_raise_refused
            && w.held_counted
            && w.reduced_floor,
        "{w:?}"
    );
    eprintln!(
        "model A: {} states, {} transitions, closed at depth {closed_at}",
        seen.len(),
        w.transitions
    );
}

// ---------------------------------------------------------------------------------------------
// Model B: the standard registry, every identity, sentinels and both signature modes.
// ---------------------------------------------------------------------------------------------

fn initial_b() -> Policy {
    let intents = vec![
        intent("hello", Profile::Compact, 30 * 86_400, true, true),
        intent("c-strict", Profile::Compact, YEAR_SECS, true, false),
        intent("c-cont", Profile::Compact, YEAR_SECS, false, false),
        intent("d-strict", Profile::Default, 10 * YEAR_SECS, true, false),
        intent("d-cont", Profile::Default, 10 * YEAR_SECS, false, false),
        intent("m-strict", Profile::Maximum, 30 * YEAR_SECS, true, false),
        intent("m-cont", Profile::Maximum, 30 * YEAR_SECS, false, false),
    ];
    Policy::from_parts(
        Registry::standard(),
        intents,
        crate::profile::EPOCH_2026,
        1_000_000,
    )
}

fn actions_b(p: &Policy) -> Vec<Act> {
    let mut v = Vec::new();
    for alg in AlgId::ALL {
        for to in [AlgState::Watch, AlgState::Deprecated, AlgState::Compromised] {
            v.push(Act::Advisory(Delta::SetAlgState { alg, to }));
        }
    }
    for alg in [AlgId::Hqc3, AlgId::Hqc5] {
        v.push(Act::Advisory(Delta::SetAlgState {
            alg,
            to: AlgState::Active,
        }));
    }
    let ids: Vec<ImplId> = p.registry().iter().map(|(i, _)| i.clone()).collect();
    for id in &ids {
        v.push(Act::Advisory(Delta::SetState {
            id: id.clone(),
            to: AlgState::Compromised,
        }));
        v.push(Act::Auto(SafeAction::PlaceHold { id: id.clone() }));
    }
    let twin = ImplId::new(
        AlgId::MlKem768,
        strand_ids::ML_KEM_TWIN.0,
        strand_ids::ML_KEM_TWIN.1,
    );
    v.push(Act::Advisory(Delta::Retire { id: twin.clone() }));
    v.push(Act::Advisory(Delta::Register {
        id: ImplId::new(AlgId::MlKem768, strand_ids::ML_KEM_TWIN.0, 2_000),
        state: AlgState::Active,
    }));
    v.push(Act::Advisory(Delta::PlaceHold { id: twin.clone() }));
    v.push(Act::Advisory(Delta::ReleaseHold { id: twin }));
    for alg in AlgId::ALL
        .into_iter()
        .filter(|a| a.kind() == abri_core::AlgKind::Kem)
    {
        v.push(Act::Advisory(Delta::PlaceAlgHold { alg }));
        v.push(Act::Advisory(Delta::ReleaseAlgHold { alg }));
        v.push(Act::Auto(SafeAction::HoldAlgorithm { alg }));
    }
    v.push(Act::Auto(SafeAction::HoldAlgorithm {
        alg: AlgId::SecretStrand,
    }));
    v.push(Act::Advisory(Delta::AcceptRisk {
        id: ImplId::new(
            AlgId::McEliece6960119,
            strand_ids::MCELIECE.0,
            strand_ids::MCELIECE.1,
        ),
    }));
    v.push(Act::Advisory(Delta::EnableStandby {
        alg: AlgId::McEliece6960119,
    }));
    for family in Family::ALL {
        v.push(Act::Auto(SafeAction::EnableStandby { family }));
    }
    for name in p.intents().map(|i| i.name.clone()).collect::<Vec<_>>() {
        v.push(Act::Advisory(Delta::RaiseProfile {
            intent: name.clone(),
            to: Profile::Maximum,
        }));
        for to in [Profile::Default, Profile::Maximum] {
            v.push(Act::Auto(SafeAction::RaiseProfile {
                intent: name.clone(),
                to,
            }));
        }
    }
    v
}

/// Exhaustive depth of model B over the whole alphabet.
const DEPTH_B: usize = 2;
/// Random walks of model B after the exhaustive part, and their length.
const WALKS_B: usize = 300;
const WALK_LEN_B: usize = 24;

#[test]
fn model_b_full_registry_bounded_check() {
    let init = initial_b();
    let acts = actions_b(&init);
    let mut w = Witness::default();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    seen.insert(full_key(&init));
    let mut frontier = vec![init.clone()];
    for _ in 0..DEPTH_B {
        let mut next = Vec::new();
        for p in &frontier {
            let before = snap(p);
            for a in &acts {
                if let Some(q) = step(p, a, &mut w) {
                    check(&before, &snap(&q), a, &q, &mut w);
                    if seen.insert(full_key(&q)) {
                        next.push(q);
                    }
                }
            }
        }
        frontier = next;
    }
    let exhaustive_states = seen.len();
    let exhaustive_transitions = w.transitions;
    // Seeded random walks (xorshift64*), deterministic across runs.
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut rnd = move |n: usize| {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    };
    for _ in 0..WALKS_B {
        let mut p = init.clone();
        for _ in 0..WALK_LEN_B {
            let a = &acts[rnd(acts.len())];
            let before = snap(&p);
            if let Some(q) = step(&p, a, &mut w) {
                check(&before, &snap(&q), a, &q, &mut w);
                seen.insert(full_key(&q));
                p = q;
            }
        }
    }
    assert!(
        w.advisory_compromised
            && w.advisory_released_hold
            && w.advisory_shrank_weave
            && w.advisory_switched_mode,
        "{w:?}"
    );
    assert!(
        w.auto_changed_something && w.auto_raised_profile && w.held_counted && w.reduced_floor,
        "{w:?}"
    );
    eprintln!(
        "model B: {} actions; exhaustive to depth {DEPTH_B}: {exhaustive_states} states, \
         {exhaustive_transitions} transitions; with {WALKS_B} random walks of length \
         {WALK_LEN_B}: {} states, {} transitions",
        acts.len(),
        seen.len(),
        w.transitions
    );
}

#[test]
fn model_b_reaches_worst_case_and_recovers_a_faulty_identity() {
    // Directed sequences that the bounded search covers only in part.
    let mut p = initial_b();
    for alg in [AlgId::X25519, AlgId::Ed25519] {
        p.apply_delta(&Delta::SetAlgState {
            alg,
            to: AlgState::Compromised,
        })
        .unwrap();
    }
    assert_eq!(p.auth_mode(), AuthMode::Composite);
    let twin = ImplId::new(
        AlgId::MlKem768,
        strand_ids::ML_KEM_TWIN.0,
        strand_ids::ML_KEM_TWIN.1,
    );
    for id in p
        .registry()
        .engines(AlgId::MlKem768, EngineUse::Seal)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>()
    {
        p.apply_delta(&Delta::SetState {
            id,
            to: AlgState::Compromised,
        })
        .unwrap();
    }
    assert_eq!(p.auth_mode(), AuthMode::Composite);
    assert!(!p
        .woven_strands(Profile::Default, true)
        .contains(&AlgId::MlKem768));
    // A new twin identity over the same faulty engines does not run; a patched engine does.
    let v2 = ImplId::new(AlgId::MlKem768, strand_ids::ML_KEM_TWIN.0, 2_000);
    p.apply_delta(&Delta::Register {
        id: v2.clone(),
        state: AlgState::Active,
    })
    .unwrap();
    assert!(!p.engine_allowed(&v2, EngineUse::Seal));
    let patched = ImplId::new(AlgId::MlKem768, "libcrux-ml-kem@0.0.14", 14);
    p.apply_delta(&Delta::Register {
        id: patched.clone(),
        state: AlgState::Active,
    })
    .unwrap();
    p.apply_delta(&Delta::Retire { id: twin }).unwrap();
    assert_eq!(
        p.registry().engines(AlgId::MlKem768, EngineUse::Seal),
        vec![&patched]
    );
    assert!(p
        .woven_strands(Profile::Default, true)
        .contains(&AlgId::MlKem768));
    p.apply_delta(&Delta::SetAlgState {
        alg: AlgId::MlDsa87,
        to: AlgState::Compromised,
    })
    .unwrap();
    assert_eq!(p.auth_mode(), AuthMode::WorstCase);
    let o = outcomes(&p);
    assert!(o
        .iter()
        .all(|((_, s), out)| *s || matches!(out, Outcome::Refused(_))));
}
