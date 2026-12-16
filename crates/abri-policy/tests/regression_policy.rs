// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Regression tests of the policy: canary signals, Holds, implementation scope, sentinels,
//! staleness, the policy hash, issuer quorums and open-time floors. Each test replays an attack
//! and checks that it fails.

use std::cell::Cell;

use abri_core::{AlgId, AlgState, Family, ImplId};
use abri_policy::registry::strand_ids;
use abri_policy::*;

const T0: u64 = 1_767_225_600 + 100 * 86_400;
const S: SealContext = SealContext {
    secret_strand: true,
};
const NS: SealContext = SealContext {
    secret_strand: false,
};

fn policy() -> Policy {
    let mut p = Policy::standard(T0, 30 * 86_400);
    p.load_intents_toml(
        "[[intent]]\nname='pay'\nprofile='default'\nsecrecy_years=10\n\
         [[intent]]\nname='pay-lax'\nprofile='default'\nsecrecy_years=10\nstrict=false\n\
         [[intent]]\nname='arch'\nprofile='maximum'\nsecrecy_years=40\n\
         [[intent]]\nname='hello'\nprofile='compact'\nsecrecy_days=30\nfirst_contact=true\n",
    )
    .unwrap();
    p
}

fn id(alg: AlgId, (name, version): (&str, u32)) -> ImplId {
    ImplId::new(alg, name, version)
}

fn hpke(alg: AlgId) -> ImplId {
    id(alg, strand_ids::HPKE)
}

/// Toy quorum of five members, threshold three: member i signs with byte i then the message.
struct Toy {
    calls: Cell<usize>,
}

impl QuorumVerifier for Toy {
    fn signers(&self) -> usize {
        5
    }
    fn threshold(&self) -> usize {
        3
    }
    fn verify_signer(&self, signer: u16, m: &[u8], s: &[u8]) -> bool {
        self.calls.set(self.calls.get() + 1);
        s.len() == m.len() + 1 && s[0] == signer as u8 && &s[1..] == m
    }
}

fn toy() -> Toy {
    Toy {
        calls: Cell::new(0),
    }
}

fn advise(p: &mut Policy, deltas: Vec<Delta>, at: u64) {
    let mut a = Advisory::new(p, deltas, at, 30 * 86_400).unwrap();
    let m = a.signing_message();
    a.signatures = (0..3u16)
        .map(|i| AdvisorySignature {
            signer: i,
            bytes: [&[i as u8][..], &m[..]].concat(),
        })
        .collect();
    p.apply_advisory(&a, &toy(), at).unwrap();
}

/// One canary signal no longer halts sealing, and nothing automatic is irreversible.
#[test]
fn b09_canary_signals_cannot_halt_sealing_or_move_states() {
    let mut p = policy();
    let mut d = Detector::new(DetectorConfig::default());
    // A presented (unverified) claim on P-384 only raises an alarm.
    let acts = d.observe(T0, Signal::CanaryTriggered, &hpke(AlgId::P384Ecdh));
    assert!(acts.iter().all(|a| matches!(a, SafeAction::Alarm { .. })));
    for a in &acts {
        p.apply_safe(a).unwrap();
    }
    assert_eq!(
        p.registry().alg_state(AlgId::P384Ecdh),
        Some(AlgState::Active)
    );
    let plan = p.check_seal("pay", T0, &S).unwrap();
    assert!(!plan.flagged);
    // A reduced-width (calibration) claim, or one confirmed by a single engine, only alarms.
    for (full_width, independent_engines) in [(false, 2), (true, 1)] {
        let ev = ClaimEvidence {
            alg: AlgId::MlKem768,
            implementation: None,
            full_width,
            independent_engines,
        };
        let acts = d.observe_claim(T0 + 1, &ev);
        assert!(acts.iter().all(|a| matches!(a, SafeAction::Alarm { .. })));
    }
    // A claim verified at full width by two independent engines holds the algorithm: the
    // strand stays woven, every seal still goes through (flagged where the Hold matters), and
    // the state never moves.
    let mut d = Detector::new(DetectorConfig::default());
    for alg in [AlgId::P384Ecdh, AlgId::MlKem768] {
        let ev = ClaimEvidence {
            alg,
            implementation: None,
            full_width: true,
            independent_engines: 2,
        };
        for a in d.observe_claim(T0 + 2, &ev) {
            p.apply_safe(&a).unwrap();
        }
        assert_eq!(p.registry().alg_state(alg), Some(AlgState::Active));
    }
    let plan = p.check_seal("pay", T0, &S).unwrap();
    assert_eq!(plan.flags, vec![Flag::HeldCounted]);
    assert!(
        p.check_seal("hello", T0, &NS).is_ok(),
        "first contact goes on"
    );
    // Holds are reversible by advisory; Watch exists only through an advisory.
    advise(
        &mut p,
        vec![
            Delta::ReleaseAlgHold {
                alg: AlgId::P384Ecdh,
            },
            Delta::ReleaseAlgHold {
                alg: AlgId::MlKem768,
            },
        ],
        T0 + 3,
    );
    assert!(!p.check_seal("pay", T0 + 3, &S).unwrap().flagged);
}

/// A Hold stops a strand from counting unless the floor needs it, and then
/// the plan is flagged.
#[test]
fn b10_hold_stops_counting_or_flags() {
    let mut p = policy();
    for name in [
        strand_ids::ML_KEM_TWIN,
        strand_ids::ML_KEM_LIBCRUX,
        strand_ids::ML_KEM_RUSTCRYPTO,
    ] {
        p.apply_safe(&SafeAction::PlaceHold {
            id: id(AlgId::MlKem768, name),
        })
        .unwrap();
    }
    p.apply_safe(&SafeAction::PlaceHold {
        id: id(AlgId::FrodoKem976, strand_ids::FRODO),
    })
    .unwrap();
    // Without the lattice strands the Default floor (3 families) is not met, so they count
    // again and the envelope is flagged: a Hold never stops traffic.
    let plan = p.check_seal("pay", T0, &S).unwrap();
    assert!(plan.counted_families.contains(&Family::Lattice));
    assert_eq!(plan.flags, vec![Flag::HeldCounted]);
    // Once HQC counts, the floor is met without them: Lattice no longer counts and nothing is
    // flagged.
    advise(
        &mut p,
        vec![Delta::SetAlgState {
            alg: AlgId::Hqc3,
            to: AlgState::Active,
        }],
        T0 + 1,
    );
    let plan = p.check_seal("pay", T0 + 1, &S).unwrap();
    assert!(!plan.counted_families.contains(&Family::Lattice));
    assert!(!plan.flagged);
    assert!(
        plan.strands.contains(&AlgId::MlKem768),
        "held strands stay woven"
    );
}

/// A Hold never re-weaves a Compromised strand, so new seals open.
#[test]
fn b10_hold_never_reweaves_a_compromised_strand() {
    let mut p = policy();
    advise(
        &mut p,
        vec![Delta::SetAlgState {
            alg: AlgId::MlKem768,
            to: AlgState::Compromised,
        }],
        T0,
    );
    assert!(!p
        .check_seal("pay", T0, &S)
        .unwrap()
        .strands
        .contains(&AlgId::MlKem768));
    let mut d = Detector::new(DetectorConfig::default());
    let ml = id(AlgId::MlKem768, strand_ids::ML_KEM_TWIN);
    for t in 0..3 {
        for a in d.observe(T0 + t, Signal::ForgeryAttempt, &ml) {
            p.apply_safe(&a).unwrap();
        }
    }
    assert!(p.registry().get(&ml).unwrap().is_held());
    let plan = p.check_seal("pay", T0, &S).unwrap();
    assert!(!plan.strands.contains(&AlgId::MlKem768));
    let opened = p.may_open("pay", &plan.strands, false, false).unwrap();
    assert!(!opened.counted_families.is_empty());
}

/// An implementation fault stays at implementation scope, and a new identity
/// recovers.
#[test]
fn b11_implementation_scope_stays_local_and_a_new_identity_recovers() {
    let mut p = policy();
    // The registry holds the identities that the strands report.
    for alg in abri_strands::available() {
        let s = abri_strands::strand(alg).unwrap();
        assert!(
            p.registry().get(&s.implementation()).is_some(),
            "{alg}: {:?} is not registered",
            s.implementation()
        );
    }
    for alg in [AlgId::MlKem768, AlgId::MlKem1024] {
        let twin = abri_strands::twin_strand(alg).unwrap().implementation();
        assert!(p.registry().get(&twin).is_some(), "{twin:?}");
    }
    // A twin fault in libcrux-ml-kem marks that identity only.
    let lib = id(AlgId::MlKem768, strand_ids::ML_KEM_LIBCRUX);
    advise(
        &mut p,
        vec![Delta::SetState {
            id: lib.clone(),
            to: AlgState::Compromised,
        }],
        T0,
    );
    assert_eq!(
        p.registry().alg_state(AlgId::MlKem768),
        Some(AlgState::Active)
    );
    assert_eq!(p.auth_mode(), AuthMode::Composite);
    let twin = id(AlgId::MlKem768, strand_ids::ML_KEM_TWIN);
    assert!(
        !p.engine_allowed(&twin, EngineUse::Seal),
        "the twin runs libcrux"
    );
    let rc = id(AlgId::MlKem768, strand_ids::ML_KEM_RUSTCRYPTO);
    assert!(p.engine_allowed(&rc, EngineUse::Seal));
    assert!(p.may_open_algs(&[AlgId::MlKem768], false).is_ok());
    // With every engine faulty, ML-KEM-768 neither seals nor opens, the algorithm is still
    // Active and the mode is unchanged.
    advise(
        &mut p,
        vec![Delta::SetState {
            id: rc,
            to: AlgState::Compromised,
        }],
        T0 + 1,
    );
    assert_eq!(
        p.may_open_algs(&[AlgId::MlKem768], false),
        Err(PolicyError::NoEngine(AlgId::MlKem768))
    );
    assert!(!p
        .check_seal("pay", T0 + 1, &S)
        .unwrap()
        .strands
        .contains(&AlgId::MlKem768));
    assert_eq!(p.auth_mode(), AuthMode::Composite);
    // A patched implementation enters as a new identity and the faulty one is retired.
    let patched = ImplId::new(AlgId::MlKem768, "libcrux-ml-kem@0.0.14", 14);
    advise(
        &mut p,
        vec![
            Delta::Register {
                id: patched.clone(),
                state: AlgState::Active,
            },
            Delta::Retire { id: lib.clone() },
        ],
        T0 + 2,
    );
    assert!(p.engine_allowed(&patched, EngineUse::Seal));
    assert!(!p.engine_allowed(&lib, EngineUse::Migration), "retired");
    assert!(p.may_open_algs(&[AlgId::MlKem768], false).is_ok());
    assert!(p
        .check_seal("pay", T0 + 2, &S)
        .unwrap()
        .strands
        .contains(&AlgId::MlKem768));
}

/// A sentinel's fall does not lower floors, and strict intents halt below their floor in
/// every mode.
#[test]
fn b12_sentinels_never_lower_floors_and_strict_intents_halt() {
    let mut p = policy();
    advise(
        &mut p,
        vec![
            Delta::SetAlgState {
                alg: AlgId::MlKem768,
                to: AlgState::Watch,
            },
            Delta::SetAlgState {
                alg: AlgId::FrodoKem976,
                to: AlgState::Watch,
            },
            Delta::SetAlgState {
                alg: AlgId::P384Ecdh,
                to: AlgState::Deprecated,
            },
        ],
        T0,
    );
    assert!(p.check_seal("pay", T0, &S).is_err());
    advise(
        &mut p,
        vec![
            Delta::SetAlgState {
                alg: AlgId::X25519,
                to: AlgState::Compromised,
            },
            Delta::SetAlgState {
                alg: AlgId::Ed25519,
                to: AlgState::Compromised,
            },
        ],
        T0 + 1,
    );
    assert_eq!(p.auth_mode(), AuthMode::Composite);
    assert!(matches!(
        p.check_seal("pay", T0 + 1, &S),
        Err(PolicyError::FloorNotMet {
            families: 1,
            need_families: 3,
            ..
        })
    ));
    // A continuity intent seals at the reduced floor and is flagged.
    let plan = p.check_seal("pay-lax", T0 + 1, &S).unwrap();
    assert_eq!(plan.counted_families, vec![Family::Symmetric]);
    assert_eq!(plan.flags, vec![Flag::ReducedFloor]);
    // Even in real worst-case mode, strict intents keep their floor.
    advise(
        &mut p,
        vec![Delta::SetAlgState {
            alg: AlgId::MlDsa65,
            to: AlgState::Compromised,
        }],
        T0 + 2,
    );
    assert_eq!(p.auth_mode(), AuthMode::WorstCase);
    assert!(p.check_seal("pay", T0 + 2, &S).is_err());
    assert!(p.check_seal("arch", T0 + 2, &S).is_err());
}

/// After the grace period non-strict intents move to Maximum, flagged.
#[test]
fn b25_stale_policy_moves_continuity_to_maximum() {
    let p = policy();
    let late = T0 + 30 * 86_400 + 7 * 86_400 + 1;
    assert_eq!(p.staleness(late), Staleness::Stale);
    assert_eq!(p.check_seal("pay", late, &S), Err(PolicyError::StalePolicy));
    let plan = p.check_seal("pay-lax", late, &S).unwrap();
    assert_eq!(plan.profile, Profile::Maximum);
    assert_eq!(plan.flags, vec![Flag::Stale]);
}

/// Open-time floors and the mandatory secret strand.
#[test]
fn m4_open_applies_the_seal_rules() {
    let p = policy();
    for algs in [
        &[AlgId::SecretStrand][..],
        &[AlgId::X25519, AlgId::SecretStrand][..],
    ] {
        assert!(matches!(
            p.may_open("arch", algs, false, false),
            Err(PolicyError::FloorNotMet { .. })
        ));
    }
    assert_eq!(
        p.may_open(
            "arch",
            &[AlgId::MlKem1024, AlgId::FrodoKem1344, AlgId::P384Ecdh],
            false,
            false
        ),
        Err(PolicyError::SecretStrandRequired)
    );
    assert!(p
        .may_open(
            "arch",
            &[
                AlgId::MlKem1024,
                AlgId::FrodoKem1344,
                AlgId::Hqc5,
                AlgId::P384Ecdh,
                AlgId::SecretStrand
            ],
            false,
            false
        )
        .is_ok());
}

/// Local intents and local automation never make an advisory fail its policy hash.
#[test]
fn b15_local_configuration_does_not_break_the_feed() {
    let mut issuer_view = Policy::standard(T0, 30 * 86_400);
    let mut client = policy();
    client.set_grace(1);
    client
        .apply_safe(&SafeAction::PlaceHold {
            id: hpke(AlgId::P384Ecdh),
        })
        .unwrap();
    let deltas = vec![Delta::SetAlgState {
        alg: AlgId::MlKem768,
        to: AlgState::Compromised,
    }];
    let mut a = Advisory::new(&issuer_view, deltas, T0 + 1, 86_400).unwrap();
    let m = a.signing_message();
    a.signatures = (0..3u16)
        .map(|i| AdvisorySignature {
            signer: i,
            bytes: [&[i as u8][..], &m[..]].concat(),
        })
        .collect();
    issuer_view.apply_advisory(&a, &toy(), T0 + 1).unwrap();
    client.apply_advisory(&a, &toy(), T0 + 1).unwrap();
    assert_eq!(client.state_hash(), issuer_view.state_hash());
    assert_eq!(
        client.registry().alg_state(AlgId::MlKem768),
        Some(AlgState::Compromised)
    );
    // Two disjoint quorums are impossible: thresholds with 2M <= N are refused.
    struct Half;
    impl QuorumVerifier for Half {
        fn signers(&self) -> usize {
            4
        }
        fn threshold(&self) -> usize {
            2
        }
        fn verify_signer(&self, _: u16, _: &[u8], _: &[u8]) -> bool {
            true
        }
    }
    let next = Advisory::new(&client, vec![], T0 + 2, 86_400).unwrap();
    assert!(matches!(
        client.apply_advisory(&next, &Half, T0 + 2),
        Err(PolicyError::WeakQuorum { .. })
    ));
}

/// Repeated or out-of-range signer indices are rejected before any verification.
#[test]
fn b20_repeated_signer_indices_cost_nothing() {
    let mut p = policy();
    let mut a = Advisory::new(&p, vec![], T0, 1).unwrap();
    a.signatures = (0..256)
        .map(|_| AdvisorySignature {
            signer: 0,
            bytes: vec![0; 11_000],
        })
        .collect();
    let q = toy();
    assert_eq!(p.apply_advisory(&a, &q, T0), Err(PolicyError::BadSigner(0)));
    assert_eq!(q.calls.get(), 0);
    a.signatures = vec![AdvisorySignature {
        signer: 7,
        bytes: vec![],
    }];
    assert_eq!(p.apply_advisory(&a, &q, T0), Err(PolicyError::BadSigner(7)));
    assert_eq!(q.calls.get(), 0);
}

/// Issuers are verified through [`IssuerKey`] and must carry a hash-based
/// component; in worst-case mode, signers without one never count.
#[test]
fn b07_advisories_need_hash_based_issuers_in_worst_case() {
    struct Key(Vec<AlgId>, u8);
    impl IssuerKey for Key {
        fn algs(&self) -> Vec<AlgId> {
            self.0.clone()
        }
        fn verify(&self, m: &[u8], s: &[u8]) -> bool {
            s.len() == m.len() + 1 && s[0] == self.1 && &s[1..] == m
        }
        fn verifying_key(&self) -> Vec<u8> {
            vec![self.1]
        }
    }
    let authority = vec![AlgId::MlDsa65, AlgId::EcdsaP384, AlgId::SlhDsaSha2_128s];
    let quorum = IssuerQuorum::new(
        (0..5u8)
            .map(|i| Box::new(Key(authority.clone(), i)) as Box<dyn IssuerKey + Send + Sync>)
            .collect(),
        3,
    )
    .unwrap();
    assert!(matches!(
        IssuerQuorum::new(
            vec![Box::new(Key(vec![AlgId::MlDsa65, AlgId::EcdsaP384], 0))],
            1
        ),
        Err(PolicyError::InvalidIssuer(_))
    ));
    let mut p = policy();
    let lattice_and_curves: Vec<Delta> = [
        AlgId::MlKem768,
        AlgId::MlKem1024,
        AlgId::FrodoKem976,
        AlgId::FrodoKem1344,
        AlgId::MlDsa65,
        AlgId::MlDsa87,
        AlgId::EcdsaP384,
        AlgId::P384Ecdh,
    ]
    .into_iter()
    .map(|alg| Delta::SetAlgState {
        alg,
        to: AlgState::Compromised,
    })
    .collect();
    advise(&mut p, lattice_and_curves, T0);
    assert_eq!(p.auth_mode(), AuthMode::WorstCase);
    // A forger with operational keys (an undeclared verifier) can no longer extend the chain.
    let mut forged = Advisory::new(&p, vec![], T0 + 1, 86_400 * 365).unwrap();
    let m = forged.signing_message();
    forged.signatures = (0..3u16)
        .map(|i| AdvisorySignature {
            signer: i,
            bytes: [&[i as u8][..], &m[..]].concat(),
        })
        .collect();
    assert!(matches!(
        p.clone().apply_advisory(&forged, &toy(), T0 + 1),
        Err(PolicyError::QuorumNotReached { valid: 0, .. })
    ));
    p.apply_advisory(&forged, &quorum, T0 + 1).unwrap();
}

/// L-10, L-11: the oldest advisory leaves the withdrawal window and the error says so;
/// a policy that has applied an advisory refuses local renewal even after withdrawal.
#[test]
fn l10_l11_withdraw_window_and_renewal_are_reported() {
    let mut p = policy();
    let first = Advisory::new(&p, Vec::new(), T0, 30 * 86_400).unwrap();
    let first_hash = first.hash();
    advise(&mut p, Vec::new(), T0);
    assert_eq!(p.seq(), 1);
    // The newest advisory stays withdrawable; withdrawal keeps the sequence.
    let n = abri_policy::policy::MAX_WITHDRAWABLE;
    for _ in 0..n {
        advise(&mut p, Vec::new(), T0);
    }
    match p.withdraw_advisory(&first_hash) {
        Err(PolicyError::Malformed(m)) => assert!(m.contains("4096"), "{m}"),
        other => panic!("expected Malformed, got {other:?}"),
    }
    let last = Advisory::new(&p, Vec::new(), T0, 30 * 86_400).unwrap();
    let last_hash = last.hash();
    advise(&mut p, Vec::new(), T0);
    p.withdraw_advisory(&last_hash).unwrap();
    assert!(matches!(
        p.renew_local(T0, 30 * 86_400),
        Err(PolicyError::NotRenewable)
    ));
    assert!(PolicyError::StalePolicy
        .to_string()
        .contains("cannot be renewed locally"));
}
