// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Regression tests on the encryption side: advisory skew between sender and receiver, the cost
//! of the locator search, engine selection on every signing and verification path, and peer
//! labels.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use abri::*;
use abri_core::{AlgId, AlgState, ImplId};
use abri_policy::EngineUse;

const T0: u64 = 1_800_000_000;

type Log = Arc<Mutex<Vec<Error>>>;

fn logged(engine: Engine) -> (Engine, Log) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    let engine = engine.with_failure_log(move |e| sink.lock().unwrap().push(e.clone()));
    (engine, log)
}

fn engine_at(t: u64) -> Engine {
    Engine::with_policy(default_policy(T0, DEFAULT_POLICY_VALIDITY_SECS)).at(t)
}

fn officers() -> Vec<AuthorityKey> {
    (0..3)
        .map(|_| AuthorityKey::generate_for(Profile::Compact).unwrap())
        .collect()
}

/// Applies `deltas` to `engine` through a 2-of-3 authority advisory of `members`.
fn advise(engine: &Engine, members: &[AuthorityKey], deltas: Vec<Delta>) {
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let mut adv = engine.build_advisory(deltas, 90 * 86_400).unwrap();
    engine
        .sign_advisory(&mut adv, &[(0, &members[0]), (2, &members[2])])
        .unwrap();
    engine.apply_authority_advisory(&adv, &issuers, 2).unwrap();
}

fn alg_state(alg: AlgId, to: AlgState) -> Vec<Delta> {
    vec![Delta::SetAlgState { alg, to }]
}

/// A receiver identity with one relationship, and the sender's bundle of it exported by
/// `engine`.
fn receiver_and_bundle(engine: &Engine) -> (Identity, PeerBundle) {
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact, Profile::Default]).unwrap();
    let s = SecretStrand::generate().unwrap();
    bank.install_secret("sender", s.clone()).unwrap();
    let to = engine
        .export_public_until(&bank, T0 + 86_400)
        .unwrap()
        .with_secret(s);
    (bank, to)
}

/// The sender one Deprecated advisory ahead of its
/// receiver. The envelope opens on the receiver's floor; the profile reported is the one the
/// strands meet under the receiver's policy, the header's claim is reported beside it and the
/// divergence goes to the failure log as a warning. Once the receiver catches up, the profile
/// agrees again.
#[test]
fn fa2_envelopes_open_with_the_sender_one_deprecated_advisory_ahead() {
    let members = officers();
    let sender = engine_at(T0 + 10);
    let (receiver, log) = logged(engine_at(T0 + 10));
    let (bank, to) = receiver_and_bundle(&sender);
    let expect = Expect::intent("default");
    let before = sender
        .seal("default", std::slice::from_ref(&to), b"before")
        .unwrap();
    let o = receiver.open(&bank, &before, &expect).unwrap();
    assert_eq!(
        (o.profile, o.claimed_profile),
        (Some(Profile::Default), Profile::Default)
    );
    assert!(!o.profile_diverges() && log.lock().unwrap().is_empty());

    advise(
        &sender,
        &members,
        alg_state(AlgId::FrodoKem976, AlgState::Deprecated),
    );
    assert_eq!(
        sender.plan("default", true).unwrap(),
        vec![
            AlgId::MlKem768,
            AlgId::Hqc3,
            AlgId::P384Ecdh,
            AlgId::SecretStrand
        ]
    );
    let env = sender.seal("default", &[to], b"one ahead").unwrap();
    let o = receiver.open(&bank, &env, &expect).unwrap();
    assert_eq!(&o.plaintext[..], b"one ahead");
    assert_eq!(o.claimed_profile, Profile::Default);
    assert_eq!(o.profile, Some(Profile::Compact));
    assert!(o.profile_diverges());
    assert_eq!(log.lock().unwrap().last(), Some(&Error::ProfileMismatch));

    advise(
        &receiver,
        &members,
        alg_state(AlgId::FrodoKem976, AlgState::Deprecated),
    );
    let o = receiver.open(&bank, &env, &expect).unwrap();
    assert_eq!(o.profile, Some(Profile::Default));
    assert!(!o.profile_diverges());
}

/// The worst case: the sender one Compromised advisory (ML-KEM-768) ahead. Its
/// Default weave is FrodoKEM-976, HQC-3, P-384 and the secret strand; the receiver still weaves
/// ML-KEM-768 for Default and Compact, so the strands meet no profile under its policy, while
/// its Default floor is met: the envelope opens with `profile = None`. After the receiver
/// applies the advisory, the profile is Default and envelopes that need ML-KEM-768 no longer
/// open.
#[test]
fn fa2_envelopes_open_with_the_sender_one_compromised_advisory_ahead() {
    let members = officers();
    let sender = engine_at(T0 + 10);
    let (receiver, log) = logged(engine_at(T0 + 10));
    let (bank, to) = receiver_and_bundle(&sender);
    let expect = Expect::intent("default");
    let before = sender
        .seal("default", std::slice::from_ref(&to), b"before")
        .unwrap();
    advise(
        &sender,
        &members,
        alg_state(AlgId::MlKem768, AlgState::Compromised),
    );
    let env = sender.seal("default", &[to], b"compromise ahead").unwrap();
    let o = receiver.open(&bank, &env, &expect).unwrap();
    assert_eq!(&o.plaintext[..], b"compromise ahead");
    assert!(!o.algs.contains(&AlgId::MlKem768));
    assert_eq!((o.profile, o.claimed_profile), (None, Profile::Default));
    assert!(o.profile_diverges());
    assert_eq!(log.lock().unwrap().last(), Some(&Error::ProfileMismatch));

    advise(
        &receiver,
        &members,
        alg_state(AlgId::MlKem768, AlgState::Compromised),
    );
    let o = receiver.open(&bank, &env, &expect).unwrap();
    assert_eq!(o.profile, Some(Profile::Default));
    assert!(!o.profile_diverges());
    assert!(receiver.open(&bank, &before, &expect).is_err());
}

/// A forged envelope with a random locator costs one keyed hint per installed
/// relationship and no tag derivation. Prints the cost per open for 1, 256 and 4,096
/// relationships (debug build; the paper reports release figures).
#[test]
fn fa4_forged_locators_are_cheap_to_refuse() {
    let engine = engine_at(T0 + 10).with_max_relationship_search(4_096);
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let s = SecretStrand::generate().unwrap();
    bank.install_secret("sender", s.clone()).unwrap();
    let to = engine
        .export_public_until(&bank, T0 + 86_400)
        .unwrap()
        .with_secret(s);
    let genuine = engine
        .seal("compact", std::slice::from_ref(&to), b"123456")
        .unwrap();
    // The locator sits right after the recipient identifier and the first-contact flag; a
    // random locator stands for a forger without any relationship root.
    let info = inspect(&genuine).unwrap();
    let locator = info.record.wraps[0].locator.unwrap();
    let at = genuine
        .windows(locator.len())
        .position(|w| w == locator)
        .unwrap();
    let (engine, log) = logged(engine);
    let mut forged = genuine.clone();
    for (i, b) in forged[at..at + locator.len()].iter_mut().enumerate() {
        *b ^= 0xa5 ^ (i as u8);
    }
    for n in [1usize, 256, 4_096] {
        while bank.relationships().len() < n {
            let label = format!("peer-{}", bank.relationships().len());
            bank.install_secret(&label, SecretStrand::generate().unwrap())
                .unwrap();
        }
        let runs = 20u32;
        let start = Instant::now();
        for _ in 0..runs {
            assert!(engine
                .open(&bank, &forged, &Expect::intent("compact"))
                .is_err());
        }
        let per_open = start.elapsed() / runs;
        assert_eq!(
            log.lock().unwrap().last(),
            Some(&Error::UnknownRelationship)
        );
        println!("forged envelope with {n} relationships: {per_open:?} per open");
        // The genuine envelope still opens, as its own peer.
        let o = engine
            .open(&bank, &genuine, &Expect::intent("compact"))
            .unwrap();
        assert_eq!(o.peer.as_deref(), Some("sender"));
    }
}

/// With `ml-dsa@0.1.3` Compromised, bundle export,
/// endorsement, endorsement verification, advisory signing and archive stamping through the
/// engine run on a permitted ML-DSA engine, and fail with `NoEngine` once none is permitted.
#[test]
fn fa5_signing_paths_honour_implementation_states() {
    let engine = engine_at(T0);
    let members = officers();
    let rc = ImplId::new(AlgId::MlDsa65, "ml-dsa@0.1.3", 1_003);
    let lx = ImplId::new(AlgId::MlDsa65, "libcrux-ml-dsa@0.0.13", 13);
    advise(
        &engine,
        &members,
        vec![Delta::SetState {
            id: rc.clone(),
            to: AlgState::Compromised,
        }],
    );
    assert!(!engine.policy().engine_allowed(&rc, EngineUse::Seal));
    let payer = Identity::generate_for(b"payer", &[Profile::Compact]).unwrap();
    let bundle = engine.export_public_until(&payer, T0 + 86_400).unwrap();
    let endorsed = engine.endorse(&payer, b"envelope").unwrap();
    assert_eq!(
        engine.verify_endorsed(&bundle, &endorsed).unwrap(),
        b"envelope"
    );
    let peer = PeerBundle::from_bytes(&bundle.to_bytes()).unwrap();
    engine.verify_bundle(&peer).unwrap();
    // A second advisory, signed on the remaining engine, applies.
    advise(
        &engine,
        &members,
        vec![Delta::SetState {
            id: lx.clone(),
            to: AlgState::Compromised,
        }],
    );
    // No ML-DSA-65 engine is permitted: every signing and verification path refuses.
    for r in [
        engine.export_public_until(&payer, T0 + 86_400).map(|_| ()),
        engine.endorse(&payer, b"envelope").map(|_| ()),
        engine.verify_endorsed(&bundle, &endorsed).map(|_| ()),
        engine.verify_bundle(&peer),
    ] {
        assert_eq!(r, Err(Error::NoEngine(AlgId::MlDsa65)));
    }
    let mut adv = engine.build_advisory(vec![], 86_400).unwrap();
    assert_eq!(
        engine.sign_advisory(&mut adv, &[(0, &members[0])]),
        Err(Error::NoEngine(AlgId::MlDsa65))
    );
}

/// A peer label names one relationship per mailbox.
#[test]
fn fa7_peer_labels_are_unique_per_mailbox() {
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    bank.install_secret("payer", SecretStrand::generate().unwrap())
        .unwrap();
    assert!(matches!(
        bank.install_secret("payer", SecretStrand::generate().unwrap()),
        Err(Error::InvalidArgument(_))
    ));
    // Another mailbox may use the label for its own sender.
    bank.add_alias(
        b"bank-2",
        Some(("payer", SecretStrand::generate().unwrap())),
    )
    .unwrap();
    assert_eq!(bank.relationships().len(), 2);
}
