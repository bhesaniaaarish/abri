// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Regression tests of relationship installation, the derived profile, implementation
//! selection and the opened context, each replaying an attack that must fail.

use std::sync::{Arc, Mutex};

use abri::*;
use abri_core::{Encoder, ImplId, KeyPair};
use abri_envelope::{seal, AllowAll, Recipient, SealParams, StrandEncaps};
use abri_policy::registry::strand_ids;
use abri_policy::{Policy, Registry};

type Log = Arc<Mutex<Vec<Error>>>;

fn logged(engine: Engine) -> (Engine, Log) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    let engine = engine.with_failure_log(move |e| sink.lock().unwrap().push(e.clone()));
    (engine, log)
}

fn last(log: &Log) -> Error {
    log.lock()
        .unwrap()
        .last()
        .cloned()
        .expect("a failure was logged")
}

fn facade(record: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new();
    e.put_u8(ENVELOPE_VERSION).put_bytes(record).put_bytes(b"");
    e.finish()
}

/// A party that knows another sender's relationship
/// identifier cannot install its own secret under it; replacing an installed relationship
/// needs the installed secret's check value and the peer label it was installed for, and
/// `Opened::peer` names the label.
#[test]
fn relationship_takeover_is_refused() {
    let (engine, log) = logged(Engine::new());
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let bundle = bank.export_public().unwrap();
    let s_a = SecretStrand::generate().unwrap();
    bank.install_secret("payer-a", s_a.clone()).unwrap();
    let from_a = engine
        .seal(
            "payment-notice",
            &[bundle.clone().with_secret(s_a.clone())],
            b"from A",
        )
        .unwrap();
    // The identifier is no longer on the wire; assume B learned it anyway.
    let rel_a = s_a.relationship();
    let s_b = SecretStrand::from_parts(rel_a, KeyPair::random().unwrap(), s_a.epoch());
    let kcv_b = s_b.check_value();
    let (c1, c2) = s_b.split().unwrap();
    let joined = SecretStrand::join(&c1, &c2, &kcv_b).unwrap();
    assert_eq!(
        bank.install_secret("payer-b", joined.clone()).unwrap_err(),
        Error::RelationshipExists
    );
    // B's check value is not the installed secret's, and the label stays bound.
    assert_eq!(
        bank.replace_secret_for(b"bank", "payer-a", joined.clone(), &kcv_b)
            .unwrap_err(),
        Error::KeyCheckValue
    );
    assert!(bank
        .replace_secret_for(b"bank", "payer-b", joined.clone(), &s_a.check_value())
        .is_err());
    // A's envelopes still open, attributed to A's label; B's do not.
    let expect = Expect::intent("payment-notice").authenticated_by_relationship(&[rel_a]);
    let opened = engine.open(&bank, &from_a, &expect).unwrap();
    assert!(opened.pairwise);
    assert_eq!(opened.peer.as_deref(), Some("payer-a"));
    assert_eq!(opened.relationship, Some(rel_a));
    let from_b = engine
        .seal(
            "payment-notice",
            &[bundle.clone().with_secret(s_b.clone())],
            b"pay mallory, signed A",
        )
        .unwrap();
    assert_eq!(
        engine.open(&bank, &from_b, &expect).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::UnknownRelationship);
    // A deliberate replacement with the installed check value works and keeps the label.
    let info = bank.relationship(&rel_a).unwrap();
    assert_eq!(info.check_value, s_a.check_value());
    assert_eq!(info.peer, "payer-a");
    bank.replace_secret_for(b"bank", "payer-a", s_b.clone(), &info.check_value)
        .unwrap();
    let opened = engine.open(&bank, &from_b, &expect).unwrap();
    assert_eq!(opened.peer.as_deref(), Some("payer-a"));
    assert!(engine.open(&bank, &from_a, &expect).is_err());
    // The label and the replacement survive the identity file.
    let back = Identity::from_secret_bytes(&bank.to_secret_bytes()).unwrap();
    assert_eq!(back.relationships(), bank.relationships());
}

/// `Opened::profile` is derived from the strands, never from
/// the header; a header code above it is reported (`claimed_profile`, a warning to
/// the failure log), not refused.
#[test]
fn profile_claim_above_the_strands_is_reported_not_trusted() {
    let (engine, log) = logged(Engine::new());
    let bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let bundle = bank.export_public().unwrap();
    let mk = abri_strands::strand(AlgId::MlKem768).unwrap();
    let p3 = abri_strands::strand(AlgId::P384Ecdh).unwrap();
    let enc = [
        StrandEncaps {
            strand: &*mk,
            ek: bundle.key(AlgId::MlKem768).unwrap(),
        },
        StrandEncaps {
            strand: &*p3,
            ek: bundle.key(AlgId::P384Ecdh).unwrap(),
        },
    ];
    let mut aad = Encoder::new();
    aad.put_str(abri::labels::FACADE_AAD)
        .put_str("compact")
        .put_bytes(b"");
    let aad = aad.finish();
    let expect = Expect::intent("compact").allow_first_contact(true);
    // A claim above the strands no longer fails the open: the profile reported is the
    // one the strands meet, the claim is reported beside it and as a warning.
    for claim in [Profile::Maximum, Profile::Default, Profile::Compact] {
        let rec = seal(
            b"hello",
            &SealParams {
                sealed_at: engine.now().unwrap(),
                aad: &aad,
                intent: "compact",
                profile: claim.code(),
                ..Default::default()
            },
            &[Recipient {
                id: b"bank",
                secret: None,
                strands: &enc,
            }],
            &AllowAll,
        )
        .unwrap();
        let before = log.lock().unwrap().len();
        let o = engine.open(&bank, &facade(&rec), &expect).unwrap();
        assert_eq!(o.profile, Some(Profile::Compact), "{claim:?}");
        assert_eq!(o.claimed_profile, claim);
        assert_eq!(o.profile_diverges(), claim > Profile::Compact);
        let warned = log.lock().unwrap().len() > before;
        assert_eq!(warned, claim > Profile::Compact);
        if warned {
            assert_eq!(last(&log), Error::ProfileMismatch);
        }
    }
    // Honest seals report the profile that their strands meet.
    let mut r = Identity::generate(b"r").unwrap();
    let s = SecretStrand::generate().unwrap();
    r.install_secret("sender", s.clone()).unwrap();
    let to_r = r.export_public().unwrap().with_secret(s);
    for (intent, profile) in [
        ("compact", Profile::Compact),
        ("default", Profile::Default),
        ("maximum", Profile::Maximum),
    ] {
        let env = engine
            .seal(intent, std::slice::from_ref(&to_r), b"x")
            .unwrap();
        assert_eq!(inspect(&env).unwrap().profile, Some(profile));
        let o = engine.open(&r, &env, &Expect::intent(intent)).unwrap();
        assert_eq!(o.profile, Some(profile), "{intent}");
        assert!(!o.profile_diverges());
    }
}

/// The default policy with the identities `ids` marked Compromised.
fn policy_without(ids: &[(AlgId, (&str, u32))]) -> Policy {
    let mut reg = Registry::standard();
    for (alg, (name, version)) in ids {
        reg.advance(&ImplId::new(*alg, *name, *version), AlgState::Compromised)
            .unwrap();
    }
    Policy::from_parts(reg, all_intents(), 1_800_000_000, 1 << 30)
}

/// The engine runs only implementation identities that may run. A fault recorded
/// against one ML-KEM or ML-DSA engine moves the operation to the other engine (the twin can no
/// longer run), and with both engines Compromised the operation fails closed.
#[test]
fn implementation_states_select_the_engine_in_both_directions() {
    let now = 1_800_000_000;
    let healthy = Engine::with_policy(policy_without(&[])).at(now);
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let payer = Identity::generate_for(b"payer", &[Profile::Compact]).unwrap();
    let payer_bundle = payer.export_public_until(u64::MAX).unwrap();
    let s = SecretStrand::generate().unwrap();
    bank.install_secret("payer", s.clone()).unwrap();
    let to_bank = bank.export_public_until(u64::MAX).unwrap().with_secret(s);
    let expect = Expect::intent("compact").signed_by(std::slice::from_ref(&payer_bundle));
    let twin_sealed = healthy
        .seal_signed("compact", &payer, std::slice::from_ref(&to_bank), b"twin")
        .unwrap();

    // One engine of each twin is Compromised: sealing and opening move to the other engine,
    // and data sealed on the twin still opens.
    for faulty in [
        [
            (AlgId::MlKem768, strand_ids::ML_KEM_LIBCRUX),
            (AlgId::MlDsa65, strand_ids::ML_DSA_RUSTCRYPTO),
        ],
        [
            (AlgId::MlKem768, strand_ids::ML_KEM_RUSTCRYPTO),
            (AlgId::MlDsa65, strand_ids::ML_DSA_LIBCRUX),
        ],
    ] {
        let engine = Engine::with_policy(policy_without(&faulty)).at(now);
        let env = engine
            .seal_signed("compact", &payer, std::slice::from_ref(&to_bank), b"single")
            .unwrap();
        let o = engine.open(&bank, &env, &expect).unwrap();
        assert_eq!(&*o.plaintext, b"single");
        assert_eq!(o.signer, Some(payer_bundle.fingerprint()));
        assert_eq!(
            &*engine.open(&bank, &twin_sealed, &expect).unwrap().plaintext,
            b"twin"
        );
        assert_eq!(
            &*healthy.open(&bank, &env, &expect).unwrap().plaintext,
            b"single"
        );
    }

    // Both ML-KEM engines Compromised: no ML-KEM-768 operation runs. Sealing no longer weaves
    // the strand (the remaining strands still meet the Compact floor), and data that needs it
    // does not open.
    let (engine, log) = logged(
        Engine::with_policy(policy_without(&[
            (AlgId::MlKem768, strand_ids::ML_KEM_LIBCRUX),
            (AlgId::MlKem768, strand_ids::ML_KEM_RUSTCRYPTO),
        ]))
        .at(now),
    );
    let env = engine
        .seal("compact", std::slice::from_ref(&to_bank), b"x")
        .unwrap();
    assert!(!inspect(&env).unwrap().record.wraps[0]
        .algs
        .contains(&AlgId::MlKem768));
    assert!(engine.open(&bank, &env, &Expect::intent("compact")).is_ok());
    assert_eq!(
        engine.open(&bank, &twin_sealed, &expect).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::NoEngine(AlgId::MlKem768));

    // Both ML-DSA-65 engines Compromised: no operational signature is made or verified.
    let (engine, log) = logged(
        Engine::with_policy(policy_without(&[
            (AlgId::MlDsa65, strand_ids::ML_DSA_LIBCRUX),
            (AlgId::MlDsa65, strand_ids::ML_DSA_RUSTCRYPTO),
        ]))
        .at(now),
    );
    assert_eq!(
        engine
            .seal_signed("compact", &payer, std::slice::from_ref(&to_bank), b"x")
            .unwrap_err(),
        Error::NoEngine(AlgId::MlDsa65)
    );
    assert_eq!(
        engine.open(&bank, &twin_sealed, &expect).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::NoEngine(AlgId::MlDsa65));
    // Unsigned traffic is unaffected.
    let env = engine
        .seal("compact", std::slice::from_ref(&to_bank), b"unsigned")
        .unwrap();
    assert!(engine.open(&bank, &env, &Expect::intent("compact")).is_ok());
}

/// The opened context is also covered by the C ABI tests (abri-ffi); here the Rust side.
#[test]
fn opened_context_distinguishes_first_contact_and_names_the_peer() {
    let engine = Engine::new();
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let plain = bank.export_public().unwrap();
    let s = SecretStrand::generate().unwrap();
    bank.install_secret("payer-app", s.clone()).unwrap();
    let expect = Expect::intent("payment-notice").allow_first_contact(true);
    let fc = engine
        .seal("payment-notice", std::slice::from_ref(&plain), b"fc")
        .unwrap();
    let o = engine.open(&bank, &fc, &expect).unwrap();
    assert!(o.first_contact && o.peer.is_none() && o.relationship.is_none());
    let env = engine
        .seal("payment-notice", &[plain.with_secret(s.clone())], b"rel")
        .unwrap();
    let o = engine.open(&bank, &env, &expect).unwrap();
    assert!(!o.first_contact);
    assert_eq!(o.peer.as_deref(), Some("payer-app"));
    assert_eq!(o.relationship, Some(s.relationship()));
}

/// Wraps carry a fresh locator instead of the relationship identifier and epoch, so two
/// envelopes of one relationship share no wrap metadata beyond the recipient identifier and the
/// strands; the receiver finds the relationship among all those of the mailbox, and the search
/// bound is configurable.
#[test]
fn wraps_are_unlinkable_and_the_search_is_bounded() {
    let (engine, log) = logged(Engine::new());
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let mut senders = Vec::new();
    for i in 0..5 {
        let mut s = SecretStrand::generate().unwrap();
        for _ in 0..i {
            s.advance(b"bank").unwrap();
        }
        bank.install_secret(&format!("sender-{i}"), s.clone())
            .unwrap();
        senders.push(bank.export_public().unwrap().with_secret(s));
    }
    let to_bank = &senders[3];
    let e1 = engine
        .seal("compact", std::slice::from_ref(to_bank), b"one")
        .unwrap();
    let e2 = engine
        .seal("compact", std::slice::from_ref(to_bank), b"two")
        .unwrap();
    let l1 = inspect(&e1).unwrap().record.wraps[0].locator.unwrap();
    let l2 = inspect(&e2).unwrap().record.wraps[0].locator.unwrap();
    assert_ne!(l1[..32], l2[..32], "fresh nonce and tag per wrap");
    let rel = to_bank.relationship().unwrap();
    for env in [&e1, &e2] {
        assert!(
            !env.windows(16).any(|w| w == rel),
            "the relationship identifier is not on the wire"
        );
        let o = engine.open(&bank, env, &Expect::intent("compact")).unwrap();
        assert_eq!(o.peer.as_deref(), Some("sender-3"));
        assert_eq!((o.relationship, o.epoch), (Some(rel), 3));
    }
    // A bound below the number of relationships of the mailbox refuses, never guesses.
    let bounded = Engine::new()
        .with_max_relationship_search(4)
        .with_failure_log({
            let sink = log.clone();
            move |e| sink.lock().unwrap().push(e.clone())
        });
    assert_eq!(bounded.max_relationship_search(), 4);
    assert_eq!(
        bounded
            .open(&bank, &e1, &Expect::intent("compact"))
            .unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::UnknownRelationship);
    let fitting = Engine::new().with_max_relationship_search(5);
    assert!(fitting.open(&bank, &e1, &Expect::intent("compact")).is_ok());
}

/// A re-wrap plans the next hop before it looks up the incoming relationship, so a planning
/// error is the same whether or not the incoming wrap names an installed relationship.
#[test]
fn rewrap_planning_errors_do_not_reveal_the_relationship() {
    let engine = Engine::new();
    let mut switch = Identity::generate_for(b"switch", &[Profile::Compact]).unwrap();
    let s = SecretStrand::generate().unwrap();
    switch.install_secret("payer", s.clone()).unwrap();
    let plain = switch.export_public().unwrap();
    let genuine = engine
        .seal("compact", &[plain.clone().with_secret(s)], b"x")
        .unwrap();
    let stranger = engine
        .seal(
            "compact",
            &[plain.with_secret(SecretStrand::generate().unwrap())],
            b"x",
        )
        .unwrap();
    let bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let expired = bank.export_public_until(1).unwrap();
    let x = Expect::intent("compact");
    for env in [&genuine, &stranger] {
        assert_eq!(
            engine
                .rewrap(&switch, env, &x, std::slice::from_ref(&expired))
                .unwrap_err(),
            Error::BundleExpired
        );
    }
    // A masked record under a relationship pad cannot be carried to another relationship: the
    // typed refusal comes before any decapsulation.
    let fresh = bank
        .export_public()
        .unwrap()
        .with_secret(SecretStrand::generate().unwrap());
    assert_eq!(
        engine
            .rewrap(&switch, &genuine, &x, std::slice::from_ref(&fresh))
            .unwrap_err(),
        Error::Envelope(abri_envelope::Error::PadNotCarriable)
    );
    assert_eq!(
        engine
            .rewrap(&switch, &stranger, &x, std::slice::from_ref(&fresh))
            .unwrap_err(),
        Error::OpenFailed
    );
}

/// The content signature is verified before any chunk is decrypted: an envelope with a
/// bad signature, opened with the wrong authenticated data (which only the chunks check), fails
/// on the signature.
#[test]
fn content_signature_is_checked_before_the_chunks() {
    let (engine, log) = logged(Engine::new());
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let payer = Identity::generate_for(b"payer", &[Profile::Compact]).unwrap();
    let s = SecretStrand::generate().unwrap();
    bank.install_secret("payer", s.clone()).unwrap();
    let to_bank = bank.export_public().unwrap().with_secret(s);
    let env = engine
        .seal_signed_with(
            "compact",
            &payer,
            std::slice::from_ref(&to_bank),
            b"x",
            b"row 1",
        )
        .unwrap();
    let mut bad = env.clone();
    let n = bad.len();
    bad[n - 10] ^= 1; // inside the content signature, the last field
    let expect = Expect::intent("compact").signed_by(&[payer.export_public().unwrap()]);
    assert_eq!(
        engine
            .open_with(&bank, &bad, b"row 2", &expect)
            .unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::BadSignature);
    assert_eq!(
        engine
            .open_with(&bank, &env, b"row 2", &expect)
            .unwrap_err(),
        Error::OpenFailed
    );
    assert!(matches!(last(&log), Error::Envelope(_)));
    assert!(engine.open_with(&bank, &env, b"row 1", &expect).is_ok());
}

/// Blind indexes survive an epoch advance of the storage relationship.
#[test]
fn blind_indexes_survive_advance_secret() {
    let mut vault = Identity::generate_for(b"vault", &[Profile::Compact]).unwrap();
    let s = SecretStrand::generate().unwrap();
    let rel = s.relationship();
    vault.install_secret("writer", s).unwrap();
    let index = |id: &Identity| {
        BlindIndexKey::for_column(id.secret(&rel).unwrap(), "customer", "phone", 1)
            .index(Normalizer::Phone, "+91 98200 00000")
    };
    let before = index(&vault);
    vault.advance_secret(&rel).unwrap();
    vault.advance_secret(&rel).unwrap();
    assert!(before.matches(&index(&vault)));
    assert_eq!(vault.relationship(&rel).unwrap().epoch, 2);
}
