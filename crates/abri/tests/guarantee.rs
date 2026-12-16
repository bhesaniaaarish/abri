// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The guarantee that a sealed record meets, reported to the sender and to the receiver.
//!
//! These tests pin the invariants that make the report true: a first-contact wrap never carries
//! the secret strand, and a wrap without a relationship secret is reachable in exactly one
//! combination of the policy inputs.

use abri::{
    default_policy, sign_advisory, AlgId, AlgState, AuthMode, AuthorityKey, AuthorityPublic, Delta,
    Engine, Expect, Guarantee, Identity, PeerBundle, Policy, Profile, SecretStrand, StreamOptions,
    DEFAULT_POLICY_VALIDITY_SECS,
};
use abri_policy::SealContext;

const T0: u64 = 1_800_000_000;

fn engine() -> Engine {
    Engine::with_policy(default_policy(T0, DEFAULT_POLICY_VALIDITY_SECS)).at(T0)
}

fn bundle(identity: &Identity) -> PeerBundle {
    identity.export_public_until(T0 + 365 * 86_400).unwrap()
}

/// A receiver and the sender's bundle for it, with a relationship secret when `secret` is true.
fn recipient(profile: Profile, secret: bool) -> (Identity, PeerBundle) {
    recipient_named(b"guarantee", profile, secret)
}

fn recipient_named(name: &[u8], profile: Profile, secret: bool) -> (Identity, PeerBundle) {
    let mut id = Identity::generate_for(name, &[profile]).unwrap();
    let mut b = bundle(&id);
    if secret {
        let s = SecretStrand::generate().unwrap();
        id.install_secret("sender", s.clone()).unwrap();
        b = b.with_secret(s);
    }
    (id, b)
}

#[test]
fn compact_without_a_secret_is_public_key_only() {
    let e = engine();
    let (id, b) = recipient(Profile::Compact, false);
    let (env, g) = e
        .seal_detailed("compact", std::slice::from_ref(&b), b"x")
        .unwrap();
    assert_eq!(g, Guarantee::PublicKeyOnly);
    let o = e
        .open(
            &id,
            &env,
            &Expect::intent("compact").allow_first_contact(true),
        )
        .unwrap();
    assert!(o.first_contact);
    assert_eq!(o.guarantee(), g);
}

#[test]
fn default_with_a_secret_is_secret_strand_and_the_opener_agrees() {
    let e = engine();
    let (id, b) = recipient(Profile::Default, true);
    let (env, g) = e
        .seal_detailed("default", std::slice::from_ref(&b), b"x")
        .unwrap();
    assert_eq!(g, Guarantee::SecretStrand);
    let o = e.open(&id, &env, &Expect::intent("default")).unwrap();
    assert!(!o.first_contact && o.algs.contains(&AlgId::SecretStrand));
    assert_eq!(o.guarantee(), g);
}

#[test]
fn compact_with_a_secret_is_secret_strand() {
    let e = engine();
    let (id, b) = recipient(Profile::Compact, true);
    let (env, g) = e
        .seal_detailed("compact", std::slice::from_ref(&b), b"x")
        .unwrap();
    assert_eq!(g, Guarantee::SecretStrand);
    let o = e.open(&id, &env, &Expect::intent("compact")).unwrap();
    assert_eq!(o.guarantee(), g);
}

#[test]
fn seal_and_seal_detailed_agree_on_the_envelope_shape() {
    let e = engine();
    let (id, b) = recipient(Profile::Compact, false);
    let plain = e.seal("compact", std::slice::from_ref(&b), b"x").unwrap();
    let (detailed, _) = e
        .seal_detailed("compact", std::slice::from_ref(&b), b"x")
        .unwrap();
    // Sealing is randomised, so the bytes differ; the length and the opening do not.
    assert_eq!(plain.len(), detailed.len());
    let expect = Expect::intent("compact").allow_first_contact(true);
    assert!(e.open(&id, &plain, &expect).is_ok());
    assert!(e.open(&id, &detailed, &expect).is_ok());
}

#[test]
fn the_detailed_variants_report_the_same_guarantee() {
    let e = engine();
    let (_, plain) = recipient(Profile::Compact, false);
    let (_, linked) = recipient(Profile::Compact, true);
    let signer = Identity::generate_for(b"signer", &[Profile::Compact]).unwrap();
    let authority = AuthorityKey::generate_for(Profile::Compact).unwrap();
    for (b, want) in [
        (&plain, Guarantee::PublicKeyOnly),
        (&linked, Guarantee::SecretStrand),
    ] {
        let p = std::slice::from_ref(b);
        assert_eq!(
            e.seal_with_detailed("compact", p, b"x", b"a").unwrap().1,
            want
        );
        assert_eq!(
            e.seal_signed_with_detailed("compact", &signer, p, b"x", b"a")
                .unwrap()
                .1,
            want
        );
        assert_eq!(
            e.seal_authority_signed_with_detailed("compact", &authority, p, b"x", b"a")
                .unwrap()
                .1,
            want
        );
    }
}

#[test]
fn a_record_is_as_strong_as_its_weakest_wrap() {
    let e = engine();
    let (_, with) = recipient_named(b"with", Profile::Compact, true);
    let (_, without) = recipient_named(b"without", Profile::Compact, false);
    let (_, g) = e
        .seal_detailed("compact", &[with.clone(), without.clone()], b"x")
        .unwrap();
    assert_eq!(g, Guarantee::PublicKeyOnly);
    let (_, g) = e.seal_detailed("compact", &[with], b"x").unwrap();
    assert_eq!(g, Guarantee::SecretStrand);
}

#[test]
fn a_stream_reports_its_guarantee() {
    let e = engine();
    for (secret, want) in [
        (false, Guarantee::PublicKeyOnly),
        (true, Guarantee::SecretStrand),
    ] {
        let (id, b) = recipient(Profile::Compact, secret);
        let mut out = Vec::new();
        let sealed = e
            .seal_stream_with(
                "compact",
                std::slice::from_ref(&b),
                &b"stream body"[..],
                &mut out,
                &StreamOptions::new(),
            )
            .unwrap();
        assert_eq!(sealed.guarantee, want);
        let mut plain = Vec::new();
        let opened = e
            .open_stream(
                &id,
                std::io::Cursor::new(out),
                &mut plain,
                &Expect::intent("compact").allow_first_contact(true),
            )
            .unwrap();
        assert_eq!(opened.opened.guarantee(), want);
    }
}

/// The invariant that enforces the headline property: a first-contact wrap never carries the
/// secret strand, for every profile. The `!first_contact` term of the derivation documents it;
/// the policy enforces it by weaving the optional secret strand only when a secret exists. If a
/// future profile table made the secret strand weavable without a secret, this test fails
/// before any record is mislabelled.
#[test]
fn first_contact_never_carries_the_secret_strand_in_any_profile() {
    let policy = default_policy(T0, DEFAULT_POLICY_VALIDITY_SECS);
    for profile in Profile::ALL {
        // Default and Maximum list the secret strand as Primary, so the weave names it even
        // without a secret; the seal is then refused (`require_secret`) before any wrap exists.
        // Compact lists it as Optional, so it is woven only with a secret.
        if policy
            .woven_strands(profile, false)
            .contains(&AlgId::SecretStrand)
        {
            assert!(
                policy.profile(profile).require_secret,
                "{profile:?} weaves the secret strand without a secret and does not refuse"
            );
        }
        assert!(
            policy
                .woven_strands(profile, true)
                .contains(&AlgId::SecretStrand),
            "{profile:?} must weave the secret strand when a secret exists"
        );
    }
    // The seal-time rule: every generic intent, with no secret, either refuses or plans a wrap
    // without the secret strand.
    for it in policy.intents() {
        if let Ok(plan) = policy.check_seal(
            &it.name,
            T0,
            &SealContext {
                secret_strand: false,
            },
        ) {
            assert!(
                !plan.strands.contains(&AlgId::SecretStrand),
                "{} plans a first-contact wrap with the secret strand",
                it.name
            );
        }
    }
    // The same invariant on real wraps, for every profile that can seal at all.
    let e = engine();
    for profile in Profile::ALL {
        let (id, b) = recipient(profile, false);
        let name = profile.name();
        if let Ok(env) = e.seal(name, std::slice::from_ref(&b), b"x") {
            let o = e
                .open(&id, &env, &Expect::intent(name).allow_first_contact(true))
                .unwrap();
            assert!(o.first_contact);
            assert!(!o.algs.contains(&AlgId::SecretStrand), "{profile:?}");
            assert_eq!(o.guarantee(), Guarantee::PublicKeyOnly);
        } else {
            assert_ne!(profile, Profile::Compact, "Compact seals at first contact");
        }
    }
}

fn officers() -> Vec<AuthorityKey> {
    (0..3)
        .map(|_| AuthorityKey::generate_for(Profile::Compact).unwrap())
        .collect()
}

/// An engine whose policy is in worst-case authenticity mode, through a 2-of-3 advisory.
fn worst_case_policy(base: Policy) -> Policy {
    let e = Engine::with_policy(base).at(T0);
    let members = officers();
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let mut adv = e
        .build_advisory(
            vec![Delta::SetAlgState {
                alg: AlgId::MlDsa65,
                to: AlgState::Compromised,
            }],
            90 * 86_400,
        )
        .unwrap();
    sign_advisory(&mut adv, &[(0, &members[0]), (2, &members[2])]).unwrap();
    e.apply_authority_advisory(&adv, &issuers, 2).unwrap();
    assert_eq!(e.auth_mode(), AuthMode::WorstCase);
    e.policy()
}

/// `PublicKeyOnly` is reachable in exactly one combination of the policy inputs: Compact, no
/// secret, composite (normal) authenticity mode, an intent that allows first contact and a short
/// secrecy horizon. Default and Maximum never produce it, in any authenticity mode.
#[test]
fn public_key_only_is_reachable_in_exactly_one_combination() {
    let mut intents = String::new();
    // (profile, secrecy_days, first_contact) for every declarable intent. Years of secrecy past
    // the first-contact limit and first contact outside Compact cannot be declared at all.
    let mut declared = Vec::new();
    for profile in Profile::ALL {
        for (label, days) in [("short", 30u64), ("long", 3650)] {
            for first_contact in [false, true] {
                let name = format!("{}-{label}-{first_contact}", profile.name());
                let text = format!(
                    "[[intent]]\nname='{name}'\nprofile='{}'\nsecrecy_days={days}\nstrict=false\nfirst_contact={first_contact}\n",
                    profile.name()
                );
                if abri_policy::intent::parse_intents(&text).is_ok() {
                    intents.push_str(&text);
                    declared.push((name, profile, label, first_contact));
                } else {
                    assert!(
                        profile != Profile::Compact || (label == "long" && first_contact),
                        "{name} must be declarable"
                    );
                }
            }
        }
    }
    let mut base = default_policy(T0, DEFAULT_POLICY_VALIDITY_SECS);
    base.load_intents_toml(&intents).unwrap();
    let modes = [
        (AuthMode::Composite, base.clone()),
        (AuthMode::WorstCase, worst_case_policy(base)),
    ];
    let mut reached = Vec::new();
    for (mode, policy) in &modes {
        assert_eq!(policy.auth_mode(), *mode);
        for (name, profile, label, first_contact) in &declared {
            for secret in [false, true] {
                let Ok(plan) = policy.check_seal(
                    name,
                    T0,
                    &SealContext {
                        secret_strand: secret,
                    },
                ) else {
                    continue;
                };
                // The wrap the engine would weave: key strands, then the secret strand with no
                // first-contact flag exactly when the recipient has a secret.
                let g = Guarantee::derive(&plan.strands, !secret);
                if secret {
                    assert_eq!(g, Guarantee::SecretStrand, "{name} {mode:?}");
                }
                if g == Guarantee::PublicKeyOnly {
                    reached.push((*mode, plan.profile, *profile, *label, *first_contact));
                }
            }
        }
    }
    assert_eq!(
        reached,
        vec![(
            AuthMode::Composite,
            Profile::Compact,
            Profile::Compact,
            "short",
            true
        )],
        "PublicKeyOnly must be reachable only through Compact, no secret, composite mode, a \
         first-contact intent and a short horizon"
    );
}

/// FIX-M17: a relay whose policy plans the record's intent at a lower profile than the inbound
/// wrap must refuse the re-wrap instead of emitting a weaker hop. The same re-wrap under the
/// sender's policy still succeeds, so the check is not a blanket refusal.
#[test]
fn a_hop_below_the_inbound_profile_is_refused() {
    let sender = engine();
    // The relay's local intent table assigns the "default" intent the Compact profile.
    let mut relay_policy = default_policy(T0, DEFAULT_POLICY_VALIDITY_SECS);
    relay_policy
        .load_intents_toml("[[intent]]\nname='default'\nprofile='compact'\nsecrecy_days=30\n")
        .unwrap();
    let relay = Engine::with_policy(relay_policy).at(T0);

    let mut switch = Identity::generate(b"m17-switch").unwrap();
    let mut bank = Identity::generate(b"m17-bank").unwrap();
    // Payer and bank share a pad secret, so a plain re-wrap can carry the data key mask.
    let pad = abri::PadSecret::generate(3).unwrap();
    bank.install_pad_secret(pad.clone()).unwrap();
    let to_switch_secret = SecretStrand::generate().unwrap();
    switch
        .install_secret("payer", to_switch_secret.clone())
        .unwrap();
    let to_switch = bundle(&switch)
        .with_secret(to_switch_secret)
        .with_pad_secret(pad);
    let to_bank_secret = SecretStrand::generate().unwrap();
    bank.install_secret("switch", to_bank_secret.clone())
        .unwrap();
    let to_bank = bundle(&bank).with_secret(to_bank_secret);

    let env = sender
        .seal("default", std::slice::from_ref(&to_switch), b"m17")
        .unwrap();
    let expect = Expect::intent("default");

    // Today the relay plans Compact for the next hop and emits it; after the fix it refuses.
    assert!(matches!(
        relay.rewrap(&switch, &env, &expect, std::slice::from_ref(&to_bank)),
        Err(abri::Error::NotExpected(_))
    ));

    // Control: a relay on the sender's policy re-wraps at Default, and the bank opens it.
    let hop = sender
        .rewrap(&switch, &env, &expect, std::slice::from_ref(&to_bank))
        .unwrap();
    let opened = sender.open(&bank, &hop, &expect).unwrap();
    assert_eq!(&*opened.plaintext, b"m17");
    assert_eq!(opened.profile, Some(Profile::Default));
}
