// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Streaming seal and open through the facade: equivalence with the byte API, signatures,
//! authenticated data, relationship secrets, truncation and reordering of streamed envelopes.

use std::io::Cursor;

use abri::{
    Engine, Error, Expect, Identity, PeerBundle, Preset, Profile, SecretStrand, StreamOptions,
    DEFAULT_MAX_ENVELOPE_LEN, STREAM_ENVELOPE_VERSION,
};

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 131 % 251) as u8).collect()
}

fn party(id: &[u8]) -> (Identity, PeerBundle) {
    let i = Identity::generate_for(id, &[Profile::Compact]).unwrap();
    let b = i.export_public().unwrap();
    (i, b)
}

fn stream_seal(engine: &Engine, to: &[PeerBundle], pt: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    engine
        .seal_stream("compact", to, Cursor::new(pt), &mut out)
        .unwrap();
    out
}

fn stream_open(
    engine: &Engine,
    who: &Identity,
    env: &[u8],
) -> abri::Result<(Vec<u8>, abri::StreamOpened)> {
    let mut out = Vec::new();
    let o = engine.open_stream(
        who,
        Cursor::new(env),
        &mut out,
        &Expect::intent("compact").allow_first_contact(true),
    )?;
    Ok((out, o))
}

#[test]
fn stream_and_byte_apis_agree() {
    let engine = Engine::new();
    let (bob, to_bob) = party(b"bob");
    for len in [0usize, 1, 65_535, 65_536, 65_537, 300_000] {
        let pt = data(len);
        let expect = Expect::intent("compact").allow_first_contact(true);

        let byte_env = engine
            .seal("compact", std::slice::from_ref(&to_bob), &pt)
            .unwrap();
        let by_bytes = engine.open(&bob, &byte_env, &expect).unwrap();

        let env = stream_seal(&engine, std::slice::from_ref(&to_bob), &pt);
        assert_eq!(env[0], STREAM_ENVELOPE_VERSION);
        let (out, by_stream) = stream_open(&engine, &bob, &env).unwrap();
        assert_eq!(out, pt);
        assert_eq!(by_stream.plaintext_len, len as u64);

        // Same authentication result.
        let (a, b) = (&by_bytes, &by_stream.opened);
        assert_eq!(a.intent, b.intent);
        assert_eq!(a.profile, b.profile);
        assert_eq!(a.claimed_profile, b.claimed_profile);
        assert_eq!(a.mailbox, b.mailbox);
        assert_eq!(a.algs, b.algs);
        assert_eq!(a.first_contact, b.first_contact);
        assert_eq!(a.epoch, b.epoch);
        assert_eq!(&**a.plaintext, &pt[..]);

        // open_stream also opens the byte envelope, with the same result.
        let mut out2 = Vec::new();
        let via = engine
            .open_stream(&bob, Cursor::new(&byte_env[..]), &mut out2, &expect)
            .unwrap();
        assert_eq!(out2, pt);
        assert_eq!(via.opened.intent, a.intent);
        assert_eq!(via.opened.algs, a.algs);

        // The byte API says what to do with a streamed envelope.
        assert!(engine.open(&bob, &env, &expect).is_err());
    }
}

#[test]
fn stream_envelopes_are_larger_than_the_byte_limit_and_still_open() {
    // A seal that the same product cannot open would be a defect. Streams have no such gap.
    let engine = Engine::new().with_max_envelope_len(1 << 20);
    let (bob, to_bob) = party(b"bob");
    let pt = data(3 << 20);
    assert!(engine
        .seal("compact", std::slice::from_ref(&to_bob), &pt)
        .is_err());
    let env = stream_seal(&engine, std::slice::from_ref(&to_bob), &pt);
    assert!(env.len() > engine.max_envelope_len());
    assert_eq!(stream_open(&engine, &bob, &env).unwrap().0, pt);
}

#[test]
fn authenticated_data_and_intent_are_enforced() {
    let engine = Engine::new();
    let (bob, to_bob) = party(b"bob");
    let pt = data(100_000);
    let mut env = Vec::new();
    engine
        .seal_stream_with(
            "compact",
            std::slice::from_ref(&to_bob),
            &pt[..],
            &mut env,
            &StreamOptions::new().with_aad(b"row 7"),
        )
        .unwrap();
    let expect = Expect::intent("compact").allow_first_contact(true);
    let mut out = Vec::new();
    assert!(engine
        .open_stream_with(&bob, Cursor::new(&env[..]), &mut out, b"row 7", &expect)
        .is_ok());
    assert_eq!(out, pt);
    assert_eq!(
        engine
            .open_stream_with(
                &bob,
                Cursor::new(&env[..]),
                std::io::sink(),
                b"row 8",
                &expect
            )
            .unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(
        engine
            .open_stream(
                &bob,
                Cursor::new(&env[..]),
                std::io::sink(),
                &Expect::intent("default").allow_first_contact(true)
            )
            .unwrap_err(),
        Error::OpenFailed
    );
    let (eve, _) = party(b"eve");
    assert_eq!(
        engine
            .open_stream_with(
                &eve,
                Cursor::new(&env[..]),
                std::io::sink(),
                b"row 7",
                &expect
            )
            .unwrap_err(),
        Error::OpenFailed
    );
}

#[test]
fn content_signatures_travel_in_the_trailer() {
    let engine = Engine::new();
    let (bob, to_bob) = party(b"bob");
    let alice = Identity::generate_for(b"alice", &[Profile::Compact]).unwrap();
    let alice_pub = alice.export_public().unwrap();
    let pt = data(200_000);
    let mut env = Vec::new();
    engine
        .seal_stream_with(
            "compact",
            std::slice::from_ref(&to_bob),
            &pt[..],
            &mut env,
            &StreamOptions::new().signed_by(&alice),
        )
        .unwrap();
    let info = abri::inspect_stream(&env[..]).unwrap();
    assert!(info.signed);
    let expect = Expect::intent("compact")
        .allow_first_contact(true)
        .signed_by(std::slice::from_ref(&alice_pub));
    let mut out = Vec::new();
    let o = engine
        .open_stream(&bob, Cursor::new(&env[..]), &mut out, &expect)
        .unwrap();
    assert_eq!(out, pt);
    assert_eq!(o.opened.signer, Some(alice_pub.fingerprint()));
    // Required signer missing.
    assert!(engine
        .open_stream(
            &bob,
            Cursor::new(&env[..]),
            std::io::sink(),
            &Expect::intent("compact")
                .allow_first_contact(true)
                .signed_by(&[])
        )
        .is_err());
    // A damaged signature (last byte of the file) fails the open.
    let mut bad = env.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(engine
        .open_stream(&bob, Cursor::new(&bad[..]), std::io::sink(), &expect)
        .is_err());
    // Stripping the signature (empty trailer signature) is detected.
    let sig_len = {
        let n = env.len();
        // the signature length field precedes the signature; find it from the end
        let mut at = None;
        for l in 1000..20_000usize {
            if n > l + 4
                && u32::from_be_bytes(env[n - l - 4..n - l].try_into().unwrap()) as usize == l
            {
                at = Some(l);
                break;
            }
        }
        at.expect("signature length field")
    };
    let mut stripped = env[..env.len() - sig_len - 4].to_vec();
    stripped.extend_from_slice(&0u32.to_be_bytes());
    assert!(engine
        .open_stream(&bob, Cursor::new(&stripped[..]), std::io::sink(), &expect)
        .is_err());
}

#[test]
fn relationship_secrets_work_with_streams() {
    // Streams carry two cascade layers, so a Maximum intent such as backup-archive is sealed
    // as a byte record (FIX-H2); the relationship secret path is exercised on `default`.
    let engine = Engine::new();
    let mut vault = Identity::generate_for(b"vault", &[Profile::Default]).unwrap();
    let secret = SecretStrand::generate().unwrap();
    vault.install_secret("writer", secret.clone()).unwrap();
    let to_vault = vault.export_public().unwrap().with_secret(secret);
    let pt = data(150_000);
    let mut env = Vec::new();
    engine
        .seal_stream(
            "default",
            std::slice::from_ref(&to_vault),
            &pt[..],
            &mut env,
        )
        .unwrap();
    let mut out = Vec::new();
    let o = engine
        .open_stream(
            &vault,
            Cursor::new(&env[..]),
            &mut out,
            &Expect::intent("default"),
        )
        .unwrap();
    assert_eq!(out, pt);
    assert_eq!(o.opened.peer.as_deref(), Some("writer"));
    assert!(!o.opened.first_contact);
}

#[test]
fn truncated_and_damaged_envelopes_never_open() {
    let engine = Engine::new();
    let (bob, to_bob) = party(b"bob");
    let pt = data(3 * 65_536 + 10);
    let env = stream_seal(&engine, std::slice::from_ref(&to_bob), &pt);
    assert!(stream_open(&engine, &bob, &env).is_ok());
    // Every cut near the ends and at chunk boundaries, every cut in the head region.
    let head = abri_envelope::read_head(&mut &env[1..]).unwrap().len() + 1;
    let mut cuts: Vec<usize> = (0..head + 64).step_by(7).collect();
    cuts.extend([env.len() - 1, env.len() - 2, env.len() - 40, env.len() / 2]);
    for k in 1..4 {
        cuts.push(head + k * (65_536 + 37));
        cuts.push(head + k * (65_536 + 37) - 1);
    }
    for cut in cuts {
        assert!(
            stream_open(&engine, &bob, &env[..cut]).is_err(),
            "cut at {cut} opened"
        );
    }
    // Frames reordered: swap the first two frames.
    let frame = 5 + 65_536 + 32;
    let mut sw = env.clone();
    let (a, b) = (
        sw[head..head + frame].to_vec(),
        sw[head + frame..head + 2 * frame].to_vec(),
    );
    sw[head..head + frame].copy_from_slice(&b);
    sw[head + frame..head + 2 * frame].copy_from_slice(&a);
    assert!(stream_open(&engine, &bob, &sw).is_err());
    // Frame dropped.
    let mut dropped = env[..head].to_vec();
    dropped.extend_from_slice(&env[head + frame..]);
    assert!(stream_open(&engine, &bob, &dropped).is_err());
    // Trailing garbage.
    let mut extra = env.clone();
    extra.push(0);
    assert!(stream_open(&engine, &bob, &extra).is_err());
}

#[test]
fn inspect_reads_only_the_head() {
    let engine = Engine::new();
    let (_, to_bob) = party(b"bob");
    let env = stream_seal(&engine, std::slice::from_ref(&to_bob), &data(500_000));
    let info = abri::inspect_stream(&env[..]).unwrap();
    assert_eq!(info.intent, "compact");
    assert_eq!(info.record.wraps.len(), 1);
    assert!(info.len < 10_000);
    // A byte envelope is pointed to inspect.
    let byte_env = engine
        .seal("compact", std::slice::from_ref(&to_bob), b"x")
        .unwrap();
    assert!(abri::inspect_stream(&byte_env[..]).is_err());
    assert!(abri::inspect(&byte_env).is_ok());
    assert!(abri::inspect(&env).is_err());
}

#[test]
fn the_default_limit_is_still_what_the_byte_api_enforces() {
    assert_eq!(Engine::new().max_envelope_len(), DEFAULT_MAX_ENVELOPE_LEN);
}
/// A recipient with keys for every profile and a relationship secret installed on both sides.
fn full_party_with_secret(id: &[u8]) -> (Identity, PeerBundle) {
    let mut i = Identity::generate(id).unwrap();
    let s = SecretStrand::generate().unwrap();
    i.install_secret("sender", s.clone()).unwrap();
    let b = i.export_public_until(u64::MAX).unwrap().with_secret(s);
    (i, b)
}

fn assert_three_layer_refusal(r: abri::Result<abri::StreamSealed>, what: &str) {
    match r {
        Err(Error::InvalidArgument(m)) => assert!(m.contains("three-layer"), "{what}: {m}"),
        Err(e) => panic!("{what}: wrong error {e:?}"),
        Ok(_) => panic!("{what}: a three-layer seal was accepted as a two-layer stream"),
    }
}

#[test]
fn a_three_layer_intent_cannot_be_sealed_as_a_stream() {
    let (_bob, to_bob) = full_party_with_secret(b"bob");
    // `maximum` is a generic intent; `payment-otp` lives in the payments preset, which also
    // carries the generic intents. `payment-otp` is signed: the refusal must come before
    // `SignatureRequired`.
    let engine = Engine::with_preset(Preset::Payments);
    for intent in ["maximum", "payment-otp"] {
        let mut out = Vec::new();
        let r = engine.seal_stream(
            intent,
            std::slice::from_ref(&to_bob),
            Cursor::new(b"x"),
            &mut out,
        );
        assert_three_layer_refusal(r, intent);
        assert!(out.is_empty(), "{intent}: bytes written before the refusal");
    }
    // The byte path still seals Maximum at three layers and reports it.
    let (bob, to_bob) = full_party_with_secret(b"bob2");
    let env = engine
        .seal("maximum", std::slice::from_ref(&to_bob), b"x")
        .unwrap();
    let o = engine
        .open(&bob, &env, &abri::Expect::intent("maximum"))
        .unwrap();
    assert_eq!(o.layers, 3);
}

#[test]
fn a_stale_continuity_intent_raised_to_maximum_cannot_be_sealed_as_a_stream() {
    // A continuity (non-strict) `default` intent under a policy stale beyond the grace period
    // is raised to Maximum for a recipient with every Maximum key and a secret strand.
    let now = Engine::new().now().unwrap();
    let intents: Vec<abri_policy::Intent> = abri::default_intents()
        .into_iter()
        .map(|mut i| {
            if i.name == "default" {
                i.strict = false;
            }
            i
        })
        .collect();
    let policy =
        abri_policy::Policy::from_parts(abri_policy::Registry::standard(), intents, now, 86_400);
    let engine = Engine::with_policy(policy).at(now + 30 * 86_400);
    let (_bob, to_bob) = full_party_with_secret(b"bob");
    let mut out = Vec::new();
    let r = engine.seal_stream(
        "default",
        std::slice::from_ref(&to_bob),
        Cursor::new(b"x"),
        &mut out,
    );
    assert_three_layer_refusal(r, "stale default");
    assert!(out.is_empty());
}
