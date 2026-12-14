// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Policy lifecycle of a long-running engine and consistency of the envelope size limit.

use abri::{Engine, Error, Expect, Identity, PeerBundle, Profile};
use abri_policy::PolicyError;

const DAY: u64 = 86_400;

fn peer() -> (Identity, PeerBundle) {
    let id = Identity::generate_for(b"life", &[Profile::Compact]).unwrap();
    let b = id.export_public_until(u64::MAX).unwrap();
    (id, b)
}

/// The default engine used to refuse sealing and re-wrapping from day 98.
#[test]
fn default_engine_keeps_sealing_and_rewrapping_for_years() {
    let (me, mine) = peer();
    let (_next, next_b) = peer();
    let engine = Engine::new();
    let t0 = engine.now().unwrap();
    let engine = Engine::new().at(t0);
    let expect = Expect::intent("compact").allow_first_contact(true);
    let env = engine
        .seal("compact", std::slice::from_ref(&mine), b"x")
        .unwrap();
    for days in [0u64, 97, 98, 100, 120, 400, 800, 1000] {
        engine.set_time(t0 + days * DAY);
        let e = engine
            .seal("compact", std::slice::from_ref(&mine), b"x")
            .unwrap_or_else(|err| panic!("seal refused at day {days}: {err}"));
        // A record past its intent's secrecy horizon (30 days for compact) is refused, so the
        // re-wrap uses the record sealed now.
        let _ = &env;
        engine
            .rewrap(&me, &e, &expect, std::slice::from_ref(&next_b))
            .unwrap_or_else(|err| panic!("rewrap refused at day {days}: {err}"));
        assert_eq!(engine.open(&me, &e, &expect).unwrap().plaintext[..], *b"x");
    }
}

#[test]
fn manual_policy_goes_stale_with_a_clear_error_and_renews() {
    let (_me, mine) = peer();
    let now = Engine::new().now().unwrap();
    let engine = Engine::with_policy(abri::default_policy(now, 90 * DAY)).at(now + 120 * DAY);
    let err = engine
        .seal("compact", std::slice::from_ref(&mine), b"x")
        .unwrap_err();
    assert_eq!(err, Error::Policy(PolicyError::StalePolicy));
    let text = err.to_string();
    assert!(text.contains("renew_default_policy") && text.contains("abri_engine_renew"));
    engine.renew_default_policy().unwrap();
    assert!(engine.policy_valid_until() > now + 120 * DAY);
    engine
        .seal("compact", std::slice::from_ref(&mine), b"x")
        .unwrap();
}

#[test]
fn validity_can_be_set_and_is_reported() {
    let engine = Engine::new().with_policy_validity(30 * DAY);
    assert_eq!(engine.policy_validity(), 30 * DAY);
    let now = engine.now().unwrap();
    assert!(engine.policy_valid_until() <= now + 30 * DAY + 5);
    assert!(Engine::new().policy_validity() > 3000 * DAY);
}

/// Every size that `seal` accepts is a size that `open` and `rewrap` accept.
#[test]
fn seal_never_produces_what_open_refuses() {
    let (me, mine) = peer();
    let (_n, next_b) = peer();
    let expect = Expect::intent("compact").allow_first_contact(true);
    let engine = Engine::new().with_max_envelope_len(100_000);
    // The boundary is exact only without padding to the chunk size.
    engine.set_padding(Some(abri_envelope::PadMode::None));
    // Find the boundary by bisection and check both sides.
    let (mut lo, mut hi) = (0usize, 100_000usize);
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        match engine.seal("compact", std::slice::from_ref(&mine), &vec![7u8; mid]) {
            Ok(env) => {
                assert!(env.len() <= 100_000);
                lo = mid;
            }
            Err(e) => {
                assert_eq!(e, Error::TooLarge);
                hi = mid;
            }
        }
    }
    let env = engine
        .seal("compact", std::slice::from_ref(&mine), &vec![7u8; lo])
        .unwrap();
    assert!(env.len() <= 100_000 && env.len() > 99_000);
    assert_eq!(engine.open(&me, &env, &expect).unwrap().plaintext.len(), lo);
    // Re-wrapping an envelope at the limit either works or fails with the size error, never
    // with a silent unrecoverable result.
    match engine.rewrap(&me, &env, &expect, std::slice::from_ref(&next_b)) {
        Ok(h) => assert!(h.len() <= 100_000),
        Err(e) => assert_eq!(e, Error::TooLarge),
    }
    assert_eq!(
        engine
            .seal("compact", std::slice::from_ref(&mine), &vec![7u8; hi])
            .unwrap_err(),
        Error::TooLarge
    );
}

#[test]
fn the_limit_is_configurable_on_a_shared_engine() {
    let (me, mine) = peer();
    let expect = Expect::intent("compact").allow_first_contact(true);
    let engine = Engine::new();
    engine.set_max_envelope_len(5_000);
    assert_eq!(
        engine
            .seal("compact", std::slice::from_ref(&mine), &vec![1u8; 6_000])
            .unwrap_err(),
        Error::TooLarge
    );
    // A sealed 6,000 byte payload is padded to one 64 KiB chunk, so it needs the larger limit.
    engine.set_max_envelope_len(128 * 1024);
    let env = engine
        .seal("compact", std::slice::from_ref(&mine), &vec![1u8; 6_000])
        .unwrap();
    assert!(engine.open(&me, &env, &expect).is_ok());
    assert!(Error::TooLarge.to_string().contains("raise the limit"));
}
