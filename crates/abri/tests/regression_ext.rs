// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Regression tests for the findings of the external reviews of 0.1.0: stream sequence and
//! handshake bounds, the ratchet window, record binding and parse limits, seal-time checks,
//! signatures on payment intents and the failure detail of a missing relationship secret.

use std::sync::{Arc, Mutex};

use abri::*;

/// Installs a fresh relationship secret in `receiver` and returns the sender's bundle of it.
fn link(receiver: &mut Identity) -> PeerBundle {
    let s = SecretStrand::generate().unwrap();
    let label = format!("sender-{}", receiver.relationships().len());
    receiver.install_secret(&label, s.clone()).unwrap();
    receiver.export_public().unwrap().with_secret(s)
}

/// An engine whose failure log hook records the detailed cause of every failure.
fn logged(engine: Engine) -> (Engine, Arc<Mutex<Vec<Error>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    let engine = engine.with_failure_log(move |e| sink.lock().unwrap().push(e.clone()));
    (engine, log)
}

fn last(log: &Arc<Mutex<Vec<Error>>>) -> Error {
    log.lock()
        .unwrap()
        .last()
        .cloned()
        .expect("a failure was logged")
}

// ---------------------------------------------------------------- stream sessions

/// Report 1 item 4: one message cannot move the replay window forward by more than
/// `max_seq_ahead` sequence numbers.
#[test]
fn a_stream_message_cannot_jump_the_window_too_far() {
    let engine = Engine::with_preset(Preset::ApiTraffic);
    let mut server = Identity::generate_for(b"server", &[Profile::Compact]).unwrap();
    let bundle = link(&mut server);
    let limits = WindowLimits {
        max_seq_ahead: 4,
        ..WindowLimits::default()
    };
    assert_eq!(WindowLimits::default().max_seq_ahead, 1 << 16);
    assert_eq!(MAX_SEQ_AHEAD, 1 << 16);
    let (client, hs) =
        StreamSession::initiate_with_limits(&engine, "api-window", &bundle, 7, limits).unwrap();
    let acceptor = StreamAcceptor::new().with_limits(limits);
    let mut srv = StreamSession::accept(
        &engine,
        &acceptor,
        &server,
        &hs,
        &Expect::intent("api-window"),
    )
    .unwrap();
    // A sender built from the same window secret, moved far ahead, stands in for a captured
    // message with a large sequence number.
    let mut tx = client.window_secret().sender(Role::Initiator);
    let m0 = tx.seal(b"m0", b"").unwrap();
    let mut far = Vec::new();
    for i in 1..=10u64 {
        let m = tx.seal(b"x", b"").unwrap();
        if i == 10 {
            far = m;
        }
    }
    // Before the first message, sequence 10 is more than 4 ahead of zero.
    assert_eq!(srv.open(&far, b"").unwrap_err(), Error::OpenFailed);
    assert_eq!(&*srv.open(&m0, b"").unwrap(), b"m0");
    // Still refused: 10 is 10 ahead of the highest recorded (0).
    assert_eq!(srv.open(&far, b"").unwrap_err(), Error::OpenFailed);
}

/// Report 1 item 29: the directional window identifiers use checked arithmetic, so a window
/// identifier whose doubling would overflow is refused instead of colliding the directions.
#[test]
fn window_identifiers_are_checked() {
    let engine = Engine::with_preset(Preset::ApiTraffic);
    let mut server = Identity::generate_for(b"server", &[Profile::Compact]).unwrap();
    let bundle = link(&mut server);
    assert_eq!(MAX_WINDOW_ID, (u64::MAX - 1) / 2);
    assert!(StreamSession::initiate(&engine, "api-window", &bundle, MAX_WINDOW_ID + 1).is_err());
    assert!(StreamSession::initiate(&engine, "api-window", &bundle, u64::MAX).is_err());
    let (client, _) =
        StreamSession::initiate(&engine, "api-window", &bundle, MAX_WINDOW_ID).unwrap();
    // A worker secret that names an out-of-range window is refused when decoded.
    let mut raw = client.window_secret().to_bytes().to_vec();
    let at = 4 + 64;
    raw[at..at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(WindowSecret::from_bytes(&raw).is_err());
    let back = WindowSecret::from_bytes(&client.window_secret().to_bytes()).unwrap();
    assert_eq!(back.window_id(), MAX_WINDOW_ID);
    assert_eq!(back.limits(), client.window_secret().limits());
}

/// Report 1 item 5: the acceptor's memory is bounded and full means refusal, never forgetting
/// an accepted handshake inside its window; each sender is rate limited.
#[test]
fn the_handshake_acceptor_is_bounded_and_rate_limited() {
    let (engine, log) = logged(Engine::with_preset(Preset::ApiTraffic));
    let mut server = Identity::generate_for(b"server", &[Profile::Compact]).unwrap();
    let a = link(&mut server);
    let b = link(&mut server);
    let expect = Expect::intent("api-window");

    // Capacity 2: the third handshake inside the window is refused, the first two stay
    // remembered and their replays stay refused.
    let acceptor = StreamAcceptor::new().with_capacity(2);
    let (_, h1) = StreamSession::initiate(&engine, "api-window", &a, 1).unwrap();
    let (_, h2) = StreamSession::initiate(&engine, "api-window", &b, 2).unwrap();
    let (_, h3) = StreamSession::initiate(&engine, "api-window", &a, 3).unwrap();
    StreamSession::accept(&engine, &acceptor, &server, &h1, &expect).unwrap();
    StreamSession::accept(&engine, &acceptor, &server, &h2, &expect).unwrap();
    assert_eq!(
        StreamSession::accept(&engine, &acceptor, &server, &h3, &expect).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::Handshake("acceptor full"));
    assert_eq!(acceptor.remembered(), 2);
    assert!(StreamSession::accept(&engine, &acceptor, &server, &h1, &expect).is_err());
    assert_eq!(last(&log), Error::Handshake("replayed"));

    // Rate: one handshake per sender per period; another sender is unaffected.
    let acceptor = StreamAcceptor::new().with_sender_rate(1, 3_600);
    let (_, h4) = StreamSession::initiate(&engine, "api-window", &a, 4).unwrap();
    let (_, h5) = StreamSession::initiate(&engine, "api-window", &a, 5).unwrap();
    let (_, h6) = StreamSession::initiate(&engine, "api-window", &b, 6).unwrap();
    StreamSession::accept(&engine, &acceptor, &server, &h4, &expect).unwrap();
    assert!(StreamSession::accept(&engine, &acceptor, &server, &h5, &expect).is_err());
    assert_eq!(
        last(&log),
        Error::Handshake("sender over its handshake rate")
    );
    StreamSession::accept(&engine, &acceptor, &server, &h6, &expect).unwrap();
    assert_eq!(acceptor.remembered(), 2);
}

// ---------------------------------------------------------------- relationships

/// Report 2 F-07: a wrap woven under a relationship secret that the receiver has not installed
/// fails with the uniform external error, and the failure log names the missing secret.
#[test]
fn a_missing_relationship_secret_has_its_own_failure_detail() {
    let (engine, log) = logged(Engine::with_preset(Preset::Payments));
    let receiver = Identity::generate(b"bank").unwrap();
    let s = SecretStrand::generate().unwrap();
    let bundle = receiver.export_public().unwrap().with_secret(s);
    let env = engine
        .seal("payment-instruction", std::slice::from_ref(&bundle), b"x")
        .unwrap();
    assert_eq!(
        engine
            .open(&receiver, &env, &Expect::intent("payment-instruction"))
            .unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::NoSecret);
}

/// Report 3 E1: the recipient identifier names the mailbox, and the locator search visits only
/// the relationships of that mailbox: the search bound of one mailbox does not count the
/// relationships of another.
#[test]
fn the_locator_search_is_scoped_to_the_addressed_mailbox() {
    let (engine, log) =
        logged(Engine::with_preset(Preset::Payments).with_max_relationship_search(2));
    let mut bank = Identity::generate(b"bank").unwrap();
    // Three relationships on the primary mailbox: above the bound of 2.
    for i in 0..3 {
        bank.install_secret(&format!("peer-{i}"), SecretStrand::generate().unwrap())
            .unwrap();
    }
    let s = SecretStrand::generate().unwrap();
    bank.add_alias(b"bank/alias", Some(("alias-peer", s.clone())))
        .unwrap();
    let to_alias = bank
        .export_public_as(b"bank/alias", u64::MAX)
        .unwrap()
        .with_secret(s);
    let env = engine
        .seal(
            "payment-instruction",
            std::slice::from_ref(&to_alias),
            b"ok",
        )
        .unwrap();
    let opened = engine
        .open(&bank, &env, &Expect::intent("payment-instruction"))
        .unwrap();
    assert_eq!(opened.peer.as_deref(), Some("alias-peer"));
    // The primary mailbox exceeds the bound and refuses rather than guesses.
    let primary = link(&mut bank);
    let env = engine
        .seal("payment-instruction", std::slice::from_ref(&primary), b"no")
        .unwrap();
    assert!(engine
        .open(&bank, &env, &Expect::intent("payment-instruction"))
        .is_err());
    assert_eq!(last(&log), Error::UnknownRelationship);
}

// ---------------------------------------------------------------- seal time, horizon, intents

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn intent_def(
    name: &str,
    profile: Profile,
    secrecy_secs: u64,
    strict: bool,
) -> abri_policy::Intent {
    abri_policy::Intent {
        name: name.to_string(),
        profile,
        secrecy_secs,
        strict,
        first_contact: profile == Profile::Compact,
        signed: false,
        single_use: false,
    }
}

/// Report 1 item 12: a record sealed more than the skew ahead of the receiver's clock is
/// refused, and the seal time is reported as the sender's claim.
#[test]
fn a_seal_time_in_the_future_is_refused() {
    let t = now();
    let mut bank = Identity::generate(b"bank").unwrap();
    let to_bank = link(&mut bank);
    let expect = Expect::intent("payment-instruction");
    let (receiver, log) = logged(Engine::with_preset(Preset::Payments).at(t));
    assert_eq!(receiver.max_future_skew(), DEFAULT_MAX_FUTURE_SKEW_SECS);
    let ahead = Engine::with_preset(Preset::Payments).at(t + 301);
    let env = ahead
        .seal("payment-instruction", std::slice::from_ref(&to_bank), b"x")
        .unwrap();
    assert!(receiver.open(&bank, &env, &expect).is_err());
    assert_eq!(last(&log), Error::SealedInFuture);
    let within = Engine::with_preset(Preset::Payments).at(t + 300);
    let env = within
        .seal("payment-instruction", std::slice::from_ref(&to_bank), b"x")
        .unwrap();
    assert_eq!(
        receiver.open(&bank, &env, &expect).unwrap().sealed_at,
        t + 300
    );
    let strict = Engine::with_preset(Preset::Payments)
        .at(t)
        .with_max_future_skew(0);
    assert!(strict.open(&bank, &env, &expect).is_err());
}

/// Report 6 A-03 (and report 1 item 12): the intent's secrecy horizon is enforced at open on
/// the receiver's clock: refused for a strict intent, flagged for a continuity intent.
#[test]
fn the_secrecy_horizon_is_enforced_at_open() {
    let t = now();
    let mut server = Identity::generate_for(b"server", &[Profile::Compact]).unwrap();
    let to_server = link(&mut server);
    let expect = Expect::intent("api-window");
    let sender = Engine::with_preset(Preset::ApiTraffic).at(t);
    let env = sender
        .seal("api-window", std::slice::from_ref(&to_server), b"x")
        .unwrap();
    let (late, log) = logged(Engine::with_preset(Preset::ApiTraffic).at(t + 91 * 86_400));
    assert!(late.open(&server, &env, &expect).is_err());
    assert_eq!(last(&log), Error::PastHorizon);
    let (on_time, _) = logged(Engine::with_preset(Preset::ApiTraffic).at(t + 89 * 86_400));
    on_time.open(&server, &env, &expect).unwrap();

    // A continuity intent opens past its horizon, with a warning in the failure log.
    let policy = |at| {
        abri_policy::Policy::from_parts(
            abri_policy::Registry::standard(),
            vec![intent_def("telemetry", Profile::Compact, 86_400, false)],
            at,
            365 * 86_400,
        )
    };
    let sender = Engine::with_policy(policy(t)).at(t);
    let env = sender
        .seal("telemetry", std::slice::from_ref(&to_server), b"x")
        .unwrap();
    let (late, log) = logged(Engine::with_policy(policy(t)).at(t + 2 * 86_400));
    late.open(&server, &env, &Expect::intent("telemetry"))
        .unwrap();
    assert_eq!(last(&log), Error::PastHorizon);
}

/// Report 1 item 13: the payment-otp intent needs a content signature: the seal refuses
/// without a signer and the open refuses unless it requires and verifies one.
#[test]
fn payment_otp_requires_a_content_signature() {
    let (engine, log) = logged(Engine::with_preset(Preset::Payments));
    let payer = Identity::generate_for(b"payer", &[Profile::Compact]).unwrap();
    let mut bank = Identity::generate(b"bank").unwrap();
    let to_bank = link(&mut bank);
    assert_eq!(
        engine
            .seal("payment-otp", std::slice::from_ref(&to_bank), b"123456")
            .unwrap_err(),
        Error::SignatureRequired
    );
    let env = engine
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&to_bank),
            b"123456",
        )
        .unwrap();
    assert!(engine
        .open(&bank, &env, &Expect::intent("payment-otp"))
        .is_err());
    assert_eq!(last(&log), Error::SignatureRequired);
    let expect = Expect::intent("payment-otp").signed_by(&[payer.export_public().unwrap()]);
    let opened = engine.open(&bank, &env, &expect).unwrap();
    assert_eq!(&*opened.plaintext, b"123456");
    assert!(opened.signer.is_some());
}

/// Report 6 A-02: a single-use record opens once. payment-otp is single use by default (the
/// engine's own store), and any intent can ask for it with `Expect::record_unseen`; the store
/// can persist in a file.
#[test]
fn single_use_records_open_once() {
    let (engine, log) = logged(Engine::with_preset(Preset::Payments));
    let payer = Identity::generate_for(b"payer", &[Profile::Compact]).unwrap();
    let mut bank = Identity::generate(b"bank").unwrap();
    let to_bank = link(&mut bank);
    let otp = Expect::intent("payment-otp").signed_by(&[payer.export_public().unwrap()]);
    let env = engine
        .seal_signed("payment-otp", &payer, std::slice::from_ref(&to_bank), b"1")
        .unwrap();
    engine.open(&bank, &env, &otp).unwrap();
    assert_eq!(
        engine.open(&bank, &env, &otp).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::Replayed);
    // A forged open does not burn the identifier: a corrupted copy fails without recording.
    let env2 = engine
        .seal_signed("payment-otp", &payer, std::slice::from_ref(&to_bank), b"2")
        .unwrap();
    let mut bad = env2.clone();
    let at = bad.len() - 200;
    bad[at] ^= 1;
    assert!(engine.open(&bank, &bad, &otp).is_err());
    engine.open(&bank, &env2, &otp).unwrap();

    // An intent that is not single use, with a persisted store named by the expectation.
    let dir = std::env::temp_dir().join(format!("abri-replay-{}", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    let store: Arc<dyn RecordReplayStore> = Arc::new(FileRecordReplayStore::open(&dir).unwrap());
    let env = engine
        .seal(
            "payment-instruction",
            std::slice::from_ref(&to_bank),
            b"pay",
        )
        .unwrap();
    let expect = Expect::intent("payment-instruction").record_unseen(store);
    engine.open(&bank, &env, &expect).unwrap();
    assert!(engine.open(&bank, &env, &expect).is_err());
    // Without the store the intent opens again (it is not single use).
    engine
        .open(&bank, &env, &Expect::intent("payment-instruction"))
        .unwrap();
    // A restarted receiver reads the file and keeps refusing.
    let reopened: Arc<dyn RecordReplayStore> = Arc::new(FileRecordReplayStore::open(&dir).unwrap());
    assert!(engine
        .open(
            &bank,
            &env,
            &Expect::intent("payment-instruction").record_unseen(reopened)
        )
        .is_err());
    assert_eq!(last(&log), Error::Replayed);
    let _ = std::fs::remove_file(&dir);
}

/// Report 6 A-01: migration mode relaxes only the Compromised-algorithm check; the floor, the
/// secret-strand rule and the first-contact rule still apply. A Compact wrap for the Maximum
/// intent is refused in migration mode.
#[test]
fn migration_mode_keeps_the_floor() {
    let t = now();
    let (receiver, log) = logged(Engine::with_preset(Preset::SecureStorage).at(t));
    let mut vault = Identity::generate(b"vault").unwrap();
    let to_vault = link(&mut vault);
    let name = "pii-record";
    // A sender whose policy maps the receiver's Maximum intent to Compact.
    let rogue = Engine::with_policy(abri_policy::Policy::from_parts(
        abri_policy::Registry::standard(),
        vec![intent_def(name, Profile::Compact, 86_400, true)],
        t,
        86_400,
    ))
    .at(t);
    let env = rogue
        .seal(name, std::slice::from_ref(&to_vault), b"x")
        .unwrap();
    let expect = Expect::intent(name);
    assert!(receiver.open(&vault, &env, &expect).is_err());
    assert!(receiver
        .open_for_migration(&vault, &env, &[], &expect)
        .is_err());
    assert!(matches!(last(&log), Error::Envelope(_) | Error::Policy(_)));
}

/// Report 3 I5: operator settings weaker than their defaults are reported through the failure
/// log hook as warnings, when made and when the hook is attached.
#[test]
fn weak_operator_settings_are_reported() {
    let (engine, log) = logged(Engine::with_preset(Preset::Payments));
    assert!(engine.weak_settings().is_empty());
    assert!(log.lock().unwrap().is_empty());
    engine.set_max_envelope_len(DEFAULT_MAX_ENVELOPE_LEN * 2);
    assert_eq!(
        last(&log),
        Error::WeakSetting("max_envelope_len above its default")
    );
    let engine = engine.with_max_future_skew(3_600);
    assert!(engine
        .weak_settings()
        .contains(&Error::WeakSetting("max_future_skew above its default")));
    // A policy that weakens a built-in intent is reported when the hook is attached.
    let t = now();
    let (_weak, log) = logged(Engine::with_policy(abri_policy::Policy::from_parts(
        abri_policy::Registry::standard(),
        vec![intent_def("pii-record", Profile::Compact, 86_400, true)],
        t,
        86_400,
    )));
    assert_eq!(
        last(&log),
        Error::WeakSetting("an intent is weaker than the built-in intent of the same name")
    );
}

// ---------------------------------------------------------------- ratchet window and cadence

/// The secret of `s` stepped to epoch `n`, as a sender that has stepped `n` times holds it.
fn stepped(s: &SecretStrand, mailbox: &[u8], n: u64) -> SecretStrand {
    let mut t = s.clone();
    for _ in 0..n {
        t.advance(mailbox).unwrap();
    }
    t
}

/// Report 1 item 1: a sender that lags behind the receiver's committed epoch is not locked out,
/// and an envelope that is far ahead advances the committed epoch by a bounded step only.
#[test]
fn a_lagging_sender_opens_inside_the_ratchet_window() {
    let engine = Engine::with_preset(Preset::Payments);
    let mut bank = Identity::generate(b"bank").unwrap();
    let s = SecretStrand::generate().unwrap();
    bank.install_secret("peer", s.clone()).unwrap();
    let rel = s.relationship();
    let (public, mailbox) = (bank.export_public().unwrap(), bank.id().to_vec());
    let seal = |epoch: u64| {
        let b = public.clone().with_secret(stepped(&s, &mailbox, epoch));
        engine
            .seal("payment-instruction", std::slice::from_ref(&b), b"x")
            .unwrap()
    };
    let expect = Expect::intent("payment-instruction");
    let now = engine.now().unwrap();
    // The sender is three epochs ahead; the receiver commits two of them, once.
    let env3 = seal(3);
    let opened = engine.open(&bank, &env3, &expect).unwrap();
    assert_eq!(opened.epoch, 3);
    assert_eq!(
        bank.commit_epoch(&rel, 3, now).unwrap(),
        EpochCommit::Committed {
            from: 0,
            to: 2,
            behind: 1
        }
    );
    assert_eq!(
        bank.commit_epoch(&rel, 3, now + 1).unwrap(),
        EpochCommit::Deferred
    );
    // A sender that is still at epoch 0 or 1 opens: the window holds them.
    for lag in [0, 1] {
        let env = seal(lag);
        assert_eq!(engine.open(&bank, &env, &expect).unwrap().epoch, lag);
    }
    assert_eq!(
        bank.commit_epoch(&rel, 3, now + MIN_COMMIT_INTERVAL_SECS)
            .unwrap(),
        EpochCommit::Committed {
            from: 2,
            to: 3,
            behind: 0
        }
    );
    assert_eq!(bank.secret(&rel).unwrap().retained_epochs(), vec![0, 1, 2]);
}

/// Report 1 item 1: a peer that seals at the largest distance on every envelope walks the
/// receiver at most `MAX_COMMIT_STEP` epochs per commit interval, and the honest sender
/// (still at epoch 3) keeps opening.
#[test]
fn a_peer_sealing_at_the_largest_distance_walks_the_receiver_only_a_bounded_step() {
    let engine = Engine::with_preset(Preset::Payments);
    let mut bank = Identity::generate(b"bank").unwrap();
    let s = SecretStrand::generate().unwrap();
    bank.install_secret("peer", s.clone()).unwrap();
    let rel = s.relationship();
    let expect = Expect::intent("payment-instruction");
    let now = engine.now().unwrap();
    let (public, mailbox) = (bank.export_public().unwrap(), bank.id().to_vec());
    let seal = |epoch: u64| {
        let b = public.clone().with_secret(stepped(&s, &mailbox, epoch));
        engine
            .seal("payment-instruction", std::slice::from_ref(&b), b"x")
            .unwrap()
    };
    let honest = seal(3);
    let attack = seal(MAX_EPOCH_AHEAD);
    assert_eq!(MAX_COMMIT_STEP, 2);
    assert_eq!(
        engine.open(&bank, &attack, &expect).unwrap().epoch,
        MAX_EPOCH_AHEAD
    );
    let c = bank.commit_epoch(&rel, MAX_EPOCH_AHEAD, now).unwrap();
    assert_eq!(
        c,
        EpochCommit::Committed {
            from: 0,
            to: MAX_COMMIT_STEP,
            behind: MAX_EPOCH_AHEAD - MAX_COMMIT_STEP
        }
    );
    // Repeating at once gains nothing.
    assert_eq!(
        bank.commit_epoch(&rel, MAX_EPOCH_AHEAD, now + 1).unwrap(),
        EpochCommit::Deferred
    );
    // The honest sender at epoch 3 is one ahead of the committed epoch and still opens.
    assert_eq!(engine.open(&bank, &honest, &expect).unwrap().epoch, 3);
    // Beyond MAX_EPOCH_AHEAD of the committed epoch nothing opens at all.
    let beyond = seal(MAX_EPOCH_AHEAD + MAX_COMMIT_STEP + 1);
    assert!(engine.open(&bank, &beyond, &expect).is_err());
}

/// Report 1 item 1: an epoch is erased only when it is outside the window and past its transit
/// deadline, and none more than `MAX_EPOCH_BEHIND` behind is ever kept.
#[test]
fn retained_epochs_are_erased_only_outside_the_window_and_past_the_deadline() {
    let mb = b"m";
    let mut s = SecretStrand::generate().unwrap().with_retention(2, 100_000);
    let t = MIN_COMMIT_INTERVAL_SECS;
    s.commit_epoch(2, mb, 0).unwrap();
    assert_eq!(s.retained_epochs(), vec![0, 1]);
    s.commit_epoch(4, mb, t).unwrap();
    // Epochs 0..=3: 0 and 1 are outside the window of two but inside their deadline.
    assert_eq!(s.retained_epochs(), vec![0, 1, 2, 3]);
    s.commit_epoch(6, mb, 100_000 + t).unwrap();
    // Past the deadline and outside the window: gone; epochs 4 and 5 are in the window.
    assert_eq!(s.retained_epochs(), vec![4, 5]);
    // Whatever the deadline, nothing more than MAX_EPOCH_BEHIND behind is kept.
    let mut s = SecretStrand::generate()
        .unwrap()
        .with_retention(0, u64::MAX);
    for i in 0..20u64 {
        s.commit_epoch(s.epoch() + 2, mb, i * t).unwrap();
    }
    assert_eq!(s.epoch(), 40);
    let kept = s.retained_epochs();
    assert_eq!(kept.len() as u64, MAX_EPOCH_BEHIND);
    assert!(kept.iter().all(|e| s.epoch() - e <= MAX_EPOCH_BEHIND));
    // A strict operator step erases the window (Proposition 6).
    s.advance(mb).unwrap();
    assert!(s.retained_epochs().is_empty());
}

/// Report 1 item 1: a sender steps once per period on its first seal after it, and never more
/// than `K - 1` epochs beyond what the receiver is known to hold.
#[test]
fn a_sender_cannot_step_beyond_what_the_receiver_holds() {
    let mb = b"m";
    let mut s = SecretStrand::generate().unwrap();
    let mut cadence = SenderCadence::new(0, 0);
    assert!(!cadence.step(&mut s, mb, 10).unwrap());
    let mut now = DEFAULT_STEP_PERIOD_SECS;
    for want in 1..=7u64 {
        assert!(cadence.step(&mut s, mb, now).unwrap());
        assert_eq!(s.epoch(), want);
        // A second seal in the same period does not step again.
        assert!(!cadence.step(&mut s, mb, now + 1).unwrap());
        now += DEFAULT_STEP_PERIOD_SECS;
    }
    // Seven ahead of the acknowledged epoch 0: the next step would outrun the receiver.
    assert!(!cadence.step(&mut s, mb, now).unwrap());
    assert_eq!(cadence.check_seal(8), Err(Error::EpochTooFar));
    cadence.acknowledge(3);
    assert!(cadence.step(&mut s, mb, now).unwrap());
    assert_eq!(s.epoch(), 8);
    assert_eq!(cadence.check_seal(10), Ok(()));
    assert_eq!(cadence.check_seal(11), Err(Error::EpochTooFar));
}
